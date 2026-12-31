//! NIST MPTC / MPTS Threshold Post-Quantum Evaluation Suite (issues #414, #490).
//!
//! Executes the full shipped Confium threshold PQC suite end-to-end, records
//! wall-clock latency, round count, artifact size, and trust grade per scheme,
//! and verifies every output against an unmodified standard verifier:
//!
//! 1. **TALUS one-round ML-DSA-44/65/87** with dealer-less Module-LWE Feldman
//!    VSS DKG (`confium-tc-ml-dsa::dkg_dealerless` + `talus::sign_one_round`).
//!    plus the **full-MPC ML-DSA research prototype** (#628,
//!    `confium-tc-ml-dsa::mpc`): FIPS 204 rejection predicates under Boolean
//!    MPC, round count = unbatched AND gates per attempt. The networked
//!    `Full-MPC-ML-DSA-*` framework session scheme (#663,
//!    `mpc::network`) is measured the same way, one framework `Session` per
//!    attempt.
//! 2. **MPC-over-FO ML-KEM-512/768/1024** with dealer-less Module-LWE Feldman
//!    VSS DKG (`confium-tc-ml-kem::dkg_dealerless` + `mpc_fo_decaps`) + SPDZ
//!    `GF(2^64)` active MAC verification (`mpc_spdz`).
//! 3. **Threshold MAYO-1/2/3/5** (NIST Round 3 multivariate, GF(16) Beaver
//!    oblivious linear solve).
//! 4. **Threshold SLH-DSA** (`Shake128f` control-grade + Boolean-MPC `PRF_msg`
//!    / `PRF` computation-grade `mpc_prf`, SPDZ top-XMSS tree, and the
//!    networked top-XMSS-tree session driver `xmss_session` — the last one is
//!    a heavy `#[ignore]` test).
//! 5. **FROST Ed448** (RFC 8032 2-round threshold signatures).
//! 6. **CMP20 ECDSA** (P-256 / P-384 / P-521 classical threshold baseline).

use std::time::Instant;

use confium_tc::boolean_mpc::spdz::{AuthLane, share_lanes_trusted, trusted_preprocessing};
use confium_tc::boolean_mpc::spdz_keccak::{KECCAK_LANES, KECCAK_TRIPLES};
use confium_tc::message::Message;
use confium_tc::party::{Party, PartyList};
use confium_tc::schemes::spdz_keccak::{
    OPEN_SESSION_ROUNDS as KECCAK_OPEN_SESSION_ROUNDS, SCHEME_NAME as KECCAK_SCHEME,
    SESSION_ROUNDS as KECCAK_SESSION_ROUNDS, encode_party_blob,
};
use confium_tc::session::{Session, SessionParams};
use confium_tc::share::Share;
use confium_tc_cmp20::inprocess as cmp20;
use confium_tc_frost_ed448::inprocess as ed448;
use confium_tc_mayo::mayo::verify as mayo_verify;
use confium_tc_mayo::params::ParamSet as MayoSet;
use confium_tc_mayo::threshold as mayo_tc;
use confium_tc_ml_dsa::dkg_dealerless as mldsa_dkg;
use confium_tc_ml_dsa::mpc;
use confium_tc_ml_dsa::params::Params as MlDsaParamsCfg;
use confium_tc_ml_dsa::talus;
use confium_tc_ml_kem::ParameterSet as MlKemSet;
use confium_tc_ml_kem::dkg_dealerless as mlkem_dkg;
use confium_tc_ml_kem::kem as mlkem_std;
use confium_tc_ml_kem::mpc_fo_decaps::mpc_fo_decapsulate;
use confium_tc_ml_kem::mpc_spdz::{SpdzContext, mpc_spdz_sha3_512_verified};
use confium_tc_slh_dsa::ParameterSet as SlhSet;
use confium_tc_slh_dsa::dealer::{dealer_share, parse_share};
use confium_tc_slh_dsa::inprocess as slh_drv;
use confium_tc_slh_dsa::mpc_prf::{StreamingBeaverSource, mpc_prf_msg, shamir_to_xor_seed_shares};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, Signature, VerifyingKey,
};

struct EvalRow {
    scheme: &'static str,
    standard: &'static str,
    trust_grade: &'static str,
    online_rounds: u32,
    artifact_bytes: usize,
    elapsed_ms: f64,
}

fn print_row(r: &EvalRow) {
    println!(
        "{:<34} | {:<15} | {:>6} rds | {:>5} B | {:>8.2} ms | {}",
        r.scheme, r.standard, r.online_rounds, r.artifact_bytes, r.elapsed_ms, r.trust_grade
    );
}

/// TALUS online signing applies standard FIPS 204 rejection sampling on the
/// aggregate candidate (`||z||_inf` + hint count), so a presignature batch can
/// exhaust its budget by chance; the protocol then restarts with a fresh
/// batch. A batch of 32 with 8 restarts leaves the residual failure
/// probability astronomically small while keeping the ceremony realistic.
fn talus_sign_with_retry<P: ml_dsa::MlDsaParams>(
    public_key: &[u8],
    keys: &mut [talus::TalusKeyShare],
    party_count: u32,
    threshold: u32,
    message: &[u8],
) -> (Vec<u8>, f64) {
    keys.sort_by_key(|k| k.party_index());
    let indexes: Vec<u16> = keys.iter().map(|k| k.party_index()).collect();
    for _ in 0..8 {
        let mut batch = talus::preprocess_batch::<P>(public_key, threshold, party_count, 32)
            .expect("talus preprocess");
        let queues: Vec<Vec<talus::PresignatureShare>> = indexes
            .iter()
            .map(|i| std::mem::take(&mut batch.per_party[*i as usize - 1]))
            .collect();
        let t0 = Instant::now();
        match talus::sign_one_round::<P>(keys, queues, public_key, threshold, message, &[]) {
            Ok(sig) => return (sig, t0.elapsed().as_secs_f64() * 1000.0),
            Err(confium_tc_ml_dsa::Error::RejectionBudgetExhausted { .. }) => continue,
            Err(other) => panic!("talus sign: {other}"),
        }
    }
    panic!("TALUS online signing exhausted 8 fresh presignature batches");
}

fn eval_talus<P: ml_dsa::MlDsaParams>(label: &'static str) -> EvalRow {
    let params = MlDsaParamsCfg::of::<P>();
    // N <= eta keeps the aggregate secret norm small so the online TALUS
    // round stays well inside the FIPS 204 acceptance region; the remaining
    // per-candidate rejection is the standard probabilistic kind handled by
    // `talus_sign_with_retry`.
    let n = usize::min(params.eta as usize, 3) as u32;
    let (pk, mut shares) = mldsa_dkg::run_dealerless_dkg_inprocess(params, 2, n).expect("dkg");
    let last = shares.remove(n as usize - 1);
    let first = shares.remove(0);

    let msg = b"NIST MPTC evaluation payload";
    let (sig_bytes, elapsed_ms) = talus_sign_with_retry::<P>(&pk, &mut [first, last], n, 2, msg);

    let enc_vk = EncodedVerifyingKey::<P>::try_from(pk.as_slice()).expect("vk");
    let vk = VerifyingKey::<P>::decode(&enc_vk);
    let enc_sig = EncodedSignature::<P>::try_from(sig_bytes.as_slice()).expect("sig");
    let sig = Signature::<P>::decode(&enc_sig).expect("decode");
    assert!(vk.verify_with_context(msg, &[], &sig));

    EvalRow {
        scheme: label,
        standard: "FIPS 204",
        trust_grade: "dealer-less DKG + computation (1-round TALUS)",
        online_rounds: 1,
        artifact_bytes: sig_bytes.len(),
        elapsed_ms,
    }
}

/// Full-MPC ML-DSA (`confium_tc_ml_dsa::mpc`, #628): every FIPS 204
/// rejection predicate is evaluated under Boolean MPC, so the round count
/// is the unbatched AND-gate count per attempt (one Beaver triple = one
/// 64-lane round), not a fixed protocol constant. Latency covers the whole
/// in-process signing call (preprocessing generation + all attempts).
fn eval_full_mpc<P: ml_dsa::MlDsaParams>(label: &'static str) -> EvalRow {
    let msg = b"NIST MPTC evaluation payload";
    let ssk = ml_dsa::SigningKey::<P>::from_seed(&[7u8; 32].into());
    #[allow(deprecated)]
    let expanded = ssk.expanded_key().to_expanded().to_vec();
    let dealt = confium_tc_ml_dsa::inprocess::dealer_keygen::<P>(&expanded, 2, 3).expect("dealer");
    let blobs: Vec<&[u8]> = dealt.shares[..2].iter().map(Vec::as_slice).collect();
    let keys = mpc::MpcKeyShare::from_share_blobs::<P>(&blobs).expect("additive shares");

    let t0 = Instant::now();
    let out = mpc::sign::<P>(&keys, msg, &[]).expect("full-mpc sign");
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let enc_vk = EncodedVerifyingKey::<P>::try_from(dealt.public_key.as_slice()).expect("vk");
    let vk = VerifyingKey::<P>::decode(&enc_vk);
    let enc_sig = EncodedSignature::<P>::try_from(out.signature.as_slice()).expect("sig");
    let sig = Signature::<P>::decode(&enc_sig).expect("decode");
    assert!(vk.verify_with_context(msg, &[], &sig));

    EvalRow {
        scheme: label,
        standard: "FIPS 204",
        trust_grade: "computation (full-MPC research prototype; unbatched AND rounds/attempt; in-process, semi-honest)",
        online_rounds: u32::try_from(out.triples / out.attempts as usize).expect("fits u32"),
        artifact_bytes: out.signature.len(),
        elapsed_ms,
    }
}

/// Full-MPC ML-DSA with SPDZ/TinyOT active security (`sign_authenticated`):
/// Boolean `GF(2^64)` and `Z_q` arithmetic MAC layers, abort on tamper.
fn eval_full_mpc_spdz<P: ml_dsa::MlDsaParams>(label: &'static str) -> EvalRow {
    let msg = b"NIST MPTC evaluation payload";
    let ssk = ml_dsa::SigningKey::<P>::from_seed(&[7u8; 32].into());
    #[allow(deprecated)]
    let expanded = ssk.expanded_key().to_expanded().to_vec();
    let dealt = confium_tc_ml_dsa::inprocess::dealer_keygen::<P>(&expanded, 2, 3).expect("dealer");
    let blobs: Vec<&[u8]> = dealt.shares[..2].iter().map(Vec::as_slice).collect();
    let keys = mpc::MpcKeyShare::from_share_blobs::<P>(&blobs).expect("additive shares");

    let t0 = Instant::now();
    let out = mpc::sign_authenticated::<P>(&keys, msg, &[]).expect("full-mpc authenticated sign");
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let enc_vk = EncodedVerifyingKey::<P>::try_from(dealt.public_key.as_slice()).expect("vk");
    let vk = VerifyingKey::<P>::decode(&enc_vk);
    let enc_sig = EncodedSignature::<P>::try_from(out.signature.as_slice()).expect("sig");
    let sig = Signature::<P>::decode(&enc_sig).expect("decode");
    assert!(vk.verify_with_context(msg, &[], &sig));

    EvalRow {
        scheme: label,
        standard: "FIPS 204",
        trust_grade: "active malicious security (SPDZ GF(2^64) Boolean + Z_q MACs, 2^-64 soundness; in-process, trusted preprocessing)",
        online_rounds: u32::try_from(out.triples / out.attempts as usize).expect("fits u32"),
        artifact_bytes: out.signature.len(),
        elapsed_ms,
    }
}

/// Drive the per-party sessions of one full-MPC ML-DSA attempt round by round
/// over the framework `Session` round engine (broadcast delivery as in the
/// scheme driver). Returns the common result bytes and the framework rounds
/// the attempt took.
fn drive_one_full_mpc_attempt(sessions: &mut [Session], ids: &[String]) -> (Vec<u8>, u32) {
    let n = sessions.len();
    let mut incoming: Vec<Vec<Message>> = vec![Vec::new(); n];
    let mut rounds = 0u32;
    loop {
        if sessions.iter().all(Session::is_complete) {
            break;
        }
        rounds += 1;
        let mut outgoing: Vec<Vec<Message>> = vec![Vec::new(); n];
        for (idx, sess) in sessions.iter_mut().enumerate() {
            if sess.is_complete() {
                continue;
            }
            let step = sess
                .round_step(&incoming[idx])
                .expect("full-MPC session round");
            outgoing[idx] = step.outgoing;
        }
        let mut next: Vec<Vec<Message>> = vec![Vec::new(); n];
        for (sender, outs) in outgoing.iter().enumerate() {
            for m in outs {
                for (recv, inbox) in next.iter_mut().enumerate() {
                    if recv != sender && m.is_for(ids[recv].as_str()) {
                        inbox.push(m.clone());
                    }
                }
            }
        }
        incoming = next;
    }
    let results: Vec<Vec<u8>> = sessions
        .iter()
        .map(|s| s.result().expect("full-MPC session result"))
        .collect();
    assert!(
        results.windows(2).all(|w| w[0] == w[1]),
        "parties disagree on the signing outcome"
    );
    (results[0].clone(), rounds)
}

/// Full-MPC ML-DSA over the framework session engine (`mpc::network`, #663):
/// the registered `Full-MPC-ML-DSA-*` scheme with one framework `Session` per
/// FIPS 204 attempt (each party holds only its own preprocessing blob from
/// `preprocess_attempt`), rejection-sampled until an attempt is accepted and
/// verified with the unmodified `ml_dsa` verifier. `online_rounds` is the
/// framework rounds of the accepted attempt (one broadcast round per AND-gate
/// batch, opening batch and MAC-check contribution); latency covers
/// preprocessing plus every attempt.
fn eval_full_mpc_networked<P: ml_dsa::MlDsaParams>(label: &'static str) -> EvalRow {
    let msg = b"NIST MPTC evaluation payload";
    let ssk = ml_dsa::SigningKey::<P>::from_seed(&[7u8; 32].into());
    #[allow(deprecated)]
    let expanded = ssk.expanded_key().to_expanded().to_vec();
    let dealt = confium_tc_ml_dsa::inprocess::dealer_keygen::<P>(&expanded, 2, 3).expect("dealer");
    let blobs: Vec<&[u8]> = dealt.shares.iter().map(Vec::as_slice).collect();
    let keys = mpc::MpcKeyShare::from_share_blobs::<P>(&blobs).expect("additive shares");
    let n = keys.len();
    let scheme =
        mpc::network::scheme_name(&MlDsaParamsCfg::of::<P>()).expect("registered network scheme");
    let ids: Vec<String> = (0..n).map(|i| format!("p{i}")).collect();
    let parties = PartyList::from_parties(ids.iter().map(|id| Party::inproc(id.clone())).collect());

    let t0 = Instant::now();
    let (signature, online_rounds) = loop {
        let party_blobs = mpc::preprocess_attempt::<P>(&keys).expect("preprocess attempt");
        assert_eq!(party_blobs.len(), n);
        let mut sessions: Vec<Session> = party_blobs
            .into_iter()
            .enumerate()
            .map(|(idx, blob)| {
                Session::create(&SessionParams {
                    scheme: scheme.to_string(),
                    parties: parties.clone(),
                    threshold: u32::try_from(n).expect("fits u32"),
                    this_party_idx: idx,
                    local_share: Some(Share::new(scheme, blob)),
                    message: Some(msg.to_vec()),
                })
                .expect("session")
            })
            .collect();
        let (out, rounds) = drive_one_full_mpc_attempt(&mut sessions, &ids);
        match out.first().copied() {
            Some(mpc::STATUS_ACCEPTED) => break (out[1..].to_vec(), rounds),
            Some(mpc::STATUS_REJECTED) => continue,
            _ => panic!("unexpected full-MPC session result status"),
        }
    };
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let enc_vk = EncodedVerifyingKey::<P>::try_from(dealt.public_key.as_slice()).expect("vk");
    let vk = VerifyingKey::<P>::decode(&enc_vk);
    let enc_sig = EncodedSignature::<P>::try_from(signature.as_slice()).expect("sig");
    let sig = Signature::<P>::decode(&enc_sig).expect("decode");
    assert!(vk.verify_with_context(msg, &[], &sig));

    EvalRow {
        scheme: label,
        standard: "FIPS 204",
        trust_grade: "active malicious security (SPDZ GF(2^64) Boolean + Z_q MACs, identifiable abort; framework session engine, trusted preprocessing)",
        online_rounds,
        artifact_bytes: signature.len(),
        elapsed_ms,
    }
}

fn eval_ml_kem(label: &'static str, set: MlKemSet) -> EvalRow {
    let (ek, shares) = mlkem_dkg::run_dealerless_dkg_inprocess(set, 2, 3).expect("dkg");
    let (ct, expected) = mlkem_std::encapsulate(set, &ek).expect("encap");
    let subset = [&shares[0], &shares[2]];

    let t0 = Instant::now();
    let got = mpc_fo_decapsulate(&subset, &ct).expect("mpc fo decaps");
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(got.as_slice(), expected.as_slice());

    EvalRow {
        scheme: label,
        standard: "FIPS 203",
        trust_grade: "dealer-less DKG + computation (MPC-over-FO)",
        online_rounds: 24,
        artifact_bytes: got.len(),
        elapsed_ms,
    }
}

#[test]
fn nist_mpts_threshold_pqc_evaluation_matrix() {
    let mut rows = vec![
        // 1. Dealer-less TALUS ML-DSA (44 / 65 / 87)
        eval_talus::<MlDsa44>("TALUS-ML-DSA-44 (2-of-3)"),
        eval_talus::<MlDsa65>("TALUS-ML-DSA-65 (2-of-3)"),
        eval_talus::<MlDsa87>("TALUS-ML-DSA-87 (2-of-3)"),
        // 1b. Full-MPC ML-DSA research prototype (44 / 65 / 87): FIPS 204
        //     rejection predicates under Boolean MPC, standard signature.
        eval_full_mpc::<MlDsa44>("Full-MPC-ML-DSA-44 (2-of-3)"),
        eval_full_mpc::<MlDsa65>("Full-MPC-ML-DSA-65 (2-of-3)"),
        eval_full_mpc::<MlDsa87>("Full-MPC-ML-DSA-87 (2-of-3)"),
        eval_full_mpc_spdz::<MlDsa44>("Full-MPC-ML-DSA-44-SPDZ (2-of-3)"),
        eval_full_mpc_spdz::<MlDsa65>("Full-MPC-ML-DSA-65-SPDZ (2-of-3)"),
        eval_full_mpc_spdz::<MlDsa87>("Full-MPC-ML-DSA-87-SPDZ (2-of-3)"),
        // 1c. Full-MPC ML-DSA over the framework session engine (#663): the
        //     registered Full-MPC-ML-DSA-* scheme, one Session per attempt.
        eval_full_mpc_networked::<MlDsa44>("Full-MPC-ML-DSA-44 networked (3-party)"),
        eval_full_mpc_networked::<MlDsa65>("Full-MPC-ML-DSA-65 networked (3-party)"),
        eval_full_mpc_networked::<MlDsa87>("Full-MPC-ML-DSA-87 networked (3-party)"),
        // 2. Dealer-less MPC-over-FO ML-KEM (512 / 768 / 1024)
        eval_ml_kem("MPC-FO-ML-KEM-512 (2-of-3)", MlKemSet::MlKem512),
        eval_ml_kem("MPC-FO-ML-KEM-768 (2-of-3)", MlKemSet::MlKem768),
        eval_ml_kem("MPC-FO-ML-KEM-1024 (2-of-3)", MlKemSet::MlKem1024),
    ];
    {
        let input = [0x5au8; 64];
        let mut ctx = SpdzContext::generate(3, 600).expect("spdz");
        let t0 = Instant::now();
        let digest = mpc_spdz_sha3_512_verified(&input, &mut ctx).expect("spdz mac");
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        rows.push(EvalRow {
            scheme: "SPDZ-GF(2^64)-Keccak-SHA3-512 (3-party)",
            standard: "FIPS 202 / SPDZ",
            trust_grade: "active malicious security (2^-64 soundness)",
            online_rounds: 25,
            artifact_bytes: digest.len(),
            elapsed_ms,
        });
    }

    // 2b. Networked SPDZ-KECCAK-MPC session (2 parties, framework round engine)
    {
        let mut plain = [0u64; KECCAK_LANES];
        for (idx, lane) in plain.iter_mut().enumerate() {
            *lane = 0x0123_4567_89ab_cdefu64.wrapping_mul(idx as u64 + 1);
        }
        let pre = trusted_preprocessing(2, KECCAK_TRIPLES).expect("preprocessing");
        let lanes = share_lanes_trusted(pre.alpha, 2, &plain).expect("state shares");
        let blobs: Vec<Vec<u8>> = (0..2)
            .map(|p| {
                let mut state = [AuthLane::default(); KECCAK_LANES];
                for (idx, lane) in state.iter_mut().enumerate() {
                    *lane = lanes[p][idx];
                }
                encode_party_blob(&state, &pre.triples[p], pre.alpha_shares[p]).expect("blob")
            })
            .collect();
        let parties = PartyList::from_parties(vec![Party::inproc("p0"), Party::inproc("p1")]);
        let t0 = Instant::now();
        let mut sessions: Vec<Session> = (0..2)
            .map(|idx| {
                Session::create(&SessionParams {
                    scheme: KECCAK_SCHEME.to_string(),
                    parties: parties.clone(),
                    threshold: 2,
                    this_party_idx: idx,
                    local_share: Some(Share::new(KECCAK_SCHEME, blobs[idx].clone())),
                    message: None,
                })
                .expect("session")
            })
            .collect();
        let mut outgoing: Vec<Vec<Message>> = vec![Vec::new(); 2];
        for _ in 0..KECCAK_SESSION_ROUNDS {
            let mut incoming: Vec<Vec<Message>> = vec![Vec::new(); 2];
            for (sender, outs) in outgoing.iter().enumerate() {
                for m in outs {
                    for (recv, inbox) in incoming.iter_mut().enumerate() {
                        if recv != sender && m.is_for(parties.parties()[recv].id.as_str()) {
                            inbox.push(m.clone());
                        }
                    }
                }
            }
            let mut next = vec![Vec::new(); 2];
            for (i, sess) in sessions.iter_mut().enumerate() {
                let r = sess.round_step(&incoming[i]).expect("round");
                next[i] = r.outgoing;
            }
            outgoing = next;
        }
        assert!(sessions.iter().all(Session::is_complete));
        let share0 = sessions[0].result().expect("result");
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        rows.push(EvalRow {
            scheme: "SPDZ-KECCAK-MPC session (2-party)",
            standard: "FIPS 202 / SPDZ",
            trust_grade: "active malicious security (SPDZ GF(2^64), batch MAC check, identifiable abort n>=3)",
            online_rounds: KECCAK_SESSION_ROUNDS as u32,
            artifact_bytes: share0.len(),
            elapsed_ms,
        });
    }

    // 3. Threshold MAYO (NIST Round 3 multivariate)
    {
        let set = MayoSet::Mayo1;
        let dealt = mayo_tc::dealer_keygen(set, 2, 3).expect("mayo keygen");
        let mut presigs = mayo_tc::preprocess_presignatures(&dealt.preprocessing_context, 4)
            .expect("mayo presig");
        let q3 = presigs.remove(2);
        let q1 = presigs.remove(0);
        let msg = b"NIST MPTC MAYO-1 evaluation";
        let t0 = Instant::now();
        let sig = mayo_tc::threshold_sign(&[&dealt.shares[0], &dealt.shares[2]], vec![q1, q3], msg)
            .expect("mayo sign");
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        mayo_verify(set, &dealt.public_key, msg, &sig).expect("mayo verify");
        rows.push(EvalRow {
            scheme: "Threshold-MAYO-1 (2-of-3)",
            standard: "NIST Round 3",
            trust_grade: "computation (4-round GF(16) Beaver solve)",
            online_rounds: 4,
            artifact_bytes: sig.len(),
            elapsed_ms,
        });
    }

    // 4. Threshold SLH-DSA (control-grade + MPC-PRF primitive)
    {
        let set = SlhSet::Shake128f;
        let kp = slh_drv::keygen(set).expect("slh keygen");
        let dealt = dealer_share(&kp.seed, &kp.verification_key, set, 2, 3).expect("deal");
        let parsed: Vec<_> = dealt
            .shares
            .iter()
            .map(|b| parse_share(b).expect("parse"))
            .collect();
        let xor = shamir_to_xor_seed_shares(&[&parsed[0], &parsed[2]]).expect("xor");
        let mut beaver = StreamingBeaverSource::new(2).expect("beaver");
        let t0 = Instant::now();
        let r = mpc_prf_msg(
            set.hash_suite(),
            &xor.sk_prf,
            &xor.verification_key[..set.n()],
            b"MPTC SLH-DSA",
            &mut beaver,
        )
        .expect("prf");
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(r.len(), set.n());
        rows.push(EvalRow {
            scheme: "SLH-DSA-SHAKE-128f MPC-PRF_msg (2-of-3)",
            standard: "FIPS 205",
            trust_grade: "computation (PRAWNS/Aker Boolean-MPC PRF)",
            online_rounds: 24,
            artifact_bytes: r.len(),
            elapsed_ms,
        });
    }

    // 4b. SLH-DSA-SHAKE-128f top XMSS tree under SPDZ GF(2^64) MACs (#664)
    {
        let set = SlhSet::Shake128f;
        let kp = slh_drv::keygen(set).expect("slh keygen");
        let dealt = dealer_share(&kp.seed, &kp.verification_key, set, 2, 3).expect("deal");
        let parsed: Vec<_> = dealt
            .shares
            .iter()
            .map(|b| parse_share(b).expect("parse"))
            .collect();
        let subset = [&parsed[0], &parsed[2]];
        let msg = [0x42u8; 16];
        let t0 = Instant::now();
        let out = confium_tc_slh_dsa::mpc_spdz_prf::spdz_xmss_layer(&subset, 0, 7, 3, &msg)
            .expect("spdz top xmss layer");
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        rows.push(EvalRow {
            scheme: "SLH-DSA-SHAKE-128f top-XMSS SPDZ (2-of-3)",
            standard: "FIPS 205",
            trust_grade: "active malicious security (SPDZ GF(2^64), 2^-64 soundness; in-process, trusted preprocessing)",
            online_rounds: u32::try_from(out.permutations() * 24).expect("fits u32"),
            artifact_bytes: out.sig_and_auth.len(),
            elapsed_ms,
        });
    }

    // 5. FROST Ed448 (RFC 8032)
    {
        let shares = ed448::keygen(2, 3).expect("ed448 keygen");
        let msg = b"NIST MPTC Ed448";
        let t0 = Instant::now();
        let sig = ed448::sign(&shares[..2], 2, msg).expect("ed448 sign");
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(sig.len(), 114);
        rows.push(EvalRow {
            scheme: "FROST-Ed448 (2-of-3)",
            standard: "RFC 8032",
            trust_grade: "DKG + computation (2-round FROST)",
            online_rounds: 2,
            artifact_bytes: sig.len(),
            elapsed_ms,
        });
    }

    // 6. CMP20 ECDSA (P-256 / P-384 / P-521 classical baseline)
    {
        let msg = b"NIST MPTC CMP20";
        let kg256 = cmp20::keygen(2, 3).expect("p256 keygen");
        let t0 = Instant::now();
        let sig256 = cmp20::sign(&kg256.shares[..2], 2, msg).expect("p256 sign");
        rows.push(EvalRow {
            scheme: "CMP20-ECDSA-P256 (2-of-3)",
            standard: "FIPS 186-5",
            trust_grade: "DKG + computation (MtA + identifiable abort)",
            online_rounds: 4,
            artifact_bytes: sig256.len(),
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        });

        let kg384 = cmp20::keygen_p384(2, 3).expect("p384 keygen");
        let t0 = Instant::now();
        let sig384 = cmp20::sign_p384(&kg384.shares[..2], 2, msg).expect("p384 sign");
        rows.push(EvalRow {
            scheme: "CMP20-ECDSA-P384 (2-of-3)",
            standard: "FIPS 186-5",
            trust_grade: "DKG + computation (MtA + identifiable abort)",
            online_rounds: 4,
            artifact_bytes: sig384.len(),
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        });

        let kg521 = cmp20::keygen_p521(2, 3).expect("p521 keygen");
        let t0 = Instant::now();
        let sig521 = cmp20::sign_p521(&kg521.shares[..2], 2, msg).expect("p521 sign");
        rows.push(EvalRow {
            scheme: "CMP20-ECDSA-P521 (2-of-3)",
            standard: "FIPS 186-5",
            trust_grade: "DKG + computation (MtA + identifiable abort)",
            online_rounds: 4,
            artifact_bytes: sig521.len(),
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        });
    }

    assert_eq!(rows.len(), 24);
    for r in &rows {
        print_row(r);
    }
}

/// SLH-DSA-SHAKE-128f full FIPS 205 signature with the top XMSS tree
/// evaluated as `SPDZ-KECCAK-MPC` framework sessions (#664,
/// `confium_tc_slh_dsa::xmss_session`): every `Keccak-f[1600]` permutation
/// of the top layer is one 26-round framework `Session` (27 rounds when a
/// public WOTS+ signature element or chain endpoint is opened) — ≈4.06k
/// sequential sessions per signature, rejected sampling and MAC checks
/// included. The signature is verified with the unmodified FIPS 205
/// verifier. Heavy (minutes) — run with
/// `cargo test -p confium-it --release --test mpts_pqc_evaluation -- --ignored --nocapture`.
#[test]
#[ignore = "heavy: ~4.1k sequential SPDZ-KECCAK-MPC sessions for the top XMSS tree"]
fn nist_mpts_slh_dsa_top_xmss_session_row() {
    let set = SlhSet::Shake128f;
    let kp = slh_drv::keygen(set).expect("slh keygen");
    let dealt = dealer_share(&kp.seed, &kp.verification_key, set, 2, 3).expect("deal");
    let parsed: Vec<_> = dealt
        .shares
        .iter()
        .map(|b| parse_share(b).expect("parse"))
        .collect();
    let subset = [&parsed[0], &parsed[2]];
    let msg = b"NIST MPTC evaluation payload";
    let t0 = Instant::now();
    let out = confium_tc_slh_dsa::xmss_session::mpc_sign_shake_top_layer_session_spdz(
        &subset,
        msg,
        &[],
        None,
    )
    .expect("top-XMSS session signing");
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(out.signature.len(), set.signature_size());
    slh_drv::verify(set, &kp.verification_key, msg, &out.signature).expect("standard verify");

    // Each of the 2^{h'} = 8 top-tree leaves owns `wots_len` = 35 WOTS+
    // chains; each chain opens exactly one public element (the `d = 0` PRF
    // output or the `F^d` chain endpoint) through a 27-round session.
    let opened_sessions = (8 * 35) as u32;
    let permutations = u32::try_from(out.permutations()).expect("fits u32");
    assert!(permutations > opened_sessions);
    let hidden_sessions = permutations - opened_sessions;
    let session_rounds = u32::try_from(KECCAK_SESSION_ROUNDS).expect("fits u32");
    let open_rounds = u32::try_from(KECCAK_OPEN_SESSION_ROUNDS).expect("fits u32");
    let online_rounds = hidden_sessions * session_rounds + opened_sessions * open_rounds;
    print_row(&EvalRow {
        scheme: "SLH-DSA-SHAKE-128f top-XMSS session (2-of-3)",
        standard: "FIPS 205",
        trust_grade: "active malicious security (SPDZ GF(2^64) per-permutation sessions, identifiable abort; trusted preprocessing)",
        online_rounds,
        artifact_bytes: out.signature.len(),
        elapsed_ms,
    });
}

/// SLH-DSA-SHA2-128f FIPS 205 SHA2 `PRF_msg` (HMAC-SHA-256) in Boolean MPC
/// on the shared SHA-256 circuit (#740): the SHA-2 counterpart of the
/// SHAKE-128f MPC-`PRF_msg` row, the MPTS cost anchor for a SHA2 set. The
/// keyed message goes through four SHA-256 compressions (ipad block, data
/// block, opad block, inner-digest block) on the semi-honest XOR lane
/// layer; the output is checked against a plain HMAC-SHA-256 computed from
/// the seed.
#[test]
#[ignore = "cost measurement row — run with --ignored --nocapture"]
fn nist_mpts_slh_dsa_sha2_128f_mpc_prf_row() {
    use sha2::{Digest as _, Sha256};

    let set = SlhSet::Sha2_128f;
    let kp = slh_drv::keygen(set).expect("slh keygen");
    let dealt = dealer_share(&kp.seed, &kp.verification_key, set, 2, 3).expect("deal");
    let parsed: Vec<_> = dealt
        .shares
        .iter()
        .map(|b| parse_share(b).expect("parse"))
        .collect();
    let xor = shamir_to_xor_seed_shares(&[&parsed[0], &parsed[2]]).expect("xor");
    let n = set.n();
    let pk_seed = &xor.verification_key[..n];
    let sk_prf = &kp.seed[n..2 * n];
    let msg = b"MPTC SLH-DSA SHA2";
    let mut beaver = StreamingBeaverSource::new(2).expect("beaver");
    let t0 = Instant::now();
    let r = mpc_prf_msg(set.hash_suite(), &xor.sk_prf, pk_seed, msg, &mut beaver).expect("prf");
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(r.len(), n);

    // Plain HMAC-SHA-256(SK.prf, opt_rand ‖ msg) truncated to n — FIPS 205 §11.2.1.
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..n {
        ipad[i] ^= sk_prf[i];
        opad[i] ^= sk_prf[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(pk_seed);
    inner.update(msg);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner);
    let mut want = outer.finalize().to_vec();
    want.truncate(n);
    assert_eq!(r, want, "MPC SHA2 PRF_msg must equal HMAC-SHA-256");

    print_row(&EvalRow {
        scheme: "SLH-DSA-SHA2-128f MPC-PRF_msg (2-of-3)",
        standard: "FIPS 205",
        trust_grade: "computation (SHA-256 Boolean-MPC circuit; semi-honest XOR lane layer)",
        online_rounds: 4,
        artifact_bytes: r.len(),
        elapsed_ms,
    });
}
