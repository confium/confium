//! End-to-end dealer-less DKG ceremonies over real pairwise `hybrid://`
//! (Noise_XX + ML-KEM-768) TCP channels (issue #483):
//!
//! 1. 3-party 2-of-3 **ML-KEM-768** Module-LWE Feldman VSS DKG over
//!    pairwise `hybrid://` links -> standard `ml-kem` encapsulation ->
//!    computation-grade `mpc_fo_decapsulate` across all three 2-of-3 subsets
//!    (valid ciphertext matches encapsulator bit-for-bit; 1-bit-flipped
//!    ciphertext produces identical implicit rejection across subsets).
//! 2. 3-party **Byzantine ML-KEM dealer** transmitting a corrupted share
//!    over `hybrid://` -> honest peer detects and aborts identifying the
//!    accused party.
//! 3. 3-party 2-of-3 **SLH-DSA** (`Shake128f`) joint-entropy DKG over
//!    pairwise `hybrid://` links -> threshold signing across all subsets ->
//!    standard FIPS 205 verification.

use confium_net_noise::keys::NoiseIdentity;
use confium_tc_ml_kem::ParameterSet as MlKemParams;
use confium_tc_ml_kem::dkg_dealerless::{
    ComplaintReason, DealerlessDkgParty, DkgComplaint, DkgDealOutcome, DkgFinalizeOutcome,
    Round1Commitment, Round2RhoReveal, Round3Broadcast, Round3Share,
};
use confium_tc_ml_kem::kem::{encapsulate, encapsulation_key_from_seed, keygen};
use confium_tc_ml_kem::mpc_fo_decaps::{MpcFoKeyShare, mpc_fo_decapsulate};
use confium_tc_slh_dsa::ParameterSet as SlhParams;
use confium_tc_slh_dsa::dkg_dealerless::{
    SlhDealerlessDkgParty, SlhDkgFinalizeOutcome, SlhRound1Commitment, SlhRound2Share,
    seal_joint_shares_into_blobs,
};

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn free_port() -> u16 {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe bind");
    probe.local_addr().expect("probe addr").port()
}

/// Deliver one confidential wire payload from sender to receiver over a real
/// authenticated, PQ-confidential `hybrid://` TCP session.
fn deliver_over_hybrid(payload: &[u8]) -> Vec<u8> {
    let port = free_port();
    let srv_noise = NoiseIdentity::generate();
    let cli_noise = NoiseIdentity::generate();
    let kp = keygen(MlKemParams::MlKem768).expect("hybrid kem keygen");
    let pkek = encapsulation_key_from_seed(MlKemParams::MlKem768, &kp.decapsulation_seed)
        .expect("hybrid ek");

    let srv_url = format!(
        "hybrid://127.0.0.1:{port}?key={}&pqseed={}",
        srv_noise.to_hex(),
        to_hex(&kp.decapsulation_seed),
    );
    let cli_url = format!(
        "hybrid://127.0.0.1:{port}?key={}&pkek={}&pinned={}",
        cli_noise.to_hex(),
        to_hex(&pkek),
        to_hex(&srv_noise.fingerprint()),
    );

    let mut listener = confium_net::listen(&srv_url).expect("hybrid listen");

    let expected_len = payload.len();
    let receiver = std::thread::spawn(move || {
        let mut conn = listener.accept().expect("hybrid accept");
        let mut buf = vec![0u8; expected_len + 128];
        let n = conn.recv(&mut buf).expect("hybrid recv");
        buf.truncate(n);
        buf
    });

    let mut sender = confium_net::connect(&cli_url).expect("hybrid connect");
    sender.send(payload).expect("hybrid send");
    receiver.join().expect("receiver thread")
}

#[test]
fn ml_kem_768_dealerless_dkg_and_mpc_fo_decaps_over_hybrid() {
    let params = MlKemParams::MlKem768;
    let threshold = 2usize;
    let n = 3usize;

    let mut parties: Vec<DealerlessDkgParty> = (1..=n)
        .map(|i| DealerlessDkgParty::new(params, i as u16, threshold, n).expect("party"))
        .collect();

    // Round 1 + 2: unbiased joint rho coin-flip.
    let r1: Vec<Round1Commitment> = parties
        .iter()
        .map(DealerlessDkgParty::round1_commit)
        .collect();
    let r2: Vec<Round2RhoReveal> = parties
        .iter_mut()
        .map(|p| p.round2_reveal_rho(&r1).expect("r2"))
        .collect();

    // Round 3: deal shares and transmit EVERY cross-party share over a real hybrid:// channel.
    let mut broadcasts: Vec<Round3Broadcast> = Vec::with_capacity(n);
    let mut received: Vec<Vec<Round3Share>> = (0..n).map(|_| Vec::with_capacity(n)).collect();
    for p in &mut parties {
        let DkgDealOutcome::Dealt { broadcast, shares } = p.round3_deal(&r2).expect("r3") else {
            panic!("honest round 3 aborted");
        };
        broadcasts.push(broadcast);
        for sh in shares {
            let dest = usize::from(sh.to) - 1;
            let delivered = if sh.from == sh.to {
                sh
            } else {
                let wire = deliver_over_hybrid(&sh.to_bytes());
                Round3Share::from_bytes(&wire).expect("decode hybrid share")
            };
            received[dest].push(delivered);
        }
    }

    // Round 4: Module-LWE Feldman verification + aggregation into MpcFoKeyShares.
    let mut key_shares: Vec<MpcFoKeyShare> = Vec::with_capacity(n);
    for (idx, p) in parties.iter().enumerate() {
        let DkgFinalizeOutcome::Complete(share) = p
            .round4_verify_and_finalize(&broadcasts, &received[idx])
            .expect("r4")
        else {
            panic!("honest round 4 aborted");
        };
        key_shares.push(share);
    }

    let ek = &key_shares[0].encapsulation_key;
    assert_eq!(ek.len(), params.encapsulation_key_size());
    for sh in &key_shares {
        assert_eq!(&sh.encapsulation_key, ek);
    }

    // Unmodified FIPS 203 `ml-kem` encapsulates to the dealer-less encapsulation key.
    let (ct, expected_ss) = encapsulate(params, ek).expect("ml-kem encapsulate");
    let mut tampered = ct.clone();
    tampered[42] ^= 0x80;

    // Every 2-of-3 subset decapsulates via full computation-grade MPC-over-FO.
    let mut rej_secrets = Vec::new();
    for subset in [[0usize, 1], [1, 2], [0, 2]] {
        let chosen = [&key_shares[subset[0]], &key_shares[subset[1]]];
        let got = mpc_fo_decapsulate(&chosen, &ct).expect("mpc_fo_decapsulate valid");
        assert_eq!(got.as_slice(), expected_ss.as_slice(), "subset {subset:?}");

        let rej = mpc_fo_decapsulate(&chosen, &tampered).expect("mpc_fo_decapsulate tampered");
        assert_ne!(rej.as_slice(), expected_ss.as_slice());
        rej_secrets.push(rej);
    }
    assert_eq!(rej_secrets[0], rej_secrets[1]);
    assert_eq!(rej_secrets[1], rej_secrets[2]);
}

#[test]
fn byzantine_peer_over_hybrid_aborts_with_identification() {
    let params = MlKemParams::MlKem768;
    let mut parties: Vec<DealerlessDkgParty> = (1..=3)
        .map(|i| DealerlessDkgParty::new(params, i, 2, 3).expect("party"))
        .collect();
    let r1: Vec<_> = parties
        .iter()
        .map(DealerlessDkgParty::round1_commit)
        .collect();
    let r2: Vec<_> = parties
        .iter_mut()
        .map(|p| p.round2_reveal_rho(&r1).expect("r2"))
        .collect();

    let mut broadcasts = Vec::new();
    let mut incoming_for_p1 = Vec::new();
    for p in &mut parties {
        let DkgDealOutcome::Dealt { broadcast, shares } = p.round3_deal(&r2).expect("r3") else {
            panic!("round 3 failed");
        };
        broadcasts.push(broadcast);
        let mut sh = shares[0].clone();
        if sh.from == 3 {
            // Byzantine party 3 corrupts its share before shipping it over hybrid://.
            sh.s_share[0][0] = (sh.s_share[0][0] + 1) % 3329;
        }
        let wire = deliver_over_hybrid(&sh.to_bytes());
        incoming_for_p1.push(Round3Share::from_bytes(&wire).expect("decode"));
    }

    let DkgFinalizeOutcome::Aborted(complaints) = parties[0]
        .round4_verify_and_finalize(&broadcasts, &incoming_for_p1)
        .expect("r4")
    else {
        panic!("expected abort on Byzantine hybrid share");
    };
    assert_eq!(
        complaints,
        vec![DkgComplaint {
            accuser: 1,
            accused: 3,
            reason: ComplaintReason::ShareDigestMismatch,
        }]
    );
}

#[test]
fn slh_dsa_joint_entropy_dkg_and_threshold_sign_over_hybrid() {
    let params = SlhParams::Shake128f;
    let mut parties: Vec<SlhDealerlessDkgParty> = (1..=3)
        .map(|i| SlhDealerlessDkgParty::new(params, i, 2, 3).expect("party"))
        .collect();
    let r1: Vec<SlhRound1Commitment> = parties
        .iter()
        .map(SlhDealerlessDkgParty::round1_commit)
        .collect();

    let mut broadcasts = Vec::new();
    let mut received: Vec<Vec<SlhRound2Share>> = (0..3).map(|_| Vec::with_capacity(3)).collect();
    for p in &mut parties {
        let (b, shares) = p.round2_deal(&r1).expect("r2");
        broadcasts.push(b);
        for sh in shares {
            let dest = usize::from(sh.to) - 1;
            let delivered = if sh.from == sh.to {
                sh
            } else {
                let wire = deliver_over_hybrid(&sh.to_bytes());
                SlhRound2Share::from_bytes(&wire).expect("decode hybrid slh share")
            };
            received[dest].push(delivered);
        }
    }

    let mut joint = Vec::with_capacity(3);
    for (idx, p) in parties.iter().enumerate() {
        let SlhDkgFinalizeOutcome::Complete(js) = p
            .round3_verify_and_aggregate(&broadcasts, &received[idx])
            .expect("r3")
        else {
            panic!("honest SLH DKG aborted");
        };
        joint.push(js);
    }

    let sealed = seal_joint_shares_into_blobs(&joint).expect("seal");
    let msg = b"threshold slh-dsa from hybrid:// dealerless dkg";
    for subset in [[0usize, 1], [1, 2], [0, 2]] {
        let blobs: Vec<Vec<u8>> = subset.iter().map(|&i| sealed.shares[i].clone()).collect();
        let sig =
            confium_tc_slh_dsa::inprocess::threshold_sign(&blobs, 2, msg).expect("threshold sign");
        confium_tc_slh_dsa::inprocess::verify(params, &sealed.verification_key, msg, &sig)
            .expect("FIPS 205 verify");
    }
}
