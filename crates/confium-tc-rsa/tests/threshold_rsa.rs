//! End-to-end threshold RSA: dealer ceremony, T-of-N signing, and
//! independent verification with the RustCrypto `rsa` crate.

use confium_tc::inprocess as driver;
use confium_tc::message::Message;
use confium_tc::party::{Party, PartyList};
use confium_tc::registry::SessionImpl;
use confium_tc::session::SessionParams;
use confium_tc_rsa::{Hash, PadMode, RsaKeyMaterial, SignRequest};

use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs1v15;
use rsa::pss;
use rsa::signature::Verifier;

fn material(pem: &str) -> RsaKeyMaterial {
    use rsa::traits::{PrivateKeyParts, PublicKeyParts};
    let key = rsa::PrivateKey::from_pkcs1_pem(pem).expect("fixture key");
    RsaKeyMaterial {
        n: num_bigint::BigUint::from_bytes_be(&key.n().to_be_bytes()),
        e: num_bigint::BigUint::from_bytes_be(&key.e().to_be_bytes()),
        d: num_bigint::BigUint::from_bytes_be(&key.d().to_be_bytes()),
    }
}

fn public_key(pem: &str) -> rsa::PublicKey {
    let _ = &pem;
    rsa::PrivateKey::from_pkcs1_pem(pem)
        .expect("fixture key")
        .to_public_key()
}

/// Drive the dealer ceremony for `party_count` parties.
fn run_dealer(
    material: &RsaKeyMaterial,
    scheme: &str,
    threshold: u32,
    party_count: usize,
) -> Vec<Vec<u8>> {
    let party_ids: Vec<String> = (0..party_count).map(|i| format!("p{i}")).collect();
    let mut sessions: Vec<Box<dyn SessionImpl>> = (0..party_count)
        .map(|i| {
            let roster: Vec<Party> = (0..party_count)
                .map(|j| Party::inproc(format!("p{j}")))
                .collect();
            let params = SessionParams {
                scheme: scheme.to_string(),
                parties: PartyList::from_parties(roster),
                threshold,
                this_party_idx: i,
                local_share: None,
                message: if i == 0 {
                    Some(material.to_bytes())
                } else {
                    None
                },
            };
            confium_tc::registry::find(scheme)
                .expect("scheme registered")
                .create_session(&params)
                .expect("dealer session")
        })
        .collect();

    let mut outgoing: Vec<Vec<Message>> = Vec::new();
    for sess in sessions.iter_mut() {
        let r = sess.round(&[]).expect("deal");
        outgoing.push(r.outgoing);
    }
    let mut incoming: Vec<Vec<Message>> = vec![Vec::new(); party_count];
    for (sender, outs) in outgoing.iter().enumerate() {
        for m in outs {
            for (recv, pid) in party_ids.iter().enumerate() {
                if recv != sender && m.is_for(pid) {
                    incoming[recv].push(m.clone());
                }
            }
        }
    }
    sessions
        .iter_mut()
        .enumerate()
        .map(|(i, sess)| {
            let r = sess.round(&incoming[i]).expect("assemble");
            assert!(r.complete, "dealer must complete");
            sess.result().expect("share")
        })
        .collect()
}

fn run_case(
    pem: &str,
    scheme: &str,
    threshold: u32,
    parties: u32,
    subset_start: usize,
    mode: PadMode,
    hash: Hash,
) {
    let mat = material(pem);
    let shares = run_dealer(
        &mat,
        &format!("{scheme}-Dealer"),
        threshold,
        parties as usize,
    );
    let subset: Vec<Vec<u8>> = shares[subset_start..subset_start + threshold as usize].to_vec();
    let salt = if mode == PadMode::Pss {
        vec![0x42u8; if hash == Hash::Sha512 { 64 } else { 48 }]
    } else {
        Vec::new()
    };
    let msg = b"threshold rsa integration message";
    let request = SignRequest {
        mode,
        hash,
        salt,
        message: msg.to_vec(),
    };
    let sig = driver::run_sign(scheme, &subset, threshold, &request.to_bytes())
        .expect("threshold signing");

    let pk = public_key(pem);
    match (mode, hash) {
        (PadMode::Pkcs1v15, Hash::Sha512) => {
            let vk = pkcs1v15::VerifyingKey::<rsa::sha2::Sha512>::new(pk);
            let signature = pkcs1v15::Signature::try_from(sig.as_slice()).expect("sig");
            vk.verify(msg, &signature).expect("verify");
        }
        (PadMode::Pss, Hash::Sha512) => {
            let vk = pss::VerifyingKey::<rsa::sha2::Sha512>::new(pk);
            let signature = pss::Signature::try_from(sig.as_slice()).expect("sig");
            vk.verify(msg, &signature).expect("verify");
        }
        _ => panic!("test matrix covers SHA-512 only"),
    }
    assert_eq!(
        sig.len(),
        usize::try_from(mat.n.bits().div_ceil(8)).unwrap()
    );
}

#[test]
fn rsa2048_2_of_3_pkcs1v15() {
    run_case(
        include_str!("fixtures/rsa2048.pem"),
        "Shoup-RSA2048",
        2,
        3,
        0,
        PadMode::Pkcs1v15,
        Hash::Sha512,
    );
}

#[test]
fn rsa2048_2_of_3_pss_non_prefix_subset() {
    run_case(
        include_str!("fixtures/rsa2048.pem"),
        "Shoup-RSA2048",
        2,
        3,
        1,
        PadMode::Pss,
        Hash::Sha512,
    );
}

#[test]
fn rsa3072_2_of_3_pss() {
    run_case(
        include_str!("fixtures/rsa3072.pem"),
        "Shoup-RSA3072",
        2,
        3,
        0,
        PadMode::Pss,
        Hash::Sha512,
    );
}

#[test]
fn rsa4096_3_of_5_pkcs1v15() {
    run_case(
        include_str!("fixtures/rsa4096.pem"),
        "Shoup-RSA4096",
        3,
        5,
        1,
        PadMode::Pkcs1v15,
        Hash::Sha512,
    );
}

#[test]
fn below_threshold_rejected() {
    let mat = material(include_str!("fixtures/rsa2048.pem"));
    let shares = run_dealer(&mat, "Shoup-RSA2048-Dealer", 3, 3);
    let request = SignRequest {
        mode: PadMode::Pkcs1v15,
        hash: Hash::Sha512,
        salt: Vec::new(),
        message: b"msg".to_vec(),
    };
    assert!(driver::run_sign("Shoup-RSA2048", &shares[..2], 3, &request.to_bytes()).is_err());
}

#[test]
fn tampered_partial_is_identified() {
    // Corrupt one share blob (its commitment check fails on parse).
    let mat = material(include_str!("fixtures/rsa2048.pem"));
    let mut shares = run_dealer(&mat, "Shoup-RSA2048-Dealer", 2, 3);
    let last = shares[1].len() - 1;
    shares[1][last] ^= 0x01;
    let request = SignRequest {
        mode: PadMode::Pkcs1v15,
        hash: Hash::Sha512,
        salt: Vec::new(),
        message: b"msg".to_vec(),
    };
    assert!(driver::run_sign("Shoup-RSA2048", &shares[..2], 2, &request.to_bytes()).is_err());
}
