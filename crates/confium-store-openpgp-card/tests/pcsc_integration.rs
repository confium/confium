//! Real-hardware integration test: `PcscOpenpgpCardBackend` against a
//! physical OpenPGP card over PC/SC (YubiKey OpenPGP applet, Nitrokey,
//! Gnuk).
//!
//! These tests need a card, so they are gated on the
//! `TEST_OPENPGP_CARD=1` environment variable (the `pcsc-backend`
//! feature must also be enabled). Tests that sign or decrypt also need
//! the user PIN in `TEST_OPENPGP_PIN`; without it they self-skip.
//!
//! Run with:
//!
//! ```sh
//! TEST_OPENPGP_CARD=1 TEST_OPENPGP_PIN=... \
//!   cargo test -p confium-store-openpgp-card --features pcsc-backend \
//!   --test pcsc_integration -- --nocapture
//! ```

#![cfg(feature = "pcsc-backend")]

use std::sync::Mutex;

use confium_store_openpgp_card::{
    CardError, OpenpgpCardBackend, OpenpgpSlot, PcscOpenpgpCardBackend,
};

/// PC/SC transactions from concurrent test threads against one physical
/// card reset each other; serialise the hardware tests.
static CARD: Mutex<()> = Mutex::new(());

fn hardware_enabled() -> bool {
    std::env::var("TEST_OPENPGP_CARD").is_ok_and(|v| v == "1")
}

fn user_pin() -> Option<String> {
    std::env::var("TEST_OPENPGP_PIN")
        .ok()
        .filter(|p| !p.is_empty())
}

#[test]
fn card_is_present_and_reports_openpgp_aid() {
    let _guard = CARD.lock().unwrap_or_else(|e| e.into_inner());
    if !hardware_enabled() {
        eprintln!("skipping: set TEST_OPENPGP_CARD=1 with a card attached");
        return;
    }
    let backend = match PcscOpenpgpCardBackend::open() {
        Ok(b) => b,
        Err(CardError::NotPresent(msg)) => {
            eprintln!("skipping: no OpenPGP card attached ({msg})");
            return;
        }
        Err(err) => panic!("open failed: {err:?}"),
    };
    let id = backend.card_id().expect("card_id");
    println!("card id: {}", id.0);
    assert!(
        id.0.starts_with("D276000124"),
        "OpenPGP card AID must start with D276000124, got {}",
        id.0
    );
}

#[test]
fn public_keys_are_readable_and_well_formed() {
    let _guard = CARD.lock().unwrap_or_else(|e| e.into_inner());
    if !hardware_enabled() {
        eprintln!("skipping: set TEST_OPENPGP_CARD=1 with a card attached");
        return;
    }
    let backend = match PcscOpenpgpCardBackend::open() {
        Ok(b) => b,
        Err(CardError::NotPresent(_)) => {
            eprintln!("skipping: no OpenPGP card attached");
            return;
        }
        Err(err) => panic!("open failed: {err:?}"),
    };
    for slot in [
        OpenpgpSlot::Signature,
        OpenpgpSlot::Decryption,
        OpenpgpSlot::Authentication,
    ] {
        match backend.public_key(slot) {
            Ok(pk) => {
                println!(
                    "{slot:?}: {} bytes: {}",
                    pk.len(),
                    pk.iter().map(|b| format!("{b:02x}")).collect::<String>()
                );
                assert!(!pk.is_empty(), "{slot:?} public key must be non-empty");
            }
            Err(CardError::SlotNotConfigured(_)) => {
                println!("{slot:?}: not configured (ok)");
            }
            Err(err) => panic!("public_key({slot:?}) failed: {err:?}"),
        }
    }
}

#[test]
fn sign_digest_with_on_card_ed25519_key() {
    let _guard = CARD.lock().unwrap_or_else(|e| e.into_inner());
    if !hardware_enabled() {
        eprintln!("skipping: set TEST_OPENPGP_CARD=1 with a card attached");
        return;
    }
    let Some(pin) = user_pin() else {
        eprintln!("skipping: set TEST_OPENPGP_PIN to run the signing leg");
        return;
    };
    use ed25519_dalek::Verifier;

    let backend = match PcscOpenpgpCardBackend::open() {
        Ok(b) => b,
        Err(CardError::NotPresent(_)) => {
            eprintln!("skipping: no OpenPGP card attached");
            return;
        }
        Err(err) => panic!("open failed: {err:?}"),
    };

    // Signing before verify_pin must be refused client-side.
    let digest = [0x42u8; 32];
    assert!(matches!(
        backend.sign(&digest),
        Err(CardError::VerificationRequired(_))
    ));

    backend.verify_pin(&pin).expect("user PIN verification");

    let public = backend
        .public_key(OpenpgpSlot::Signature)
        .expect("signature public key");
    let verifier = ed25519_dalek::VerifyingKey::from_bytes(
        &public
            .as_slice()
            .try_into()
            .expect("Ed25519 key is 32 bytes"),
    )
    .expect("valid Ed25519 public key");

    let signature = backend.sign(&digest).expect("on-card Ed25519 signature");
    assert_eq!(signature.len(), 64, "Ed25519 signature is 64 bytes");
    verifier
        .verify(
            &digest,
            &ed25519_dalek::Signature::from_bytes(
                &signature.as_slice().try_into().expect("64-byte signature"),
            ),
        )
        .expect("on-card signature must verify against the card public key");

    // A different digest must not verify.
    assert!(
        verifier
            .verify(
                &[0x43u8; 32],
                &ed25519_dalek::Signature::from_bytes(&signature.as_slice().try_into().unwrap())
            )
            .is_err()
    );
}

#[test]
fn ecdh_decrypt_matches_local_x25519() {
    let _guard = CARD.lock().unwrap_or_else(|e| e.into_inner());
    if !hardware_enabled() {
        eprintln!("skipping: set TEST_OPENPGP_CARD=1 with a card attached");
        return;
    }
    let Some(pin) = user_pin() else {
        eprintln!("skipping: set TEST_OPENPGP_PIN to run the decrypt leg");
        return;
    };
    let backend = match PcscOpenpgpCardBackend::open() {
        Ok(b) => b,
        Err(CardError::NotPresent(_)) => {
            eprintln!("skipping: no OpenPGP card attached");
            return;
        }
        Err(err) => panic!("open failed: {err:?}"),
    };
    backend.verify_pin(&pin).expect("user PIN verified");

    let card_public = backend
        .public_key(OpenpgpSlot::Decryption)
        .expect("decryption public key");
    let eph_secret = [0x5au8; 32];
    let eph_public = x25519_dalek::x25519(eph_secret, x25519_dalek::X25519_BASEPOINT_BYTES);
    let shared = x25519_dalek::x25519(eph_secret, card_public.as_slice().try_into().unwrap());

    // The card wants the raw 32-byte Curve25519 ephemeral point (no
    // OpenPGP 0x40 native-point prefix), per the OpenPGP card spec and
    // librnp's smartcard.decipher implementation.
    let out = backend.decrypt(&eph_public);
    match out {
        Ok(bytes) => {
            println!(
                "ecdh response {} bytes: {}",
                bytes.len(),
                bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
            );
            println!(
                "local shared: {}",
                shared
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
            assert_eq!(
                bytes.as_slice(),
                shared.as_slice(),
                "card ECDH shared secret"
            );
        }
        Err(err) => panic!("decrypt failed: {err:?}"),
    }
}
