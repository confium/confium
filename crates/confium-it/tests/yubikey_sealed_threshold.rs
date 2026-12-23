//! Hardware-sealed threshold share: touch/PIN-gated threshold signing.
//!
//! One party's threshold share is never stored in the clear. At rest it
//! is AES-256-GCM ciphertext under a key derived from an X25519 shared
//! secret sealed to the YubiKey OpenPGP applet's on-card encryption key
//! (the two-tier protection pattern: a wrapped share on the laptop, the
//! unwrapping key inside the hardware token).
//!
//! At signing time the card must derive the shared secret (PIN-gated on
//! the device): the unsealed share is combined with another party's
//! share in a 2-of-3 threshold ML-DSA-44 ceremony, and the aggregate
//! standard FIPS 204 signature verifies under the quorum public key.
//!
//! Run with:
//!
//! ```sh
//! TEST_OPENPGP_CARD=1 TEST_OPENPGP_PIN=... \
//!   cargo test -p confium-it --features yubikey \
//!   --test yubikey_sealed_threshold -- --nocapture
//! ```

#![cfg(all(feature = "yubikey", not(target_arch = "wasm32")))]

mod yubikey_common;

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use confium_composite::{MLDSA44, mldsa44_verifier};
use confium_store_openpgp_card::{OpenpgpCardBackend, OpenpgpSlot, PcscOpenpgpCardBackend};
use confium_tc_ml_dsa::inprocess;
use hkdf::Hkdf;
use ml_dsa::{MlDsa44, SigningKey};
use sha2::Sha256;

use yubikey_common::open_verified_card;

const HKDF_SALT: &[u8] = b"confium yubikey-sealed-share salt v1";
const HKDF_INFO: &[u8] = b"confium yubikey-sealed-share v1";

type GcmNonceSize = <Aes256Gcm as aes_gcm::aead::AeadCore>::NonceSize;

fn gcm_nonce(bytes: &[u8]) -> aes_gcm::Nonce<GcmNonceSize> {
    aes_gcm::Nonce::try_from(bytes).expect("12-byte AES-GCM nonce")
}

/// A threshold share sealed to a smartcard: the X25519 ephemeral public
/// point, the AES-GCM nonce, and the ciphertext (with tag).
#[derive(Debug, Clone)]
struct SealedShare {
    ephemeral_public: [u8; 32],
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
}

/// KEK = HKDF-SHA256(shared secret); the ephemeral point is bound as
/// AEAD associated data so a blob cannot be replayed against another
/// ephemeral exchange.
fn derive_kek(shared: &[u8; 32]) -> [u8; 32] {
    let hkdf = Hkdf::<Sha256>::new(Some(HKDF_SALT), shared);
    let mut key = [0u8; 32];
    hkdf.expand(HKDF_INFO, &mut key)
        .expect("32-byte HKDF-SHA256 output fits");
    key
}

/// Seal `share` to the card's Curve25519 encryption public key.
///
/// Returns the sealed blob and the X25519 shared secret (the sealing
/// side knows it from the ephemeral key; the signer later has to ask
/// the card to derive it again).
fn seal_to_card(card_public: &[u8], share: &[u8]) -> (SealedShare, [u8; 32]) {
    let mut ephemeral_secret = [0u8; 32];
    getrandom::fill(&mut ephemeral_secret).expect("OS randomness for ephemeral key");
    let ephemeral_public =
        x25519_dalek::x25519(ephemeral_secret, x25519_dalek::X25519_BASEPOINT_BYTES);
    let shared = x25519_dalek::x25519(
        ephemeral_secret,
        card_public
            .try_into()
            .expect("card encryption public key is 32 bytes"),
    );
    let key = derive_kek(&shared);
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).expect("OS randomness for nonce");

    let cipher = Aes256Gcm::new_from_slice(&key).expect("AES-256 key");
    let ciphertext = cipher
        .encrypt(
            &gcm_nonce(&nonce),
            Payload {
                msg: share,
                aad: &ephemeral_public,
            },
        )
        .expect("share seals");

    (
        SealedShare {
            ephemeral_public,
            nonce,
            ciphertext,
        },
        shared,
    )
}

/// Open a sealed share given the raw X25519 shared secret.
fn open_with_shared(shared: &[u8; 32], sealed: &SealedShare) -> Result<Vec<u8>, String> {
    let key = derive_kek(shared);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("AES-256 key: {e}"))?;
    cipher
        .decrypt(
            &gcm_nonce(&sealed.nonce),
            Payload {
                msg: &sealed.ciphertext,
                aad: &sealed.ephemeral_public,
            },
        )
        .map_err(|_| "AES-GCM authentication failed (wrong key or tampered blob)".to_string())
}

/// Unseal on the card: PIN-gated ECDH (PSO: DECIPHER) derives the shared
/// secret, then HKDF + AES-GCM open the share.
fn unseal_with_card(
    card: &PcscOpenpgpCardBackend,
    sealed: &SealedShare,
) -> Result<Vec<u8>, String> {
    let shared = card
        .decrypt(&sealed.ephemeral_public)
        .map_err(|e| format!("card ECDH failed: {e}"))?;
    let shared: [u8; 32] = shared
        .try_into()
        .map_err(|v: Vec<u8>| format!("card ECDH returned {} bytes, expected 32", v.len()))?;
    open_with_shared(&shared, sealed)
}

fn expanded_mldsa44(seed: [u8; 32]) -> Vec<u8> {
    let signing = SigningKey::<MlDsa44>::from_seed(&seed.into());
    #[allow(deprecated)]
    signing.expanded_key().to_expanded().to_vec()
}

#[test]
fn sealed_threshold_share_requires_card_to_unseal() {
    let Some(backend) = open_verified_card("yubikey_sealed_threshold") else {
        return;
    };
    let card_public = backend
        .public_key(OpenpgpSlot::Decryption)
        .expect("decryption public key");
    assert_eq!(
        card_public.len(),
        32,
        "on-card Curve25519 encryption key is 32 bytes"
    );
    println!(
        "on-card Curve25519 encryption public key: {}",
        card_public
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );

    // Dealer-split an ML-DSA-44 signing key 2-of-3.
    let expanded = expanded_mldsa44([0x51u8; 32]);
    let dealer = inprocess::dealer_keygen::<MlDsa44>(&expanded, 2, 3).expect("dealer keygen");
    let share_a = dealer.shares[0].clone();
    let share_b = dealer.shares[1].clone();

    // Party A's share at rest: ciphertext sealed to the YubiKey.
    let (sealed, sealing_shared) = seal_to_card(&card_public, &share_a);
    assert_ne!(
        sealed.ciphertext, share_a,
        "share at rest must not be plaintext"
    );
    assert_eq!(
        sealed.ciphertext.len(),
        share_a.len() + 16,
        "AES-256-GCM ciphertext carries the 16-byte tag"
    );
    println!(
        "sealed share: {} bytes ciphertext (plaintext share {} bytes)",
        sealed.ciphertext.len(),
        share_a.len()
    );

    // The sealed blob is useless to a signer: feeding the ciphertext in
    // place of the share fails closed.
    let message = b"hardware-sealed threshold share: 2-of-3 ML-DSA-44 quorum";
    assert!(
        inprocess::threshold_sign::<MlDsa44>(
            &[sealed.ciphertext.clone(), share_b.clone()],
            2,
            message
        )
        .is_err(),
        "threshold signing with the sealed ciphertext must fail closed"
    );

    // The sealing side can open what it sealed...
    assert_eq!(
        open_with_shared(&sealing_shared, &sealed).expect("sealing-side open"),
        share_a
    );

    // ...but a wrong KEK (a different card / different ephemeral
    // exchange) fails...
    assert!(open_with_shared(&[0x99u8; 32], &sealed).is_err());

    // ...and tampering with the ciphertext is detected by the AEAD tag
    // even with the correct shared secret.
    let mut tampered = sealed.clone();
    tampered.ciphertext[0] ^= 0x01;
    assert!(open_with_shared(&sealing_shared, &tampered).is_err());

    // Unseal on the card: PIN-gated ECDH -> HKDF -> AES-GCM open.
    let unsealed = unseal_with_card(&backend, &sealed).expect("card unseals the share");
    assert_eq!(unsealed, share_a, "unsealed share matches the dealer share");

    // Threshold ceremony: the unsealed share + party B's share (party C
    // stays offline) produce a standard FIPS 204 signature.
    let signature = inprocess::threshold_sign::<MlDsa44>(&[unsealed, share_b], 2, message)
        .expect("threshold ML-DSA-44 sign");
    mldsa44_verifier(MLDSA44, &dealer.public_key, message, &signature)
        .expect("aggregate signature verifies under the quorum public key");
    println!(
        "threshold ML-DSA-44 signature ({} bytes) verified under the {}-byte quorum public key",
        signature.len(),
        dealer.public_key.len()
    );
}
