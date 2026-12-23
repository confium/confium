//! Hardware-rooted hybrid PQC composite signing.
//!
//! A composite signature whose two halves come from different trust
//! domains:
//!
//! - **classical half** — computed on a physical OpenPGP card (YubiKey
//!   OpenPGP applet): Ed25519 over the artifact digest, key non-exportable,
//!   signing gated by the card user PIN;
//! - **post-quantum half** — computed by a threshold ML-DSA-44 quorum
//!   (`confium-tc-ml-dsa`, T-of-N, no single party holds a signing key
//!   or the aggregate secret).
//!
//! The two components are AND-composed with `confium-composite`'s
//! level-matched `id-MLDSA44-Ed25519` pair. Because the card signs a
//! digest (32 bytes), the composite message IS that digest: both halves
//! cover the same bytes and verify with the unmodified Ed25519 and
//! FIPS 204 verifiers.
//!
//! Run with:
//!
//! ```sh
//! TEST_OPENPGP_CARD=1 TEST_OPENPGP_PIN=... \
//!   cargo test -p confium-it --features yubikey \
//!   --test yubikey_hybrid_pqc -- --nocapture
//! ```

#![cfg(all(feature = "yubikey", not(target_arch = "wasm32")))]

mod yubikey_common;

use confium_composite::pairs::{ED25519_MLDSA44, pair_verifier, sign_composite_pair};
use confium_composite::{
    ComponentSignature, ComponentSigner, CompositeError, ED25519, MLDSA44, ed25519_verifier,
    mldsa44_verifier,
};
use confium_store_openpgp_card::{OpenpgpCardBackend, OpenpgpSlot, PcscOpenpgpCardBackend};
use confium_tc_ml_dsa::inprocess;
use ml_dsa::{MlDsa44, SigningKey};
use sha2::{Digest, Sha256};

use yubikey_common::open_verified_card;

/// Classical component signer: on-card Ed25519 through the PC/SC
/// OpenPGP-card backend.
struct CardEd25519Signer<'a> {
    backend: &'a PcscOpenpgpCardBackend,
    public_key: Vec<u8>,
}

impl ComponentSigner for CardEd25519Signer<'_> {
    fn algorithm(&self) -> &'static str {
        ED25519
    }

    fn sign_component(&self, digest: &[u8]) -> Result<ComponentSignature, CompositeError> {
        let signature = self
            .backend
            .sign(digest)
            .map_err(|e| CompositeError::Verify(format!("on-card Ed25519 sign failed: {e}")))?;
        Ok(ComponentSignature {
            algorithm: ED25519.into(),
            public_key: self.public_key.clone(),
            signature,
        })
    }
}

/// Post-quantum component signer: a threshold ML-DSA-44 quorum holding
/// exactly the T shares it needs (the remaining parties stay offline).
struct ThresholdMlDsa44Signer {
    shares: Vec<Vec<u8>>,
    threshold: u32,
    public_key: Vec<u8>,
}

impl ComponentSigner for ThresholdMlDsa44Signer {
    fn algorithm(&self) -> &'static str {
        MLDSA44
    }

    fn sign_component(&self, digest: &[u8]) -> Result<ComponentSignature, CompositeError> {
        let signature = inprocess::threshold_sign::<MlDsa44>(&self.shares, self.threshold, digest)
            .map_err(|e| CompositeError::Verify(format!("threshold ML-DSA-44 sign failed: {e}")))?;
        Ok(ComponentSignature {
            algorithm: MLDSA44.into(),
            public_key: self.public_key.clone(),
            signature,
        })
    }
}

/// Expanded FIPS 204 signing key (rho || K || tr || s1 || s2 || t0) for
/// the threshold dealer, seeded deterministically for the demo.
fn expanded_mldsa44(seed: [u8; 32]) -> Vec<u8> {
    let signing = SigningKey::<MlDsa44>::from_seed(&seed.into());
    #[allow(deprecated)]
    signing.expanded_key().to_expanded().to_vec()
}

#[test]
fn yubikey_ed25519_plus_threshold_mldsa44_composite() {
    let Some(backend) = open_verified_card("yubikey_hybrid_pqc") else {
        return;
    };
    let card_pk = backend
        .public_key(OpenpgpSlot::Signature)
        .expect("signature public key");
    assert_eq!(card_pk.len(), 32, "on-card Ed25519 public key is 32 bytes");
    println!(
        "on-card Ed25519 public key: {}",
        card_pk
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );

    // Threshold ML-DSA-44 quorum: dealer-share a seeded expanded key
    // 2-of-3; the offline third party is not needed to sign.
    let expanded = expanded_mldsa44([0x44u8; 32]);
    let dealer = inprocess::dealer_keygen::<MlDsa44>(&expanded, 2, 3).expect("dealer keygen");
    assert_eq!(dealer.shares.len(), 3);
    let quorum = ThresholdMlDsa44Signer {
        shares: dealer.shares[..2].to_vec(),
        threshold: 2,
        public_key: dealer.public_key.clone(),
    };
    println!(
        "threshold ML-DSA-44 aggregate public key: {} bytes (2-of-3, 2 parties online)",
        dealer.public_key.len()
    );

    let card = CardEd25519Signer {
        backend: &backend,
        public_key: card_pk.clone(),
    };

    // Hardware tokens sign digests: the composite message is the 32-byte
    // artifact digest, and both halves cover exactly those bytes.
    let artifact = b"OIML CNML certificate 2026: hardware-anchored hybrid PQC composite";
    let digest = Sha256::digest(artifact);
    let composite = sign_composite_pair(&card, &quorum, &digest).expect("composite sign");
    assert_eq!(composite.component_count(), 2);
    assert_eq!(composite.algorithms(), vec![ED25519, MLDSA44]);
    assert_eq!(composite.components[0].public_key, card_pk);
    assert_eq!(composite.components[1].public_key, dealer.public_key);

    // Strict level-matched pair verification: exactly Ed25519 + ML-DSA-44.
    let result = composite
        .verify(&digest, pair_verifier(&ED25519_MLDSA44))
        .expect("pair verify");
    assert!(
        result.all_verified,
        "both halves must verify: {:?}",
        result.per_component
    );
    println!("composite ({} pair) verified", ED25519_MLDSA44.id);

    // Each half also stands alone as a standard signature: the classical
    // half under Ed25519, the PQC half under the unmodified FIPS 204
    // verifier (threshold ML-DSA produces standard signatures).
    let classical = &composite.components[0];
    ed25519_verifier(
        &classical.algorithm,
        &classical.public_key,
        &digest,
        &classical.signature,
    )
    .expect("classical half verifies standalone");
    let pq = &composite.components[1];
    mldsa44_verifier(&pq.algorithm, &pq.public_key, &digest, &pq.signature)
        .expect("threshold ML-DSA-44 half verifies standalone");

    // Tampering with the artifact changes the digest and breaks both halves.
    let tampered_digest =
        Sha256::digest(b"OIML CNML certificate 2026: hardware-anchored hybrid PQC composite!");
    let tampered = composite
        .verify(&tampered_digest, pair_verifier(&ED25519_MLDSA44))
        .expect("verify tampered");
    assert!(!tampered.all_verified);
    assert!(
        tampered.per_component.iter().all(|c| !c.verified),
        "tampered digest must fail both components: {:?}",
        tampered.per_component
    );

    // Cross-pair substitution is a rejection: relabeling a component with
    // an algorithm outside the pair fails the strict pair verifier.
    let mut foreign = composite.clone();
    foreign.components[1].algorithm = "ECDSA-P256".into();
    let foreign_result = foreign
        .verify(&digest, pair_verifier(&ED25519_MLDSA44))
        .expect("verify foreign");
    assert!(!foreign_result.all_verified);
    assert!(
        foreign_result.per_component[1]
            .error
            .as_deref()
            .is_some_and(|e| e.contains("not part of pair")),
        "foreign algorithm must be rejected by the pair verifier: {:?}",
        foreign_result.per_component[1]
    );
}
