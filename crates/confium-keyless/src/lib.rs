//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::keyless` (feature `keyless`); this crate's API is not a
//! stable surface.
//!
//! Single-entry-point crate for the Confium **Keyless** product.
//!
//! OIDC-based keyless threshold signing for short-lived certificates.
//!
//! # Example
//!
//! ```toml
//! confium-keyless = { version = "0.3" }
//! ```
//!
//! # Signing quorum selection
//!
//! The signing quorum is chosen through the feature flags, mirroring
//! the [`threshold`] facade's scheme list:
//!
//! - `threshold` (default) — the classical threshold schemes (CMP20,
//!   FROST over P-256/Ed25519/Ed448, …).
//! - `ml-dsa` — a post-quantum signing quorum: threshold ML-DSA-65 and
//!   ML-DSA-87 (FIPS 204) via `threshold::frost_ml_dsa_65` /
//!   `threshold::frost_ml_dsa_87`. Research-grade: opt-in and excluded
//!   from `full` (same policy as the threshold facade's research
//!   features).
//!
//! The two compose: the OIDC layer ([`oidc`]) stays classical JOSE
//! (see confium-oidc's PQC roadmap note), while the *signing key* the
//! quorum controls becomes post-quantum.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "oidc")]
/// OIDC JWT verification + claim validation.
pub use confium_oidc as oidc;

#[cfg(feature = "threshold")]
/// Threshold signing surface used to issue short-lived certs.
pub use confium_threshold as threshold;

#[cfg(feature = "verify")]
/// Composite signature verification for keyless artifacts.
pub use confium_composite as composite;

#[cfg(feature = "ml-dsa")]
/// Raw ML-DSA (FIPS 204) key types used to seed the threshold quorum.
pub use ml_dsa;

#[cfg(all(test, feature = "ml-dsa"))]
mod ml_dsa_tests {
    use crate::ml_dsa::{
        EncodedSignature, EncodedVerifyingKey, MlDsa65, MlDsa87, Signature, SigningKey,
        VerifyingKey,
    };
    use crate::threshold::frost_ml_dsa_65::inprocess as inprocess65;
    use crate::threshold::frost_ml_dsa_87::inprocess as inprocess87;

    fn expanded<P: crate::ml_dsa::MlDsaParams>(seed: u8) -> Vec<u8> {
        let ssk = SigningKey::<P>::from_seed(&[seed; 32].into());
        #[allow(deprecated)]
        ssk.expanded_key().to_expanded().to_vec()
    }

    #[test]
    fn threshold_ml_dsa_65_quorum_round_trip() {
        let msg = b"keyless ci signing: ml-dsa-65 quorum";
        let out = inprocess65::dealer_keygen::<MlDsa65>(&expanded::<MlDsa65>(7), 2, 3)
            .expect("dealer ceremony through the keyless facade");
        let sig_bytes = inprocess65::threshold_sign::<MlDsa65>(&out.shares[..2], 2, msg)
            .expect("2-of-3 quorum signs");

        let pk: EncodedVerifyingKey<MlDsa65> = out.public_key.as_slice().try_into().unwrap();
        let vk = VerifyingKey::<MlDsa65>::decode(&pk);
        let enc: EncodedSignature<MlDsa65> = sig_bytes.as_slice().try_into().unwrap();
        let sig = Signature::<MlDsa65>::decode(&enc).unwrap();
        assert!(vk.verify_with_context(msg, &[], &sig), "aggregate verifies");
        // Tampered message rejected.
        assert!(!vk.verify_with_context(b"tampered", &[], &sig));
    }

    #[test]
    fn threshold_ml_dsa_87_quorum_round_trip() {
        let msg = b"keyless ci signing: ml-dsa-87 quorum";
        let out = inprocess87::dealer_keygen::<MlDsa87>(&expanded::<MlDsa87>(11), 3, 5)
            .expect("dealer ceremony through the keyless facade");
        let sig_bytes = inprocess87::threshold_sign::<MlDsa87>(&out.shares[..3], 3, msg)
            .expect("3-of-5 quorum signs");

        let pk: EncodedVerifyingKey<MlDsa87> = out.public_key.as_slice().try_into().unwrap();
        let vk = VerifyingKey::<MlDsa87>::decode(&pk);
        let enc: EncodedSignature<MlDsa87> = sig_bytes.as_slice().try_into().unwrap();
        let sig = Signature::<MlDsa87>::decode(&enc).unwrap();
        assert!(vk.verify_with_context(msg, &[], &sig), "aggregate verifies");
        // Below-threshold subsets are refused before any signing.
        assert!(
            inprocess87::threshold_sign::<MlDsa87>(&out.shares[..2], 3, msg).is_err(),
            "2 shares must not satisfy a 3-of-5 quorum"
        );
    }

    #[test]
    fn scheme_names_are_registered_through_the_facade() {
        assert_eq!(
            crate::threshold::frost_ml_dsa_65::SCHEME_NAME,
            "Threshold-ML-DSA-65"
        );
        assert_eq!(
            crate::threshold::frost_ml_dsa_87::SCHEME_NAME,
            "Threshold-ML-DSA-87"
        );
    }
}
