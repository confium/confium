//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::tc_frost_secp256k1` (feature `threshold`); this crate's API is not a
//! stable surface.
//!
//! FROST threshold signature over ECDSA secp256k1.
//!
//! Implements real Shamir secret sharing over the secp256k1 scalar field
//! plus real secp256k1 ECDSA signing/verification. Used by OIML CNML IA
//! quorum and Mode 2 enterprise PKI replacement for compatibility
//! with existing secp256k1 PKI.
//!
//! ## Important: threshold ECDSA caveats
//!
//! True threshold ECDSA signing (where the secret is never reconstructed)
//! requires the Multiplicative-to-Additive (MtA) protocol used by
//! `confium-tc-cmp20` and `confium-tc-gg18`. This crate provides:
//!
//! - **Real Shamir secret sharing** over secp256k1 scalars
//! - **Real Lagrange interpolation** to reconstruct the secret from T shares
//! - **Real secp256k1 ECDSA** sign/verify
//!
//! For demonstration, integration testing, and as the underlying primitives
//! for FROST-style schemes. For production threshold ECDSA signing,
//! use `confium-tc-cmp20`.
//!
//! See `TODO.roadmap/04-threshold-cryptography.md` for the FFI spec.
//!
//! # Example
//!
//! ```
//! use confium_tc_frost_secp256k1::{generate_keypair, split_secret, recover_secret};
//!
//! let kp = generate_keypair();
//! // 3-of-5 secret sharing of the keypair's secret scalar.
//! let shares = split_secret(&kp.secret_scalar, 3, 5);
//! // Any 3 shares reconstruct the original secret.
//! let subset: Vec<_> = shares.iter().take(3).collect();
//! let recovered = recover_secret(&subset)?;
//! assert_eq!(recovered, kp.secret_scalar);
//! # Ok::<(), confium_tc_frost_secp256k1::ShamirError>(())
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod keys;
pub mod refresh;
pub mod scalar;
pub mod shamir;
pub mod sign;

#[cfg(test)]
mod props;

pub use keys::*;
pub use shamir::*;
pub use sign::*;

/// Algorithm identifier for FROST-secp256k1.
pub const ALGORITHM: &str = "FROST-secp256k1";

/// Re-export for convenience.
pub use k256;

#[cfg(test)]
mod integration_tests {
    use super::*;

    #[test]
    fn full_threshold_signing_lifecycle() {
        // 1. Trusted dealer generates a keypair and splits into 5 shares, T=3.
        let keypair = keys::generate_keypair();
        let shares = shamir::split_secret(&keypair.secret_scalar, 3, 5);

        // 2. Any 3 shares can reconstruct the secret.
        let subset: Vec<&shamir::Share> = shares.iter().take(3).collect();
        let reconstructed = shamir::recover_secret(&subset).expect("recover");
        assert_eq!(reconstructed, keypair.secret_scalar);

        // 3. Sign with the keypair.
        let message = b"hello, threshold world";
        let signature = sign::sign_message(&keypair, message).expect("sign");

        // 4. Verify under the public key using standard k256::ecdsa.
        use k256::ecdsa::{Signature, signature::Verifier};
        let verifying = keypair.to_verifying_key();
        let sig = Signature::from_der(&signature.der_bytes).expect("parse sig");
        verifying.verify(message, &sig).expect("verify");
    }

    #[test]
    fn insufficient_shares_fail() {
        let keypair = keys::generate_keypair();
        let shares = shamir::split_secret(&keypair.secret_scalar, 3, 5);
        let subset: Vec<&shamir::Share> = shares.iter().take(2).collect();
        let result = shamir::recover_secret(&subset);
        // With 2 shares when 3 needed, recovery should fail (return wrong value or error).
        // Real Shamir: recovery is undefined for insufficient shares.
        // We accept either an error or a wrong (non-matching) result.
        if let Ok(r) = result {
            assert_ne!(r, keypair.secret_scalar, "should not match with <T shares")
        }
    }

    #[test]
    fn different_share_subsets_recover_same_secret() {
        let keypair = keys::generate_keypair();
        let shares = shamir::split_secret(&keypair.secret_scalar, 3, 5);

        let subset_a: Vec<&shamir::Share> = vec![&shares[0], &shares[1], &shares[2]];
        let subset_b: Vec<&shamir::Share> = vec![&shares[1], &shares[3], &shares[4]];

        let recovered_a = shamir::recover_secret(&subset_a).expect("recover A");
        let recovered_b = shamir::recover_secret(&subset_b).expect("recover B");

        assert_eq!(recovered_a, recovered_b);
        assert_eq!(recovered_a, keypair.secret_scalar);
    }
}
