//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::tc_frost_ml_dsa_87` (feature `research`); this crate's API is not a
//! stable surface.
//!
//! Threshold ML-DSA-87 (FIPS 204) — research scheme.
//!
//! ML-DSA-87 is the **RNP release-key parameter set** (ML-DSA-87+Ed448,
//! RFC 9980; issue confium/confium#364) and NIST security category 5.
//! This crate is the issue-named research crate for that parameter
//! set: a thin re-export of the parameterised implementation in
//! [`confium_tc_ml_dsa`] — the actual sharing and aggregation protocol,
//! its lattice arithmetic, and the link-time scheme registration
//! (`Threshold-ML-DSA-87` / `Threshold-ML-DSA-87-DEALER`) all live in
//! the core crate, which is compiled once and instantiated for 44/65/87.
//!
//! # Research status
//!
//! No production claims; see [`confium_tc_ml_dsa::SECURITY`]
//! for the trust model, the aggregate-leakage analysis, and the
//! differences from the published threshold-lattice literature. Do not
//! use this crate to sign RNP releases.
//!
//! # Example
//!
//! ```no_run
//! use confium_tc_frost_ml_dsa_87::inprocess;
//! use ml_dsa::{MlDsa87, SigningKey};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let ssk = SigningKey::<MlDsa87>::from_seed(&[7u8; 32].into());
//! #[allow(deprecated)]
//! let expanded = ssk.expanded_key().to_expanded().to_vec();
//!
//! let output = inprocess::dealer_keygen::<MlDsa87>(&expanded, 3, 5)?;
//! let signature = inprocess::threshold_sign::<MlDsa87>(
//!     &output.shares[..3],
//!     3,
//!     b"release artifact",
//! )?;
//! assert_eq!(signature.len(), confium_tc_frost_ml_dsa_87::signature_size());
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub use confium_tc_ml_dsa::{
    DealerOutput, Error, ML_DSA_ERROR_BASE, Params, PartyShare, Result, SECURITY,
    SIGN_PROTOCOL_ROUNDS, SchemeSet, ThresholdMlDsa87, ThresholdMlDsa87Dealer, dealer, dkg, encode,
    inprocess, lagrange, params, poly, sampling, scheme, sign,
};

/// The canonical name of the threshold ML-DSA-87 signing scheme.
pub const SCHEME_NAME: &str = <ml_dsa::MlDsa87 as SchemeSet>::SIGN_SCHEME;

/// The canonical name of the threshold ML-DSA-87 dealer ceremony.
pub const DEALER_SCHEME_NAME: &str = <ml_dsa::MlDsa87 as SchemeSet>::DEALER_SCHEME;

/// Derived FIPS 204 parameters for ML-DSA-87.
#[must_use]
pub fn parameters() -> Params {
    Params::of::<ml_dsa::MlDsa87>()
}

/// ML-DSA-87 public key size in bytes (derived; 2592 per FIPS 204).
#[must_use]
pub fn public_key_size() -> usize {
    parameters().public_key_bytes
}

/// ML-DSA-87 signature size in bytes (derived; 4627 per FIPS 204).
#[must_use]
pub fn signature_size() -> usize {
    parameters().signature_bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheme_names_match_the_registry() {
        assert_eq!(SCHEME_NAME, "Threshold-ML-DSA-87");
        assert_eq!(DEALER_SCHEME_NAME, "Threshold-ML-DSA-87-DEALER");
    }

    #[test]
    fn sizes_match_fips_204() {
        assert_eq!(public_key_size(), 2592);
        assert_eq!(signature_size(), 4627);
        assert_eq!(parameters().eta, 2, "ML-DSA-87 uses eta = 2 (not 3)");
    }

    #[test]
    fn registered_schemes_are_discoverable() {
        // Linking the facade must bring in the core crate's link-time
        // registrations.
        let found = confium_tc::registry::find(SCHEME_NAME);
        assert!(found.is_some(), "Threshold-ML-DSA-87 must be registered");
        assert_eq!(
            found.map(confium_tc::registry::TcScheme::name),
            Some(SCHEME_NAME)
        );
    }
}
