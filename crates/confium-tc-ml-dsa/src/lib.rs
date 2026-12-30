//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::tc_ml_dsa` (feature `research`); this crate's API is not a
//! stable surface.
//!
//! Threshold ML-DSA (FIPS 204) for Confium — research crate.
//!
//! A parameterised implementation of dealer-based sharing and T-of-N
//! aggregation for ML-DSA-44, ML-DSA-65, and ML-DSA-87, registered with
//! the [`confium_tc`] link-time scheme registry under six names:
//!
//! | Name | Kind | Produces |
//! |------|------|----------|
//! | `Threshold-ML-DSA-44` | `Signature` | standard ML-DSA-44 signature (2420 B) |
//! | `Threshold-ML-DSA-44-DEALER` | `Dkg` | per-party share + public key |
//! | `Threshold-ML-DSA-65` | `Signature` | standard ML-DSA-65 signature (3309 B) |
//! | `Threshold-ML-DSA-65-DEALER` | `Dkg` | per-party share + public key |
//! | `Threshold-ML-DSA-87` | `Signature` | standard ML-DSA-87 signature (4627 B) |
//! | `Threshold-ML-DSA-87-DEALER` | `Dkg` | per-party share + public key |
//!
//! ML-DSA-87 is the mandatory RNP release-key parameter set
//! (RFC 9980 ML-DSA-87+Ed448); see [`scheme::SchemeSet`] for the
//! per-set names and [`crate::SECURITY`] for the status of this code.
//!
//! # Layout
//!
//! - [`params`] — FIPS 204 parameters derived from the `ml-dsa` crate's
//!   `MlDsaParams` types (no copied parameter tables).
//! - [`poly`], [`sampling`], [`encode`] — the lattice arithmetic,
//!   sampling, and FIPS 204 encodings the `ml-dsa` crate does not
//!   expose publicly.
//! - [`dealer`] — coefficient-wise Shamir sharing of an existing
//!   expanded key with per-party commitments; the aggregate public key
//!   is unchanged.
//! - [`sign`] — the five-round masked aggregation protocol.
//! - [`dkg`] — the dealer ceremony session for the framework registry.
//! - [`scheme`] — the six `TcScheme` registrations.
//! - [`inprocess`] — [`dealer_keygen`](inprocess::dealer_keygen) and
//!   [`threshold_sign`](inprocess::threshold_sign) convenience drivers.
//! - [`lagrange`] — Lagrange interpolation and Shamir helpers over Z_q.
//! - [`mpc`] — full-MPC signing: secret-shared masks, `Decompose`, hint and
//!   rejection predicates evaluated under Boolean MPC (`#628` research
//!   prototype; `mpc::sign_authenticated` adds SPDZ `GF(2^64)` Boolean MACs
//!   and SPDZ `Z_q` arithmetic MACs with authenticated daBits).
//! - [`mpc::network`] — the networked full-MPC scheme (`Full-MPC-ML-DSA-44/65/87`
//!   registry sessions, one per signing attempt, over the framework round
//!   engine; `mpc::network::sign_networked` drives the rejection loop).
//!
//! # Example
//!
//! ```no_run
//! use confium_tc_ml_dsa::inprocess;
//! use ml_dsa::{MlDsa87, SigningKey};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let ssk = SigningKey::<MlDsa87>::from_seed(&[7u8; 32].into());
//! #[allow(deprecated)]
//! let expanded = ssk.expanded_key().to_expanded().to_vec();
//!
//! // Dealer: 3-of-5 sharing of the existing key.
//! let output = inprocess::dealer_keygen::<MlDsa87>(&expanded, 3, 5)?;
//! drop(expanded); // the caller zeroizes its copy
//!
//! // T-of-N signing: any 3 shares produce a standard ML-DSA signature.
//! let signature = inprocess::threshold_sign::<MlDsa87>(
//!     &output.shares[..3],
//!     3,
//!     b"release artifact",
//! )?;
//! assert_eq!(signature.len(), 4627);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod dealer;
pub mod dkg;
pub mod dkg_dealerless;
pub mod encode;
pub mod error;
pub mod hash;
pub mod inprocess;
pub mod lagrange;
pub mod mpc;
pub mod params;
pub mod poly;
pub mod refresh;
pub mod sampling;
pub mod scheme;
pub mod sign;
pub mod talus;

pub use crate::dealer::{DealerOutput, PartyShare, SHARE_MAGIC, SHARE_VERSION};
pub use crate::error::{Error, ML_DSA_ERROR_BASE, Result};
pub use crate::params::Params;
pub use crate::scheme::{
    SchemeSet, ThresholdMlDsa44, ThresholdMlDsa44Dealer, ThresholdMlDsa65, ThresholdMlDsa65Dealer,
    ThresholdMlDsa87, ThresholdMlDsa87Dealer,
};

/// Research status, trust assumptions, and leakage analysis for this
/// crate. Mirrors `SECURITY.md` in the repository.
#[doc = include_str!("../SECURITY.md")]
#[allow(non_snake_case)]
pub struct SECURITY;

/// Number of framework rounds in the signing ceremony (commit, reveal
/// seeds, masked w, masked responses, aggregate). Callers sizing their
/// own drivers need at least this many rounds; the framework's
/// in-process driver allows eight.
pub const SIGN_PROTOCOL_ROUNDS: u8 = crate::sign::SIGN_ROUNDS;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_round_count_is_within_the_driver_budget() {
        // confium-tc's in-process driver allows 8 rounds; the ceremony
        // needs 5. Const-evaluated so the bound is checked at compile
        // time (clippy rejects a constant-valued runtime assert).
        const _: () = assert!(SIGN_PROTOCOL_ROUNDS <= 8);
    }
}
