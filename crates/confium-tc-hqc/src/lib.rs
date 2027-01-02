//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::tc_hqc` (feature `threshold`); this crate's API is not a
//! stable surface.
//!
//! Threshold HQC (FIPS 207) — dealer sharing and T-of-N **controlled**
//! decapsulation for Confium. Research crate.
//!
//! A parameterised implementation of dealer-based sharing of an HQC
//! key-generation seed and T-of-N controlled decapsulation for
//! HQC-128, HQC-192, and HQC-256, registered with the [`confium_tc`]
//! link-time scheme registry under six names:
//!
//! | Name | Kind | Produces |
//! |------|------|----------|
//! | `Threshold-HQC-128` | `Kem` | 32-byte shared secret |
//! | `Threshold-HQC-128-DEALER` | `Dkg` | per-party share + encapsulation key |
//! | `Threshold-HQC-192` | `Kem` | 32-byte shared secret |
//! | `Threshold-HQC-192-DEALER` | `Dkg` | per-party share + encapsulation key |
//! | `Threshold-HQC-256` | `Kem` | 32-byte shared secret |
//! | `Threshold-HQC-256-DEALER` | `Dkg` | per-party share + encapsulation key |
//!
//! # Control-grade only
//!
//! The dealer Shamir-splits the 32-byte key-generation seed so that no
//! coalition below the threshold can decapsulate; a combiner
//! reconstructs the seed in memory, derives the decapsulation key with
//! standard `confium-hqc` key generation, decapsulates, and zeroizes.
//! There is no MPC-over-FO layer for HQC — the combiner transiently holds
//! the reconstructed key. [`crate::SECURITY`] is the authoritative
//! statement of trust assumptions and research caveats.
//!
//! # Layout
//!
//! - [`params`] — the FIPS 207 parameter sets and their byte sizes.
//! - [`gf`], [`shamir`] — GF(2^8) arithmetic and byte-wise Shamir
//!   sharing (information-theoretic, like XOR-Lagrange schemes).
//! - [`kem`] — the standard FIPS 207 operations via `confium-hqc`:
//!   standard byte encodings in, standard byte encodings out.
//! - [`dealer`] — Shamir sharing of an existing key-generation seed with
//!   domain-separated SHAKE256 per-party commitments and the
//!   `CHQC` share-blob wire format.
//! - [`session`], [`dkg`] — the framework-registry decapsulation and
//!   dealer-ceremony sessions.
//! - [`scheme`] — the six `TcScheme` registrations.
//! - [`refresh`] — proactive share refresh preserving the key and
//!   threshold decapsulation.
//! - [`inprocess`] — [`keygen`](inprocess::keygen),
//!   [`dealer_keygen`](inprocess::dealer_keygen),
//!   [`encapsulate`](inprocess::encapsulate), and
//!   [`threshold_decapsulate`](inprocess::threshold_decapsulate)
//!   convenience drivers.
//!
//! # Example
//!
//! ```
//! use confium_tc_hqc::inprocess;
//! use confium_tc_hqc::params::ParameterSet;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let params = ParameterSet::Hqc128;
//!
//! // Standard keygen: derive the FIPS 207 keypair from a 32-byte seed.
//! let keypair = inprocess::keygen(params)?;
//!
//! // Dealer: 2-of-3 sharing of the existing key-generation seed.
//! let mut seed = keypair.keygen_seed.clone();
//! let output = inprocess::dealer_keygen(&seed, params, 2, 3)?;
//! inprocess::zeroize_seed(&mut seed);
//!
//! // Anyone encapsulates against the standard encapsulation key.
//! let (ciphertext, shared) = inprocess::encapsulate(
//!     params,
//!     &output.encapsulation_key,
//! )?;
//!
//! // Any 2 of the 3 parties decapsulate; the secret matches the
//! // encapsulator's.
//! let recovered = inprocess::threshold_decapsulate(
//!     &output.shares[..2],
//!     2,
//!     &ciphertext,
//! )?;
//! assert_eq!(recovered, shared);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod dealer;
pub mod dkg;
pub mod error;
pub mod gf;
pub mod hash;
pub mod inprocess;
pub mod kem;
pub mod params;
pub mod refresh;
pub mod scheme;
pub mod session;
pub mod shamir;

pub use crate::dealer::{DealerOutput, PartyShare, SHARE_MAGIC, SHARE_VERSION};
pub use crate::error::{Error, HQC_ERROR_BASE, Result};
pub use crate::params::{ParameterSet, SEED_SIZE, SHARED_SECRET_SIZE};
pub use crate::scheme::{
    ThresholdHqc128, ThresholdHqc128Dealer, ThresholdHqc192, ThresholdHqc192Dealer,
    ThresholdHqc256, ThresholdHqc256Dealer,
};

/// Research status, trust assumptions, and the control-grade boundary
/// for this crate. Mirrors `SECURITY.md` in the repository.
#[doc = include_str!("../SECURITY.md")]
#[allow(non_snake_case)]
pub struct SECURITY;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inprocess as drv;

    /// End-to-end: 2-of-3 with prefix and non-prefix subsets, against a
    /// key the confium-hqc crate itself decapsulates.
    #[test]
    fn end_to_end_two_of_three_all_subsets() {
        let params = ParameterSet::Hqc192;
        let keypair = drv::keygen(params).expect("keygen");
        let output =
            drv::dealer_keygen(&keypair.keygen_seed, params, 2, 3).expect("dealer ceremony");

        let (ct, ss) = drv::encapsulate(params, &output.encapsulation_key).expect("encapsulate");
        // The reference secret: the confium-hqc crate's own decapsulation
        // with the key derived from the original seed.
        let reference =
            crate::kem::decapsulate(params, &keypair.keygen_seed, &ct).expect("decapsulate");
        assert_eq!(reference, ss);

        for subset in [[0usize, 1], [1, 2], [0, 2]] {
            let blobs: Vec<Vec<u8>> = subset.iter().map(|&i| output.shares[i].clone()).collect();
            let recovered = drv::threshold_decapsulate(&blobs, 2, &ct).expect("threshold decap");
            assert_eq!(recovered, ss, "subset {subset:?}");
            assert_eq!(recovered.len(), SHARED_SECRET_SIZE);
        }
    }
}
