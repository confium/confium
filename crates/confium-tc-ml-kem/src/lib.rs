//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::tc_ml_kem` (feature `threshold`); this crate's API is not a
//! stable surface.
//!
//! Threshold ML-KEM (FIPS 203) — dealer sharing and T-of-N
//! **controlled** decapsulation for Confium. Research crate.
//!
//! A parameterised implementation of dealer-based sharing of an ML-KEM
//! decapsulation key and T-of-N controlled decapsulation for
//! ML-KEM-512, ML-KEM-768, and ML-KEM-1024, registered with the
//! [`confium_tc`] link-time scheme registry under six names:
//!
//! | Name | Kind | Produces |
//! |------|------|----------|
//! | `Threshold-ML-KEM-512` | `Kem` | 32-byte shared secret |
//! | `Threshold-ML-KEM-512-DEALER` | `Dkg` | per-party share + encapsulation key |
//! | `Threshold-ML-KEM-768` | `Kem` | 32-byte shared secret |
//! | `Threshold-ML-KEM-768-DEALER` | `Dkg` | per-party share + encapsulation key |
//! | `Threshold-ML-KEM-1024` | `Kem` | 32-byte shared secret |
//! | `Threshold-ML-KEM-1024-DEALER` | `Dkg` | per-party share + encapsulation key |
//!
//! ML-KEM-768+X25519 and ML-KEM-1024+X448 are the RNP 0.19 hybrid KEMs;
//! this crate covers the ML-KEM component (hybrid composition is out of
//! scope).
//!
//! # Two decapsulation layers
//!
//! 1. **T-of-N control (`dealer`, `session`, `inprocess`)**: registered under
//!    `Threshold-ML-KEM-*`. The dealer Shamir-splits the decapsulation seed so
//!    that no coalition below the threshold can decapsulate; a combiner
//!    reconstructs the seed in memory, runs standard `ml-kem` decapsulation,
//!    and zeroizes.
//! 2. **T-of-N computation (`mpc_fo_decaps`, `mpc_fo`, `mpc_keccak`,
//!    `mpc_circuits`)**: full end-to-end MPC-over-FO FIPS 203 decapsulation
//!    (ePrint 2026/2220) across ML-KEM-512/768/1024 where no party ever
//!    observes `(d, z)`, `s`, `m'`, `r'`, `c'`, `K'`, `K_perp`, or `b`
//!    (trusted offline Beaver/`daBit` preprocessing, semi-honest online
//!    security).
//!
//! [`crate::SECURITY`] is the authoritative statement of trust assumptions
//! and research caveats for both layers.
//!
//! # Layout
//!
//! - [`params`] — the FIPS 203 parameter sets and their byte sizes.
//! - [`gf`], [`shamir`] — GF(2^8) arithmetic and byte-wise Shamir
//!   sharing (information-theoretic, like XOR-Lagrange schemes).
//! - [`kem`] — the standard FIPS 203 operations via the RustCrypto
//!   `ml-kem` crate: standard byte encodings in, standard byte
//!   encodings out.
//! - [`dealer`] — Shamir sharing of an existing decapsulation seed with
//!   domain-separated SHAKE256 per-party commitments and the
//!   `CMKEM` share-blob wire format.
//! - [`session`], [`dkg`] — the framework-registry decapsulation and
//!   dealer-ceremony sessions.
//! - [`scheme`] — the six `TcScheme` registrations.
//! - [`inprocess`] — [`keygen`](inprocess::keygen),
//!   [`dealer_keygen`](inprocess::dealer_keygen),
//!   [`encapsulate`](inprocess::encapsulate), and
//!   [`threshold_decapsulate`](inprocess::threshold_decapsulate)
//!   convenience drivers.
//! - [`mpc_fo`], [`mpc_keccak`], [`mpc_circuits`], [`mpc_fo_decaps`] —
//!   computation-grade MPC-over-FO building blocks and end-to-end FIPS 203
//!   threshold decapsulation (`A2B`, exact Barrett `Compress_d`, word-parallel
//!   Boolean `Keccak-f[1600]`, `daBit` `B2A`/`CBD`, oblivious FO mux).
//!
//! # Example
//!
//! ```
//! use confium_tc_ml_kem::inprocess;
//! use confium_tc_ml_kem::params::ParameterSet;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let params = ParameterSet::MlKem768;
//!
//! // Standard keygen: the keypair every ML-KEM implementation knows.
//! let keypair = inprocess::keygen(params)?;
//!
//! // Dealer: 2-of-3 sharing of the existing decapsulation seed.
//! let mut seed = keypair.decapsulation_seed.clone();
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
pub mod dkg_dealerless;
pub mod error;
pub mod gf;
pub mod hash;
pub mod inprocess;
pub mod kem;
pub mod mpc_circuits;
pub mod mpc_fo;
pub mod mpc_fo_decaps;
pub mod mpc_keccak;
pub mod mpc_spdz;
pub mod params;
pub mod pq_wrap;
pub mod refresh;
pub mod scheme;
pub mod session;
pub mod shamir;

pub use crate::dealer::{DealerOutput, PartyShare, SHARE_MAGIC, SHARE_VERSION};
pub use crate::error::{Error, ML_KEM_ERROR_BASE, Result};
pub use crate::params::{ParameterSet, SEED_SIZE, SHARED_SECRET_SIZE};
pub use crate::scheme::{
    ThresholdMlKem512, ThresholdMlKem512Dealer, ThresholdMlKem768, ThresholdMlKem768Dealer,
    ThresholdMlKem1024, ThresholdMlKem1024Dealer,
};

/// Research status, trust assumptions, and the control-vs-computation
/// analysis for this crate. Mirrors `SECURITY.md` in the repository.
#[doc = include_str!("../SECURITY.md")]
#[allow(non_snake_case)]
pub struct SECURITY;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inprocess as drv;

    /// End-to-end: 2-of-3 with prefix and non-prefix subsets, against a
    /// key the ml-kem crate itself decapsulates.
    #[test]
    fn end_to_end_two_of_three_all_subsets() {
        let params = ParameterSet::MlKem768;
        let keypair = drv::keygen(params).expect("keygen");
        let output =
            drv::dealer_keygen(&keypair.decapsulation_seed, params, 2, 3).expect("dealer ceremony");

        let (ct, ss) = drv::encapsulate(params, &output.encapsulation_key).expect("encapsulate");
        // The reference secret: the ml-kem crate's own decapsulation
        // with the original dk.
        let reference =
            crate::kem::decapsulate(params, &keypair.decapsulation_seed, &ct).expect("decapsulate");
        assert_eq!(reference, ss);

        for subset in [[0usize, 1], [1, 2], [0, 2]] {
            let blobs: Vec<Vec<u8>> = subset.iter().map(|&i| output.shares[i].clone()).collect();
            let recovered = drv::threshold_decapsulate(&blobs, 2, &ct).expect("threshold decap");
            assert_eq!(recovered, ss, "subset {subset:?}");
            assert_eq!(recovered.len(), SHARED_SECRET_SIZE);
        }
    }
}
