//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::hybrid_kem` (feature `threshold`); this crate's API is not a
//! stable surface.
//!
//! PQ/T hybrid KEM combiners for Confium — concrete instantiations of
//! the CFRG hybrid KEM frameworks.
//!
//! This crate implements the **CG framework** (C2PRI combiner with a
//! nominal group) of
//! [draft-irtf-cfrg-hybrid-kems](https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/)
//! §CG Framework, instantiated per
//! [draft-irtf-cfrg-concrete-hybrid-kems](https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/)
//! §Concrete Hybrid KEM Instances. The shared secret of every instance
//! is the draft's combiner, exactly:
//!
//! ```text
//! ss_H = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label)
//! ```
//!
//! with the instance's registered label from the draft's IANA
//! "Hybrid KEM Labels" table — no ad-hoc concatenation. The hybrid
//! key pair derives from a single 32-byte seed via SHAKE256
//! (framework §Key Generation), the hybrid ciphertext is
//! `concat(ct_PQ, ct_T)` and the hybrid encapsulation key
//! `concat(ek_PQ, ek_T)` in (PQ, T) order.
//!
//! # Instances
//!
//! | Type | Components | Label | Draft section |
//! |------|------------|-------|---------------|
//! | [`MlKem768X25519`] | ML-KEM-768 + Curve25519 | `\.//^\` | §MLKEM768-X25519 (identical to X-Wing) |
//! | [`MlKem768P256`] | ML-KEM-768 + P-256 | `MLKEM768-P256` | §MLKEM768-P256 |
//! | [`MlKem1024P384`] | ML-KEM-1024 + P-384 | `MLKEM1024-P384` | §MLKEM1024-P384 |
//! | [`MlKem1024P521`] | ML-KEM-1024 + P-521 | `MLKEM1024-P521` | Confium extension (see the README) |
//!
//! Each instance is gated behind its traditional-component feature
//! (`x25519`, `p256`, `p384`, `p521`; all enabled by default).
//!
//! The three draft instances are verified against the draft's official
//! test vectors (deterministic key generation and encapsulation).
//!
//! # Threshold variants
//!
//! Every instance also exposes T-of-N **threshold** ceremonies
//! ([`MlKem768X25519::threshold_derive_key_pair`],
//! [`MlKem768X25519::threshold_encapsulate`],
//! [`MlKem768X25519::threshold_decapsulate`]): the two component
//! decapsulation keys are dealer-shared separately (`confium-tc-ml-kem`
//! for the PQ seed, `confium-tc-ecdh` for the traditional scalar), and
//! any `T`-of-`N` coalition decapsulates by running the two component
//! ceremonies and applying the same combiner. The output is
//! byte-identical to the single-holder path, including under
//! ML-KEM implicit rejection. Both component ceremonies are
//! **control-grade**: the dealer is trusted, below-threshold
//! coalitions cannot decapsulate, and the combiners transiently hold
//! reconstructed component keys (see the `threshold` module).
//!
//! # Example
//!
//! ```
//! use confium_hybrid_kem::MlKem768X25519;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let (dk, ek) = MlKem768X25519::generate_key_pair()?;
//! let (ss, ct) = MlKem768X25519::encapsulate(&ek)?;
//! assert_eq!(ct.len(), MlKem768X25519::NCT_SIZE);
//! assert_eq!(ss.len(), MlKem768X25519::NSS_SIZE);
//! let recovered = MlKem768X25519::decapsulate(&dk, &ct)?;
//! assert_eq!(recovered, ss);
//! # Ok(())
//! # }
//! ```
//!
//! # Layout
//!
//! - `error` — the typed error set and the `0x2700` sub-code base
//!   ([`Error`], [`HYBRID_KEM_ERROR_BASE`]).
//! - `prg` — the SHAKE256 PRG and SHA3-256 KDF instances.
//! - `group` — the nominal groups (Curve25519, P-256, P-384, P-521).
//! - `pq` — the ML-KEM-768/1024 KEM instances.
//! - `combiner` — the C2PRI combiner.
//! - `instance` — the CG engine and the four instances.
//! - `threshold` — the dealer/threshold drivers
//!   ([`ThresholdKeygenOutput`], [`ThresholdEncapsulation`]).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod combiner;
mod error;
mod group;
mod instance;
mod pq;
mod prg;
mod threshold;

pub use crate::error::{Error, HYBRID_KEM_ERROR_BASE, Result};
#[cfg(feature = "p256")]
pub use crate::instance::MlKem768P256;
#[cfg(feature = "x25519")]
pub use crate::instance::MlKem768X25519;
#[cfg(feature = "p384")]
pub use crate::instance::MlKem1024P384;
#[cfg(feature = "p521")]
pub use crate::instance::MlKem1024P521;
pub use crate::instance::{SEED_SIZE, SHARED_SECRET_SIZE};
pub use crate::threshold::{ThresholdEncapsulation, ThresholdKeygenOutput};

/// Fill a buffer from the OS randomness source.
#[allow(dead_code)]
pub(crate) fn random_bytes(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| Error::Randomness(e.to_string()))
}
