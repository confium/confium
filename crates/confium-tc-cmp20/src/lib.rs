//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::tc_cmp20` (feature `threshold`); this crate's API is not a
//! stable surface.
//!
#![allow(rustdoc::broken_intra_doc_links)]
#![allow(rustdoc::bare_urls)]
#![allow(rustdoc::redundant_explicit_links)]
#![allow(rustdoc::private_intra_doc_links)]
#![allow(rustdoc::invalid_html_tags)]

//! CMP20 threshold ECDSA over P-256 (Canetti, Makriyannis, Peled 2020,
//! eprint 2020/496), with P-384 and P-521 instantiating the same
//! generic protocol over the [`Cmp20Curve`] abstraction (issues #362,
//! #370 — P-521 covers the 256-bit classical security level).
//!
//! A newer, more efficient threshold ECDSA protocol than GG18. Key
//! improvements exploited here:
//!
//! - **Non-interactive key generation** — DKG collapses to a single
//!   broadcast round (each party commits its public share; no per-peer
//!   share exchange is needed in the simplified path).
//! - **Three-round signing** — down from GG18's four. Round 1 commits
//!   nonces, round 2 reveals them and carries the MtA products, round 3
//!   posts partial signatures and combines in the same round.
//! - **Identifiable abort** — when a partial signature fails to verify
//!   the offending party is reported by index rather than failing
//!   opaquely.
//!
//! # Example
//!
//! ```
//! use confium_tc_cmp20::inprocess;
//!
//! // 2-of-3 DKG: produces 3 share blobs + a joint P-256 public key.
//! let kg = inprocess::keygen(2, 3)?;
//!
//! // Sign with the first 2 shares (threshold met).
//! let sig = inprocess::sign(&kg.shares[..2], 2, b"hello, threshold world")?;
//! assert_eq!(sig.len(), 64); // (r, s) pair
//! # Ok::<(), confium_tc::Error>(())
//! ```
//!
//! Wired as a [`confium_tc::registry::TcScheme`] plugin with scheme
//! names registered per curve through [`confium_tc::register_tc_scheme!`]:
//!
//! - [`DKG_SCHEME_NAME`] = `"CMP20-ECDSA-P256"` (non-interactive DKG) —
//!   produces per-party [`Cmp20Share`] + shared public key.
//! - [`SIGN_SCHEME_NAME`] = `"CMP20-ECDSA-P256-SIGN"` — produces a
//!   standard 64-byte `(r, s)` ECDSA signature verifiable with the
//!   `p256` crate.
//! - the `P384_*` / `P521_*` scheme names below repeat the triple for
//!   P-384 and P-521 (96- and 132-byte signatures respectively), and the
//!   `BP512_*` names repeat it for brainpoolP512r1 (RFC 5639, 128-byte
//!   signatures, BSI TR-03111 ecosystems; issue #461), and the
//!   `SECP256K1_*` names for secp256k1 (64-byte signatures, the
//!   blockchain-custody curve).
//!
//! See the module-level docs of [`keygen`], [`sign`], [`mta`] for what
//! is implemented and what is omitted. In short: the Feldman VSS,
//! Lagrange interpolation, and threshold-ECDSA combine are all real;
//! the MtA sub-round is a simplified in-process stub (products computed
//! in the clear) rather than a Paillier-based homomorphic MtA, matching
//! the GG18 crate's deferred-Paillier approach.

#![forbid(unsafe_code)]
pub mod curve;
pub mod dealer;
pub mod e2e_signing;
pub mod error;
pub mod gg18_e2e;
pub mod gg18_mta;
pub mod inprocess;
pub mod keygen;
pub mod lagrange;
pub mod mta;
pub mod mta_proofs;
pub mod paillier_mta;
pub mod recovery;
pub mod refresh;
pub mod scheme;
pub mod share;
pub mod sign;
pub mod vss;

#[cfg(test)]
mod props;

pub use curve::Cmp20Curve;
pub use dealer::{DealerDkg, DealerDkgBp512, DealerDkgP256, DealerDkgP384, DealerDkgP521};
pub use keygen::{Cmp20Dkg, Cmp20DkgBp512, Cmp20DkgP256, Cmp20DkgP384, Cmp20DkgP521};
pub use scheme::{
    Cmp20DealerBp512, Cmp20DealerP256, Cmp20DealerP384, Cmp20DealerP521, Cmp20EcdsaBp512,
    Cmp20EcdsaBp512Sign, Cmp20EcdsaP256, Cmp20EcdsaP256Sign, Cmp20EcdsaP384, Cmp20EcdsaP384Sign,
    Cmp20EcdsaP521, Cmp20EcdsaP521Sign,
};
pub use share::Cmp20Share;
pub use sign::{Cmp20Sign, Cmp20SignBp512, Cmp20SignP256, Cmp20SignP384, Cmp20SignP521};

/// Canonical scheme name for CMP20 DKG over P-256.
pub const DKG_SCHEME_NAME: &str = "CMP20-ECDSA-P256";

/// Canonical scheme name for CMP20 signing over P-256.
pub const SIGN_SCHEME_NAME: &str = "CMP20-ECDSA-P256-SIGN";

/// Canonical scheme name for dealer-based sharing of a P-256 scalar.
pub const DEALER_SCHEME_NAME: &str = "CMP20-ECDSA-P256-Dealer";

/// Canonical scheme name for CMP20 DKG over P-384.
pub const P384_DKG_SCHEME_NAME: &str = "CMP20-ECDSA-P384";

/// Canonical scheme name for CMP20 signing over P-384.
pub const P384_SIGN_SCHEME_NAME: &str = "CMP20-ECDSA-P384-SIGN";

/// Canonical scheme name for dealer-based sharing of a P-384 scalar.
pub const P384_DEALER_SCHEME_NAME: &str = "CMP20-ECDSA-P384-Dealer";

/// Canonical scheme name for CMP20 DKG over P-521.
pub const P521_DKG_SCHEME_NAME: &str = "CMP20-ECDSA-P521";

/// Canonical scheme name for CMP20 signing over P-521.
pub const P521_SIGN_SCHEME_NAME: &str = "CMP20-ECDSA-P521-SIGN";

/// Canonical scheme name for dealer-based sharing of a P-521 scalar.
pub const P521_DEALER_SCHEME_NAME: &str = "CMP20-ECDSA-P521-Dealer";

/// Canonical scheme name for CMP20 DKG over brainpoolP512r1.
pub const BP512_DKG_SCHEME_NAME: &str = "CMP20-ECDSA-BP512";

/// Canonical scheme name for CMP20 signing over brainpoolP512r1.
pub const BP512_SIGN_SCHEME_NAME: &str = "CMP20-ECDSA-BP512-SIGN";

/// Canonical scheme name for dealer-based sharing of a brainpoolP512r1 scalar.
pub const BP512_DEALER_SCHEME_NAME: &str = "CMP20-ECDSA-BP512-Dealer";

/// Canonical scheme name for CMP20 DKG over secp256k1.
pub const SECP256K1_DKG_SCHEME_NAME: &str = "CMP20-ECDSA-SECP256K1";

/// Canonical scheme name for CMP20 signing over secp256k1.
pub const SECP256K1_SIGN_SCHEME_NAME: &str = "CMP20-ECDSA-SECP256K1-SIGN";

/// Canonical scheme name for dealer-based sharing of a secp256k1 scalar.
pub const SECP256K1_DEALER_SCHEME_NAME: &str = "CMP20-ECDSA-SECP256K1-Dealer";
