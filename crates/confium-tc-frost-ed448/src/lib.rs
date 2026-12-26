//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::tc_frost_ed448` (feature `threshold`); this crate's API is not a
//! stable surface.
//!
//! FROST threshold signature scheme over Ed448 (draft-irtf-cfrg-frost).
//!
//! A real cryptographic implementation of FROST, registered with the
//! [`confium_tc`] link-time scheme registry under two names:
//!
//! - [`sign::SCHEME_NAME`] = `"FROST-ed448"` — threshold signing.
//!   Produces a standard RFC 8032 Ed448 signature (`R || s`, 114 bytes)
//!   verifiable by any conformant verifier (see [`verify`]).
//!
//! - [`dkg::SCHEME_NAME`] = `"FROST-ed448-dkg"` — distributed key
//!   generation via Pedersen / Feldman VSS. Produces a per-party share
//!   plus the aggregate public key, encoded in the session's
//!   [`confium_tc::Session::result`] as a length-prefixed blob
//!   (`pubkey || share`). Pass that blob directly into a signing
//!   session's [`confium_tc::SessionParams::local_share`].
//!
//! ## Dealer mode for existing keys
//!
//! When the key already exists — the RNP 0.19 release key case, whose
//! Ed448 component is the Ed448 half of ML-DSA-87+Ed448 (RFC 9980 /
//! OpenPGP v6) — the [`dealer`] module splits the existing secret scalar
//! with Shamir (degree `T-1`) under a Feldman commitment list, so any
//! `T` of `N` shares sign with a signature that verifies against the
//! *original* public key. [`inprocess::dealer_keygen`] wraps it for
//! in-process use; the output blobs are DKG-format and feed a signing
//! session directly.
//!
//! ## Protocol at a glance
//!
//! ### DKG (2 rounds)
//!
//! 1. Each party generates a degree-`T-1` VSS polynomial, broadcasts its
//!    Feldman commitment list, and directs per-peer share fragments.
//! 2. Each party verifies the fragments, aggregates them, and sums the
//!    commitment-list constant terms to get the aggregate public key.
//!
//! ### Signing (3 rounds)
//!
//! 1. Each party broadcasts nonce commitments `(D_i, E_i)`.
//! 2. Each party receives all commitments, derives binding factors, the
//!    group commitment `R`, the RFC 8032 challenge
//!    `c = SHAKE256(dom4 ‖ R ‖ A ‖ M, 114) mod L`, computes
//!    `z_i = d_i + ρ_i·e_i + λ_i·s_i·c`, and broadcasts it.
//! 3. Each party aggregates `z = Σ z_i`, verifies `z·B == R + c·A`, and
//!    emits `(R, z)`.
//!
//! ## Status / deviations
//!
//! See the module-level notes in [`dkg`] and [`sign`] for the full list
//! of deviations from the textbook FROST protocol. The headline gaps:
//!
//! - **No DKG complaint round.** Byzantine VSS senders are silently
//!   excluded; honest parties still converge on the same key.
//! - **Nonce generation uses fresh randomness**, not the spec's
//!   deterministic H3 derivation.
//! - **Per-party share-response verification is partial.** The aggregate
//!   signature is always verified; identifying which peer was byzantine
//!   requires distributing per-party public shares during key
//!   generation, which is future work.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod dealer;
pub mod dkg;
pub mod error;
pub mod group;
pub mod inprocess;
pub mod polynomial;
pub mod refresh;
pub mod sign;
pub mod transcript;
pub mod verify;

// Re-export the scheme types and the DKG output parser for callers that
// want to drive the scheme directly (the test harness does this).
pub use dealer::DealerOutput;
pub use dealer::share_secret as dealer_share_secret;
pub use dkg::FrostEd448Dkg;
pub use dkg::parse_output as parse_dkg_output;
pub use sign::FrostEd448;
pub use verify::verify as verify_rfc8032;

/// Convenience: the canonical name of the signing scheme, as a `&'static str`.
pub const SIGN_SCHEME: &str = sign::SCHEME_NAME;

/// Convenience: the canonical name of the DKG scheme, as a `&'static str`.
pub const DKG_SCHEME: &str = dkg::SCHEME_NAME;

/// Byte length of the RFC 8032 Ed448 signature this scheme produces.
pub const SIGNATURE_SIZE: usize = group::SIGNATURE_BYTES;
