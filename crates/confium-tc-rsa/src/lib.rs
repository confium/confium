//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::tc_rsa` (feature `threshold`); this crate's API is not a
//! stable surface.
//!
//! Shoup threshold RSA for Confium (issues #363, #371).
//!
//! Shares an existing RSA private exponent with a dealer ceremony and
//! signs with T-of-N parties. Partial signatures are one round; the
//! coordinator combines them with Lagrange coefficients cleared by
//! `Δ = n!` and Shoup's Bezout correction, producing a standard RSA
//! signature that stock verifiers accept. The public key and key ID
//! never change.
//!
//! Schemes: `Shoup-RSA2048`, `Shoup-RSA3072`, `Shoup-RSA4096`
//! (`Signature`) and the matching `*-Dealer` (`Dkg`) ceremonies.
//!
//! ## Trust model
//!
//! The dealer holds `(N, e, d)` during setup; run the ceremony on an
//! air-gapped machine and destroy the material afterwards (issue #368).
//! Partial-signature correctness is enforced by final verification and
//! identifiable abort by elimination; a non-interactive proof layer is
//! documented as future work in the README.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod dealer;
pub mod error;
pub mod padding;
pub mod scheme;
pub mod sign;

pub use dealer::{
    RsaKeyMaterial, RsaShare, dealer_share, extended_gcd, factorial, lagrange_scaled, mod_inverse,
    signed_pow,
};
pub use error::{Result, RsaError};
pub use padding::{Hash, PadMode, SignRequest};
pub use scheme::{
    DealerSession, ShoupRsa2048, ShoupRsa2048Dealer, ShoupRsa3072, ShoupRsa3072Dealer,
    ShoupRsa4096, ShoupRsa4096Dealer,
};
pub use sign::SignSession;

/// Canonical scheme name for the 2048-bit signing scheme.
pub const RSA2048_SCHEME_NAME: &str = "Shoup-RSA2048";
/// Canonical scheme name for the 3072-bit signing scheme.
pub const RSA3072_SCHEME_NAME: &str = "Shoup-RSA3072";
/// Canonical scheme name for the 4096-bit signing scheme.
pub const RSA4096_SCHEME_NAME: &str = "Shoup-RSA4096";
