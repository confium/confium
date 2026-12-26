//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::tc_ecdh` (feature `threshold`); this crate's API is not a
//! stable surface.
//!
//! Threshold ECDH — dealer-based threshold Diffie-Hellman key
//! agreement for Confium, over X25519, X448, P-256, P-384,
//! brainpoolP512r1, and P-521 (each behind its feature; all by default).
//!
//! A trusted dealer Shamir-splits an **existing** static private
//! scalar with a degree-(T−1) polynomial over the scalar field; any
//! `T` of the `N` holders then run a two-round agreement against a
//! peer's public key and every one of them derives the **same shared
//! secret, byte-identical to the standard single-holder ECDH output**
//! (32-byte X25519, 56-byte X448, x-coordinate for the P-curves).
//!
//! The schemes are registered with the [`confium_tc`] link-time
//! scheme registry:
//!
//! | Name | Kind | Produces |
//! |------|------|----------|
//! | `Threshold-ECDH-X25519` | `Kem` | 32-byte shared secret |
//! | `Threshold-ECDH-X25519-DEALER` | `Dkg` | per-party share + public key |
//! | `Threshold-ECDH-X448` | `Kem` | 56-byte shared secret |
//! | `Threshold-ECDH-X448-DEALER` | `Dkg` | per-party share + public key |
//! | `Threshold-ECDH-P256` | `Kem` | 32-byte shared secret |
//! | `Threshold-ECDH-P256-DEALER` | `Dkg` | per-party share + public key |
//! | `Threshold-ECDH-P384` | `Kem` | 48-byte shared secret |
//! | `Threshold-ECDH-P384-DEALER` | `Dkg` | per-party share + public key |
//! | `Threshold-ECDH-BP512` | `Kem` | 64-byte shared secret |
//! | `Threshold-ECDH-BP512-DEALER` | `Dkg` | per-party share + public key |
//! | `Threshold-ECDH-P521` | `Kem` | 66-byte shared secret |
//! | `Threshold-ECDH-P521-DEALER` | `Dkg` | per-party share + public key |
//!
//! X25519 and X448 are the Montgomery KEM components of the RNP 0.19
//! hybrid KEMs (X25519+ML-KEM-768, X448+ML-KEM-1024); this crate
//! supplies the missing threshold ECDH building block those hybrids
//! compose with (see the sibling `confium-tc-ml-kem` crate for the
//! ML-KEM component).
//!
//! # Combiner model — per family
//!
//! - **P-256 / P-384 (in-group combining, T-of-N *computation*).**
//!   Party `i` publishes only the partial point `Xᵢ = [xᵢ]·Y`; the
//!   combiner Lagrange-combines the partials in the group
//!   (`Σ [λᵢ]·Xᵢ = [x]·Y` by linearity of scalar multiplication) and
//!   outputs the x-coordinate. The scalar shares never leave their
//!   parties and no one reconstructs the private key. Shares verify
//!   against Feldman commitments `Cⱼ = [aⱼ]·G`.
//! - **X25519 / X448 (scalar combining, T-of-N *control*).** The
//!   Montgomery u-coordinate has no addition, so partial u-values
//!   cannot be combined; the combiner instead Lagrange-combines the
//!   **scalars** (`Σ λᵢ·xᵢ = x` in the scalar field) and runs exactly
//!   one *unclamped* ladder `u([x]·Y)`. Because standard private keys
//!   are clamped (annihilating the small-order torsion), the dealt
//!   scalar `c mod ℓ` reproduces the one-shot output exactly — the
//!   combiner transiently holds the reconstructed scalar, like the
//!   `confium-tc-ml-kem` controlled decapsulation. Coefficients are
//!   committed with hash-based binding digests (SHA-512 for X25519,
//!   SHAKE256 for X448); these bind the dealer's polynomial but —
//!   unlike Feldman points — cannot verify share membership, so the
//!   Montgomery family's tamper check is the per-party binding digest
//!   (blob corruption/tamper is detected; a *malicious* dealer is out
//!   of scope there, as for every hash-committed VSS).
//!
//! Both combiners produce byte-identical outputs to the plain one-shot
//! libraries (`x25519-dalek`, `x448`, `p256`/`p384` ECDH) for standard
//! keys and standard peer public keys — every test in this crate
//! asserts exactly that equality.
//!
//! # Example
//!
//! ```
//! use confium_tc_ecdh::inprocess;
//! use confium_tc_ecdh::Curve;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let curve = *Curve::all().first().expect("a curve feature is enabled");
//!
//! // Standard keygen: the keypair every implementation of the curve
//! // already speaks.
//! let keypair = inprocess::keygen(curve)?;
//!
//! // Dealer: 2-of-3 sharing of the existing static key.
//! let output = inprocess::dealer_keygen(keypair.secret.bytes(), curve, 2, 3)?;
//! let mut key_copy = keypair.secret.bytes().to_vec();
//! inprocess::zeroize_key(&mut key_copy);
//!
//! // The peer is an ordinary single-holder X25519/X448/P-256/P-384
//! // party with its own keypair.
//! let peer = inprocess::keygen(curve)?;
//!
//! // Any 2 of the 3 holders agree with the peer; the secret matches
//! // the plain one-holder DH byte for byte.
//! let reference = inprocess::dh(curve, keypair.secret.bytes(), &peer.public)?;
//! for subset in [[0usize, 1], [1, 2], [0, 2]] {
//!     let blobs: Vec<Vec<u8>> = subset.iter().map(|&i| output.shares[i].clone()).collect();
//!     let shared = inprocess::threshold_agreement(&blobs, 2, &peer.public)?;
//!     assert_eq!(shared, reference, "subset {subset:?}");
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Trust assumptions
//!
//! - **Dealer.** The dealer sees the full key and must be trusted
//!   with it (air-gapped-dealer model); it zeroizes its working copy
//!   once shares exist. For the P-curves the Feldman commitments let
//!   every party additionally verify its share is on the committed
//!   polynomial, detecting a dealer that deals inconsistent shares;
//!   the Montgomery hash commitments cannot provide that check.
//! - **Combiner.** P-curve combining never reconstructs the key.
//!   Montgomery combining reconstructs the scalar in memory (and the
//!   session blobs it reads carry scalar shares in the clear to
//!   session participants — the same all-to-all assumption every
//!   sibling scheme makes).
//! - **Peer keys.** Peer points are validated (length, curve
//!   membership, low-order rejection), but as in plain RFC 7748 the
//!   byte-identity contract covers *standard* peer public keys; for
//!   applications needing contributory guarantees, check the
//!   agreement result out of band or use an AEAD.
//!
//! # Layout
//!
//! - [`curve`] — the four groups, their tags, sizes, scheme names.
//! - [`field`] — scalar-field abstraction, Shamir polynomial, Lagrange.
//! - [`mont`] — X25519/X448 family (clamping, ladders, hash commitments).
//! - [`weier`] — P-256/P-384 family (SEC1, Feldman, group combining).
//! - [`dealer`] — sharing of an existing key and the `CECDH` blob
//!   format; [`parse_share`] validates every blob.
//! - [`session`], [`dkg`] — the framework-registry agreement and
//!   dealer-ceremony sessions.
//! - [`scheme`] — the eight registrations.
//! - [`inprocess`] — [`keygen`](inprocess::keygen),
//!   [`dealer_keygen`](inprocess::dealer_keygen),
//!   [`dh`](inprocess::dh), and
//!   [`threshold_agreement`](inprocess::threshold_agreement) drivers.
//!
//! # Unsupported groups
//!
//! P-521 is out of scope (no mature Rust crate); the gap table in the
//! README records it. X25519+ML-KEM-768 / X448+ML-KEM-1024 hybrid
//! *composition* lives with the ML-KEM side, not here.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod curve;
pub mod dealer;
pub mod dkg;
pub mod error;
pub mod field;
pub mod hash;
pub mod inprocess;
pub mod mont;
pub mod scheme;
pub mod session;
#[cfg(any(
    feature = "p256",
    feature = "p384",
    feature = "bp512",
    feature = "p521"
))]
pub mod weier;

pub use crate::curve::Curve;
pub use crate::dealer::{DealerOutput, ParsedShare, SHARE_MAGIC, SHARE_VERSION, parse_share};
pub use crate::error::{ECDH_ERROR_BASE, Error, Result, code};

#[cfg(feature = "bp512")]
pub use crate::scheme::{ThresholdEcdhBp512, ThresholdEcdhBp512Dealer};
#[cfg(feature = "p256")]
pub use crate::scheme::{ThresholdEcdhP256, ThresholdEcdhP256Dealer};
#[cfg(feature = "p384")]
pub use crate::scheme::{ThresholdEcdhP384, ThresholdEcdhP384Dealer};
#[cfg(feature = "p521")]
pub use crate::scheme::{ThresholdEcdhP521, ThresholdEcdhP521Dealer};
#[cfg(feature = "x448")]
pub use crate::scheme::{ThresholdEcdhX448, ThresholdEcdhX448Dealer};
#[cfg(feature = "x25519")]
pub use crate::scheme::{ThresholdEcdhX25519, ThresholdEcdhX25519Dealer};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inprocess as drv;

    /// End-to-end per curve: 2-of-3 with prefix and non-prefix
    /// subsets, against the plain one-shot DH.
    #[test]
    fn end_to_end_two_of_three_all_subsets() {
        for curve in Curve::all() {
            let keypair = drv::keygen(curve).expect("keygen");
            let output =
                drv::dealer_keygen(keypair.secret.bytes(), curve, 2, 3).expect("dealer ceremony");
            let peer = drv::keygen(curve).expect("peer keygen");
            let reference =
                drv::dh(curve, keypair.secret.bytes(), &peer.public).expect("one-shot reference");

            for subset in [[0usize, 1], [1, 2], [0, 2]] {
                let blobs: Vec<Vec<u8>> =
                    subset.iter().map(|&i| output.shares[i].clone()).collect();
                let shared = drv::threshold_agreement(&blobs, 2, &peer.public)
                    .unwrap_or_else(|e| panic!("{curve:?} subset {subset:?}: {e}"));
                assert_eq!(shared, reference, "{curve:?} subset {subset:?}");
                assert_eq!(shared.len(), curve.shared_secret_len());
            }
        }
    }
}
