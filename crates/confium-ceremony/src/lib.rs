//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::ceremony` (feature `ceremony`); this crate's API is not a
//! stable surface.
//!
//! Auditable dealer ceremonies for Confium threshold schemes
//! (issue #368).
//!
//! Every dealer-based scheme in the workspace — CMP20-ECDSA-P256/P384
//! (`-Dealer`), Shoup-RSA2048/3072/4096 (`-Dealer`), and
//! Threshold-ML-DSA-44/65/87 (`-DEALER`) — shares one auditable tool
//! path through this crate:
//!
//! 1. [`Ceremony::split`] drives the dealer ceremony through the
//!    in-process drivers and records a [`Transcript`];
//!    [`Ceremony::split_with_shares`] additionally returns the
//!    per-party share blobs for delivery.
//! 2. [`Ceremony::verify`] re-derives the transcript's hash chain and
//!    re-checks the roster, threshold, and scheme name against the
//!    in-process scheme registry.
//! 3. [`Ceremony::attest_destruction`] records that the dealer
//!    destroyed its key material, binding the transcript digest (with
//!    an optional keyed-hash binding under a dealer-held key).
//! 4. [`Ceremony::rotate`] re-splits the source key material onto a new
//!    scheme or threshold and chains the new transcript to the old
//!    digest via `rotated_from`; [`Ceremony::rotate_with_shares`]
//!    additionally returns the new per-party share blobs.
//!
//! ## What the transcript binds
//!
//! The hash chain covers the ceremony id, the canonical scheme name,
//! the threshold, the party roster, the unchanged joint public key,
//! the scheme-published public commitments, a SHA-256 digest of the
//! exact share blob delivered to each party, the ceremony timestamp,
//! and — for rotations — the digest of the transcript rotated from.
//! The transcript contains **no secret material**: shares appear only
//! as digests, so a transcript is safe to archive and publish.
//!
//! ## Trust model
//!
//! Verifying a transcript proves the record is internally consistent
//! and that its scheme name was (at verification time) registered in
//! the linked binary; it does not prove the dealer acted honestly. A
//! destruction attestation without a dealer key is **hash-bound, not
//! signature-bound**: anyone can mint an identical-looking record, so
//! it is evidence of bookkeeping, not of dealer action. Passing a
//! [`DealerSigner::KeyedHash`] key upgrades the attestation to a
//! keyed-hash (HMAC-SHA256) binding that only key holders can produce
//! and verify; possession of the key stands in for the dealer's
//! identity. Neither binding is a public-key signature.
//!
//! # Example
//!
//! ```
//! use confium_ceremony::{Ceremony, DealerScheme};
//!
//! // Split an existing P-256 scalar (the release key's `d`) 2-of-3.
//! let transcript =
//!     Ceremony::split(DealerScheme::Cmp20EcdsaP256, &[0x11u8; 32], 2, 3)
//!         .expect("dealer split");
//! Ceremony::verify(&transcript).expect("transcript verifies");
//!
//! // After the dealer destroys the key material:
//! let attestation =
//!     Ceremony::attest_destruction(&transcript, None).expect("attest");
//! Ceremony::verify_attestation(&transcript, &attestation, None)
//!     .expect("attestation verifies");
//!
//! // Later: rotate the same source material onto a higher threshold.
//! let mut source = [0x11u8; 32];
//! let rotated =
//!     Ceremony::rotate(&transcript, &mut source, DealerScheme::Cmp20EcdsaP256, 3)
//!         .expect("rotate");
//! assert_eq!(
//!     rotated.rotated_from.as_deref(),
//!     Some(transcript.digest.as_str())
//! );
//! assert!(source.iter().all(|&b| b == 0), "source zeroized");
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod attestation;
mod ceremony;
mod error;
mod scheme;
mod transcript;

pub use crate::attestation::{
    ATTESTATION_VERSION, AttestationKind, DealerSigner, DestructionAttestation,
};
pub use crate::ceremony::{Ceremony, ShareBlobs};
pub use crate::error::CeremonyError;
pub use crate::scheme::DealerScheme;
pub use crate::transcript::{ShareDelivery, TRANSCRIPT_VERSION, Transcript};
