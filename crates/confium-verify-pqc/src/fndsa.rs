//! FN-DSA (Falcon / FIPS 206 track) — verify-only support.
//!
//! Backed by the pure-Rust [`fn-dsa`](https://crates.io/crates/fn-dsa)
//! crate (0.4, Thomas Pornin). Two standard sizes are covered:
//! `FN-DSA-512` (degree n = 512, the NIST category-1 size) and
//! `FN-DSA-1024` (n = 1024, category 5).
//!
//! No key generation or signing is provided here: Confium accepts
//! standard FN-DSA artifacts on the verify path only.
//!
//! The FN-DSA standard is still being drafted. When it is published it
//! may differ from the scheme implemented by the crate in particular
//! with regard to key encodings, message pre-hashing, and domain
//! separation. The artifacts are verified in the crate's current form:
//! raw message, no context string, no pre-hash (`DOMAIN_NONE`,
//! `HASH_ID_RAW`).

use crate::Error;
use fn_dsa::{DOMAIN_NONE, HASH_ID_RAW, VerifyingKey, VerifyingKey512, VerifyingKey1024};

/// FN-DSA-512 (n = 512) — NIST category 1.
pub const FNDSA_512: &str = "FN-DSA-512";

/// FN-DSA-1024 (n = 1024) — NIST category 5.
pub const FNDSA_1024: &str = "FN-DSA-1024";

/// All FN-DSA parameter sets covered by this crate.
pub const ALGORITHMS: &[&str] = &[FNDSA_512, FNDSA_1024];

/// Verifies an FN-DSA signature over `msg` under the encoded public
/// key `pk`, dispatching on the `FN-DSA-512` / `FN-DSA-1024` algorithm
/// identifier.
///
/// The verifying-key decoder is the degree-specific one, so a key of
/// the wrong degree fails to decode.
pub fn verify(algorithm: &str, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    match algorithm {
        FNDSA_512 => verify_degree::<VerifyingKey512>(algorithm, pk, msg, sig),
        FNDSA_1024 => verify_degree::<VerifyingKey1024>(algorithm, pk, msg, sig),
        _ => Err(Error::UnknownAlgorithm(algorithm.to_owned())),
    }
}

fn verify_degree<V: VerifyingKey>(
    algorithm: &str,
    pk: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    let vk = V::decode(pk).ok_or(Error::VerificationFailed {
        algorithm: algorithm_name(algorithm),
    })?;
    if vk.verify(sig, &DOMAIN_NONE, &HASH_ID_RAW, msg) {
        Ok(())
    } else {
        Err(Error::VerificationFailed {
            algorithm: algorithm_name(algorithm),
        })
    }
}

/// Maps a known identifier to its `'static` name.
fn algorithm_name(algorithm: &str) -> &'static str {
    ALGORITHMS
        .iter()
        .find(|a| **a == algorithm)
        .copied()
        .unwrap_or("FN-DSA")
}
