//! MAYO — multivariate (UOV-based) signatures, NIST Round 3 on-ramp.
//!
//! Backed by the vendored official reference C implementation
//! (`mayo-sys`, dynamic-parameters build). Algorithm identifiers are
//! the upstream `CRYPTO_ALGNAME` values.
//!
//! No CSOR OID is assigned for MAYO (see crate docs).

use crate::Error;

/// MAYO-1 — NIST security category 1.
pub const MAYO_1: &str = "MAYO-1";
/// MAYO-2 — NIST security category 1.
pub const MAYO_2: &str = "MAYO-2";
/// MAYO-3 — NIST security category 3.
pub const MAYO_3: &str = "MAYO-3";
/// MAYO-5 — NIST security category 5.
pub const MAYO_5: &str = "MAYO-5";

/// All MAYO parameter sets covered by this crate.
pub const ALGORITHMS: &[&str] = &[MAYO_1, MAYO_2, MAYO_3, MAYO_5];

/// Verifies a MAYO signature over `msg` under the encoded public key
/// `pk`, dispatching on the `MAYO-n` algorithm identifier.
pub fn verify(algorithm: &str, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    let (name, pk_len, sig_len, outcome) = match algorithm {
        MAYO_1 => (
            MAYO_1,
            mayo_sys::MAYO_1_PUBLIC_KEY_LENGTH,
            mayo_sys::MAYO_1_SIGNATURE_LENGTH,
            mayo_sys::verify_mayo_1(pk, msg, sig),
        ),
        MAYO_2 => (
            MAYO_2,
            mayo_sys::MAYO_2_PUBLIC_KEY_LENGTH,
            mayo_sys::MAYO_2_SIGNATURE_LENGTH,
            mayo_sys::verify_mayo_2(pk, msg, sig),
        ),
        MAYO_3 => (
            MAYO_3,
            mayo_sys::MAYO_3_PUBLIC_KEY_LENGTH,
            mayo_sys::MAYO_3_SIGNATURE_LENGTH,
            mayo_sys::verify_mayo_3(pk, msg, sig),
        ),
        MAYO_5 => (
            MAYO_5,
            mayo_sys::MAYO_5_PUBLIC_KEY_LENGTH,
            mayo_sys::MAYO_5_SIGNATURE_LENGTH,
            mayo_sys::verify_mayo_5(pk, msg, sig),
        ),
        _ => return Err(Error::UnknownAlgorithm(algorithm.to_owned())),
    };
    if pk.len() != pk_len {
        return Err(Error::LengthMismatch {
            algorithm: name,
            expected: pk_len,
            got: pk.len(),
        });
    }
    if sig.len() != sig_len {
        return Err(Error::LengthMismatch {
            algorithm: name,
            expected: sig_len,
            got: sig.len(),
        });
    }
    outcome.map_err(|_| Error::VerificationFailed { algorithm: name })
}
