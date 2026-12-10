//! SQIsign — isogeny-based compact signatures, NIST Round 3 on-ramp.
//!
//! Backed by the vendored official reference C implementation
//! (`sqisign-sys`, verify-only build). Algorithm identifiers are the
//! upstream `CRYPTO_ALGNAME` values.
//!
//! No CSOR OID is assigned for SQIsign (see crate docs).

use crate::Error;

/// `SQIsign_p324_3` — NIST security category 1.
pub const SQISIGN_P324_3: &str = "SQIsign_p324_3";
/// `SQIsign_p500_27` — NIST security category 3.
pub const SQISIGN_P500_27: &str = "SQIsign_p500_27";
/// `SQIsign_p664_17` — NIST security category 5.
pub const SQISIGN_P664_17: &str = "SQIsign_p664_17";

/// All SQIsign parameter sets covered by this crate.
pub const ALGORITHMS: &[&str] = &[SQISIGN_P324_3, SQISIGN_P500_27, SQISIGN_P664_17];

/// Verifies a SQIsign signature over `msg` under the encoded public
/// key `pk`, dispatching on the `SQIsign_pNNN_M` algorithm identifier.
pub fn verify(algorithm: &str, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    let (name, pk_len, sig_len, outcome) = match algorithm {
        SQISIGN_P324_3 => (
            SQISIGN_P324_3,
            sqisign_sys::SQISIGN_P324_3_PUBLIC_KEY_LENGTH,
            sqisign_sys::SQISIGN_P324_3_SIGNATURE_LENGTH,
            sqisign_sys::verify_p324_3(pk, msg, sig),
        ),
        SQISIGN_P500_27 => (
            SQISIGN_P500_27,
            sqisign_sys::SQISIGN_P500_27_PUBLIC_KEY_LENGTH,
            sqisign_sys::SQISIGN_P500_27_SIGNATURE_LENGTH,
            sqisign_sys::verify_p500_27(pk, msg, sig),
        ),
        SQISIGN_P664_17 => (
            SQISIGN_P664_17,
            sqisign_sys::SQISIGN_P664_17_PUBLIC_KEY_LENGTH,
            sqisign_sys::SQISIGN_P664_17_SIGNATURE_LENGTH,
            sqisign_sys::verify_p664_17(pk, msg, sig),
        ),
        _ => return Err(Error::UnknownAlgorithm(algorithm.to_owned())),
    };
    check_lengths(name, pk_len, sig_len, pk, sig)?;
    outcome.map_err(|_| Error::VerificationFailed { algorithm: name })
}

/// Rejects non-exact key/signature lengths with the facade's typed
/// error before reporting verification failure.
fn check_lengths(
    name: &'static str,
    pk_len: usize,
    sig_len: usize,
    pk: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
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
    Ok(())
}
