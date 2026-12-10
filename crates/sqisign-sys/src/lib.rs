//! Verify-only FFI bindings to the SQIsign NIST Round 3 (on-ramp)
//! reference implementation.
//!
//! This is a private `-sys` crate: it vendors the official SQIsign
//! reference C code (`upstream/`, Apache-2.0) at a pinned revision and
//! exposes a minimal, safe, verify-only Rust surface. Signing is not
//! built (`ENABLE_SIGN` is not defined in `build.rs`), matching
//! Confium's verifier promise for the NIST on-ramp: accept standard
//! artifacts from candidates we do not sign with.
//!
//! # Upstream
//!
//! - Repository: <https://github.com/SQISign/the-sqisign>
//! - Pinned revision: `f417ebd4c2c336ad6a9feb6f9255f95fc03acc41`
//!   (2026-09-23)
//! - License: Apache-2.0 (see `upstream/LICENSE`)
//!
//! # Parameter sets
//!
//! | Set | NIST category | Public key | Signature |
//! |-----|--------------:|-----------:|----------:|
//! | `SQIsign_p324_3` | 1 | [`SQISIGN_P324_3_PUBLIC_KEY_LENGTH`] bytes | [`SQISIGN_P324_3_SIGNATURE_LENGTH`] bytes |
//! | `SQIsign_p500_27` | 3 | [`SQISIGN_P500_27_PUBLIC_KEY_LENGTH`] bytes | [`SQISIGN_P500_27_SIGNATURE_LENGTH`] bytes |
//! | `SQIsign_p664_17` | 5 | [`SQISIGN_P664_17_PUBLIC_KEY_LENGTH`] bytes | [`SQISIGN_P664_17_SIGNATURE_LENGTH`] bytes |
//!
//! Sizes are the upstream `CRYPTO_PUBLICKEYBYTES` / `CRYPTO_BYTES`
//! values from `src/nistapi/<set>/api.h` at the pinned revision; the
//! vendored library enforces them at runtime as well.

// This crate intentionally contains the only `unsafe` in the on-ramp
// verify stack: the raw FFI declarations below. Every `unsafe fn` is
// documented, and the public surface is safe.
#![warn(missing_docs)]

use std::ffi::c_int;

/// Verification failure reported by the vendored reference code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    /// The signature does not verify under the public key.
    #[error("signature verification failed")]
    InvalidSignature,
    /// A key, signature, or parameter-size precondition was violated.
    #[error("input length mismatch: expected {expected}, got {got}")]
    LengthMismatch {
        /// Expected encoded length in bytes.
        expected: usize,
        /// Actual input length in bytes.
        got: usize,
    },
}

// Raw FFI: detached verification for each parameter set. Symbols are
// the upstream- namespaced `sqisign_<variant>_ref_sqisign_verify`
// (see `include/sqisign_namespace.h` and `build.rs`).
//
// # Safety (all three functions)
//
// - `sig` must be valid for reads of `siglen` bytes.
// - `msg` must be valid for reads of `mlen` bytes.
// - `pk` must be valid for reads of the variant's
//   `*_PUBLIC_KEY_LENGTH` bytes.
// - The regions must not overlap and must not be mutably aliased
//   elsewhere for the duration of the call.
// - The buffers are only read (verification is a pure function of
//   its inputs; the vendored verify path touches no global state), so
//   concurrent calls are safe.
unsafe extern "C" {
    #[link_name = "sqisign_p324_3_ref_sqisign_verify"]
    fn sqisign_p324_3_verify(
        sig: *const u8,
        siglen: u64,
        msg: *const u8,
        mlen: u64,
        pk: *const u8,
    ) -> c_int;

    #[link_name = "sqisign_p500_27_ref_sqisign_verify"]
    fn sqisign_p500_27_verify(
        sig: *const u8,
        siglen: u64,
        msg: *const u8,
        mlen: u64,
        pk: *const u8,
    ) -> c_int;

    #[link_name = "sqisign_p664_17_ref_sqisign_verify"]
    fn sqisign_p664_17_verify(
        sig: *const u8,
        siglen: u64,
        msg: *const u8,
        mlen: u64,
        pk: *const u8,
    ) -> c_int;
}

/// Public-key length for `SQIsign_p324_3` (NIST category 1).
pub const SQISIGN_P324_3_PUBLIC_KEY_LENGTH: usize = 83;
/// Signature length for `SQIsign_p324_3` (NIST category 1).
pub const SQISIGN_P324_3_SIGNATURE_LENGTH: usize = 200;
/// Public-key length for `SQIsign_p500_27` (NIST category 3).
pub const SQISIGN_P500_27_PUBLIC_KEY_LENGTH: usize = 129;
/// Signature length for `SQIsign_p500_27` (NIST category 3).
pub const SQISIGN_P500_27_SIGNATURE_LENGTH: usize = 306;
/// Public-key length for `SQIsign_p664_17` (NIST category 5).
pub const SQISIGN_P664_17_PUBLIC_KEY_LENGTH: usize = 169;
/// Signature length for `SQIsign_p664_17` (NIST category 5).
pub const SQISIGN_P664_17_SIGNATURE_LENGTH: usize = 406;

/// Verifies a detached `SQIsign_p324_3` (NIST category 1) signature.
///
/// The upstream reference implementation requires the signature to be
/// exactly [`SQISIGN_P324_3_SIGNATURE_LENGTH`] bytes and the public
/// key exactly [`SQISIGN_P324_3_PUBLIC_KEY_LENGTH`] bytes; any other
/// length is rejected with [`VerifyError::LengthMismatch`].
pub fn verify_p324_3(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    check_lengths(
        pk,
        SQISIGN_P324_3_PUBLIC_KEY_LENGTH,
        sig,
        SQISIGN_P324_3_SIGNATURE_LENGTH,
    )?;
    // SAFETY: lengths are checked above and all pointers are valid
    // slice starts for the checked lengths; the FFI only reads.
    let ok = unsafe {
        sqisign_p324_3_verify(
            sig.as_ptr(),
            sig.len() as u64,
            msg.as_ptr(),
            msg.len() as u64,
            pk.as_ptr(),
        )
    };
    finish(ok)
}

/// Verifies a detached `SQIsign_p500_27` (NIST category 3) signature.
///
/// The upstream reference implementation requires the signature to be
/// exactly [`SQISIGN_P500_27_SIGNATURE_LENGTH`] bytes and the public
/// key exactly [`SQISIGN_P500_27_PUBLIC_KEY_LENGTH`] bytes; any other
/// length is rejected with [`VerifyError::LengthMismatch`].
pub fn verify_p500_27(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    check_lengths(
        pk,
        SQISIGN_P500_27_PUBLIC_KEY_LENGTH,
        sig,
        SQISIGN_P500_27_SIGNATURE_LENGTH,
    )?;
    // SAFETY: as with `verify_p324_3`, lengths are checked above and
    // the FFI only reads its inputs.
    let ok = unsafe {
        sqisign_p500_27_verify(
            sig.as_ptr(),
            sig.len() as u64,
            msg.as_ptr(),
            msg.len() as u64,
            pk.as_ptr(),
        )
    };
    finish(ok)
}

/// Verifies a detached `SQIsign_p664_17` (NIST category 5) signature.
///
/// The upstream reference implementation requires the signature to be
/// exactly [`SQISIGN_P664_17_SIGNATURE_LENGTH`] bytes and the public
/// key exactly [`SQISIGN_P664_17_PUBLIC_KEY_LENGTH`] bytes; any other
/// length is rejected with [`VerifyError::LengthMismatch`].
pub fn verify_p664_17(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    check_lengths(
        pk,
        SQISIGN_P664_17_PUBLIC_KEY_LENGTH,
        sig,
        SQISIGN_P664_17_SIGNATURE_LENGTH,
    )?;
    // SAFETY: as with `verify_p324_3`, lengths are checked above and
    // the FFI only reads its inputs.
    let ok = unsafe {
        sqisign_p664_17_verify(
            sig.as_ptr(),
            sig.len() as u64,
            msg.as_ptr(),
            msg.len() as u64,
            pk.as_ptr(),
        )
    };
    finish(ok)
}

/// Rejects non-exact key/signature lengths before touching the FFI.
fn check_lengths(pk: &[u8], pk_len: usize, sig: &[u8], sig_len: usize) -> Result<(), VerifyError> {
    if pk.len() != pk_len {
        return Err(VerifyError::LengthMismatch {
            expected: pk_len,
            got: pk.len(),
        });
    }
    if sig.len() != sig_len {
        return Err(VerifyError::LengthMismatch {
            expected: sig_len,
            got: sig.len(),
        });
    }
    Ok(())
}

/// Maps the C return convention (0 = success, nonzero = reject) onto
/// [`VerifyError`].
fn finish(code: c_int) -> Result<(), VerifyError> {
    if code == 0 {
        Ok(())
    } else {
        Err(VerifyError::InvalidSignature)
    }
}
