//! Verify-only FFI bindings to the MAYO-C NIST Round 3 (on-ramp)
//! reference implementation.
//!
//! This is a private `-sys` crate: it vendors the official MAYO
//! reference C code (`upstream/`, Apache-2.0) at a pinned revision and
//! exposes a minimal, safe, verify-only Rust surface. The vendored
//! library is built in the upstream *dynamic parameters*
//! configuration, so all four parameter sets share one core;
//! verification dispatches on the exported parameter object for each
//! set. Signing is available in the vendored C but is deliberately not
//! exposed — Confium's on-ramp promise is verifier-only.
//!
//! # Upstream
//!
//! - Repository: <https://github.com/PQCMayo/MAYO-C>
//! - Pinned revision: `eb67d6afa1fa58c1f1cd56de39782531831a60d4`
//!   (2026-11-18)
//! - License: Apache-2.0 (see `upstream/LICENSE`)
//!
//! # Parameter sets
//!
//! | Set | NIST category | Public key | Signature |
//! |-----|--------------:|-----------:|----------:|
//! | MAYO-1 | 1 | [`MAYO_1_PUBLIC_KEY_LENGTH`] bytes | [`MAYO_1_SIGNATURE_LENGTH`] bytes |
//! | MAYO-2 | 1 | [`MAYO_2_PUBLIC_KEY_LENGTH`] bytes | [`MAYO_2_SIGNATURE_LENGTH`] bytes |
//! | MAYO-3 | 3 | [`MAYO_3_PUBLIC_KEY_LENGTH`] bytes | [`MAYO_3_SIGNATURE_LENGTH`] bytes |
//! | MAYO-5 | 5 | [`MAYO_5_PUBLIC_KEY_LENGTH`] bytes | [`MAYO_5_SIGNATURE_LENGTH`] bytes |
//!
//! Sizes are the upstream `CRYPTO_PUBLICKEYBYTES` / `CRYPTO_BYTES`
//! values from `src/mayo_<n>/api.h` at the pinned revision. MAYO
//! signatures are variable length (up to the maximum); the reference
//! NIST shim rejects any signature whose length differs from
//! `CRYPTO_BYTES`, and this wrapper keeps that strictness.

// This crate intentionally contains `unsafe`: the raw FFI
// declarations below. Every call site is documented, and the public
// surface is safe.
#![warn(missing_docs)]

use std::ffi::c_int;

/// Verification failure reported by the vendored reference code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    /// The signature does not verify under the public key.
    #[error("signature verification failed")]
    InvalidSignature,
    /// A key or signature length precondition was violated.
    #[error("input length mismatch: expected {expected}, got {got}")]
    LengthMismatch {
        /// Expected encoded length in bytes.
        expected: usize,
        /// Actual input length in bytes.
        got: usize,
    },
}

/// Opaque stand-in for the C `mayo_params_t` struct. The wrapper only
/// ever passes the address of an exported parameter object to the FFI;
/// it never dereferences the struct in Rust.
#[repr(C, align(8))]
struct MayoParams {
    _opaque: [u8; 0],
}

unsafe extern "C" {
    // Parameter objects exported by the vendored `params.c`, one per
    // MAYO parameter set.
    static MAYO_1: MayoParams;
    static MAYO_2: MayoParams;
    static MAYO_3: MayoParams;
    static MAYO_5: MayoParams;

    // upstream: include/mayo.h — `int mayo_verify(const mayo_params_t
    // *p, const unsigned char *m, size_t mlen, const unsigned char
    // *sig, const unsigned char *pk)`, returning MAYO_OK (0) or
    // MAYO_ERR (-1). Note: the core takes no signature length; the
    // exact-length check lives in the (uncompiled) NIST API shim and
    // is enforced in `verify` below instead.
    //
    // # Safety
    //
    // - `params` must be the address of one of the exported parameter
    //   objects above.
    // - `msg` must be valid for reads of `mlen` bytes, `sig` for the
    //   parameter set's exact signature length, `pk` for the
    //   parameter set's public-key length.
    // - The regions must not be mutably aliased during the call. The
    //   verification is a pure function of its inputs (no global
    //   mutable state on the verify path), so concurrent calls are
    //   safe.
    fn mayo_verify(
        params: *const MayoParams,
        msg: *const u8,
        mlen: usize,
        sig: *const u8,
        pk: *const u8,
    ) -> c_int;
}

/// Public-key length for MAYO-1 (NIST category 1).
pub const MAYO_1_PUBLIC_KEY_LENGTH: usize = 1456;
/// Maximum signature length for MAYO-1 (NIST category 1).
pub const MAYO_1_SIGNATURE_LENGTH: usize = 464;
/// Public-key length for MAYO-2 (NIST category 1).
pub const MAYO_2_PUBLIC_KEY_LENGTH: usize = 2928;
/// Maximum signature length for MAYO-2 (NIST category 1).
pub const MAYO_2_SIGNATURE_LENGTH: usize = 239;
/// Public-key length for MAYO-3 (NIST category 3).
pub const MAYO_3_PUBLIC_KEY_LENGTH: usize = 2986;
/// Maximum signature length for MAYO-3 (NIST category 3).
pub const MAYO_3_SIGNATURE_LENGTH: usize = 681;
/// Public-key length for MAYO-5 (NIST category 5).
pub const MAYO_5_PUBLIC_KEY_LENGTH: usize = 5554;
/// Maximum signature length for MAYO-5 (NIST category 5).
pub const MAYO_5_SIGNATURE_LENGTH: usize = 964;

/// Verifies a MAYO-1 (NIST category 1) signature.
///
/// Matching the upstream NIST API shim, the signature must be exactly
/// [`MAYO_1_SIGNATURE_LENGTH`] bytes and the public key exactly
/// [`MAYO_1_PUBLIC_KEY_LENGTH`] bytes; any other length is rejected
/// with [`VerifyError::LengthMismatch`].
pub fn verify_mayo_1(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    verify(
        mayo_1_params(),
        MAYO_1_PUBLIC_KEY_LENGTH,
        MAYO_1_SIGNATURE_LENGTH,
        pk,
        msg,
        sig,
    )
}

/// Returns the address of the exported MAYO-1 parameter object.
fn mayo_1_params() -> *const MayoParams {
    // `addr_of!` on an extern static only forms the address of the
    // exported symbol; it does not dereference.
    std::ptr::addr_of!(MAYO_1)
}

/// Returns the address of the exported MAYO-2 parameter object.
fn mayo_2_params() -> *const MayoParams {
    std::ptr::addr_of!(MAYO_2)
}

/// Returns the address of the exported MAYO-3 parameter object.
fn mayo_3_params() -> *const MayoParams {
    std::ptr::addr_of!(MAYO_3)
}

/// Returns the address of the exported MAYO-5 parameter object.
fn mayo_5_params() -> *const MayoParams {
    std::ptr::addr_of!(MAYO_5)
}

/// Verifies a MAYO-2 (NIST category 1) signature.
///
/// Matching the upstream NIST API shim, the signature must be exactly
/// [`MAYO_2_SIGNATURE_LENGTH`] bytes and the public key exactly
/// [`MAYO_2_PUBLIC_KEY_LENGTH`] bytes; any other length is rejected
/// with [`VerifyError::LengthMismatch`].
pub fn verify_mayo_2(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    verify(
        mayo_2_params(),
        MAYO_2_PUBLIC_KEY_LENGTH,
        MAYO_2_SIGNATURE_LENGTH,
        pk,
        msg,
        sig,
    )
}

/// Verifies a MAYO-3 (NIST category 3) signature.
///
/// Matching the upstream NIST API shim, the signature must be exactly
/// [`MAYO_3_SIGNATURE_LENGTH`] bytes and the public key exactly
/// [`MAYO_3_PUBLIC_KEY_LENGTH`] bytes; any other length is rejected
/// with [`VerifyError::LengthMismatch`].
pub fn verify_mayo_3(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    verify(
        mayo_3_params(),
        MAYO_3_PUBLIC_KEY_LENGTH,
        MAYO_3_SIGNATURE_LENGTH,
        pk,
        msg,
        sig,
    )
}

/// Verifies a MAYO-5 (NIST category 5) signature.
///
/// Matching the upstream NIST API shim, the signature must be exactly
/// [`MAYO_5_SIGNATURE_LENGTH`] bytes and the public key exactly
/// [`MAYO_5_PUBLIC_KEY_LENGTH`] bytes; any other length is rejected
/// with [`VerifyError::LengthMismatch`].
pub fn verify_mayo_5(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    verify(
        mayo_5_params(),
        MAYO_5_PUBLIC_KEY_LENGTH,
        MAYO_5_SIGNATURE_LENGTH,
        pk,
        msg,
        sig,
    )
}

/// Length-checks the inputs, dispatches to the core `mayo_verify` for
/// the given parameter object, and maps the C return convention
/// (0 = MAYO_OK, nonzero = MAYO_ERR) onto [`VerifyError`].
fn verify(
    params: *const MayoParams,
    pk_len: usize,
    sig_len: usize,
    pk: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> Result<(), VerifyError> {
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
    // SAFETY: `params` is the address of an exported parameter object
    // matching the checked lengths; the slices are valid for those
    // lengths and the FFI only reads its inputs.
    let ok = unsafe { mayo_verify(params, msg.as_ptr(), msg.len(), sig.as_ptr(), pk.as_ptr()) };
    if ok == 0 {
        Ok(())
    } else {
        Err(VerifyError::InvalidSignature)
    }
}
