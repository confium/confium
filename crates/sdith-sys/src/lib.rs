//! Verify-only FFI bindings to the SDitH NIST Round 3 (on-ramp)
//! reference implementation.
//!
//! This is a private `-sys` crate: it vendors the official SDitH
//! reference C code (`upstream/`, Apache-2.0) at a pinned revision and
//! exposes a minimal, safe, verify-only Rust surface. The vendored
//! library is built in its portable reference-only configuration, so
//! all twelve parameter sets share one core and verification dispatches
//! on the exported parameter object. Signing is available in the
//! vendored C but is deliberately not exposed — Confium's on-ramp
//! promise is verifier-only.
//!
//! # Upstream
//!
//! - Repository: <https://github.com/sdith/sdith>
//! - Pinned revision: `ce7adf06476674d4ff990f378f83f9981cd6745b`
//! - License: Apache-2.0 (see `upstream/LICENSE`)

// This crate intentionally contains `unsafe`: the raw FFI declarations
// below. Every call site is documented, and the public surface is safe.
#![warn(missing_docs)]

use std::ffi::c_uchar;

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
    /// The reference implementation reported a scratch-space size that
    /// does not fit into `usize` on this target.
    #[error("verification scratch space does not fit in usize")]
    TmpSpaceTooLarge,
}

/// One of the twelve SDitH Round 3 parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Set {
    /// SDiTH-CAT1-SHORT (NIST category 1, compact signature).
    Cat1Short,
    /// SDiTH-CAT1-SHORT-CIPHERPOW (category 1, proof-of-work variant).
    Cat1ShortCipherpow,
    /// SDiTH-CAT1-FAST (category 1, fast verification).
    Cat1Fast,
    /// SDiTH-CAT1-FAST-CIPHERPOW (category 1, fast, proof-of-work).
    Cat1FastCipherpow,
    /// SDiTH-CAT3-SHORT (NIST category 3, compact signature).
    Cat3Short,
    /// SDiTH-CAT3-SHORT-CIPHERPOW (category 3, proof-of-work variant).
    Cat3ShortCipherpow,
    /// SDiTH-CAT3-FAST (category 3, fast verification).
    Cat3Fast,
    /// SDiTH-CAT3-FAST-CIPHERPOW (category 3, fast, proof-of-work).
    Cat3FastCipherpow,
    /// SDiTH-CAT5-SHORT (NIST category 5, compact signature).
    Cat5Short,
    /// SDiTH-CAT5-SHORT-CIPHERPOW (category 5, proof-of-work variant).
    Cat5ShortCipherpow,
    /// SDiTH-CAT5-FAST (category 5, fast verification).
    Cat5Fast,
    /// SDiTH-CAT5-FAST-CIPHERPOW (category 5, fast, proof-of-work).
    Cat5FastCipherpow,
}

impl Set {
    /// All twelve parameter sets, in upstream order.
    pub const ALL: [Set; 12] = [
        Set::Cat1Short,
        Set::Cat1ShortCipherpow,
        Set::Cat1Fast,
        Set::Cat1FastCipherpow,
        Set::Cat3Short,
        Set::Cat3ShortCipherpow,
        Set::Cat3Fast,
        Set::Cat3FastCipherpow,
        Set::Cat5Short,
        Set::Cat5ShortCipherpow,
        Set::Cat5Fast,
        Set::Cat5FastCipherpow,
    ];

    /// The official `CRYPTO_ALGNAME` for this set.
    #[must_use]
    pub const fn algorithm(self) -> &'static str {
        match self {
            Set::Cat1Short => "SDiTH-CAT1-SHORT",
            Set::Cat1ShortCipherpow => "SDiTH-CAT1-SHORT-CIPHERPOW",
            Set::Cat1Fast => "SDiTH-CAT1-FAST",
            Set::Cat1FastCipherpow => "SDiTH-CAT1-FAST-CIPHERPOW",
            Set::Cat3Short => "SDiTH-CAT3-SHORT",
            Set::Cat3ShortCipherpow => "SDiTH-CAT3-SHORT-CIPHERPOW",
            Set::Cat3Fast => "SDiTH-CAT3-FAST",
            Set::Cat3FastCipherpow => "SDiTH-CAT3-FAST-CIPHERPOW",
            Set::Cat5Short => "SDiTH-CAT5-SHORT",
            Set::Cat5ShortCipherpow => "SDiTH-CAT5-SHORT-CIPHERPOW",
            Set::Cat5Fast => "SDiTH-CAT5-FAST",
            Set::Cat5FastCipherpow => "SDiTH-CAT5-FAST-CIPHERPOW",
        }
    }

    /// Encoded public-key length in bytes for this set.
    #[must_use]
    pub const fn public_key_length(self) -> usize {
        match self {
            Set::Cat1Short | Set::Cat1ShortCipherpow | Set::Cat1Fast | Set::Cat1FastCipherpow => 70,
            Set::Cat3Short | Set::Cat3ShortCipherpow | Set::Cat3Fast | Set::Cat3FastCipherpow => 98,
            Set::Cat5Short | Set::Cat5ShortCipherpow | Set::Cat5Fast | Set::Cat5FastCipherpow => {
                132
            }
        }
    }

    /// Encoded signature length in bytes for this set.
    #[must_use]
    pub const fn signature_length(self) -> usize {
        match self {
            Set::Cat1Short | Set::Cat1ShortCipherpow => 3721,
            Set::Cat1Fast => 4914,
            Set::Cat1FastCipherpow => 4643,
            Set::Cat3Short | Set::Cat3ShortCipherpow => 8484,
            Set::Cat3Fast => 10852,
            Set::Cat3FastCipherpow => 10452,
            Set::Cat5Short | Set::Cat5ShortCipherpow => 15147,
            Set::Cat5Fast | Set::Cat5FastCipherpow => 19144,
        }
    }

    /// Address of the exported `signature_parameters` object.
    fn params(self) -> *const SignatureParameters {
        match self {
            Set::Cat1Short => std::ptr::addr_of!(CAT1_SHORT_PARAMETERS),
            Set::Cat1ShortCipherpow => std::ptr::addr_of!(CAT1_SHORT_CIPHERPOW_PARAMETERS),
            Set::Cat1Fast => std::ptr::addr_of!(CAT1_FAST_PARAMETERS),
            Set::Cat1FastCipherpow => std::ptr::addr_of!(CAT1_FAST_CIPHERPOW_PARAMETERS),
            Set::Cat3Short => std::ptr::addr_of!(CAT3_SHORT_PARAMETERS),
            Set::Cat3ShortCipherpow => std::ptr::addr_of!(CAT3_SHORT_CIPHERPOW_PARAMETERS),
            Set::Cat3Fast => std::ptr::addr_of!(CAT3_FAST_PARAMETERS),
            Set::Cat3FastCipherpow => std::ptr::addr_of!(CAT3_FAST_CIPHERPOW_PARAMETERS),
            Set::Cat5Short => std::ptr::addr_of!(CAT5_SHORT_PARAMETERS),
            Set::Cat5ShortCipherpow => std::ptr::addr_of!(CAT5_SHORT_CIPHERPOW_PARAMETERS),
            Set::Cat5Fast => std::ptr::addr_of!(CAT5_FAST_PARAMETERS),
            Set::Cat5FastCipherpow => std::ptr::addr_of!(CAT5_FAST_CIPHERPOW_PARAMETERS),
        }
    }
}

/// Opaque stand-in for the C `signature_parameters` struct. The
/// wrapper only ever passes the address of an exported parameter object
/// to the FFI; it never dereferences the struct in Rust.
#[repr(C, align(8))]
struct SignatureParameters {
    _opaque: [u8; 0],
}

unsafe extern "C" {
    static CAT1_SHORT_PARAMETERS: SignatureParameters;
    static CAT1_SHORT_CIPHERPOW_PARAMETERS: SignatureParameters;
    static CAT1_FAST_PARAMETERS: SignatureParameters;
    static CAT1_FAST_CIPHERPOW_PARAMETERS: SignatureParameters;
    static CAT3_SHORT_PARAMETERS: SignatureParameters;
    static CAT3_SHORT_CIPHERPOW_PARAMETERS: SignatureParameters;
    static CAT3_FAST_PARAMETERS: SignatureParameters;
    static CAT3_FAST_CIPHERPOW_PARAMETERS: SignatureParameters;
    static CAT5_SHORT_PARAMETERS: SignatureParameters;
    static CAT5_SHORT_CIPHERPOW_PARAMETERS: SignatureParameters;
    static CAT5_FAST_PARAMETERS: SignatureParameters;
    static CAT5_FAST_CIPHERPOW_PARAMETERS: SignatureParameters;

    // upstream: src/sdith_signature.h
    // `uint64_t sdith_public_key_bytes(const signature_parameters*)`
    fn sdith_public_key_bytes(params: *const SignatureParameters) -> u64;
    // `uint64_t sdith_signature_bytes(const signature_parameters*)`
    fn sdith_signature_bytes(params: *const SignatureParameters) -> u64;
    // `uint64_t sdith_verify_tmp_bytes(const signature_parameters*)`
    fn sdith_verify_tmp_bytes(params: *const SignatureParameters) -> u64;
    // `uint8_t sdith_verify(const signature_parameters*, const void*
    //   signature, const void* message, uint64_t message_bytes,
    //   const void* pkey, uint8_t* tmp_space)` returning 1 on success.
    fn sdith_verify(
        params: *const SignatureParameters,
        signature: *const c_uchar,
        message: *const c_uchar,
        message_bytes: u64,
        pkey: *const c_uchar,
        tmp_space: *mut c_uchar,
    ) -> c_uchar;
}

/// Returns the public-key length reported by the vendored library.
#[must_use]
pub fn public_key_bytes(set: Set) -> usize {
    // SAFETY: `set.params()` is the address of an exported parameter
    // object; the C function only reads it.
    usize::try_from(unsafe { sdith_public_key_bytes(set.params()) }).unwrap_or(usize::MAX)
}

/// Returns the signature length reported by the vendored library.
#[must_use]
pub fn signature_bytes(set: Set) -> usize {
    // SAFETY: `set.params()` is the address of an exported parameter
    // object; the C function only reads it.
    usize::try_from(unsafe { sdith_signature_bytes(set.params()) }).unwrap_or(usize::MAX)
}

/// Verifies an SDitH signature under the encoded public key `pk`.
///
/// The inputs must match the parameter set's exact encoded lengths;
/// any other length is rejected with [`VerifyError::LengthMismatch`].
/// Returns `Ok(())` iff the signature verifies over `msg` under `pk`.
pub fn verify(set: Set, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    let pk_len = set.public_key_length();
    if pk.len() != pk_len {
        return Err(VerifyError::LengthMismatch {
            expected: pk_len,
            got: pk.len(),
        });
    }
    let sig_len = set.signature_length();
    if sig.len() != sig_len {
        return Err(VerifyError::LengthMismatch {
            expected: sig_len,
            got: sig.len(),
        });
    }
    let params = set.params();
    // SAFETY: `params` is a valid exported parameter object.
    let tmp_bytes = usize::try_from(unsafe { sdith_verify_tmp_bytes(params) })
        .map_err(|_| VerifyError::TmpSpaceTooLarge)?;
    let mut tmp = vec![0u8; tmp_bytes];
    let message_bytes = u64::try_from(msg.len()).map_err(|_| VerifyError::TmpSpaceTooLarge)?;
    // SAFETY: all slices are valid for their checked lengths, `params`
    // is the exported parameter object, and `tmp` is at least the
    // library-reported scratch-space size. The verify path is pure over
    // its inputs, so concurrent calls with distinct scratch buffers are
    // safe.
    let ok = unsafe {
        sdith_verify(
            params,
            sig.as_ptr(),
            msg.as_ptr(),
            message_bytes,
            pk.as_ptr(),
            tmp.as_mut_ptr(),
        )
    };
    if ok == 1 {
        Ok(())
    } else {
        Err(VerifyError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_lengths_match_the_reference_library() {
        for set in Set::ALL {
            assert_eq!(
                set.public_key_length(),
                public_key_bytes(set),
                "{} public key length",
                set.algorithm()
            );
            assert_eq!(
                set.signature_length(),
                signature_bytes(set),
                "{} signature length",
                set.algorithm()
            );
        }
    }

    #[test]
    fn rejects_wrong_lengths_and_zero_signature() {
        let pk = vec![0u8; 70];
        let sig = vec![0u8; 3721];
        assert!(matches!(
            verify(Set::Cat1Short, &pk[..69], b"m", &sig),
            Err(VerifyError::LengthMismatch {
                expected: 70,
                got: 69
            })
        ));
        assert!(matches!(
            verify(Set::Cat1Short, &pk, b"m", &sig[..3720]),
            Err(VerifyError::LengthMismatch {
                expected: 3721,
                got: 3720
            })
        ));
        assert_eq!(
            verify(Set::Cat1Short, &pk, b"m", &sig),
            Err(VerifyError::InvalidSignature)
        );
    }
}
