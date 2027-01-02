//! In-process helpers: standard keygen, dealer keygen, encapsulation,
//! and threshold decapsulation for the three FIPS 207 parameter sets.
//!
//! [`threshold_decapsulate`] drives the registered decapsulation scheme
//! through the framework's in-process driver: every participating party
//! receives all shares, verifies them against their commitments,
//! reconstructs the seed, derives the decapsulation key, decapsulates,
//! and zeroizes. Honest coalitions converge on the same 32-byte shared
//! secret.

use crate::dealer::DealerOutput;
use crate::error::{Error, HQC_ERROR_BASE, Result};
use crate::kem::KeypairOutput;
use crate::params::{ParameterSet, SHARED_SECRET_SIZE};

/// Run a standard HQC keygen for `params`.
///
/// Returns the standard FIPS 207 encapsulation key and the 32-byte
/// key-generation seed. The caller owns the seed and should zeroize it
/// ([`zeroize_seed`]) once a dealer ceremony has consumed it.
///
/// # Errors
///
/// See [`crate::kem::keygen`].
pub fn keygen(params: ParameterSet) -> Result<KeypairOutput> {
    crate::kem::keygen(params)
}

/// Dealer-split an existing key-generation seed for `party_count`
/// parties at threshold `threshold`.
///
/// `keygen_seed` is the 32-byte seed ([`keygen`] emits). Returns the
/// standard encapsulation key, the per-party share blobs, and the
/// commitment list. The returned blobs plug directly into
/// [`threshold_decapsulate`].
///
/// # Errors
///
/// See [`crate::dealer::dealer_share`].
pub fn dealer_keygen(
    keygen_seed: &[u8],
    params: ParameterSet,
    threshold: u32,
    party_count: u32,
) -> Result<DealerOutput> {
    crate::dealer::dealer_share(keygen_seed, params, threshold, party_count)
}

/// Encapsulate a fresh shared secret to a standard FIPS 207
/// encapsulation key. Returns `(ciphertext, shared_secret)` — the
/// encryptor keeps the shared secret, the ciphertext travels to the
/// threshold holders.
///
/// # Errors
///
/// See [`crate::kem::encapsulate`].
pub fn encapsulate(params: ParameterSet, encapsulation_key: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    crate::kem::encapsulate(params, encapsulation_key)
}

/// Threshold-decapsulate `ciphertext` with `share_blobs` (T of N
/// shares), producing the standard 32-byte shared secret.
///
/// Every share blob is verified against its dealer commitment before it
/// contributes to the reconstruction; a tampered blob aborts the
/// ceremony. The reconstructed key-generation seed exists only inside
/// the driver sessions and is zeroized immediately after decapsulation.
///
/// # Implicit rejection
///
/// A corrupted *ciphertext* is not an error: decapsulation returns a
/// pseudorandom 32-byte value distinct from the encapsulated secret
/// (FIPS 207 implicit-rejection semantics inherited from the underlying
/// `hqc-kem` crate). The shared secret must be used with an
/// authenticated cipher (AEAD) or otherwise compared out of band.
///
/// # Errors
///
/// [`crate::Error::BelowThreshold`] when fewer than `threshold` shares
/// are supplied, and share/parameter/commitment errors for malformed or
/// inconsistent shares.
pub fn threshold_decapsulate(
    share_blobs: &[Vec<u8>],
    threshold: u32,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    if share_blobs.is_empty() {
        return Err(Error::MalformedShare("no shares supplied"));
    }
    if u32::try_from(share_blobs.len()).unwrap_or(u32::MAX) < threshold {
        return Err(Error::BelowThreshold {
            have: share_blobs.len(),
            need: threshold,
        });
    }
    // The first share names the parameter set and hence the scheme.
    let params = crate::dealer::parse_share(&share_blobs[0])?.params();
    let shared = match confium_tc::inprocess::run_sign(
        params.scheme_name(),
        share_blobs,
        threshold,
        ciphertext,
    ) {
        Ok(shared) => shared,
        // Scheme failures carry this crate's sub-code in the framework
        // envelope; unwrap it so callers can identify the cause by
        // number instead of a flattened framework code.
        Err(confium_tc::Error::SchemeInternalError { code, .. })
            if code & HQC_ERROR_BASE == HQC_ERROR_BASE =>
        {
            return Err(Error::Framework { code });
        }
        Err(other) => return Err(Error::from(other)),
    };
    debug_assert_eq!(shared.len(), SHARED_SECRET_SIZE);
    Ok(shared)
}

/// Zeroize a caller-owned key-generation-seed buffer.
///
/// Provided so callers do not need a direct `zeroize` dependency for the
/// post-ceremony cleanup of key material they already hold.
pub fn zeroize_seed(seed: &mut [u8]) {
    crate::kem::zeroize_seed(seed);
}
