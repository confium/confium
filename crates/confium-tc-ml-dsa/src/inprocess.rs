//! In-process helpers: dealer keygen and threshold signing for the
//! three parameter sets.
//!
//! [`threshold_sign`] drives the registered signing scheme through the
//! framework's in-process driver and transparently re-runs the ceremony
//! with fresh masks when the FIPS 204 rejection checks reject an
//! aggregate. Honest executions almost always accept on the first
//! attempt (the aggregate mask support is bounded by γ1−β), but a
//! byzantine participant or an unlucky boundary case triggers the
//! retry path, which is budgeted by [`MAX_SIGN_ATTEMPTS`].

use ml_dsa::MlDsaParams;
use zeroize::Zeroize;

use crate::dealer::{DealerOutput, dealer_share};
use crate::error::{Error, Result};
use crate::scheme::SchemeSet;

/// Maximum signing attempts before the restart budget is exhausted.
///
/// The honest acceptance probability is close to 1 per attempt, so this
/// bound is a denial-of-service guard rather than a cryptographic
/// parameter.
pub const MAX_SIGN_ATTEMPTS: u32 = 256;

/// Run a dealer ceremony for an existing expanded ML-DSA key.
///
/// Returns the per-party share blobs (index `i` carries x-coordinate
/// `i+1`), the standard ML-DSA public key, and the commitment list.
/// The caller owns `expanded_signing_key` and should zeroize it; the
/// dealer zeroizes every parsed copy.
///
/// # Errors
///
/// See [`crate::dealer::dealer_share`].
pub fn dealer_keygen<P: MlDsaParams>(
    expanded_signing_key: &[u8],
    threshold: u32,
    party_count: u32,
) -> Result<DealerOutput> {
    dealer_share::<P>(expanded_signing_key, threshold, party_count)
}

/// Threshold-sign `message` with `share_blobs` (T of N shares), producing
/// a standard FIPS 204 signature for the aggregate public key.
///
/// The signature verifies with the unmodified `ml_dsa` verifier using
/// the empty context (the same convention as `Verifier::verify`).
///
/// # Errors
///
/// [`Error::BelowThreshold`] when fewer than `threshold` shares are
/// supplied, protocol errors for malformed shares or messages,
/// [`Error::RejectionBudgetExhausted`] if every attempt is rejected, and
/// [`Error::AggregateVerificationFailed`] if the assembled signature
/// does not verify.
pub fn threshold_sign<P: SchemeSet>(
    share_blobs: &[Vec<u8>],
    threshold: u32,
    message: &[u8],
) -> Result<Vec<u8>> {
    if (share_blobs.len() as u32) < threshold {
        return Err(Error::BelowThreshold {
            have: share_blobs.len(),
            need: threshold,
        });
    }
    let restart_code = Error::RestartRequired.code();
    let mut attempts = 0u32;
    loop {
        attempts += 1;
        match confium_tc::inprocess::run_sign(P::SIGN_SCHEME, share_blobs, threshold, message) {
            Ok(signature) => return Ok(signature),
            Err(confium_tc::Error::SchemeInternalError { code, .. }) if code == restart_code => {
                if attempts >= MAX_SIGN_ATTEMPTS {
                    return Err(Error::RejectionBudgetExhausted { attempts });
                }
            }
            Err(confium_tc::Error::SchemeInternalError { code, .. })
                if code & crate::error::ML_DSA_ERROR_BASE == crate::error::ML_DSA_ERROR_BASE =>
            {
                return Err(Error::Framework { code });
            }
            Err(other) => return Err(other.into()),
        }
    }
}

/// Zeroize a caller-owned expanded key buffer.
///
/// Provided so callers do not need a direct `zeroize` dependency for the
/// post-ceremony cleanup of key material they already hold.
pub fn zeroize_expanded_key(key: &mut [u8]) {
    key.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroize_helper_clears_buffer() {
        let mut key = [7u8; 64];
        zeroize_expanded_key(&mut key);
        assert!(key.iter().all(|&b| b == 0));
    }
}
