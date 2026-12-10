//! In-process helpers: standard keygen, dealer keygen, signing,
//! verification, and threshold signing for all twelve covered FIPS 205
//! parameter sets.
//!
//! [`threshold_sign`] drives the registered signing scheme through the
//! framework's in-process driver: every participating party receives
//! all shares, verifies them against their commitments, reconstructs
//! the seed, signs, self-verifies, and zeroizes. Honest coalitions
//! converge on the same standard signature.

use crate::dealer::DealerOutput;
use crate::error::{Error, Result, SLH_DSA_ERROR_BASE};
use crate::params::ParameterSet;
use crate::sig::KeypairOutput;

/// Run a standard SLH-DSA keygen for `params`.
///
/// Returns the standard FIPS 205 verification key (`PK.seed ‖ PK.root`)
/// and the `2n`-byte signing seed `(SK.seed ‖ SK.prf)`. The caller owns
/// the seed and should zeroize it ([`zeroize_seed`]) once a dealer
/// ceremony has consumed it.
///
/// # Errors
///
/// See [`crate::sig::keygen`].
pub fn keygen(params: ParameterSet) -> Result<KeypairOutput> {
    crate::sig::keygen(params)
}

/// Dealer-split an existing signing key for `party_count` parties at
/// threshold `threshold`.
///
/// `signing_seed` is the `2n`-byte `(SK.seed ‖ SK.prf)` buffer
/// ([`keygen`] emits) and `verification_key` its standard verification
/// key. Both are required because — unlike ML-KEM — an SLH-DSA
/// verification key is *not* derivable from the seed pair alone: the
/// public `PK.seed` is independent randomness, so sharing an existing
/// key must embed its actual key. Returns the verification key, the
/// per-party share blobs, and the commitment list. The returned blobs
/// plug directly into [`threshold_sign`].
///
/// # Errors
///
/// See [`crate::dealer::dealer_share`].
pub fn dealer_keygen(
    signing_seed: &[u8],
    verification_key: &[u8],
    params: ParameterSet,
    threshold: u32,
    party_count: u32,
) -> Result<DealerOutput> {
    crate::dealer::dealer_share(
        signing_seed,
        verification_key,
        params,
        threshold,
        party_count,
    )
}

/// Deterministically sign `message` with an existing signing seed — the
/// standard single-party path, used by the threshold combiner once it
/// has reconstructed the seed and available for comparisons against the
/// original key.
///
/// # Errors
///
/// See [`crate::sig::sign`].
pub fn sign(
    params: ParameterSet,
    signing_seed: &[u8],
    verification_key: &[u8],
    message: &[u8],
) -> Result<Vec<u8>> {
    crate::sig::sign(params, signing_seed, verification_key, message)
}

/// Verify a standard FIPS 205 signature with the standard verifier.
///
/// # Errors
///
/// See [`crate::sig::verify`].
pub fn verify(
    params: ParameterSet,
    verification_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    crate::sig::verify(params, verification_key, message, signature)
}

/// Threshold-sign `message` with `share_blobs` (T of N shares),
/// producing the standard FIPS 205 signature.
///
/// Every share blob is verified against its dealer commitment before it
/// contributes to the reconstruction; a tampered blob aborts the
/// ceremony. The reconstructed signing seed exists only inside the
/// driver sessions and is zeroized immediately after signing. The
/// produced signature is self-verified against the embedded verification
/// key before emission.
///
/// # Errors
///
/// [`Error::BelowThreshold`] when fewer than `threshold` shares are
/// supplied, and share/parameter/commitment errors for malformed or
/// inconsistent shares.
pub fn threshold_sign(share_blobs: &[Vec<u8>], threshold: u32, message: &[u8]) -> Result<Vec<u8>> {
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
    let signed = match confium_tc::inprocess::run_sign(
        params.scheme_name(),
        share_blobs,
        threshold,
        message,
    ) {
        Ok(signature) => signature,
        // Scheme failures carry this crate's sub-code in the
        // framework envelope; unwrap it so callers can identify the
        // cause by number instead of a flattened framework code.
        Err(confium_tc::Error::SchemeInternalError { code, .. })
            if code & SLH_DSA_ERROR_BASE == SLH_DSA_ERROR_BASE =>
        {
            return Err(Error::Framework { code });
        }
        Err(other) => return Err(Error::from(other)),
    };
    debug_assert_eq!(signed.len(), params.signature_size());
    Ok(signed)
}

/// Zeroize a caller-owned signing-seed buffer.
///
/// Provided so callers do not need a direct `zeroize` dependency for the
/// post-ceremony cleanup of key material they already hold.
pub fn zeroize_seed(seed: &mut [u8]) {
    crate::sig::zeroize_seed(seed);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// End-to-end: 2-of-3 with prefix and non-prefix subsets, against a
    /// key the slh-dsa crate itself verifies.
    #[test]
    fn end_to_end_two_of_three_all_subsets() {
        let params = ParameterSet::Shake128s;
        let keypair = keygen(params).expect("keygen");
        let mut seed = keypair.seed.clone();
        let output = dealer_keygen(&keypair.seed, &keypair.verification_key, params, 2, 3)
            .expect("dealer ceremony");
        zeroize_seed(&mut seed);

        let msg = b"in-process 2-of-3";
        for subset in [[0usize, 1], [1, 2], [0, 2]] {
            let blobs: Vec<Vec<u8>> = subset.iter().map(|&i| output.shares[i].clone()).collect();
            let signature = threshold_sign(&blobs, 2, msg).expect("threshold sign");
            verify(params, &output.verification_key, msg, &signature).expect("standard verify");
        }
    }
}
