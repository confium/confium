//! Proactive share refresh (Herzberg et al. 1995) for threshold SLH-DSA.
//!
//! Each party contributes, for every shared seed byte, the shares of the
//! all-zero secret: a degree-(T−1) polynomial over GF(2^8) with zero
//! constant term ([`crate::shamir::share`] over an all-zero seed). The
//! contributions are added (GF(2^8) addition) to the destination party's
//! share bytes. Because every polynomial evaluates to zero at x = 0, the
//! aggregate signing seed — and the standard verification key — are
//! unchanged, while a previously exposed share no longer combines with
//! the refreshed shares.
//!
//! Refreshing changes every party's share bytes, so the refreshed blobs
//! carry recomputed self-commitments and a new commitment-list digest:
//! [`refresh_share_blobs`] performs the round over the party share set at
//! once. The seed size is set-dependent (`2n` = 32/48/64 bytes), so the
//! parameter set is part of the contribution generator's input.

use zeroize::Zeroize;

use crate::dealer::{pack_share_blobs, parse_share};
use crate::error::{Error, Result};
use crate::params::ParameterSet;

/// One party's refresh contribution: the source party's zero-secret
/// share for the destination party (one GF(2^8) element per seed byte).
#[derive(Debug, Clone)]
pub struct RefreshContribution {
    /// Source party index (1-based).
    pub from_party: u32,
    /// Destination party index (1-based).
    pub to_party: u32,
    /// The contribution bytes.
    pub bytes: Vec<u8>,
}

/// Generate a refresh round: for each source party, a fresh per-byte
/// degree-(T−1) polynomial over GF(2^8) with zero constant term,
/// evaluated at every party index `1..=N`.
///
/// # Errors
///
/// [`Error::RosterConfig`] for an invalid threshold/roster and
/// [`Error::Randomness`] if the OS randomness source fails.
pub fn generate_refresh_contributions(
    params: ParameterSet,
    threshold: u32,
    party_count: u32,
) -> Result<Vec<RefreshContribution>> {
    let zero = vec![0u8; params.seed_size()];
    let parties = usize::try_from(party_count).map_err(|_| Error::RosterConfig("party count"))?;
    let mut out = Vec::with_capacity(parties * parties);
    for from in 1..=party_count {
        let rows = crate::shamir::share(&zero, threshold, party_count)?;
        for (to, row) in rows.into_iter().enumerate() {
            out.push(RefreshContribution {
                from_party: from,
                to_party: to as u32 + 1,
                bytes: row,
            });
        }
    }
    Ok(out)
}

/// Apply a refresh round to every party's share blob.
///
/// `share_blobs` is in party order (party `i` carries index `i + 1`), as
/// returned by [`crate::dealer::dealer_share`]. Returns the refreshed
/// blobs in the same order, with recomputed self-commitments and the new
/// commitment-list digest.
///
/// # Errors
///
/// [`Error::MalformedShare`] / [`Error::ShareCommitmentMismatch`] when a
/// blob does not parse, [`Error::InvalidSeedLength`] for contribution
/// bytes of the wrong length, [`Error::ShareThresholdMismatch`] or
/// [`Error::SharePartyIndexMismatch`] when the roster disagrees with the
/// blobs.
pub fn refresh_share_blobs(
    share_blobs: &[Vec<u8>],
    threshold: u32,
    contributions: &[RefreshContribution],
) -> Result<Vec<Vec<u8>>> {
    if share_blobs.is_empty() {
        return Err(Error::RosterConfig("empty share set"));
    }
    let party_count = u32::try_from(share_blobs.len()).expect("bounded by the roster");
    let mut new_rows: Vec<Vec<u8>> = Vec::with_capacity(share_blobs.len());
    let mut params = None;
    let mut verification_key: Option<Vec<u8>> = None;

    for (position, blob) in share_blobs.iter().enumerate() {
        let share = parse_share(blob)?;
        let expected_index = u16::try_from(position + 1).expect("party count bounded at 255");
        if share.party_index() != expected_index {
            return Err(Error::SharePartyIndexMismatch {
                share_index: share.party_index(),
                session_index: expected_index,
            });
        }
        if share.threshold() != threshold {
            return Err(Error::ShareThresholdMismatch {
                share_threshold: share.threshold(),
                session_threshold: threshold,
            });
        }
        match (&params, &verification_key) {
            (None, None) => {
                params = Some(share.params());
                verification_key = Some(share.verification_key().to_vec());
            }
            (Some(p), Some(vk)) => {
                if *p != share.params() || vk.as_slice() != share.verification_key() {
                    return Err(Error::ShareListMismatch(
                        "shares disagree on parameter set or verification key",
                    ));
                }
            }
            _ => unreachable!(),
        }
        let mut row = share.share_bytes().to_vec();
        for c in contributions {
            if c.to_party != u32::from(expected_index) {
                continue;
            }
            if c.bytes.len() != row.len() {
                return Err(Error::InvalidSeedLength {
                    expected: row.len(),
                    found: c.bytes.len(),
                });
            }
            for (b, offset) in row.iter_mut().zip(&c.bytes) {
                *b ^= offset;
            }
        }
        new_rows.push(row);
    }

    let params = params.expect("non-empty share set");
    let verification_key = verification_key.expect("non-empty share set");
    let out = pack_share_blobs(params, threshold, party_count, &verification_key, &new_rows);
    for row in &mut new_rows {
        row.zeroize();
    }
    Ok(out.shares)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dealer::verify_against_commitment_list;
    use crate::inprocess;

    #[test]
    fn refresh_preserves_threshold_signing() {
        let params = ParameterSet::Shake128s;
        let keypair = inprocess::keygen(params).expect("keygen");
        let out = inprocess::dealer_keygen(&keypair.seed, &keypair.verification_key, params, 2, 3)
            .expect("dealer");

        let contributions = generate_refresh_contributions(params, 2, 3).expect("contributions");
        let refreshed = refresh_share_blobs(&out.shares, 2, &contributions).expect("refresh");
        assert_ne!(refreshed[0], out.shares[0], "share must change");

        // The refreshed blobs carry fresh commitments and a valid list digest.
        let parsed: Vec<crate::dealer::PartyShare> = refreshed
            .iter()
            .map(|b| parse_share(b).expect("parse"))
            .collect();
        let commitments: Vec<[u8; 32]> = parsed.iter().map(|s| *s.commitment()).collect();
        assert_ne!(commitments, out.commitments, "commitments must change");
        for share in &parsed {
            verify_against_commitment_list(share, &commitments).expect("new list");
        }

        let message = b"confium slh-dsa refresh test";
        let signature =
            inprocess::threshold_sign(&refreshed[..2], 2, message).expect("threshold sign");
        inprocess::verify(params, &out.verification_key, message, &signature)
            .expect("refresh preserves the verification key");

        // A stale share mixed with a refreshed one cannot combine.
        let mixed =
            inprocess::threshold_sign(&[out.shares[0].clone(), refreshed[1].clone()], 2, message);
        let ok = match mixed {
            Ok(sig) => inprocess::verify(params, &out.verification_key, message, &sig).is_ok(),
            Err(_) => false,
        };
        assert!(!ok, "stale share must not combine");
    }
}
