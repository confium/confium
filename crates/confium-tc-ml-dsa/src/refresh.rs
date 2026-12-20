//! Proactive share refresh (Herzberg et al. 1995) for threshold ML-DSA.
//!
//! Each party contributes, for every coefficient of its shared s1, s2 and
//! t0 polynomials, a degree-(T−1) polynomial over Z_q with zero constant
//! term (the coefficient-wise share of the all-zero vectors, via
//! [`crate::dealer`]'s internal `share_vector`). Contributions are added
//! coefficient-wise (mod q) to the destination party's share polynomials.
//! Because every polynomial evaluates to zero at x = 0, the aggregate key
//! — and the standard ML-DSA public key — are unchanged, while a
//! previously exposed share no longer combines with the refreshed ones.
//!
//! Refreshing changes every party's share coefficients, so the refreshed
//! blobs carry recomputed self-commitments and a new commitment-list
//! digest: [`refresh_share_blobs`] performs the round over the party
//! share set at once.

use ml_dsa::MlDsaParams;
use zeroize::Zeroize;

use crate::dealer::{
    DOMAIN_DIGEST, HEADER_LEN, RandomCoefficients, SHARE_MAGIC, SHARE_VERSION, commitment_for,
    encode_share_vector, parse_share, share_vector,
};
use crate::error::{Error, Result};
use crate::hash::shake256_parts;
use crate::params::Params;
use crate::poly::{N, Poly, poly_add};

/// One party's refresh contribution: the source party's zero-secret
/// shares of s1, s2 and t0 for the destination party.
#[derive(Debug, Clone)]
pub struct RefreshContribution {
    /// Source party index (1-based).
    pub from_party: u32,
    /// Destination party index (1-based).
    pub to_party: u32,
    /// Zero-share of s1.
    pub s1: Vec<Poly>,
    /// Zero-share of s2.
    pub s2: Vec<Poly>,
    /// Zero-share of t0.
    pub t0: Vec<Poly>,
}

/// Generate a refresh round for parameter set `P`: for each source party,
/// fresh coefficient-wise zero-secret shares of s1, s2 and t0 across all
/// party indices.
///
/// # Errors
///
/// [`Error::RosterConfig`] for an invalid threshold/roster and
/// [`Error::Randomness`] if the OS randomness source fails.
pub fn generate_refresh_contributions<P: MlDsaParams>(
    threshold: u32,
    party_count: u32,
) -> Result<Vec<RefreshContribution>> {
    if threshold == 0 {
        return Err(Error::RosterConfig("threshold must be at least 1"));
    }
    if threshold > party_count {
        return Err(Error::RosterConfig("threshold exceeds party count"));
    }
    let params = Params::of::<P>();
    let zero_s1 = vec![[0u32; N]; params.l];
    let zero_s2 = vec![[0u32; N]; params.k];
    let zero_t0 = vec![[0u32; N]; params.k];
    let parties = usize::try_from(party_count).expect("fits usize");
    let mut rng = RandomCoefficients::new()?;
    let mut out = Vec::with_capacity(parties * parties);
    for from in 1..=party_count {
        let s1_rows = share_vector(&zero_s1, threshold, party_count, &mut rng)?;
        let s2_rows = share_vector(&zero_s2, threshold, party_count, &mut rng)?;
        let t0_rows = share_vector(&zero_t0, threshold, party_count, &mut rng)?;
        for to in 1..=party_count {
            let idx = usize::try_from(to - 1).expect("fits usize");
            out.push(RefreshContribution {
                from_party: from,
                to_party: to,
                s1: s1_rows[idx].clone(),
                s2: s2_rows[idx].clone(),
                t0: t0_rows[idx].clone(),
            });
        }
    }
    Ok(out)
}

fn add_vectors(target: &mut [Poly], addition: &[Poly]) -> Result<()> {
    if addition.len() != target.len() {
        return Err(Error::MalformedShare(
            "refresh contribution shape does not match the share",
        ));
    }
    for (dst, src) in target.iter_mut().zip(addition) {
        *dst = poly_add(dst, src);
    }
    Ok(())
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
/// blob does not parse, [`Error::ShareThresholdMismatch`] or
/// [`Error::SharePartyIndexMismatch`] when the roster disagrees with the
/// blobs.
pub fn refresh_share_blobs<P: MlDsaParams>(
    share_blobs: &[Vec<u8>],
    threshold: u32,
    contributions: &[RefreshContribution],
) -> Result<Vec<Vec<u8>>> {
    if share_blobs.is_empty() {
        return Err(Error::RosterConfig("empty share set"));
    }
    let params = Params::of::<P>();
    let party_count = u32::try_from(share_blobs.len()).expect("party count fits u32");

    let mut new_s1: Vec<Vec<Poly>> = Vec::with_capacity(share_blobs.len());
    let mut new_s2: Vec<Vec<Poly>> = Vec::with_capacity(share_blobs.len());
    let mut new_t0: Vec<Vec<Poly>> = Vec::with_capacity(share_blobs.len());
    let mut public_key: Option<Vec<u8>> = None;

    for (position, blob) in share_blobs.iter().enumerate() {
        let share = parse_share::<P>(blob)?;
        let expected_index = u16::try_from(position + 1).expect("party count fits u16");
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
        if share.party_count() != party_count {
            return Err(Error::SharePartyCountMismatch {
                share_party_count: share.party_count(),
                session_party_count: party_count,
            });
        }
        match &public_key {
            None => public_key = Some(share.public_key().to_vec()),
            Some(pk) => {
                if pk.as_slice() != share.public_key() {
                    return Err(Error::MalformedShare("shares disagree on the public key"));
                }
            }
        }

        let mut s1 = share.s1.clone();
        let mut s2 = share.s2.clone();
        let mut t0 = share.t0.clone();
        for c in contributions {
            if c.to_party != u32::from(expected_index) {
                continue;
            }
            add_vectors(&mut s1, &c.s1)?;
            add_vectors(&mut s2, &c.s2)?;
            add_vectors(&mut t0, &c.t0)?;
        }
        new_s1.push(s1);
        new_s2.push(s2);
        new_t0.push(t0);
    }

    let public_key = public_key.expect("non-empty share set");
    let mut commitments = Vec::with_capacity(share_blobs.len());
    let mut blobs = Vec::with_capacity(share_blobs.len());
    for party in 0..share_blobs.len() {
        let x = u16::try_from(party + 1).expect("party count fits u16");
        let s1_bytes = encode_share_vector(&params, &new_s1[party]);
        let s2_bytes = encode_share_vector(&params, &new_s2[party]);
        let t0_bytes = encode_share_vector(&params, &new_t0[party]);
        let commitment = commitment_for(
            params.tag,
            threshold,
            party_count,
            x,
            &public_key,
            &s1_bytes,
            &s2_bytes,
            &t0_bytes,
        );
        commitments.push(commitment);

        let mut blob = Vec::with_capacity(
            HEADER_LEN + public_key.len() + s1_bytes.len() + s2_bytes.len() + t0_bytes.len(),
        );
        blob.extend_from_slice(&SHARE_MAGIC);
        blob.push(SHARE_VERSION);
        blob.push(params.tag);
        blob.extend_from_slice(
            &u16::try_from(threshold)
                .expect("threshold fits")
                .to_be_bytes(),
        );
        blob.extend_from_slice(
            &u16::try_from(party_count)
                .expect("count fits")
                .to_be_bytes(),
        );
        blob.extend_from_slice(&x.to_be_bytes());
        blob.extend_from_slice(&commitment);
        blob.extend_from_slice(&[0u8; 32]); // digest patched after the loop
        blob.extend_from_slice(&public_key);
        blob.extend_from_slice(&s1_bytes);
        blob.extend_from_slice(&s2_bytes);
        blob.extend_from_slice(&t0_bytes);
        blobs.push(blob);
    }

    for vector in new_s1
        .iter_mut()
        .chain(new_s2.iter_mut())
        .chain(new_t0.iter_mut())
    {
        vector.zeroize();
    }

    let digest = shake256_parts(DOMAIN_DIGEST, &commitments);
    let digest_offset = HEADER_LEN - 32;
    for blob in &mut blobs {
        blob[digest_offset..digest_offset + 32].copy_from_slice(&digest);
    }
    Ok(blobs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inprocess;
    use ml_dsa::{
        EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, SigningKey, VerifyingKey,
    };

    fn expanded<P: MlDsaParams>(seed: u8) -> Vec<u8> {
        let ssk = SigningKey::<P>::from_seed(&[seed; 32].into());
        #[allow(deprecated)]
        ssk.expanded_key().to_expanded().to_vec()
    }

    #[test]
    fn refresh_preserves_threshold_signing() {
        let out = inprocess::dealer_keygen::<MlDsa65>(&expanded::<MlDsa65>(7), 2, 3)
            .expect("dealer ceremony");
        let contributions = generate_refresh_contributions::<MlDsa65>(2, 3).expect("contributions");
        let refreshed =
            refresh_share_blobs::<MlDsa65>(&out.shares, 2, &contributions).expect("refresh");
        assert_ne!(refreshed[0], out.shares[0], "share must change");

        // The refreshed blobs carry fresh commitments and a valid list digest.
        let parsed: Vec<crate::dealer::PartyShare> = refreshed
            .iter()
            .map(|b| parse_share::<MlDsa65>(b).expect("parse"))
            .collect();
        let commitments: Vec<[u8; 32]> = parsed.iter().map(|s| *s.commitment()).collect();
        assert_ne!(commitments, out.commitments, "commitments must change");
        let digest = shake256_parts(DOMAIN_DIGEST, &commitments);
        for share in &parsed {
            assert_eq!(share.commitment_digest(), &digest);
        }

        let msg = b"confium ml-dsa refresh test";
        let sig_bytes =
            inprocess::threshold_sign::<MlDsa65>(&refreshed[..2], 2, msg).expect("threshold sign");
        let pk: EncodedVerifyingKey<MlDsa65> =
            out.public_key.as_slice().try_into().expect("pk size");
        let vk = VerifyingKey::<MlDsa65>::decode(&pk);
        let sig: EncodedSignature<MlDsa65> = sig_bytes.as_slice().try_into().expect("sig size");
        let sig = Signature::<MlDsa65>::decode(&sig).expect("decode signature");
        assert!(
            vk.verify_with_context(msg, &[], &sig),
            "refresh preserves the public key"
        );

        // A stale share mixed with a refreshed one cannot combine.
        if let Ok(signature) = inprocess::threshold_sign::<MlDsa65>(
            &[out.shares[0].clone(), refreshed[1].clone()],
            2,
            msg,
        ) && let Ok(enc) = EncodedSignature::<MlDsa65>::try_from(signature.as_slice())
            && let Some(mixed_sig) = Signature::<MlDsa65>::decode(&enc)
        {
            assert!(
                !vk.verify_with_context(msg, &[], &mixed_sig),
                "stale share must not combine"
            );
        }
    }
}
