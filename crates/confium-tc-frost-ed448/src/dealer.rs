//! Dealer-mode sharing of an **existing** Ed448 secret scalar.
//!
//! The interactive DKG in [`crate::dkg`] generates a *fresh* threshold
//! key. The dealer ceremony here serves the other deployment story: a key
//! already exists (e.g. the Ed448 component of an RNP 0.19 release key,
//! ML-DSA-87+Ed448 per RFC 9980 / OpenPGP v6) and a trusted dealer
//! distributes Shamir shares of it so any `T` of `N` parties can sign
//! with FROST while the aggregate public key — and therefore every
//! signature — stays identical to the original key's.
//!
//! The dealer holds the Ed448 secret scalar (RFC 8032 §5.2.5, the pruned
//! 57-octet value) and:
//!
//! - builds a degree-`T-1` polynomial `f(X) = s + a_1·X + … + a_{T-1}·X^{T-1}`
//!   whose constant term is the existing scalar;
//! - publishes a Feldman commitment list `C_k = a_k · B` so every party
//!   can verify its share `f(i)` against `f(i)·B == Σ_k i^k · C_k`;
//! - hands party `i` (1-indexed) its share `f(i)`.
//!
//! The aggregate public key `A = s·B` is unchanged: signatures produced
//! by any `T` participants verify with an unmodified RFC 8032 verifier.
//!
//! The dealer output blobs use the same length-prefixed shape as the
//! [`crate::dkg`] output (`pubkey_len ‖ pubkey ‖ share_len ‖ share`), so
//! they plug directly into a `FROST-ed448` signing session's
//! [`confium_tc::SessionParams::local_share`].
//!
//! Like the ML-DSA dealer ceremony, this models an **air-gapped dealer**:
//! the dealer is the only holder of the full scalar and zeroizes its
//! working copy once the shares are produced. In a real deployment the
//! scalar reaches the dealer over an out-of-band secure channel.

use ed448_goldilocks::Scalar;
use zeroize::Zeroize;

use crate::error::{CODE_ROSTER_CONFIG, FrostError, Result};
use crate::group;
use crate::polynomial::{CommitmentList, Polynomial};

/// Output of a dealer ceremony.
#[derive(Debug, Clone)]
pub struct DealerOutput {
    /// Per-party share blobs in roster order (party `i` = index `i + 1`).
    /// Each blob is a DKG-format `(pubkey ‖ share)` pair that feeds a
    /// `FROST-ed448` signing session directly.
    pub shares: Vec<Vec<u8>>,
    /// The Ed448 encoded public key `A = s·B` (57 bytes). Identical to
    /// the original key's public key.
    pub public_key: [u8; group::ELEMENT_BYTES],
    /// Feldman commitment list `C_k = a_k · B` for every coefficient of
    /// the splitting polynomial (`C_0 = A`). Parties verify their share
    /// fragment against this list before accepting it.
    pub commitments: Vec<[u8; group::ELEMENT_BYTES]>,
}

/// Split an existing Ed448 secret scalar into `party_count` Shamir shares
/// against a `threshold`.
///
/// `secret_scalar` must be the canonical 57-byte RFC 8032 encoding of the
/// key's secret scalar (see [`crate::group::scalar_from_seed`] for the
/// RFC 8032 §5.2.5 derivation from a 57-byte seed). The dealer zeroizes
/// every parsed copy before returning.
///
/// # Errors
///
/// [`FrostError::MalformedShare`] if the scalar encoding is not exactly
/// 57 canonical bytes; [`FrostError::RosterConfig`] if the threshold /
/// party count combination is invalid.
pub fn share_secret(
    secret_scalar: &[u8],
    threshold: u32,
    party_count: u32,
) -> Result<DealerOutput> {
    if threshold == 0 {
        return Err(FrostError::RosterConfig {
            reason: "threshold must be >= 1",
            code: CODE_ROSTER_CONFIG,
        });
    }
    if party_count == 0 {
        return Err(FrostError::RosterConfig {
            reason: "party count must be >= 1",
            code: CODE_ROSTER_CONFIG,
        });
    }
    if threshold > party_count {
        return Err(FrostError::RosterConfig {
            reason: "threshold exceeds party count",
            code: CODE_ROSTER_CONFIG,
        });
    }
    let mut secret_bytes = secret_scalar.to_vec();
    let secret = group::scalar_from_slice(&secret_bytes);
    secret_bytes.zeroize();
    let secret = secret?;

    // Degree-(T-1) polynomial with the existing scalar as constant term.
    let mut coeff = Vec::with_capacity(threshold as usize);
    coeff.push(secret);
    for _ in 1..threshold {
        coeff.push(Scalar::random(&mut rand::rngs::OsRng));
    }
    let poly = Polynomial::from_coefficients(coeff);
    let commitments = poly
        .coefficients()
        .iter()
        .map(|a| group::point_to_bytes(&group::mul_base(a)))
        .collect::<Vec<_>>();
    let public_key = commitments[0];

    // One indexed share blob per party, x-coordinate = 1-based party
    // index. The x-coordinate travels with the blob so any subset can
    // sign without preserving roster order.
    let mut shares = Vec::with_capacity(party_count as usize);
    for i in 1..=party_count {
        let share_i = poly.evaluate(i);
        let blob =
            crate::dkg::encode_indexed_share(&public_key, &group::scalar_to_bytes(&share_i), i);
        shares.push(blob);
    }

    Ok(DealerOutput {
        shares,
        public_key,
        commitments,
    })
}

/// Verify a dealer share fragment against the dealer's Feldman
/// commitment list.
///
/// Party `party_index` (1-based) checks that its scalar `share` satisfies
/// `share · B == Σ_k i^k · C_k` — i.e. that the dealer actually dealt a
/// point on the committed polynomial. Returns `false` for malformed
/// commitment encodings.
#[must_use]
pub fn verify_dealt_share(
    commitments: &[[u8; group::ELEMENT_BYTES]],
    party_index: u32,
    share: &[u8; group::SCALAR_BYTES],
) -> bool {
    let Ok(share) = group::scalar_from_canonical(share) else {
        return false;
    };
    CommitmentList::from_bytes(commitments.to_vec()).verify_share(party_index, &share)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_scalar(v: u32) -> Vec<u8> {
        group::scalar_to_bytes(&Scalar::from(v)).to_vec()
    }

    #[test]
    fn dealer_output_shapes() {
        let out = share_secret(&test_scalar(7), 2, 3).expect("dealer");
        assert_eq!(out.shares.len(), 3);
        assert_eq!(
            out.public_key,
            group::point_to_bytes(&group::mul_base(&Scalar::from(7u32)))
        );
        assert_eq!(out.commitments.len(), 2);
        assert_eq!(out.commitments[0], out.public_key);
    }

    #[test]
    fn dealt_shares_verify_against_commitments() {
        let out = share_secret(&test_scalar(7), 3, 5).expect("dealer");
        let cl = CommitmentList::from_bytes(out.commitments.clone());
        for (i, blob) in out.shares.iter().enumerate() {
            let (_pk, share) = crate::dkg::parse_output(blob).expect("parse");
            let idx = (i as u32) + 1;
            assert!(cl.verify_share(idx, &group::scalar_from_canonical(&share).unwrap()));
            // Tampered scalar fails.
            let mut bad = share;
            bad[0] ^= 0x01;
            assert!(!cl.verify_share(idx, &group::scalar_from_canonical(&bad).unwrap()));
        }
    }

    #[test]
    fn lagrange_recombination_recovers_secret() {
        // T=2 of 3: parties {1, 3} must reconstruct f(0) = 7.
        let out = share_secret(&test_scalar(7), 2, 3).expect("dealer");
        let s1 = crate::dkg::parse_output(&out.shares[0]).expect("parse").1;
        let s3 = crate::dkg::parse_output(&out.shares[2]).expect("parse").1;
        let s1 = group::scalar_from_canonical(&s1).unwrap();
        let s3 = group::scalar_from_canonical(&s3).unwrap();
        let l1 = crate::polynomial::lagrange_coefficient(1, &[1, 3]);
        let l3 = crate::polynomial::lagrange_coefficient(3, &[1, 3]);
        let recovered = s1 * l1 + s3 * l3;
        assert_eq!(recovered, Scalar::from(7u32));
    }

    #[test]
    fn rejects_bad_scalar_length() {
        let err = share_secret(&[0u8; 56], 2, 3).unwrap_err();
        match err {
            FrostError::MalformedShare { .. } => {}
            other => panic!("expected MalformedShare, got {other:?}"),
        }
    }

    #[test]
    fn rejects_threshold_above_party_count() {
        let err = share_secret(&test_scalar(1), 4, 3).unwrap_err();
        match err {
            FrostError::RosterConfig { .. } => {}
            other => panic!("expected RosterConfig, got {other:?}"),
        }
    }

    #[test]
    fn rejects_zero_threshold() {
        let err = share_secret(&test_scalar(1), 0, 3).unwrap_err();
        assert!(matches!(err, FrostError::RosterConfig { .. }));
    }

    #[test]
    fn verify_dealt_share_rejects_malformed_scalar() {
        let out = share_secret(&test_scalar(7), 2, 2).expect("dealer");
        let mut bad = [0u8; 57];
        bad[56] = 0x01; // non-canonical
        assert!(!verify_dealt_share(&out.commitments, 1, &bad));
    }
}
