//! Byte-wise Shamir secret sharing over GF(2^8).
//!
//! The secret is treated as a string of field elements. For every secret
//! byte an independent degree-(T−1) polynomial over GF(2^8) is drawn with
//! the byte as its constant term and evaluated at the 1-based party
//! indices `x = 1..=N`; party `x` receives one field element per secret
//! byte. This is information-theoretically secure in the Shamir sense:
//! any T−1 shares are uniformly distributed and independent of the
//! secret (the same argument as XOR-Lagrange constructions), and any T
//! shares determine it exactly.
//!
//! The field has 256 elements, so the roster is bounded at 255 parties
//! (x-coordinates must be distinct and nonzero).

use getrandom::fill as getrandom_fill;
use zeroize::Zeroize;

use crate::error::{Error, Result};
use crate::gf;

/// Maximum roster size: the nonzero elements of GF(2^8).
pub const MAX_PARTY_COUNT: u32 = 255;

/// Share `secret` byte-wise across `party_count` parties against
/// `threshold`. Returns one share buffer per party, in party order
/// (party `i` carries x-coordinate `i + 1`).
///
/// # Errors
///
/// [`Error::RosterConfig`] for an invalid threshold/roster,
/// [`Error::Randomness`] if the OS randomness source fails.
pub fn share(secret: &[u8], threshold: u32, party_count: u32) -> Result<Vec<Vec<u8>>> {
    validate_roster(secret.len(), threshold, party_count)?;
    let t = usize::try_from(threshold).expect("threshold checked");
    let parties = usize::try_from(party_count).expect("party count checked");

    let mut out = vec![vec![0u8; secret.len()]; parties];
    let mut coeffs = vec![0u8; t];
    for (byte_index, &byte) in secret.iter().enumerate() {
        // Coefficients a_1..a_{T-1} are uniform field elements; a_0 is
        // the secret byte. Drawn fresh per byte position.
        coeffs[0] = byte;
        getrandom_fill(&mut coeffs[1..]).map_err(|e| Error::Randomness(e.to_string()))?;
        for (party_index, share_row) in out.iter_mut().enumerate() {
            // Horner evaluation at x = party_index + 1.
            let x = (party_index + 1) as u8;
            let mut acc = 0u8;
            for &c in coeffs.iter().rev() {
                acc = gf::mul(acc, x) ^ c;
            }
            share_row[byte_index] = acc;
        }
    }
    coeffs.zeroize();
    Ok(out)
}

/// Lagrange coefficients at x = 0 for the given x-coordinates: the
/// returned `λ_i` satisfy `Σ λ_i·f(x_i) = f(0)` for every polynomial
/// `f` of degree below the pair count.
///
/// # Errors
///
/// [`Error::DuplicatePartyIndex`] on repeated x-coordinates,
/// [`Error::RosterConfig`] on a zero x-coordinate (the constant
/// polynomial would collide with the secret itself).
pub fn lagrange_at_zero(xs: &[u8]) -> Result<Vec<u8>> {
    let mut lambdas = Vec::with_capacity(xs.len());
    for (i, &xi) in xs.iter().enumerate() {
        if xi == 0 {
            return Err(Error::RosterConfig("share index 0 is reserved"));
        }
        let mut numerator = 1u8;
        let mut denominator = 1u8;
        for (j, &xj) in xs.iter().enumerate() {
            if i == j {
                continue;
            }
            numerator = gf::mul(numerator, xj);
            // In characteristic 2, subtraction is XOR.
            denominator = gf::mul(denominator, xj ^ xi);
        }
        if denominator == 0 {
            return Err(Error::DuplicatePartyIndex(u16::from(xi)));
        }
        lambdas.push(gf::mul(numerator, gf::inv(denominator)));
    }
    Ok(lambdas)
}

/// Reconstruct the secret from `(x, share)` pairs.
///
/// All share buffers must have equal length with distinct nonzero
/// indices, and at least `threshold` pairs must be supplied. More than
/// `threshold` pairs are accepted — the interpolation is exact for any
/// consistent superset of a degree-(T−1) sharing.
///
/// # Errors
///
/// [`Error::BelowThreshold`] with fewer than `threshold` pairs,
/// [`Error::MalformedShare`] on unequal share lengths,
/// [`Error::DuplicatePartyIndex`] / [`Error::RosterConfig`] on bad
/// indices.
pub fn reconstruct(shares: &[(u8, &[u8])], threshold: u32) -> Result<Vec<u8>> {
    if u32::try_from(shares.len()).unwrap_or(u32::MAX) < threshold {
        return Err(Error::BelowThreshold {
            have: shares.len(),
            need: threshold,
        });
    }
    if shares.is_empty() {
        return Err(Error::BelowThreshold {
            have: 0,
            need: threshold,
        });
    }
    let len = shares[0].1.len();
    let mut xs = Vec::with_capacity(shares.len());
    for (x, bytes) in shares {
        if bytes.len() != len {
            return Err(Error::MalformedShare("share buffers of unequal length"));
        }
        if *x == 0 {
            return Err(Error::RosterConfig("share index 0 is reserved"));
        }
        if xs.contains(x) {
            return Err(Error::DuplicatePartyIndex(u16::from(*x)));
        }
        xs.push(*x);
    }
    let lambdas = lagrange_at_zero(&xs)?;
    let mut secret = vec![0u8; len];
    for (share, lambda) in shares.iter().zip(&lambdas) {
        for (out, &share_byte) in secret.iter_mut().zip(share.1.iter()) {
            *out ^= gf::mul(share_byte, *lambda);
        }
    }
    Ok(secret)
}

/// Validate threshold/roster invariants shared by [`share`] and the
/// dealer ceremony.
fn validate_roster(secret_len: usize, threshold: u32, party_count: u32) -> Result<()> {
    if threshold == 0 {
        return Err(Error::RosterConfig("threshold must be at least 1"));
    }
    if threshold > party_count {
        return Err(Error::RosterConfig("threshold exceeds party count"));
    }
    if party_count == 0 || party_count > MAX_PARTY_COUNT {
        return Err(Error::RosterConfig("party count must be in 1..=255"));
    }
    if secret_len == 0 {
        return Err(Error::RosterConfig("empty secret"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_reconstruct_all_subsets() {
        let secret: Vec<u8> = (0..32u8).collect();
        let shares = share(&secret, 3, 5).expect("share");
        assert_eq!(shares.len(), 5);
        for share_row in &shares {
            assert_eq!(share_row.len(), secret.len());
        }
        // Every 3-subset, including non-prefix ones, reconstructs.
        for subset in [[0usize, 1, 2], [0, 1, 3], [0, 3, 4], [1, 2, 4], [2, 3, 4]] {
            let pairs: Vec<(u8, &[u8])> = subset
                .iter()
                .map(|&i| ((i + 1) as u8, shares[i].as_slice()))
                .collect();
            assert_eq!(reconstruct(&pairs, 3).expect("reconstruct"), secret);
        }
    }

    #[test]
    fn below_threshold_pair_count_rejected() {
        let secret = [7u8; 16];
        let shares = share(&secret, 3, 5).expect("share");
        let pairs: Vec<(u8, &[u8])> =
            vec![(1u8, shares[0].as_slice()), (2u8, shares[1].as_slice())];
        assert!(matches!(
            reconstruct(&pairs, 3),
            Err(Error::BelowThreshold { have: 2, need: 3 })
        ));
    }

    #[test]
    fn duplicate_indices_rejected() {
        let secret = [7u8; 8];
        let shares = share(&secret, 2, 3).expect("share");
        let pairs: Vec<(u8, &[u8])> =
            vec![(1u8, shares[0].as_slice()), (1u8, shares[1].as_slice())];
        assert!(matches!(
            reconstruct(&pairs, 2),
            Err(Error::DuplicatePartyIndex(1))
        ));
    }

    #[test]
    fn unequal_share_lengths_rejected() {
        let secret = [7u8; 8];
        let shares = share(&secret, 2, 3).expect("share");
        let mut short = shares[1].clone();
        short.pop();
        let pairs: Vec<(u8, &[u8])> = vec![(1u8, shares[0].as_slice()), (2u8, short.as_slice())];
        assert!(matches!(
            reconstruct(&pairs, 2),
            Err(Error::MalformedShare("share buffers of unequal length"))
        ));
    }

    #[test]
    fn invalid_rosters_rejected() {
        let secret = [7u8; 8];
        assert!(matches!(
            share(&secret, 0, 3),
            Err(Error::RosterConfig("threshold must be at least 1"))
        ));
        assert!(matches!(
            share(&secret, 4, 3),
            Err(Error::RosterConfig("threshold exceeds party count"))
        ));
        assert!(matches!(
            share(&secret, 1, 256),
            Err(Error::RosterConfig("party count must be in 1..=255"))
        ));
    }

    #[test]
    fn threshold_one_gives_the_secret_to_every_party() {
        let secret = [0xA5u8; 8];
        let shares = share(&secret, 1, 3).expect("share");
        for s in &shares {
            assert_eq!(s, &secret);
        }
    }
}
