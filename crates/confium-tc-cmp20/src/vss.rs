//! Feldman verifiable secret sharing, generic over [`Cmp20Curve`].
//!
//! A dealer samples a degree-`T-1` polynomial
//! `f(x) = a_0 + a_1 x + ... + a_{T-1} x^{T-1}` with `a_0 = secret`,
//! privately sends each party `i` the evaluation `y_i = f(i)`, and
//! broadcasts Feldman commitments `C_j = g^{a_j}`. Recipients verify
//! `g^{y_i} == \prod_j C_j^{i^j}` without learning the coefficients.
//! `C_0 = g^{secret}` is the public key for the shared secret.
//!
//! CMP20's non-interactive key generation folds the commitment
//! broadcast and the per-peer share delivery into a single round: each
//! party broadcasts its full commitment list and bundles every peer's
//! evaluation into the same message, so no second round is needed.

use elliptic_curve::CurveGroup;
use elliptic_curve::Field;
use elliptic_curve::Group;
use elliptic_curve::rand_core::CryptoRng;
use elliptic_curve::sec1::{ModulusSize, ToSec1Point};

use crate::curve::{
    AffineOf, Cmp20Curve, ProjectiveOf, ScalarOf, compressed_point_bytes, scalar_from_index,
};

/// One dealer's Feldman VSS output over curve `C`.
#[derive(Clone, Debug)]
pub struct FeldmanVss<C: Cmp20Curve = p256::NistP256> {
    pub commitments: Vec<AffineOf<C>>,
    pub shares: Vec<ScalarOf<C>>,
    pub secret: ScalarOf<C>,
}

impl<C: Cmp20Curve> FeldmanVss<C> {
    pub fn deal(rng: &mut impl CryptoRng, n: usize, t: usize) -> Self {
        debug_assert!(t >= 1 && t <= n);
        let mut coeffs: Vec<ScalarOf<C>> =
            (0..t).map(|_| ScalarOf::<C>::random(&mut *rng)).collect();
        let secret = coeffs[0];
        let g = ProjectiveOf::<C>::generator();
        let commitments: Vec<AffineOf<C>> = coeffs.iter().map(|a| (g * a).to_affine()).collect();
        let shares: Vec<ScalarOf<C>> = (1..=n as u64)
            .map(|i| {
                let x = scalar_from_index::<C>(i);
                let mut acc = ScalarOf::<C>::ZERO;
                for &a in coeffs.iter().rev() {
                    acc = acc * x + a;
                }
                acc
            })
            .collect();
        coeffs.fill(ScalarOf::<C>::ZERO);
        FeldmanVss {
            commitments,
            shares,
            secret,
        }
    }

    pub fn verify_share(
        commitments: &[AffineOf<C>],
        party_idx_1based: u64,
        share: ScalarOf<C>,
    ) -> bool {
        if commitments.is_empty() {
            return false;
        }
        let g = ProjectiveOf::<C>::generator();
        let lhs = g * share;
        let i_scalar = scalar_from_index::<C>(party_idx_1based);
        let mut rhs = ProjectiveOf::<C>::identity();
        let mut i_pow = ScalarOf::<C>::ONE;
        for c in commitments {
            rhs += ProjectiveOf::<C>::from(*c) * i_pow;
            i_pow *= i_scalar;
        }
        lhs == rhs
    }

    pub fn encode_commitments(commitments: &[AffineOf<C>]) -> Vec<u8>
    where
        C::FieldBytesSize: ModulusSize,
        AffineOf<C>: ToSec1Point<C>,
    {
        let mut out = Vec::with_capacity(commitments.len() * compressed_point_bytes::<C>());
        for c in commitments {
            out.extend_from_slice(c.to_sec1_point(true).as_bytes());
        }
        out
    }

    pub fn decode_commitments(bytes: &[u8]) -> Option<Vec<AffineOf<C>>>
    where
        C::FieldBytesSize: ModulusSize,
        AffineOf<C>: elliptic_curve::sec1::FromSec1Point<C>,
    {
        if !bytes.len().is_multiple_of(compressed_point_bytes::<C>()) {
            return None;
        }
        let mut out = Vec::with_capacity(bytes.len() / compressed_point_bytes::<C>());
        for chunk in bytes.chunks_exact(compressed_point_bytes::<C>()) {
            out.push(crate::curve::decode_affine::<C>(chunk)?);
        }
        Some(out)
    }

    pub fn public_key(&self) -> AffineOf<C> {
        self.commitments[0]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elliptic_curve::rand_core::UnwrapErr;
    use getrandom::SysRng;

    #[test]
    fn feldman_share_verifies() {
        let vss = FeldmanVss::<p256::NistP256>::deal(&mut UnwrapErr(SysRng), 5, 3);
        for (i, &share) in vss.shares.iter().enumerate() {
            assert!(
                FeldmanVss::<p256::NistP256>::verify_share(&vss.commitments, (i + 1) as u64, share),
                "share for party {} must verify",
                i + 1
            );
        }
    }

    #[test]
    fn feldman_share_verifies_p384() {
        let vss = FeldmanVss::<p384::NistP384>::deal(&mut UnwrapErr(SysRng), 5, 3);
        for (i, &share) in vss.shares.iter().enumerate() {
            assert!(
                FeldmanVss::<p384::NistP384>::verify_share(&vss.commitments, (i + 1) as u64, share),
                "P-384 share for party {} must verify",
                i + 1
            );
        }
    }

    #[test]
    fn feldman_share_verifies_p521() {
        let vss = FeldmanVss::<p521::NistP521>::deal(&mut UnwrapErr(SysRng), 5, 3);
        for (i, &share) in vss.shares.iter().enumerate() {
            assert!(
                FeldmanVss::<p521::NistP521>::verify_share(&vss.commitments, (i + 1) as u64, share),
                "P-521 share for party {} must verify",
                i + 1
            );
        }
    }

    #[test]
    fn feldman_rejects_tampered_share() {
        let vss = FeldmanVss::<p256::NistP256>::deal(&mut UnwrapErr(SysRng), 5, 3);
        let bad_share = vss.shares[0] + scalar_from_index::<p256::NistP256>(1);
        assert!(!FeldmanVss::<p256::NistP256>::verify_share(
            &vss.commitments,
            1,
            bad_share
        ));
    }

    fn round_trip_commits<C: Cmp20Curve>()
    where
        C::FieldBytesSize: ModulusSize,
        AffineOf<C>: ToSec1Point<C> + elliptic_curve::sec1::FromSec1Point<C>,
    {
        let vss = FeldmanVss::<C>::deal(&mut UnwrapErr(SysRng), 5, 3);
        let enc = FeldmanVss::<C>::encode_commitments(&vss.commitments);
        let dec = FeldmanVss::<C>::decode_commitments(&enc).expect("decode");
        assert_eq!(dec.len(), vss.commitments.len());
        for (a, b) in vss.commitments.iter().zip(dec.iter()) {
            let ab = a.to_sec1_point(true);
            let bb = b.to_sec1_point(true);
            assert_eq!(ab.as_bytes(), bb.as_bytes());
        }
    }

    #[test]
    fn feldman_commitments_round_trip() {
        round_trip_commits::<p256::NistP256>();
    }

    #[test]
    fn feldman_commitments_round_trip_p384() {
        round_trip_commits::<p384::NistP384>();
    }

    #[test]
    fn feldman_commitments_round_trip_p521() {
        round_trip_commits::<p521::NistP521>();
    }

    #[test]
    fn feldman_decode_rejects_garbage() {
        assert!(FeldmanVss::<p256::NistP256>::decode_commitments(&[0u8; 10]).is_none());
        assert!(FeldmanVss::<p384::NistP384>::decode_commitments(&[0u8; 10]).is_none());
        assert!(FeldmanVss::<p521::NistP521>::decode_commitments(&[0u8; 10]).is_none());
    }
}
