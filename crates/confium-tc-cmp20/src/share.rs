//! Per-party share material produced by CMP20 DKG and consumed by signing.
//!
//! The type is generic over the curve; P-256 is the default so existing
//! call sites (`Cmp20Share`) keep their meaning. P-384 shares use the
//! same magic/version layout with curve-sized scalar and point fields.

use elliptic_curve::PrimeField;
use elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};
use zeroize::Zeroize;

use crate::curve::{
    AffineOf, Cmp20Curve, FieldBytesOf, NonZeroScalarOf, ScalarOf, compressed_point_bytes,
    scalar_bytes, scalar_to_repr,
};

const SHARE_MAGIC: [u8; 4] = *b"CMP2";
const SHARE_VERSION: u8 = 1;

/// P-256 wire length: magic[4] | version[1] | x_i[32] | X[33] | idx[1].
pub const SHARE_BYTES: usize = 4 + 1 + 32 + 33 + 1;

/// Wire length for an arbitrary curve.
pub fn share_bytes<C: Cmp20Curve>() -> usize {
    4 + 1 + scalar_bytes::<C>() + compressed_point_bytes::<C>() + 1
}

/// One party's durable CMP20 secret material over curve `C`.
#[derive(Clone)]
pub struct Cmp20Share<C: Cmp20Curve = p256::NistP256> {
    /// This party's Shamir share of the joint secret.
    pub x_i: NonZeroScalarOf<C>,
    /// The shared public key `X = g^x` (affine).
    pub public_key: AffineOf<C>,
    /// 1-based DKG roster index of this party.
    pub party_idx: u32,
}

impl<C: Cmp20Curve> std::fmt::Debug for Cmp20Share<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cmp20Share")
            .field("x_i", &"<redacted>")
            .field("party_idx", &self.party_idx)
            .finish_non_exhaustive()
    }
}

impl<C: Cmp20Curve> Drop for Cmp20Share<C> {
    fn drop(&mut self) {
        let mut bytes = self.x_i.to_repr();
        bytes.as_mut_slice().zeroize();
    }
}

impl<C: Cmp20Curve> Cmp20Share<C>
where
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: ToSec1Point<C> + FromSec1Point<C>,
{
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(share_bytes::<C>());
        out.extend_from_slice(&SHARE_MAGIC);
        out.push(SHARE_VERSION);
        out.extend_from_slice(&scalar_to_repr::<C>(&self.x_i));
        out.extend_from_slice(self.public_key.to_sec1_point(true).as_bytes());
        out.push(self.party_idx as u8);
        out
    }

    pub fn from_bytes(data: &[u8]) -> crate::error::Result<Self> {
        let scalar_len = scalar_bytes::<C>();
        let point_len = compressed_point_bytes::<C>();
        if data.len() != share_bytes::<C>() {
            return Err(crate::error::scheme_error(
                crate::error::Cmp20ErrorCode::BAD_SHARE,
            ));
        }
        if data[0..4] != SHARE_MAGIC || data[4] != SHARE_VERSION {
            return Err(crate::error::scheme_error(
                crate::error::Cmp20ErrorCode::BAD_SHARE,
            ));
        }
        let x_i_bytes = &data[5..5 + scalar_len];
        let mut fb = FieldBytesOf::<C>::default();
        fb.clone_from_slice(x_i_bytes);
        let x_i = Option::<NonZeroScalarOf<C>>::from(NonZeroScalarOf::<C>::from_repr(fb))
            .ok_or_else(|| crate::error::scheme_error(crate::error::Cmp20ErrorCode::BAD_SHARE))?;
        let pk_start = 5 + scalar_len;
        let pk_bytes = &data[pk_start..pk_start + point_len];
        let public_key = crate::curve::decode_affine::<C>(pk_bytes)
            .ok_or_else(|| crate::error::scheme_error(crate::error::Cmp20ErrorCode::BAD_SHARE))?;
        let party_idx = data[pk_start + point_len] as u32;
        Ok(Cmp20Share {
            x_i,
            public_key,
            party_idx,
        })
    }

    pub fn from_parts(x_i: NonZeroScalarOf<C>, public_key: AffineOf<C>, party_idx: u32) -> Self {
        Cmp20Share {
            x_i,
            public_key,
            party_idx,
        }
    }

    pub fn scalar(&self) -> ScalarOf<C> {
        *self.x_i
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::curve::scalar_from_index;
    use elliptic_curve::{CurveGroup, Generate, Group};

    fn random_share<C: Cmp20Curve>(idx: u32) -> Cmp20Share<C>
    where
        C::FieldBytesSize: ModulusSize,
        AffineOf<C>: ToSec1Point<C> + elliptic_curve::sec1::FromSec1Point<C>,
    {
        let x_i = NonZeroScalarOf::<C>::generate();
        let g = crate::curve::ProjectiveOf::<C>::generator();
        let pk = (g * *x_i).to_affine();
        Cmp20Share::from_parts(x_i, pk, idx)
    }

    #[test]
    fn share_round_trip() {
        let s = random_share::<p256::NistP256>(1);
        let bytes = s.to_bytes();
        assert_eq!(bytes.len(), SHARE_BYTES);
        let back = Cmp20Share::<p256::NistP256>::from_bytes(&bytes).expect("decode");
        assert_eq!(back.party_idx, s.party_idx);
        assert_eq!(back.to_bytes(), bytes);
    }

    #[test]
    fn share_round_trip_p384() {
        let s = random_share::<p384::NistP384>(2);
        let bytes = s.to_bytes();
        assert_eq!(bytes.len(), share_bytes::<p384::NistP384>());
        let back = Cmp20Share::<p384::NistP384>::from_bytes(&bytes).expect("decode");
        assert_eq!(back.party_idx, s.party_idx);
        assert_eq!(back.to_bytes(), bytes);
    }

    #[test]
    fn share_round_trip_p521() {
        let s = random_share::<p521::NistP521>(3);
        let bytes = s.to_bytes();
        assert_eq!(bytes.len(), share_bytes::<p521::NistP521>());
        let back = Cmp20Share::<p521::NistP521>::from_bytes(&bytes).expect("decode");
        assert_eq!(back.party_idx, s.party_idx);
        assert_eq!(back.to_bytes(), bytes);
    }

    #[test]
    fn wrong_length_rejected() {
        assert!(Cmp20Share::<p256::NistP256>::from_bytes(&[0u8; 10]).is_err());
        assert!(Cmp20Share::<p384::NistP384>::from_bytes(&[0u8; 33]).is_err());
        assert!(Cmp20Share::<p521::NistP521>::from_bytes(&[0u8; 49]).is_err());
    }

    #[test]
    fn bad_magic_rejected() {
        let mut bytes = random_share::<p256::NistP256>(1).to_bytes();
        bytes[0] = b'X';
        assert!(Cmp20Share::<p256::NistP256>::from_bytes(&bytes).is_err());
    }

    #[test]
    fn scalar_accessor_matches_index_conversion() {
        let s = random_share::<p256::NistP256>(3);
        assert_eq!(s.scalar(), *s.x_i);
        assert_eq!(
            scalar_from_index::<p256::NistP256>(3),
            p256::Scalar::from(3u64)
        );
    }
}
