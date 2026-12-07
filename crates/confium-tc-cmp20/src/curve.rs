//! Prime-order group abstraction for CMP20.
//!
//! CMP20 was originally written against P-256. Every protocol module is
//! now generic over [`Cmp20Curve`], with P-256 as the default type
//! parameter so existing call sites keep working. P-384 instantiates the
//! same code path (`CMP20-ECDSA-P384`), closing the gap tracked in
//! issue #362; the same abstraction is what a future P-521 instantiation
//! needs.
//!
//! Per-curve choices carried by the trait:
//!
//! - [`Cmp20Curve::Hash`]: the digest whose output length equals the
//!   scalar size. SHA-256 for P-256, SHA-384 for P-384. This must agree
//!   with the digest the `ecdsa` crate applies inside `VerifyingKey::verify`
//!   for the curve, so the protocol's `z` matches the verification hash.
//! - [`Cmp20Curve::NAME`]: registry display name.
//!
//! SEC1 point encoding needs `FieldBytesSize<C>: ModulusSize`; because
//! Rust does not propagate nested associated-type bounds out of a
//! supertrait, functions that encode or decode points carry that bound
//! explicitly. Scalar operations need no extra bounds: `CurveArithmetic`
//! already guarantees `ff::PrimeField`, `IsHigh`, `Invert`, `Generate`
//! and the point/scalar multiplication operators.

use elliptic_curve::array::typenum::Unsigned;
use elliptic_curve::point::AffineCoordinates;
use elliptic_curve::scalar::IsHigh;
use elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};
use elliptic_curve::{Curve, CurveArithmetic, FieldBytes, NonZeroScalar, PrimeField};
use sha2::{Digest, Sha256, Sha384};

/// A prime-order NIST curve CMP20 can run over.
pub trait Cmp20Curve: Curve + CurveArithmetic {
    /// Digest whose output length equals this curve's scalar size.
    type Hash: Digest<OutputSize = Self::FieldBytesSize> + Clone;

    /// Registry display name, e.g. `"P-256"`.
    const NAME: &'static str;
}

impl Cmp20Curve for p256::NistP256 {
    type Hash = Sha256;
    const NAME: &'static str = "P-256";
}

impl Cmp20Curve for p384::NistP384 {
    type Hash = Sha384;
    const NAME: &'static str = "P-384";
}

/// Curve's scalar type.
pub type ScalarOf<C> = <C as CurveArithmetic>::Scalar;

/// Curve's affine point type.
pub type AffineOf<C> = <C as CurveArithmetic>::AffinePoint;

/// Curve's projective point type.
pub type ProjectiveOf<C> = <C as CurveArithmetic>::ProjectivePoint;

/// Curve's serialized field element.
pub type FieldBytesOf<C> = FieldBytes<C>;

/// Curve's non-zero scalar type.
pub type NonZeroScalarOf<C> = NonZeroScalar<C>;

/// Serialized scalar length in bytes (32 for P-256, 48 for P-384).
pub fn scalar_bytes<C: Cmp20Curve>() -> usize {
    <C as Curve>::FieldBytesSize::USIZE
}

/// Compressed SEC1 point length in bytes (33 for P-256, 49 for P-384).
pub fn compressed_point_bytes<C: Cmp20Curve>() -> usize {
    1 + scalar_bytes::<C>()
}

/// Decode a compressed SEC1 point into an [`AffineOf`].
pub fn decode_affine<C: Cmp20Curve>(bytes: &[u8]) -> Option<AffineOf<C>>
where
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: FromSec1Point<C>,
{
    if bytes.len() != compressed_point_bytes::<C>() {
        return None;
    }
    let enc = elliptic_curve::sec1::Sec1Point::<C>::from_bytes(bytes).ok()?;
    let pt: AffineOf<C> = Option::from(<AffineOf<C> as FromSec1Point<C>>::from_sec1_point(&enc))?;
    let _ = pt.x();
    Some(pt)
}

/// Encode a point as compressed SEC1.
pub fn encode_affine<C: Cmp20Curve>(point: &AffineOf<C>) -> Vec<u8>
where
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: ToSec1Point<C>,
{
    point.to_sec1_point(true).as_bytes().to_vec()
}

/// Decode big-endian field bytes into a scalar (None when >= group order).
pub fn scalar_from_repr<C: Cmp20Curve>(bytes: &[u8]) -> Option<ScalarOf<C>> {
    if bytes.len() != scalar_bytes::<C>() {
        return None;
    }
    let mut fb = FieldBytesOf::<C>::default();
    fb.clone_from_slice(bytes);
    Option::<ScalarOf<C>>::from(ScalarOf::<C>::from_repr(fb))
}

/// Serialize a scalar as big-endian field bytes.
pub fn scalar_to_repr<C: Cmp20Curve>(scalar: &ScalarOf<C>) -> Vec<u8> {
    scalar.to_repr().to_vec()
}

/// Build the field element for a small 1-based party index.
pub fn scalar_from_index<C: Cmp20Curve>(index: u64) -> ScalarOf<C> {
    let mut fb = FieldBytesOf::<C>::default();
    let be = index.to_be_bytes();
    let take = be.len().min(fb.len());
    let start = fb.len() - take;
    let src = &be[be.len() - take..];
    fb[start..].copy_from_slice(src);
    Option::<ScalarOf<C>>::from(ScalarOf::<C>::from_repr(fb))
        .expect("party index is a field element")
}

/// Reduce arbitrary bytes to a scalar by rejection sampling with
/// re-hash; never falls back to a constant.
pub fn reduce_bytes_to_scalar<C: Cmp20Curve>(bytes: &[u8]) -> ScalarOf<C> {
    let mut fb = FieldBytesOf::<C>::default();
    let take = bytes.len().min(fb.len());
    fb[..take].copy_from_slice(&bytes[..take]);
    loop {
        if let Some(s) = Option::<ScalarOf<C>>::from(ScalarOf::<C>::from_repr(fb)) {
            return s;
        }
        let mut h = C::Hash::new();
        Digest::update(&mut h, b"confium-scalar-reduce-v1");
        Digest::update(&mut h, &fb[..]);
        let out = h.finalize();
        fb[..].copy_from_slice(&out);
    }
}

/// Map a message to a challenge scalar under the curve's digest.
pub fn hash_to_scalar<C: Cmp20Curve>(message: &[u8]) -> ScalarOf<C> {
    let mut h = C::Hash::new();
    Digest::update(&mut h, message);
    let digest_bytes = h.finalize();
    reduce_bytes_to_scalar::<C>(&digest_bytes)
}

/// Reduce the affine x-coordinate modulo the group order.
pub fn reduce_x_mod_n<C: Cmp20Curve>(point: &AffineOf<C>) -> ScalarOf<C> {
    let x = point.x();
    reduce_bytes_to_scalar::<C>(x.as_slice())
}

/// Normalize `s` to the low half of the group order (BIP-62 convention).
pub fn normalize_s_low<C: Cmp20Curve>(s: ScalarOf<C>) -> ScalarOf<C> {
    if bool::from(s.is_high()) { -s } else { s }
}

/// [`Cmp20Curve`] scalar length as a `const`-friendly alias.
pub type ScalarLen<C> = <C as Curve>::FieldBytesSize;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_curve_sizes() {
        assert_eq!(scalar_bytes::<p256::NistP256>(), 32);
        assert_eq!(compressed_point_bytes::<p256::NistP256>(), 33);
        assert_eq!(scalar_bytes::<p384::NistP384>(), 48);
        assert_eq!(compressed_point_bytes::<p384::NistP384>(), 49);
    }

    #[test]
    fn round_trip_scalar_repr() {
        let s = hash_to_scalar::<p384::NistP384>(b"hello p384");
        let bytes = scalar_to_repr::<p384::NistP384>(&s);
        let back = scalar_from_repr::<p384::NistP384>(&bytes).expect("scalar");
        assert_eq!(s, back);
    }

    #[test]
    fn index_scalars_match_concrete_from() {
        for i in [1u64, 2, 3, 5, 255] {
            assert_eq!(
                scalar_from_index::<p256::NistP256>(i),
                p256::Scalar::from(i),
                "P-256 index {}",
                i
            );
            assert_eq!(
                scalar_from_index::<p384::NistP384>(i),
                p384::Scalar::from(i),
                "P-384 index {}",
                i
            );
        }
    }

    #[test]
    fn decode_rejects_wrong_length() {
        assert!(decode_affine::<p384::NistP384>(&[0u8; 33]).is_none());
    }
}
