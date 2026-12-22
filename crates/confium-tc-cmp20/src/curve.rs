//! Prime-order group abstraction for CMP20.
//!
//! CMP20 was originally written against P-256. Every protocol module is
//! now generic over [`Cmp20Curve`], with P-256 as the default type
//! parameter so existing call sites keep working. P-384 instantiates the
//! same code path (`CMP20-ECDSA-P384`, issue #362) and P-521 closes the
//! 256-bit classical security level (`CMP20-ECDSA-P521`, issue #370);
//! both ride the same abstraction.
//!
//! Per-curve choices carried by the trait:
//!
//! - [`Cmp20Curve::Hash`]: the digest the curve's `ecdsa` verifier
//!   applies. SHA-256 for P-256, SHA-384 for P-384, SHA-512 for P-521.
//!   This must agree with the digest the `ecdsa` crate binds via
//!   `DigestAlgorithm` for the curve, so the protocol's `z` matches the
//!   verification hash. Note the digest is not always scalar-sized:
//!   SHA-512 produces 64 bytes against P-521's 66-byte scalars —
//!   [`hash_to_scalar`] reduces exactly as the verifier does.
//! - [`Cmp20Curve::NAME`]: registry display name.
//!
//! SEC1 point encoding needs `FieldBytesSize<C>: ModulusSize`; because
//! Rust does not propagate nested associated-type bounds out of a
//! supertrait, functions that encode or decode points carry that bound
//! explicitly. Scalar operations need no extra bounds: `CurveArithmetic`
//! already guarantees `ff::PrimeField`, `IsHigh`, `Invert`, `Generate`
//! and the point/scalar multiplication operators. The two
//! verifier-facing reductions ([`hash_to_scalar`], [`reduce_x_mod_n`])
//! additionally need the curve's `Scalar: Reduce<Uint>` impl, which
//! every RustCrypto curve arithmetic provides.

use elliptic_curve::array::typenum::Unsigned;
use elliptic_curve::bigint::BitOps;
use elliptic_curve::bigint::Encoding;
use elliptic_curve::ops::Reduce;
use elliptic_curve::point::AffineCoordinates;
use elliptic_curve::scalar::IsHigh;
use elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};
use elliptic_curve::{Curve, CurveArithmetic, FieldBytes, NonZeroScalar, PrimeField};
use sha2::{Digest, Sha256, Sha384, Sha512};

/// A prime-order NIST curve CMP20 can run over.
pub trait Cmp20Curve: Curve + CurveArithmetic {
    /// Digest the curve's `ecdsa` verifier applies before reducing the
    /// hash into the scalar field: SHA-256 for P-256, SHA-384 for
    /// P-384, SHA-512 for P-521. Must be the same digest the `ecdsa`
    /// crate binds via `DigestAlgorithm` for the curve, so the
    /// protocol's `z` matches the verification hash. The digest output
    /// need not be scalar-sized (SHA-512 is 64 bytes against P-521's
    /// 66-byte scalars); [`hash_to_scalar`] handles that reduction.
    type Hash: Digest + Clone;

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

impl Cmp20Curve for p521::NistP521 {
    type Hash = Sha512;
    const NAME: &'static str = "P-521";
}

impl Cmp20Curve for confium_bp512::BrainpoolP512r1 {
    type Hash = Sha512;
    const NAME: &'static str = "brainpoolP512r1";
}

impl Cmp20Curve for k256::Secp256k1 {
    type Hash = Sha256;
    const NAME: &'static str = "secp256k1";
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

/// Serialized scalar length in bytes (32 for P-256, 48 for P-384, 66
/// for P-521).
pub fn scalar_bytes<C: Cmp20Curve>() -> usize {
    <C as Curve>::FieldBytesSize::USIZE
}

/// Compressed SEC1 point length in bytes (33 for P-256, 49 for P-384,
/// 67 for P-521).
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
/// re-hash; never falls back to a constant. General seed-material
/// helper (test secrets, key derivation) — NOT the verifier-facing
/// reduction: use [`hash_to_scalar`] for the ECDSA challenge `z` and
/// [`scalar_from_bytes_mod_n`] for a verifier-identical `mod n`.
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

/// Interpret a byte string as a big-endian integer, keep its least
/// significant `ORDER` bits and reduce modulo the group order — the
/// same conversion the `ecdsa` crate's verifier applies both to the
/// message digest (see [`hash_to_scalar`]) and to the `r` candidate
/// (see [`reduce_x_mod_n`]). P-521 note: SHA-512 yields 64 bytes
/// against 66-byte scalars; the integer is zero-padded at the top
/// before the reduction, exactly as the verifier does.
pub fn scalar_from_bytes_mod_n<C: Cmp20Curve>(bytes: &[u8]) -> ScalarOf<C>
where
    ScalarOf<C>: Reduce<C::Uint>,
{
    let n_bits = C::ORDER.bit_width();
    let w = <C::Uint as Encoding>::from_be_slice_truncated(bytes, n_bits);
    ScalarOf::<C>::reduce(&w)
}

/// Map a message to the challenge scalar under the curve's digest,
/// reduced exactly as the `ecdsa` verifier reduces it (digest as a
/// big-endian integer, truncated to the group order's bit length and
/// taken `mod n`). For P-256 and P-384 the digest fills the field
/// bytes; for P-521 the 64-byte SHA-512 output is one byte-pair short
/// of the 66-byte scalar and is zero-padded at the top.
pub fn hash_to_scalar<C: Cmp20Curve>(message: &[u8]) -> ScalarOf<C>
where
    ScalarOf<C>: Reduce<C::Uint>,
{
    let mut h = C::Hash::new();
    Digest::update(&mut h, message);
    let digest_bytes = h.finalize();
    scalar_from_bytes_mod_n::<C>(&digest_bytes)
}

/// Reduce the affine x-coordinate modulo the group order, mirroring the
/// `ecdsa` verifier's `r` check (`x mod n`, not rejection sampling).
pub fn reduce_x_mod_n<C: Cmp20Curve>(point: &AffineOf<C>) -> ScalarOf<C>
where
    ScalarOf<C>: Reduce<C::Uint>,
{
    let x = point.x();
    scalar_from_bytes_mod_n::<C>(x.as_slice())
}

/// Normalize `s` to the low half of the group order (BIP-62 convention),
/// without branching on the high bit (`s` is derived from the secret
/// nonce).
pub fn normalize_s_low<C: Cmp20Curve>(s: ScalarOf<C>) -> ScalarOf<C> {
    // high is 0 or 1: s - high * (2s) evaluates to s when low, -s when
    // high, using only scalar field arithmetic (no data-dependent branch).
    let high = u64::from(s.is_high().unwrap_u8());
    s - ScalarOf::<C>::from(high) * (s + s)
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
        assert_eq!(scalar_bytes::<p521::NistP521>(), 66);
        assert_eq!(compressed_point_bytes::<p521::NistP521>(), 67);
    }

    #[test]
    fn round_trip_scalar_repr() {
        let s = hash_to_scalar::<p384::NistP384>(b"hello p384");
        let bytes = scalar_to_repr::<p384::NistP384>(&s);
        let back = scalar_from_repr::<p384::NistP384>(&bytes).expect("scalar");
        assert_eq!(s, back);

        let s = hash_to_scalar::<p521::NistP521>(b"hello p521");
        let bytes = scalar_to_repr::<p521::NistP521>(&s);
        let back = scalar_from_repr::<p521::NistP521>(&bytes).expect("scalar");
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
            assert_eq!(
                scalar_from_index::<p521::NistP521>(i),
                p521::Scalar::from(i),
                "P-521 index {}",
                i
            );
        }
    }

    #[test]
    fn decode_rejects_wrong_length() {
        assert!(decode_affine::<p384::NistP384>(&[0u8; 33]).is_none());
        assert!(decode_affine::<p521::NistP521>(&[0u8; 49]).is_none());
    }

    /// P-521's SHA-512 digest is 64 bytes against 66-byte scalars: the
    /// challenge must be the digest zero-padded at the top and reduced
    /// mod n — i.e. the digest value itself, since 2^512 < n — not the
    /// left-aligned bytes a naive `from_repr` would read.
    #[test]
    fn p521_challenge_is_top_padded_digest() {
        let message = b"p521 challenge alignment";
        let mut h = Sha512::new();
        Digest::update(&mut h, message);
        let digest = h.finalize();

        let z = hash_to_scalar::<p521::NistP521>(message);

        // Digest as a 512-bit integer: fits in the low 64 of 66 bytes.
        let mut padded = FieldBytesOf::<p521::NistP521>::default();
        padded[66 - 64..].copy_from_slice(&digest);
        let expected = Option::<p521::Scalar>::from(p521::Scalar::from_repr(padded)).expect("< n");
        assert_eq!(z, expected);

        // The wrong (left-aligned) reading must differ — this is the
        // trap the digest-size mismatch creates.
        let mut wrong = FieldBytesOf::<p521::NistP521>::default();
        wrong[..64].copy_from_slice(&digest);
        if let Some(wrong_s) = Option::<p521::Scalar>::from(p521::Scalar::from_repr(wrong)) {
            assert_ne!(z, wrong_s, "left-aligned digest must not be the challenge");
        }
    }

    /// `r` must be `x mod n`, matching the verifier. Values below n are
    /// unchanged; the reduction helper never re-hashes.
    #[test]
    fn scalar_from_bytes_mod_n_reduces_mod_order() {
        // A value below the order is returned as-is (66 zero bytes =
        // zero scalar, nonzero input via top padding).
        let mut small = vec![0u8; 66];
        small[65] = 7;
        let s = scalar_from_bytes_mod_n::<p521::NistP521>(&small);
        assert_eq!(s, p521::Scalar::from(7u64));

        // Determinism: identical bytes give identical scalars.
        assert_eq!(scalar_from_bytes_mod_n::<p521::NistP521>(&small), s);
    }

    #[test]
    fn normalize_s_low_is_low_and_idempotent() {
        use elliptic_curve::Field;
        use elliptic_curve::rand_core::UnwrapErr;
        use elliptic_curve::scalar::IsHigh;
        use getrandom::SysRng;
        let one = p256::Scalar::ONE;
        let neg_one = -one;
        assert_eq!(normalize_s_low::<p256::NistP256>(one), one);
        assert_eq!(normalize_s_low::<p256::NistP256>(neg_one), one);
        for _ in 0..8 {
            let s = p256::Scalar::random(&mut UnwrapErr(SysRng));
            let n = normalize_s_low::<p256::NistP256>(s);
            assert!(!bool::from(n.is_high()));
            assert_eq!(normalize_s_low::<p256::NistP256>(n), n);
            assert!(n == s || n == -s);
        }
    }
}
