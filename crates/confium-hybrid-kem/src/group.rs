//! The nominal groups of draft-irtf-cfrg-concrete-hybrid-kems
//! §Concrete Nominal Group Instances: the Curve25519 group
//! (§Group-Curve25519), the P-256 group and the P-384 group
//! (§Group-NIST), plus a P-521 group following the P-384 construction
//! pattern (see the crate README for the documented deviations).
//!
//! Group elements are byte strings in the encoding the draft's
//! combiner consumes:
//!
//! - Curve25519: the 32-byte little-endian u-coordinate (RFC 7748);
//! - NIST P-curves: the **uncompressed** SEC1 encoding
//!   (`0x04 || X || Y`, SEC1 §2.3.4), 65/97/133 bytes.
//!
//! Shared secrets (`ElementToSharedSecret`) are the X coordinate of the
//! element in big-endian (`FieldElement-to-Octet-String`, SEC1 §2.3.5)
//! for the P-curves, and the identity function for Curve25519.
//!
//! The one-shot Diffie-Hellman of the curves supported by
//! `confium-tc-ecdh` (X25519, P-256, P-384) is routed through that
//! crate's `inprocess::dh` driver, which validates the peer element
//! (length, curve membership, low-order rejection for the Montgomery
//! curve). P-521 has no `confium-tc-ecdh` support yet; its DH and
//! element arithmetic run on the `p521` crate directly.

#[cfg(any(feature = "p256", feature = "p384", feature = "p521"))]
use zeroize::Zeroize as _;

use crate::error::{Error, Result};

/// The nominal-group surface a hybrid instance needs. Scalars are
/// always represented in their canonical big-endian encoding
/// (`Nscalar` bytes); elements in the draft encodings above.
pub(crate) trait Group {
    /// `Group_T.Nseed`: seed bytes consumed by [`Group::random_scalar`].
    const NSEED: usize;
    /// `Group_T.Nscalar`: scalar encoding length.
    const NSCALAR: usize;
    /// `Group_T.Nelem`: element encoding length (uncompressed).
    const NELEM: usize;
    /// The `confium-tc-ecdh` curve that carries this group's threshold
    /// agreement and one-shot DH, if any.
    const ECDH_CURVE: Option<confium_tc_ecdh::Curve>;

    /// `RandomScalar(seed)`: derive a canonical nonzero scalar from the
    /// seed (draft rejection sampling; see the per-group docs).
    ///
    /// # Errors
    ///
    /// [`Error::ScalarDerivationFailed`] when every candidate chunk is
    /// rejected or the seed has the wrong length.
    fn random_scalar(seed: &[u8]) -> Result<Vec<u8>>;

    /// `Exp(g, scalar)`: the element `[scalar]·g` in the group's
    /// element encoding.
    ///
    /// # Errors
    ///
    /// [`Error::ScalarDerivationFailed`] for a non-canonical or zero
    /// scalar, [`Error::InvalidGroupElement`] for element failures.
    fn base_mult(scalar: &[u8]) -> Result<Vec<u8>>;

    /// `ElementToSharedSecret(Exp(element, scalar))`: the one-shot
    /// Diffie-Hellman of `scalar` with `element`, returning the shared
    /// secret.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidGroupElement`] for a rejected peer element,
    /// [`Error::Traditional`] for a `confium-tc-ecdh` driver failure.
    fn element_dh(scalar: &[u8], element: &[u8]) -> Result<Vec<u8>>;

    /// Convert an element from the `confium-tc-ecdh` canonical
    /// encoding (compressed SEC1 for the P-curves, the u-coordinate for
    /// Curve25519) to the draft's element encoding. The identity where
    /// the two coincide.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidGroupElement`] for a rejected element.
    fn to_draft_encoding(element: &[u8]) -> Result<Vec<u8>>;
}

// ---------------------------------------------------------------------------
// Curve25519 (draft-irtf-cfrg-concrete-hybrid-kems §Group-Curve25519)
// ---------------------------------------------------------------------------

/// The Curve25519 nominal group.
#[cfg(feature = "x25519")]
pub(crate) enum X25519Group {}

/// The Curve25519 generator: the value 9 as a 32-byte little-endian
/// integer (RFC 7748 §4.1).
#[cfg(feature = "x25519")]
const X25519_GENERATOR: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

#[cfg(feature = "x25519")]
impl Group for X25519Group {
    const NSEED: usize = 32;
    const NSCALAR: usize = 32;
    const NELEM: usize = 32;
    const ECDH_CURVE: Option<confium_tc_ecdh::Curve> = Some(confium_tc_ecdh::Curve::X25519);

    /// The identity function per the draft: the 32-byte seed *is* the
    /// scalar (clamping happens inside X25519).
    fn random_scalar(seed: &[u8]) -> Result<Vec<u8>> {
        if seed.len() != Self::NSEED {
            return Err(Error::ScalarDerivationFailed);
        }
        Ok(seed.to_vec())
    }

    /// `Exp(g, x) = X25519(x, 9)`; routed through the `confium-tc-ecdh`
    /// one-shot (which clamps defensively, a no-op relative to X25519's
    /// own clamping).
    fn base_mult(scalar: &[u8]) -> Result<Vec<u8>> {
        Self::element_dh(scalar, &X25519_GENERATOR)
    }

    /// `Exp(p, x) = X25519(x, p)`; `ElementToSharedSecret` is the
    /// identity per the draft, so the DH output *is* the shared secret.
    fn element_dh(scalar: &[u8], element: &[u8]) -> Result<Vec<u8>> {
        confium_tc_ecdh::inprocess::dh(confium_tc_ecdh::Curve::X25519, scalar, element)
            .map_err(Error::from)
    }

    /// The `confium-tc-ecdh` and draft encodings coincide (the raw
    /// u-coordinate).
    fn to_draft_encoding(element: &[u8]) -> Result<Vec<u8>> {
        Ok(element.to_vec())
    }
}

// ---------------------------------------------------------------------------
// NIST P-curves (draft-irtf-cfrg-concrete-hybrid-kems §Group-NIST,
// plus the P-521 extension)
// ---------------------------------------------------------------------------

/// The validated canonical nonzero scalar for a P-curve: `None` for a
/// non-canonical (≥ group order) or zero encoding. This is the same
/// validity check the draft's `RandomScalar` performs via `from_repr`.
#[cfg(any(feature = "p256", feature = "p384", feature = "p521"))]
fn validated_scalar<C>(bytes: &[u8]) -> Option<<C as elliptic_curve::CurveArithmetic>::Scalar>
where
    C: elliptic_curve::Curve + elliptic_curve::CurveArithmetic,
{
    use elliptic_curve::{Field as _, PrimeField as _};
    let repr = match <elliptic_curve::FieldBytes<C>>::try_from(bytes) {
        Ok(repr) => repr,
        Err(_) => return None,
    };
    let scalar = Option::<<C as elliptic_curve::CurveArithmetic>::Scalar>::from(
        <C as elliptic_curve::CurveArithmetic>::Scalar::from_repr(repr),
    )?;
    if bool::from(scalar.is_zero()) {
        return None;
    }
    Some(scalar)
}

/// Canonical big-endian byte encoding of a validated P-curve scalar of
/// `nscalar` bytes (dispatch on the chunk length keeps the walker
/// curve-generic without leaking the scalar type).
#[cfg(any(feature = "p256", feature = "p384", feature = "p521"))]
fn canonical_scalar_bytes(chunk: &[u8], nscalar: usize) -> Option<Vec<u8>> {
    use elliptic_curve::PrimeField as _;
    match nscalar {
        #[cfg(feature = "p256")]
        32 => {
            let scalar = validated_scalar::<p256::NistP256>(chunk)?;
            Some(scalar.to_repr().to_vec())
        }
        #[cfg(feature = "p384")]
        48 => {
            let scalar = validated_scalar::<p384::NistP384>(chunk)?;
            Some(scalar.to_repr().to_vec())
        }
        #[cfg(feature = "p521")]
        66 => {
            let scalar = validated_scalar::<p521::NistP521>(chunk)?;
            Some(scalar.to_repr().to_vec())
        }
        _ => None,
    }
}

/// The draft's seed-walking rejection sampler for the NIST groups
/// (§Group-NIST `RandomScalar`): walk the seed in `Nscalar`-byte
/// chunks; the first chunk decoding to a canonical nonzero scalar
/// wins. `prepare_chunk` adapts a chunk before the canonicality check
/// (the identity for P-256/P-384; the P-521 extension masks the seven
/// unused high bits so candidates are uniform over `[0, 2^521)`).
#[cfg(any(feature = "p256", feature = "p384", feature = "p521"))]
fn nist_random_scalar(
    seed: &[u8],
    nseed: usize,
    nscalar: usize,
    prepare_chunk: fn(&[u8]) -> Vec<u8>,
) -> Result<Vec<u8>> {
    if seed.len() != nseed {
        return Err(Error::ScalarDerivationFailed);
    }
    let mut start = 0usize;
    while start + nscalar <= seed.len() {
        let mut chunk = prepare_chunk(&seed[start..start + nscalar]);
        let candidate = canonical_scalar_bytes(&chunk, nscalar);
        chunk.zeroize();
        if let Some(scalar_bytes) = candidate {
            return Ok(scalar_bytes);
        }
        start += nscalar;
    }
    Err(Error::ScalarDerivationFailed)
}

/// Decode a P-curve SEC1 element (compressed or uncompressed),
/// rejecting malformed encodings and the point at infinity.
#[cfg(any(feature = "p256", feature = "p384", feature = "p521"))]
fn peer_affine<C>(
    bytes: &[u8],
) -> core::result::Result<<C as elliptic_curve::CurveArithmetic>::AffinePoint, elliptic_curve::Error>
where
    C: elliptic_curve::Curve + elliptic_curve::CurveArithmetic,
    <C as elliptic_curve::Curve>::FieldBytesSize: elliptic_curve::sec1::ModulusSize,
    <C as elliptic_curve::CurveArithmetic>::AffinePoint: elliptic_curve::sec1::FromSec1Point<C>,
{
    use elliptic_curve::sec1::FromSec1Point as _;
    let point = <C as elliptic_curve::CurveArithmetic>::AffinePoint::from_sec1_bytes(bytes)?;
    Ok(point)
}

/// `[scalar]·g` in uncompressed SEC1 for a P-curve.
#[cfg(any(feature = "p256", feature = "p384", feature = "p521"))]
fn nist_base_mult<C>(scalar_bytes: &[u8]) -> Result<Vec<u8>>
where
    C: elliptic_curve::Curve + elliptic_curve::CurveArithmetic,
    <C as elliptic_curve::Curve>::FieldBytesSize: elliptic_curve::sec1::ModulusSize,
    <C as elliptic_curve::CurveArithmetic>::AffinePoint:
        elliptic_curve::sec1::FromSec1Point<C> + elliptic_curve::sec1::ToSec1Point<C>,
{
    use elliptic_curve::Group as _;
    use elliptic_curve::sec1::ToSec1Point as _;

    let scalar = validated_scalar::<C>(scalar_bytes).ok_or(Error::InvalidGroupElement)?;
    let point = elliptic_curve::ProjectivePoint::<C>::generator() * scalar;
    let affine: <C as elliptic_curve::CurveArithmetic>::AffinePoint = point.into();
    Ok(affine.to_sec1_point(false).as_bytes().to_vec())
}

/// `ElementToSharedSecret(Exp(element, scalar))` for a P-curve,
/// computed in-crate (no `confium-tc-ecdh` support): decode the peer
/// element, multiply, take the X coordinate.
#[cfg(any(feature = "p256", feature = "p384", feature = "p521"))]
fn nist_element_dh<C>(scalar_bytes: &[u8], element: &[u8]) -> Result<Vec<u8>>
where
    C: elliptic_curve::Curve + elliptic_curve::CurveArithmetic,
    <C as elliptic_curve::Curve>::FieldBytesSize: elliptic_curve::sec1::ModulusSize,
    <C as elliptic_curve::CurveArithmetic>::AffinePoint: elliptic_curve::sec1::FromSec1Point<C>,
{
    use elliptic_curve::point::AffineCoordinates as _;

    let scalar = validated_scalar::<C>(scalar_bytes).ok_or(Error::InvalidGroupElement)?;
    let peer = peer_affine::<C>(element).map_err(|_| Error::InvalidGroupElement)?;
    let shared = elliptic_curve::ProjectivePoint::<C>::from(peer) * scalar;
    let affine: <C as elliptic_curve::CurveArithmetic>::AffinePoint = shared.into();
    Ok(affine.x().to_vec())
}

/// Uncompressed-SEC1 re-encoding of a P-curve element (the identity on
/// elements already uncompressed; decompression for compressed input).
#[cfg(any(feature = "p256", feature = "p384", feature = "p521"))]
fn nist_to_draft_encoding<C>(element: &[u8]) -> Result<Vec<u8>>
where
    C: elliptic_curve::Curve + elliptic_curve::CurveArithmetic,
    <C as elliptic_curve::Curve>::FieldBytesSize: elliptic_curve::sec1::ModulusSize,
    <C as elliptic_curve::CurveArithmetic>::AffinePoint:
        elliptic_curve::sec1::FromSec1Point<C> + elliptic_curve::sec1::ToSec1Point<C>,
{
    use elliptic_curve::sec1::ToSec1Point as _;
    let affine = peer_affine::<C>(element).map_err(|_| Error::InvalidGroupElement)?;
    Ok(affine.to_sec1_point(false).as_bytes().to_vec())
}

#[cfg(any(feature = "p256", feature = "p384", feature = "p521"))]
macro_rules! nist_group {
    ($name:ident, $curve:ty, $nseed:literal, $nscalar:literal, $curve_tag:expr, $prepare:ident) => {
        /// The NIST nominal group for this curve.
        #[allow(non_snake_case)]
        pub(crate) enum $name {}

        impl Group for $name {
            const NSEED: usize = $nseed;
            const NSCALAR: usize = $nscalar;
            const NELEM: usize = 1 + 2 * $nscalar;
            const ECDH_CURVE: Option<confium_tc_ecdh::Curve> = $curve_tag;

            fn random_scalar(seed: &[u8]) -> Result<Vec<u8>> {
                nist_random_scalar(seed, Self::NSEED, Self::NSCALAR, $prepare)
            }

            fn base_mult(scalar: &[u8]) -> Result<Vec<u8>> {
                nist_base_mult::<$curve>(scalar)
            }

            fn element_dh(scalar: &[u8], element: &[u8]) -> Result<Vec<u8>> {
                if let Some(curve) = Self::ECDH_CURVE {
                    // Route through the confium-tc-ecdh one-shot: the
                    // shared secret is the X coordinate of [s]·Y.
                    return confium_tc_ecdh::inprocess::dh(curve, scalar, element)
                        .map_err(Error::from);
                }
                nist_element_dh::<$curve>(scalar, element)
            }

            fn to_draft_encoding(element: &[u8]) -> Result<Vec<u8>> {
                nist_to_draft_encoding::<$curve>(element)
            }
        }
    };
}

/// Identity chunk preparation for the draft's plain rejection sampler.
#[cfg(any(feature = "p256", feature = "p384"))]
fn passthrough_chunk(chunk: &[u8]) -> Vec<u8> {
    chunk.to_vec()
}

#[cfg(feature = "p256")]
nist_group!(
    P256Group,
    p256::NistP256,
    128,
    32,
    Some(confium_tc_ecdh::Curve::P256),
    passthrough_chunk
);

#[cfg(feature = "p384")]
nist_group!(
    P384Group,
    p384::NistP384,
    48,
    48,
    Some(confium_tc_ecdh::Curve::P384),
    passthrough_chunk
);

/// Mask the seven unused high bits of a 66-byte P-521 scalar candidate
/// so it is uniform over `[0, 2^521)` before the canonicality check
/// (a plain 66-byte candidate is ≥ the 521-bit order ~99.2% of the
/// time, so the draft's plain sampler cannot use a small seed here).
#[cfg(feature = "p521")]
fn mask_p521_chunk(chunk: &[u8]) -> Vec<u8> {
    let mut masked = chunk.to_vec();
    if let Some(first) = masked.first_mut() {
        *first &= 0x01;
    }
    masked
}

// P-521 follows the P-384 construction pattern with two documented
// deviations (see the crate README): scalars are derived from
// masked 66-byte chunks (rejection probability ~2^-258 per chunk
// instead of ~99.2%), and the one-shot DH runs on the `p521` crate
// because `confium-tc-ecdh` does not carry P-521 yet (so the group
// has no threshold support either).
#[cfg(feature = "p521")]
nist_group!(P521Group, p521::NistP521, 132, 66, None, mask_p521_chunk);

#[cfg(test)]
mod tests {
    use super::*;

    /// RandomScalar returns canonical nonzero scalars for a
    /// 0x42-repeated seed on every enabled curve (canonical on every
    /// curve: 0x42-chunks are far below every group order), and
    /// P-521's masked top byte never carries the cleared bits.
    #[test]
    fn random_scalar_produces_canonical_scalars() {
        let max_seed = [0x42_u8; 192];
        #[cfg(feature = "x25519")]
        {
            let s = X25519Group::random_scalar(&max_seed[..32]).expect("x25519 scalar");
            assert_eq!(s.len(), 32);
        }
        #[cfg(feature = "p256")]
        {
            let s = P256Group::random_scalar(&max_seed[..128]).expect("p256 scalar");
            assert_eq!(s.len(), 32);
            assert!(validated_scalar::<p256::NistP256>(&s).is_some());
        }
        #[cfg(feature = "p384")]
        {
            let s = P384Group::random_scalar(&max_seed[..48]).expect("p384 scalar");
            assert_eq!(s.len(), 48);
            assert!(validated_scalar::<p384::NistP384>(&s).is_some());
        }
        #[cfg(feature = "p521")]
        {
            let s = P521Group::random_scalar(&max_seed[..132]).expect("p521 scalar");
            assert_eq!(s.len(), 66);
            assert!(validated_scalar::<p521::NistP521>(&s).is_some());
            assert_eq!(s[0] & 0x01, s[0], "masked top bits stay clear");
        }
    }

    /// An all-zero seed rejects everywhere (zero scalar), and a
    /// wrong-size seed is rejected before any sampling.
    #[test]
    fn zero_and_short_seeds_reject() {
        let zero = [0u8; 192];
        #[cfg(feature = "p256")]
        {
            assert!(matches!(
                P256Group::random_scalar(&zero[..128]),
                Err(Error::ScalarDerivationFailed)
            ));
            assert!(matches!(
                P256Group::random_scalar(&zero[..64]),
                Err(Error::ScalarDerivationFailed)
            ));
        }
        #[cfg(feature = "p384")]
        assert!(matches!(
            P384Group::random_scalar(&zero[..48]),
            Err(Error::ScalarDerivationFailed)
        ));
        #[cfg(feature = "p521")]
        assert!(matches!(
            P521Group::random_scalar(&zero[..132]),
            Err(Error::ScalarDerivationFailed)
        ));
        // X25519's RandomScalar is the identity per the draft: any
        // 32-byte seed (including all-zero) is accepted; clamping and
        // low-order handling happen inside the DH.
        #[cfg(feature = "x25519")]
        assert_eq!(
            X25519Group::random_scalar(&zero[..32]).expect("identity"),
            zero[..32]
        );
    }

    /// base_mult of a canonical scalar emits the draft's uncompressed
    /// element encoding; the in-crate P-521 DH is symmetric and emits
    /// the X coordinate.
    #[test]
    fn base_mult_and_dh_encodings_match_the_draft() {
        #[cfg(feature = "p256")]
        {
            let ek = P256Group::base_mult(&[0x02_u8; 32]).expect("p256 base mult");
            assert_eq!(ek.len(), P256Group::NELEM);
            assert_eq!(ek[0], 0x04);
        }
        #[cfg(feature = "p384")]
        {
            let ek = P384Group::base_mult(&[0x02_u8; 48]).expect("p384 base mult");
            assert_eq!(ek.len(), P384Group::NELEM);
            assert_eq!(ek[0], 0x04);
        }
        #[cfg(feature = "p521")]
        {
            // Canonical P-521 scalars: first byte below 0x02 (the
            // 521st-bit boundary).
            let scalar = {
                let mut s = [0x02_u8; 66];
                s[0] = 0x00;
                s
            };
            let ek = P521Group::base_mult(&scalar).expect("p521 base mult");
            assert_eq!(ek.len(), P521Group::NELEM);
            assert_eq!(ek[0], 0x04);
            // element_dh(a, g·b) == element_dh(b, g·a)
            let mut a = [0x03_u8; 66];
            let mut b = [0x07_u8; 66];
            a[0] = 0x00;
            b[0] = 0x00;
            let pub_a = P521Group::base_mult(&a).expect("pub a");
            let pub_b = P521Group::base_mult(&b).expect("pub b");
            let ss_alice = P521Group::element_dh(&a, &pub_b).expect("dh alice");
            let ss_bob = P521Group::element_dh(&b, &pub_a).expect("dh bob");
            assert_eq!(ss_alice, ss_bob);
            assert_eq!(ss_alice.len(), 66);
        }
    }

    /// to_draft_encoding maps the compressed-SEC1 public keys carried
    /// in confium-tc-ecdh share blobs to the draft's uncompressed
    /// encoding (identity for Curve25519).
    #[test]
    fn compressed_public_keys_map_to_draft_encodings() {
        #[cfg(feature = "p256")]
        {
            let ek = P256Group::base_mult(&[0x02_u8; 32]).expect("ek");
            let point = peer_affine::<p256::NistP256>(&ek).expect("point");
            use elliptic_curve::sec1::ToSec1Point as _;
            let compressed = point.to_sec1_point(true).as_bytes().to_vec();
            let round = P256Group::to_draft_encoding(&compressed).expect("decode");
            assert_eq!(round, ek);
        }
        #[cfg(feature = "x25519")]
        {
            let raw = [0x42_u8; 32];
            assert_eq!(X25519Group::to_draft_encoding(&raw).expect("id"), raw);
        }
    }
}
