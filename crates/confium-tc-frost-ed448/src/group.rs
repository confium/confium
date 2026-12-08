//! Group primitives for FROST over Ed448.
//!
//! FROST (draft-irtf-cfrg-frost) is defined generically over a prime-order
//! group. The "Ed448" instantiation works in the untwisted Edwards448 form
//! factor used by RFC 8032 Ed448 signatures so that the aggregate signature
//! verifies under any conformant Ed448 verifier.
//!
//! Scalars are 57-byte little-endian values reduced modulo the group order
//! `L = 2^446 - 138180668098951153520073867485262868939776469920030887889462144113364236096`.
//! Group elements are Edwards448 points; their wire form is the 57-byte
//! compressed-Y encoding used by RFC 8032 Ed448 keys and signatures (the
//! sign of x occupies the most significant bit of the last octet).
//!
//! All FROST math is scalar / point arithmetic in this group; this module
//! adds nothing cryptographically beyond the RFC 8032 scalar pruning rule —
//! it just pins the right curve types and serialization.

use ed448_goldilocks::Scalar;
use ed448_goldilocks::curve::ExtendedPoint;

use crate::error::{CODE_INVALID_COMMITMENT, CODE_MALFORMED_SHARE, FrostError, Result};

/// Byte length of a scalar in its canonical RFC 8032 wire encoding.
pub const SCALAR_BYTES: usize = 57;

/// Byte length of a compressed group element (commitment, public key).
pub const ELEMENT_BYTES: usize = 57;

/// Byte length of an RFC 8032 Ed448 seed (the private key octet string).
pub const SEED_BYTES: usize = 57;

/// Byte length of an RFC 8032 Ed448 signature (`R || s`).
pub const SIGNATURE_BYTES: usize = 2 * ELEMENT_BYTES;

/// The base point B used throughout FROST and Ed448 — the generator of
/// the order-`L` subgroup of edwards448.
#[inline]
pub fn base_point() -> ExtendedPoint {
    ExtendedPoint::generator()
}

/// Multiply the base point B by a scalar — `s·B`.
#[inline]
pub fn mul_base(s: &Scalar) -> ExtendedPoint {
    base_point().scalar_mul(s)
}

/// Encode a scalar to its 57-byte little-endian RFC 8032 wire form.
#[inline]
pub fn scalar_to_bytes(s: &Scalar) -> [u8; SCALAR_BYTES] {
    s.to_bytes_rfc_8032()
}

/// Decode a scalar from its canonical 57-byte RFC 8032 encoding. Rejects
/// non-canonical encodings (value >= L or high padding bits set).
pub fn scalar_from_canonical(bytes: &[u8; SCALAR_BYTES]) -> Result<Scalar> {
    Scalar::from_canonical_bytes(*bytes).ok_or(FrostError::MalformedShare {
        reason: "scalar encoding is not canonical",
        code: CODE_MALFORMED_SHARE,
    })
}

/// Decode a scalar from a slice, validating length and canonicity.
pub fn scalar_from_slice(bytes: &[u8]) -> Result<Scalar> {
    if bytes.len() != SCALAR_BYTES {
        return Err(FrostError::MalformedShare {
            reason: "scalar must be exactly 57 bytes",
            code: CODE_MALFORMED_SHARE,
        });
    }
    let mut arr = [0u8; SCALAR_BYTES];
    arr.copy_from_slice(bytes);
    scalar_from_canonical(&arr)
}

/// Derive the RFC 8032 §5.2.5 secret scalar from a 57-byte private key
/// (seed).
///
/// `h = SHAKE256(seed, 114)`; unlike Ed25519, the LOWER 57 octets of the
/// digest form the scalar buffer (the upper half is the signing prefix),
/// pruned by clearing the two least significant bits of the first octet,
/// clearing all eight bits of the last octet, and setting the highest
/// bit of the second-to-last octet. The pruned integer may exceed the
/// group order L (the RFC's pruning is a uniformity / cofactor rule, not
/// a canonicity rule), so it is reduced mod L; A = s·B and the signing
/// arithmetic are unchanged under that reduction. Note there is no
/// Ed448 illustration in RFC 8032 Appendix A — the §5.2.5 prose above is
/// the normative reference.
pub fn scalar_from_seed(seed: &[u8; SEED_BYTES]) -> Scalar {
    let mut digest = [0u8; 114];
    crate::transcript::shake256(&[seed], &mut digest);
    // Lower half of the digest (RFC 8032 §5.2.5 step 1).
    let mut wide = [0u8; 114];
    wide[..SCALAR_BYTES].copy_from_slice(&digest[..SCALAR_BYTES]);
    // RFC 8032 §5.2.5 step 2 pruning.
    wide[0] &= 0b1111_1100;
    wide[55] |= 0b1000_0000;
    wide[56] = 0;
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// Compress a point to its 57-byte RFC 8032 wire form.
#[inline]
pub fn point_to_bytes(p: &ExtendedPoint) -> [u8; ELEMENT_BYTES] {
    let mut bytes = p.compress().0;
    // compress() leaves the seven low bits of the last octet zero, but
    // pin that invariant locally so callers can rely on canonical form.
    bytes[56] &= 0b1000_0000;
    bytes
}

/// Decompress a 57-byte encoded point. Returns `None` if the encoding is
/// not a valid point on the curve.
pub fn point_from_bytes(bytes: &[u8; ELEMENT_BYTES]) -> Option<ExtendedPoint> {
    ed448_goldilocks::curve::edwards::CompressedEdwardsY(*bytes).decompress()
}

/// Decompress a point from a slice, validating length, canonical padding,
/// and curve membership.
pub fn point_from_slice(bytes: &[u8], party: &str) -> Result<ExtendedPoint> {
    if bytes.len() != ELEMENT_BYTES {
        return Err(FrostError::InvalidCommitment {
            party: party.to_string(),
            reason: "commitment must be exactly 57 bytes",
            code: CODE_INVALID_COMMITMENT,
        });
    }
    if bytes[56] & 0b0111_1111 != 0 {
        return Err(FrostError::InvalidCommitment {
            party: party.to_string(),
            reason: "commitment encoding has non-zero padding bits",
            code: CODE_INVALID_COMMITMENT,
        });
    }
    let mut arr = [0u8; ELEMENT_BYTES];
    arr.copy_from_slice(bytes);
    point_from_bytes(&arr).ok_or(FrostError::InvalidCommitment {
        party: party.to_string(),
        reason: "encoded point is not a valid curve point",
        code: CODE_INVALID_COMMITMENT,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scalar_round_trip() {
        let s = Scalar::from(42u32);
        let bytes = scalar_to_bytes(&s);
        let back = scalar_from_canonical(&bytes).expect("canonical");
        assert_eq!(s, back);
    }

    #[test]
    fn scalar_from_slice_rejects_bad_length() {
        let err = scalar_from_slice(&[0u8; 56]).unwrap_err();
        match err {
            FrostError::MalformedShare { .. } => {}
            other => panic!("expected MalformedShare, got {other:?}"),
        }
    }

    #[test]
    fn scalar_from_canonical_rejects_non_canonical() {
        // Top bits set in the final octet — not canonical.
        let mut bytes = [0u8; 57];
        bytes[56] = 0x01;
        assert!(scalar_from_canonical(&bytes).is_err());
    }

    #[test]
    fn base_point_times_one_is_base() {
        let one = Scalar::one();
        assert_eq!(mul_base(&one), base_point());
    }

    #[test]
    fn point_round_trip_via_base() {
        let s = Scalar::from(123u32);
        let p = mul_base(&s);
        let bytes = point_to_bytes(&p);
        let back = point_from_bytes(&bytes).expect("round trips");
        assert_eq!(p, back);
    }

    #[test]
    fn point_from_slice_rejects_bad_length() {
        let err = point_from_slice(&[0u8; 56], "x").unwrap_err();
        match err {
            FrostError::InvalidCommitment { .. } => {}
            other => panic!("expected InvalidCommitment, got {other:?}"),
        }
    }

    #[test]
    fn point_from_slice_rejects_non_canonical_padding() {
        let mut bytes = [0u8; 57];
        bytes[56] = 0b0100_0000; // sign bit clear but padding set
        let err = point_from_slice(&bytes, "x").unwrap_err();
        match err {
            FrostError::InvalidCommitment { reason, .. } => {
                assert!(reason.contains("padding"));
            }
            other => panic!("expected InvalidCommitment, got {other:?}"),
        }
    }

    /// RFC 8032 §7.4 Ed448 test 1: the secret seed derives the published
    /// public key. This pins the whole chain — SHAKE256 digest, §5.2.5
    /// pruning, base-point multiplication, and point compression.
    #[test]
    fn rfc8032_key_derivation_vector() {
        let seed: [u8; 57] = hex::decode(
            "6c82a562cb808d10d632be89c8513ebf\
             6c929f34ddfa8c9f63c9960ef6e348a3\
             528c8a3fcc2f044e39a3fc5b94492f8f\
             032e7549a20098f95b",
        )
        .expect("hex")
        .try_into()
        .expect("57-byte seed");
        let expected_pk: [u8; 57] = hex::decode(
            "5fd7449b59b461fd2ce787ec616ad46a\
             1da1342485a70e1f8a0ea75d80e96778\
             edf124769b46c7061bd6783df1e50f6c\
             d1fa1abeafe8256180",
        )
        .expect("hex")
        .try_into()
        .expect("57-byte public key");

        let s = scalar_from_seed(&seed);
        let pk = point_to_bytes(&mul_base(&s));
        assert_eq!(pk, expected_pk);
    }
}
