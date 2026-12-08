//! Independent RFC 8032 §5.2.7 Ed448 verification.
//!
//! This module implements **pure Ed448 verification** directly from the
//! RFC: decode the public key and both signature halves canonically,
//! compute the challenge `k = SHAKE256(dom4(0, ∅) ‖ R ‖ A ‖ M, 114) mod L`,
//! and check the group equation `[S]B = R + [k]A` (the cofactorless form,
//! which RFC 8032 §5.2.7 states is sufficient; strict-mode additionally
//! requires R and A to be in the prime-order subgroup).
//!
//! It shares no code with the FROST signing path beyond the low-level
//! [`crate::group`] primitives, so the in-process tests can use it as the
//! independent standard verifier for threshold aggregates: if the
//! aggregation algebra is wrong, the equation fails here.

use ed448_goldilocks::Scalar;
use ed448_goldilocks::curve::ExtendedPoint;

use crate::group;
use crate::transcript;

/// Verify an RFC 8032 pure Ed448 signature over `message` with the given
/// 57-byte encoded public key.
///
/// The signature is the 114-byte `R || S` encoding per RFC 8032 §5.2:
/// the first 57 bytes decode as the point R, the last 57 bytes decode as
/// the scalar S (which must be canonical, i.e. < L with zero padding).
///
/// # Errors
///
/// None — every failure mode decodes to `false`, matching how callers
/// and the RFC treat invalid signatures.
#[must_use]
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Some(pk) = decode_point(public_key) else {
        return false;
    };
    let Some(r_bytes) = signature
        .get(0..group::ELEMENT_BYTES)
        .and_then(|b| <&[u8; group::ELEMENT_BYTES]>::try_from(b).ok())
    else {
        return false;
    };
    let Some(s) = signature
        .get(group::ELEMENT_BYTES..group::SIGNATURE_BYTES)
        .and_then(decode_scalar)
    else {
        return false;
    };
    verify_components(&pk, r_bytes, s, message)
}

/// Decode a 57-byte encoded point with canonical padding and
/// prime-subgroup checks.
fn decode_point(bytes: &[u8]) -> Option<ExtendedPoint> {
    // group::point_from_slice enforces length, canonical padding, and
    // curve membership.
    let p = group::point_from_slice(bytes, "verify").ok()?;
    // Strict mode: reject points outside the prime-order subgroup. The
    // cofactorless verification equation is only sound against
    // small-subgroup attacks when both R and A are torsion-free.
    if !p.is_torsion_free() {
        return None;
    }
    Some(p)
}

fn decode_scalar(bytes: &[u8]) -> Option<Scalar> {
    let arr: &[u8; group::SCALAR_BYTES] = bytes.try_into().ok()?;
    group::scalar_from_canonical(arr).ok()
}

/// Verify with already-decoded components — `r` is the encoded point R
/// bytes, `s` the decoded scalar S, `pk` the decoded public key.
fn verify_components(
    pk: &ExtendedPoint,
    r_bytes: &[u8; group::ELEMENT_BYTES],
    s: Scalar,
    message: &[u8],
) -> bool {
    let r_point = match group::point_from_bytes(r_bytes) {
        Some(p) if p.is_torsion_free() => p,
        _ => return false,
    };
    // RFC 8032 §5.2.7 step 2.
    let k = transcript::rfc8032_challenge(r_bytes, &group::point_to_bytes(pk), message);
    // RFC 8032 §5.2.7 step 3 (cofactorless): [S]B == R + [k]A.
    let lhs = group::mul_base(&s);
    let rhs = r_point + (*pk * k);
    lhs == rhs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::{scalar_from_seed, scalar_to_bytes};

    /// RFC 8032 §7.4 Ed448 test 1 — blank message.
    const SEED_1: &str = "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b";
    const PUBLIC_KEY_1: &str = "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180";
    const SIGNATURE_1: &str = "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600";

    /// RFC 8032 §7.4 Ed448 test 2 — one octet `03`.
    const SEED_2: &str = "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e";
    const PUBLIC_KEY_2: &str = "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480";
    const MESSAGE_2: &[u8] = &[0x03];
    const SIGNATURE_2: &str = "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cbcee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0ff3348ab21aa4adafd1d234441cf807c03a00";

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s).expect("valid hex")
    }

    #[test]
    fn rfc8032_test1_vector_verifies() {
        let pk = unhex(PUBLIC_KEY_1);
        let sig = unhex(SIGNATURE_1);
        assert_eq!(pk.len(), 57);
        assert_eq!(sig.len(), 114);
        assert!(verify(&pk, b"", &sig), "RFC 8032 Ed448 test 1 must verify");
    }

    #[test]
    fn rfc8032_test2_vector_verifies() {
        let pk = unhex(PUBLIC_KEY_2);
        let sig = unhex(SIGNATURE_2);
        assert!(
            verify(&pk, MESSAGE_2, &sig),
            "RFC 8032 Ed448 test 2 must verify"
        );
    }

    #[test]
    fn rfc8032_seed_derives_public_key() {
        // Both published vectors: seed → public key via §5.2.5.
        for (seed, pk) in [(SEED_1, PUBLIC_KEY_1), (SEED_2, PUBLIC_KEY_2)] {
            let seed: [u8; 57] = unhex(seed).try_into().unwrap();
            let expected = unhex(pk);
            let s = scalar_from_seed(&seed);
            let derived = group::point_to_bytes(&group::mul_base(&s));
            assert_eq!(
                derived[..],
                expected[..],
                "seed must derive the published key"
            );
        }
    }

    #[test]
    fn tampered_signature_fails() {
        let pk = unhex(PUBLIC_KEY_1);
        let mut sig = unhex(SIGNATURE_1);
        // Tamper with the scalar half.
        sig[100] ^= 0x01;
        assert!(!verify(&pk, b"", &sig));
        // Tamper with the point half.
        let mut sig = unhex(SIGNATURE_1);
        sig[10] ^= 0x01;
        assert!(!verify(&pk, b"", &sig));
    }

    #[test]
    fn wrong_message_fails() {
        let pk = unhex(PUBLIC_KEY_2);
        let sig = unhex(SIGNATURE_2);
        assert!(!verify(&pk, b"other message", &sig));
    }

    #[test]
    fn malformed_lengths_fail() {
        let pk = unhex(PUBLIC_KEY_1);
        let sig = unhex(SIGNATURE_1);
        assert!(!verify(&pk[..56], b"", &sig));
        assert!(!verify(&pk, b"", &sig[..113]));
        assert!(!verify(&pk, b"", &[]));
    }

    #[test]
    fn non_canonical_scalar_fails() {
        let pk = unhex(PUBLIC_KEY_1);
        let mut sig = unhex(SIGNATURE_1);
        // L ≤ S must be rejected: set every bit of the scalar region.
        for b in sig[57..].iter_mut() {
            *b = 0xff;
        }
        assert!(!verify(&pk, b"", &sig));
    }

    #[test]
    fn self_consistent_single_party_signature() {
        // Not from the FROST path: derive a key, then check that a
        // manually-constructed RFC 8032 signature verifies. Pins the
        // challenge derivation against the key-derivation vector
        // independently of the FROST algebra.
        let seed: [u8; 57] = unhex(SEED_2).try_into().unwrap();
        let s = scalar_from_seed(&seed);
        let pk = group::point_to_bytes(&group::mul_base(&s));
        let msg = b"single party";

        // r = SHAKE256(dom4 || prefix || M), prefix = upper half of digest.
        let mut digest = [0u8; 114];
        transcript::shake256(&[&seed], &mut digest);
        let prefix: [u8; 57] = digest[57..].try_into().unwrap();
        let mut r_digest = [0u8; 114];
        transcript::shake256(&[transcript::DOM4_PURE, &prefix, msg], &mut r_digest);
        let r_scalar = Scalar::from_bytes_mod_order_wide(&r_digest);
        let r_bytes = group::point_to_bytes(&group::mul_base(&r_scalar));

        let k = transcript::rfc8032_challenge(&r_bytes, &pk, msg);
        let sig_scalar = r_scalar + s * k;
        let mut sig = [0u8; 114];
        sig[..57].copy_from_slice(&r_bytes);
        sig[57..].copy_from_slice(&scalar_to_bytes(&sig_scalar));
        assert!(verify(&pk, msg, &sig));
        assert!(!verify(&pk, b"different", &sig));
    }
}
