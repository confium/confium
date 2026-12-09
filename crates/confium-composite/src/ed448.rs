//! RFC 8032 pure Ed448 signing and verification.
//!
//! Ed448 is the 256-bit-classical sibling of Ed25519 (RFC 8032 §5.2,
//! PureEdDSA over Edwards448 with `dom4(0, ∅)` and SHAKE256). It is the
//! classical component of the `ML-DSA-87+Ed448` composite signature
//! (RFC 9980); in this crate it pairs with ML-DSA-87 in the
//! level-matched 256-bit composite pair.
//!
//! The arithmetic uses the `ed448-goldilocks` crate primitives:
//!
//! - public key: the 57-byte compressed-Y encoding of `s·B` (§5.2.5);
//! - signature: `R || S`, 114 bytes total (§5.2);
//! - challenge: `k = SHAKE256(dom4 ‖ R ‖ A ‖ M, 114) mod L` (§5.2.7);
//! - signing nonce: `r = SHAKE256(dom4 ‖ prefix ‖ M, 114) mod L`
//!   (§5.2, deterministic — signing the same message twice yields the
//!   same signature);
//! - verification (§5.2.7): `R` and `A` must decode as curve points in
//!   the prime-order subgroup, `S` must be canonical, and the
//!   cofactorless equation `[S]B = R + [k]A` must hold (RFC 8032 states
//!   the cofactorless form is sufficient for Ed448).
//!
//! Key sizes (RFC 8032):
//!
//! | Item        | Bytes |
//! |-------------|------:|
//! | Seed        | 57    |
//! | Public key  | 57    |
//! | Signature   | 114   |

use ed448_goldilocks::Scalar;
use ed448_goldilocks::curve::ExtendedPoint;

/// Byte length of an RFC 8032 Ed448 seed (the private key octet string).
pub const ED448_SEED_LEN: usize = 57;

/// Byte length of an Ed448 public key (compressed-Y encoding).
pub const ED448_PUBLIC_KEY_LEN: usize = 57;

/// Byte length of an RFC 8032 Ed448 signature (`R || S`).
pub const ED448_SIGNATURE_LEN: usize = 114;

/// The RFC 8032 Ed448 domain prefix: `dom4(0, ∅)` = "SigEd448" with
/// phflag 0 and an empty context (PureEdDSA).
const DOM4_PURE: &[u8] = b"SigEd448\x00\x00";

/// Squeeze `out.len()` bytes from SHAKE256 over the concatenated parts.
fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    use shake::digest::ExtendableOutput as _;
    use shake::digest::Update as _;
    use shake::digest::XofReader as _;

    let mut sponge = shake::Shake256::default();
    for part in parts {
        sponge.update(part);
    }
    let mut reader = sponge.finalize_xof();
    reader.read(out);
}

/// Encode a scalar to its 57-byte little-endian RFC 8032 wire form.
fn scalar_to_bytes(s: &Scalar) -> [u8; ED448_SEED_LEN] {
    s.to_bytes_rfc_8032()
}

/// Decode a canonical (value < L, zero-padded) 57-byte scalar.
fn scalar_from_canonical(bytes: &[u8; ED448_SEED_LEN]) -> Option<Scalar> {
    Scalar::from_canonical_bytes(*bytes)
}

/// Multiply the base point B by a scalar — `s·B`.
fn mul_base(s: &Scalar) -> ExtendedPoint {
    ExtendedPoint::generator().scalar_mul(s)
}

/// Compress a point to its 57-byte RFC 8032 wire form.
fn point_to_bytes(p: &ExtendedPoint) -> [u8; ED448_PUBLIC_KEY_LEN] {
    let mut bytes = p.compress().0;
    // compress() leaves the seven low bits of the last octet zero, but
    // pin that invariant locally so callers can rely on canonical form.
    bytes[56] &= 0b1000_0000;
    bytes
}

/// Decompress a 57-byte encoded point, rejecting non-canonical padding
/// and points outside the prime-order subgroup.
fn decode_point(bytes: &[u8]) -> Option<ExtendedPoint> {
    if bytes.len() != ED448_PUBLIC_KEY_LEN {
        return None;
    }
    if bytes[56] & 0b0111_1111 != 0 {
        return None;
    }
    let mut arr = [0u8; ED448_PUBLIC_KEY_LEN];
    arr.copy_from_slice(bytes);
    let p = ed448_goldilocks::curve::edwards::CompressedEdwardsY(arr).decompress()?;
    // Strict mode: the cofactorless verification equation is only sound
    // against small-subgroup attacks when both R and A are torsion-free.
    if !p.is_torsion_free() {
        return None;
    }
    Some(p)
}

/// Derive the RFC 8032 §5.2.5 secret scalar and signing prefix from a
/// 57-byte seed.
///
/// `h = SHAKE256(seed, 114)`; the LOWER 57 octets of the digest form the
/// scalar buffer (the upper half is the signing prefix), pruned by
/// clearing the two least significant bits of the first octet, setting
/// the highest bit of the 56th octet, and clearing the last octet. The
/// pruned integer may exceed the group order L (pruning is a
/// uniformity / cofactor rule, not a canonicity rule), so it is reduced
/// mod L; `A = s·B` and the signing arithmetic are unchanged under that
/// reduction.
fn scalar_from_seed(seed: &[u8; ED448_SEED_LEN]) -> (Scalar, [u8; ED448_SEED_LEN]) {
    let mut digest = [0u8; 114];
    shake256(&[seed], &mut digest);
    let mut prefix = [0u8; ED448_SEED_LEN];
    prefix.copy_from_slice(&digest[ED448_SEED_LEN..]);
    // Lower half of the digest (RFC 8032 §5.2.5 step 1).
    let mut wide = [0u8; 114];
    wide[..ED448_SEED_LEN].copy_from_slice(&digest[..ED448_SEED_LEN]);
    // RFC 8032 §5.2.5 step 2 pruning.
    wide[0] &= 0b1111_1100;
    wide[55] |= 0b1000_0000;
    wide[56] = 0;
    (Scalar::from_bytes_mod_order_wide(&wide), prefix)
}

/// The RFC 8032 §5.2.7 challenge scalar
/// `k = SHAKE256(dom4(0, ∅) ‖ R ‖ A ‖ M, 114)` reduced mod L.
fn challenge(
    r_bytes: &[u8; ED448_PUBLIC_KEY_LEN],
    a_bytes: &[u8; ED448_PUBLIC_KEY_LEN],
    msg: &[u8],
) -> Scalar {
    let mut digest = [0u8; 114];
    shake256(&[DOM4_PURE, r_bytes, a_bytes, msg], &mut digest);
    Scalar::from_bytes_mod_order_wide(&digest)
}

/// An Ed448 keypair for single-holder signing and verification.
#[derive(Debug, Clone)]
pub struct Ed448Keypair {
    /// The raw public key (57 bytes, compressed-Y).
    pub public_key: [u8; ED448_PUBLIC_KEY_LEN],
    scalar: Scalar,
    prefix: [u8; ED448_SEED_LEN],
}

impl Ed448Keypair {
    /// Generate a fresh keypair from the OS RNG.
    pub fn generate() -> Self {
        use rand_core::RngCore as _;
        let mut seed = [0u8; ED448_SEED_LEN];
        rand_core::OsRng.fill_bytes(&mut seed);
        Self::from_seed(&seed)
    }

    /// Derive a keypair deterministically from a 57-byte seed
    /// (RFC 8032 §5.2.5).
    pub fn from_seed(seed: &[u8; ED448_SEED_LEN]) -> Self {
        let (scalar, prefix) = scalar_from_seed(seed);
        let public_key = point_to_bytes(&mul_base(&scalar));
        Self {
            public_key,
            scalar,
            prefix,
        }
    }

    /// Sign a message (RFC 8032 §5.2 PureEdDSA; deterministic).
    pub fn sign(&self, message: &[u8]) -> [u8; ED448_SIGNATURE_LEN] {
        // r = SHAKE256(dom4 || prefix || M, 114) mod L.
        let mut r_digest = [0u8; 114];
        shake256(&[DOM4_PURE, &self.prefix, message], &mut r_digest);
        let r_scalar = Scalar::from_bytes_mod_order_wide(&r_digest);
        let r_bytes = point_to_bytes(&mul_base(&r_scalar));
        // k = SHAKE256(dom4 || R || A || M, 114) mod L.
        let k = challenge(&r_bytes, &self.public_key, message);
        // S = (r + k·s) mod L.
        let s_scalar = r_scalar + self.scalar * k;
        let mut sig = [0u8; ED448_SIGNATURE_LEN];
        sig[..ED448_PUBLIC_KEY_LEN].copy_from_slice(&r_bytes);
        sig[ED448_PUBLIC_KEY_LEN..].copy_from_slice(&scalar_to_bytes(&s_scalar));
        sig
    }
}

/// Verify an RFC 8032 pure Ed448 signature over `message` with the given
/// 57-byte encoded public key.
///
/// The signature is the 114-byte `R || S` encoding per RFC 8032 §5.2.
/// Every failure mode (length, canonical padding, curve membership,
/// subgroup membership, non-canonical `S`, failed equation) decodes to
/// `false`, matching how callers and the RFC treat invalid signatures.
#[must_use]
pub fn verify_ed448(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != ED448_PUBLIC_KEY_LEN {
        return false;
    }
    if public_key[56] & 0b0111_1111 != 0 {
        return false;
    }
    let mut a_bytes = [0u8; ED448_PUBLIC_KEY_LEN];
    a_bytes.copy_from_slice(public_key);
    let pk = match decode_point(&a_bytes) {
        Some(p) => p,
        None => return false,
    };
    if signature.len() != ED448_SIGNATURE_LEN {
        return false;
    }
    let (r_bytes, s_bytes) = signature.split_at(ED448_PUBLIC_KEY_LEN);
    let r_bytes: &[u8; ED448_PUBLIC_KEY_LEN] = r_bytes.try_into().expect("split at 57");
    let Some(r_point) = decode_point(r_bytes) else {
        return false;
    };
    let s_bytes: &[u8; ED448_SEED_LEN] = s_bytes.try_into().expect("split at 114");
    let Some(s) = scalar_from_canonical(s_bytes) else {
        return false;
    };
    // RFC 8032 §5.2.7 step 2.
    let k = challenge(r_bytes, &a_bytes, message);
    // RFC 8032 §5.2.7 step 3 (cofactorless): [S]B == R + [k]A.
    let lhs = mul_base(&s);
    let rhs = r_point + (pk * k);
    lhs == rhs
}

#[cfg(test)]
mod tests {
    use super::*;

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
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
            .collect()
    }

    fn seed_1() -> [u8; ED448_SEED_LEN] {
        unhex(SEED_1).try_into().expect("57 bytes")
    }

    #[test]
    fn rfc8032_seed_derives_public_key() {
        // Both published vectors: seed → public key via §5.2.5.
        for (seed, pk) in [(SEED_1, PUBLIC_KEY_1), (SEED_2, PUBLIC_KEY_2)] {
            let seed: [u8; ED448_SEED_LEN] = unhex(seed).try_into().expect("57 bytes");
            let kp = Ed448Keypair::from_seed(&seed);
            assert_eq!(
                kp.public_key.to_vec(),
                unhex(pk),
                "seed must derive the published key"
            );
        }
    }

    #[test]
    fn rfc8032_signing_reproduces_test1_vector() {
        // Ed448 signing is deterministic: seed → sign(b"") must yield
        // exactly the RFC 8032 §7.4 test 1 signature.
        let kp = Ed448Keypair::from_seed(&seed_1());
        let sig = kp.sign(b"");
        assert_eq!(
            sig.to_vec(),
            unhex(SIGNATURE_1),
            "signing must reproduce RFC 8032 test 1"
        );
    }

    #[test]
    fn rfc8032_vector2_verifies() {
        let seed: [u8; ED448_SEED_LEN] = unhex(SEED_2).try_into().expect("57 bytes");
        let kp = Ed448Keypair::from_seed(&seed);
        let sig = kp.sign(MESSAGE_2);
        assert_eq!(
            sig.to_vec(),
            unhex(SIGNATURE_2),
            "signing must reproduce RFC 8032 test 2"
        );
        assert!(
            verify_ed448(&unhex(PUBLIC_KEY_2), MESSAGE_2, &sig),
            "RFC 8032 Ed448 test 2 must verify"
        );
    }

    #[test]
    fn rfc8032_vector1_verifies() {
        assert!(verify_ed448(&unhex(PUBLIC_KEY_1), b"", &unhex(SIGNATURE_1)));
    }

    #[test]
    fn tampered_signature_fails() {
        let pk = unhex(PUBLIC_KEY_1);
        // Tamper with the scalar half.
        let mut sig = unhex(SIGNATURE_1);
        sig[100] ^= 0x01;
        assert!(!verify_ed448(&pk, b"", &sig));
        // Tamper with the point half.
        let mut sig = unhex(SIGNATURE_1);
        sig[10] ^= 0x01;
        assert!(!verify_ed448(&pk, b"", &sig));
    }

    #[test]
    fn wrong_message_fails() {
        let kp = Ed448Keypair::from_seed(&seed_1());
        let sig = kp.sign(b"original");
        assert!(verify_ed448(&kp.public_key, b"original", &sig));
        assert!(!verify_ed448(&kp.public_key, b"different", &sig));
    }

    #[test]
    fn malformed_lengths_fail() {
        let kp = Ed448Keypair::from_seed(&seed_1());
        let sig = kp.sign(b"msg");
        assert!(!verify_ed448(&kp.public_key[..56], b"msg", &sig));
        assert!(!verify_ed448(&kp.public_key, b"msg", &sig[..113]));
        assert!(!verify_ed448(&kp.public_key, b"msg", &[]));
    }

    #[test]
    fn non_canonical_scalar_fails() {
        let kp = Ed448Keypair::from_seed(&seed_1());
        let mut sig = kp.sign(b"msg");
        // L ≤ S must be rejected: set every bit of the scalar region.
        for b in sig[ED448_PUBLIC_KEY_LEN..].iter_mut() {
            *b = 0xff;
        }
        assert!(!verify_ed448(&kp.public_key, b"msg", &sig));
    }

    #[test]
    fn generated_keypair_round_trip() {
        let kp = Ed448Keypair::generate();
        assert_eq!(kp.public_key.len(), ED448_PUBLIC_KEY_LEN);
        let msg = b"confium ed448 round trip";
        let sig = kp.sign(msg);
        assert_eq!(sig.len(), ED448_SIGNATURE_LEN);
        assert!(verify_ed448(&kp.public_key, msg, &sig));
        let mut bad = sig;
        bad[57] ^= 1;
        assert!(!verify_ed448(&kp.public_key, msg, &bad));
    }
}
