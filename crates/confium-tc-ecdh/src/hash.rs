//! Hash helpers for the share-blob commitments and binding digests.
//!
//! Digest choice per curve (mirroring each curve's "native" hash):
//!
//! - Coefficient commitments — the dealer's per-coefficient commitments:
//!   SHA-512 for X25519, SHAKE256 for X448 (both 64-byte outputs, per
//!   the Montgomery family's hash-based commitment model), and
//!   Feldman point commitments for the P-curves (no hash).
//! - Binding digests — 32-byte values over each party's material:
//!   truncated SHA-512 for X25519, SHAKE256 for X448, SHA-256 for
//!   P-256, truncated SHA-384 for P-384, truncated SHA-512 for P-521.

use sha2::Digest as _;
use shake::digest::ExtendableOutput as _;
use shake::digest::Update as _;
use shake::digest::XofReader as _;

/// SHA-256 digest over the concatenated parts (P-256 family).
#[must_use]
pub(crate) fn sha256_32(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = sha2::Sha256::new();
    for part in parts {
        sha2::Digest::update(&mut h, part);
    }
    h.finalize().into()
}

/// First 32 bytes of SHA-384 over the concatenated parts (P-384 family).
#[must_use]
pub(crate) fn sha384_truncated_32(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = sha2::Sha384::new();
    for part in parts {
        sha2::Digest::update(&mut h, part);
    }
    let full = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

/// First 32 bytes of SHA-512 over the concatenated parts (X25519 family).
#[must_use]
pub(crate) fn sha512_truncated_32(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = sha2::Sha512::new();
    for part in parts {
        sha2::Digest::update(&mut h, part);
    }
    let full = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

/// Full 64-byte SHA-512 digest over the concatenated parts (X25519
/// coefficient commitments).
#[must_use]
pub(crate) fn sha512_64(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = sha2::Sha512::new();
    for part in parts {
        sha2::Digest::update(&mut h, part);
    }
    h.finalize().into()
}

/// SHAKE256 squeezed to `N` bytes over the concatenated parts (X448
/// family).
fn shake256<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    let mut sponge = shake::Shake256::default();
    for part in parts {
        sponge.update(part);
    }
    let mut out = [0u8; N];
    let mut reader = sponge.finalize_xof();
    reader.read(&mut out);
    out
}

/// 32-byte SHAKE256 digest (X448 binding / list digests).
#[must_use]
pub(crate) fn shake256_32(parts: &[&[u8]]) -> [u8; 32] {
    shake256(parts)
}

/// 64-byte SHAKE256 digest (X448 coefficient commitments).
#[must_use]
pub(crate) fn shake256_64(parts: &[&[u8]]) -> [u8; 64] {
    shake256(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_concatenate() {
        let a = sha256_32(&[b"hello", b" ", b"world"]);
        let b = sha256_32(&[b"hello world"]);
        assert_eq!(a, b);
        let c = sha512_truncated_32(&[b"hello world"]);
        assert_ne!(a, c);
    }

    #[test]
    fn truncated_digests_are_prefix_free_per_function() {
        let mut parts: Vec<&[u8]> = vec![b"confium"];
        let one = sha384_truncated_32(&parts);
        parts.push(b"x");
        let two = sha384_truncated_32(&parts);
        assert_ne!(one, two);

        let one = shake256_32(&[b"confium"]);
        let two = shake256_64(&[b"confium"]);
        assert_eq!(&one[..], &two[..32]);
    }
}
