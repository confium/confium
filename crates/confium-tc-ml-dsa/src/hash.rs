//! SHAKE256 helper used for commitments, digests, and protocol hashes.

use shake::digest::ExtendableOutput as _;
use shake::digest::Update as _;
use shake::digest::XofReader as _;

/// Squeeze `out.len()` bytes from SHAKE256 over the concatenated parts.
pub(crate) fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut sponge = shake::Shake256::default();
    for part in parts {
        sponge.update(part);
    }
    let mut reader = sponge.finalize_xof();
    reader.read(out);
}

/// 32-byte SHAKE256 digest over the concatenated parts.
#[must_use]
pub(crate) fn shake256_32(parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    shake256(parts, &mut out);
    out
}

/// 32-byte SHAKE256 digest over a domain prefix and a list of fixed
/// 32-byte entries.
#[must_use]
pub(crate) fn shake256_parts(domain: &[u8], list: &[[u8; 32]]) -> [u8; 32] {
    let mut parts: Vec<&[u8]> = Vec::with_capacity(list.len() + 1);
    parts.push(domain);
    for entry in list {
        parts.push(&entry[..]);
    }
    shake256_32(&parts)
}

/// 64-byte SHAKE256 digest over the concatenated parts (e.g. tr = H(pk)).
#[must_use]
pub(crate) fn shake256_64(parts: &[&[u8]]) -> [u8; 64] {
    let mut out = [0u8; 64];
    shake256(parts, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_concatenate() {
        let a = shake256_32(&[b"hello", b" ", b"world"]);
        let b = shake256_32(&[b"hello world"]);
        assert_eq!(a, b);
        let c = shake256_32(&[b"hello worldX"]);
        assert_ne!(a, c);
    }
}
