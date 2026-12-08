//! Fiat-Shamir transcript for FROST-ed448.
//!
//! The FROST spec (draft-irtf-cfrg-frost, §4.2 "Palette of operations")
//! names five domain-separated hash functions H1–H5 over a single
//! underlying hash H. For the Ed448 instantiation the underlying hash is
//! SHAKE256 and the domain separator is the ASCII string
//! `"FROST-Ed448-SHAKE256-v1"` prefixed into every input.
//!
//! The five functions map onto the protocol's needs as follows:
//!
//! | fn | role |
//! |----|------|
//! | H1 | binding factor derivation ("rho") |
//! | H2 | challenge scalar `c` (this MUST equal the RFC 8032 Ed448
//!      challenge `SHAKE256(dom4 ‖ R ‖ A ‖ M, 114)` reduced mod L, so the
//!      signature verifies under any standard Ed448 verifier) |
//! | H3 | nonce randomness extraction |
//! | H4 | variable-length equality-check listings |
//! | H5 | variable-length equality-check (alternate) |
//!
//! For the signing scheme implemented here we only need H1 (binding
//! factor) and the bare RFC 8032 challenge (H2). H3 / H4 / H5 are unused
//! in 2-of-N signing without the optional pre-process round; nonce
//! generation samples fresh randomness directly.

use ed448_goldilocks::Scalar;

use crate::group;

/// Domain separator prefix used by every H1–H5 invocation. Matches the
/// ciphersuite identifier in draft-irtf-cfrg-frost ("FROST(Ed448,
/// SHAKE256)").
pub const DOMAIN: &[u8] = b"FROST-Ed448-SHAKE256-v1";

/// The RFC 8032 Ed448 domain prefix: `dom4(0, empty)` = "SigEd448" with
/// phflag 0 and an empty context.
pub const DOM4_PURE: &[u8] = b"SigEd448\x00\x00";

/// Squeeze `out.len()` bytes from SHAKE256 over the concatenated parts.
pub(crate) fn shake256(parts: &[&[u8]], out: &mut [u8]) {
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

/// H1 — the binding factor `rho`. Output: a scalar mod L.
///
/// The spec encodes a structured input (a "rho input" prefix). For our
/// signing scheme the binding factor input is the concatenation of the
/// message and the sorted list of `(party_index, D_i, E_i)` commitments.
pub fn h1_binding_factor(rho_input: &[u8]) -> Scalar {
    let mut digest = [0u8; 114];
    shake256(&[DOMAIN, b"rho", rho_input], &mut digest);
    Scalar::from_bytes_mod_order_wide(&digest)
}

/// The RFC 8032 §5.2.7 Ed448 challenge scalar
/// `k = SHAKE256(dom4(0, ∅) ‖ R ‖ A ‖ M, 114)` reduced mod L.
///
/// This deliberately carries only the RFC 8032 domain prefix — the whole
/// point is to produce a signature that any standard Ed448 verifier
/// accepts, exactly as RFC 8032 §5.2 prescribes for pure Ed448.
pub fn rfc8032_challenge(r_bytes: &[u8; 57], a_bytes: &[u8; 57], msg: &[u8]) -> Scalar {
    let mut digest = [0u8; 114];
    shake256(&[DOM4_PURE, r_bytes, a_bytes, msg], &mut digest);
    Scalar::from_bytes_mod_order_wide(&digest)
}

/// Build the "rho input" for a signing instance — the canonical bytes that
/// all participating parties hash to derive each `rho_i`.
///
/// Format: `msg_len:u32 BE | msg | party_count:u32 BE | for each party
/// (sorted by index): idx:u32 BE | D_i | E_i`.
pub fn rho_input(
    msg: &[u8],
    commitments: &[(u32, [u8; group::ELEMENT_BYTES], [u8; group::ELEMENT_BYTES])],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    out.extend_from_slice(msg);
    out.extend_from_slice(&(commitments.len() as u32).to_be_bytes());
    let mut sorted = commitments.to_vec();
    sorted.sort_by_key(|t| t.0);
    for (idx, d, e) in &sorted {
        out.extend_from_slice(&idx.to_be_bytes());
        out.extend_from_slice(d);
        out.extend_from_slice(e);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h_function_produces_scalar() {
        let _ = h1_binding_factor(b"abc");
    }

    #[test]
    fn binding_factor_is_deterministic() {
        let a = h1_binding_factor(b"input");
        let b = h1_binding_factor(b"input");
        assert_eq!(a, b);
        let c = h1_binding_factor(b"other");
        assert_ne!(a, c);
    }

    #[test]
    fn challenge_depends_on_all_inputs() {
        let r = [1u8; 57];
        let a = [2u8; 57];
        let c1 = rfc8032_challenge(&r, &a, b"hello");
        let c2 = rfc8032_challenge(&r, &a, b"hellp");
        let c3 = rfc8032_challenge(&r, &[3u8; 57], b"hello");
        let c4 = rfc8032_challenge(&[4u8; 57], &a, b"hello");
        assert_ne!(c1, c2);
        assert_ne!(c1, c3);
        assert_ne!(c1, c4);
    }

    #[test]
    fn dom4_prefix_matches_rfc8032() {
        assert_eq!(DOM4_PURE, b"SigEd448\x00\x00");
        assert_eq!(DOM4_PURE.len(), 10);
    }

    #[test]
    fn rho_input_sorts_parties() {
        let cs = vec![
            (3u32, [3u8; 57], [13u8; 57]),
            (1, [1u8; 57], [11u8; 57]),
            (2, [2u8; 57], [12u8; 57]),
        ];
        let out = rho_input(b"m", &cs);
        // The first party index after the header should be 1, not 3.
        // Header: 4 (msg len) + 1 (msg) + 4 (party count) = 9 bytes.
        let idx_bytes: [u8; 4] = out[9..13].try_into().unwrap();
        assert_eq!(u32::from_be_bytes(idx_bytes), 1);
        let idx_bytes2: [u8; 4] = out[9 + 4 + 114..9 + 4 + 114 + 4].try_into().unwrap();
        assert_eq!(u32::from_be_bytes(idx_bytes2), 2);
    }
}
