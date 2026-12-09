//! The C2PRI combiner of draft-irtf-cfrg-hybrid-kems §Combiners, as
//! instantiated by draft-irtf-cfrg-concrete-hybrid-kems §Concrete
//! Hybrid KEM Instances (all three draft instances use the CG
//! framework, whose shared secret is `C2PRICombiner`):
//!
//! ```text
//! ss_H = KDF(concat(ss_PQ, ss_T, ct_T, ek_T, label))
//! ```
//!
//! with `KDF = SHA3-256` and the instance's registered `label` from
//! the draft's IANA table. The PQ ciphertext and encapsulation key are
//! deliberately *not* input: that is the C2PRI trade, sound because
//! ML-KEM is ciphertext second-preimage resistant (X-Wing, §5.2).

use crate::prg::kdf_sha3_256;

/// The C2PRI combiner: `SHA3-256(ss_PQ || ss_T || ct_T || ek_T ||
/// label)`. When the framework is instantiated with a nominal group,
/// `ct_T` is the ephemeral group element and `ek_T` the recipient's
/// public element, both in the draft's element encodings.
pub(crate) fn c2pri_combiner(
    ss_pq: &[u8],
    ss_t: &[u8],
    ct_t: &[u8],
    ek_t: &[u8],
    label: &[u8],
) -> Vec<u8> {
    let mut input =
        Vec::with_capacity(ss_pq.len() + ss_t.len() + ct_t.len() + ek_t.len() + label.len());
    input.extend_from_slice(ss_pq);
    input.extend_from_slice(ss_t);
    input.extend_from_slice(ct_t);
    input.extend_from_slice(ek_t);
    input.extend_from_slice(label);
    kdf_sha3_256(&input).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The combiner concatenates in the draft's argument order:
    /// permuting any two inputs changes the output.
    #[test]
    fn input_order_matters() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let c = [3u8; 32];
        let d = [4u8; 32];
        let l = b"label";
        let base = c2pri_combiner(&a, &b, &c, &d, l);
        assert_eq!(base.len(), 32);
        assert_ne!(base, c2pri_combiner(&b, &a, &c, &d, l));
        assert_ne!(base, c2pri_combiner(&a, &b, &d, &c, l));
        assert_ne!(base, c2pri_combiner(&a, &b, &c, &d, b"label2"));
        // The reference construction: SHA3-256 of the byte-concatenation.
        let mut input = Vec::new();
        input.extend_from_slice(&a);
        input.extend_from_slice(&b);
        input.extend_from_slice(&c);
        input.extend_from_slice(&d);
        input.extend_from_slice(l);
        assert_eq!(base, crate::prg::kdf_sha3_256(&input).to_vec());
    }
}
