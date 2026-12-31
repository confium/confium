//! The composite pair matrix: level-matched classical + PQC pairs.
//!
//! Every composite pair AND-composes one classical signature algorithm
//! with one post-quantum algorithm over the same message (SIGNATIF §9.4:
//! all components must verify). The flagship entries are the
//! **level-matched** pairs, where the classical security strength
//! matches the NIST PQC category of the PQ component:
//!
//! | Classical security | Classical alg | PQ alg | PQ category |
//! |-------------------:|---------------|--------|------------:|
//! | 128-bit | Ed25519 | ML-DSA-44 | 2 |
//! | 128-bit | ECDSA P-256 | ML-DSA-44 | 2 |
//! | 192-bit | ECDSA P-384 | ML-DSA-65 | 3 |
//! | 256-bit | ECDSA P-521 | ML-DSA-87 | 5 |
//! | 256-bit | Ed448 | ML-DSA-87 | 5 |
//!
//! The P-521 and Ed448 entries cover the OpenPGP composite schemes
//! standardized in RFC 9980 (`ML-DSA-87+Ed448`) and specified for
//! NIST/Brainpool curves in draft-ietf-openpgp-nist-bp-comp-05
//! (`ML-DSA-87+ECDSA-P521`); the threshold-assembly side of the OpenPGP
//! wire format lives in the `confium-composite-threshold` crate. Pair
//! identifiers follow the LAMPS composite-sig registry
//! (draft-ietf-lamps-pq-composite-sigs).
//!
//! The Brainpool-curve pairs from draft-ietf-openpgp-nist-bp-comp-05
//! sit alongside the matrix: `ECDSA-brainpoolP384r1` + ML-DSA-65
//! (`id-MLDSA65-ECDSA-brainpoolP384r1`, algorithm ID 43) and
//! `ECDSA-brainpoolP512r1` + ML-DSA-87
//! (`id-MLDSA87-ECDSA-brainpoolP512r1`, algorithm ID 44), both
//! interop-only (single-party compose/verify, no threshold assembly).
//! The draft's NIST-curve schemes `ML-DSA-65+ECDSA-NIST-P-384` (ID 41)
//! and `ML-DSA-87+ECDSA-NIST-P-521` (ID 42) are the level-matched
//! `id-MLDSA65-ECDSA-P384` and `id-MLDSA87-ECDSA-P521` pairs under
//! their LAMPS registry identifiers.
//!
//! Two transition-era ML-DSA-65 pairs are kept alongside the matrix:
//! 128-bit classical keys paired with the category-3 ML-DSA-65 (the
//! migration default), plus the SLH-DSA-128s PQC-only pair behind the
//! `pq-slh` feature.

use crate::algorithm_ids;
use crate::{
    ComponentSigner, CompositeError, CompositeSignature, ECDSA_BP384, ECDSA_BP512, ECDSA_P256,
    ECDSA_P384, ECDSA_P521, ED448, ED25519, MLDSA44, MLDSA65, MLDSA87, transition_verifier,
};

/// A named classical + post-quantum composite pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompositePair {
    /// Registry identifier (LAMPS composite-sig style, e.g.
    /// `id-MLDSA87-ECDSA-P521`).
    pub id: &'static str,
    /// Classical component algorithm identifier (e.g. [`ED25519`]).
    pub classical: &'static str,
    /// PQ component algorithm identifier (e.g. [`MLDSA87`]).
    pub pq: &'static str,
    /// Nominal classical security strength of the pair, in bits.
    pub security_level_bits: u32,
    /// NIST PQC security category of the PQ component (FIPS 204).
    pub pq_category: u8,
}

impl CompositePair {
    /// The pair's two component algorithm identifiers:
    /// `(classical, pq)`.
    #[must_use]
    pub const fn components(&self) -> (&'static str, &'static str) {
        (self.classical, self.pq)
    }
}

/// 128-bit: Ed25519 + ML-DSA-44 (`id-MLDSA44-Ed25519`).
pub const ED25519_MLDSA44: CompositePair = CompositePair {
    id: algorithm_ids::ED25519_MLDSA44,
    classical: ED25519,
    pq: MLDSA44,
    security_level_bits: 128,
    pq_category: 2,
};

/// 128-bit: ECDSA P-256 + ML-DSA-44 (`id-MLDSA44-ECDSA-P256`).
pub const ECDSAP256_MLDSA44: CompositePair = CompositePair {
    id: algorithm_ids::ECDSAP256_MLDSA44,
    classical: ECDSA_P256,
    pq: MLDSA44,
    security_level_bits: 128,
    pq_category: 2,
};

/// 192-bit: ECDSA P-384 + ML-DSA-65 (`id-MLDSA65-ECDSA-P384`).
pub const ECDSAP384_MLDSA65: CompositePair = CompositePair {
    id: algorithm_ids::ECDSAP384_MLDSA65,
    classical: ECDSA_P384,
    pq: MLDSA65,
    security_level_bits: 192,
    pq_category: 3,
};

/// 256-bit: ECDSA P-521 + ML-DSA-87 (`id-MLDSA87-ECDSA-P521`).
pub const ECDSAP521_MLDSA87: CompositePair = CompositePair {
    id: algorithm_ids::ECDSAP521_MLDSA87,
    classical: ECDSA_P521,
    pq: MLDSA87,
    security_level_bits: 256,
    pq_category: 5,
};

/// 192-bit: ECDSA-brainpoolP384r1 + ML-DSA-65
/// (`id-MLDSA65-ECDSA-brainpoolP384r1`, draft-ietf-openpgp-nist-bp-comp-05
/// algorithm ID 43). Interop-only: compose/verify at the single-party
/// level (no threshold assembly).
pub const ECDSABP384_MLDSA65: CompositePair = CompositePair {
    id: algorithm_ids::ECDSABP384_MLDSA65,
    classical: ECDSA_BP384,
    pq: MLDSA65,
    security_level_bits: 192,
    pq_category: 3,
};

/// 256-bit: ECDSA-brainpoolP512r1 + ML-DSA-87
/// (`id-MLDSA87-ECDSA-brainpoolP512r1`, draft-ietf-openpgp-nist-bp-comp-05
/// algorithm ID 44). Interop-only: compose/verify at the single-party
/// level (no threshold assembly).
pub const ECDSABP512_MLDSA87: CompositePair = CompositePair {
    id: algorithm_ids::ECDSABP512_MLDSA87,
    classical: ECDSA_BP512,
    pq: MLDSA87,
    security_level_bits: 256,
    pq_category: 5,
};

/// 256-bit: Ed448 + ML-DSA-87 (`id-MLDSA87-Ed448`; RFC 9980's
/// `ML-DSA-87+Ed448` component set).
pub const ED448_MLDSA87: CompositePair = CompositePair {
    id: algorithm_ids::ED448_MLDSA87,
    classical: ED448,
    pq: MLDSA87,
    security_level_bits: 256,
    pq_category: 5,
};

/// The five level-matched composite pairs (128/192/256-bit classical
/// paired with NIST category 2/3/5 PQC).
pub const LEVEL_MATCHED: &[CompositePair] = &[
    ED25519_MLDSA44,
    ECDSAP256_MLDSA44,
    ECDSAP384_MLDSA65,
    ECDSAP521_MLDSA87,
    ED448_MLDSA87,
];

/// Transition-era pair: Ed25519 + ML-DSA-65 (128-bit classical with the
/// category-3 migration default).
pub const ED25519_MLDSA65: CompositePair = CompositePair {
    id: algorithm_ids::ED25519_MLDSA65,
    classical: ED25519,
    pq: MLDSA65,
    security_level_bits: 128,
    pq_category: 3,
};

/// Transition-era pair: ECDSA P-256 + ML-DSA-65 (128-bit classical with
/// the category-3 migration default).
pub const ECDSAP256_MLDSA65: CompositePair = CompositePair {
    id: algorithm_ids::ECDSAP256_MLDSA65,
    classical: ECDSA_P256,
    pq: MLDSA65,
    security_level_bits: 128,
    pq_category: 3,
};

/// PQC-only pair: Ed25519 + SLH-DSA-SHA2-128s (two post-quantum
/// algorithms AND-composed; requires the `pq-slh` feature).
#[cfg(feature = "pq-slh")]
pub const ED25519_SLHDSA128S: CompositePair = CompositePair {
    id: algorithm_ids::ED25519_SLHDSA128S,
    classical: ED25519,
    pq: crate::SLHDSA128S,
    security_level_bits: 128,
    pq_category: 1,
};

/// Every composite pair this crate can verify: the five level-matched
/// pairs, the two Brainpool pairs from
/// draft-ietf-openpgp-nist-bp-comp-05, and the two transition-era
/// ML-DSA-65 pairs (and, behind `pq-slh`, the SLH-DSA pair).
pub const SUPPORTED: &[CompositePair] = &[
    ED25519_MLDSA44,
    ECDSAP256_MLDSA44,
    ECDSAP384_MLDSA65,
    ECDSAP521_MLDSA87,
    ED448_MLDSA87,
    ECDSABP384_MLDSA65,
    ECDSABP512_MLDSA87,
    ED25519_MLDSA65,
    ECDSAP256_MLDSA65,
    #[cfg(feature = "pq-slh")]
    ED25519_SLHDSA128S,
];

/// Build the strict verifier closure for a composite pair: exactly the
/// pair's two algorithms are accepted, each dispatched to its standard
/// verifier. A composite carrying any other algorithm fails the pair
/// check (cross-pair substitution is a rejection, not an ignore).
pub fn pair_verifier(
    pair: &CompositePair,
) -> impl Fn(&str, &[u8], &[u8], &[u8]) -> Result<(), String> {
    let classical = pair.classical;
    let pq = pair.pq;
    let id = pair.id;
    move |algorithm, public_key, message, signature| {
        if algorithm != classical && algorithm != pq {
            return Err(format!(
                "algorithm {algorithm} is not part of pair {id} ({classical} + {pq})"
            ));
        }
        transition_verifier(algorithm, public_key, message, signature)
    }
}

/// Sign a composite pair: both components over the same message, in the
/// order `(classical, pq)`.
///
/// Use with [`pair_verifier`] (strict) or [`transition_verifier`]
/// (transition) to verify.
///
/// # Errors
///
/// Propagates the component builders' errors.
pub fn sign_composite_pair(
    classical: &impl ComponentSigner,
    pq: &impl ComponentSigner,
    message: &[u8],
) -> Result<CompositeSignature, CompositeError> {
    Ok(CompositeSignature::new(vec![
        classical.sign_component(message)?,
        pq.sign_component(message)?,
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MLDSA65;

    #[test]
    fn matrix_is_level_matched() {
        let expected = [
            (ED25519, MLDSA44, 128u32, 2u8),
            (ECDSA_P256, MLDSA44, 128, 2),
            (ECDSA_P384, MLDSA65, 192, 3),
            (ECDSA_P521, MLDSA87, 256, 5),
            (ED448, MLDSA87, 256, 5),
        ];
        assert_eq!(LEVEL_MATCHED.len(), expected.len());
        for (pair, (classical, pq, bits, category)) in LEVEL_MATCHED.iter().zip(&expected) {
            assert_eq!(pair.classical, *classical);
            assert_eq!(pair.pq, *pq);
            assert_eq!(pair.security_level_bits, *bits);
            assert_eq!(pair.pq_category, *category);
        }
    }

    #[test]
    fn supported_includes_matrix_and_transition_pairs() {
        // LEVEL_MATCHED (5) + the two Brainpool pairs + the two
        // transition-era ML-DSA-65 pairs (+ SLH-DSA behind `pq-slh`).
        let expected = LEVEL_MATCHED.len() + 4 + if cfg!(feature = "pq-slh") { 1 } else { 0 };
        assert_eq!(SUPPORTED.len(), expected);
        for pair in SUPPORTED {
            let (a, b) = pair.components();
            assert_ne!(a, b, "pair {} must have distinct components", pair.id);
        }
    }

    #[test]
    fn pair_verifier_rejects_foreign_algorithms() {
        let verify = pair_verifier(&ECDSAP521_MLDSA87);
        // Ed25519 is a valid composite algorithm but not part of this pair.
        let err = verify(ED25519, &[0u8; 32], b"m", &[0u8; 64]).unwrap_err();
        assert!(err.contains("not part of pair"), "{err}");
        assert!(verify("Ed448", &[0u8; 32], b"m", &[0u8; 64]).is_err());
    }

    #[test]
    fn pair_ids_follow_the_registry() {
        assert_eq!(ED25519_MLDSA44.id, "id-MLDSA44-Ed25519");
        assert_eq!(ECDSAP256_MLDSA44.id, "id-MLDSA44-ECDSA-P256");
        assert_eq!(ECDSAP384_MLDSA65.id, "id-MLDSA65-ECDSA-P384");
        assert_eq!(ECDSAP521_MLDSA87.id, "id-MLDSA87-ECDSA-P521");
        assert_eq!(ECDSABP384_MLDSA65.id, "id-MLDSA65-ECDSA-brainpoolP384r1");
        assert_eq!(ECDSABP384_MLDSA65.classical, ECDSA_BP384);
        assert_eq!(ECDSABP384_MLDSA65.pq, MLDSA65);
        assert_eq!(ECDSABP384_MLDSA65.security_level_bits, 192);
        assert_eq!(ECDSABP384_MLDSA65.pq_category, 3);
        assert_eq!(ECDSABP512_MLDSA87.id, "id-MLDSA87-ECDSA-brainpoolP512r1");
        assert_eq!(ECDSABP512_MLDSA87.classical, ECDSA_BP512);
        assert_eq!(ED448_MLDSA87.id, "id-MLDSA87-Ed448");
        assert_eq!(ED25519_MLDSA65.id, "id-MLDSA65-Ed25519");
        assert_eq!(ECDSAP256_MLDSA65.id, "id-MLDSA65-ECDSA-P256");
    }
}
