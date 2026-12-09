//! Post-quantum signature algorithm object identifiers (OIDs).
//!
//! The table covers the NIST CSOR assignments for the FIPS 204 (ML-DSA)
//! and FIPS 205 (SLH-DSA) signature algorithms, plus the LAMPS composite
//! ML-DSA algorithm identifiers under the PKIX `id-alg` arc. Every
//! constant is a dotted-decimal string so it plugs directly into the
//! string-keyed [`crate::cms`] semantic model and into
//! `der::asn1::ObjectIdentifier` for DER work.
//!
//! # Sources
//!
//! - **FIPS 204** (ML-DSA) and **FIPS 205** (SLH-DSA), NIST, August 2024.
//! - **NIST CSOR** algorithm registration
//!   (`csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration`):
//!   the `sigAlgs` arc `2.16.840.1.101.3.4.3` covers arcs 17–31.
//! - **RFC 9881**: ML-DSA algorithm identifiers for X.509 (SPKI/CSR).
//! - **RFC 9909**: SLH-DSA algorithm identifiers for X.509 (SPKI/CSR).
//! - **RFC 9882**: ML-DSA in CMS SignedData (pure mode; digest algorithm
//!   `id-shake256` with parameters omitted).
//! - **RFC 9814**: SLH-DSA in CMS SignedData.
//! - **RFC 10073**: Composite ML-DSA for X.509 (successor of
//!   draft-ietf-lamps-pq-composite-sigs; the draft-era Entrust-arc
//!   identifiers `2.16.840.1.114027.80.8.1.x` were interim and are NOT
//!   used here — the published PKIX assignments are authoritative).
//! - **RFC 10082**: Composite ML-DSA for CMS (same OIDs as RFC 10073).
//!
//! # Composite (hybrid) status
//!
//! The composite identifiers below are the published RFC 10073
//! assignments, each combining an ML-DSA parameter set with one
//! classical component over a fixed pre-hash (SHA-512/SHA-256/SHAKE256
//! per the registry name). Hybrid/composite *certificates* (X-Wing and
//! friends) are out of scope for this crate: only the algorithm
//! identifiers are provided.

/// ML-DSA-44 (FIPS 204, category 2) — NIST CSOR `sigAlgs` arc.
pub const ML_DSA_44: &str = "2.16.840.1.101.3.4.3.17";
/// ML-DSA-65 (FIPS 204, category 3) — NIST CSOR `sigAlgs` arc.
pub const ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";
/// ML-DSA-87 (FIPS 204, category 5) — NIST CSOR `sigAlgs` arc.
pub const ML_DSA_87: &str = "2.16.840.1.101.3.4.3.19";
/// SLH-DSA-SHA2-128s (FIPS 205) — NIST CSOR `sigAlgs` arc.
pub const SLH_DSA_SHA2_128S: &str = "2.16.840.1.101.3.4.3.20";
/// SLH-DSA-SHA2-128f (FIPS 205) — NIST CSOR `sigAlgs` arc.
pub const SLH_DSA_SHA2_128F: &str = "2.16.840.1.101.3.4.3.21";
/// SLH-DSA-SHA2-192s (FIPS 205) — NIST CSOR `sigAlgs` arc.
pub const SLH_DSA_SHA2_192S: &str = "2.16.840.1.101.3.4.3.22";
/// SLH-DSA-SHA2-192f (FIPS 205) — NIST CSOR `sigAlgs` arc.
pub const SLH_DSA_SHA2_192F: &str = "2.16.840.1.101.3.4.3.23";
/// SLH-DSA-SHA2-256s (FIPS 205) — NIST CSOR `sigAlgs` arc.
pub const SLH_DSA_SHA2_256S: &str = "2.16.840.1.101.3.4.3.24";
/// SLH-DSA-SHA2-256f (FIPS 205) — NIST CSOR `sigAlgs` arc.
pub const SLH_DSA_SHA2_256F: &str = "2.16.840.1.101.3.4.3.25";
/// SLH-DSA-SHAKE-128s (FIPS 205) — NIST CSOR `sigAlgs` arc.
pub const SLH_DSA_SHAKE_128S: &str = "2.16.840.1.101.3.4.3.26";
/// SLH-DSA-SHAKE-128f (FIPS 205) — NIST CSOR `sigAlgs` arc.
pub const SLH_DSA_SHAKE_128F: &str = "2.16.840.1.101.3.4.3.27";
/// SLH-DSA-SHAKE-192s (FIPS 205) — NIST CSOR `sigAlgs` arc.
pub const SLH_DSA_SHAKE_192S: &str = "2.16.840.1.101.3.4.3.28";
/// SLH-DSA-SHAKE-192f (FIPS 205) — NIST CSOR `sigAlgs` arc.
pub const SLH_DSA_SHAKE_192F: &str = "2.16.840.1.101.3.4.3.29";
/// SLH-DSA-SHAKE-256s (FIPS 205) — NIST CSOR `sigAlgs` arc.
pub const SLH_DSA_SHAKE_256S: &str = "2.16.840.1.101.3.4.3.30";
/// SLH-DSA-SHAKE-256f (FIPS 205) — NIST CSOR `sigAlgs` arc.
pub const SLH_DSA_SHAKE_256F: &str = "2.16.840.1.101.3.4.3.31";

/// `id-shake256` digest (RFC 8702 `hashAlgs` arc) — the digest algorithm
/// RFC 9882 prescribes for ML-DSA CMS SignerInfo (parameters omitted).
pub const SHAKE256: &str = "2.16.840.1.101.3.4.2.18";

/// RFC 10073 `id-MLDSA44-Ed25519-SHA512` (composite ML-DSA + Ed25519).
pub const COMPOSITE_MLDSA44_ED25519_SHA512: &str = "1.3.6.1.5.5.7.6.39";
/// RFC 10073 `id-MLDSA44-ECDSA-P256-SHA256` (composite ML-DSA + ECDSA P-256).
pub const COMPOSITE_MLDSA44_ECDSA_P256_SHA256: &str = "1.3.6.1.5.5.7.6.40";
/// RFC 10073 `id-MLDSA65-ECDSA-P256-SHA512` (composite ML-DSA + ECDSA P-256).
pub const COMPOSITE_MLDSA65_ECDSA_P256_SHA512: &str = "1.3.6.1.5.5.7.6.45";
/// RFC 10073 `id-MLDSA65-Ed25519-SHA512` (composite ML-DSA + Ed25519).
pub const COMPOSITE_MLDSA65_ED25519_SHA512: &str = "1.3.6.1.5.5.7.6.48";
/// RFC 10073 `id-MLDSA87-Ed448-SHAKE256` (composite ML-DSA + Ed448).
pub const COMPOSITE_MLDSA87_ED448_SHAKE256: &str = "1.3.6.1.5.5.7.6.51";
/// RFC 10073 `id-MLDSA87-ECDSA-P521-SHA512` (composite ML-DSA + ECDSA P-521).
pub const COMPOSITE_MLDSA87_ECDSA_P521_SHA512: &str = "1.3.6.1.5.5.7.6.54";

/// Every PQC signature algorithm identifier this crate knows, as
/// `(dotted OID, registry name)` pairs.
///
/// This table is the single source of truth for the OID conformance
/// test; the individual constants above are asserted against it.
pub const PQC_SIGNATURE_ALGORITHMS: &[(&str, &str)] = &[
    (ML_DSA_44, "id-ml-dsa-44"),
    (ML_DSA_65, "id-ml-dsa-65"),
    (ML_DSA_87, "id-ml-dsa-87"),
    (SLH_DSA_SHA2_128S, "id-slh-dsa-sha2-128s"),
    (SLH_DSA_SHA2_128F, "id-slh-dsa-sha2-128f"),
    (SLH_DSA_SHA2_192S, "id-slh-dsa-sha2-192s"),
    (SLH_DSA_SHA2_192F, "id-slh-dsa-sha2-192f"),
    (SLH_DSA_SHA2_256S, "id-slh-dsa-sha2-256s"),
    (SLH_DSA_SHA2_256F, "id-slh-dsa-sha2-256f"),
    (SLH_DSA_SHAKE_128S, "id-slh-dsa-shake-128s"),
    (SLH_DSA_SHAKE_128F, "id-slh-dsa-shake-128f"),
    (SLH_DSA_SHAKE_192S, "id-slh-dsa-shake-192s"),
    (SLH_DSA_SHAKE_192F, "id-slh-dsa-shake-192f"),
    (SLH_DSA_SHAKE_256S, "id-slh-dsa-shake-256s"),
    (SLH_DSA_SHAKE_256F, "id-slh-dsa-shake-256f"),
    (
        COMPOSITE_MLDSA44_ED25519_SHA512,
        "id-MLDSA44-Ed25519-SHA512",
    ),
    (
        COMPOSITE_MLDSA44_ECDSA_P256_SHA256,
        "id-MLDSA44-ECDSA-P256-SHA256",
    ),
    (
        COMPOSITE_MLDSA65_ECDSA_P256_SHA512,
        "id-MLDSA65-ECDSA-P256-SHA512",
    ),
    (
        COMPOSITE_MLDSA65_ED25519_SHA512,
        "id-MLDSA65-Ed25519-SHA512",
    ),
    (
        COMPOSITE_MLDSA87_ED448_SHAKE256,
        "id-MLDSA87-Ed448-SHAKE256",
    ),
    (
        COMPOSITE_MLDSA87_ECDSA_P521_SHA512,
        "id-MLDSA87-ECDSA-P521-SHA512",
    ),
];

/// Resolve the registry name for a PQC signature algorithm OID.
#[must_use]
pub fn algorithm_name(oid: &str) -> Option<&'static str> {
    PQC_SIGNATURE_ALGORITHMS
        .iter()
        .find(|(known, _)| *known == oid)
        .map(|(_, name)| *name)
}

/// Whether the dotted OID identifies a PQC signature algorithm.
#[must_use]
pub fn is_pqc_signature_algorithm(oid: &str) -> bool {
    algorithm_name(oid).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::asn1::ObjectIdentifier;

    /// OID table conformance: every constant matches its table row by
    /// dotted-string equality, every string is a valid DER-encodable
    /// ObjectIdentifier, and no OID appears twice.
    #[test]
    fn oid_table_conformance() {
        let mut seen = std::collections::HashSet::new();
        for (oid, name) in PQC_SIGNATURE_ALGORITHMS {
            let parsed = ObjectIdentifier::new(oid)
                .unwrap_or_else(|e| panic!("OID {oid} ({name}) is not DER-encodable: {e}"));
            assert_eq!(parsed.to_string(), *oid, "round-trip mismatch for {name}");
            assert!(
                seen.insert(*oid),
                "duplicate OID {oid} in PQC_SIGNATURE_ALGORITHMS"
            );
        }
        assert_eq!(PQC_SIGNATURE_ALGORITHMS.len(), 21);
    }

    #[test]
    fn oid_constants_match_table_rows() {
        for (oid, name) in PQC_SIGNATURE_ALGORITHMS {
            assert_eq!(
                algorithm_name(oid),
                Some(*name),
                "lookup failed for {name} ({oid})"
            );
        }
    }

    #[test]
    fn shake256_is_a_digest_not_a_signature_alg() {
        assert!(!is_pqc_signature_algorithm(SHAKE256));
        assert!(ObjectIdentifier::new(SHAKE256).is_ok());
    }

    #[test]
    fn unknown_oid_lookup_is_none() {
        assert_eq!(algorithm_name("1.2.3.4.5"), None);
        assert!(!is_pqc_signature_algorithm("1.2.99.1"));
    }

    #[test]
    fn ml_dsa_oids_are_adjacent_arcs() {
        assert_eq!(ML_DSA_44, "2.16.840.1.101.3.4.3.17");
        assert_eq!(ML_DSA_65, "2.16.840.1.101.3.4.3.18");
        assert_eq!(ML_DSA_87, "2.16.840.1.101.3.4.3.19");
    }

    #[test]
    fn slh_dsa_oids_span_the_sha2_then_shake_blocks() {
        // SHA2 family: 20-25 (s/f per level), SHAKE family: 26-31.
        assert_eq!(SLH_DSA_SHA2_128S, "2.16.840.1.101.3.4.3.20");
        assert_eq!(SLH_DSA_SHA2_256F, "2.16.840.1.101.3.4.3.25");
        assert_eq!(SLH_DSA_SHAKE_128S, "2.16.840.1.101.3.4.3.26");
        assert_eq!(SLH_DSA_SHAKE_256F, "2.16.840.1.101.3.4.3.31");
    }
}
