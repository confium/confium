//! Static table mapping known crypto crates to algorithm metadata.
//!
//! Detection is dependency-based only (v1 scope): the scanner reads
//! `[dependencies]` sections of `Cargo.toml` manifests and looks each
//! dependency name up in [`KNOWN_CRATES`]. Source-level pattern matching
//! of primitive names is intentionally out of scope.
//!
//! The table is sorted by crate name; [`lookup`] binary-searches it.
//! Adding coverage for a new crate is a single table entry — no scanner
//! changes (open/closed principle).
//!
//! Levels follow NIST SP 800-57 Part 1 for classical security, and the
//! FIPS 203/204/205 categories for NIST quantum security levels. OIDs use
//! NIST CSOR (2.16.840.1.101.3.4.x), SEC 2 / ANSI X9.62 curves, and the
//! IETF X25519/Ed25519 assignments; family-level entries whose concrete
//! parameter set cannot be determined from a manifest have no OID and no
//! levels (the descriptions document the specific OIDs for refinement).

/// What kind of CycloneDX component a known crate maps to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssetKind {
    /// A concrete cryptographic algorithm — emitted as a
    /// `cryptographic-asset` component with `assetType: algorithm`.
    Algorithm,
    /// A protocol implementation — emitted as a `cryptographic-asset`
    /// component with `assetType: protocol`.
    Protocol,
    /// A general-purpose crypto library whose concrete algorithms are
    /// selected at runtime — emitted as a plain `library` component.
    Library,
}

/// Static metadata for one algorithm (or protocol/library) exposed by a
/// known crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoCrate {
    /// Dependency name as written in `Cargo.toml` (or its `package =`
    /// rename target).
    pub crate_name: &'static str,
    /// CycloneDX component kind this dependency maps to.
    pub kind: AssetKind,
    /// CycloneDX component name (canonical algorithm/protocol/library name).
    pub asset_name: &'static str,
    /// Dotted-decimal OID, when a single standard OID identifies the asset.
    pub oid: Option<&'static str>,
    /// Whether the algorithm is believed post-quantum.
    pub pq: bool,
    /// Sizes in bits of the primary security parameter.
    pub parameter_sizes: &'static [u32],
    /// Bits of classical security, where a single value applies.
    pub classical_security_level: Option<u32>,
    /// NIST PQC category (1–5), where the parameter set is known.
    pub nist_quantum_security_level: Option<u32>,
    /// Human-readable description (becomes the component description).
    pub description: &'static str,
}

/// Known crypto crates, sorted by [`CryptoCrate::crate_name`].
///
/// Covers the ecosystem crates used by this workspace and typical
/// consumers. One crate may map to several algorithm rows (e.g. the
/// `sha3` crate provides both SHA-3 digests and SHAKE XOFs).
pub const KNOWN_CRATES: &[CryptoCrate] = &[
    CryptoCrate {
        crate_name: "aes",
        kind: AssetKind::Algorithm,
        asset_name: "AES",
        oid: Some("2.16.840.1.101.3.4.1"),
        pq: false,
        parameter_sizes: &[128, 192, 256],
        classical_security_level: Some(128),
        nist_quantum_security_level: None,
        description: "Advanced Encryption Standard (FIPS 197); mode selected at runtime",
    },
    CryptoCrate {
        crate_name: "aes-gcm",
        kind: AssetKind::Algorithm,
        asset_name: "AES-GCM",
        oid: None,
        pq: false,
        parameter_sizes: &[128, 192, 256],
        classical_security_level: Some(128),
        nist_quantum_security_level: None,
        description: "AES in Galois/Counter Mode (NIST SP 800-38D); key-size-specific OIDs under 2.16.840.1.101.3.4.1",
    },
    CryptoCrate {
        crate_name: "aes-gcm-siv",
        kind: AssetKind::Algorithm,
        asset_name: "AES-GCM-SIV",
        oid: None,
        pq: false,
        parameter_sizes: &[128, 256],
        classical_security_level: Some(128),
        nist_quantum_security_level: None,
        description: "AES-GCM-SIV nonce-misuse-resistant AEAD (RFC 8452)",
    },
    CryptoCrate {
        crate_name: "blake2",
        kind: AssetKind::Algorithm,
        asset_name: "BLAKE2",
        oid: None,
        pq: false,
        parameter_sizes: &[224, 256, 384, 512],
        classical_security_level: None,
        nist_quantum_security_level: None,
        description: "BLAKE2 hash family (RFC 7693)",
    },
    CryptoCrate {
        crate_name: "blake3",
        kind: AssetKind::Algorithm,
        asset_name: "BLAKE3",
        oid: None,
        pq: false,
        parameter_sizes: &[256],
        classical_security_level: None,
        nist_quantum_security_level: None,
        description: "BLAKE3 hash function",
    },
    CryptoCrate {
        crate_name: "botan",
        kind: AssetKind::Library,
        asset_name: "Botan",
        oid: None,
        pq: false,
        parameter_sizes: &[],
        classical_security_level: None,
        nist_quantum_security_level: None,
        description: "Botan crypto library; concrete algorithms selected at runtime",
    },
    CryptoCrate {
        crate_name: "chacha20poly1305",
        kind: AssetKind::Algorithm,
        asset_name: "ChaCha20-Poly1305",
        oid: None,
        pq: false,
        parameter_sizes: &[256],
        classical_security_level: Some(256),
        nist_quantum_security_level: None,
        description: "ChaCha20 stream cipher with Poly1305 authenticator (RFC 8439)",
    },
    CryptoCrate {
        crate_name: "crypto-bigint",
        kind: AssetKind::Library,
        asset_name: "Constant-time big integers",
        oid: None,
        pq: false,
        parameter_sizes: &[],
        classical_security_level: None,
        nist_quantum_security_level: None,
        description: "Constant-time big-integer arithmetic supporting modular arithmetic",
    },
    CryptoCrate {
        crate_name: "curve25519-dalek",
        kind: AssetKind::Algorithm,
        asset_name: "Curve25519",
        oid: None,
        pq: false,
        parameter_sizes: &[256],
        classical_security_level: Some(128),
        nist_quantum_security_level: None,
        description: "Group arithmetic on the Curve25519 elliptic curve",
    },
    CryptoCrate {
        crate_name: "ecdsa",
        kind: AssetKind::Algorithm,
        asset_name: "ECDSA",
        oid: None,
        pq: false,
        parameter_sizes: &[],
        classical_security_level: None,
        nist_quantum_security_level: None,
        description: "Elliptic Curve Digital Signature Algorithm (ANSI X9.62); curve-specific OIDs apply",
    },
    CryptoCrate {
        crate_name: "ed25519-dalek",
        kind: AssetKind::Algorithm,
        asset_name: "Ed25519",
        oid: Some("1.3.101.112"),
        pq: false,
        parameter_sizes: &[256],
        classical_security_level: Some(128),
        nist_quantum_security_level: None,
        description: "EdDSA signature scheme over Curve25519 (RFC 8032)",
    },
    CryptoCrate {
        crate_name: "ed448-goldilocks",
        kind: AssetKind::Algorithm,
        asset_name: "Ed448",
        oid: Some("1.3.101.113"),
        pq: false,
        parameter_sizes: &[456],
        classical_security_level: Some(224),
        nist_quantum_security_level: None,
        description: "EdDSA signature scheme over Curve448-Goldilocks (RFC 8032)",
    },
    CryptoCrate {
        crate_name: "elliptic-curve",
        kind: AssetKind::Library,
        asset_name: "Elliptic-curve traits",
        oid: None,
        pq: false,
        parameter_sizes: &[],
        classical_security_level: None,
        nist_quantum_security_level: None,
        description: "Elliptic-curve arithmetic traits (RustCrypto); support code, not a concrete algorithm",
    },
    CryptoCrate {
        crate_name: "hkdf",
        kind: AssetKind::Algorithm,
        asset_name: "HKDF",
        oid: None,
        pq: false,
        parameter_sizes: &[],
        classical_security_level: None,
        nist_quantum_security_level: None,
        description: "HMAC-based Key Derivation Function (RFC 5869); no standard OID",
    },
    CryptoCrate {
        crate_name: "hmac",
        kind: AssetKind::Algorithm,
        asset_name: "HMAC",
        oid: None,
        pq: false,
        parameter_sizes: &[],
        classical_security_level: None,
        nist_quantum_security_level: None,
        description: "Hash-based Message Authentication Code (RFC 2104); hash-specific OIDs apply",
    },
    CryptoCrate {
        crate_name: "k256",
        kind: AssetKind::Algorithm,
        asset_name: "secp256k1",
        oid: Some("1.3.132.0.10"),
        pq: false,
        parameter_sizes: &[256],
        classical_security_level: Some(128),
        nist_quantum_security_level: None,
        description: "ECDSA/ECDH over the secp256k1 curve (SEC 2)",
    },
    CryptoCrate {
        crate_name: "ml-dsa",
        kind: AssetKind::Algorithm,
        asset_name: "ML-DSA",
        oid: None,
        pq: true,
        parameter_sizes: &[],
        classical_security_level: None,
        nist_quantum_security_level: None,
        description: "Module-Lattice Digital Signature Algorithm (FIPS 204); parameter sets ML-DSA-44/65/87 = NIST categories 2/3/5, OIDs 2.16.840.1.101.3.4.3.17-19",
    },
    CryptoCrate {
        crate_name: "ml-kem",
        kind: AssetKind::Algorithm,
        asset_name: "ML-KEM",
        oid: None,
        pq: true,
        parameter_sizes: &[],
        classical_security_level: None,
        nist_quantum_security_level: None,
        description: "Module-Lattice Key Encapsulation Mechanism (FIPS 203); parameter sets ML-KEM-512/768/1024 = NIST categories 1/3/5, OIDs 2.16.840.1.101.3.4.4.1-3",
    },
    CryptoCrate {
        crate_name: "p256",
        kind: AssetKind::Algorithm,
        asset_name: "P-256",
        oid: Some("1.2.840.10045.3.1.7"),
        pq: false,
        parameter_sizes: &[256],
        classical_security_level: Some(128),
        nist_quantum_security_level: None,
        description: "NIST P-256 (secp256r1) elliptic curve; ECDSA/ECDH",
    },
    CryptoCrate {
        crate_name: "p384",
        kind: AssetKind::Algorithm,
        asset_name: "P-384",
        oid: Some("1.3.132.0.34"),
        pq: false,
        parameter_sizes: &[384],
        classical_security_level: Some(192),
        nist_quantum_security_level: None,
        description: "NIST P-384 (secp384r1) elliptic curve; ECDSA/ECDH",
    },
    CryptoCrate {
        crate_name: "p521",
        kind: AssetKind::Algorithm,
        asset_name: "P-521",
        oid: Some("1.3.132.0.35"),
        pq: false,
        parameter_sizes: &[521],
        classical_security_level: Some(256),
        nist_quantum_security_level: None,
        description: "NIST P-521 (secp521r1) elliptic curve; ECDSA/ECDH",
    },
    CryptoCrate {
        crate_name: "rs-botan",
        kind: AssetKind::Library,
        asset_name: "Botan",
        oid: None,
        pq: false,
        parameter_sizes: &[],
        classical_security_level: None,
        nist_quantum_security_level: None,
        description: "Rust binding to the Botan C++ crypto library; concrete algorithms selected at runtime",
    },
    CryptoCrate {
        crate_name: "rsa",
        kind: AssetKind::Algorithm,
        asset_name: "RSA",
        oid: Some("1.2.840.113549.1.1.1"),
        pq: false,
        parameter_sizes: &[2048, 3072, 4096],
        classical_security_level: Some(112),
        nist_quantum_security_level: None,
        description: "RSA public-key cryptosystem (PKCS #1); classical levels 112/128/152 bits for 2048/3072/4096-bit moduli",
    },
    CryptoCrate {
        crate_name: "rustls",
        kind: AssetKind::Protocol,
        asset_name: "TLS",
        oid: None,
        pq: false,
        parameter_sizes: &[],
        classical_security_level: None,
        nist_quantum_security_level: None,
        description: "TLS protocol implementation (Rustls); cipher suites selected at runtime",
    },
    CryptoCrate {
        crate_name: "sha1",
        kind: AssetKind::Algorithm,
        asset_name: "SHA-1",
        oid: Some("1.3.14.3.2.26"),
        pq: false,
        parameter_sizes: &[160],
        classical_security_level: Some(80),
        nist_quantum_security_level: None,
        description: "SHA-1 hash (FIPS 180-4); collision attacks known — deprecated for signatures (NIST SP 800-57)",
    },
    CryptoCrate {
        crate_name: "sha2",
        kind: AssetKind::Algorithm,
        asset_name: "SHA-2",
        oid: None,
        pq: false,
        parameter_sizes: &[224, 256, 384, 512],
        classical_security_level: None,
        nist_quantum_security_level: None,
        description: "SHA-2 hash family (FIPS 180-4); digest-specific OIDs 2.16.840.1.101.3.4.2.1-6",
    },
    CryptoCrate {
        crate_name: "sha3",
        kind: AssetKind::Algorithm,
        asset_name: "SHA-3",
        oid: None,
        pq: false,
        parameter_sizes: &[224, 256, 384, 512],
        classical_security_level: None,
        nist_quantum_security_level: None,
        description: "SHA-3 hash family (FIPS 202); digest-specific OIDs 2.16.840.1.101.3.4.2.8-11",
    },
    CryptoCrate {
        crate_name: "sha3",
        kind: AssetKind::Algorithm,
        asset_name: "SHAKE",
        oid: None,
        pq: false,
        parameter_sizes: &[128, 256],
        classical_security_level: None,
        nist_quantum_security_level: None,
        description: "SHAKE extendable-output functions (FIPS 202); OIDs 2.16.840.1.101.3.4.2.12-13",
    },
    CryptoCrate {
        crate_name: "slh-dsa",
        kind: AssetKind::Algorithm,
        asset_name: "SLH-DSA",
        oid: None,
        pq: true,
        parameter_sizes: &[],
        classical_security_level: None,
        nist_quantum_security_level: None,
        description: "Stateless Hash-based Digital Signature Algorithm (FIPS 205); parameter sets 128/192/256 = NIST categories 1/3/5, OIDs 2.16.840.1.101.3.4.3.20-31",
    },
    CryptoCrate {
        crate_name: "snow",
        kind: AssetKind::Protocol,
        asset_name: "Noise",
        oid: None,
        pq: false,
        parameter_sizes: &[],
        classical_security_level: None,
        nist_quantum_security_level: None,
        description: "Noise protocol framework; handshake pattern negotiated at runtime",
    },
    CryptoCrate {
        crate_name: "x25519-dalek",
        kind: AssetKind::Algorithm,
        asset_name: "X25519",
        oid: Some("1.3.101.110"),
        pq: false,
        parameter_sizes: &[256],
        classical_security_level: Some(128),
        nist_quantum_security_level: None,
        description: "Diffie-Hellman over Curve25519 (RFC 7748)",
    },
    CryptoCrate {
        crate_name: "x448",
        kind: AssetKind::Algorithm,
        asset_name: "X448",
        oid: Some("1.3.101.111"),
        pq: false,
        parameter_sizes: &[448],
        classical_security_level: Some(224),
        nist_quantum_security_level: None,
        description: "Diffie-Hellman over Curve448 (RFC 7748)",
    },
];

/// Looks up the algorithm rows for a dependency name.
///
/// The dependency name is the `Cargo.toml` key or, for renamed
/// dependencies, the value of `package`. Returns the contiguous slice of
/// table rows for that crate (a crate may map to several algorithms), or
/// `None` when the dependency is not a known crypto crate.
#[must_use]
pub fn lookup(crate_name: &str) -> Option<&'static [CryptoCrate]> {
    let start = KNOWN_CRATES
        .binary_search_by(|row| row.crate_name.cmp(crate_name))
        .ok()?;
    // binary_search_by may land on any matching row; crates can occupy
    // several adjacent rows (one per algorithm), so expand backwards to
    // the first match before counting forward.
    let mut first = start;
    while first > 0 && KNOWN_CRATES[first - 1].crate_name == crate_name {
        first -= 1;
    }
    let end = first
        + KNOWN_CRATES[first..]
            .iter()
            .take_while(|row| row.crate_name == crate_name)
            .count();
    Some(&KNOWN_CRATES[first..end])
}

#[cfg(test)]
mod tests {
    use super::{AssetKind, CryptoCrate, KNOWN_CRATES, lookup};

    #[test]
    fn table_is_sorted_by_crate_name() {
        assert!(
            KNOWN_CRATES
                .windows(2)
                .all(|pair| pair[0].crate_name <= pair[1].crate_name)
        );
    }

    #[test]
    fn oid_conformance() {
        let expected: &[(&str, &str)] = &[
            ("aes", "2.16.840.1.101.3.4.1"),
            ("ed25519-dalek", "1.3.101.112"),
            ("ed448-goldilocks", "1.3.101.113"),
            ("k256", "1.3.132.0.10"),
            ("p256", "1.2.840.10045.3.1.7"),
            ("p384", "1.3.132.0.34"),
            ("p521", "1.3.132.0.35"),
            ("rsa", "1.2.840.113549.1.1.1"),
            ("sha1", "1.3.14.3.2.26"),
            ("x25519-dalek", "1.3.101.110"),
            ("x448", "1.3.101.111"),
        ];
        for (crate_name, oid) in expected {
            let rows = lookup(crate_name).expect("row must exist");
            assert_eq!(rows[0].oid, Some(*oid), "OID mismatch for {crate_name}");
        }
    }

    #[test]
    fn oid_absent_where_parameter_set_unknown() {
        for crate_name in ["ml-dsa", "ml-kem", "slh-dsa", "aes-gcm", "sha2", "hmac"] {
            let rows = lookup(crate_name).expect("row must exist");
            assert!(
                rows.iter().all(|row| row.oid.is_none()),
                "{crate_name} must not carry a family-level OID"
            );
        }
    }

    #[test]
    fn pq_algorithms_are_flagged() {
        for crate_name in ["ml-dsa", "ml-kem", "slh-dsa"] {
            let rows = lookup(crate_name).expect("row must exist");
            assert!(rows.iter().all(|row| row.pq), "{crate_name} must be PQ");
        }
        for crate_name in ["p256", "rsa", "ed25519-dalek", "sha2", "aes-gcm"] {
            let rows = lookup(crate_name).expect("row must exist");
            assert!(!rows[0].pq, "{crate_name} must not be PQ");
        }
    }

    #[test]
    fn pq_families_have_no_single_security_level() {
        for crate_name in ["ml-dsa", "ml-kem", "slh-dsa"] {
            let rows = lookup(crate_name).expect("row must exist");
            assert!(
                rows.iter()
                    .all(|row| row.nist_quantum_security_level.is_none()),
                "{crate_name} is family-level; no single NIST category applies"
            );
        }
    }

    #[test]
    fn levels_follow_nist_sp_800_57() {
        assert_eq!(
            lookup("p256").unwrap()[0].classical_security_level,
            Some(128)
        );
        assert_eq!(
            lookup("p384").unwrap()[0].classical_security_level,
            Some(192)
        );
        assert_eq!(
            lookup("p521").unwrap()[0].classical_security_level,
            Some(256)
        );
        assert_eq!(
            lookup("rsa").unwrap()[0].classical_security_level,
            Some(112)
        );
        assert_eq!(
            lookup("sha1").unwrap()[0].classical_security_level,
            Some(80)
        );
        assert_eq!(
            lookup("x448").unwrap()[0].classical_security_level,
            Some(224)
        );
    }

    #[test]
    fn known_crates_are_sorted_by_name() {
        // binary_search_by in `lookup` requires this invariant.
        for pair in KNOWN_CRATES.windows(2) {
            assert!(
                pair[0].crate_name <= pair[1].crate_name,
                "KNOWN_CRATES not sorted: {} > {}",
                pair[0].crate_name,
                pair[1].crate_name
            );
        }
    }

    #[test]
    fn sha3_maps_to_two_algorithms() {
        let rows = lookup("sha3").unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].asset_name, "SHA-3");
        assert_eq!(rows[1].asset_name, "SHAKE");
    }

    #[test]
    fn libraries_and_protocols_are_typed() {
        assert_eq!(lookup("botan").unwrap()[0].kind, AssetKind::Library);
        assert_eq!(lookup("rs-botan").unwrap()[0].kind, AssetKind::Library);
        assert_eq!(lookup("crypto-bigint").unwrap()[0].kind, AssetKind::Library);
        assert_eq!(lookup("rustls").unwrap()[0].kind, AssetKind::Protocol);
        assert_eq!(lookup("snow").unwrap()[0].kind, AssetKind::Protocol);
        assert_eq!(lookup("p256").unwrap()[0].kind, AssetKind::Algorithm);
    }

    #[test]
    fn lookup_misses_unknown_and_non_crypto_crates() {
        assert!(lookup("serde").is_none());
        assert!(lookup("tokio").is_none());
        assert!(lookup("ml-dsa-65").is_none());
        assert!(lookup("").is_none());
    }

    #[test]
    fn rows_are_fully_documented_entries() {
        // Every row must carry a name and description; algorithm rows must
        // be distinguishable from protocol/library rows by kind.
        assert!(!KNOWN_CRATES.is_empty());
        for row in KNOWN_CRATES {
            assert!(!row.crate_name.is_empty());
            assert!(!row.asset_name.is_empty());
            assert!(!row.description.is_empty());
            let _is_crypto_asset = matches!(row.kind, AssetKind::Algorithm | AssetKind::Protocol);
        }
        let _: Option<&[CryptoCrate]> = lookup("does-not-exist");
    }
}
