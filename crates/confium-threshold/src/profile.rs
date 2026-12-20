//! Registry-derived threshold profiles (issue #386).
//!
//! A profile is the one knob a user turns to pick a security posture:
//! `classical`/`pqc`/`hybrid` at 128/192/256 bits, plus `rnp-release`
//! for the RNP OpenPGP verify surface. Everything else — algorithm,
//! parameter set, dealer/DKG availability — follows from the profile.
//!
//! The table is pure data: it names the concrete [`Scheme`] behind each
//! profile and declares which operations that scheme supports today.
//! Availability of a scheme in a given binary is a separate, runtime
//! question answered by the scheme registry (`confium_tc::registry`)
//! and the feature set the binary was built with — the CLI's
//! `threshold doctor` reports both sides.
//!
//! # Example
//!
//! ```
//! use confium_threshold::profile::{self, Family};
//!
//! let pqc = profile::find("pqc-192").expect("profile exists");
//! assert_eq!(pqc.family, Family::PostQuantum);
//! assert_eq!(pqc.security_bits, 192);
//! assert!(pqc.capabilities.sign);
//!
//! // Profiles are stable identifiers: the same name resolves to the
//! // same scheme in every binding and every language.
//! assert!(profile::find("classical-128").is_some());
//! assert!(profile::find("nope").is_none());
//! ```

/// Which cryptographic family a profile draws from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    /// Classical elliptic-curve or RSA signatures.
    Classical,
    /// NIST FIPS 203/204/205 post-quantum primitives.
    PostQuantum,
    /// Level-matched classical + PQ composites.
    Hybrid,
    /// The RNP OpenPGP release surface (verify-only).
    RnpRelease,
}

impl Family {
    /// Lowercase name as used in profile identifiers.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Family::Classical => "classical",
            Family::PostQuantum => "pqc",
            Family::Hybrid => "hybrid",
            Family::RnpRelease => "rnp-release",
        }
    }
}

/// A concrete backend scheme named by a profile. The set is open:
/// new schemes are appended (secp256k1 most recently), so match
/// it with a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Scheme {
    /// CMP20 threshold ECDSA over P-256.
    Cmp20P256,
    /// CMP20 threshold ECDSA over P-384.
    Cmp20P384,
    /// CMP20 threshold ECDSA over P-521.
    Cmp20P521,
    /// FROST threshold Schnorr over P-256 (library API; registers no
    /// session scheme).
    FrostP256,
    /// FROST threshold Schnorr over Ed25519.
    FrostEd25519,
    /// FROST threshold Schnorr over Ed448.
    FrostEd448,
    /// Threshold ML-DSA-44 (FIPS 204, category 1).
    ThresholdMlDsa44,
    /// Threshold ML-DSA-65 (FIPS 204, category 3).
    ThresholdMlDsa65,
    /// Threshold ML-DSA-87 (FIPS 204, category 5).
    ThresholdMlDsa87,
    /// Shoup threshold RSA (2048/3072/4096-bit modulus).
    ShoupRsa,
    /// `id-MLDSA44-ECDSA-P256` composite (128-bit).
    CompositeMlDsa44EcdsaP256,
    /// `id-MLDSA65-ECDSA-P384` composite (192-bit).
    CompositeMlDsa65EcdsaP384,
    /// `id-MLDSA87-ECDSA-P521` composite (256-bit).
    CompositeMlDsa87EcdsaP521,
    /// RFC 9980 `ML-DSA-87+Ed448` composite (256-bit), with
    /// threshold signature assembly.
    CompositeMlDsa87Ed448,
    /// OpenPGP verification via RNP (verify-only).
    RnpOpenPgP,
    /// CMP20 threshold ECDSA over brainpoolP512r1 (RFC 5639; BSI
    /// TR-03111 ecosystems). Appended last so existing variants keep
    /// their discriminants.
    Cmp20Bp512,
    /// CMP20 threshold ECDSA over secp256k1 (the blockchain custody
    /// curve). Appended last so existing variants keep their
    /// discriminants.
    Cmp20Secp256k1,
    /// FROST threshold Schnorr over secp256k1 (library API; registers no
    /// session scheme).
    FrostSecp256k1,
}

impl Scheme {
    /// Human-readable scheme label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Scheme::Cmp20P256 => "CMP20-ECDSA-P256",
            Scheme::Cmp20P384 => "CMP20-ECDSA-P384",
            Scheme::Cmp20P521 => "CMP20-ECDSA-P521",
            Scheme::Cmp20Bp512 => "CMP20-ECDSA-BP512",
            Scheme::Cmp20Secp256k1 => "CMP20-ECDSA-SECP256K1",
            Scheme::FrostP256 => "FROST-P256",
            Scheme::FrostSecp256k1 => "FROST-secp256k1",
            Scheme::FrostEd25519 => "FROST-ed25519",
            Scheme::FrostEd448 => "FROST-ed448",
            Scheme::ThresholdMlDsa44 => "Threshold-ML-DSA-44",
            Scheme::ThresholdMlDsa65 => "Threshold-ML-DSA-65",
            Scheme::ThresholdMlDsa87 => "Threshold-ML-DSA-87",
            Scheme::ShoupRsa => "Shoup-RSA",
            Scheme::CompositeMlDsa44EcdsaP256 => "id-MLDSA44-ECDSA-P256",
            Scheme::CompositeMlDsa65EcdsaP384 => "id-MLDSA65-ECDSA-P384",
            Scheme::CompositeMlDsa87EcdsaP521 => "id-MLDSA87-ECDSA-P521",
            Scheme::CompositeMlDsa87Ed448 => "id-MLDSA87-Ed448",
            Scheme::RnpOpenPgP => "RNP-OpenPGP",
        }
    }

    /// Session-registry names (`confium_tc::registry::find`) that must
    /// resolve for this scheme to be usable in the current binary.
    ///
    /// Empty for function-API schemes (composites, RNP), whose
    /// availability is a build-feature question rather than a
    /// registry entry.
    #[must_use]
    pub fn registry_names(self) -> &'static [&'static str] {
        match self {
            Scheme::Cmp20P256 => &[
                "CMP20-ECDSA-P256",
                "CMP20-ECDSA-P256-SIGN",
                "CMP20-ECDSA-P256-Dealer",
            ],
            Scheme::Cmp20P384 => &[
                "CMP20-ECDSA-P384",
                "CMP20-ECDSA-P384-SIGN",
                "CMP20-ECDSA-P384-Dealer",
            ],
            Scheme::Cmp20P521 => &[
                "CMP20-ECDSA-P521",
                "CMP20-ECDSA-P521-SIGN",
                "CMP20-ECDSA-P521-Dealer",
            ],
            Scheme::Cmp20Bp512 => &[
                "CMP20-ECDSA-BP512",
                "CMP20-ECDSA-BP512-SIGN",
                "CMP20-ECDSA-BP512-Dealer",
            ],
            Scheme::Cmp20Secp256k1 => &[
                "CMP20-ECDSA-SECP256K1",
                "CMP20-ECDSA-SECP256K1-SIGN",
                "CMP20-ECDSA-SECP256K1-Dealer",
            ],
            Scheme::FrostEd25519 => &["FROST-ed25519", "FROST-ed25519-dkg"],
            Scheme::FrostEd448 => &["FROST-ed448", "FROST-ed448-dkg"],
            Scheme::ThresholdMlDsa44 => &["Threshold-ML-DSA-44", "Threshold-ML-DSA-44-DEALER"],
            Scheme::ThresholdMlDsa65 => &["Threshold-ML-DSA-65", "Threshold-ML-DSA-65-DEALER"],
            Scheme::ThresholdMlDsa87 => &["Threshold-ML-DSA-87", "Threshold-ML-DSA-87-DEALER"],
            Scheme::ShoupRsa => &[
                "Shoup-RSA2048",
                "Shoup-RSA2048-Dealer",
                "Shoup-RSA3072",
                "Shoup-RSA3072-Dealer",
                "Shoup-RSA4096",
                "Shoup-RSA4096-Dealer",
            ],
            Scheme::FrostP256
            | Scheme::FrostSecp256k1
            | Scheme::CompositeMlDsa44EcdsaP256
            | Scheme::CompositeMlDsa65EcdsaP384
            | Scheme::CompositeMlDsa87EcdsaP521
            | Scheme::CompositeMlDsa87Ed448
            | Scheme::RnpOpenPgP => &[],
        }
    }
}

/// Operations a profile's scheme supports today. Derived from the
/// shipped crate surface — not from intentions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Capabilities {
    /// Interactive distributed key generation (no dealer).
    pub dkg: bool,
    /// Dealer-based split of a new or existing key.
    pub dealer: bool,
    /// Threshold signing from shares.
    pub sign: bool,
    /// Signature verification against the joint public key.
    pub verify: bool,
}

/// A named security posture: family, bit level, and the scheme that
/// realizes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Profile {
    /// Stable profile identifier (e.g. `pqc-192`).
    pub name: &'static str,
    /// Cryptographic family.
    pub family: Family,
    /// NIST security strength in bits.
    pub security_bits: u16,
    /// The scheme this profile selects.
    pub scheme: Scheme,
    /// What works today.
    pub capabilities: Capabilities,
}

const FULL: Capabilities = Capabilities {
    dkg: true,
    dealer: true,
    sign: true,
    verify: true,
};

const DEALER_SIGN_VERIFY: Capabilities = Capabilities {
    dkg: false,
    dealer: true,
    sign: true,
    verify: true,
};

const VERIFY_ONLY: Capabilities = Capabilities {
    dkg: false,
    dealer: false,
    sign: false,
    verify: true,
};

/// Every profile, ordered by family then security level.
pub const PROFILES: &[Profile] = &[
    Profile {
        name: "classical-128",
        family: Family::Classical,
        security_bits: 128,
        scheme: Scheme::Cmp20P256,
        capabilities: FULL,
    },
    Profile {
        name: "classical-secp256k1",
        family: Family::Classical,
        security_bits: 128,
        scheme: Scheme::Cmp20Secp256k1,
        capabilities: FULL,
    },
    Profile {
        name: "classical-192",
        family: Family::Classical,
        security_bits: 192,
        scheme: Scheme::Cmp20P384,
        capabilities: FULL,
    },
    Profile {
        name: "classical-256",
        family: Family::Classical,
        security_bits: 256,
        scheme: Scheme::Cmp20P521,
        capabilities: FULL,
    },
    Profile {
        name: "classical-bsi-256",
        family: Family::Classical,
        security_bits: 256,
        scheme: Scheme::Cmp20Bp512,
        capabilities: FULL,
    },
    Profile {
        name: "pqc-128",
        family: Family::PostQuantum,
        security_bits: 128,
        scheme: Scheme::ThresholdMlDsa44,
        capabilities: FULL,
    },
    Profile {
        name: "pqc-192",
        family: Family::PostQuantum,
        security_bits: 192,
        scheme: Scheme::ThresholdMlDsa65,
        capabilities: FULL,
    },
    Profile {
        name: "pqc-256",
        family: Family::PostQuantum,
        security_bits: 256,
        scheme: Scheme::ThresholdMlDsa87,
        capabilities: FULL,
    },
    Profile {
        name: "hybrid-128",
        family: Family::Hybrid,
        security_bits: 128,
        scheme: Scheme::CompositeMlDsa44EcdsaP256,
        capabilities: VERIFY_ONLY,
    },
    Profile {
        name: "hybrid-192",
        family: Family::Hybrid,
        security_bits: 192,
        scheme: Scheme::CompositeMlDsa65EcdsaP384,
        capabilities: VERIFY_ONLY,
    },
    Profile {
        name: "hybrid-256",
        family: Family::Hybrid,
        security_bits: 256,
        scheme: Scheme::CompositeMlDsa87Ed448,
        capabilities: DEALER_SIGN_VERIFY,
    },
    Profile {
        name: "rnp-release",
        family: Family::RnpRelease,
        security_bits: 128,
        scheme: Scheme::RnpOpenPgP,
        capabilities: VERIFY_ONLY,
    },
];

/// Look a profile up by its exact identifier.
#[must_use]
pub fn find(name: &str) -> Option<&'static Profile> {
    PROFILES.iter().find(|p| p.name == name)
}

/// Profiles for one family, in security-level order.
pub fn for_family(family: Family) -> impl Iterator<Item = &'static Profile> {
    PROFILES.iter().filter(move |p| p.family == family)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_are_unique_and_sorted() {
        let mut names: Vec<&str> = PROFILES.iter().map(|p| p.name).collect();
        let total = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), total, "profile names are unique");
        for pair in PROFILES.windows(2) {
            assert!(
                pair[0].security_bits <= pair[1].security_bits || pair[0].family != pair[1].family,
                "levels ascend within a family"
            );
        }
    }

    #[test]
    fn every_family_level_is_covered() {
        for family in [Family::Classical, Family::PostQuantum, Family::Hybrid] {
            let levels: Vec<u16> = for_family(family).map(|p| p.security_bits).collect();
            if family == Family::Classical {
                // classical-secp256k1 is a second 128-bit profile (blockchain
                // custody curve); classical-bsi-256 (brainpoolP512r1) is a
                // second 256-bit profile for BSI TR-03111 ecosystems.
                assert_eq!(
                    levels,
                    vec![128, 128, 192, 256, 256],
                    "{family:?} covers 128/192/256 plus the secp256k1 and BSI 256 variants"
                );
            } else {
                assert_eq!(levels, vec![128, 192, 256], "{family:?} covers 128/192/256");
            }
        }
        assert_eq!(for_family(Family::RnpRelease).count(), 1);
    }

    #[test]
    fn lookup_by_name() {
        assert_eq!(
            find("pqc-192").map(|p| p.scheme),
            Some(Scheme::ThresholdMlDsa65)
        );
        assert_eq!(find("classical-256").map(|p| p.security_bits), Some(256));
        assert_eq!(
            find("classical-bsi-256").map(|p| p.scheme),
            Some(Scheme::Cmp20Bp512)
        );
        assert_eq!(
            find("classical-secp256k1").map(|p| p.scheme),
            Some(Scheme::Cmp20Secp256k1)
        );
        assert!(find("hybrid-999").is_none());
        assert!(find("").is_none());
    }

    #[test]
    fn session_schemes_name_registered_keys() {
        for scheme in [
            Scheme::Cmp20P256,
            Scheme::Cmp20P384,
            Scheme::Cmp20P521,
            Scheme::Cmp20Bp512,
            Scheme::Cmp20Secp256k1,
            Scheme::FrostEd25519,
            Scheme::FrostEd448,
            Scheme::ThresholdMlDsa44,
            Scheme::ThresholdMlDsa65,
            Scheme::ThresholdMlDsa87,
            Scheme::ShoupRsa,
        ] {
            assert!(
                !scheme.registry_names().is_empty(),
                "{} must name its registry entries",
                scheme.label()
            );
        }
        for scheme in [
            Scheme::FrostP256,
            Scheme::FrostSecp256k1,
            Scheme::CompositeMlDsa44EcdsaP256,
            Scheme::CompositeMlDsa87Ed448,
            Scheme::RnpOpenPgP,
        ] {
            assert!(scheme.registry_names().is_empty());
        }
    }

    #[test]
    fn family_names_round_trip_into_profile_names() {
        for profile in PROFILES {
            assert!(profile.name.starts_with(profile.family.as_str()));
        }
    }
}
