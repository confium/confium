//! ML-KEM parameter sets (FIPS 203 §8) and their byte sizes.

use serde::{Deserialize, Serialize};

/// ML-KEM parameter sets (FIPS 203 §8, Table 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ParameterSet {
    /// ML-KEM-512 (NIST security category 1 / AES-128 equivalent).
    MlKem512,
    /// ML-KEM-768 (category 3 / AES-192 equivalent). The recommended
    /// default and the RNP 0.19 hybrid component (ML-KEM-768+X25519).
    MlKem768,
    /// ML-KEM-1024 (category 5 / AES-256 equivalent). The other RNP 0.19
    /// hybrid component (ML-KEM-1024+X448).
    MlKem1024,
}

/// Shared-secret size: fixed at 32 bytes for every FIPS 203 parameter set.
pub const SHARED_SECRET_SIZE: usize = 32;

/// Decapsulation-seed size: fixed at 64 bytes for every parameter set
/// (the pair `(d, z)` of FIPS 203 §7.1).
pub const SEED_SIZE: usize = 64;

impl ParameterSet {
    /// All parameter sets, in FIPS 203 order.
    pub const ALL: [ParameterSet; 3] = [
        ParameterSet::MlKem512,
        ParameterSet::MlKem768,
        ParameterSet::MlKem1024,
    ];

    /// Numeric tag carried in share blobs and commitments
    /// (`512`, `768`, or `1024`).
    #[must_use]
    pub fn tag(self) -> u16 {
        match self {
            ParameterSet::MlKem512 => 512,
            ParameterSet::MlKem768 => 768,
            ParameterSet::MlKem1024 => 1024,
        }
    }

    /// Resolve a share-blob tag to a parameter set.
    #[must_use]
    pub fn from_tag(tag: u16) -> Option<Self> {
        match tag {
            512 => Some(ParameterSet::MlKem512),
            768 => Some(ParameterSet::MlKem768),
            1024 => Some(ParameterSet::MlKem1024),
            _ => None,
        }
    }

    /// Standard encapsulation-key size in bytes (FIPS 203 §8 Table 2).
    #[must_use]
    pub fn encapsulation_key_size(self) -> usize {
        match self {
            ParameterSet::MlKem512 => 800,
            ParameterSet::MlKem768 => 1184,
            ParameterSet::MlKem1024 => 1568,
        }
    }

    /// Ciphertext (encapsulated key) size in bytes.
    #[must_use]
    pub fn ciphertext_size(self) -> usize {
        match self {
            ParameterSet::MlKem512 => 768,
            ParameterSet::MlKem768 => 1088,
            ParameterSet::MlKem1024 => 1568,
        }
    }

    /// Canonical threshold-decapsulation scheme name
    /// (`Threshold-ML-KEM-<n>`).
    #[must_use]
    pub fn scheme_name(self) -> &'static str {
        match self {
            ParameterSet::MlKem512 => "Threshold-ML-KEM-512",
            ParameterSet::MlKem768 => "Threshold-ML-KEM-768",
            ParameterSet::MlKem1024 => "Threshold-ML-KEM-1024",
        }
    }

    /// Canonical dealer-ceremony scheme name
    /// (`Threshold-ML-KEM-<n>-DEALER`).
    #[must_use]
    pub fn dealer_scheme_name(self) -> &'static str {
        match self {
            ParameterSet::MlKem512 => "Threshold-ML-KEM-512-DEALER",
            ParameterSet::MlKem768 => "Threshold-ML-KEM-768-DEALER",
            ParameterSet::MlKem1024 => "Threshold-ML-KEM-1024-DEALER",
        }
    }

    /// Resolve a registered scheme name (either form) to its parameter
    /// set.
    #[must_use]
    pub fn from_scheme_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|&s| s.scheme_name() == name || s.dealer_scheme_name() == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips203_table2_sizes() {
        assert_eq!(ParameterSet::MlKem512.encapsulation_key_size(), 800);
        assert_eq!(ParameterSet::MlKem512.ciphertext_size(), 768);
        assert_eq!(ParameterSet::MlKem768.encapsulation_key_size(), 1184);
        assert_eq!(ParameterSet::MlKem768.ciphertext_size(), 1088);
        assert_eq!(ParameterSet::MlKem1024.encapsulation_key_size(), 1568);
        assert_eq!(ParameterSet::MlKem1024.ciphertext_size(), 1568);
        for set in ParameterSet::ALL {
            assert_eq!(ParameterSet::from_tag(set.tag()), Some(set));
        }
        assert_eq!(ParameterSet::from_tag(256), None);
    }

    #[test]
    fn scheme_names_are_consistent() {
        for set in ParameterSet::ALL {
            assert_eq!(
                set.dealer_scheme_name(),
                format!("{}-DEALER", set.scheme_name())
            );
        }
    }
}
