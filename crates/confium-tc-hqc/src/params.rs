//! HQC parameter sets (FIPS 207) and their byte sizes.

use serde::{Deserialize, Serialize};

/// HQC parameter sets (FIPS 207).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ParameterSet {
    /// HQC-128 (NIST security category 1 / AES-128 equivalent).
    Hqc128,
    /// HQC-192 (category 3 / AES-192 equivalent).
    Hqc192,
    /// HQC-256 (category 5 / AES-256 equivalent).
    Hqc256,
}

/// Shared-secret size: fixed at 32 bytes for every FIPS 207 parameter set.
pub const SHARED_SECRET_SIZE: usize = 32;

/// Key-generation-seed size: fixed at 32 bytes for every parameter set.
/// The seed is the value the dealer shares; `confium-hqc` expands it
/// deterministically into the encapsulation and decapsulation keys.
pub const SEED_SIZE: usize = 32;

impl ParameterSet {
    /// All parameter sets, in FIPS 207 order.
    pub const ALL: [ParameterSet; 3] = [
        ParameterSet::Hqc128,
        ParameterSet::Hqc192,
        ParameterSet::Hqc256,
    ];

    /// Numeric tag carried in share blobs and commitments
    /// (`128`, `192`, or `256`).
    #[must_use]
    pub fn tag(self) -> u16 {
        match self {
            ParameterSet::Hqc128 => 128,
            ParameterSet::Hqc192 => 192,
            ParameterSet::Hqc256 => 256,
        }
    }

    /// Resolve a share-blob tag to a parameter set.
    #[must_use]
    pub fn from_tag(tag: u16) -> Option<Self> {
        match tag {
            128 => Some(ParameterSet::Hqc128),
            192 => Some(ParameterSet::Hqc192),
            256 => Some(ParameterSet::Hqc256),
            _ => None,
        }
    }

    /// The corresponding single-party `confium-hqc` parameter set.
    pub(crate) fn hqc(self) -> confium_hqc::ParameterSet {
        match self {
            ParameterSet::Hqc128 => confium_hqc::ParameterSet::Hqc128,
            ParameterSet::Hqc192 => confium_hqc::ParameterSet::Hqc192,
            ParameterSet::Hqc256 => confium_hqc::ParameterSet::Hqc256,
        }
    }

    /// Standard encapsulation-key size in bytes (FIPS 207).
    #[must_use]
    pub fn encapsulation_key_size(self) -> usize {
        self.hqc().encapsulation_key_size()
    }

    /// Ciphertext size in bytes (FIPS 207).
    #[must_use]
    pub fn ciphertext_size(self) -> usize {
        self.hqc().ciphertext_size()
    }

    /// Canonical threshold-decapsulation scheme name
    /// (`Threshold-HQC-<n>`).
    #[must_use]
    pub fn scheme_name(self) -> &'static str {
        match self {
            ParameterSet::Hqc128 => "Threshold-HQC-128",
            ParameterSet::Hqc192 => "Threshold-HQC-192",
            ParameterSet::Hqc256 => "Threshold-HQC-256",
        }
    }

    /// Canonical dealer-ceremony scheme name
    /// (`Threshold-HQC-<n>-DEALER`).
    #[must_use]
    pub fn dealer_scheme_name(self) -> &'static str {
        match self {
            ParameterSet::Hqc128 => "Threshold-HQC-128-DEALER",
            ParameterSet::Hqc192 => "Threshold-HQC-192-DEALER",
            ParameterSet::Hqc256 => "Threshold-HQC-256-DEALER",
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
    fn fips207_sizes() {
        assert_eq!(ParameterSet::Hqc128.encapsulation_key_size(), 2241);
        assert_eq!(ParameterSet::Hqc128.ciphertext_size(), 4433);
        assert_eq!(ParameterSet::Hqc192.encapsulation_key_size(), 4514);
        assert_eq!(ParameterSet::Hqc192.ciphertext_size(), 8978);
        assert_eq!(ParameterSet::Hqc256.encapsulation_key_size(), 7237);
        assert_eq!(ParameterSet::Hqc256.ciphertext_size(), 14421);
        for set in ParameterSet::ALL {
            assert_eq!(ParameterSet::from_tag(set.tag()), Some(set));
        }
        assert_eq!(ParameterSet::from_tag(512), None);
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
