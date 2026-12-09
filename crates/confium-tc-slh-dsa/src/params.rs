//! SLH-DSA parameter sets (FIPS 205) covered by this research crate and
//! their byte sizes.

use serde::{Deserialize, Serialize};

/// SLH-DSA parameter sets (FIPS 205). This prototype covers the
/// SHAKE-based 128-bit security level only — the RNP-relevant family —
/// in both the small (`s`) and fast (`f`) signature variants. The other
/// eight FIPS 205 sets (SHA2 family, 192/256 levels) are mechanical
/// additions: one enum variant, one tag, one bridge impl, and the
/// signature size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ParameterSet {
    /// SLH-DSA-SHAKE-128s — small signatures (7856 bytes), security
    /// category 1.
    Shake128s,
    /// SLH-DSA-SHAKE-128f — fast signatures (17088 bytes), security
    /// category 1.
    Shake128f,
}

/// Size of the secret seed buffer the dealer shares: the FIPS 205
/// private key is the pair `(SK.seed, SK.prf)`, each `n` bytes. Both
/// covered parameter sets have `n = 16`, so the shared buffer is
/// `2n = 32` bytes. The public `PK.seed` is *not* part of the secret;
/// it travels inside the standard verification key.
pub const SEED_SIZE: usize = 32;

/// Size of one seed component (`n`): 16 bytes for both covered sets.
pub const N_SIZE: usize = 16;

/// Standard FIPS 205 verification-key size: `PK.seed ‖ PK.root`,
/// `2n = 32` bytes for both covered sets.
pub const VERIFICATION_KEY_SIZE: usize = 32;

impl ParameterSet {
    /// All parameter sets covered by this prototype.
    pub const ALL: [ParameterSet; 2] = [ParameterSet::Shake128s, ParameterSet::Shake128f];

    /// Numeric tag carried in share blobs and commitments: the security
    /// level (128) plus a variant digit (1 = `s`, 2 = `f`).
    #[must_use]
    pub fn tag(self) -> u16 {
        match self {
            ParameterSet::Shake128s => 1281,
            ParameterSet::Shake128f => 1282,
        }
    }

    /// Resolve a share-blob tag to a parameter set.
    #[must_use]
    pub fn from_tag(tag: u16) -> Option<Self> {
        match tag {
            1281 => Some(ParameterSet::Shake128s),
            1282 => Some(ParameterSet::Shake128f),
            _ => None,
        }
    }

    /// Standard FIPS 205 signature size in bytes.
    #[must_use]
    pub fn signature_size(self) -> usize {
        match self {
            ParameterSet::Shake128s => 7856,
            ParameterSet::Shake128f => 17088,
        }
    }

    /// Canonical threshold-signing scheme name
    /// (`Threshold-SLH-DSA-SHAKE-<level><variant>`).
    #[must_use]
    pub fn scheme_name(self) -> &'static str {
        match self {
            ParameterSet::Shake128s => "Threshold-SLH-DSA-SHAKE-128s",
            ParameterSet::Shake128f => "Threshold-SLH-DSA-SHAKE-128f",
        }
    }

    /// Canonical dealer-ceremony scheme name
    /// (`Threshold-SLH-DSA-SHAKE-<level><variant>-DEALER`).
    #[must_use]
    pub fn dealer_scheme_name(self) -> &'static str {
        match self {
            ParameterSet::Shake128s => "Threshold-SLH-DSA-SHAKE-128s-DEALER",
            ParameterSet::Shake128f => "Threshold-SLH-DSA-SHAKE-128f-DEALER",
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
    fn fips205_sizes() {
        assert_eq!(SEED_SIZE, 2 * N_SIZE);
        assert_eq!(VERIFICATION_KEY_SIZE, 2 * N_SIZE);
        assert_eq!(ParameterSet::Shake128s.signature_size(), 7856);
        assert_eq!(ParameterSet::Shake128f.signature_size(), 17088);
        for set in ParameterSet::ALL {
            assert_eq!(ParameterSet::from_tag(set.tag()), Some(set));
        }
        assert_eq!(ParameterSet::from_tag(7856), None);
    }

    #[test]
    fn scheme_names_are_consistent() {
        for set in ParameterSet::ALL {
            assert_eq!(
                set.dealer_scheme_name(),
                format!("{}-DEALER", set.scheme_name())
            );
            assert_eq!(ParameterSet::from_scheme_name(set.scheme_name()), Some(set));
        }
        assert_eq!(ParameterSet::from_scheme_name("no-such-scheme"), None);
    }
}
