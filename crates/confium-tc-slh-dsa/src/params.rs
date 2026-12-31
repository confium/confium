//! SLH-DSA parameter sets (FIPS 205) covered by this research crate and
//! their byte sizes.

use serde::{Deserialize, Serialize};

/// SLH-DSA parameter sets (FIPS 205). All twelve FIPS 205 parameter
/// sets are covered: both the SHA2 and SHAKE hash families at the
/// 128-, 192-, and 256-bit security levels, in both the small (`s`) and
/// fast (`f`) signature variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ParameterSet {
    /// SLH-DSA-SHAKE-128s — small signatures (7856 bytes), security
    /// category 1.
    Shake128s,
    /// SLH-DSA-SHAKE-128f — fast signatures (17088 bytes), security
    /// category 1.
    Shake128f,
    /// SLH-DSA-SHAKE-192s — small signatures (16224 bytes), security
    /// category 3.
    Shake192s,
    /// SLH-DSA-SHAKE-192f — fast signatures (35664 bytes), security
    /// category 3.
    Shake192f,
    /// SLH-DSA-SHAKE-256s — small signatures (29792 bytes), security
    /// category 5.
    Shake256s,
    /// SLH-DSA-SHAKE-256f — fast signatures (49856 bytes), security
    /// category 5.
    Shake256f,
    /// SLH-DSA-SHA2-128s — small signatures (7856 bytes), security
    /// category 1.
    Sha2_128s,
    /// SLH-DSA-SHA2-128f — fast signatures (17088 bytes), security
    /// category 1.
    Sha2_128f,
    /// SLH-DSA-SHA2-192s — small signatures (16224 bytes), security
    /// category 3.
    Sha2_192s,
    /// SLH-DSA-SHA2-192f — fast signatures (35664 bytes), security
    /// category 3.
    Sha2_192f,
    /// SLH-DSA-SHA2-256s — small signatures (29792 bytes), security
    /// category 5.
    Sha2_256s,
    /// SLH-DSA-SHA2-256f — fast signatures (49856 bytes), security
    /// category 5.
    Sha2_256f,
}

/// Size of one seed component (`n`) for the 128-bit-level parameter
/// sets: 16 bytes.
#[deprecated(
    since = "0.11.0",
    note = "n is set-dependent (16/24/32 bytes); use `ParameterSet::n`"
)]
pub const N_SIZE: usize = 16;

/// Size of the secret seed buffer for the 128-bit-level parameter
/// sets: the FIPS 205 private key pair `(SK.seed, SK.prf)`, `2n = 32`
/// bytes.
#[deprecated(
    since = "0.11.0",
    note = "the seed size is set-dependent (2n = 32/48/64 bytes); use `ParameterSet::seed_size`"
)]
pub const SEED_SIZE: usize = 32;

/// Standard FIPS 205 verification-key size for the 128-bit-level
/// parameter sets: `PK.seed ‖ PK.root`, `2n = 32` bytes.
#[deprecated(
    since = "0.11.0",
    note = "the verification-key size is set-dependent (2n = 32/48/64 bytes); use \
            `ParameterSet::verification_key_size`"
)]
pub const VERIFICATION_KEY_SIZE: usize = 32;

/// Hash suite of a FIPS 205 parameter set.
///
/// The six `SLH-DSA-SHAKE-*` sets use SHAKE256 for every hash primitive. The
/// SHA2 family is defined in FIPS 205 §11.2 with **two** SHA-2 instances:
///
/// - [`HashSuite::Sha2L1`] (security category 1, the `SLH-DSA-SHA2-128*`
///   sets): SHA-256 for every hash primitive and HMAC-SHA-256 for
///   `PRF_msg`;
/// - [`HashSuite::Sha2L35`] (categories 3 and 5, the `SLH-DSA-SHA2-192*`
///   and `SLH-DSA-SHA2-256*` sets): SHA-256 for `PRF` and `F`, SHA-512 for
///   `H`, `T_l` and `H_msg`, and HMAC-SHA-512 for `PRF_msg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashSuite {
    /// SHAKE256 for every FIPS 205 hash primitive.
    Shake,
    /// SHA-2 at security category 1: SHA-256 (HMAC-SHA-256 for `PRF_msg`).
    Sha2L1,
    /// SHA-2 at security categories 3/5: SHA-256 `PRF`/`F`, SHA-512
    /// `H`/`T_l`/`H_msg` (HMAC-SHA-512 for `PRF_msg`).
    Sha2L35,
}

impl HashSuite {
    /// True for the two SHA-2 suites.
    #[must_use]
    pub const fn is_sha2(self) -> bool {
        !matches!(self, HashSuite::Shake)
    }
}

impl ParameterSet {
    /// Hash suite used by this parameter set (FIPS 205 §11.1/§11.2).
    #[must_use]
    pub const fn hash_suite(self) -> HashSuite {
        match self {
            ParameterSet::Shake128s
            | ParameterSet::Shake128f
            | ParameterSet::Shake192s
            | ParameterSet::Shake192f
            | ParameterSet::Shake256s
            | ParameterSet::Shake256f => HashSuite::Shake,
            ParameterSet::Sha2_128s | ParameterSet::Sha2_128f => HashSuite::Sha2L1,
            ParameterSet::Sha2_192s
            | ParameterSet::Sha2_192f
            | ParameterSet::Sha2_256s
            | ParameterSet::Sha2_256f => HashSuite::Sha2L35,
        }
    }
}

impl ParameterSet {
    /// All parameter sets covered by this prototype, in FIPS 205
    /// designation order (SHAKE family, then SHA2 family; each by
    /// ascending level, `s` before `f`).
    pub const ALL: [ParameterSet; 12] = [
        ParameterSet::Shake128s,
        ParameterSet::Shake128f,
        ParameterSet::Shake192s,
        ParameterSet::Shake192f,
        ParameterSet::Shake256s,
        ParameterSet::Shake256f,
        ParameterSet::Sha2_128s,
        ParameterSet::Sha2_128f,
        ParameterSet::Sha2_192s,
        ParameterSet::Sha2_192f,
        ParameterSet::Sha2_256s,
        ParameterSet::Sha2_256f,
    ];

    /// Numeric tag carried in share blobs and commitments: the security
    /// level (128/192/256) times ten plus a code digit — `1` = SHAKE
    /// `s`, `2` = SHAKE `f`, `3` = SHA2 `s`, `4` = SHA2 `f`. The
    /// SHAKE-128 tags (`1281`, `1282`) predate the SHA2 family and keep
    /// their original encoding.
    #[must_use]
    pub fn tag(self) -> u16 {
        match self {
            ParameterSet::Shake128s => 1281,
            ParameterSet::Shake128f => 1282,
            ParameterSet::Shake192s => 1921,
            ParameterSet::Shake192f => 1922,
            ParameterSet::Shake256s => 2561,
            ParameterSet::Shake256f => 2562,
            ParameterSet::Sha2_128s => 1283,
            ParameterSet::Sha2_128f => 1284,
            ParameterSet::Sha2_192s => 1923,
            ParameterSet::Sha2_192f => 1924,
            ParameterSet::Sha2_256s => 2563,
            ParameterSet::Sha2_256f => 2564,
        }
    }

    /// Resolve a share-blob tag to a parameter set.
    #[must_use]
    pub fn from_tag(tag: u16) -> Option<Self> {
        match tag {
            1281 => Some(ParameterSet::Shake128s),
            1282 => Some(ParameterSet::Shake128f),
            1921 => Some(ParameterSet::Shake192s),
            1922 => Some(ParameterSet::Shake192f),
            2561 => Some(ParameterSet::Shake256s),
            2562 => Some(ParameterSet::Shake256f),
            1283 => Some(ParameterSet::Sha2_128s),
            1284 => Some(ParameterSet::Sha2_128f),
            1923 => Some(ParameterSet::Sha2_192s),
            1924 => Some(ParameterSet::Sha2_192f),
            2563 => Some(ParameterSet::Sha2_256s),
            2564 => Some(ParameterSet::Sha2_256f),
            _ => None,
        }
    }

    /// Size of one seed component (`n`): 16 bytes for the 128-bit
    /// level, 24 for 192-bit, 32 for 256-bit (FIPS 205 §11 Table 2).
    #[must_use]
    pub fn n(self) -> usize {
        match self {
            ParameterSet::Shake128s
            | ParameterSet::Shake128f
            | ParameterSet::Sha2_128s
            | ParameterSet::Sha2_128f => 16,
            ParameterSet::Shake192s
            | ParameterSet::Shake192f
            | ParameterSet::Sha2_192s
            | ParameterSet::Sha2_192f => 24,
            ParameterSet::Shake256s
            | ParameterSet::Shake256f
            | ParameterSet::Sha2_256s
            | ParameterSet::Sha2_256f => 32,
        }
    }

    /// Size of the secret seed buffer the dealer shares: the FIPS 205
    /// private key pair `(SK.seed, SK.prf)`, `2n` bytes. The public
    /// `PK.seed` is *not* part of the secret; it travels inside the
    /// standard verification key.
    #[must_use]
    pub fn seed_size(self) -> usize {
        2 * self.n()
    }

    /// Standard FIPS 205 verification-key size: `PK.seed ‖ PK.root`,
    /// `2n` bytes.
    #[must_use]
    pub fn verification_key_size(self) -> usize {
        2 * self.n()
    }

    /// Standard FIPS 205 signature size in bytes.
    #[must_use]
    pub fn signature_size(self) -> usize {
        match self {
            ParameterSet::Shake128s | ParameterSet::Sha2_128s => 7856,
            ParameterSet::Shake128f | ParameterSet::Sha2_128f => 17088,
            ParameterSet::Shake192s | ParameterSet::Sha2_192s => 16224,
            ParameterSet::Shake192f | ParameterSet::Sha2_192f => 35664,
            ParameterSet::Shake256s | ParameterSet::Sha2_256s => 29792,
            ParameterSet::Shake256f | ParameterSet::Sha2_256f => 49856,
        }
    }

    /// The hash family of this parameter set, lower-case
    /// (`"shake"` or `"sha2"`).
    #[must_use]
    pub fn family(self) -> &'static str {
        match self {
            ParameterSet::Shake128s
            | ParameterSet::Shake128f
            | ParameterSet::Shake192s
            | ParameterSet::Shake192f
            | ParameterSet::Shake256s
            | ParameterSet::Shake256f => "shake",
            ParameterSet::Sha2_128s
            | ParameterSet::Sha2_128f
            | ParameterSet::Sha2_192s
            | ParameterSet::Sha2_192f
            | ParameterSet::Sha2_256s
            | ParameterSet::Sha2_256f => "sha2",
        }
    }

    /// The level-and-variant designation (`"128s"`, `"256f"`, ...).
    #[must_use]
    pub fn designation(self) -> &'static str {
        match self {
            ParameterSet::Shake128s | ParameterSet::Sha2_128s => "128s",
            ParameterSet::Shake128f | ParameterSet::Sha2_128f => "128f",
            ParameterSet::Shake192s | ParameterSet::Sha2_192s => "192s",
            ParameterSet::Shake192f | ParameterSet::Sha2_192f => "192f",
            ParameterSet::Shake256s | ParameterSet::Sha2_256s => "256s",
            ParameterSet::Shake256f | ParameterSet::Sha2_256f => "256f",
        }
    }

    /// Canonical threshold-signing scheme name
    /// (`Threshold-SLH-DSA-<family>-<level><variant>`).
    #[must_use]
    pub fn scheme_name(self) -> &'static str {
        match self {
            ParameterSet::Shake128s => "Threshold-SLH-DSA-SHAKE-128s",
            ParameterSet::Shake128f => "Threshold-SLH-DSA-SHAKE-128f",
            ParameterSet::Shake192s => "Threshold-SLH-DSA-SHAKE-192s",
            ParameterSet::Shake192f => "Threshold-SLH-DSA-SHAKE-192f",
            ParameterSet::Shake256s => "Threshold-SLH-DSA-SHAKE-256s",
            ParameterSet::Shake256f => "Threshold-SLH-DSA-SHAKE-256f",
            ParameterSet::Sha2_128s => "Threshold-SLH-DSA-SHA2-128s",
            ParameterSet::Sha2_128f => "Threshold-SLH-DSA-SHA2-128f",
            ParameterSet::Sha2_192s => "Threshold-SLH-DSA-SHA2-192s",
            ParameterSet::Sha2_192f => "Threshold-SLH-DSA-SHA2-192f",
            ParameterSet::Sha2_256s => "Threshold-SLH-DSA-SHA2-256s",
            ParameterSet::Sha2_256f => "Threshold-SLH-DSA-SHA2-256f",
        }
    }

    /// Canonical dealer-ceremony scheme name
    /// (`Threshold-SLH-DSA-<family>-<level><variant>-DEALER`).
    #[must_use]
    pub fn dealer_scheme_name(self) -> &'static str {
        match self {
            ParameterSet::Shake128s => "Threshold-SLH-DSA-SHAKE-128s-DEALER",
            ParameterSet::Shake128f => "Threshold-SLH-DSA-SHAKE-128f-DEALER",
            ParameterSet::Shake192s => "Threshold-SLH-DSA-SHAKE-192s-DEALER",
            ParameterSet::Shake192f => "Threshold-SLH-DSA-SHAKE-192f-DEALER",
            ParameterSet::Shake256s => "Threshold-SLH-DSA-SHAKE-256s-DEALER",
            ParameterSet::Shake256f => "Threshold-SLH-DSA-SHAKE-256f-DEALER",
            ParameterSet::Sha2_128s => "Threshold-SLH-DSA-SHA2-128s-DEALER",
            ParameterSet::Sha2_128f => "Threshold-SLH-DSA-SHA2-128f-DEALER",
            ParameterSet::Sha2_192s => "Threshold-SLH-DSA-SHA2-192s-DEALER",
            ParameterSet::Sha2_192f => "Threshold-SLH-DSA-SHA2-192f-DEALER",
            ParameterSet::Sha2_256s => "Threshold-SLH-DSA-SHA2-256s-DEALER",
            ParameterSet::Sha2_256f => "Threshold-SLH-DSA-SHA2-256f-DEALER",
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
        for set in ParameterSet::ALL {
            assert_eq!(set.seed_size(), 2 * set.n());
            assert_eq!(set.verification_key_size(), 2 * set.n());
        }
        assert_eq!(ParameterSet::Shake128s.n(), 16);
        assert_eq!(ParameterSet::Sha2_128f.n(), 16);
        assert_eq!(ParameterSet::Shake192s.n(), 24);
        assert_eq!(ParameterSet::Sha2_192f.n(), 24);
        assert_eq!(ParameterSet::Shake256s.n(), 32);
        assert_eq!(ParameterSet::Sha2_256f.n(), 32);
        for set in ParameterSet::ALL {
            assert_eq!(ParameterSet::from_tag(set.tag()), Some(set));
        }
        assert_eq!(ParameterSet::from_tag(7856), None);
        assert_eq!(ParameterSet::from_tag(1280), None);
        assert_eq!(ParameterSet::from_tag(2565), None);
    }

    #[test]
    fn fips205_signature_sizes() {
        let expected = [
            (ParameterSet::Shake128s, 7856),
            (ParameterSet::Shake128f, 17088),
            (ParameterSet::Shake192s, 16224),
            (ParameterSet::Shake192f, 35664),
            (ParameterSet::Shake256s, 29792),
            (ParameterSet::Shake256f, 49856),
            (ParameterSet::Sha2_128s, 7856),
            (ParameterSet::Sha2_128f, 17088),
            (ParameterSet::Sha2_192s, 16224),
            (ParameterSet::Sha2_192f, 35664),
            (ParameterSet::Sha2_256s, 29792),
            (ParameterSet::Sha2_256f, 49856),
        ];
        for (set, size) in expected {
            assert_eq!(set.signature_size(), size, "{set:?}");
        }
    }

    #[test]
    fn families_and_designations() {
        for set in ParameterSet::ALL {
            let name = set.scheme_name();
            let expected_family = if name.contains("SHAKE") {
                "shake"
            } else {
                "sha2"
            };
            assert_eq!(set.family(), expected_family, "{set:?}");
            assert!(name.contains(set.designation()), "{set:?}");
            assert!(name.ends_with(set.designation()), "{set:?}");
        }
        assert_eq!(ParameterSet::Shake128s.designation(), "128s");
        assert_eq!(ParameterSet::Sha2_256f.designation(), "256f");
    }

    #[test]
    fn hash_suites_cover_all_twelve_sets() {
        for set in ParameterSet::ALL {
            let suite = set.hash_suite();
            assert_eq!(suite.is_sha2(), set.family() == "sha2", "{set:?}");
        }
        assert_eq!(ParameterSet::Sha2_128s.hash_suite(), HashSuite::Sha2L1);
        assert_eq!(ParameterSet::Sha2_128f.hash_suite(), HashSuite::Sha2L1);
        assert_eq!(ParameterSet::Sha2_192s.hash_suite(), HashSuite::Sha2L35);
        assert_eq!(ParameterSet::Sha2_256f.hash_suite(), HashSuite::Sha2L35);
        assert_eq!(ParameterSet::Shake128f.hash_suite(), HashSuite::Shake);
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
