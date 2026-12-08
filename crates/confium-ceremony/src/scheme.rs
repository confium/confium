//! The dealer scheme families this crate can drive.
//!
//! Each variant maps to a dealer ceremony registered in the
//! `confium-tc` in-process registry. Adding a new dealer family means
//! adding a variant here plus one dispatch arm in
//! [`crate::ceremony::Ceremony::split`].

use std::fmt;

/// A dealer scheme with a registered in-process dealer ceremony.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DealerScheme {
    /// CMP20 threshold ECDSA over P-256
    /// (`CMP20-ECDSA-P256-Dealer`).
    Cmp20EcdsaP256,
    /// CMP20 threshold ECDSA over P-384
    /// (`CMP20-ECDSA-P384-Dealer`).
    Cmp20EcdsaP384,
    /// Shoup threshold RSA over a 2048-bit modulus
    /// (`Shoup-RSA2048-Dealer`).
    ShoupRsa2048,
    /// Shoup threshold RSA over a 3072-bit modulus
    /// (`Shoup-RSA3072-Dealer`).
    ShoupRsa3072,
    /// Shoup threshold RSA over a 4096-bit modulus
    /// (`Shoup-RSA4096-Dealer`).
    ShoupRsa4096,
    /// Threshold ML-DSA-44 (FIPS 204)
    /// (`Threshold-ML-DSA-44-DEALER`).
    MlDsa44,
    /// Threshold ML-DSA-65 (FIPS 204)
    /// (`Threshold-ML-DSA-65-DEALER`).
    MlDsa65,
    /// Threshold ML-DSA-87 (FIPS 204)
    /// (`Threshold-ML-DSA-87-DEALER`).
    MlDsa87,
}

impl DealerScheme {
    /// Every dealer scheme this crate can drive.
    pub const ALL: [DealerScheme; 8] = [
        DealerScheme::Cmp20EcdsaP256,
        DealerScheme::Cmp20EcdsaP384,
        DealerScheme::ShoupRsa2048,
        DealerScheme::ShoupRsa3072,
        DealerScheme::ShoupRsa4096,
        DealerScheme::MlDsa44,
        DealerScheme::MlDsa65,
        DealerScheme::MlDsa87,
    ];

    /// The canonical scheme name under which the dealer ceremony is
    /// registered in `confium-tc`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Cmp20EcdsaP256 => "CMP20-ECDSA-P256-Dealer",
            Self::Cmp20EcdsaP384 => "CMP20-ECDSA-P384-Dealer",
            Self::ShoupRsa2048 => "Shoup-RSA2048-Dealer",
            Self::ShoupRsa3072 => "Shoup-RSA3072-Dealer",
            Self::ShoupRsa4096 => "Shoup-RSA4096-Dealer",
            Self::MlDsa44 => "Threshold-ML-DSA-44-DEALER",
            Self::MlDsa65 => "Threshold-ML-DSA-65-DEALER",
            Self::MlDsa87 => "Threshold-ML-DSA-87-DEALER",
        }
    }

    /// Look up a dealer scheme by its canonical registered name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|scheme| scheme.name() == name)
    }
}

impl fmt::Display for DealerScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for scheme in DealerScheme::ALL {
            assert_eq!(DealerScheme::from_name(scheme.name()), Some(scheme));
            assert_eq!(scheme.to_string(), scheme.name());
        }
        assert!(DealerScheme::from_name("no-such-scheme").is_none());
        assert!(DealerScheme::from_name("CMP20-ECDSA-P256-SIGN").is_none());
    }
}
