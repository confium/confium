//! Registry registration for the threshold ECDH schemes.
//!
//! Twelve schemes are registered at link time — one agreement scheme
//! and one dealer ceremony per curve, each behind its curve feature:
//!
//! | Name | Kind | Produces |
//! |------|------|----------|
//! | `Threshold-ECDH-X25519` | `Kem` | 32-byte shared secret |
//! | `Threshold-ECDH-X25519-DEALER` | `Dkg` | per-party share + public key |
//! | `Threshold-ECDH-X448` | `Kem` | 56-byte shared secret |
//! | `Threshold-ECDH-X448-DEALER` | `Dkg` | per-party share + public key |
//! | `Threshold-ECDH-P256` | `Kem` | 32-byte shared secret |
//! | `Threshold-ECDH-P256-DEALER` | `Dkg` | per-party share + public key |
//! | `Threshold-ECDH-P384` | `Kem` | 48-byte shared secret |
//! | `Threshold-ECDH-P384-DEALER` | `Dkg` | per-party share + public key |
//! | `Threshold-ECDH-BP512` | `Kem` | 64-byte shared secret |
//! | `Threshold-ECDH-BP512-DEALER` | `Dkg` | per-party share + public key |
//! | `Threshold-ECDH-P521` | `Kem` | 66-byte shared secret |
//! | `Threshold-ECDH-P521-DEALER` | `Dkg` | per-party share + public key |
//!
//! Kind choice: `TcSchemeKind::Kem` is documented as "threshold key
//! encapsulation — parties cooperatively derive a shared secret",
//! which is exactly what a threshold key agreement produces (the
//! ML-KEM schemes use the same kind), so agreement registers as `Kem`
//! and the dealer ceremony as `Dkg`, matching the registry's own
//! conventions. The `-DEALER` suffix matches the
//! `Threshold-ML-KEM-*-DEALER` naming convention.

macro_rules! register_pair {
    ($agreement:ident, $dealer:ident, $agreement_name:literal, $dealer_name:literal) => {
        #[doc = concat!("Threshold agreement scheme registered as `", $agreement_name, "`.")]
        pub struct $agreement;

        impl confium_tc::registry::TcScheme for $agreement {
            fn name(&self) -> &'static str {
                $agreement_name
            }
            fn kind(&self) -> confium_tc::registry::TcSchemeKind {
                confium_tc::registry::TcSchemeKind::Kem
            }
            fn create_session(
                &self,
                params: &confium_tc::SessionParams,
            ) -> confium_tc::Result<Box<dyn confium_tc::registry::SessionImpl>> {
                crate::session::AgreementSession::new(params)
                    .map(|s| s as Box<dyn confium_tc::registry::SessionImpl>)
                    .map_err(crate::error::Error::framework)
            }
        }

        #[doc = concat!("Dealer ceremony registered as `", $dealer_name, "`.")]
        pub struct $dealer;

        impl confium_tc::registry::TcScheme for $dealer {
            fn name(&self) -> &'static str {
                $dealer_name
            }
            fn kind(&self) -> confium_tc::registry::TcSchemeKind {
                confium_tc::registry::TcSchemeKind::Dkg
            }
            fn create_session(
                &self,
                params: &confium_tc::SessionParams,
            ) -> confium_tc::Result<Box<dyn confium_tc::registry::SessionImpl>> {
                crate::dkg::DealerSession::new(params)
                    .map(|s| s as Box<dyn confium_tc::registry::SessionImpl>)
                    .map_err(crate::error::Error::framework)
            }
        }

        confium_tc::register_tc_scheme!($agreement);
        confium_tc::register_tc_scheme!($dealer);
    };
}

#[cfg(feature = "x25519")]
register_pair!(
    ThresholdEcdhX25519,
    ThresholdEcdhX25519Dealer,
    "Threshold-ECDH-X25519",
    "Threshold-ECDH-X25519-DEALER"
);

#[cfg(feature = "x448")]
register_pair!(
    ThresholdEcdhX448,
    ThresholdEcdhX448Dealer,
    "Threshold-ECDH-X448",
    "Threshold-ECDH-X448-DEALER"
);

#[cfg(feature = "p256")]
register_pair!(
    ThresholdEcdhP256,
    ThresholdEcdhP256Dealer,
    "Threshold-ECDH-P256",
    "Threshold-ECDH-P256-DEALER"
);

#[cfg(feature = "p384")]
register_pair!(
    ThresholdEcdhP384,
    ThresholdEcdhP384Dealer,
    "Threshold-ECDH-P384",
    "Threshold-ECDH-P384-DEALER"
);

#[cfg(feature = "bp512")]
register_pair!(
    ThresholdEcdhBp512,
    ThresholdEcdhBp512Dealer,
    "Threshold-ECDH-BP512",
    "Threshold-ECDH-BP512-DEALER"
);

#[cfg(feature = "p521")]
register_pair!(
    ThresholdEcdhP521,
    ThresholdEcdhP521Dealer,
    "Threshold-ECDH-P521",
    "Threshold-ECDH-P521-DEALER"
);

#[cfg(test)]
mod tests {
    use confium_tc::registry::{TcSchemeKind, find};

    #[test]
    fn all_schemes_registered_with_expected_kinds() {
        for (name, kind) in [
            #[cfg(feature = "x25519")]
            ("Threshold-ECDH-X25519", TcSchemeKind::Kem),
            #[cfg(feature = "x25519")]
            ("Threshold-ECDH-X25519-DEALER", TcSchemeKind::Dkg),
            #[cfg(feature = "x448")]
            ("Threshold-ECDH-X448", TcSchemeKind::Kem),
            #[cfg(feature = "x448")]
            ("Threshold-ECDH-X448-DEALER", TcSchemeKind::Dkg),
            #[cfg(feature = "p256")]
            ("Threshold-ECDH-P256", TcSchemeKind::Kem),
            #[cfg(feature = "p256")]
            ("Threshold-ECDH-P256-DEALER", TcSchemeKind::Dkg),
            #[cfg(feature = "p384")]
            ("Threshold-ECDH-P384", TcSchemeKind::Kem),
            #[cfg(feature = "p384")]
            ("Threshold-ECDH-P384-DEALER", TcSchemeKind::Dkg),
            #[cfg(feature = "bp512")]
            ("Threshold-ECDH-BP512", TcSchemeKind::Kem),
            #[cfg(feature = "bp512")]
            ("Threshold-ECDH-BP512-DEALER", TcSchemeKind::Dkg),
            #[cfg(feature = "p521")]
            ("Threshold-ECDH-P521", TcSchemeKind::Kem),
            #[cfg(feature = "p521")]
            ("Threshold-ECDH-P521-DEALER", TcSchemeKind::Dkg),
        ] {
            let scheme = find(name).unwrap_or_else(|| panic!("{name} must be registered"));
            assert_eq!(scheme.name(), name);
            assert_eq!(scheme.kind(), kind);
        }
    }
}
