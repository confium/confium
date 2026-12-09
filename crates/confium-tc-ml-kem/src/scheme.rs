//! Registry registration for the threshold ML-KEM schemes.
//!
//! Six schemes are registered at link time — one decapsulation scheme
//! and one dealer ceremony per FIPS 203 parameter set:
//!
//! | Name | Kind | Produces |
//! |------|------|----------|
//! | `Threshold-ML-KEM-512` | `Kem` | 32-byte shared secret |
//! | `Threshold-ML-KEM-512-DEALER` | `Dkg` | per-party share + encapsulation key |
//! | `Threshold-ML-KEM-768` | `Kem` | 32-byte shared secret |
//! | `Threshold-ML-KEM-768-DEALER` | `Dkg` | per-party share + encapsulation key |
//! | `Threshold-ML-KEM-1024` | `Kem` | 32-byte shared secret |
//! | `Threshold-ML-KEM-1024-DEALER` | `Dkg` | per-party share + encapsulation key |
//!
//! All six are **research** schemes: registration is additive
//! (link-time `inventory`), but binaries that link this crate inherit
//! the schemes. The crate documentation carries no production claims —
//! see [`crate::SECURITY`] for the control-vs-computation caveat.

use crate::dkg::DealerSession;
use crate::error::Error;
use crate::session::DecapSession;

macro_rules! register_pair {
    ($decap:ident, $dealer:ident, $decap_name:literal, $dealer_name:literal) => {
        #[doc = concat!("Threshold decapsulation scheme registered as `", $decap_name, "`.")]
        pub struct $decap;

        impl confium_tc::registry::TcScheme for $decap {
            fn name(&self) -> &'static str {
                $decap_name
            }
            fn kind(&self) -> confium_tc::registry::TcSchemeKind {
                confium_tc::registry::TcSchemeKind::Kem
            }
            fn create_session(
                &self,
                params: &confium_tc::SessionParams,
            ) -> confium_tc::Result<Box<dyn confium_tc::registry::SessionImpl>> {
                DecapSession::new(params)
                    .map(|s| s as Box<dyn confium_tc::registry::SessionImpl>)
                    .map_err(Error::framework)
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
                DealerSession::new(params)
                    .map(|s| s as Box<dyn confium_tc::registry::SessionImpl>)
                    .map_err(Error::framework)
            }
        }

        confium_tc::register_tc_scheme!($decap);
        confium_tc::register_tc_scheme!($dealer);
    };
}

register_pair!(
    ThresholdMlKem512,
    ThresholdMlKem512Dealer,
    "Threshold-ML-KEM-512",
    "Threshold-ML-KEM-512-DEALER"
);
register_pair!(
    ThresholdMlKem768,
    ThresholdMlKem768Dealer,
    "Threshold-ML-KEM-768",
    "Threshold-ML-KEM-768-DEALER"
);
register_pair!(
    ThresholdMlKem1024,
    ThresholdMlKem1024Dealer,
    "Threshold-ML-KEM-1024",
    "Threshold-ML-KEM-1024-DEALER"
);

#[cfg(test)]
mod tests {
    use confium_tc::registry::{TcSchemeKind, find};

    #[test]
    fn all_schemes_registered_with_expected_kinds() {
        for (name, kind) in [
            ("Threshold-ML-KEM-512", TcSchemeKind::Kem),
            ("Threshold-ML-KEM-512-DEALER", TcSchemeKind::Dkg),
            ("Threshold-ML-KEM-768", TcSchemeKind::Kem),
            ("Threshold-ML-KEM-768-DEALER", TcSchemeKind::Dkg),
            ("Threshold-ML-KEM-1024", TcSchemeKind::Kem),
            ("Threshold-ML-KEM-1024-DEALER", TcSchemeKind::Dkg),
        ] {
            let scheme = find(name).unwrap_or_else(|| panic!("{name} must be registered"));
            assert_eq!(scheme.name(), name);
            assert_eq!(scheme.kind(), kind);
        }
    }
}
