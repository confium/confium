//! Registry registration for the threshold SLH-DSA research schemes.
//!
//! Twenty-four schemes are registered at link time — one signing scheme
//! and one dealer ceremony per covered FIPS 205 parameter set:
//!
//! | Name | Kind | Produces |
//! |------|------|----------|
//! | `Threshold-SLH-DSA-SHAKE-128s` | `Signature` | standard SLH-DSA-SHAKE-128s signature (7856 B) |
//! | `Threshold-SLH-DSA-SHAKE-128s-DEALER` | `Dkg` | per-party share + verification key |
//! | `Threshold-SLH-DSA-SHAKE-128f` | `Signature` | standard SLH-DSA-SHAKE-128f signature (17088 B) |
//! | `Threshold-SLH-DSA-SHAKE-128f-DEALER` | `Dkg` | per-party share + verification key |
//! | ... | | |
//!
//! The naming rule covers all twelve sets:
//! `Threshold-SLH-DSA-<FAMILY>-<level><variant>` (and the `-DEALER`
//! form), with `FAMILY` ∈ {`SHAKE`, `SHA2`}, level ∈ {128, 192, 256},
//! variant ∈ {`s`, `f`} — e.g. `Threshold-SLH-DSA-SHA2-256s` and
//! `Threshold-SLH-DSA-SHAKE-192f-DEALER`.
//!
//! All are **research** schemes: registration is additive
//! (link-time `inventory`), but binaries that link this crate inherit
//! the schemes. The crate documentation carries no production claims —
//! see [`crate::SECURITY`] for the control-vs-computation caveat and
//! the one-time-leak analysis.

use crate::dkg::DealerSession;
use crate::error::Error;
use crate::session::SigningSession;

macro_rules! register_pair {
    ($sign:ident, $dealer:ident, $sign_name:literal, $dealer_name:literal) => {
        #[doc = concat!("Threshold signing scheme registered as `", $sign_name, "`.")]
        pub struct $sign;

        impl confium_tc::registry::TcScheme for $sign {
            fn name(&self) -> &'static str {
                $sign_name
            }
            fn kind(&self) -> confium_tc::registry::TcSchemeKind {
                confium_tc::registry::TcSchemeKind::Signature
            }
            fn create_session(
                &self,
                params: &confium_tc::SessionParams,
            ) -> confium_tc::Result<Box<dyn confium_tc::registry::SessionImpl>> {
                SigningSession::new(params)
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

        confium_tc::register_tc_scheme!($sign);
        confium_tc::register_tc_scheme!($dealer);
    };
}

register_pair!(
    ThresholdSlhDsaShake128s,
    ThresholdSlhDsaShake128sDealer,
    "Threshold-SLH-DSA-SHAKE-128s",
    "Threshold-SLH-DSA-SHAKE-128s-DEALER"
);
register_pair!(
    ThresholdSlhDsaShake128f,
    ThresholdSlhDsaShake128fDealer,
    "Threshold-SLH-DSA-SHAKE-128f",
    "Threshold-SLH-DSA-SHAKE-128f-DEALER"
);
register_pair!(
    ThresholdSlhDsaShake192s,
    ThresholdSlhDsaShake192sDealer,
    "Threshold-SLH-DSA-SHAKE-192s",
    "Threshold-SLH-DSA-SHAKE-192s-DEALER"
);
register_pair!(
    ThresholdSlhDsaShake192f,
    ThresholdSlhDsaShake192fDealer,
    "Threshold-SLH-DSA-SHAKE-192f",
    "Threshold-SLH-DSA-SHAKE-192f-DEALER"
);
register_pair!(
    ThresholdSlhDsaShake256s,
    ThresholdSlhDsaShake256sDealer,
    "Threshold-SLH-DSA-SHAKE-256s",
    "Threshold-SLH-DSA-SHAKE-256s-DEALER"
);
register_pair!(
    ThresholdSlhDsaShake256f,
    ThresholdSlhDsaShake256fDealer,
    "Threshold-SLH-DSA-SHAKE-256f",
    "Threshold-SLH-DSA-SHAKE-256f-DEALER"
);
register_pair!(
    ThresholdSlhDsaSha2_128s,
    ThresholdSlhDsaSha2_128sDealer,
    "Threshold-SLH-DSA-SHA2-128s",
    "Threshold-SLH-DSA-SHA2-128s-DEALER"
);
register_pair!(
    ThresholdSlhDsaSha2_128f,
    ThresholdSlhDsaSha2_128fDealer,
    "Threshold-SLH-DSA-SHA2-128f",
    "Threshold-SLH-DSA-SHA2-128f-DEALER"
);
register_pair!(
    ThresholdSlhDsaSha2_192s,
    ThresholdSlhDsaSha2_192sDealer,
    "Threshold-SLH-DSA-SHA2-192s",
    "Threshold-SLH-DSA-SHA2-192s-DEALER"
);
register_pair!(
    ThresholdSlhDsaSha2_192f,
    ThresholdSlhDsaSha2_192fDealer,
    "Threshold-SLH-DSA-SHA2-192f",
    "Threshold-SLH-DSA-SHA2-192f-DEALER"
);
register_pair!(
    ThresholdSlhDsaSha2_256s,
    ThresholdSlhDsaSha2_256sDealer,
    "Threshold-SLH-DSA-SHA2-256s",
    "Threshold-SLH-DSA-SHA2-256s-DEALER"
);
register_pair!(
    ThresholdSlhDsaSha2_256f,
    ThresholdSlhDsaSha2_256fDealer,
    "Threshold-SLH-DSA-SHA2-256f",
    "Threshold-SLH-DSA-SHA2-256f-DEALER"
);

#[cfg(test)]
mod tests {
    use confium_tc::registry::{TcSchemeKind, find};

    #[test]
    fn all_schemes_registered_with_expected_kinds() {
        for set in crate::params::ParameterSet::ALL {
            let name = set.scheme_name();
            let scheme = find(name).unwrap_or_else(|| panic!("{name} must be registered"));
            assert_eq!(scheme.name(), name);
            assert_eq!(scheme.kind(), TcSchemeKind::Signature);

            let dealer_name = set.dealer_scheme_name();
            let dealer =
                find(dealer_name).unwrap_or_else(|| panic!("{dealer_name} must be registered"));
            assert_eq!(dealer.name(), dealer_name);
            assert_eq!(dealer.kind(), TcSchemeKind::Dkg);
        }
    }
}
