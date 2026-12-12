//! Registry registration for the threshold ML-DSA schemes.
//!
//! Six schemes are registered at link time — one signature scheme and
//! one dealer ceremony per FIPS 204 parameter set:
//!
//! | Name | Kind | Produces |
//! |------|------|----------|
//! | `Threshold-ML-DSA-44` | `Signature` | standard ML-DSA-44 signature |
//! | `Threshold-ML-DSA-44-DEALER` | `Dkg` | per-party share + public key |
//! | `Threshold-ML-DSA-65` | `Signature` | standard ML-DSA-65 signature |
//! | `Threshold-ML-DSA-65-DEALER` | `Dkg` | per-party share + public key |
//! | `Threshold-ML-DSA-87` | `Signature` | standard ML-DSA-87 signature |
//! | `Threshold-ML-DSA-87-DEALER` | `Dkg` | per-party share + public key |
//!
//! All six are **research** schemes: registration is additive (link-time
//! `inventory`), but binaries that link this crate inherit the schemes.
//! The product facades (`confium-threshold`) keep this crate behind a
//! non-default feature, and the crate documentation carries no
//! production claims.

use ml_dsa::{MlDsa44, MlDsa65, MlDsa87};

use crate::dealer::parse_share;
use crate::dkg::DealerSession;
use crate::error::{Error, Result};
use crate::sign::SignSession;

/// Static metadata for a parameterised scheme family.
///
/// Implemented for the three FIPS 204 parameter types so generic
/// helpers (e.g. [`crate::inprocess::threshold_sign`]) can resolve the
/// registered scheme names.
pub trait SchemeSet: ml_dsa::MlDsaParams {
    /// Human-readable FIPS 204 name.
    const NAME: &'static str;
    /// Canonical signing scheme name.
    const SIGN_SCHEME: &'static str;
    /// Canonical dealer-ceremony scheme name.
    const DEALER_SCHEME: &'static str;
}

impl SchemeSet for MlDsa44 {
    const NAME: &'static str = "ML-DSA-44";
    const SIGN_SCHEME: &'static str = "Threshold-ML-DSA-44";
    const DEALER_SCHEME: &'static str = "Threshold-ML-DSA-44-DEALER";
}

impl SchemeSet for MlDsa65 {
    const NAME: &'static str = "ML-DSA-65";
    const SIGN_SCHEME: &'static str = "Threshold-ML-DSA-65";
    const DEALER_SCHEME: &'static str = "Threshold-ML-DSA-65-DEALER";
}

impl SchemeSet for MlDsa87 {
    const NAME: &'static str = "ML-DSA-87";
    const SIGN_SCHEME: &'static str = "Threshold-ML-DSA-87";
    const DEALER_SCHEME: &'static str = "Threshold-ML-DSA-87-DEALER";
}

/// Extract and validate the local share from the session parameters.
fn take_share<P: ml_dsa::MlDsaParams>(
    params: &confium_tc::SessionParams,
) -> Result<crate::dealer::PartyShare> {
    let share = params.local_share.as_ref().ok_or(Error::MalformedShare(
        "signing session requires a local share",
    ))?;
    parse_share::<P>(share.bytes())
}

macro_rules! register_pair {
    ($sig:ident, $dkg:ident, $set:ty, $sig_name:literal, $dkg_name:literal) => {
        #[doc = concat!("Threshold signing scheme registered as `", $sig_name, "`.")]
        pub struct $sig;

        impl confium_tc::registry::TcScheme for $sig {
            fn name(&self) -> &'static str {
                <$set as SchemeSet>::SIGN_SCHEME
            }
            fn kind(&self) -> confium_tc::registry::TcSchemeKind {
                confium_tc::registry::TcSchemeKind::Signature
            }
            fn create_session(
                &self,
                params: &confium_tc::SessionParams,
            ) -> confium_tc::Result<Box<dyn confium_tc::registry::SessionImpl>> {
                let share = take_share::<$set>(params).map_err(Error::framework)?;
                // The in-process driver builds one session per supplied
                // share, so the session roster size IS the participating
                // subset |S| that the mask bound must divide by.
                let session_parties = params.parties.len();
                SignSession::<$set>::new(params, share, session_parties)
                    .map(|s| s as Box<dyn confium_tc::registry::SessionImpl>)
                    .map_err(Error::framework)
            }
        }

        #[doc = concat!("Dealer ceremony registered as `", $dkg_name, "`.")]
        pub struct $dkg;

        impl confium_tc::registry::TcScheme for $dkg {
            fn name(&self) -> &'static str {
                <$set as SchemeSet>::DEALER_SCHEME
            }
            fn kind(&self) -> confium_tc::registry::TcSchemeKind {
                confium_tc::registry::TcSchemeKind::Dkg
            }
            fn create_session(
                &self,
                params: &confium_tc::SessionParams,
            ) -> confium_tc::Result<Box<dyn confium_tc::registry::SessionImpl>> {
                DealerSession::<$set>::new(params)
                    .map(|s| s as Box<dyn confium_tc::registry::SessionImpl>)
                    .map_err(Error::framework)
            }
        }

        confium_tc::register_tc_scheme!($sig);
        confium_tc::register_tc_scheme!($dkg);
    };
}

register_pair!(
    ThresholdMlDsa44,
    ThresholdMlDsa44Dealer,
    MlDsa44,
    "Threshold-ML-DSA-44",
    "Threshold-ML-DSA-44-DEALER"
);
register_pair!(
    ThresholdMlDsa65,
    ThresholdMlDsa65Dealer,
    MlDsa65,
    "Threshold-ML-DSA-65",
    "Threshold-ML-DSA-65-DEALER"
);
register_pair!(
    ThresholdMlDsa87,
    ThresholdMlDsa87Dealer,
    MlDsa87,
    "Threshold-ML-DSA-87",
    "Threshold-ML-DSA-87-DEALER"
);

#[cfg(test)]
mod tests {
    use confium_tc::registry::{TcSchemeKind, find};

    #[test]
    fn all_schemes_registered_with_expected_kinds() {
        for (name, kind) in [
            ("Threshold-ML-DSA-44", TcSchemeKind::Signature),
            ("Threshold-ML-DSA-44-DEALER", TcSchemeKind::Dkg),
            ("Threshold-ML-DSA-65", TcSchemeKind::Signature),
            ("Threshold-ML-DSA-65-DEALER", TcSchemeKind::Dkg),
            ("Threshold-ML-DSA-87", TcSchemeKind::Signature),
            ("Threshold-ML-DSA-87-DEALER", TcSchemeKind::Dkg),
        ] {
            let scheme = find(name).unwrap_or_else(|| panic!("{name} must be registered"));
            assert_eq!(scheme.name(), name);
            assert_eq!(scheme.kind(), kind);
        }
    }
}
