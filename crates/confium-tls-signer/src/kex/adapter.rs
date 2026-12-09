//! The rustls adapters: one [`rustls::crypto::SupportedKxGroup`] per
//! draft hybrid group, plus the
//! [`supported_kx_groups()`](supported_kx_groups) list for
//! [`rustls::crypto::CryptoProvider::kx_groups`].
//!
//! The server path overrides
//! [`SupportedKxGroup::start_and_complete`](rustls::crypto::SupportedKxGroup::start_and_complete)
//! (a KEM encapsulation has a data dependency on the peer share, so
//! the trait's default start-then-complete expansion does not apply);
//! the client path uses `start()` + [`ActiveKeyExchange::complete`].
//! Peer-share failures surface as
//! [`rustls::error::PeerMisbehaved::InvalidKeyShare`], mirroring the
//! built-in providers.

use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

use crate::kex::flow::{ClientKeyExchange, server_encapsulate};
use crate::kex::{HybridGroup, KexError};

/// Map a KEX failure to the rustls handshake error: framing and
/// component rejections are the peer's fault; randomness failures and
/// internal combiner rejections are not.
fn tls_error(err: &KexError) -> Error {
    match err {
        KexError::InvalidShareLength { .. } => PeerMisbehaved::InvalidKeyShare.into(),
        KexError::Hybrid(confium_hybrid_kem::Error::InvalidEncapsulationKeyLength { .. })
        | KexError::Hybrid(confium_hybrid_kem::Error::InvalidCiphertextLength { .. })
        | KexError::Hybrid(confium_hybrid_kem::Error::InvalidGroupElement) => {
            PeerMisbehaved::InvalidKeyShare.into()
        }
        KexError::Hybrid(confium_hybrid_kem::Error::Randomness(_)) => Error::FailedToGetRandomBytes,
        KexError::Hybrid(_) => Error::General(err.to_string()),
    }
}

/// The rustls key exchange group for one draft hybrid group.
///
/// Instances live in the group statics ([`X25519_ML_KEM_768`],
/// [`SECP256R1_ML_KEM_768`], [`SECP384R1_ML_KEM_1024`]); the type is
/// public so downstream code can name the adapter in configuration.
#[derive(Debug)]
pub struct SupportedHybridGroup(HybridGroup);

impl SupportedKxGroup for SupportedHybridGroup {
    /// Start the client-side exchange: generate the hybrid key pair
    /// and publish the framed client share.
    ///
    /// # Errors
    ///
    /// [`Error::FailedToGetRandomBytes`] when the randomness source
    /// fails; [`Error::General`] for a degenerate seed's derivation
    /// failure.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let kx = ClientKeyExchange::new(self.0).map_err(|e| tls_error(&e))?;
        Ok(Box::new(ActiveHybridExchange { kx }))
    }

    /// Complete the server-side exchange against the client share in
    /// one operation (encapsulation depends on the peer share).
    ///
    /// # Errors
    ///
    /// [`Error::PeerMisbehaved`] with [`PeerMisbehaved::InvalidKeyShare`]
    /// for a share the framing or the combiner rejects,
    /// [`Error::FailedToGetRandomBytes`] when the randomness source
    /// fails.
    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let out = server_encapsulate(self.0, peer_pub_key).map_err(|e| tls_error(&e))?;
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: out.share,
            secret: SharedSecret::from(out.shared_secret.as_slice()),
        })
    }

    /// The IANA named group ([`NamedGroup::Unknown`] where rustls's
    /// enum predates the registration).
    fn name(&self) -> NamedGroup {
        self.0.named_group()
    }

    /// TLS 1.3 only: the hybrid groups have no TLS 1.2 meaning and
    /// must never be selected for a TLS 1.2 ECDHE exchange.
    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// The in-progress client exchange for the rustls flow.
#[derive(Debug)]
struct ActiveHybridExchange {
    kx: ClientKeyExchange,
}

impl ActiveKeyExchange for ActiveHybridExchange {
    /// Complete the client-side exchange against the server share.
    ///
    /// # Errors
    ///
    /// [`Error::PeerMisbehaved`] with [`PeerMisbehaved::InvalidKeyShare`]
    /// for a share the framing or the combiner rejects.
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let ss = self.kx.complete(peer_pub_key).map_err(|e| tls_error(&e))?;
        Ok(SharedSecret::from(ss.as_slice()))
    }

    /// The framed client share.
    fn pub_key(&self) -> &[u8] {
        self.kx.pub_key()
    }

    /// The IANA named group.
    fn group(&self) -> NamedGroup {
        self.kx.group().named_group()
    }
}

/// X25519MLKEM768 (`0x11EC`) — the draft group deployed at scale.
pub static X25519_ML_KEM_768: SupportedHybridGroup =
    SupportedHybridGroup(HybridGroup::X25519MlKem768);

/// SecP256r1MLKEM768 (`0x11EB`).
pub static SECP256R1_ML_KEM_768: SupportedHybridGroup =
    SupportedHybridGroup(HybridGroup::SecP256r1MlKem768);

/// SecP384r1MLKEM1024 (`0x11ED`).
pub static SECP384R1_ML_KEM_1024: SupportedHybridGroup =
    SupportedHybridGroup(HybridGroup::SecP384r1MlKem1024);

/// All implemented groups as rustls key exchange entries, in draft
/// preference order — the value for
/// [`rustls::crypto::CryptoProvider::kx_groups`].
pub fn supported_kx_groups() -> &'static [&'static dyn SupportedKxGroup] {
    static GROUPS: [&'static dyn SupportedKxGroup; 3] = [
        &X25519_ML_KEM_768,
        &SECP256R1_ML_KEM_768,
        &SECP384R1_ML_KEM_1024,
    ];
    &GROUPS
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Peer-caused KEX failures map to `InvalidKeyShare`, randomness
    /// failures to `FailedToGetRandomBytes`, internal combiner
    /// failures to `General`.
    #[test]
    fn kex_errors_map_to_the_right_rustls_errors() {
        let framing = KexError::InvalidShareLength {
            group: HybridGroup::X25519MlKem768,
            side: crate::kex::ShareSide::Server,
            expected: 1120,
            found: 1119,
        };
        assert!(matches!(
            tls_error(&framing),
            Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
        ));

        let rejected_ek =
            KexError::Hybrid(confium_hybrid_kem::Error::InvalidEncapsulationKeyLength {
                expected: 1216,
                found: 1120,
            });
        assert!(matches!(
            tls_error(&rejected_ek),
            Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
        ));

        let rejected_element = KexError::Hybrid(confium_hybrid_kem::Error::InvalidGroupElement);
        assert!(matches!(
            tls_error(&rejected_element),
            Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
        ));

        let randomness = KexError::Hybrid(confium_hybrid_kem::Error::Randomness(
            "entropy unavailable".into(),
        ));
        assert!(matches!(
            tls_error(&randomness),
            Error::FailedToGetRandomBytes
        ));

        let internal = KexError::Hybrid(confium_hybrid_kem::Error::InvalidSeedLength {
            expected: 32,
            found: 16,
        });
        assert!(matches!(tls_error(&internal), Error::General(_)));
    }
}
