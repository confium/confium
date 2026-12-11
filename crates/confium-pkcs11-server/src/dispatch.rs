//! Dispatch layer — routes PKCS#11 calls to threshold protocol.

use crate::mechanism::{
    KemMechanism, KeyScheme, MechanismError, MechanismKind, MlKemParameterSet,
    decapsulate_wire_request, wire_request,
};
use crate::slot::{SlotId, SlotInfo};
use crate::token::TokenInfo;
use std::collections::HashMap;

/// Errors during PKCS#11 dispatch.
#[derive(Debug, thiserror::Error)]
pub enum Pkcs11Error {
    /// Slot not present.
    #[error("slot {0:?} not present")]
    SlotNotPresent(SlotId),
    /// Threshold signing failed.
    #[error("threshold signing failed: {0}")]
    SignFailed(String),
    /// Threshold decryption failed.
    #[error("threshold decryption failed: {0}")]
    DecryptFailed(String),
    /// Function not supported.
    #[error("function {0} not supported")]
    UnsupportedFunction(String),
    /// PIN incorrect.
    #[error("PIN incorrect")]
    BadPin,
    /// Mechanism layer rejected the call (unknown or unsupported
    /// mechanism, digest length, scheme mismatch).
    #[error(transparent)]
    Mechanism(#[from] MechanismError),
}

/// Signer trait — caller provides the actual coordinator dispatch.
pub trait QuorumDispatcher: Send + Sync {
    /// Sign `data` using the threshold quorum at `slot`. Returns signature bytes.
    fn sign(&self, slot: SlotId, data: &[u8]) -> Result<Vec<u8>, String>;

    /// Decrypt `ciphertext` using the threshold quorum at `slot`. Returns plaintext.
    fn decrypt(&self, slot: SlotId, ciphertext: &[u8]) -> Result<Vec<u8>, String>;

    /// Trigger a DKG for a new threshold keypair.
    fn generate_keypair(&self, slot: SlotId) -> Result<Vec<u8>, String>;
}

/// The PKCS#11 dispatch service.
pub struct Pkcs11Server {
    slots: HashMap<SlotId, SlotInfo>,
    tokens: HashMap<SlotId, TokenInfo>,
    dispatcher: Box<dyn QuorumDispatcher>,
}

impl Pkcs11Server {
    /// Construct a new server backed by `dispatcher`.
    pub fn new(dispatcher: Box<dyn QuorumDispatcher>) -> Self {
        Self {
            slots: HashMap::new(),
            tokens: HashMap::new(),
            dispatcher,
        }
    }

    /// Register a slot for a Confium quorum.
    pub fn register_quorum(&mut self, slot: SlotId, slot_info: SlotInfo, token_info: TokenInfo) {
        self.slots.insert(slot.clone(), slot_info);
        self.tokens.insert(slot, token_info);
    }

    /// `C_Sign` — sign data via threshold protocol.
    pub fn c_sign(&self, slot: SlotId, data: &[u8]) -> Result<Vec<u8>, Pkcs11Error> {
        if !self.slots.contains_key(&slot) {
            return Err(Pkcs11Error::SlotNotPresent(slot));
        }
        self.dispatcher
            .sign(slot.clone(), data)
            .map_err(Pkcs11Error::SignFailed)
    }

    /// `C_Sign` under an explicit PKCS#11 mechanism: validate the
    /// mechanism against the slot's signing scheme, map it and `digest`
    /// to the scheme's signing request ([`wire_request`]) and dispatch
    /// the request to the quorum.
    ///
    /// The wire contract mirrors [`crate::mechanism`]: RSA mechanisms
    /// send the `confium_tc_rsa::SignRequest` encoding; CMP20 and
    /// `CKM_ML_DSA` mechanisms send the bytes passed through (for
    /// ML-DSA, the raw message M). The signature bytes verify with the
    /// standard verifier named by the mechanism over the submitted
    /// bytes.
    ///
    /// # Errors
    ///
    /// [`Pkcs11Error::SlotNotPresent`] for an unregistered slot,
    /// [`Pkcs11Error::UnsupportedFunction`] when the token's signing
    /// algorithm is not a known scheme, [`Pkcs11Error::Mechanism`] for
    /// mechanism-layer rejections, [`Pkcs11Error::SignFailed`] when the
    /// quorum ceremony fails.
    pub fn c_sign_mechanism(
        &self,
        slot: SlotId,
        mechanism: MechanismKind,
        digest: &[u8],
    ) -> Result<Vec<u8>, Pkcs11Error> {
        if !self.slots.contains_key(&slot) {
            return Err(Pkcs11Error::SlotNotPresent(slot));
        }
        let token = self
            .tokens
            .get(&slot)
            .ok_or_else(|| Pkcs11Error::SlotNotPresent(slot.clone()))?;
        let scheme = KeyScheme::from_name(&token.signing_algorithm).ok_or_else(|| {
            Pkcs11Error::UnsupportedFunction(format!(
                "token signing algorithm {:?} is not a threshold signing scheme",
                token.signing_algorithm
            ))
        })?;
        // Unsupported-ness is a property of the mechanism alone, so it
        // is reported before any mechanism-vs-key comparison.
        if let Some(reason) = mechanism.unsupported_reason() {
            return Err(Pkcs11Error::Mechanism(
                MechanismError::UnsupportedMechanism {
                    kind: mechanism,
                    reason,
                },
            ));
        }
        if !mechanism.is_compatible_with(scheme) {
            return Err(Pkcs11Error::Mechanism(MechanismError::SchemeMismatch {
                kind: mechanism,
                scheme: scheme.sign_name().to_string(),
            }));
        }
        let wire = wire_request(mechanism, digest)?;
        self.dispatcher
            .sign(slot, &wire)
            .map_err(Pkcs11Error::SignFailed)
    }

    /// `C_DecapsulateKey` under an explicit PKCS#11 KEM mechanism:
    /// validate the mechanism against the slot's threshold KEM scheme,
    /// map it and `ciphertext` to the scheme's decapsulation request
    /// ([`decapsulate_wire_request`]) and dispatch the request to the
    /// quorum. The threshold holders recover the 32-byte FIPS 203 shared
    /// secret; encapsulation is single-holder by nature and never routes
    /// through the quorum.
    ///
    /// # Errors
    ///
    /// [`Pkcs11Error::SlotNotPresent`] for an unregistered slot,
    /// [`Pkcs11Error::UnsupportedFunction`] when the token's algorithm is
    /// not a threshold ML-KEM scheme, [`Pkcs11Error::Mechanism`] for
    /// mechanism-layer rejections (unsupported mechanism, wrong
    /// ciphertext size), [`Pkcs11Error::DecryptFailed`] when the quorum
    /// ceremony fails.
    pub fn c_decapsulate_mechanism(
        &self,
        slot: SlotId,
        mechanism: KemMechanism,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Pkcs11Error> {
        if !self.slots.contains_key(&slot) {
            return Err(Pkcs11Error::SlotNotPresent(slot));
        }
        let token = self
            .tokens
            .get(&slot)
            .ok_or_else(|| Pkcs11Error::SlotNotPresent(slot.clone()))?;
        let set =
            MlKemParameterSet::from_scheme_name(&token.signing_algorithm).ok_or_else(|| {
                Pkcs11Error::UnsupportedFunction(format!(
                    "token signing algorithm {:?} is not a threshold ML-KEM scheme",
                    token.signing_algorithm
                ))
            })?;
        // Unsupported-ness is a property of the mechanism alone, so it
        // is reported before any length validation.
        if let Some(reason) = mechanism.unsupported_reason() {
            return Err(Pkcs11Error::Mechanism(
                MechanismError::UnsupportedKemMechanism {
                    kind: mechanism,
                    reason,
                },
            ));
        }
        let wire = decapsulate_wire_request(mechanism, set, ciphertext)?;
        self.dispatcher
            .decrypt(slot, &wire)
            .map_err(Pkcs11Error::DecryptFailed)
    }

    /// `C_Decrypt` — decrypt via threshold protocol.
    pub fn c_decrypt(&self, slot: SlotId, ciphertext: &[u8]) -> Result<Vec<u8>, Pkcs11Error> {
        if !self.slots.contains_key(&slot) {
            return Err(Pkcs11Error::SlotNotPresent(slot));
        }
        self.dispatcher
            .decrypt(slot.clone(), ciphertext)
            .map_err(Pkcs11Error::DecryptFailed)
    }

    /// `C_GenerateKeyPair` — trigger DKG.
    pub fn c_generate_keypair(&self, slot: SlotId) -> Result<Vec<u8>, Pkcs11Error> {
        if !self.slots.contains_key(&slot) {
            return Err(Pkcs11Error::SlotNotPresent(slot));
        }
        self.dispatcher
            .generate_keypair(slot)
            .map_err(Pkcs11Error::SignFailed)
    }

    /// Get slot info.
    pub fn slot_info(&self, slot: &SlotId) -> Option<&SlotInfo> {
        self.slots.get(slot)
    }

    /// Get token info.
    pub fn token_info(&self, slot: &SlotId) -> Option<&TokenInfo> {
        self.tokens.get(slot)
    }

    /// Number of registered slots.
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockDispatcher;
    impl QuorumDispatcher for MockDispatcher {
        fn sign(&self, _slot: SlotId, data: &[u8]) -> Result<Vec<u8>, String> {
            Ok(data.iter().map(|b| !b).collect())
        }
        fn decrypt(&self, _slot: SlotId, ct: &[u8]) -> Result<Vec<u8>, String> {
            Ok(ct.to_vec())
        }
        fn generate_keypair(&self, _slot: SlotId) -> Result<Vec<u8>, String> {
            Ok(vec![0u8; 32])
        }
    }

    #[test]
    fn full_pkcs11_lifecycle() {
        let mut server = Pkcs11Server::new(Box::new(MockDispatcher));
        let slot = SlotId(1);
        server.register_quorum(
            slot,
            SlotInfo::for_quorum("test-quorum"),
            TokenInfo::for_quorum(
                SlotId(1),
                "test-quorum",
                2,
                3,
                "FROST-P256",
                "coordinator.example.com:443",
            ),
        );
        assert_eq!(server.slot_count(), 1);

        let sig = server.c_sign(SlotId(1), b"hello").unwrap();
        // !b'h' = 0x97, !b'e' = 0x9a, !b'l' = 0x93, !b'l' = 0x93, !b'o' = 0x90
        assert_eq!(sig, vec![0x97, 0x9a, 0x93, 0x93, 0x90]);

        let pt = server.c_decrypt(SlotId(1), b"cipher").unwrap();
        assert_eq!(pt, b"cipher");

        let pk = server.c_generate_keypair(SlotId(1)).unwrap();
        assert_eq!(pk.len(), 32);
    }

    #[test]
    fn unknown_slot_fails() {
        let server = Pkcs11Server::new(Box::new(MockDispatcher));
        let result = server.c_sign(SlotId(99), b"data");
        assert!(matches!(result, Err(Pkcs11Error::SlotNotPresent(_))));
    }

    /// Dispatcher that asserts the routed wire bytes are the
    /// `confium_tc_rsa::SignRequest` encoding for SHA-512 v1.5 with a
    /// 64-byte message, and returns a modulus-length signature.
    struct RsaWireCheckDispatcher;
    impl QuorumDispatcher for RsaWireCheckDispatcher {
        fn sign(&self, _slot: SlotId, data: &[u8]) -> Result<Vec<u8>, String> {
            let req = confium_tc_rsa::SignRequest::from_bytes(data).map_err(|e| e.to_string())?;
            assert_eq!(req.mode, confium_tc_rsa::PadMode::Pkcs1v15);
            assert_eq!(req.hash, confium_tc_rsa::Hash::Sha512);
            assert_eq!(req.salt.len(), 0);
            assert_eq!(req.message.len(), 64);
            Ok(vec![0xAB; 256])
        }
        fn decrypt(&self, _slot: SlotId, ct: &[u8]) -> Result<Vec<u8>, String> {
            Ok(ct.to_vec())
        }
        fn generate_keypair(&self, _slot: SlotId) -> Result<Vec<u8>, String> {
            Ok(vec![0u8; 32])
        }
    }

    #[test]
    fn c_sign_mechanism_routes_rsa_request() {
        let mut server = Pkcs11Server::new(Box::new(RsaWireCheckDispatcher));
        let slot = SlotId(1);
        server.register_quorum(
            slot.clone(),
            SlotInfo::for_quorum("rsa-quorum"),
            TokenInfo::for_quorum(
                slot,
                "rsa-quorum",
                2,
                3,
                confium_tc_rsa::RSA2048_SCHEME_NAME,
                "coordinator.example.com:443",
            ),
        );
        let digest = [0x11u8; 64];
        let sig = server
            .c_sign_mechanism(
                SlotId(1),
                MechanismKind::from_code(crate::CKM_SHA512_RSA_PKCS).expect("known"),
                &digest,
            )
            .expect("dispatched");
        assert_eq!(sig.len(), 256);
    }

    #[test]
    fn c_sign_mechanism_ecdsa_passes_digest_through() {
        struct PassthroughDispatcher;
        impl QuorumDispatcher for PassthroughDispatcher {
            fn sign(&self, _slot: SlotId, data: &[u8]) -> Result<Vec<u8>, String> {
                Ok(data.to_vec())
            }
            fn decrypt(&self, _slot: SlotId, ct: &[u8]) -> Result<Vec<u8>, String> {
                Ok(ct.to_vec())
            }
            fn generate_keypair(&self, _slot: SlotId) -> Result<Vec<u8>, String> {
                Ok(vec![0u8; 32])
            }
        }
        let mut server = Pkcs11Server::new(Box::new(PassthroughDispatcher));
        let slot = SlotId(2);
        server.register_quorum(
            slot.clone(),
            SlotInfo::for_quorum("ecdsa-quorum"),
            TokenInfo::for_quorum(
                slot,
                "ecdsa-quorum",
                2,
                3,
                confium_tc_cmp20::SIGN_SCHEME_NAME,
                "coordinator.example.com:443",
            ),
        );
        let digest = [0x22u8; 32];
        let sig = server
            .c_sign_mechanism(
                SlotId(2),
                MechanismKind::from_code(crate::CKM_ECDSA_SHA256).expect("known"),
                &digest,
            )
            .expect("dispatched");
        assert_eq!(sig, digest);
    }

    #[test]
    fn c_sign_mechanism_rejects_scheme_mismatch() {
        let mut server = Pkcs11Server::new(Box::new(MockDispatcher));
        let slot = SlotId(3);
        server.register_quorum(
            slot.clone(),
            SlotInfo::for_quorum("mixed"),
            TokenInfo::for_quorum(
                slot,
                "mixed",
                2,
                3,
                confium_tc_cmp20::P384_SIGN_SCHEME_NAME,
                "coordinator.example.com:443",
            ),
        );
        let err = server
            .c_sign_mechanism(SlotId(3), MechanismKind::Sha256RsaPkcs, &[0u8; 32])
            .expect_err("RSA mechanism on ECDSA token");
        assert!(matches!(
            err,
            Pkcs11Error::Mechanism(MechanismError::SchemeMismatch { .. })
        ));
        let err = server
            .c_sign_mechanism(SlotId(3), MechanismKind::EcdsaSha256, &[0u8; 32])
            .expect_err("SHA-256 mechanism on P-384 token");
        assert!(matches!(
            err,
            Pkcs11Error::Mechanism(MechanismError::SchemeMismatch { .. })
        ));
    }

    #[test]
    fn c_sign_mechanism_rejects_unknown_token_scheme() {
        let mut server = Pkcs11Server::new(Box::new(MockDispatcher));
        let slot = SlotId(4);
        server.register_quorum(
            slot.clone(),
            SlotInfo::for_quorum("other"),
            TokenInfo::for_quorum(
                slot,
                "other",
                2,
                3,
                "FROST-P256",
                "coordinator.example.com:443",
            ),
        );
        let err = server
            .c_sign_mechanism(SlotId(4), MechanismKind::Sha256RsaPkcs, &[0u8; 32])
            .expect_err("non-threshold-signing algorithm");
        assert!(matches!(err, Pkcs11Error::UnsupportedFunction(_)));
    }

    #[test]
    fn c_sign_mechanism_rejects_bad_digest_and_unknown_slot() {
        let mut server = Pkcs11Server::new(Box::new(MockDispatcher));
        let slot = SlotId(5);
        server.register_quorum(
            slot.clone(),
            SlotInfo::for_quorum("q"),
            TokenInfo::for_quorum(
                slot,
                "q",
                2,
                3,
                confium_tc_rsa::RSA3072_SCHEME_NAME,
                "coordinator.example.com:443",
            ),
        );
        let err = server
            .c_sign_mechanism(SlotId(5), MechanismKind::Sha512RsaPkcs, &[0u8; 63])
            .expect_err("digest length");
        assert!(matches!(
            err,
            Pkcs11Error::Mechanism(MechanismError::DigestLengthMismatch { .. })
        ));
        let err = server
            .c_sign_mechanism(SlotId(99), MechanismKind::Sha512RsaPkcs, &[0u8; 64])
            .expect_err("unknown slot");
        assert!(matches!(err, Pkcs11Error::SlotNotPresent(_)));
    }

    /// `C_Sign` with `CKM_ML_DSA` over a Threshold-ML-DSA-65 token:
    /// the raw message routes to the quorum untouched (FIPS 204 signs
    /// the message itself; PKCS#11 v3.2 §6.67.5).
    #[test]
    fn c_sign_mechanism_routes_ml_dsa_message_through() {
        struct EchoDispatcher;
        impl QuorumDispatcher for EchoDispatcher {
            fn sign(&self, _slot: SlotId, data: &[u8]) -> Result<Vec<u8>, String> {
                Ok(data.to_vec())
            }
            fn decrypt(&self, _slot: SlotId, ct: &[u8]) -> Result<Vec<u8>, String> {
                Ok(ct.to_vec())
            }
            fn generate_keypair(&self, _slot: SlotId) -> Result<Vec<u8>, String> {
                Ok(vec![0u8; 32])
            }
        }
        let mut server = Pkcs11Server::new(Box::new(EchoDispatcher));
        let slot = SlotId(6);
        server.register_quorum(
            slot.clone(),
            SlotInfo::for_quorum("mldsa"),
            TokenInfo::for_quorum(
                slot,
                "mldsa",
                2,
                3,
                crate::MlDsaParameterSet::MlDsa65.sign_scheme(),
                "coordinator.example.com:443",
            ),
        );
        let message = b"pkcs11 v3.2 ML-DSA message";
        let routed = server
            .c_sign_mechanism(SlotId(6), MechanismKind::MlDsa, message)
            .expect("dispatched");
        assert_eq!(routed, message);
        // An RSA mechanism on an ML-DSA token is a scheme mismatch.
        let err = server
            .c_sign_mechanism(SlotId(6), MechanismKind::Sha512RsaPkcs, &[0u8; 64])
            .expect_err("RSA mechanism on ML-DSA token");
        assert!(matches!(
            err,
            Pkcs11Error::Mechanism(MechanismError::SchemeMismatch { .. })
        ));
    }

    /// `C_Sign` with `CKM_SLH_DSA` over a Threshold-SLH-DSA-SHA2-128s
    /// token: the raw message routes to the quorum untouched (FIPS 205
    /// signs the message itself; PKCS#11 v3.2 §6.69.5), and non-SLH-DSA
    /// mechanisms mismatch the scheme.
    #[test]
    fn c_sign_mechanism_routes_slh_dsa_message_through() {
        struct EchoDispatcher;
        impl QuorumDispatcher for EchoDispatcher {
            fn sign(&self, _slot: SlotId, data: &[u8]) -> Result<Vec<u8>, String> {
                Ok(data.to_vec())
            }
            fn decrypt(&self, _slot: SlotId, ct: &[u8]) -> Result<Vec<u8>, String> {
                Ok(ct.to_vec())
            }
            fn generate_keypair(&self, _slot: SlotId) -> Result<Vec<u8>, String> {
                Ok(vec![0u8; 32])
            }
        }
        let mut server = Pkcs11Server::new(Box::new(EchoDispatcher));
        let slot = SlotId(8);
        server.register_quorum(
            slot.clone(),
            SlotInfo::for_quorum("slhdsa"),
            TokenInfo::for_quorum(
                slot,
                "slhdsa",
                2,
                3,
                "Threshold-SLH-DSA-SHA2-128s",
                "coordinator.example.com:443",
            ),
        );
        let message = b"pkcs11 v3.2 SLH-DSA message";
        let routed = server
            .c_sign_mechanism(SlotId(8), MechanismKind::SlhDsa, message)
            .expect("dispatched");
        assert_eq!(routed, message);
        let err = server
            .c_sign_mechanism(SlotId(8), MechanismKind::Sha512RsaPkcs, &[0u8; 64])
            .expect_err("RSA mechanism on SLH-DSA token");
        assert!(matches!(
            err,
            Pkcs11Error::Mechanism(MechanismError::SchemeMismatch { .. })
        ));
        let err = server
            .c_sign_mechanism(SlotId(8), MechanismKind::SlhDsaKeyPairGen, &[])
            .expect_err("key pair generation is not dispatchable");
        assert!(matches!(
            err,
            Pkcs11Error::Mechanism(MechanismError::UnsupportedMechanism { .. })
        ));
    }

    /// `C_DecapsulateKey` with `CKM_ML_KEM` over a Threshold-ML-KEM-768
    /// token: right-size ciphertexts route through, wrong sizes and the
    /// key-pair-generation mechanism are rejected with actionable
    /// errors, and non-KEM tokens never reach the quorum.
    #[test]
    fn c_decapsulate_mechanism_routes_ml_kem_ciphertext() {
        let mut server = Pkcs11Server::new(Box::new(MockDispatcher));
        let slot = SlotId(7);
        server.register_quorum(
            slot.clone(),
            SlotInfo::for_quorum("mlkem"),
            TokenInfo::for_quorum(
                slot,
                "mlkem",
                2,
                3,
                crate::MlKemParameterSet::MlKem768.scheme_name(),
                "coordinator.example.com:443",
            ),
        );
        let ciphertext = vec![0xA7u8; 1088];
        let routed = server
            .c_decapsulate_mechanism(SlotId(7), KemMechanism::MlKem, &ciphertext)
            .expect("dispatched");
        assert_eq!(routed, ciphertext);

        let err = server
            .c_decapsulate_mechanism(SlotId(7), KemMechanism::MlKem, &[0u8; 32])
            .expect_err("ciphertext length");
        assert!(matches!(
            err,
            Pkcs11Error::Mechanism(MechanismError::CiphertextLengthMismatch { .. })
        ));
        let err = server
            .c_decapsulate_mechanism(SlotId(7), KemMechanism::MlKemKeyPairGen, &ciphertext)
            .expect_err("key-pair-generation mechanism");
        assert!(matches!(
            err,
            Pkcs11Error::Mechanism(MechanismError::UnsupportedKemMechanism { .. })
        ));
        let err = server
            .c_decapsulate_mechanism(SlotId(99), KemMechanism::MlKem, &ciphertext)
            .expect_err("unknown slot");
        assert!(matches!(err, Pkcs11Error::SlotNotPresent(_)));
    }

    /// A signature-scheme token (CMP20) is not a threshold ML-KEM
    /// scheme: `C_DecapsulateKey` never reaches the quorum.
    #[test]
    fn c_decapsulate_mechanism_rejects_non_kem_token() {
        let mut server = Pkcs11Server::new(Box::new(MockDispatcher));
        let slot = SlotId(8);
        server.register_quorum(
            slot.clone(),
            SlotInfo::for_quorum("cmp20"),
            TokenInfo::for_quorum(
                slot,
                "cmp20",
                2,
                3,
                confium_tc_cmp20::SIGN_SCHEME_NAME,
                "coordinator.example.com:443",
            ),
        );
        let err = server
            .c_decapsulate_mechanism(SlotId(8), KemMechanism::MlKem, &[0u8; 1088])
            .expect_err("signature-scheme token");
        assert!(matches!(err, Pkcs11Error::UnsupportedFunction(_)));
    }
}
