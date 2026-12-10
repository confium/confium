//! The verification adapters: [`MlDsaVerifier`] wrapping the
//! `ml-dsa` crate's FIPS 204 verifying key over the standard wire
//! encodings, and the runtime-dispatched [`ErasedVerifier`].

use ml_dsa::{EncodedVerifyingKey, Signature, VerifyingKey};

use crate::sig::{MlDsa44, MlDsa65, MlDsa87, MlDsaScheme, SchemeSet, SigError};

/// The ML-DSA verifying key: wraps the `ml-dsa` crate's FIPS 204
/// verifier and validates the standard wire encodings a TLS-level
/// peer carries for the scheme (CertificateVerify signatures, RFC
/// 9881 certificate public keys).
///
/// Generic over the FIPS 204 parameter set ([`SchemeSet`]); for
/// runtime-negotiated sets use [`ErasedVerifier`].
pub struct MlDsaVerifier<P: SchemeSet> {
    /// The wrapped FIPS 204 verifier (crate-visible: the signing
    /// adapter in [`crate::sig::signer`] derives its verifier).
    pub(crate) inner: VerifyingKey<P>,
}

impl<P: SchemeSet> MlDsaVerifier<P> {
    /// Decode from the standard FIPS 204 §7.2 pkEncode wire bytes —
    /// the SPKI subjectPublicKey of an RFC 9881 ML-DSA certificate.
    ///
    /// # Errors
    ///
    /// [`SigError::InvalidVerifyingKeyLength`] for a wrong-size key.
    pub fn from_encoded(encoded: &[u8]) -> Result<Self, SigError> {
        let expected = P::SCHEME.verifying_key_len();
        if encoded.len() != expected {
            return Err(SigError::InvalidVerifyingKeyLength {
                scheme: P::SCHEME,
                expected,
                found: encoded.len(),
            });
        }
        let enc: EncodedVerifyingKey<P> = encoded.try_into().expect("key length checked");
        Ok(Self {
            inner: VerifyingKey::decode(&enc),
        })
    }

    /// The negotiated TLS signature scheme.
    pub const fn scheme(&self) -> MlDsaScheme {
        P::SCHEME
    }

    /// The standard FIPS 204 §7.2 pkEncode encoding — what
    /// [`MlDsaVerifier::from_encoded`] accepts.
    pub fn encoded_verifying_key(&self) -> Vec<u8> {
        self.inner.encode().as_slice().to_vec()
    }

    /// Verify a standard FIPS 204 signature: pure ML-DSA with the
    /// empty context string — the TLS-level context framing (RFC 8446
    /// §4.4.3) is part of `message` exactly as rustls supplies it.
    ///
    /// # Errors
    ///
    /// [`SigError::InvalidSignatureLength`] for a wrong-size
    /// signature (including any signature of a *different* ML-DSA
    /// set — the three lengths are pairwise distinct),
    /// [`SigError::MalformedSignature`] for a correctly sized
    /// signature that fails the FIPS 204 §7.2 decoding,
    /// [`SigError::VerificationFailed`] for a decoded but rejected
    /// signature.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SigError> {
        let expected = P::SCHEME.signature_len();
        if signature.len() != expected {
            return Err(SigError::InvalidSignatureLength {
                scheme: P::SCHEME,
                expected,
                found: signature.len(),
            });
        }
        let sig = Signature::<P>::try_from(signature)
            .map_err(|_| SigError::MalformedSignature { scheme: P::SCHEME })?;
        <VerifyingKey<P> as ml_dsa::Verifier<Signature<P>>>::verify(&self.inner, message, &sig)
            .map_err(|_| SigError::VerificationFailed { scheme: P::SCHEME })
    }
}

impl<P: SchemeSet> Clone for MlDsaVerifier<P> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<P: SchemeSet> core::fmt::Debug for MlDsaVerifier<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MlDsaVerifier")
            .field("scheme", &P::SCHEME)
            .finish_non_exhaustive()
    }
}

impl<P: SchemeSet> ml_dsa::Verifier<Signature<P>> for MlDsaVerifier<P> {
    fn verify(&self, msg: &[u8], signature: &Signature<P>) -> Result<(), ml_dsa::Error> {
        <VerifyingKey<P> as ml_dsa::Verifier<Signature<P>>>::verify(&self.inner, msg, signature)
    }
}

/// A runtime-negotiated ML-DSA verifying key: the three FIPS 204
/// parameter sets behind one verifying adapter.
#[derive(Debug, Clone)]
pub enum ErasedVerifier {
    /// ML-DSA-44 (`0x0904`).
    MlDsa44(MlDsaVerifier<MlDsa44>),
    /// ML-DSA-65 (`0x0905`).
    MlDsa65(MlDsaVerifier<MlDsa65>),
    /// ML-DSA-87 (`0x0906`).
    MlDsa87(MlDsaVerifier<MlDsa87>),
}

impl ErasedVerifier {
    /// Decode from the standard FIPS 204 §7.2 pkEncode encoding for
    /// `scheme`.
    ///
    /// # Errors
    ///
    /// [`SigError::InvalidVerifyingKeyLength`] for a wrong-size key.
    pub fn from_encoded(scheme: MlDsaScheme, encoded: &[u8]) -> Result<Self, SigError> {
        Ok(match scheme {
            MlDsaScheme::MlDsa44 => Self::MlDsa44(MlDsaVerifier::from_encoded(encoded)?),
            MlDsaScheme::MlDsa65 => Self::MlDsa65(MlDsaVerifier::<MlDsa65>::from_encoded(encoded)?),
            MlDsaScheme::MlDsa87 => Self::MlDsa87(MlDsaVerifier::<MlDsa87>::from_encoded(encoded)?),
        })
    }

    /// The negotiated TLS signature scheme.
    pub const fn scheme(&self) -> MlDsaScheme {
        match self {
            Self::MlDsa44(_) => MlDsaScheme::MlDsa44,
            Self::MlDsa65(_) => MlDsaScheme::MlDsa65,
            Self::MlDsa87(_) => MlDsaScheme::MlDsa87,
        }
    }

    /// The standard FIPS 204 §7.2 pkEncode encoding.
    pub fn encoded_verifying_key(&self) -> Vec<u8> {
        match self {
            Self::MlDsa44(v) => v.encoded_verifying_key(),
            Self::MlDsa65(v) => v.encoded_verifying_key(),
            Self::MlDsa87(v) => v.encoded_verifying_key(),
        }
    }

    /// Verify a standard FIPS 204 signature.
    ///
    /// # Errors
    ///
    /// The same rejection ladder as [`MlDsaVerifier::verify`]:
    /// [`SigError::InvalidSignatureLength`],
    /// [`SigError::MalformedSignature`], [`SigError::VerificationFailed`].
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SigError> {
        match self {
            Self::MlDsa44(v) => v.verify(message, signature),
            Self::MlDsa65(v) => v.verify(message, signature),
            Self::MlDsa87(v) => v.verify(message, signature),
        }
    }
}
