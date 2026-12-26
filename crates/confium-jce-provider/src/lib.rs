//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::jce_provider` (feature `adapters`); this crate's API is not a
//! stable surface.
//!
//! Java Cryptography Extension (JCE) provider for Confium.
//!
//! Allows Java applications using JCA (Java Cryptography Architecture)
//! and JKS (Java KeyStore) to use Confium-backed threshold signing
//! keys transparently.
//!
//! Real Java integration requires JNI bindings; this crate provides
//! the Rust-side logic that the JNI layer calls into.
//!
//! See `TODO.roadmap/28-mode2-pki-replacement.md` for full spec.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use confium_tc_ml_dsa::scheme::SchemeSet;
use ml_dsa::MlDsa44;
use ml_dsa::MlDsa65;
use ml_dsa::MlDsa87;
use serde::{Deserialize, Serialize};

/// JCE provider info (mirrors `java.security.Provider`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JceProviderInfo {
    /// Provider name (e.g., "Confium").
    pub name: String,
    /// Version string.
    pub version: String,
    /// Provider info string.
    pub info: String,
}

impl JceProviderInfo {
    /// Default Confium JCE provider info.
    pub fn default_confium() -> Self {
        Self {
            name: "Confium".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            info: "Confium threshold cryptography provider for Java".into(),
        }
    }
}

/// Java algorithm names this provider handles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JavaAlgorithm {
    /// Ed25519 signature.
    Ed25519,
    /// ECDSA P-256 signature.
    EcdsaP256,
    /// ML-DSA-65 (post-quantum).
    MlDsa65,
}

impl JavaAlgorithm {
    /// Java standard algorithm name.
    pub fn java_name(&self) -> &'static str {
        match self {
            JavaAlgorithm::Ed25519 => "Ed25519",
            JavaAlgorithm::EcdsaP256 => "SHA256withECDSA",
            JavaAlgorithm::MlDsa65 => "ML-DSA-65",
        }
    }
}

/// A Java algorithm name this provider knows, and whether the
/// threshold layer actually implements it (fail-closed: a JCE
/// application must never see a metadata-only claim — issue #381).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct JavaAlgorithmEntry {
    /// The JCA algorithm name applications use.
    pub java_name: &'static str,
    /// The canonical Confium threshold scheme backing it, when
    /// implemented.
    pub confium_scheme: Option<&'static str>,
    /// Whether the provider implements it.
    pub implemented: bool,
}

const ML_DSA_44: JavaAlgorithmEntry = JavaAlgorithmEntry {
    java_name: "ML-DSA-44",
    confium_scheme: Some(<MlDsa44 as SchemeSet>::SIGN_SCHEME),
    implemented: true,
};
const ML_DSA_65: JavaAlgorithmEntry = JavaAlgorithmEntry {
    java_name: "ML-DSA-65",
    confium_scheme: Some(<MlDsa65 as SchemeSet>::SIGN_SCHEME),
    implemented: true,
};
const ML_DSA_87: JavaAlgorithmEntry = JavaAlgorithmEntry {
    java_name: "ML-DSA-87",
    confium_scheme: Some(<MlDsa87 as SchemeSet>::SIGN_SCHEME),
    implemented: true,
};

/// Every JCA algorithm name this provider knows.
pub const REGISTRY: &[JavaAlgorithmEntry] = &[
    ML_DSA_44,
    ML_DSA_65,
    ML_DSA_87,
    JavaAlgorithmEntry {
        java_name: "SHA256withECDSA",
        confium_scheme: Some(confium_tc_cmp20::DKG_SCHEME_NAME),
        implemented: true,
    },
    JavaAlgorithmEntry {
        java_name: "Ed25519",
        confium_scheme: None,
        implemented: false,
    },
    JavaAlgorithmEntry {
        java_name: "SLH-DSA-SHA2-128s",
        confium_scheme: None,
        implemented: false,
    },
    JavaAlgorithmEntry {
        java_name: "ML-KEM-768",
        confium_scheme: None,
        implemented: false,
    },
];

/// Look a JCA algorithm name up in the registry.
#[must_use]
pub fn lookup(java_name: &str) -> Option<&'static JavaAlgorithmEntry> {
    REGISTRY.iter().find(|e| e.java_name == java_name)
}

/// The algorithm names the provider implements.
#[must_use]
pub fn implemented_names() -> Vec<&'static str> {
    REGISTRY
        .iter()
        .filter(|e| e.implemented)
        .map(|e| e.java_name)
        .collect()
}

/// Verify `digest` under a JCA algorithm name with the raw joint
/// public key. Returns `false` — not an error — for a rejected
/// signature or undecodable key/signature bytes; errors only for
/// unknown or unimplemented algorithm names.
///
/// # Errors
///
/// [`JceError::UnsupportedAlgorithm`] for names outside the
/// implemented subset.
pub fn verify(
    java_name: &str,
    public_key: &[u8],
    digest: &[u8],
    signature: &[u8],
) -> Result<bool, JceError> {
    let entry =
        lookup(java_name).ok_or_else(|| JceError::UnsupportedAlgorithm(java_name.to_string()))?;
    if !entry.implemented {
        return Err(JceError::UnsupportedAlgorithm(java_name.to_string()));
    }
    match java_name {
        "ML-DSA-44" => Ok(ml_dsa_verify::<MlDsa44>(public_key, digest, signature)),
        "ML-DSA-65" => Ok(ml_dsa_verify::<MlDsa65>(public_key, digest, signature)),
        "ML-DSA-87" => Ok(ml_dsa_verify::<MlDsa87>(public_key, digest, signature)),
        "SHA256withECDSA" => {
            let Ok(vk) = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key) else {
                return Ok(false);
            };
            let Ok(sig) = p256::ecdsa::Signature::from_slice(signature) else {
                return Ok(false);
            };
            use p256::ecdsa::signature::Verifier as _;
            Ok(vk.verify(digest, &sig).is_ok())
        }
        other => Err(JceError::UnsupportedAlgorithm(other.to_string())),
    }
}

fn ml_dsa_verify<P>(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool
where
    P: ml_dsa::MlDsaParams,
{
    let Ok(pk): Result<ml_dsa::EncodedVerifyingKey<P>, _> = public_key.try_into() else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<P>::decode(&pk);
    let Ok(sig): Result<ml_dsa::EncodedSignature<P>, _> = signature.try_into() else {
        return false;
    };
    let Some(sig) = ml_dsa::Signature::<P>::decode(&sig) else {
        return false;
    };
    vk.verify_with_context(message, &[], &sig)
}

/// Errors during JCE operations.
#[derive(Debug, thiserror::Error)]
pub enum JceError {
    /// Algorithm not supported.
    #[error("algorithm not supported: {0}")]
    UnsupportedAlgorithm(String),
    /// Threshold signing failed.
    #[error("threshold signing failed: {0}")]
    SignFailed(String),
    /// Key not found in store.
    #[error("key not found: {0}")]
    KeyNotFound(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_provider_info() {
        let info = JceProviderInfo::default_confium();
        assert_eq!(info.name, "Confium");
    }

    #[test]
    fn registry_is_fail_closed() {
        for entry in REGISTRY {
            if entry.implemented {
                assert!(
                    entry.confium_scheme.is_some(),
                    "{} claims implementation without a scheme",
                    entry.java_name
                );
            }
        }
        for name in ["Ed25519", "SLH-DSA-SHA2-128s", "ML-KEM-768"] {
            assert!(
                matches!(
                    verify(name, &[0u8; 8], &[0u8; 8], &[0u8; 8]),
                    Err(JceError::UnsupportedAlgorithm(_))
                ),
                "{name} must fail closed"
            );
        }
    }

    #[test]
    fn implemented_subset_is_exact() {
        assert_eq!(
            implemented_names(),
            vec!["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SHA256withECDSA"]
        );
    }
}
