//! The fail-closed algorithm registry and threshold dispatch behind the
//! OpenSSL 3.0 provider (issue #381).
//!
//! OpenSSL providers are C-ABI callback tables; this module is the safe
//! layer those callbacks delegate to. It owns two things:
//!
//! 1. **The capability registry** — exactly which OpenSSL algorithm
//!    names this provider implements, and which it advertises but
//!    rejects ("fail closed"): an application must never see a
//!    metadata-only algorithm claim.
//! 2. **The threshold dispatch** — mapping an algorithm name plus a
//!    [`ThresholdKey`] share set onto the corresponding Confium scheme
//!    ceremony (the same `ThresholdKey` shape the PKCS#11 layer uses),
//!    and mapping algorithm plus raw public key onto standard
//!    verification.
//!
//! The FFI wiring (OSSL_provider_init, keymgmt/signature dispatch
//! tables) is the next slice; it requires `unsafe` for the provider
//! boundary, which is a workspace-policy exception the owner signs off
//! on. Everything in this module is safe and corpus-tested.

use confium_tc_cmp20::BP512_DKG_SCHEME_NAME;
use confium_tc_cmp20::DKG_SCHEME_NAME;
use confium_tc_cmp20::P384_DKG_SCHEME_NAME;
use confium_tc_cmp20::P521_DKG_SCHEME_NAME;
use confium_tc_cmp20::SECP256K1_DKG_SCHEME_NAME;
use confium_tc_ml_dsa::scheme::SchemeSet;
use ml_dsa::MlDsa44;
use ml_dsa::MlDsa65;
use ml_dsa::MlDsa87;
use serde::Deserialize;
use serde::Serialize;

/// Errors from the provider dispatch layer.
#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    /// The algorithm name is not known to this provider at all.
    #[error("unknown OpenSSL algorithm {0:?}")]
    UnknownAlgorithm(String),
    /// The algorithm is known but not implemented — the provider must
    /// fail closed rather than advertise a metadata-only claim.
    #[error("algorithm {0:?} is registered but not implemented (fail closed)")]
    NotImplemented(String),
    /// The threshold key description is not usable.
    #[error("invalid threshold key: {0}")]
    BadKey(&'static str),
    /// The threshold ceremony failed.
    #[error("threshold signing failed: {0}")]
    Ceremony(String),
    /// Verification input could not be decoded under the algorithm.
    #[error("verification input rejected: {0}")]
    BadInput(&'static str),
}

/// An algorithm the provider knows about, and whether it is real.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AlgorithmEntry {
    /// The OpenSSL algorithm name applications use.
    pub openssl_name: &'static str,
    /// The canonical Confium threshold scheme backing it (signing),
    /// when implemented.
    pub confium_scheme: Option<&'static str>,
    /// Whether the provider actually implements it (fail-closed table).
    pub implemented: bool,
}

const ML_DSA44_ENTRY: AlgorithmEntry = AlgorithmEntry {
    openssl_name: "ML-DSA-44",
    confium_scheme: Some(<MlDsa44 as SchemeSet>::SIGN_SCHEME),
    implemented: true,
};
const ML_DSA65_ENTRY: AlgorithmEntry = AlgorithmEntry {
    openssl_name: "ML-DSA-65",
    confium_scheme: Some(<MlDsa65 as SchemeSet>::SIGN_SCHEME),
    implemented: true,
};
const ML_DSA87_ENTRY: AlgorithmEntry = AlgorithmEntry {
    openssl_name: "ML-DSA-87",
    confium_scheme: Some(<MlDsa87 as SchemeSet>::SIGN_SCHEME),
    implemented: true,
};

/// Every algorithm name this provider knows, advertised subset first.
pub const REGISTRY: &[AlgorithmEntry] = &[
    ML_DSA44_ENTRY,
    ML_DSA65_ENTRY,
    ML_DSA87_ENTRY,
    AlgorithmEntry {
        openssl_name: "ECDSA",
        // P-256 default; curve selection comes from the key.
        confium_scheme: Some(DKG_SCHEME_NAME),
        implemented: true,
    },
    AlgorithmEntry {
        openssl_name: "ED25519",
        confium_scheme: None,
        implemented: false,
    },
    AlgorithmEntry {
        openssl_name: "composite-MLDSA65-Ed25519",
        confium_scheme: None,
        implemented: false,
    },
];

/// Look an OpenSSL algorithm name up in the registry (case-sensitive,
/// matching OpenSSL's naming).
#[must_use]
pub fn lookup(openssl_name: &str) -> Option<&'static AlgorithmEntry> {
    REGISTRY.iter().find(|e| e.openssl_name == openssl_name)
}

/// The algorithm names the provider implements (what the FFI layer
/// may register with the core).
#[must_use]
pub fn implemented_names() -> Vec<&'static str> {
    REGISTRY
        .iter()
        .filter(|e| e.implemented)
        .map(|e| e.openssl_name)
        .collect()
}

/// The CMP20 DKG scheme for an ECDSA group name, or `None`.
#[must_use]
fn cmp20_scheme_for_group(group: &str) -> Option<&'static str> {
    match group {
        "P-256" | "prime256v1" | "secp256r1" => Some(DKG_SCHEME_NAME),
        "P-384" | "secp384r1" => Some(P384_DKG_SCHEME_NAME),
        "P-521" | "secp521r1" => Some(P521_DKG_SCHEME_NAME),
        "brainpoolP512r1" | "BP512" => Some(BP512_DKG_SCHEME_NAME),
        "secp256k1" | "SECP256K1" => Some(SECP256K1_DKG_SCHEME_NAME),
        _ => None,
    }
}

/// A threshold share set description — the same shape the PKCS#11
/// layer dispatches on (`scheme` is a canonical Confium scheme name).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThresholdKey {
    /// Scheme name the shares were created under.
    pub scheme: String,
    /// Shares required for one signing ceremony.
    pub threshold: u32,
    /// Scheme-encoded share blobs.
    pub shares: Vec<Vec<u8>>,
}

/// Sign `digest` (for ML-DSA: the raw message; for ECDSA: the
/// mechanism-hashed digest) under `algorithm` with a threshold share
/// set, running the ceremony in-process.
///
/// # Errors
///
/// [`ProviderError::UnknownAlgorithm`] / [`ProviderError::NotImplemented`]
/// for names outside the implemented subset, [`ProviderError::BadKey`]
/// for an unusable share set, [`ProviderError::Ceremony`] when the
/// ceremony fails.
pub fn sign(
    algorithm: &str,
    key: &ThresholdKey,
    digest: &[u8],
    group: Option<&str>,
) -> Result<Vec<u8>, ProviderError> {
    let entry =
        lookup(algorithm).ok_or_else(|| ProviderError::UnknownAlgorithm(algorithm.to_string()))?;
    if !entry.implemented {
        return Err(ProviderError::NotImplemented(algorithm.to_string()));
    }
    if key.shares.is_empty() {
        return Err(ProviderError::BadKey("empty share set"));
    }
    let threshold = usize::try_from(key.threshold)
        .map_err(|_| ProviderError::BadKey("threshold out of range"))?;
    if threshold == 0 || threshold > key.shares.len() {
        return Err(ProviderError::BadKey(
            "threshold must be within 1..=share count",
        ));
    }

    let ceremony: Result<Vec<u8>, ProviderError> = match algorithm {
        "ML-DSA-44" => confium_tc_ml_dsa::inprocess::threshold_sign::<MlDsa44>(
            &key.shares,
            key.threshold,
            digest,
        )
        .map_err(|e| ProviderError::Ceremony(e.to_string())),
        "ML-DSA-65" => confium_tc_ml_dsa::inprocess::threshold_sign::<MlDsa65>(
            &key.shares,
            key.threshold,
            digest,
        )
        .map_err(|e| ProviderError::Ceremony(e.to_string())),
        "ML-DSA-87" => confium_tc_ml_dsa::inprocess::threshold_sign::<MlDsa87>(
            &key.shares,
            key.threshold,
            digest,
        )
        .map_err(|e| ProviderError::Ceremony(e.to_string())),
        "ECDSA" => {
            let group = group.unwrap_or("P-256");
            if cmp20_scheme_for_group(group).is_none() {
                return Err(ProviderError::BadKey("ECDSA requires a known curve group"));
            }
            match group {
                "P-256" | "prime256v1" | "secp256r1" => {
                    confium_tc_cmp20::inprocess::sign(&key.shares, key.threshold, digest)
                        .map_err(|e| ProviderError::Ceremony(e.to_string()))
                }
                "P-384" | "secp384r1" => {
                    confium_tc_cmp20::inprocess::sign_p384(&key.shares, key.threshold, digest)
                        .map_err(|e| ProviderError::Ceremony(e.to_string()))
                }
                "brainpoolP512r1" | "BP512" => {
                    confium_tc_cmp20::inprocess::sign_bp512(&key.shares, key.threshold, digest)
                        .map_err(|e| ProviderError::Ceremony(e.to_string()))
                }
                "secp256k1" | "SECP256K1" => {
                    confium_tc_cmp20::inprocess::sign_secp256k1(&key.shares, key.threshold, digest)
                        .map_err(|e| ProviderError::Ceremony(e.to_string()))
                }
                "P-521" | "secp521r1" => {
                    confium_tc_cmp20::inprocess::sign_p521(&key.shares, key.threshold, digest)
                        .map_err(|e| ProviderError::Ceremony(e.to_string()))
                }
                _ => Err(ProviderError::BadKey("ECDSA requires a known curve group")),
            }
        }
        other => Err(ProviderError::NotImplemented(other.to_string())),
    };
    ceremony
}

/// Verify `digest` under `algorithm` with the raw `public_key`
/// (SEC1 for ECDSA, the standard encoded ML-DSA key). Returns `false`
/// — not an error — for a rejected signature; errors only for unknown
/// algorithms or undecodable keys.
///
/// # Errors
///
/// [`ProviderError::UnknownAlgorithm`] / [`ProviderError::NotImplemented`],
/// [`ProviderError::BadInput`] for an undecodable public key.
pub fn verify(
    algorithm: &str,
    public_key: &[u8],
    digest: &[u8],
    signature: &[u8],
    group: Option<&str>,
) -> Result<bool, ProviderError> {
    let entry =
        lookup(algorithm).ok_or_else(|| ProviderError::UnknownAlgorithm(algorithm.to_string()))?;
    if !entry.implemented {
        return Err(ProviderError::NotImplemented(algorithm.to_string()));
    }
    match algorithm {
        "ML-DSA-44" => ml_dsa_verify::<MlDsa44>(public_key, digest, signature),
        "ML-DSA-65" => ml_dsa_verify::<MlDsa65>(public_key, digest, signature),
        "ML-DSA-87" => ml_dsa_verify::<MlDsa87>(public_key, digest, signature),
        "ECDSA" => {
            let group = group.unwrap_or("P-256");
            match group {
                "P-256" | "prime256v1" | "secp256r1" => {
                    let Ok(vk) = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key) else {
                        return Err(ProviderError::BadInput("SEC1 public key"));
                    };
                    let Ok(sig) = p256::ecdsa::Signature::from_slice(signature) else {
                        return Ok(false);
                    };
                    use p256::ecdsa::signature::Verifier as _;
                    Ok(vk.verify(digest, &sig).is_ok())
                }
                "P-384" | "secp384r1" => {
                    let Ok(vk) = p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key) else {
                        return Err(ProviderError::BadInput("SEC1 public key"));
                    };
                    let Ok(sig) = p384::ecdsa::Signature::from_slice(signature) else {
                        return Ok(false);
                    };
                    use p384::ecdsa::signature::Verifier as _;
                    Ok(vk.verify(digest, &sig).is_ok())
                }
                "brainpoolP512r1" | "BP512" => {
                    let Ok(vk) = confium_bp512::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
                    else {
                        return Err(ProviderError::BadInput("SEC1 public key"));
                    };
                    let Ok(sig) = confium_bp512::ecdsa::Signature::from_slice(signature) else {
                        return Ok(false);
                    };
                    use confium_bp512::ecdsa::signature::Verifier as _;
                    Ok(vk.verify(digest, &sig).is_ok())
                }
                "secp256k1" | "SECP256K1" => {
                    let Ok(vk) = k256::ecdsa::VerifyingKey::from_sec1_bytes(public_key) else {
                        return Err(ProviderError::BadInput("SEC1 public key"));
                    };
                    let Ok(sig) = k256::ecdsa::Signature::from_slice(signature) else {
                        return Ok(false);
                    };
                    use k256::ecdsa::signature::Verifier as _;
                    Ok(vk.verify(digest, &sig).is_ok())
                }
                "P-521" | "secp521r1" => {
                    let Ok(vk) = p521::ecdsa::VerifyingKey::from_sec1_bytes(public_key) else {
                        return Err(ProviderError::BadInput("SEC1 public key"));
                    };
                    let Ok(sig) = p521::ecdsa::Signature::from_slice(signature) else {
                        return Ok(false);
                    };
                    use p521::ecdsa::signature::Verifier as _;
                    Ok(vk.verify(digest, &sig).is_ok())
                }
                _ => Err(ProviderError::BadInput("unknown curve group")),
            }
        }
        other => Err(ProviderError::NotImplemented(other.to_string())),
    }
}

fn ml_dsa_verify<P>(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, ProviderError>
where
    P: ml_dsa::MlDsaParams,
{
    let Ok(pk): Result<ml_dsa::EncodedVerifyingKey<P>, _> = public_key.try_into() else {
        return Err(ProviderError::BadInput("ML-DSA public key length"));
    };
    let vk = ml_dsa::VerifyingKey::<P>::decode(&pk);
    let Ok(sig): Result<ml_dsa::EncodedSignature<P>, _> = signature.try_into() else {
        return Ok(false);
    };
    let Some(sig) = ml_dsa::Signature::<P>::decode(&sig) else {
        return Ok(false);
    };
    Ok(vk.verify_with_context(message, &[], &sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_fail_closed() {
        for entry in REGISTRY {
            if entry.implemented {
                assert!(
                    entry.confium_scheme.is_some(),
                    "{} claims implementation without a scheme",
                    entry.openssl_name
                );
            }
        }
        // The advertised-but-unimplemented names must REJECT.
        for name in ["ED25519", "composite-MLDSA65-Ed25519"] {
            assert!(
                matches!(
                    verify(name, &[0u8; 8], &[0u8; 8], &[0u8; 8], None),
                    Err(ProviderError::NotImplemented(_))
                ),
                "{name} must fail closed"
            );
        }
    }

    #[test]
    fn implemented_subset_is_exact() {
        assert_eq!(
            implemented_names(),
            vec!["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ECDSA"]
        );
    }

    #[test]
    fn unknown_algorithm_rejected() {
        assert!(matches!(
            verify("RSA-4096", &[], &[], &[], None),
            Err(ProviderError::UnknownAlgorithm(_))
        ));
    }

    #[test]
    fn bad_threshold_key_rejected() {
        let key = ThresholdKey {
            scheme: "Threshold-ML-DSA-65".into(),
            threshold: 2,
            shares: vec![vec![0u8; 8]],
        };
        assert!(matches!(
            sign("ML-DSA-65", &key, &[0u8; 8], None),
            Err(ProviderError::BadKey(
                "threshold must be within 1..=share count"
            ))
        ));
        let key = ThresholdKey {
            scheme: "Threshold-ML-DSA-65".into(),
            threshold: 1,
            shares: Vec::new(),
        };
        assert!(matches!(
            sign("ML-DSA-65", &key, &[0u8; 8], None),
            Err(ProviderError::BadKey("empty share set"))
        ));
    }
}
