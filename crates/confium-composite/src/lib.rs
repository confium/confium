//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::composite` (feature `pki`); this crate's API is not a
//! stable surface.
//!
//! Composite multi-algorithm signature aggregation.
//!
//! Combines classical (Ed25519, ECDSA, Ed448) and PQ (ML-DSA, SLH-DSA)
//! signatures so that breaking either alone doesn't break the
//! composite. Used for PQ migration without breaking verifiers.
//!
//! The crate ships the **level-matched composite pair matrix** — 128,
//! 192, and 256-bit classical algorithms paired with the matching NIST
//! PQC category — with real keygen, sign, and verify paths for every
//! component (see `pairs`):
//!
//! | Level | Pair | Components |
//! |------:|------|------------|
//! | 128-bit | `id-MLDSA44-Ed25519` | Ed25519 + ML-DSA-44 |
//! | 128-bit | `id-MLDSA44-ECDSA-P256` | ECDSA P-256 + ML-DSA-44 |
//! | 192-bit | `id-MLDSA65-ECDSA-P384` | ECDSA P-384 + ML-DSA-65 |
//! | 256-bit | `id-MLDSA87-ECDSA-P521` | ECDSA P-521 + ML-DSA-87 |
//! | 256-bit | `id-MLDSA87-Ed448` | Ed448 + ML-DSA-87 |
//!
//! plus the transition-era ML-DSA-65 pairs and an SLH-DSA-128s pair
//! behind the `pq-slh` feature. The PQ surface is feature-gated (`pq`,
//! `pq-slh`); the classical surface (including Ed448 per RFC 8032 and
//! ECDSA P-384/P-521) is always on. The OpenPGP wire-format assembly of
//! the P-521 and Ed448 schemes (RFC 9980 `ML-DSA-87+Ed448`,
//! draft-ietf-openpgp-nist-bp-comp-05 `ML-DSA-87+ECDSA-P521`) lives in
//! the `confium-composite-threshold` crate.
//!
//! The OpenPGP NIST/Brainpool draft's Brainpool-curve pairs are also
//! covered at the compose/verify level: `ECDSA-brainpoolP512r1`
//! (RFC 5639, via `confium-bp512`) paired with ML-DSA-87
//! (`id-MLDSA87-ECDSA-brainpoolP512r1`, draft §3.1 algorithm ID 44),
//! and `ECDSA-brainpoolP384r1` (RFC 5639, via `confium-bp384`) paired
//! with ML-DSA-65 (`id-MLDSA65-ECDSA-brainpoolP384r1`, draft algorithm
//! ID 43), interop-only — single-party compose/verify, no threshold
//! assembly yet.
//!
//! The draft's NIST-curve schemes `ML-DSA-65+ECDSA-NIST-P-384` (ID 41)
//! and `ML-DSA-87+ECDSA-NIST-P-521` (ID 42) are the level-matched
//! `id-MLDSA65-ECDSA-P384` and `id-MLDSA87-ECDSA-P521` pairs (same
//! component algorithms; the draft spells the OpenPGP algorithm names
//! `ML-DSA-…+ECDSA-NIST-P-…`, the LAMPS registry uses
//! `id-MLDSA…-ECDSA-P…`).
//!
//! See `TODO.roadmap/35-pq-composite-signatures.md` for the full spec.
//!
//! # Example
//!
//! ```
//! use confium_composite::{CompositeSignature, build_ed25519_component, ed25519_verifier, ED25519};
//! use ed25519_dalek::{Signer, SigningKey};
//! use ed25519_dalek::rand_core::UnwrapErr;
//!
//! let signing = SigningKey::generate(&mut UnwrapErr(getrandom::SysRng));
//! let message = b"hybrid sig demo";
//! let component = build_ed25519_component(&signing, message)?;
//! let composite = CompositeSignature::new(vec![component]);
//! let result = composite.verify(message, |alg, pk, msg, sig| {
//!     if alg == ED25519 { ed25519_verifier(alg, pk, msg, sig) }
//!     else { Err(format!("unknown algorithm: {alg}")) }
//! })?;
//! assert!(result.all_verified);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use serde::{Deserialize, Serialize};

pub mod cache;
pub mod cose;
pub mod ed448;
#[cfg(feature = "pq")]
pub mod pairs;
#[cfg(any(feature = "pq", feature = "pq-slh"))]
pub mod pq;

#[cfg(test)]
mod props;

#[cfg(feature = "wycheproof")]
pub mod wycheproof;

/// Algorithm identifier for Ed25519 components.
pub const ED25519: &str = "Ed25519";
/// Algorithm identifier for ECDSA-P256 components (NIST P-256 + SHA-256).
pub const ECDSA_P256: &str = "ECDSA-P256";
/// Algorithm identifier for ECDSA-P384 components (NIST P-384 + SHA-384).
pub const ECDSA_P384: &str = "ECDSA-P384";
/// Algorithm identifier for ECDSA-P521 components (NIST P-521 + SHA-512).
pub const ECDSA_P521: &str = "ECDSA-P521";
/// Algorithm identifier for ECDSA-brainpoolP384r1 components (RFC 5639
/// brainpoolP384r1 + SHA-384; draft-ietf-openpgp-nist-bp-comp-05).
pub const ECDSA_BP384: &str = "ECDSA-brainpoolP384r1";
/// Algorithm identifier for ECDSA-brainpoolP512r1 components (RFC 5639
/// brainpoolP512r1 + SHA-512; draft-ietf-openpgp-nist-bp-comp-05).
pub const ECDSA_BP512: &str = "ECDSA-brainpoolP512r1";
/// Algorithm identifier for Ed448 components (RFC 8032 PureEdDSA).
pub const ED448: &str = "Ed448";
/// Algorithm identifier for ML-DSA-65 components (pre-`pq` compatibility
/// alias of `MLDSA65`, which is the canonical name).
pub const ML_DSA_65: &str = "ML-DSA-65";

/// A single component of a composite signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentSignature {
    /// Algorithm identifier (e.g., "Ed25519", "ML-DSA-65").
    pub algorithm: String,
    /// Public key bytes.
    pub public_key: Vec<u8>,
    /// Signature bytes.
    pub signature: Vec<u8>,
}

/// A composite signature — multiple components over the same message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompositeSignature {
    /// Component signatures.
    pub components: Vec<ComponentSignature>,
}

/// Errors during composite signature operations.
#[derive(Debug, thiserror::Error)]
pub enum CompositeError {
    /// Verification failed (at least one component invalid).
    #[error("verification failed: {0}")]
    Verify(String),
    /// No components.
    #[error("composite signature has no components")]
    Empty,
    /// Serialization error.
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

impl CompositeSignature {
    /// Build a composite from components.
    pub fn new(components: Vec<ComponentSignature>) -> Self {
        Self { components }
    }

    /// Number of components.
    pub fn component_count(&self) -> usize {
        self.components.len()
    }

    /// List the algorithm identifiers.
    pub fn algorithms(&self) -> Vec<&str> {
        self.components
            .iter()
            .map(|c| c.algorithm.as_str())
            .collect()
    }

    /// Verify all components. Caller provides the verifier function:
    /// (algorithm, public_key, message, signature) → Result<(), String>.
    pub fn verify<F>(
        &self,
        message: &[u8],
        verifier: F,
    ) -> Result<VerificationResult, CompositeError>
    where
        F: Fn(&str, &[u8], &[u8], &[u8]) -> Result<(), String>,
    {
        if self.components.is_empty() {
            return Err(CompositeError::Empty);
        }
        let mut per_component = Vec::new();
        let mut all_ok = true;
        for (i, c) in self.components.iter().enumerate() {
            match verifier(&c.algorithm, &c.public_key, message, &c.signature) {
                Ok(()) => per_component.push(ComponentResult {
                    index: i,
                    algorithm: c.algorithm.clone(),
                    verified: true,
                    error: None,
                }),
                Err(e) => {
                    all_ok = false;
                    per_component.push(ComponentResult {
                        index: i,
                        algorithm: c.algorithm.clone(),
                        verified: false,
                        error: Some(e),
                    });
                }
            }
        }
        Ok(VerificationResult {
            all_verified: all_ok,
            per_component,
        })
    }
}

/// Per-component verification result.
#[derive(Debug, Clone)]
pub struct ComponentResult {
    /// Index in components vector.
    pub index: usize,
    /// Algorithm.
    pub algorithm: String,
    /// Whether this component verified.
    pub verified: bool,
    /// Error message if verification failed.
    pub error: Option<String>,
}

/// Aggregate verification result.
#[derive(Debug, Clone)]
pub struct VerificationResult {
    /// True iff every component verified.
    pub all_verified: bool,
    /// Per-component results.
    pub per_component: Vec<ComponentResult>,
}

/// Standard composite algorithm IDs per the LAMPS composite signature
/// registry (draft-ietf-lamps-pq-composite-sigs; the P-521 and Ed448
/// schemes also appear in RFC 9980 and
/// draft-ietf-openpgp-nist-bp-comp-05).
pub mod algorithm_ids {
    /// Ed25519 + ML-DSA-44 composite (128-bit level-matched).
    pub const ED25519_MLDSA44: &str = "id-MLDSA44-Ed25519";
    /// ECDSA-P256 + ML-DSA-44 composite (128-bit level-matched).
    pub const ECDSAP256_MLDSA44: &str = "id-MLDSA44-ECDSA-P256";
    /// Ed25519 + ML-DSA-65 composite (transition).
    pub const ED25519_MLDSA65: &str = "id-MLDSA65-Ed25519";
    /// ECDSA-P256 + ML-DSA-65 composite (transition).
    pub const ECDSAP256_MLDSA65: &str = "id-MLDSA65-ECDSA-P256";
    /// ECDSA-P384 + ML-DSA-65 composite (192-bit level-matched).
    pub const ECDSAP384_MLDSA65: &str = "id-MLDSA65-ECDSA-P384";
    /// ECDSA-P384 + ML-DSA-87 composite.
    pub const ECDSAP384_MLDSA87: &str = "id-MLDSA87-ECDSA-P384";
    /// ECDSA-P521 + ML-DSA-87 composite (256-bit level-matched).
    pub const ECDSAP521_MLDSA87: &str = "id-MLDSA87-ECDSA-P521";
    /// ECDSA-brainpoolP384r1 + ML-DSA-65 composite (192-bit
    /// level-matched; draft-ietf-openpgp-nist-bp-comp-05 algorithm ID 43).
    pub const ECDSABP384_MLDSA65: &str = "id-MLDSA65-ECDSA-brainpoolP384r1";
    /// ECDSA-brainpoolP512r1 + ML-DSA-87 composite (256-bit
    /// level-matched; draft-ietf-openpgp-nist-bp-comp-05 algorithm ID 44).
    pub const ECDSABP512_MLDSA87: &str = "id-MLDSA87-ECDSA-brainpoolP512r1";
    /// Ed448 + ML-DSA-87 composite (256-bit level-matched; RFC 9980's
    /// `ML-DSA-87+Ed448` component set).
    pub const ED448_MLDSA87: &str = "id-MLDSA87-Ed448";
    /// Ed25519 + SLH-DSA-128s composite (PQC-only).
    pub const ED25519_SLHDSA128S: &str = "id-SLHDSA-SHA2-128S-Ed25519";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn composite_round_trip() {
        let composite = CompositeSignature::new(vec![
            ComponentSignature {
                algorithm: "Ed25519".into(),
                public_key: vec![1u8; 32],
                signature: vec![2u8; 64],
            },
            ComponentSignature {
                algorithm: "ML-DSA-65".into(),
                public_key: vec![3u8; 1952],
                signature: vec![4u8; 3309],
            },
        ]);
        assert_eq!(composite.component_count(), 2);

        let result = composite.verify(b"hello", |_, _, _, _| Ok(())).unwrap();
        assert!(result.all_verified);
    }

    #[test]
    fn composite_fails_if_any_component_fails() {
        let composite = CompositeSignature::new(vec![
            ComponentSignature {
                algorithm: "Ed25519".into(),
                public_key: vec![1u8; 32],
                signature: vec![2u8; 64],
            },
            ComponentSignature {
                algorithm: "ML-DSA-65".into(),
                public_key: vec![3u8; 1952],
                signature: vec![4u8; 3309],
            },
        ]);
        let result = composite
            .verify(b"hello", |alg, _, _, _| {
                if alg == "Ed25519" {
                    Ok(())
                } else {
                    Err("bad".into())
                }
            })
            .unwrap();
        assert!(!result.all_verified);
    }

    #[test]
    fn empty_composite_errors() {
        let composite = CompositeSignature::new(vec![]);
        let result = composite.verify(b"x", |_, _, _, _| Ok(()));
        assert!(matches!(result, Err(CompositeError::Empty)));
    }
}

/// A signing key that can produce a single [`ComponentSignature`].
///
/// Implemented for every classical key type in this crate (Ed25519,
/// ECDSA P-256/P-384/P-521, ECDSA-brainpoolP384r1/P512r1, Ed448) and,
/// behind the `pq` and `pq-slh` features, for the ML-DSA and SLH-DSA
/// keypairs. This is the uniform signing surface behind
/// [`sign_composite_pair`].
pub trait ComponentSigner {
    /// The component algorithm identifier this signer produces
    /// (e.g. `ED25519`, `MLDSA44`).
    fn algorithm(&self) -> &'static str;

    /// Sign `message` into a composite component.
    ///
    /// # Errors
    ///
    /// Propagates component-build errors (none of the current
    /// implementations can fail; the `Result` keeps the trait
    /// forward-compatible).
    fn sign_component(&self, message: &[u8]) -> Result<ComponentSignature, CompositeError>;
}

impl ComponentSigner for ed25519_dalek::SigningKey {
    fn algorithm(&self) -> &'static str {
        ED25519
    }

    fn sign_component(&self, message: &[u8]) -> Result<ComponentSignature, CompositeError> {
        build_ed25519_component(self, message)
    }
}

impl ComponentSigner for p256::ecdsa::SigningKey {
    fn algorithm(&self) -> &'static str {
        ECDSA_P256
    }

    fn sign_component(&self, message: &[u8]) -> Result<ComponentSignature, CompositeError> {
        build_p256_component(self, message)
    }
}

impl ComponentSigner for p384::ecdsa::SigningKey {
    fn algorithm(&self) -> &'static str {
        ECDSA_P384
    }

    fn sign_component(&self, message: &[u8]) -> Result<ComponentSignature, CompositeError> {
        build_p384_component(self, message)
    }
}

impl ComponentSigner for p521::ecdsa::SigningKey {
    fn algorithm(&self) -> &'static str {
        ECDSA_P521
    }

    fn sign_component(&self, message: &[u8]) -> Result<ComponentSignature, CompositeError> {
        build_p521_component(self, message)
    }
}

impl ComponentSigner for confium_bp384::ecdsa::SigningKey {
    fn algorithm(&self) -> &'static str {
        ECDSA_BP384
    }

    fn sign_component(&self, message: &[u8]) -> Result<ComponentSignature, CompositeError> {
        build_bp384_component(self, message)
    }
}

impl ComponentSigner for confium_bp512::ecdsa::SigningKey {
    fn algorithm(&self) -> &'static str {
        ECDSA_BP512
    }

    fn sign_component(&self, message: &[u8]) -> Result<ComponentSignature, CompositeError> {
        build_bp512_component(self, message)
    }
}

impl ComponentSigner for ed448::Ed448Keypair {
    fn algorithm(&self) -> &'static str {
        ED448
    }

    fn sign_component(&self, message: &[u8]) -> Result<ComponentSignature, CompositeError> {
        build_ed448_component(self, message)
    }
}

/// Sign a composite pair: both components over the same message, in the
/// order `(classical, pq)`. Generic over any two [`ComponentSigner`]s
/// (including trait objects), so it serves the level-matched matrix
/// (`pairs`), the classical-classical hybrids, and the PQC-only SLH
/// composite alike.
///
/// # Errors
///
/// Propagates the component builders' errors.
pub fn sign_composite_pair(
    classical: &(impl ComponentSigner + ?Sized),
    pq: &(impl ComponentSigner + ?Sized),
    message: &[u8],
) -> Result<CompositeSignature, CompositeError> {
    Ok(CompositeSignature::new(vec![
        classical.sign_component(message)?,
        pq.sign_component(message)?,
    ]))
}

/// Real Ed25519 verifier. Use as the verifier callback when the composite
/// contains an Ed25519 component. Returns Ok if the Ed25519 component verifies.
pub fn ed25519_verifier(
    algorithm: &str,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if algorithm != ED25519 {
        return Err(format!("not Ed25519: {algorithm}"));
    }
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let pk: [u8; 32] = public_key
        .try_into()
        .map_err(|_| "Ed25519 pubkey must be 32 bytes".to_string())?;
    let sig_bytes: [u8; 64] = signature
        .try_into()
        .map_err(|_| "Ed25519 sig must be 64 bytes".to_string())?;
    let vk = VerifyingKey::from_bytes(&pk).map_err(|e| format!("bad pubkey: {e}"))?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify(message, &sig).map_err(|e| format!("verify: {e}"))
}

/// Verify an ECDSA-P256 signature (NIST P-256 over SHA-256). The public
/// key is encoded as SEC1 (compressed 33 bytes or uncompressed 65
/// bytes). The signature is DER-encoded per RFC 5480.
///
/// Use as the per-component verifier callback in
/// [`CompositeSignature::verify`] when the composite contains an
/// ECDSA-P256 component.
pub fn p256_verifier(
    algorithm: &str,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if algorithm != ECDSA_P256 && algorithm != "ECDSA" {
        return Err(format!("not ECDSA-P256: {algorithm}"));
    }
    use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
    let vk = VerifyingKey::from_sec1_bytes(public_key)
        .map_err(|e| format!("invalid P-256 public key: {e}"))?;
    let sig = Signature::from_der(signature).map_err(|e| format!("invalid DER signature: {e}"))?;
    vk.verify(message, &sig).map_err(|e| format!("verify: {e}"))
}

/// Verify an ECDSA-P384 signature (NIST P-384 over SHA-384). The public
/// key is encoded as SEC1 (compressed 49 bytes or uncompressed 97
/// bytes); the signature is DER-encoded per RFC 5480. Sister of
/// [`p256_verifier`]; the classical side of the 192-bit level-matched
/// pair.
///
/// Use as the per-component verifier callback in
/// [`CompositeSignature::verify`] when the composite contains an
/// ECDSA-P384 component.
pub fn p384_verifier(
    algorithm: &str,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if algorithm != ECDSA_P384 {
        return Err(format!("not ECDSA-P384: {algorithm}"));
    }
    use p384::ecdsa::{Signature, VerifyingKey, signature::Verifier};
    let vk = VerifyingKey::from_sec1_bytes(public_key)
        .map_err(|e| format!("invalid P-384 public key: {e}"))?;
    let sig = Signature::from_der(signature).map_err(|e| format!("invalid DER signature: {e}"))?;
    vk.verify(message, &sig).map_err(|e| format!("verify: {e}"))
}

/// Verify an ECDSA-P521 signature (NIST P-521 over SHA-512). The public
/// key is encoded as SEC1 (compressed 67 bytes or uncompressed 133
/// bytes); the signature is DER-encoded per RFC 5480. Sister of
/// [`p256_verifier`]; the classical side of the 256-bit level-matched
/// pair (`id-MLDSA87-ECDSA-P521`, the OpenPGP
/// draft-ietf-openpgp-nist-bp-comp-05 P-521 composite scheme).
///
/// Use as the per-component verifier callback in
/// [`CompositeSignature::verify`] when the composite contains an
/// ECDSA-P521 component.
pub fn p521_verifier(
    algorithm: &str,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if algorithm != ECDSA_P521 {
        return Err(format!("not ECDSA-P521: {algorithm}"));
    }
    use p521::ecdsa::{Signature, VerifyingKey, signature::Verifier};
    let vk = VerifyingKey::from_sec1_bytes(public_key)
        .map_err(|e| format!("invalid P-521 public key: {e}"))?;
    let sig = Signature::from_der(signature).map_err(|e| format!("invalid DER signature: {e}"))?;
    vk.verify(message, &sig).map_err(|e| format!("verify: {e}"))
}

/// Verify an ECDSA-brainpoolP384r1 signature (RFC 5639 brainpoolP384r1
/// over SHA-384). The public key is SEC1 (compressed 49 bytes or
/// uncompressed 97 bytes); the signature is DER-encoded per RFC 5480.
/// Sister of [`bp512_verifier`]; the classical side of the OpenPGP
/// draft-ietf-openpgp-nist-bp-comp-05 composite
/// `ML-DSA-65+ECDSA-brainpoolP384r1` (`id-MLDSA65-ECDSA-brainpoolP384r1`,
/// algorithm ID 43).
///
/// Use as the per-component verifier callback in
/// [`CompositeSignature::verify`] when the composite contains an
/// ECDSA-brainpoolP384r1 component.
pub fn bp384_verifier(
    algorithm: &str,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if algorithm != ECDSA_BP384 {
        return Err(format!("not ECDSA-brainpoolP384r1: {algorithm}"));
    }
    use confium_bp384::ecdsa::{Signature, VerifyingKey, signature::Verifier};
    let vk = VerifyingKey::from_sec1_bytes(public_key)
        .map_err(|e| format!("invalid brainpoolP384r1 public key: {e}"))?;
    let sig = Signature::from_der(signature).map_err(|e| format!("invalid DER signature: {e}"))?;
    vk.verify(message, &sig).map_err(|e| format!("verify: {e}"))
}

/// Verify an ECDSA-brainpoolP512r1 signature (RFC 5639 brainpoolP512r1
/// over SHA-512). The public key is SEC1 (compressed 65 bytes or
/// uncompressed 129 bytes); the signature is DER-encoded per RFC 5480.
/// Sister of [`p521_verifier`]; the classical side of the OpenPGP
/// draft-ietf-openpgp-nist-bp-comp-05 Brainpool composite
/// (`id-MLDSA87-ECDSA-brainpoolP512r1`, algorithm ID 44).
///
/// Use as the per-component verifier callback in
/// [`CompositeSignature::verify`] when the composite contains an
/// ECDSA-brainpoolP512r1 component.
pub fn bp512_verifier(
    algorithm: &str,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if algorithm != ECDSA_BP512 {
        return Err(format!("not ECDSA-brainpoolP512r1: {algorithm}"));
    }
    use confium_bp512::ecdsa::{Signature, VerifyingKey, signature::Verifier};
    let vk = VerifyingKey::from_sec1_bytes(public_key)
        .map_err(|e| format!("invalid brainpoolP512r1 public key: {e}"))?;
    let sig = Signature::from_der(signature).map_err(|e| format!("invalid DER signature: {e}"))?;
    vk.verify(message, &sig).map_err(|e| format!("verify: {e}"))
}
/// 57-byte compressed-Y encoding; the signature is the 114-byte
/// `R || S` encoding (§5.2). Sister of [`ed25519_verifier`]; the
/// classical side of the 256-bit level-matched pair (`id-MLDSA87-Ed448`,
/// RFC 9980's `ML-DSA-87+Ed448`).
///
/// Use as the per-component verifier callback in
/// [`CompositeSignature::verify`] when the composite contains an
/// Ed448 component.
pub fn ed448_verifier(
    algorithm: &str,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if algorithm != ED448 {
        return Err(format!("not Ed448: {algorithm}"));
    }
    if ed448::verify_ed448(public_key, message, signature) {
        Ok(())
    } else {
        Err("Ed448 signature verification failed".to_string())
    }
}

/// The ML-DSA-65 algorithm identifier (FIPS 204, NIST security category
/// 3 — the 192-bit class).
#[cfg(feature = "pq")]
pub const MLDSA65: &str = "ML-DSA-65";

/// The ML-DSA-44 algorithm identifier (FIPS 204, NIST security category
/// 2 — the 128-bit class).
#[cfg(feature = "pq")]
pub const MLDSA44: &str = "ML-DSA-44";

/// The ML-DSA-87 algorithm identifier (FIPS 204, NIST security category
/// 5 — the 256-bit class).
#[cfg(feature = "pq")]
pub const MLDSA87: &str = "ML-DSA-87";

/// Verify a single ML-DSA-65 component (requires the `pq` feature).
///
/// # Errors
///
/// Returns a human-readable error for wrong algorithm, malformed key
/// or signature bytes, or verification failure.
#[cfg(feature = "pq")]
pub fn mldsa65_verifier(
    algorithm: &str,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if algorithm != MLDSA65 {
        return Err(format!("not ML-DSA-65: {algorithm}"));
    }
    crate::pq::verify_mldsa65(public_key, message, signature).map_err(|e| e.to_string())
}

/// Verify a single ML-DSA-44 component (requires the `pq` feature).
///
/// # Errors
///
/// Returns a human-readable error for wrong algorithm, malformed key
/// or signature bytes, or verification failure.
#[cfg(feature = "pq")]
pub fn mldsa44_verifier(
    algorithm: &str,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if algorithm != MLDSA44 {
        return Err(format!("not ML-DSA-44: {algorithm}"));
    }
    crate::pq::verify_mldsa44(public_key, message, signature)
}

/// Verify a single ML-DSA-87 component (requires the `pq` feature).
///
/// # Errors
///
/// Returns a human-readable error for wrong algorithm, malformed key
/// or signature bytes, or verification failure.
#[cfg(feature = "pq")]
pub fn mldsa87_verifier(
    algorithm: &str,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if algorithm != MLDSA87 {
        return Err(format!("not ML-DSA-87: {algorithm}"));
    }
    crate::pq::verify_mldsa87(public_key, message, signature)
}

/// The SLH-DSA-SHA2-128s algorithm identifier (FIPS 205, category 1).
#[cfg(feature = "pq-slh")]
pub const SLHDSA128S: &str = "SLH-DSA-128s";

/// Verify a single SLH-DSA-SHA2-128s component (feature `pq-slh`).
///
/// # Errors
///
/// Human-readable errors for wrong algorithm, malformed inputs, or
/// verification failure.
#[cfg(feature = "pq-slh")]
pub fn slhdsa128s_verifier(
    algorithm: &str,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if algorithm != SLHDSA128S {
        return Err(format!("not SLH-DSA-128s: {algorithm}"));
    }
    crate::pq::verify_slhdsa128s(public_key, message, signature)
}

/// Transition composite verifier: every classical component (Ed25519,
/// ECDSA P-256/P-384/P-521, ECDSA-brainpoolP384r1/P512r1, Ed448) and,
/// behind the `pq` feature, every
/// ML-DSA parameter set (44/65/87) in one dispatch closure — the
/// classical+PQC AND-composition of SIGNATIF §9.4 during the migration's
/// composite phase. With the `pq-slh` feature it additionally accepts
/// SLH-DSA-128s, enabling PQC-only composites (two post-quantum
/// algorithms AND-composed). For strict two-algorithm dispatch, wrap a
/// named pair from `pairs` with `pairs::pair_verifier` instead.
///
/// # Errors
///
/// Returns the failing component's error.
pub fn transition_verifier(
    algorithm: &str,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    match algorithm {
        ED25519 => ed25519_verifier(algorithm, public_key, message, signature),
        ECDSA_P256 => p256_verifier(algorithm, public_key, message, signature),
        ECDSA_P384 => p384_verifier(algorithm, public_key, message, signature),
        ECDSA_P521 => p521_verifier(algorithm, public_key, message, signature),
        ECDSA_BP384 => bp384_verifier(algorithm, public_key, message, signature),
        ECDSA_BP512 => bp512_verifier(algorithm, public_key, message, signature),
        ED448 => ed448_verifier(algorithm, public_key, message, signature),
        #[cfg(feature = "pq")]
        MLDSA44 => mldsa44_verifier(algorithm, public_key, message, signature),
        #[cfg(feature = "pq")]
        MLDSA65 => mldsa65_verifier(algorithm, public_key, message, signature),
        #[cfg(feature = "pq")]
        MLDSA87 => mldsa87_verifier(algorithm, public_key, message, signature),
        #[cfg(feature = "pq-slh")]
        SLHDSA128S => slhdsa128s_verifier(algorithm, public_key, message, signature),
        other => Err(format!("unsupported algorithm: {other}")),
    }
}

/// Build a real Ed25519 component signature. Used for testing and as a
/// reference for plugin authors.
pub fn build_ed25519_component(
    signing_key: &ed25519_dalek::SigningKey,
    message: &[u8],
) -> Result<ComponentSignature, CompositeError> {
    use ed25519_dalek::Signer;
    let sig = signing_key.sign(message);
    Ok(ComponentSignature {
        algorithm: ED25519.into(),
        public_key: signing_key.verifying_key().to_bytes().to_vec(),
        signature: sig.to_bytes().to_vec(),
    })
}

/// Build a real ECDSA-P256 component signature (NIST P-256 over SHA-256).
/// The signature is DER-encoded per RFC 5480; the public key is SEC1
/// (uncompressed, 65 bytes).
///
/// Sibling to [`build_ed25519_component`]. Use both to construct a
/// hybrid classical-classical composite, or pair either with an
/// ML-DSA component for PQ migration.
pub fn build_p256_component(
    signing_key: &p256::ecdsa::SigningKey,
    message: &[u8],
) -> Result<ComponentSignature, CompositeError> {
    use p256::ecdsa::signature::Signer;
    let verifying = signing_key.verifying_key();
    let sig: p256::ecdsa::Signature = signing_key.sign(message);
    let sig_der = sig.to_der();
    Ok(ComponentSignature {
        algorithm: ECDSA_P256.into(),
        public_key: verifying.to_sec1_bytes().to_vec(),
        signature: sig_der.to_bytes().to_vec(),
    })
}

/// Build a real ECDSA-P384 component signature (NIST P-384 over
/// SHA-384). The signature is DER-encoded per RFC 5480; the public key
/// is SEC1 (uncompressed, 97 bytes). Sister of [`build_p256_component`].
pub fn build_p384_component(
    signing_key: &p384::ecdsa::SigningKey,
    message: &[u8],
) -> Result<ComponentSignature, CompositeError> {
    use p384::ecdsa::signature::Signer;
    let verifying = signing_key.verifying_key();
    let sig: p384::ecdsa::Signature = signing_key.sign(message);
    let sig_der = sig.to_der();
    Ok(ComponentSignature {
        algorithm: ECDSA_P384.into(),
        public_key: verifying.to_sec1_bytes().to_vec(),
        signature: sig_der.to_bytes().to_vec(),
    })
}

/// Build a real ECDSA-P521 component signature (NIST P-521 over
/// SHA-512). The signature is DER-encoded per RFC 5480; the public key
/// is SEC1 (uncompressed, 133 bytes). Sister of
/// [`build_p256_component`]; the classical side of
/// `id-MLDSA87-ECDSA-P521`.
pub fn build_p521_component(
    signing_key: &p521::ecdsa::SigningKey,
    message: &[u8],
) -> Result<ComponentSignature, CompositeError> {
    use p521::ecdsa::signature::Signer;
    let verifying = signing_key.verifying_key();
    let sig: p521::ecdsa::Signature = signing_key.sign(message);
    let sig_der = sig.to_der();
    Ok(ComponentSignature {
        algorithm: ECDSA_P521.into(),
        public_key: verifying.to_sec1_bytes().to_vec(),
        signature: sig_der.to_bytes().to_vec(),
    })
}

/// Build a real ECDSA-brainpoolP384r1 component signature (RFC 5639
/// brainpoolP384r1 over SHA-384). The signature is DER-encoded per
/// RFC 5480; the public key is SEC1 (uncompressed, 97 bytes). Sister of
/// [`build_bp512_component`]; the classical side of the interop-only
/// `id-MLDSA65-ECDSA-brainpoolP384r1` pair.
pub fn build_bp384_component(
    signing_key: &confium_bp384::ecdsa::SigningKey,
    message: &[u8],
) -> Result<ComponentSignature, CompositeError> {
    use confium_bp384::ecdsa::signature::Signer;
    let verifying = signing_key.verifying_key();
    let sig: confium_bp384::ecdsa::Signature = signing_key.sign(message);
    let sig_der = sig.to_der();
    Ok(ComponentSignature {
        algorithm: ECDSA_BP384.into(),
        public_key: verifying.to_sec1_bytes().to_vec(),
        signature: sig_der.to_bytes().to_vec(),
    })
}

/// Build a real ECDSA-brainpoolP512r1 component signature (RFC 5639
/// brainpoolP512r1 over SHA-512). The signature is DER-encoded per
/// RFC 5480; the public key is SEC1 (uncompressed, 129 bytes). Sister of
/// [`build_p521_component`]; the classical side of the interop-only
/// `id-MLDSA87-ECDSA-brainpoolP512r1` pair.
pub fn build_bp512_component(
    signing_key: &confium_bp512::ecdsa::SigningKey,
    message: &[u8],
) -> Result<ComponentSignature, CompositeError> {
    use confium_bp512::ecdsa::signature::Signer;
    let verifying = signing_key.verifying_key();
    let sig: confium_bp512::ecdsa::Signature = signing_key.sign(message);
    let sig_der = sig.to_der();
    Ok(ComponentSignature {
        algorithm: ECDSA_BP512.into(),
        public_key: verifying.to_sec1_bytes().to_vec(),
        signature: sig_der.to_bytes().to_vec(),
    })
}

/// Build a real Ed448 component signature (RFC 8032 PureEdDSA,
/// deterministic). The public key is the 57-byte compressed-Y encoding;
/// the signature is the 114-byte `R || S` encoding. Sister of
/// [`build_ed25519_component`]; the classical side of
/// `id-MLDSA87-Ed448`.
pub fn build_ed448_component(
    keypair: &ed448::Ed448Keypair,
    message: &[u8],
) -> Result<ComponentSignature, CompositeError> {
    Ok(ComponentSignature {
        algorithm: ED448.into(),
        public_key: keypair.public_key.to_vec(),
        signature: keypair.sign(message).to_vec(),
    })
}

#[cfg(test)]
mod real_ed25519_tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use ed25519_dalek::rand_core::UnwrapErr;

    #[test]
    fn real_ed25519_round_trip() {
        let signing = SigningKey::generate(&mut UnwrapErr(getrandom::SysRng));
        let message = b"composite signature test message";
        let component = build_ed25519_component(&signing, message).unwrap();
        let result = ed25519_verifier(
            &component.algorithm,
            &component.public_key,
            message,
            &component.signature,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn real_ed25519_rejects_wrong_message() {
        let signing = SigningKey::generate(&mut UnwrapErr(getrandom::SysRng));
        let component = build_ed25519_component(&signing, b"original").unwrap();
        let result = ed25519_verifier(
            &component.algorithm,
            &component.public_key,
            b"different",
            &component.signature,
        );
        assert!(result.is_err());
    }

    #[test]
    fn real_p256_round_trip() {
        use p256::ecdsa::{Signature, SigningKey, signature::Signer};
        use p256::elliptic_curve::Generate;
        let signing = SigningKey::generate();
        let verifying = signing.verifying_key();
        let message = b"composite p256 test message";
        let sig: Signature = signing.sign(message);
        let sig_der = sig.to_der();
        let pk_bytes: Vec<u8> = verifying.to_sec1_bytes().to_vec();
        let sig_bytes: Vec<u8> = sig_der.to_bytes().to_vec();
        let result = p256_verifier(ECDSA_P256, &pk_bytes, message, &sig_bytes);
        assert!(result.is_ok(), "p256 verifier should accept valid sig");
    }

    #[test]
    fn real_p256_rejects_wrong_message() {
        use p256::ecdsa::{Signature, SigningKey, signature::Signer};
        use p256::elliptic_curve::Generate;
        let signing = SigningKey::generate();
        let verifying = signing.verifying_key();
        let sig: Signature = signing.sign(b"original");
        let sig_der = sig.to_der();
        let pk_bytes: Vec<u8> = verifying.to_sec1_bytes().to_vec();
        let sig_bytes: Vec<u8> = sig_der.to_bytes().to_vec();
        let result = p256_verifier(ECDSA_P256, &pk_bytes, b"different", &sig_bytes);
        assert!(result.is_err());
    }

    #[test]
    fn composite_with_real_ed25519_verifies() {
        let signing = SigningKey::generate(&mut UnwrapErr(getrandom::SysRng));
        let message = b"composite with real crypto";
        let component = build_ed25519_component(&signing, message).unwrap();
        let composite = CompositeSignature::new(vec![component]);
        let result = composite
            .verify(message, |alg, pk, msg, sig| {
                ed25519_verifier(alg, pk, msg, sig)
            })
            .unwrap();
        assert!(result.all_verified);
        assert_eq!(result.per_component.len(), 1);
    }

    #[test]
    fn composite_with_real_ed25519_plus_mock_ml_dsa() {
        let signing = SigningKey::generate(&mut UnwrapErr(getrandom::SysRng));
        let message = b"PQ migration composite";
        let ed_component = build_ed25519_component(&signing, message).unwrap();
        // Mock ML-DSA component (always verifies for now)
        let ml_component = ComponentSignature {
            algorithm: ML_DSA_65.into(),
            public_key: vec![0u8; 1952],
            signature: vec![0u8; 3309],
        };
        let composite = CompositeSignature::new(vec![ed_component, ml_component]);
        let result = composite
            .verify(message, |alg, pk, msg, sig| {
                if alg == ED25519 {
                    ed25519_verifier(alg, pk, msg, sig)
                } else if alg == ML_DSA_65 {
                    Ok(())
                } else {
                    Err(format!("unknown algorithm: {alg}"))
                }
            })
            .unwrap();
        assert!(result.all_verified);
        assert_eq!(result.per_component.len(), 2);
    }
}

/// Classical-side verifier/component tests for the new level-matched
/// algorithms: ECDSA P-384 / P-521 (always on) and Ed448 (always on).
/// The full PQ pair matrix lives in [`level_matched_pair_tests`].
#[cfg(test)]
mod classical_level_tests {
    use super::*;

    fn generate_p384() -> p384::ecdsa::SigningKey {
        use p384::elliptic_curve::Generate;
        p384::ecdsa::SigningKey::generate()
    }

    fn generate_p521() -> p521::ecdsa::SigningKey {
        use p521::elliptic_curve::Generate;
        p521::ecdsa::SigningKey::generate()
    }

    fn generate_bp384() -> confium_bp384::ecdsa::SigningKey {
        use confium_bp384::elliptic_curve::Generate;
        confium_bp384::ecdsa::SigningKey::generate()
    }

    fn generate_bp512() -> confium_bp512::ecdsa::SigningKey {
        use confium_bp512::elliptic_curve::Generate;
        confium_bp512::ecdsa::SigningKey::generate()
    }

    #[test]
    fn real_bp384_round_trip() {
        let signing = generate_bp384();
        let message = b"composite brainpoolP384r1 test message";
        let component = build_bp384_component(&signing, message).unwrap();
        assert_eq!(component.algorithm, ECDSA_BP384);
        assert_eq!(component.public_key.len(), 97, "uncompressed SEC1 bp384");
        let result = bp384_verifier(
            &component.algorithm,
            &component.public_key,
            message,
            &component.signature,
        );
        assert!(result.is_ok(), "bp384 verifier should accept valid sig");
        assert!(
            bp384_verifier(
                ECDSA_BP512,
                &component.public_key,
                message,
                &component.signature
            )
            .is_err(),
            "bp384 verifier must reject a non-bp384 algorithm tag"
        );
    }

    #[test]
    fn real_bp384_rejects_wrong_message() {
        let signing = generate_bp384();
        let component = build_bp384_component(&signing, b"original").unwrap();
        let result = bp384_verifier(
            &component.algorithm,
            &component.public_key,
            b"different",
            &component.signature,
        );
        assert!(result.is_err());
    }

    #[test]
    fn real_bp512_round_trip() {
        let signing = generate_bp512();
        let message = b"composite brainpoolP512r1 test message";
        let component = build_bp512_component(&signing, message).unwrap();
        assert_eq!(component.algorithm, ECDSA_BP512);
        assert_eq!(component.public_key.len(), 129, "uncompressed SEC1 bp512");
        let result = bp512_verifier(
            &component.algorithm,
            &component.public_key,
            message,
            &component.signature,
        );
        assert!(result.is_ok(), "bp512 verifier should accept valid sig");
        assert!(
            bp512_verifier(
                ECDSA_P521,
                &component.public_key,
                message,
                &component.signature
            )
            .is_err(),
            "bp512 verifier must reject a non-bp512 algorithm tag"
        );
    }

    #[test]
    fn real_bp512_rejects_wrong_message() {
        let signing = generate_bp512();
        let component = build_bp512_component(&signing, b"original").unwrap();
        let result = bp512_verifier(
            &component.algorithm,
            &component.public_key,
            b"different",
            &component.signature,
        );
        assert!(result.is_err());
    }

    #[test]
    fn real_p384_round_trip() {
        let signing = generate_p384();
        let message = b"composite p384 test message";
        let component = build_p384_component(&signing, message).unwrap();
        assert_eq!(component.algorithm, ECDSA_P384);
        assert_eq!(component.public_key.len(), 97, "uncompressed SEC1 P-384");
        let result = p384_verifier(
            &component.algorithm,
            &component.public_key,
            message,
            &component.signature,
        );
        assert!(result.is_ok(), "p384 verifier should accept valid sig");
    }

    #[test]
    fn real_p384_rejects_wrong_message() {
        let signing = generate_p384();
        let component = build_p384_component(&signing, b"original").unwrap();
        let result = p384_verifier(
            &component.algorithm,
            &component.public_key,
            b"different",
            &component.signature,
        );
        assert!(result.is_err());
    }

    #[test]
    fn real_p521_round_trip() {
        let signing = generate_p521();
        let message = b"composite p521 test message";
        let component = build_p521_component(&signing, message).unwrap();
        assert_eq!(component.algorithm, ECDSA_P521);
        assert_eq!(component.public_key.len(), 133, "uncompressed SEC1 P-521");
        let result = p521_verifier(
            &component.algorithm,
            &component.public_key,
            message,
            &component.signature,
        );
        assert!(result.is_ok(), "p521 verifier should accept valid sig");
    }

    #[test]
    fn real_p521_rejects_wrong_message() {
        let signing = generate_p521();
        let component = build_p521_component(&signing, b"original").unwrap();
        let result = p521_verifier(
            &component.algorithm,
            &component.public_key,
            b"different",
            &component.signature,
        );
        assert!(result.is_err());
    }

    #[test]
    fn real_ed448_round_trip() {
        let kp = ed448::Ed448Keypair::generate();
        let message = b"composite ed448 test message";
        let component = build_ed448_component(&kp, message).unwrap();
        assert_eq!(component.algorithm, ED448);
        assert_eq!(component.public_key.len(), ed448::ED448_PUBLIC_KEY_LEN);
        assert_eq!(component.signature.len(), ed448::ED448_SIGNATURE_LEN);
        let result = ed448_verifier(
            &component.algorithm,
            &component.public_key,
            message,
            &component.signature,
        );
        assert!(result.is_ok(), "ed448 verifier should accept valid sig");
    }

    #[test]
    fn real_ed448_rejects_wrong_message_and_tampering() {
        let kp = ed448::Ed448Keypair::generate();
        let component = build_ed448_component(&kp, b"original").unwrap();
        assert!(
            ed448_verifier(
                &component.algorithm,
                &component.public_key,
                b"different",
                &component.signature,
            )
            .is_err()
        );
        let mut tampered = component.signature.clone();
        tampered[0] ^= 1;
        assert!(
            ed448_verifier(
                &component.algorithm,
                &component.public_key,
                b"original",
                &tampered,
            )
            .is_err()
        );
    }

    #[test]
    fn cross_classical_verifiers_reject_foreign_keys() {
        // A P-384 SEC1 key is 97 bytes: the P-521 verifier must reject it.
        let p384_signing = generate_p384();
        let p384_component = build_p384_component(&p384_signing, b"m").unwrap();
        assert!(
            p521_verifier(
                ECDSA_P521,
                &p384_component.public_key,
                b"m",
                &p384_component.signature,
            )
            .is_err()
        );
        // An Ed25519 key is 32 bytes: the Ed448 verifier must reject it.
        use ed25519_dalek::SigningKey as Ed25519SigningKey;
        use ed25519_dalek::rand_core::UnwrapErr;
        let ed = Ed25519SigningKey::generate(&mut UnwrapErr(getrandom::SysRng));
        let ed_component = build_ed25519_component(&ed, b"m").unwrap();
        assert!(
            ed448_verifier(
                ED448,
                &ed_component.public_key,
                b"m",
                &ed_component.signature
            )
            .is_err()
        );
        // A NIST P-384 key is also 97-byte SEC1 but lies on a different
        // curve: the brainpoolP384r1 verifier must reject it.
        assert!(
            bp384_verifier(
                ECDSA_BP384,
                &p384_component.public_key,
                b"m",
                &p384_component.signature,
            )
            .is_err()
        );
        // Wrong-algorithm labels are rejected outright.
        assert!(
            p521_verifier(
                ECDSA_P384,
                &p384_component.public_key,
                b"m",
                &p384_component.signature
            )
            .is_err()
        );
        assert!(
            bp384_verifier(
                ECDSA_P384,
                &p384_component.public_key,
                b"m",
                &p384_component.signature,
            )
            .is_err()
        );
    }

    #[test]
    fn transition_verifier_accepts_all_classical_components() {
        use ed25519_dalek::rand_core::UnwrapErr;
        let message = b"transition verifier classical sweep";
        let ed = ed25519_dalek::SigningKey::generate(&mut UnwrapErr(getrandom::SysRng));
        let components = vec![
            build_ed25519_component(&ed, message).unwrap(),
            build_p256_component(&generate_p256(), message).unwrap(),
            build_p384_component(&generate_p384(), message).unwrap(),
            build_p521_component(&generate_p521(), message).unwrap(),
            build_bp384_component(&generate_bp384(), message).unwrap(),
            build_bp512_component(&generate_bp512(), message).unwrap(),
            build_ed448_component(&ed448::Ed448Keypair::generate(), message).unwrap(),
        ];
        let composite = CompositeSignature::new(components);
        let result = composite.verify(message, transition_verifier).unwrap();
        assert!(result.all_verified, "{:?}", result.per_component);
    }

    fn generate_p256() -> p256::ecdsa::SigningKey {
        use p256::elliptic_curve::Generate;
        p256::ecdsa::SigningKey::generate()
    }
}

/// The level-matched pair matrix: keygen → sign → verify round trip
/// through the pair surface, with tamper and cross-pair negatives, for
/// every entry of [`pairs::LEVEL_MATCHED`] plus the transition-era
/// ML-DSA-65 pairs.
#[cfg(test)]
#[cfg(feature = "pq")]
mod level_matched_pair_tests {
    use super::*;
    use crate::ed448::Ed448Keypair;
    use crate::pairs;
    use crate::pq::{MlDsa44Keypair, MlDsa65Keypair, MlDsa87Keypair};

    const MESSAGE: &[u8] = b"level-matched composite matrix";

    enum ClassicalKey {
        Ed25519(ed25519_dalek::SigningKey),
        P256(p256::ecdsa::SigningKey),
        P384(p384::ecdsa::SigningKey),
        P521(p521::ecdsa::SigningKey),
        Bp384(confium_bp384::ecdsa::SigningKey),
        Bp512(confium_bp512::ecdsa::SigningKey),
        Ed448(Ed448Keypair),
    }

    impl ClassicalKey {
        fn generate(name: &str) -> Self {
            use ed25519_dalek::rand_core::UnwrapErr;
            use p256::elliptic_curve::Generate as _;
            match name {
                "Ed25519" => Self::Ed25519(ed25519_dalek::SigningKey::generate(&mut UnwrapErr(
                    getrandom::SysRng,
                ))),
                "ECDSA-P256" => Self::P256(p256::ecdsa::SigningKey::generate()),
                "ECDSA-P384" => Self::P384(p384::ecdsa::SigningKey::generate()),
                "ECDSA-P521" => Self::P521(p521::ecdsa::SigningKey::generate()),
                "ECDSA-brainpoolP384r1" => {
                    Self::Bp384(confium_bp384::ecdsa::SigningKey::generate())
                }
                "ECDSA-brainpoolP512r1" => {
                    Self::Bp512(confium_bp512::ecdsa::SigningKey::generate())
                }
                "Ed448" => Self::Ed448(Ed448Keypair::generate()),
                other => panic!("unknown classical algorithm {other}"),
            }
        }

        fn signer(&self) -> &dyn ComponentSigner {
            match self {
                Self::Ed25519(k) => k,
                Self::P256(k) => k,
                Self::P384(k) => k,
                Self::P521(k) => k,
                Self::Bp384(k) => k,
                Self::Bp512(k) => k,
                Self::Ed448(k) => k,
            }
        }
    }

    /// A deterministic PQ key derived per pair index, so the matrix test
    /// does not burn entropy on ML-DSA-87 keygen.
    fn pq_signer_for(pair: &pairs::CompositePair) -> Box<dyn ComponentSigner> {
        let mut seed = [0u8; 32];
        seed[0] = pair.security_level_bits as u8;
        seed[1] = pair.pq_category;
        match pair.pq {
            MLDSA44 => Box::new(MlDsa44Keypair::from_seed(&seed)),
            MLDSA65 => Box::new(MlDsa65Keypair::from_seed(&seed)),
            MLDSA87 => Box::new(MlDsa87Keypair::from_seed(&seed)),
            other => panic!("unknown PQ algorithm {other}"),
        }
    }

    #[test]
    fn every_level_matched_pair_round_trips() {
        for pair in pairs::LEVEL_MATCHED {
            let classical = ClassicalKey::generate(pair.classical);
            let pq = pq_signer_for(pair);
            let composite = sign_composite_pair(classical.signer(), pq.as_ref(), MESSAGE)
                .expect("pair signing");
            assert_eq!(composite.component_count(), 2);
            assert_eq!(
                composite.algorithms(),
                vec![pair.classical, pair.pq],
                "pair {} component order",
                pair.id
            );

            // Round trip through the strict pair verifier.
            let ok = composite
                .verify(MESSAGE, pairs::pair_verifier(pair))
                .unwrap();
            assert!(ok.all_verified, "pair {}: {:?}", pair.id, ok.per_component);

            // And through the transition verifier.
            let ok = composite.verify(MESSAGE, transition_verifier).unwrap();
            assert!(ok.all_verified, "pair {}: {:?}", pair.id, ok.per_component);
        }
    }

    #[test]
    fn every_level_matched_pair_rejects_tampering() {
        for pair in pairs::LEVEL_MATCHED {
            let classical = ClassicalKey::generate(pair.classical);
            let pq = pq_signer_for(pair);
            let composite = sign_composite_pair(classical.signer(), pq.as_ref(), MESSAGE)
                .expect("pair signing");

            // Tampered classical component.
            let mut broken = composite.clone();
            broken.components[0].signature[0] ^= 1;
            let res = broken.verify(MESSAGE, pairs::pair_verifier(pair)).unwrap();
            assert!(!res.all_verified, "pair {} classical tamper", pair.id);

            // Tampered PQ component.
            let mut broken = composite.clone();
            let len = broken.components[1].signature.len();
            broken.components[1].signature[len - 1] ^= 1;
            let res = broken.verify(MESSAGE, pairs::pair_verifier(pair)).unwrap();
            assert!(!res.all_verified, "pair {} pq tamper", pair.id);

            // Wrong message.
            let res = composite
                .verify(b"different message", pairs::pair_verifier(pair))
                .unwrap();
            assert!(!res.all_verified, "pair {} wrong message", pair.id);
        }
    }

    #[test]
    fn every_level_matched_pair_rejects_cross_pair_substitution() {
        // Verify each pair's composite with every OTHER pair's strict
        // verifier: an unrelated pair must never accept it.
        for pair in pairs::LEVEL_MATCHED {
            let classical = ClassicalKey::generate(pair.classical);
            let pq = pq_signer_for(pair);
            let composite = sign_composite_pair(classical.signer(), pq.as_ref(), MESSAGE)
                .expect("pair signing");
            for other in pairs::LEVEL_MATCHED {
                if other == pair {
                    continue;
                }
                let res = composite
                    .verify(MESSAGE, pairs::pair_verifier(other))
                    .unwrap();
                assert!(
                    !res.all_verified,
                    "pair {} composite must fail under pair {}",
                    pair.id, other.id
                );
            }
        }
    }

    #[test]
    fn brainpool_p384_pair_round_trips_and_rejects_tampering() {
        let pair = &pairs::ECDSABP384_MLDSA65;
        let classical = ClassicalKey::generate(pair.classical);
        let pq = pq_signer_for(pair);
        let composite =
            sign_composite_pair(classical.signer(), pq.as_ref(), MESSAGE).expect("pair signing");
        assert_eq!(composite.algorithms(), vec![pair.classical, pair.pq]);
        let ok = composite
            .verify(MESSAGE, pairs::pair_verifier(pair))
            .unwrap();
        assert!(ok.all_verified, "pair {}: {:?}", pair.id, ok.per_component);

        // Wrong message is rejected.
        let res = composite
            .verify(b"different message", pairs::pair_verifier(pair))
            .unwrap();
        assert!(!res.all_verified);
        // Tampered classical component is rejected.
        let mut broken = composite.clone();
        broken.components[0].signature[0] ^= 1;
        let res = broken.verify(MESSAGE, pairs::pair_verifier(pair)).unwrap();
        assert!(!res.all_verified);
        // Tampered PQ component is rejected.
        let mut broken_pq = composite.clone();
        let len = broken_pq.components[1].signature.len();
        broken_pq.components[1].signature[len - 1] ^= 1;
        let res = broken_pq
            .verify(MESSAGE, pairs::pair_verifier(pair))
            .unwrap();
        assert!(!res.all_verified);
        // Cross-algorithm: the brainpoolP512r1 pair verifier must reject
        // this composite, and a brainpoolP512r1 composite must fail under
        // this pair's verifier.
        let cross = composite
            .verify(MESSAGE, pairs::pair_verifier(&pairs::ECDSABP512_MLDSA87))
            .unwrap();
        assert!(!cross.all_verified);
        let other = &pairs::ECDSABP512_MLDSA87;
        let other_classical = ClassicalKey::generate(other.classical);
        let other_pq = pq_signer_for(other);
        let other_composite =
            sign_composite_pair(other_classical.signer(), other_pq.as_ref(), MESSAGE)
                .expect("bp512 pair signing");
        let cross = other_composite
            .verify(MESSAGE, pairs::pair_verifier(pair))
            .unwrap();
        assert!(!cross.all_verified);
    }

    #[test]
    fn brainpool_p512_pair_round_trips_and_rejects_tampering() {
        let pair = &pairs::ECDSABP512_MLDSA87;
        let classical = ClassicalKey::generate(pair.classical);
        let pq = pq_signer_for(pair);
        let composite =
            sign_composite_pair(classical.signer(), pq.as_ref(), MESSAGE).expect("pair signing");
        assert_eq!(composite.algorithms(), vec![pair.classical, pair.pq]);
        let ok = composite
            .verify(MESSAGE, pairs::pair_verifier(pair))
            .unwrap();
        assert!(ok.all_verified, "pair {}: {:?}", pair.id, ok.per_component);

        // Wrong message is rejected.
        let res = composite
            .verify(b"different message", pairs::pair_verifier(pair))
            .unwrap();
        assert!(!res.all_verified);
        // Tampered classical component is rejected.
        let mut broken = composite;
        broken.components[0].signature[0] ^= 1;
        let res = broken.verify(MESSAGE, pairs::pair_verifier(pair)).unwrap();
        assert!(!res.all_verified);
    }

    #[test]
    fn transition_pairs_round_trip() {
        for pair in [pairs::ED25519_MLDSA65, pairs::ECDSAP256_MLDSA65] {
            let classical = ClassicalKey::generate(pair.classical);
            let pq = pq_signer_for(&pair);
            let composite = sign_composite_pair(classical.signer(), pq.as_ref(), MESSAGE)
                .expect("pair signing");
            let ok = composite
                .verify(MESSAGE, pairs::pair_verifier(&pair))
                .unwrap();
            assert!(ok.all_verified, "pair {}: {:?}", pair.id, ok.per_component);
        }
    }

    #[test]
    fn mldsa_signature_lengths_match_parameter_sets() {
        // ML-DSA-65 signature must be rejected by the ML-DSA-87 verifier
        // and vice versa (length gate).
        let msg = b"cross-parameter-set";
        let k65 = MlDsa65Keypair::generate();
        let k87 = MlDsa87Keypair::generate();
        let sig65 = k65.sign(msg);
        let sig87 = k87.sign(msg);
        assert_eq!(sig65.len(), crate::pq::MLDSA65_SIGNATURE_LEN);
        assert_eq!(sig87.len(), crate::pq::MLDSA87_SIGNATURE_LEN);
        assert!(crate::pq::verify_mldsa87(&k65.public_key, msg, &sig65).is_err());
        assert!(crate::pq::verify_mldsa65(&k87.public_key, msg, &sig87).is_err());
    }

    /// PQC-only composite: Ed25519 + SLH-DSA-128s, both PQ-class.
    #[test]
    #[cfg(feature = "pq-slh")]
    fn slh_dsa_pair_round_trips() {
        use ed25519_dalek::rand_core::UnwrapErr;

        let pair = pairs::ED25519_SLHDSA128S;
        let ed = ed25519_dalek::SigningKey::generate(&mut UnwrapErr(getrandom::SysRng));
        let slh = crate::pq::SlhDsa128sKeypair::generate();
        let composite = sign_composite_pair(&ed, &slh, MESSAGE).expect("slh pair signing");
        let ok = composite
            .verify(MESSAGE, pairs::pair_verifier(&pair))
            .unwrap();
        assert!(ok.all_verified, "{:?}", ok.per_component);
        let mut broken = composite;
        broken.components[1].signature[0] ^= 1;
        let res = broken.verify(MESSAGE, pairs::pair_verifier(&pair)).unwrap();
        assert!(!res.all_verified);
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    // Round-trip: build an Ed25519 component, encode to JSON, parse back,
    // verify. Should hold for arbitrary messages.
    proptest! {
        #[test]
        fn ed25519_roundtrip_json_verifies(msg in proptest::collection::vec(any::<u8>(), 0..256)) {
            use ed25519_dalek::SigningKey;
            use ed25519_dalek::rand_core::UnwrapErr;
            let signing = SigningKey::generate(&mut UnwrapErr(getrandom::SysRng));
            let verifying: ed25519_dalek::VerifyingKey = signing.verifying_key();
            let component = build_ed25519_component(&signing, &msg)?;
            let composite = CompositeSignature::new(vec![component]);
            let json = serde_json::to_string(&composite)?;
            let parsed: CompositeSignature = serde_json::from_str(&json)?;
            let result = parsed.verify(&msg, |alg, pk, m, sig| {
                if alg == ED25519 {
                    ed25519_verifier(alg, pk, m, sig)
                } else {
                    Err(format!("unknown algorithm: {alg}"))
                }
            })?;
            prop_assert!(result.all_verified);
            prop_assert_eq!(result.per_component.len(), 1);
            let _ = verifying; // dummy use to silence warning
        }
    }

    // Tamper detection: flipping any bit of the signature or message
    // must cause verification to fail.
    proptest! {
        #[test]
        fn ed25519_tamper_fails(
            msg in proptest::collection::vec(any::<u8>(), 1..256),
            flip_index in 0usize..256,
        ) {
            use ed25519_dalek::SigningKey;
            use ed25519_dalek::rand_core::UnwrapErr;
            let signing = SigningKey::generate(&mut UnwrapErr(getrandom::SysRng));
            let component = build_ed25519_component(&signing, &msg)?;
            let composite = CompositeSignature::new(vec![component]);

            let mut tampered_msg = msg.clone();
            let mut tampered_sig = composite.components[0].signature.clone();
            if flip_index < tampered_msg.len() {
                tampered_msg[flip_index] ^= 0x01;
            } else {
                let sig_idx = flip_index - tampered_msg.len();
                if sig_idx < tampered_sig.len() {
                    tampered_sig[sig_idx] ^= 0x01;
                } else {
                    return Ok(()); // index out of both ranges — skip
                }
            }
            let tampered = CompositeSignature::new(vec![ComponentSignature {
                algorithm: ED25519.to_string(),
                public_key: composite.components[0].public_key.clone(),
                signature: tampered_sig,
            }]);
            let result = tampered.verify(&tampered_msg, |alg, pk, m, sig| {
                if alg == ED25519 {
                    ed25519_verifier(alg, pk, m, sig)
                } else {
                    Err(format!("unknown algorithm: {alg}"))
                }
            })?;
            prop_assert!(!result.all_verified);
        }
    }
}
