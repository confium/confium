//! Checkpoint signing for transparency log tree heads.
//!
//! A **checkpoint** is the log's commitment to its state at a point in
//! time: the tree size, the root hash, and the signing timestamp. This
//! module defines the canonical checkpoint bytes a signature covers and
//! the signer/verifier pair that produces and checks them.
//!
//! # Algorithms
//!
//! [`CheckpointSigner`] is the signer-selection point. `Ed25519`
//! (RFC 8032) is the classical baseline and is always compiled. The
//! post-quantum variants — ML-DSA-65 and ML-DSA-87 (FIPS 204) — live
//! behind the `ml-dsa` cargo feature: the variants exist in every build
//! (so match arms and wire names stay stable) but refuse explicitly
//! with [`CheckpointError::UnsupportedAlgorithm`] when the feature is
//! absent. The refusal is an error, never a silent skip.
//!
//! Keys and signatures use the *standard* byte encodings of each
//! algorithm exactly as the wire formats carry them: 32-byte Ed25519
//! seeds/public keys and 64-byte `R || S` signatures (RFC 8032 §5.2);
//! the FIPS 204 ρ‖t₁ public keys (1952/2592 bytes) and c̃‖z‖h
//! signatures (3309/4627 bytes) for ML-DSA-65/87.
//!
//! # Example
//!
//! ```
//! use confium_transparency::checkpoint::{CheckpointAlgorithm, CheckpointSigner};
//! use confium_transparency::witness::TreeHead;
//! use confium_transparency::{MerkleTree, entry::{ArtifactType, MerkleEntry}};
//! use jiff::Timestamp;
//!
//! let mut tree = MerkleTree::new();
//! tree.append(MerkleEntry::new(0, ArtifactType::CertificateIssuance, [0u8; 32]));
//! let head = TreeHead {
//!     tree_size: tree.len() as u64,
//!     root_hash: tree.root(),
//!     timestamp: Timestamp::now(),
//! };
//!
//! // Sign the checkpoint with ML-DSA-65 (requires the `ml-dsa` feature;
//! // use `CheckpointSigner::generate(CheckpointAlgorithm::Ed25519)`
//! // without it).
//! let signer = CheckpointSigner::generate(CheckpointAlgorithm::Ed25519);
//! let signature = signer.sign_checkpoint(&head).unwrap();
//! let public_key = signer.public_key().unwrap();
//!
//! // A third party verifies against the standard public key.
//! CheckpointAlgorithm::Ed25519
//!     .verify(&public_key, &confium_transparency::checkpoint_bytes(&head), &signature)
//!     .unwrap();
//! ```

use crate::witness::TreeHead;

/// The canonical checkpoint bytes a checkpoint signature covers:
/// `tree_size` (u64 big-endian) ‖ `unix_seconds` (i64 big-endian) ‖
/// `root_hash` (32 bytes) — 48 bytes total.
#[must_use]
pub fn checkpoint_bytes(head: &TreeHead) -> [u8; 48] {
    let mut out = [0u8; 48];
    out[..8].copy_from_slice(&head.tree_size.to_be_bytes());
    out[8..16].copy_from_slice(&head.timestamp.as_second().to_be_bytes());
    out[16..].copy_from_slice(&head.root_hash);
    out
}

/// Which signature algorithm a checkpoint is signed with.
///
/// The enum exists in every build so wire names stay stable; the
/// post-quantum entries refuse explicitly when built without the
/// `ml-dsa` feature (see [`CheckpointAlgorithm::unsupported`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum CheckpointAlgorithm {
    /// Ed25519 (RFC 8032) — the classical baseline, always compiled.
    #[serde(rename = "ed25519")]
    Ed25519,
    /// ML-DSA-65 (FIPS 204, category 3). Requires the `ml-dsa` feature.
    #[serde(rename = "mldsa65")]
    MlDsa65,
    /// ML-DSA-87 (FIPS 204, category 5). Requires the `ml-dsa` feature.
    #[serde(rename = "mldsa87")]
    MlDsa87,
}

impl CheckpointAlgorithm {
    /// Every checkpoint signature algorithm this crate knows.
    pub const ALL: [CheckpointAlgorithm; 3] = [
        CheckpointAlgorithm::Ed25519,
        CheckpointAlgorithm::MlDsa65,
        CheckpointAlgorithm::MlDsa87,
    ];

    /// The algorithm's wire name (`"ed25519"`, `"ML-DSA-65"`,
    /// `"ML-DSA-87"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            CheckpointAlgorithm::Ed25519 => "ed25519",
            CheckpointAlgorithm::MlDsa65 => "ML-DSA-65",
            CheckpointAlgorithm::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Resolve an algorithm from its wire name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<CheckpointAlgorithm> {
        CheckpointAlgorithm::ALL
            .into_iter()
            .find(|a| a.name() == name)
    }

    /// Length in bytes of the standard-encoded public key.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            CheckpointAlgorithm::Ed25519 => 32,
            CheckpointAlgorithm::MlDsa65 => 1952,
            CheckpointAlgorithm::MlDsa87 => 2592,
        }
    }

    /// Length in bytes of the standard-encoded signature.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            CheckpointAlgorithm::Ed25519 => 64,
            CheckpointAlgorithm::MlDsa65 => 3309,
            CheckpointAlgorithm::MlDsa87 => 4627,
        }
    }

    /// The algorithm this build cannot verify — `Some` only when built
    /// without the `ml-dsa` feature and this entry is post-quantum.
    /// Check it (or just call [`CheckpointAlgorithm::verify`] and match
    /// on [`CheckpointError::UnsupportedAlgorithm`]) so a missing
    /// feature is an explicit refusal, never a silent skip.
    #[must_use]
    pub const fn unsupported(self) -> Option<&'static str> {
        match self {
            CheckpointAlgorithm::Ed25519 => None,
            #[cfg(feature = "ml-dsa")]
            CheckpointAlgorithm::MlDsa65 | CheckpointAlgorithm::MlDsa87 => None,
            #[cfg(not(feature = "ml-dsa"))]
            CheckpointAlgorithm::MlDsa65 => Some("ML-DSA-65"),
            #[cfg(not(feature = "ml-dsa"))]
            CheckpointAlgorithm::MlDsa87 => Some("ML-DSA-87"),
        }
    }

    /// Verify a checkpoint signature against the standard-encoded
    /// public key, dispatching on this algorithm.
    ///
    /// # Errors
    ///
    /// [`CheckpointError::UnsupportedAlgorithm`] when built without the
    /// `ml-dsa` feature and this is a post-quantum entry;
    /// [`CheckpointError::InvalidPublicKey`] / [`CheckpointError::InvalidSignature`]
    /// for malformed encodings; [`CheckpointError::VerificationFailed`]
    /// when the signature does not verify.
    pub fn verify(
        self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CheckpointError> {
        if let Some(missing) = self.unsupported() {
            return Err(CheckpointError::UnsupportedAlgorithm(missing));
        }
        if public_key.len() != self.public_key_len() {
            return Err(CheckpointError::InvalidPublicKey {
                set: self.name(),
                expected: self.public_key_len(),
                found: public_key.len(),
            });
        }
        if signature.len() != self.signature_len() {
            return Err(CheckpointError::InvalidSignature {
                set: self.name(),
                expected: self.signature_len(),
                found: signature.len(),
            });
        }
        match self {
            CheckpointAlgorithm::Ed25519 => verify_ed25519(public_key, message, signature),
            #[cfg(feature = "ml-dsa")]
            CheckpointAlgorithm::MlDsa65 => {
                verify_mldsa::<ml_dsa::MlDsa65>(public_key, message, signature)
            }
            #[cfg(feature = "ml-dsa")]
            CheckpointAlgorithm::MlDsa87 => {
                verify_mldsa::<ml_dsa::MlDsa87>(public_key, message, signature)
            }
            // Unreachable: `unsupported()` already refused above.
            #[cfg(not(feature = "ml-dsa"))]
            CheckpointAlgorithm::MlDsa65 | CheckpointAlgorithm::MlDsa87 => {
                Err(CheckpointError::UnsupportedAlgorithm(
                    CheckpointAlgorithm::unsupported(self).unwrap_or("ML-DSA"),
                ))
            }
        }
    }
}

/// Errors from checkpoint signing and verification.
#[derive(Debug, thiserror::Error)]
pub enum CheckpointError {
    /// The algorithm needs the `ml-dsa` cargo feature, which was not
    /// compiled in.
    #[error("algorithm {0} requires the `ml-dsa` cargo feature, which was not compiled in")]
    UnsupportedAlgorithm(&'static str),
    /// The public key bytes are not a valid key for this algorithm.
    #[error("invalid {set} public key: expected {expected} bytes, got {found}")]
    InvalidPublicKey {
        /// The algorithm name (e.g. `"ML-DSA-65"`).
        set: &'static str,
        /// The expected encoded-key length.
        expected: usize,
        /// The length that was supplied.
        found: usize,
    },
    /// The signature bytes are not a valid encoding for this algorithm.
    #[error("invalid {set} signature: expected {expected} bytes, got {found}")]
    InvalidSignature {
        /// The algorithm name (e.g. `"ML-DSA-65"`).
        set: &'static str,
        /// The expected encoded-signature length.
        expected: usize,
        /// The length that was supplied.
        found: usize,
    },
    /// The signature does not verify over this message and key.
    #[error("{set} signature verification failed")]
    VerificationFailed {
        /// The algorithm name (e.g. `"ML-DSA-65"`).
        set: &'static str,
    },
}

/// The checkpoint signer selection point: pick a variant, sign
/// checkpoints with it.
///
/// The post-quantum variants carry the 32-byte FIPS 204 seed (ξ) and
/// expand it only when signing — which requires the `ml-dsa` feature.
/// Without the feature they refuse explicitly with
/// [`CheckpointError::UnsupportedAlgorithm`]; the Ed25519 variant is
/// always available.
#[derive(Debug, Clone)]
pub enum CheckpointSigner {
    /// Ed25519 (RFC 8032) — the classical baseline, always compiled.
    Ed25519(ed25519_dalek::SigningKey),
    /// ML-DSA-65 (FIPS 204, category 3), holding the 32-byte seed.
    /// Signing requires the `ml-dsa` feature.
    MlDsa65([u8; 32]),
    /// ML-DSA-87 (FIPS 204, category 5), holding the 32-byte seed.
    /// Signing requires the `ml-dsa` feature.
    MlDsa87([u8; 32]),
}

impl CheckpointSigner {
    /// Generate a fresh signer for `algorithm` from the OS RNG.
    pub fn generate(algorithm: CheckpointAlgorithm) -> CheckpointSigner {
        let mut seed = [0u8; 32];
        use rand_core::RngCore as _;
        rand_core::OsRng.fill_bytes(&mut seed);
        CheckpointSigner::from_seed(algorithm, &seed)
    }

    /// Build a signer from a 32-byte seed: the Ed25519 secret scalar
    /// (RFC 8032 §5.1.5) or the ML-DSA seed ξ (FIPS 204 §5.1) for the
    /// post-quantum variants.
    #[must_use]
    pub fn from_seed(algorithm: CheckpointAlgorithm, seed: &[u8; 32]) -> CheckpointSigner {
        match algorithm {
            CheckpointAlgorithm::Ed25519 => {
                CheckpointSigner::Ed25519(ed25519_dalek::SigningKey::from_bytes(seed))
            }
            CheckpointAlgorithm::MlDsa65 => CheckpointSigner::MlDsa65(*seed),
            CheckpointAlgorithm::MlDsa87 => CheckpointSigner::MlDsa87(*seed),
        }
    }

    /// The algorithm this signer uses.
    #[must_use]
    pub const fn algorithm(&self) -> CheckpointAlgorithm {
        match self {
            CheckpointSigner::Ed25519(_) => CheckpointAlgorithm::Ed25519,
            CheckpointSigner::MlDsa65(_) => CheckpointAlgorithm::MlDsa65,
            CheckpointSigner::MlDsa87(_) => CheckpointAlgorithm::MlDsa87,
        }
    }

    /// The algorithm's wire name.
    #[must_use]
    pub const fn algorithm_name(&self) -> &'static str {
        self.algorithm().name()
    }

    /// The standard-encoded public key verifiers should pin.
    ///
    /// # Errors
    ///
    /// [`CheckpointError::UnsupportedAlgorithm`] for the post-quantum
    /// variants when built without the `ml-dsa` feature (key expansion
    /// from the seed needs the FIPS 204 implementation).
    pub fn public_key(&self) -> Result<Vec<u8>, CheckpointError> {
        match self {
            CheckpointSigner::Ed25519(sk) => Ok(sk.verifying_key().to_bytes().to_vec()),
            #[cfg(feature = "ml-dsa")]
            CheckpointSigner::MlDsa65(seed) => Ok(ml_dsa_verifying_key::<ml_dsa::MlDsa65>(seed)),
            #[cfg(feature = "ml-dsa")]
            CheckpointSigner::MlDsa87(seed) => Ok(ml_dsa_verifying_key::<ml_dsa::MlDsa87>(seed)),
            #[cfg(not(feature = "ml-dsa"))]
            CheckpointSigner::MlDsa65(_) | CheckpointSigner::MlDsa87(_) => Err(
                CheckpointError::UnsupportedAlgorithm(self.algorithm().name()),
            ),
        }
    }

    /// Sign `message` (the checkpoint bytes), returning the
    /// standard-encoded signature. Ed25519 signs deterministically per
    /// RFC 8032; ML-DSA signs deterministically per FIPS 204.
    ///
    /// # Errors
    ///
    /// [`CheckpointError::UnsupportedAlgorithm`] for the post-quantum
    /// variants when built without the `ml-dsa` feature.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CheckpointError> {
        match self {
            CheckpointSigner::Ed25519(sk) => {
                use ed25519_dalek::Signer as _;
                Ok(sk.sign(message).to_bytes().to_vec())
            }
            #[cfg(feature = "ml-dsa")]
            CheckpointSigner::MlDsa65(seed) => Ok(ml_dsa_sign::<ml_dsa::MlDsa65>(seed, message)),
            #[cfg(feature = "ml-dsa")]
            CheckpointSigner::MlDsa87(seed) => Ok(ml_dsa_sign::<ml_dsa::MlDsa87>(seed, message)),
            #[cfg(not(feature = "ml-dsa"))]
            CheckpointSigner::MlDsa65(_) | CheckpointSigner::MlDsa87(_) => Err(
                CheckpointError::UnsupportedAlgorithm(self.algorithm().name()),
            ),
        }
    }

    /// Sign the canonical [`checkpoint_bytes`] of a tree head.
    ///
    /// # Errors
    ///
    /// See [`CheckpointSigner::sign`].
    pub fn sign_checkpoint(&self, head: &TreeHead) -> Result<Vec<u8>, CheckpointError> {
        self.sign(&checkpoint_bytes(head))
    }
}

/// Verify an Ed25519 signature over the standard 32-byte public key and
/// 64-byte `R || S` signature. Length checks already happened in
/// [`CheckpointAlgorithm::verify`].
fn verify_ed25519(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CheckpointError> {
    use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};

    let pk: [u8; 32] = public_key
        .try_into()
        .map_err(|_| CheckpointError::InvalidPublicKey {
            set: "ed25519",
            expected: 32,
            found: public_key.len(),
        })?;
    let vk = VerifyingKey::from_bytes(&pk).map_err(|_| CheckpointError::InvalidPublicKey {
        set: "ed25519",
        expected: 32,
        found: public_key.len(),
    })?;
    let sig_bytes: [u8; 64] =
        signature
            .try_into()
            .map_err(|_| CheckpointError::InvalidSignature {
                set: "ed25519",
                expected: 64,
                found: signature.len(),
            })?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify(message, &sig)
        .map_err(|_| CheckpointError::VerificationFailed { set: "ed25519" })
}

/// Local view of an `ml-dsa` parameter set: its FIPS 204 wire name and
/// standard-encoded sizes, tied to the crate's own parameter types
/// (same shape as `confium-composite` and `confium-pki`).
#[cfg(feature = "ml-dsa")]
trait MlDsaSet: ml_dsa::MlDsaParams {
    /// The parameter-set name (e.g. `"ML-DSA-65"`).
    const SET_NAME: &'static str;
    /// Encoded public-key length in bytes (ρ‖t₁).
    const PUBLIC_KEY_LEN: usize;
    /// Encoded signature length in bytes (c̃‖z‖h).
    const SIGNATURE_LEN: usize;
}

#[cfg(feature = "ml-dsa")]
impl MlDsaSet for ml_dsa::MlDsa65 {
    const SET_NAME: &'static str = "ML-DSA-65";
    const PUBLIC_KEY_LEN: usize = 1952;
    const SIGNATURE_LEN: usize = 3309;
}

#[cfg(feature = "ml-dsa")]
impl MlDsaSet for ml_dsa::MlDsa87 {
    const SET_NAME: &'static str = "ML-DSA-87";
    const PUBLIC_KEY_LEN: usize = 2592;
    const SIGNATURE_LEN: usize = 4627;
}

/// The standard-encoded (ρ‖t₁) verifying key for an ML-DSA seed.
#[cfg(feature = "ml-dsa")]
fn ml_dsa_verifying_key<P: MlDsaSet>(seed: &[u8; 32]) -> Vec<u8> {
    use ml_dsa::Keypair as _;
    ml_dsa::SigningKey::<P>::from_seed(&(*seed).into())
        .verifying_key()
        .encode()
        .to_vec()
}

/// The deterministic FIPS 204 signature over `message`, standard
/// c̃‖z‖h encoded.
#[cfg(feature = "ml-dsa")]
fn ml_dsa_sign<P: MlDsaSet>(seed: &[u8; 32], message: &[u8]) -> Vec<u8> {
    use ml_dsa::Signer as _;
    ml_dsa::SigningKey::<P>::from_seed(&(*seed).into())
        .sign(message)
        .encode()
        .to_vec()
}

/// Verify ML-DSA over the standard-encoded key and signature (pure
/// ML-DSA per FIPS 204 §5.3: empty context).
#[cfg(feature = "ml-dsa")]
fn verify_mldsa<P: MlDsaSet>(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CheckpointError> {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, Signature, VerifyingKey};

    let encoded_vk: EncodedVerifyingKey<P> =
        public_key
            .try_into()
            .map_err(|_| CheckpointError::InvalidPublicKey {
                set: P::SET_NAME,
                expected: P::PUBLIC_KEY_LEN,
                found: public_key.len(),
            })?;
    let vk = VerifyingKey::<P>::decode(&encoded_vk);
    let encoded_sig: EncodedSignature<P> =
        signature
            .try_into()
            .map_err(|_| CheckpointError::InvalidSignature {
                set: P::SET_NAME,
                expected: P::SIGNATURE_LEN,
                found: signature.len(),
            })?;
    let Some(sig) = Signature::<P>::decode(&encoded_sig) else {
        return Err(CheckpointError::InvalidSignature {
            set: P::SET_NAME,
            expected: P::SIGNATURE_LEN,
            found: signature.len(),
        });
    };
    if vk.verify_with_context(message, &[], &sig) {
        Ok(())
    } else {
        Err(CheckpointError::VerificationFailed { set: P::SET_NAME })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::witness::TreeHead;
    use jiff::Timestamp;

    fn head() -> TreeHead {
        TreeHead {
            tree_size: 42,
            root_hash: [7u8; 32],
            timestamp: Timestamp::UNIX_EPOCH,
        }
    }

    #[test]
    fn checkpoint_bytes_layout_is_stable() {
        let bytes = checkpoint_bytes(&head());
        assert_eq!(bytes.len(), 48);
        assert_eq!(&bytes[..8], &42u64.to_be_bytes());
        assert_eq!(&bytes[8..16], &0i64.to_be_bytes());
        assert_eq!(&bytes[16..], &[7u8; 32]);
        // Deterministic across calls.
        assert_eq!(bytes, checkpoint_bytes(&head()));
        // A different head produces different bytes.
        let mut other = head();
        other.tree_size = 43;
        assert_ne!(bytes, checkpoint_bytes(&other));
    }

    #[test]
    fn algorithm_metadata_and_names() {
        for alg in CheckpointAlgorithm::ALL {
            assert_eq!(CheckpointAlgorithm::from_name(alg.name()), Some(alg));
        }
        assert_eq!(CheckpointAlgorithm::from_name("RSA"), None);
        assert_eq!(CheckpointAlgorithm::Ed25519.public_key_len(), 32);
        assert_eq!(CheckpointAlgorithm::Ed25519.signature_len(), 64);
        assert_eq!(CheckpointAlgorithm::MlDsa65.public_key_len(), 1952);
        assert_eq!(CheckpointAlgorithm::MlDsa65.signature_len(), 3309);
        assert_eq!(CheckpointAlgorithm::MlDsa87.public_key_len(), 2592);
        assert_eq!(CheckpointAlgorithm::MlDsa87.signature_len(), 4627);
    }

    #[test]
    fn ed25519_sign_verify_round_trip() {
        let signer = CheckpointSigner::from_seed(CheckpointAlgorithm::Ed25519, &[1u8; 32]);
        let pk = signer.public_key().unwrap();
        assert_eq!(pk.len(), 32);
        let bytes = checkpoint_bytes(&head());
        let sig = signer.sign(&bytes).unwrap();
        assert_eq!(sig.len(), 64);
        // Deterministic (RFC 8032): same seed, same signature.
        let again = CheckpointSigner::from_seed(CheckpointAlgorithm::Ed25519, &[1u8; 32])
            .sign(&bytes)
            .unwrap();
        assert_eq!(sig, again);
        CheckpointAlgorithm::Ed25519
            .verify(&pk, &bytes, &sig)
            .unwrap();
    }

    #[test]
    fn ed25519_rejects_tampering_and_wrong_keys() {
        let signer = CheckpointSigner::generate(CheckpointAlgorithm::Ed25519);
        let pk = signer.public_key().unwrap();
        let bytes = checkpoint_bytes(&head());
        let sig = signer.sign(&bytes).unwrap();

        // Tampered checkpoint bytes.
        let mut tampered = bytes;
        tampered[20] ^= 0x01;
        assert!(
            CheckpointAlgorithm::Ed25519
                .verify(&pk, &tampered, &sig)
                .is_err()
        );

        // Tampered signature.
        let mut bad_sig = sig.clone();
        bad_sig[10] ^= 0x01;
        assert!(
            CheckpointAlgorithm::Ed25519
                .verify(&pk, &bytes, &bad_sig)
                .is_err()
        );

        // Wrong public key.
        let other = CheckpointSigner::generate(CheckpointAlgorithm::Ed25519);
        assert!(
            CheckpointAlgorithm::Ed25519
                .verify(&other.public_key().unwrap(), &bytes, &sig)
                .is_err()
        );

        // Wrong lengths rejected before any crypto runs.
        assert!(matches!(
            CheckpointAlgorithm::Ed25519.verify(&pk[..31], &bytes, &sig),
            Err(CheckpointError::InvalidPublicKey { .. })
        ));
        assert!(matches!(
            CheckpointAlgorithm::Ed25519.verify(&pk, &bytes, &sig[..63]),
            Err(CheckpointError::InvalidSignature { .. })
        ));
    }

    #[cfg(feature = "ml-dsa")]
    fn round_trip(algorithm: CheckpointAlgorithm) {
        let signer = CheckpointSigner::from_seed(algorithm, &[3u8; 32]);
        let pk = signer.public_key().unwrap();
        assert_eq!(pk.len(), algorithm.public_key_len());
        let bytes = checkpoint_bytes(&head());
        let sig = signer.sign(&bytes).unwrap();
        assert_eq!(sig.len(), algorithm.signature_len());
        // Deterministic (FIPS 204): same seed, same signature.
        let again = CheckpointSigner::from_seed(algorithm, &[3u8; 32])
            .sign(&bytes)
            .unwrap();
        assert_eq!(sig, again);
        algorithm.verify(&pk, &bytes, &sig).unwrap();

        // Tampered checkpoint bytes rejected.
        let mut tampered = bytes;
        tampered[0] ^= 0x01;
        assert!(algorithm.verify(&pk, &tampered, &sig).is_err());
        // Tampered signature rejected.
        let mut bad_sig = sig.clone();
        bad_sig[100] ^= 0x01;
        assert!(algorithm.verify(&pk, &bytes, &bad_sig).is_err());
        // Wrong key rejected.
        let other = CheckpointSigner::generate(algorithm);
        assert!(
            algorithm
                .verify(&other.public_key().unwrap(), &bytes, &sig)
                .is_err()
        );
    }

    #[cfg(feature = "ml-dsa")]
    #[test]
    fn ml_dsa_65_sign_verify_round_trip() {
        round_trip(CheckpointAlgorithm::MlDsa65);
    }

    #[cfg(feature = "ml-dsa")]
    #[test]
    fn ml_dsa_87_sign_verify_round_trip() {
        round_trip(CheckpointAlgorithm::MlDsa87);
    }

    #[cfg(feature = "ml-dsa")]
    #[test]
    fn generate_produces_distinct_keys_per_algorithm() {
        for algorithm in CheckpointAlgorithm::ALL {
            let signer = CheckpointSigner::generate(algorithm);
            assert_eq!(signer.algorithm(), algorithm);
            assert_eq!(signer.algorithm_name(), algorithm.name());
            assert_eq!(
                signer.public_key().unwrap().len(),
                algorithm.public_key_len()
            );
        }
    }

    #[cfg(not(feature = "ml-dsa"))]
    #[test]
    fn ml_dsa_refuses_explicitly_without_the_feature() {
        for algorithm in [CheckpointAlgorithm::MlDsa65, CheckpointAlgorithm::MlDsa87] {
            assert_eq!(
                algorithm.unsupported(),
                Some(algorithm.name()),
                "post-quantum entries must report the missing feature"
            );
            let bytes = checkpoint_bytes(&head());
            let signer = CheckpointSigner::from_seed(algorithm, &[3u8; 32]);
            // Signing, key export, and verification all refuse with the
            // named feature — never a silent skip.
            assert!(matches!(
                signer.sign(&bytes),
                Err(CheckpointError::UnsupportedAlgorithm(_))
            ));
            assert!(matches!(
                signer.public_key(),
                Err(CheckpointError::UnsupportedAlgorithm(_))
            ));
            assert!(matches!(
                signer.sign_checkpoint(&head()),
                Err(CheckpointError::UnsupportedAlgorithm(_))
            ));
            assert!(matches!(
                algorithm.verify(&[0u8; 1952], &bytes, &[0u8; 3309]),
                Err(CheckpointError::UnsupportedAlgorithm(_))
            ));
        }
        // The classical baseline is unaffected.
        assert_eq!(CheckpointAlgorithm::Ed25519.unsupported(), None);
    }

    #[cfg(feature = "ml-dsa")]
    #[test]
    fn ml_dsa_is_supported_with_the_feature() {
        for algorithm in [CheckpointAlgorithm::MlDsa65, CheckpointAlgorithm::MlDsa87] {
            assert_eq!(algorithm.unsupported(), None);
        }
    }

    #[test]
    fn sign_checkpoint_matches_sign_over_checkpoint_bytes() {
        let signer = CheckpointSigner::generate(CheckpointAlgorithm::Ed25519);
        let head = head();
        let via_helper = signer.sign_checkpoint(&head).unwrap();
        let via_bytes = signer.sign(&checkpoint_bytes(&head)).unwrap();
        assert_eq!(via_helper, via_bytes);
    }
}
