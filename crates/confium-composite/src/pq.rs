//! Post-quantum signature support: ML-DSA (FIPS 204) and SLH-DSA (FIPS 205).
//!
//! Real verification and keypair generation through the RustCrypto
//! `ml-dsa` crate, feature-gated via `pq`: all three FIPS 204 parameter
//! sets (ML-DSA-44/65/87) have verify + keygen + sign paths. The
//! classical side of the composite signature (Ed25519, ECDSA
//! P-256/P-384/P-521, Ed448) remains always-on; with `--features pq` the
//! transition verifier additionally accepts ML-DSA-44/65/87 components,
//! enabling the classical+PQC transition composite (SIGNATIF §9.4:
//! AND-composition, all components must verify).
//!
//! Key sizes (FIPS 204):
//!
//! | Parameter set | Category | Public key | Signature |
//! |---------------|---------:|-----------:|----------:|
//! | ML-DSA-44     | 2 (128-bit) | 1312 B | 2420 B |
//! | ML-DSA-65     | 3 (192-bit) | 1952 B | 3309 B |
//! | ML-DSA-87     | 5 (256-bit) | 2592 B | 4627 B |

#[cfg(feature = "pq")]
mod mldsa {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
    use ml_dsa::{Signature, SigningKey, VerifyingKey};

    use crate::{ComponentSignature, ComponentSigner, CompositeError};

    /// Minimum security strength: signatures below ML-DSA-44 are not
    /// accepted (SIGNATIF `minimum-security-parameters`: 128 bits).
    pub const MIN_SECURITY_STRENGTH_BITS: u32 = 128;

    /// The ML-DSA-44 public-key size in bytes (FIPS 204).
    pub const MLDSA44_PUBLIC_KEY_LEN: usize = 1312;
    /// The ML-DSA-44 signature size in bytes (FIPS 204).
    pub const MLDSA44_SIGNATURE_LEN: usize = 2420;
    /// The ML-DSA-65 public-key size in bytes (FIPS 204).
    pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
    /// The ML-DSA-65 signature size in bytes (FIPS 204).
    pub const MLDSA65_SIGNATURE_LEN: usize = 3309;
    /// The ML-DSA-87 public-key size in bytes (FIPS 204).
    pub const MLDSA87_PUBLIC_KEY_LEN: usize = 2592;
    /// The ML-DSA-87 signature size in bytes (FIPS 204).
    pub const MLDSA87_SIGNATURE_LEN: usize = 4627;

    /// Local view of an ml-dsa parameter set: its wire name and encoded
    /// sizes, on top of the crate's [`MlDsaParams`].
    pub trait MlDsaSet: MlDsaParams {
        /// The algorithm identifier (e.g. `"ML-DSA-65"`).
        const NAME: &'static str;
        /// Encoded public-key length in bytes.
        const PUBLIC_KEY_LEN: usize;
        /// Encoded signature length in bytes.
        const SIGNATURE_LEN: usize;
    }

    impl MlDsaSet for MlDsa44 {
        const NAME: &'static str = crate::MLDSA44;
        const PUBLIC_KEY_LEN: usize = MLDSA44_PUBLIC_KEY_LEN;
        const SIGNATURE_LEN: usize = MLDSA44_SIGNATURE_LEN;
    }

    impl MlDsaSet for MlDsa65 {
        const NAME: &'static str = crate::MLDSA65;
        const PUBLIC_KEY_LEN: usize = MLDSA65_PUBLIC_KEY_LEN;
        const SIGNATURE_LEN: usize = MLDSA65_SIGNATURE_LEN;
    }

    impl MlDsaSet for MlDsa87 {
        const NAME: &'static str = crate::MLDSA87;
        const PUBLIC_KEY_LEN: usize = MLDSA87_PUBLIC_KEY_LEN;
        const SIGNATURE_LEN: usize = MLDSA87_SIGNATURE_LEN;
    }

    /// Errors from the post-quantum verifier.
    #[derive(Debug, thiserror::Error)]
    pub enum PqError {
        /// The public key bytes are not a valid key for this parameter set.
        #[error("invalid {set} public key: expected {expected} bytes, got {found}")]
        InvalidPublicKey {
            /// The parameter-set name (e.g. `"ML-DSA-44"`).
            set: &'static str,
            /// The expected encoded length in bytes.
            expected: usize,
            /// The length that was supplied.
            found: usize,
        },
        /// The signature bytes are not a valid signature for this
        /// parameter set.
        #[error("invalid {set} signature: expected {expected} bytes, got {found}")]
        InvalidSignature {
            /// The parameter-set name (e.g. `"ML-DSA-44"`).
            set: &'static str,
            /// The expected encoded length in bytes.
            expected: usize,
            /// The length that was supplied.
            found: usize,
        },
        /// The signature did not verify.
        #[error("{set} signature verification failed")]
        VerificationFailed {
            /// The parameter-set name (e.g. `"ML-DSA-44"`).
            set: &'static str,
        },
    }

    /// Verify an ML-DSA signature, generic over the parameter set.
    ///
    /// `public_key` is the raw encoded ML-DSA public key, `message` the
    /// signed content, `signature` the raw encoded signature.
    ///
    /// # Errors
    ///
    /// Size errors for malformed inputs;
    /// [`PqError::VerificationFailed`] when the signature does not verify.
    pub fn verify_mldsa_detailed<P: MlDsaSet>(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), PqError> {
        if public_key.len() != P::PUBLIC_KEY_LEN {
            return Err(PqError::InvalidPublicKey {
                set: P::NAME,
                expected: P::PUBLIC_KEY_LEN,
                found: public_key.len(),
            });
        }
        if signature.len() != P::SIGNATURE_LEN {
            return Err(PqError::InvalidSignature {
                set: P::NAME,
                expected: P::SIGNATURE_LEN,
                found: signature.len(),
            });
        }
        let encoded_vk: EncodedVerifyingKey<P> =
            public_key
                .try_into()
                .map_err(|_| PqError::InvalidPublicKey {
                    set: P::NAME,
                    expected: P::PUBLIC_KEY_LEN,
                    found: public_key.len(),
                })?;
        let vk = VerifyingKey::<P>::decode(&encoded_vk);
        let encoded_sig: EncodedSignature<P> =
            signature
                .try_into()
                .map_err(|_| PqError::InvalidSignature {
                    set: P::NAME,
                    expected: P::SIGNATURE_LEN,
                    found: signature.len(),
                })?;
        let sig = Signature::<P>::decode(&encoded_sig).ok_or(PqError::InvalidSignature {
            set: P::NAME,
            expected: P::SIGNATURE_LEN,
            found: signature.len(),
        })?;
        use ml_dsa::signature::Verifier as _;
        vk.verify(message, &sig)
            .map_err(|_| PqError::VerificationFailed { set: P::NAME })
    }

    /// Verify an ML-DSA-44 signature (`String` errors, matching the
    /// 0.4.x convention; the structured variant is
    /// [`verify_mldsa44_detailed`]).
    ///
    /// # Errors
    ///
    /// Human-readable errors for wrong sizes and verification failures.
    pub fn verify_mldsa44(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), String> {
        verify_mldsa_detailed::<MlDsa44>(public_key, message, signature).map_err(|e| e.to_string())
    }

    /// Verify an ML-DSA-44 signature with structured errors.
    ///
    /// # Errors
    ///
    /// Size errors for malformed inputs;
    /// [`PqError::VerificationFailed`] when the signature does not verify.
    pub fn verify_mldsa44_detailed(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), PqError> {
        verify_mldsa_detailed::<MlDsa44>(public_key, message, signature)
    }

    /// Verify an ML-DSA-65 signature (`String` errors, matching the
    /// 0.4.x convention; the structured variant is
    /// [`verify_mldsa65_detailed`]).
    ///
    /// # Errors
    ///
    /// Human-readable errors for wrong sizes and verification failures.
    pub fn verify_mldsa65(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), String> {
        verify_mldsa_detailed::<MlDsa65>(public_key, message, signature).map_err(|e| e.to_string())
    }

    /// Verify an ML-DSA-65 signature with structured errors.
    ///
    /// # Errors
    ///
    /// Size errors for malformed inputs;
    /// [`PqError::VerificationFailed`] when the signature does not verify.
    pub fn verify_mldsa65_detailed(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), PqError> {
        verify_mldsa_detailed::<MlDsa65>(public_key, message, signature)
    }

    /// Verify an ML-DSA-87 signature (`String` errors, matching the
    /// 0.4.x convention; the structured variant is
    /// [`verify_mldsa87_detailed`]).
    ///
    /// # Errors
    ///
    /// Human-readable errors for wrong sizes and verification failures.
    pub fn verify_mldsa87(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), String> {
        verify_mldsa_detailed::<MlDsa87>(public_key, message, signature).map_err(|e| e.to_string())
    }

    /// Verify an ML-DSA-87 signature with structured errors.
    ///
    /// # Errors
    ///
    /// Size errors for malformed inputs;
    /// [`PqError::VerificationFailed`] when the signature does not verify.
    pub fn verify_mldsa87_detailed(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), PqError> {
        verify_mldsa_detailed::<MlDsa87>(public_key, message, signature)
    }

    /// An ML-DSA keypair, generic over the parameter set
    /// (type aliases: [`MlDsa44Keypair`], [`MlDsa65Keypair`],
    /// [`MlDsa87Keypair`]).
    #[derive(Debug, Clone)]
    pub struct MlDsaKeypair<P: MlDsaSet> {
        /// The raw public key (parameter-set specific length).
        pub public_key: Vec<u8>,
        signing: SigningKey<P>,
    }

    /// An ML-DSA-44 keypair (FIPS 204, category 2 — 128-bit class).
    pub type MlDsa44Keypair = MlDsaKeypair<MlDsa44>;
    /// An ML-DSA-65 keypair (FIPS 204, category 3 — 192-bit class).
    pub type MlDsa65Keypair = MlDsaKeypair<MlDsa65>;
    /// An ML-DSA-87 keypair (FIPS 204, category 5 — 256-bit class).
    pub type MlDsa87Keypair = MlDsaKeypair<MlDsa87>;

    impl<P: MlDsaSet> MlDsaKeypair<P> {
        /// Generate a fresh keypair from the OS RNG.
        pub fn generate() -> Self {
            use rand_core::RngCore as _;
            let mut seed = [0u8; 32];
            rand_core::OsRng.fill_bytes(&mut seed);
            Self::from_seed(&seed)
        }

        /// Derive a keypair deterministically from a 32-byte seed
        /// (FIPS 204 §5.5.1 seed expansion).
        pub fn from_seed(seed: &[u8; 32]) -> Self {
            let signing = SigningKey::<P>::from_seed(&(*seed).into());
            use ml_dsa::signature::Keypair as _;
            let public_key = signing.verifying_key().encode().to_vec();
            Self {
                public_key,
                signing,
            }
        }

        /// Sign a message.
        pub fn sign(&self, message: &[u8]) -> Vec<u8> {
            use ml_dsa::signature::Signer as _;
            self.signing.sign(message).encode().to_vec()
        }

        /// Verify a signature produced by this keypair.
        ///
        /// # Errors
        ///
        /// Propagates verification errors.
        pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), PqError> {
            verify_mldsa_detailed::<P>(&self.public_key, message, signature)
        }
    }

    impl<P: MlDsaSet> ComponentSigner for MlDsaKeypair<P> {
        fn algorithm(&self) -> &'static str {
            P::NAME
        }

        fn sign_component(&self, message: &[u8]) -> Result<ComponentSignature, CompositeError> {
            Ok(ComponentSignature {
                algorithm: P::NAME.into(),
                public_key: self.public_key.clone(),
                signature: self.sign(message),
            })
        }
    }

    #[cfg(all(test, feature = "pq"))]
    mod tests {

        use super::*;
        use crate::{MLDSA65, transition_verifier};

        #[test]
        fn generate_sign_verify_round_trip() {
            let kp = MlDsa65Keypair::generate();
            assert_eq!(kp.public_key.len(), MLDSA65_PUBLIC_KEY_LEN);
            let msg = b"confium signatif pq transition";
            let sig = kp.sign(msg);
            assert_eq!(sig.len(), MLDSA65_SIGNATURE_LEN);
            assert!(kp.verify(msg, &sig).is_ok());
            assert!(kp.verify(b"tampered", &sig).is_err());
            let mut bad = sig.clone();
            bad[10] ^= 1;
            assert!(kp.verify(msg, &bad).is_err());
        }

        #[test]
        fn parameter_set_keygen_sign_verify() {
            fn round_trip<P: MlDsaSet>(msg: &[u8]) {
                let kp = MlDsaKeypair::<P>::generate();
                assert_eq!(kp.public_key.len(), P::PUBLIC_KEY_LEN, "{} pk len", P::NAME);
                let sig = kp.sign(msg);
                assert_eq!(sig.len(), P::SIGNATURE_LEN, "{} sig len", P::NAME);
                assert!(kp.verify(msg, &sig).is_ok(), "{} must verify", P::NAME);
                assert!(kp.verify(b"tampered", &sig).is_err());
                // Cross-set rejection: a DIFFERENT parameter set's
                // verifier must reject this key/signature by size alone.
                let cross = if P::NAME == <MlDsa44 as MlDsaSet>::NAME {
                    verify_mldsa_detailed::<MlDsa87>(&kp.public_key, msg, &sig)
                } else {
                    verify_mldsa_detailed::<MlDsa44>(&kp.public_key, msg, &sig)
                };
                let err = cross.expect_err("cross-set verify must fail");
                let found = match err {
                    PqError::InvalidPublicKey { found, .. }
                    | PqError::InvalidSignature { found, .. } => found,
                    other => panic!("expected a size error, got {other}"),
                };
                assert!(
                    found == P::PUBLIC_KEY_LEN || found == P::SIGNATURE_LEN,
                    "cross-set error must report the foreign length: {found}"
                );
            }
            let msg = b"level-matched composite";
            round_trip::<MlDsa44>(msg);
            round_trip::<MlDsa65>(msg);
            round_trip::<MlDsa87>(msg);
        }

        #[test]
        fn from_seed_is_deterministic() {
            let seed = [42u8; 32];
            let a = MlDsa44Keypair::from_seed(&seed);
            let b = MlDsa44Keypair::from_seed(&seed);
            assert_eq!(a.public_key, b.public_key);
            assert_eq!(a.sign(b"m"), b.sign(b"m"));
        }

        #[test]
        fn size_errors_are_precise() {
            let err = verify_mldsa65(&[0u8; 10], b"m", &[0u8; 3309]).unwrap_err();
            assert!(err.to_string().contains("public key"));
            let err = verify_mldsa65(&[0u8; 1952], b"m", &[0u8; 10]).unwrap_err();
            assert!(err.to_string().contains("signature"));
        }

        #[test]
        fn minimum_strength_documented() {
            assert_eq!(MIN_SECURITY_STRENGTH_BITS, 128);
        }

        #[test]
        fn transition_composite_and_semantics() {
            use crate::{ComponentSignature, CompositeSignature};

            let msg = b"supply-chain provenance record";
            use rand_core::RngCore as _;
            let mut ed_seed = [0u8; 32];
            rand_core::OsRng.fill_bytes(&mut ed_seed);
            let ed = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
            use ed25519_dalek::Signer as _;
            let pq_kp = MlDsa65Keypair::generate();

            let composite = CompositeSignature::new(vec![
                ComponentSignature {
                    algorithm: "Ed25519".into(),
                    public_key: ed.verifying_key().as_bytes().to_vec(),
                    signature: ed.sign(msg).to_bytes().to_vec(),
                },
                ComponentSignature {
                    algorithm: MLDSA65.into(),
                    public_key: pq_kp.public_key.clone(),
                    signature: pq_kp.sign(msg),
                },
            ]);
            let ok = composite
                .verify(msg.as_slice(), transition_verifier)
                .unwrap();
            assert!(ok.all_verified, "components: {:?}", ok.per_component);

            // AND semantics: breaking one component breaks the composite.
            let mut broken = composite.clone();
            broken.components[1].signature[100] ^= 1;
            let bad = broken.verify(msg.as_slice(), transition_verifier).unwrap();
            assert!(!bad.all_verified);
        }
    }
}

#[cfg(feature = "pq")]
pub use mldsa::*;
// ============================================================================
// SLH-DSA (FIPS 205) — feature `pq-slh`
// ============================================================================

#[cfg(feature = "pq-slh")]
mod slh {
    use slh_dsa::Sha2_128s;
    use slh_dsa::Signature as SlhSignature;
    use slh_dsa::SigningKey as SlhSigningKey;
    use slh_dsa::VerifyingKey as SlhVerifyingKey;

    /// The SLH-DSA-SHA2-128s public-key size in bytes.
    pub const SLHDSA128S_PUBLIC_KEY_LEN: usize = 32;
    /// The SLH-DSA-SHA2-128s signature size in bytes.
    pub const SLHDSA128S_SIGNATURE_LEN: usize = 7856;

    /// Errors from the SLH-DSA verifier.
    #[derive(Debug, thiserror::Error)]
    pub enum SlhError {
        /// Malformed public key.
        #[error("invalid SLH-DSA-128s public key: expected 32 bytes, got {0}")]
        InvalidPublicKey(usize),
        /// Malformed signature.
        #[error("invalid SLH-DSA-128s signature: expected 7856 bytes, got {0}")]
        InvalidSignature(usize),
        /// The signature did not verify.
        #[error("SLH-DSA-128s signature verification failed")]
        VerificationFailed,
    }

    /// Verify an SLH-DSA-SHA2-128s signature with structured errors.
    ///
    /// # Errors
    ///
    /// Size errors for malformed inputs; verification failure otherwise.
    pub fn verify_slhdsa128s_detailed(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), SlhError> {
        if public_key.len() != SLHDSA128S_PUBLIC_KEY_LEN {
            return Err(SlhError::InvalidPublicKey(public_key.len()));
        }
        if signature.len() != SLHDSA128S_SIGNATURE_LEN {
            return Err(SlhError::InvalidSignature(signature.len()));
        }
        let bytes: [u8; SLHDSA128S_PUBLIC_KEY_LEN] = public_key.try_into().expect("32 bytes");
        let vk: SlhVerifyingKey<Sha2_128s> =
            SlhVerifyingKey::from(hybrid_array::Array::from(bytes));
        let sig = SlhSignature::<Sha2_128s>::try_from(signature)
            .map_err(|_| SlhError::InvalidSignature(signature.len()))?;
        use slh_dsa::signature::Verifier as _;
        vk.verify(message, &sig)
            .map_err(|_| SlhError::VerificationFailed)
    }

    /// Verify an SLH-DSA-SHA2-128s signature (`String` errors, matching
    /// the ML-DSA convention for 0.4.x).
    ///
    /// # Errors
    ///
    /// Human-readable errors for malformed inputs and failures.
    pub fn verify_slhdsa128s(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), String> {
        verify_slhdsa128s_detailed(public_key, message, signature).map_err(|e| e.to_string())
    }

    /// An SLH-DSA-SHA2-128s keypair. Generated from three seed values
    /// (sk_seed, sk_prf, pk_seed), so no RNG-version coupling leaks into
    /// the public API.
    #[derive(Debug, Clone)]
    pub struct SlhDsa128sKeypair {
        /// The raw public key (32 bytes).
        pub public_key: Vec<u8>,
        signing: SlhSigningKey<Sha2_128s>,
    }

    impl SlhDsa128sKeypair {
        /// Generate a fresh keypair from the OS RNG.
        pub fn generate() -> Self {
            use rand_core::RngCore as _;
            let mut sk_seed = [0u8; 16];
            let mut sk_prf = [0u8; 16];
            let mut pk_seed = [0u8; 16];
            rand_core::OsRng.fill_bytes(&mut sk_seed);
            rand_core::OsRng.fill_bytes(&mut sk_prf);
            rand_core::OsRng.fill_bytes(&mut pk_seed);
            let signing =
                SlhSigningKey::<Sha2_128s>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
            use slh_dsa::signature::Keypair as _;
            let public_key = signing.verifying_key().to_vec();
            Self {
                public_key,
                signing,
            }
        }

        /// Sign a message (deterministic).
        pub fn sign(&self, message: &[u8]) -> Vec<u8> {
            use slh_dsa::signature::Signer as _;
            self.signing.sign(message).to_vec()
        }

        /// Verify a signature produced by this keypair.
        ///
        /// # Errors
        ///
        /// Propagates verification errors.
        pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SlhError> {
            verify_slhdsa128s_detailed(&self.public_key, message, signature)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn round_trip_and_tamper() {
            let kp = SlhDsa128sKeypair::generate();
            assert_eq!(kp.public_key.len(), SLHDSA128S_PUBLIC_KEY_LEN);
            let msg = b"post-quantum stateless hash-based";
            let sig = kp.sign(msg);
            assert_eq!(sig.len(), SLHDSA128S_SIGNATURE_LEN);
            assert!(kp.verify(msg, &sig).is_ok());
            assert!(kp.verify(b"other", &sig).is_err());
            let mut bad = sig.clone();
            bad[100] ^= 1;
            assert!(kp.verify(msg, &bad).is_err());
        }

        #[test]
        fn size_errors() {
            assert!(verify_slhdsa128s(&[0u8; 31], b"m", &[0u8; 7856]).is_err());
            assert!(verify_slhdsa128s(&[0u8; 32], b"m", &[0u8; 10]).is_err());
        }
    }
}

#[cfg(feature = "pq-slh")]
pub use slh::*;

#[cfg(feature = "pq-slh")]
impl crate::ComponentSigner for SlhDsa128sKeypair {
    fn algorithm(&self) -> &'static str {
        crate::SLHDSA128S
    }

    fn sign_component(
        &self,
        message: &[u8],
    ) -> Result<crate::ComponentSignature, crate::CompositeError> {
        Ok(crate::ComponentSignature {
            algorithm: crate::SLHDSA128S.into(),
            public_key: self.public_key.clone(),
            signature: self.sign(message),
        })
    }
}
