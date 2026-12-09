//! Standard single-party FIPS 203 operations via the RustCrypto
//! `ml-kem` crate.
//!
//! Byte encodings are exactly what the `ml-kem` crate emits and accepts:
//!
//! - **Encapsulation key (ek)** — the FIPS 203 §7.2 byte serialization,
//!   800/1184/1568 bytes for ML-KEM-512/768/1024. Encoders and decoders
//!   are the unmodified crate's, so any standards-conformant peer can
//!   encapsulate against a key produced here and vice versa.
//! - **Decapsulation seed (dk)** — the crate's preferred dk
//!   serialization: the 64-byte seed `(d, z)` of FIPS 203 §7.1, from
//!   which key generation deterministically derives both the expanded
//!   decapsulation key and the encapsulation key. The seed is the value
//!   the dealer secret-shares in this crate.
//!
//! Decapsulation implements the FIPS 203 implicit-rejection semantics:
//! it never fails on a corrupted ciphertext — it deterministically
//! returns a pseudorandom 32-byte value derived from the key's rejection
//! seed `z` and the ciphertext instead of the true shared key. Callers
//! MUST therefore authenticate data encrypted under the shared secret
//! (e.g. with an AEAD) or otherwise verify agreement; a "successful"
//! decapsulation of a tampered ciphertext differs from the encapsulator's
//! secret and the AEAD open fails. See [`crate::SECURITY`].

use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem512, MlKem768, MlKem1024};
use zeroize::Zeroize as _;

use crate::error::{Error, Result};
use crate::params::{ParameterSet, SEED_SIZE, SHARED_SECRET_SIZE};

/// A freshly generated ML-KEM keypair in standard byte encodings.
///
/// The decapsulation-seed buffer is the caller's to zeroize; use
/// [`zeroize_seed`] after a dealer ceremony has consumed it.
#[derive(Debug, Clone)]
pub struct KeypairOutput {
    /// Standard FIPS 203 encoded encapsulation key.
    pub encapsulation_key: Vec<u8>,
    /// The 64-byte decapsulation seed `(d, z)`.
    pub decapsulation_seed: Vec<u8>,
}

/// Zeroize a caller-owned decapsulation-seed buffer.
///
/// Provided so callers do not need a direct `zeroize` dependency for the
/// post-ceremony cleanup of key material they already hold.
pub fn zeroize_seed(seed: &mut [u8]) {
    seed.zeroize();
}

/// Bridge trait: one impl per FIPS 203 parameter set, mapping the
/// [`ParameterSet`] enum onto the `ml-kem` crate's concrete parameter
/// types. Adding a parameter set means adding an enum variant and a
/// [`bridge_for!`] invocation — no existing code changes.
trait KemBridge: Kem + 'static {
    /// Generate a fresh keypair and return the standard byte encodings.
    fn bridge_keygen() -> Result<KeypairOutput>;

    /// Encapsulate a fresh shared secret to a standard-encoded
    /// encapsulation key. Returns `(ciphertext, shared_secret)`.
    fn bridge_encapsulate(
        expected_ek_size: usize,
        encapsulation_key: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>)>;

    /// Decapsulate a ciphertext with a decapsulation seed. Implements
    /// implicit rejection (see the module docs).
    fn bridge_decapsulate(
        expected_ct_size: usize,
        seed: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>>;

    /// Derive the standard encapsulation key of an existing seed.
    fn bridge_encapsulation_key(seed: &[u8]) -> Result<Vec<u8>>;
}

/// Implement [`KemBridge`] for one concrete `ml-kem` parameter type.
macro_rules! bridge_for {
    ($set:ty) => {
        impl KemBridge for $set {
            fn bridge_keygen() -> Result<KeypairOutput> {
                let (dk, ek) = <$set as Kem>::generate_keypair();
                let encapsulation_key = ek.to_bytes().to_vec();
                let mut seed = dk
                    .to_seed()
                    .ok_or(Error::Internal("generated key lacks a seed"))?;
                let decapsulation_seed = seed.to_vec();
                seed.zeroize();
                Ok(KeypairOutput {
                    encapsulation_key,
                    decapsulation_seed,
                })
            }

            fn bridge_encapsulate(
                expected_ek_size: usize,
                encapsulation_key: &[u8],
            ) -> Result<(Vec<u8>, Vec<u8>)> {
                let encoded = <ml_kem::Key<EncapsulationKey<$set>>>::try_from(encapsulation_key)
                    .map_err(|_e| Error::InvalidKeyLength {
                        expected: expected_ek_size,
                        found: encapsulation_key.len(),
                    })?;
                let ek = EncapsulationKey::<$set>::new(&encoded)
                    .map_err(|_| Error::InvalidEncapsulationKey)?;
                let (ct, mut ss) = ek.encapsulate();
                let ciphertext = ct.to_vec();
                let shared_secret = ss.as_slice().to_vec();
                ss.as_mut_slice().zeroize();
                Ok((ciphertext, shared_secret))
            }

            fn bridge_decapsulate(
                expected_ct_size: usize,
                seed: &[u8],
                ciphertext: &[u8],
            ) -> Result<Vec<u8>> {
                let seed_bytes =
                    <ml_kem::Seed>::try_from(seed).map_err(|_e| Error::InvalidKeyLength {
                        expected: SEED_SIZE,
                        found: seed.len(),
                    })?;
                let dk = DecapsulationKey::<$set>::from_seed(seed_bytes);
                let ct = <ml_kem::Ciphertext<$set>>::try_from(ciphertext).map_err(|_e| {
                    Error::InvalidCiphertextLength {
                        expected: expected_ct_size,
                        found: ciphertext.len(),
                    }
                })?;
                let mut shared = dk.decapsulate(&ct);
                let out = shared.as_slice().to_vec();
                shared.as_mut_slice().zeroize();
                debug_assert_eq!(out.len(), SHARED_SECRET_SIZE);
                Ok(out)
            }

            fn bridge_encapsulation_key(seed: &[u8]) -> Result<Vec<u8>> {
                let seed_bytes =
                    <ml_kem::Seed>::try_from(seed).map_err(|_e| Error::InvalidKeyLength {
                        expected: SEED_SIZE,
                        found: seed.len(),
                    })?;
                let dk = DecapsulationKey::<$set>::from_seed(seed_bytes);
                Ok(dk.encapsulation_key().to_bytes().to_vec())
            }
        }
    };
}

bridge_for!(MlKem512);
bridge_for!(MlKem768);
bridge_for!(MlKem1024);

/// Generate a fresh ML-KEM keypair for `params`.
///
/// # Errors
///
/// [`Error::Internal`] in the (unreachable) case the generated key has
/// no seed representation; an OS randomness failure aborts the process
/// per the `getrandom` convention.
pub fn keygen(params: ParameterSet) -> Result<KeypairOutput> {
    match params {
        ParameterSet::MlKem512 => MlKem512::bridge_keygen(),
        ParameterSet::MlKem768 => MlKem768::bridge_keygen(),
        ParameterSet::MlKem1024 => MlKem1024::bridge_keygen(),
    }
}

/// Encapsulate a fresh shared secret to a standard-encoded
/// encapsulation key. Returns `(ciphertext, shared_secret)` — the
/// encryptor keeps the shared secret (e.g. as an AEAD key), the
/// ciphertext travels to the threshold holders.
///
/// # Errors
///
/// [`Error::InvalidKeyLength`] for a wrong-size key,
/// [`Error::InvalidEncapsulationKey`] when the key fails the standard
/// decoder's validation.
pub fn encapsulate(params: ParameterSet, encapsulation_key: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let expected = params.encapsulation_key_size();
    match params {
        ParameterSet::MlKem512 => MlKem512::bridge_encapsulate(expected, encapsulation_key),
        ParameterSet::MlKem768 => MlKem768::bridge_encapsulate(expected, encapsulation_key),
        ParameterSet::MlKem1024 => MlKem1024::bridge_encapsulate(expected, encapsulation_key),
    }
}

/// Decapsulate a ciphertext with a decapsulation seed — the standard
/// single-party path, used by the threshold combiner once it has
/// reconstructed the seed and available for comparisons against the
/// original key.
///
/// Implements FIPS 203 implicit rejection: a corrupted ciphertext does
/// not produce an error but a pseudorandom 32-byte value distinct from
/// the encapsulated secret (see the module docs).
///
/// # Errors
///
/// [`Error::InvalidKeyLength`] for a wrong-size seed,
/// [`Error::InvalidCiphertextLength`] for a wrong-size ciphertext.
pub fn decapsulate(params: ParameterSet, seed: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let expected = params.ciphertext_size();
    match params {
        ParameterSet::MlKem512 => MlKem512::bridge_decapsulate(expected, seed, ciphertext),
        ParameterSet::MlKem768 => MlKem768::bridge_decapsulate(expected, seed, ciphertext),
        ParameterSet::MlKem1024 => MlKem1024::bridge_decapsulate(expected, seed, ciphertext),
    }
}

/// Derive the standard encapsulation key of an existing decapsulation
/// seed without generating a new key.
///
/// # Errors
///
/// [`Error::InvalidKeyLength`] for a wrong-size seed.
pub fn encapsulation_key_from_seed(params: ParameterSet, seed: &[u8]) -> Result<Vec<u8>> {
    if seed.len() != SEED_SIZE {
        return Err(Error::InvalidKeyLength {
            expected: SEED_SIZE,
            found: seed.len(),
        });
    }
    match params {
        ParameterSet::MlKem512 => MlKem512::bridge_encapsulation_key(seed),
        ParameterSet::MlKem768 => MlKem768::bridge_encapsulation_key(seed),
        ParameterSet::MlKem1024 => MlKem1024::bridge_encapsulation_key(seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_emits_standard_sizes_for_all_sets() {
        for set in ParameterSet::ALL {
            let kp = keygen(set).expect("keygen");
            assert_eq!(kp.encapsulation_key.len(), set.encapsulation_key_size());
            assert_eq!(kp.decapsulation_seed.len(), SEED_SIZE);
        }
    }

    #[test]
    fn encapsulate_decapsulate_round_trip_all_sets() {
        for set in ParameterSet::ALL {
            let kp = keygen(set).expect("keygen");
            let (ct, ss) = encapsulate(set, &kp.encapsulation_key).expect("encapsulate");
            assert_eq!(ct.len(), set.ciphertext_size());
            assert_eq!(ss.len(), SHARED_SECRET_SIZE);
            let back = decapsulate(set, &kp.decapsulation_seed, &ct).expect("decapsulate");
            assert_eq!(back, ss);
        }
    }

    #[test]
    fn wrong_size_key_and_ciphertext_rejected() {
        let kp = keygen(ParameterSet::MlKem768).expect("keygen");
        let err = encapsulate(ParameterSet::MlKem768, &kp.encapsulation_key[..800])
            .expect_err("short ek");
        assert!(matches!(
            err,
            Error::InvalidKeyLength {
                expected: 1184,
                found: 800
            }
        ));
        let err =
            decapsulate(ParameterSet::MlKem768, &[0u8; 32], &[0u8; 1088]).expect_err("short seed");
        assert!(matches!(
            err,
            Error::InvalidKeyLength {
                expected: 64,
                found: 32
            }
        ));
        let err = decapsulate(ParameterSet::MlKem768, &kp.decapsulation_seed, &[0u8; 100])
            .expect_err("short ct");
        assert!(matches!(
            err,
            Error::InvalidCiphertextLength {
                expected: 1088,
                found: 100
            }
        ));
    }

    #[test]
    fn tampered_ciphertext_yields_a_different_secret() {
        // Implicit rejection: decapsulation of a corrupted ciphertext
        // succeeds but returns a pseudorandom value != the encapsulated
        // secret. This is the FIPS 203 §7.2 behavior the ml-kem crate
        // implements; the threshold layer inherits it.
        let kp = keygen(ParameterSet::MlKem512).expect("keygen");
        let (ct, ss) = encapsulate(ParameterSet::MlKem512, &kp.encapsulation_key).expect("encap");
        let mut bad = ct.clone();
        bad[0] ^= 0x01;
        let rejected = decapsulate(ParameterSet::MlKem512, &kp.decapsulation_seed, &bad)
            .expect("implicit rejection yields a value");
        assert_ne!(rejected, ss);
    }
}
