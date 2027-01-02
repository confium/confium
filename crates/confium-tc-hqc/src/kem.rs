//! Standard single-party FIPS 207 operations via the `confium-hqc`
//! crate.
//!
//! Byte encodings are exactly what the `confium-hqc` crate emits and
//! accepts:
//!
//! - **Encapsulation key (ek)** — the standard FIPS 207 byte
//!   serialization, 2,241/4,514/7,237 bytes for HQC-128/192/256.
//!   Encapsulation and decapsulation are the unmodified crate's, so any
//!   standards-conformant peer can encapsulate against a key produced
//!   here and vice versa.
//! - **Key-generation seed** — the 32-byte seed `confium-hqc`'s
//!   deterministic key generation accepts. Key generation from the seed
//!   deterministically derives both the encapsulation key and the
//!   decapsulation key; the seed is the value the dealer secret-shares
//!   in this crate.
//!
//! Decapsulation inherits the underlying `hqc-kem` implicit-rejection
//! semantics: it never fails on a corrupted ciphertext — it
//! deterministically returns a pseudorandom 32-byte value instead of the
//! true shared key. Callers MUST therefore authenticate data encrypted
//! under the shared secret (e.g. with an AEAD) or otherwise verify
//! agreement; a "successful" decapsulation of a tampered ciphertext
//! differs from the encapsulator's secret and the AEAD open fails. See
//! [`crate::SECURITY`].

use zeroize::Zeroize;

use crate::error::{Error, Result};
use crate::params::{ParameterSet, SEED_SIZE, SHARED_SECRET_SIZE};

/// A freshly generated HQC keypair in standard byte encodings, together
/// with the 32-byte seed that derives it.
///
/// The seed buffer is the caller's to zeroize; use [`zeroize_seed`]
/// after a dealer ceremony has consumed it.
#[derive(Debug, Clone)]
pub struct KeypairOutput {
    /// Standard FIPS 207 encoded encapsulation key.
    pub encapsulation_key: Vec<u8>,
    /// The 32-byte key-generation seed.
    pub keygen_seed: Vec<u8>,
}

/// Zeroize a caller-owned key-generation-seed buffer.
///
/// Provided so callers do not need a direct `zeroize` dependency for the
/// post-ceremony cleanup of key material they already hold.
pub fn zeroize_seed(seed: &mut [u8]) {
    seed.zeroize();
}

/// Copy a slice into a fixed-size seed array, rejecting wrong lengths.
fn seed_array(seed: &[u8]) -> Result<[u8; SEED_SIZE]> {
    let mut out = [0u8; SEED_SIZE];
    if seed.len() != SEED_SIZE {
        return Err(Error::InvalidKeyLength {
            expected: SEED_SIZE,
            found: seed.len(),
        });
    }
    out.copy_from_slice(seed);
    Ok(out)
}

/// Generate a fresh HQC keypair for `params`.
///
/// Draws a 32-byte key-generation seed from the OS and expands it with
/// `confium_hqc::keygen_deterministic`. The returned seed is the value a
/// dealer ceremony shares; the caller owns it and should zeroize it
/// ([`zeroize_seed`]) once consumed.
///
/// # Errors
///
/// [`Error::Randomness`] if the OS randomness source fails.
pub fn keygen(params: ParameterSet) -> Result<KeypairOutput> {
    let mut seed = [0u8; SEED_SIZE];
    getrandom::fill(&mut seed).map_err(|e| Error::Randomness(e.to_string()))?;
    let mut keypair = confium_hqc::keygen_deterministic(params.hqc(), &seed);
    let keygen_seed = seed.to_vec();
    seed.zeroize();
    keypair.decapsulation_key.zeroize();
    Ok(KeypairOutput {
        encapsulation_key: keypair.encapsulation_key,
        keygen_seed,
    })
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
    if encapsulation_key.len() != expected {
        return Err(Error::InvalidKeyLength {
            expected,
            found: encapsulation_key.len(),
        });
    }
    let (ciphertext, shared_secret) = confium_hqc::encapsulate(params.hqc(), encapsulation_key)
        .map_err(|_| Error::InvalidEncapsulationKey)?;
    debug_assert_eq!(shared_secret.len(), SHARED_SECRET_SIZE);
    Ok((ciphertext, shared_secret))
}

/// Decapsulate a ciphertext with a key-generation seed — the standard
/// single-party path, used by the threshold combiner once it has
/// reconstructed the seed and available for comparisons against the
/// original key.
///
/// Expands the seed into the decapsulation key, decapsulates with the
/// `confium-hqc` crate, and zeroizes the expanded key.
///
/// Decapsulation implements implicit rejection: a corrupted ciphertext
/// does not produce an error but a pseudorandom 32-byte value distinct
/// from the encapsulated secret (see the module docs).
///
/// # Errors
///
/// [`Error::InvalidKeyLength`] for a wrong-size seed,
/// [`Error::InvalidCiphertextLength`] for a wrong-size ciphertext.
pub fn decapsulate(params: ParameterSet, keygen_seed: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let mut seed = seed_array(keygen_seed)?;
    let expected = params.ciphertext_size();
    if ciphertext.len() != expected {
        seed.zeroize();
        return Err(Error::InvalidCiphertextLength {
            expected,
            found: ciphertext.len(),
        });
    }
    let mut keypair = confium_hqc::keygen_deterministic(params.hqc(), &seed);
    seed.zeroize();
    let decapsulated =
        confium_hqc::decapsulate(params.hqc(), &keypair.decapsulation_key, ciphertext);
    keypair.decapsulation_key.zeroize();
    let shared_secret =
        decapsulated.map_err(|_| Error::Internal("standard HQC decapsulation failed"))?;
    debug_assert_eq!(shared_secret.len(), SHARED_SECRET_SIZE);
    Ok(shared_secret)
}

/// Derive the standard encapsulation key of an existing key-generation
/// seed without generating a new key.
///
/// # Errors
///
/// [`Error::InvalidKeyLength`] for a wrong-size seed.
pub fn encapsulation_key_from_seed(params: ParameterSet, keygen_seed: &[u8]) -> Result<Vec<u8>> {
    let mut seed = seed_array(keygen_seed)?;
    let mut keypair = confium_hqc::keygen_deterministic(params.hqc(), &seed);
    seed.zeroize();
    keypair.decapsulation_key.zeroize();
    Ok(keypair.encapsulation_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_emits_standard_sizes_for_all_sets() {
        for set in ParameterSet::ALL {
            let kp = keygen(set).expect("keygen");
            assert_eq!(kp.encapsulation_key.len(), set.encapsulation_key_size());
            assert_eq!(kp.keygen_seed.len(), SEED_SIZE);
            // The seed reproduces the emitted encapsulation key.
            let derived = encapsulation_key_from_seed(set, &kp.keygen_seed).expect("derive ek");
            assert_eq!(derived, kp.encapsulation_key);
        }
    }

    #[test]
    fn encapsulate_decapsulate_round_trip_all_sets() {
        for set in ParameterSet::ALL {
            let kp = keygen(set).expect("keygen");
            let (ct, ss) = encapsulate(set, &kp.encapsulation_key).expect("encapsulate");
            assert_eq!(ct.len(), set.ciphertext_size());
            assert_eq!(ss.len(), SHARED_SECRET_SIZE);
            let back = decapsulate(set, &kp.keygen_seed, &ct).expect("decapsulate");
            assert_eq!(back, ss);
        }
    }

    #[test]
    fn wrong_size_key_and_ciphertext_rejected() {
        let kp = keygen(ParameterSet::Hqc192).expect("keygen");
        let err =
            encapsulate(ParameterSet::Hqc192, &kp.encapsulation_key[..800]).expect_err("short ek");
        assert!(matches!(
            err,
            Error::InvalidKeyLength {
                expected: 4514,
                found: 800
            }
        ));
        let err =
            decapsulate(ParameterSet::Hqc192, &[0u8; 16], &[0u8; 8978]).expect_err("short seed");
        assert!(matches!(
            err,
            Error::InvalidKeyLength {
                expected: 32,
                found: 16
            }
        ));
        let err =
            decapsulate(ParameterSet::Hqc192, &kp.keygen_seed, &[0u8; 100]).expect_err("short ct");
        assert!(matches!(
            err,
            Error::InvalidCiphertextLength {
                expected: 8978,
                found: 100
            }
        ));
    }

    #[test]
    fn tampered_ciphertext_yields_a_different_secret() {
        // Implicit rejection: decapsulation of a corrupted ciphertext
        // succeeds but returns a pseudorandom value != the encapsulated
        // secret. The threshold layer inherits it.
        let kp = keygen(ParameterSet::Hqc128).expect("keygen");
        let (ct, ss) = encapsulate(ParameterSet::Hqc128, &kp.encapsulation_key).expect("encap");
        let mut bad = ct.clone();
        bad[0] ^= 0x01;
        let rejected = decapsulate(ParameterSet::Hqc128, &kp.keygen_seed, &bad)
            .expect("implicit rejection yields a value");
        assert_ne!(rejected, ss);
    }
}
