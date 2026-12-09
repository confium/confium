//! The PQ KEM instances of draft-irtf-cfrg-concrete-hybrid-kems
//! §Concrete KEM Instances (§Mlkem): ML-KEM-768 and ML-KEM-1024 per
//! FIPS 203, mapped onto the framework's KEM abstraction:
//!
//! - `DeriveKeyPair(seed)` = FIPS 203 §7.1 `KeyGen_internal(d, z)` on
//!   the 64-byte seed;
//! - `Encaps(ek)` = §7.2 `Encaps`;
//! - `EncapsDerand(ek, randomness)` = §6.2 `Encaps_internal(m)`,
//!   `Nrandom = 32`;
//! - `Decaps(dk, ct)` = §7.3 `Decaps` (implicit rejection).
//!
//! Byte encodings are the standard FIPS 203 serializations via the
//! RustCrypto `ml-kem` crate; the single-party encapsulate /
//! decapsulate / key-derivation drivers of `confium-tc-ml-kem` carry
//! the threshold ceremonies of the threshold variants.

use zeroize::Zeroize as _;

use crate::error::{Error, Result};

/// `KEM_PQ.Nseed`: the 64-byte `(d, z)` decapsulation seed of every
/// FIPS 203 parameter set.
pub(crate) const ML_KEM_SEED_SIZE: usize = 64;

/// `KEM_PQ.Nrandom`: the 32-byte message consumed by
/// `Encaps_internal` (`EncapsDerand`).
pub(crate) const ML_KEM_RANDOMNESS_SIZE: usize = 32;

/// The ML-KEM variant surface a hybrid instance needs.
pub(crate) trait MlKemVariant: 'static {
    /// The `confium-tc-ml-kem` parameter set this variant maps to
    /// (drives the threshold ceremonies and the standard drivers).
    const PARAMS: confium_tc_ml_kem::ParameterSet;
    /// `KEM_PQ.Nek` (1184 for ML-KEM-768, 1568 for ML-KEM-1024).
    const NEK: usize;
    /// `KEM_PQ.Nct` (1088 for ML-KEM-768, 1568 for ML-KEM-1024).
    const NCT: usize;

    /// `KEM_PQ.EncapsDerand(ek, m) -> (ss, ct)`: `Encaps_internal`
    /// with the 32-byte message `randomness` (FIPS 203 §6.2).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidEncapsulationKeyLength`] for a wrong-size key,
    /// [`Error::InvalidGroupElement`] when the key fails the standard
    /// decoder's validation.
    fn encaps_derand(ek: &[u8], randomness: &[u8]) -> Result<(Vec<u8>, Vec<u8>)>;
}

macro_rules! ml_kem_variant {
    ($q:ident, $params:expr, $mlkem:ty, $nek:literal, $nct:literal) => {
        /// The ML-KEM variant for this FIPS 203 parameter set.
        #[allow(non_snake_case)]
        pub(crate) enum $q {}

        impl MlKemVariant for $q {
            const PARAMS: confium_tc_ml_kem::ParameterSet = $params;
            const NEK: usize = $nek;
            const NCT: usize = $nct;

            fn encaps_derand(ek: &[u8], randomness: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
                let encoded = <ml_kem::Key<ml_kem::EncapsulationKey<$mlkem>>>::try_from(ek)
                    .map_err(|_e| Error::InvalidEncapsulationKeyLength {
                        expected: Self::NEK,
                        found: ek.len(),
                    })?;
                let key = ml_kem::EncapsulationKey::<$mlkem>::new(&encoded)
                    .map_err(|_e| Error::InvalidGroupElement)?;
                let m = <ml_kem::B32>::try_from(randomness).map_err(|_e| {
                    Error::InvalidRandomnessLength {
                        expected: ML_KEM_RANDOMNESS_SIZE,
                        found: randomness.len(),
                    }
                })?;
                let (ct, mut ss) = key.encapsulate_deterministic(&m);
                let shared = ss.as_slice().to_vec();
                ss.as_mut_slice().zeroize();
                let ciphertext = ct.as_slice().to_vec();
                Ok((shared, ciphertext))
            }
        }
    };
}

ml_kem_variant!(
    MlKem768Q,
    confium_tc_ml_kem::ParameterSet::MlKem768,
    ml_kem::MlKem768,
    1184,
    1088
);
ml_kem_variant!(
    MlKem1024Q,
    confium_tc_ml_kem::ParameterSet::MlKem1024,
    ml_kem::MlKem1024,
    1568,
    1568
);

/// `KEM_PQ.DeriveKeyPair(seed) -> ek`: the encapsulation key of the
/// 64-byte decapsulation seed (`KeyGen_internal`).
///
/// # Errors
///
/// [`Error::InvalidSeedLength`] for a wrong-size seed, or a
/// `confium-tc-ml-kem` failure.
pub(crate) fn encapsulation_key<PQ: MlKemVariant>(seed: &[u8]) -> Result<Vec<u8>> {
    if seed.len() != ML_KEM_SEED_SIZE {
        return Err(Error::InvalidSeedLength {
            expected: ML_KEM_SEED_SIZE,
            found: seed.len(),
        });
    }
    confium_tc_ml_kem::kem::encapsulation_key_from_seed(PQ::PARAMS, seed).map_err(Error::from)
}

/// `KEM_PQ.EncapsDerand(ek, randomness) -> (ss, ct)` with
/// `KEM_PQ.Nrandom = 32` bytes of message randomness.
///
/// # Errors
///
/// [`Error::InvalidEncapsulationKeyLength`] for a wrong-size key,
/// [`Error::InvalidRandomnessLength`] for a wrong-size randomness, and
/// whatever [`MlKemVariant::encaps_derand`] reports.
pub(crate) fn encapsulate_derand<PQ: MlKemVariant>(
    ek: &[u8],
    randomness: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    if ek.len() != PQ::NEK {
        return Err(Error::InvalidEncapsulationKeyLength {
            expected: PQ::NEK,
            found: ek.len(),
        });
    }
    if randomness.len() != ML_KEM_RANDOMNESS_SIZE {
        return Err(Error::InvalidRandomnessLength {
            expected: ML_KEM_RANDOMNESS_SIZE,
            found: randomness.len(),
        });
    }
    PQ::encaps_derand(ek, randomness)
}

/// `KEM_PQ.Decaps(seed, ct) -> ss`: implicit rejection — a corrupted
/// ciphertext yields a pseudorandom 32-byte secret, never an error.
///
/// # Errors
///
/// [`Error::InvalidSeedLength`] / [`Error::InvalidCiphertextLength`]
/// for wrong-size inputs, or a `confium-tc-ml-kem` failure.
pub(crate) fn decapsulate<PQ: MlKemVariant>(seed: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    if seed.len() != ML_KEM_SEED_SIZE {
        return Err(Error::InvalidSeedLength {
            expected: ML_KEM_SEED_SIZE,
            found: seed.len(),
        });
    }
    if ct.len() != PQ::NCT {
        return Err(Error::InvalidCiphertextLength {
            expected: PQ::NCT,
            found: ct.len(),
        });
    }
    confium_tc_ml_kem::kem::decapsulate(PQ::PARAMS, seed, ct).map_err(Error::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// EncapsDerand output is deterministic, standard-sized, and
    /// decapsulates with the standard driver.
    #[test]
    fn derand_encapsulation_is_deterministic() {
        let mut seed = [0u8; 64];
        crate::random_bytes(&mut seed).expect("rng");
        let ek = encapsulation_key::<MlKem768Q>(&seed).expect("ek");
        let m = [0x42_u8; 32];
        let (ss1, ct1) = encapsulate_derand::<MlKem768Q>(&ek, &m).expect("derand");
        let (ss2, ct2) = encapsulate_derand::<MlKem768Q>(&ek, &m).expect("derand replay");
        assert_eq!(ss1, ss2);
        assert_eq!(ct1, ct2);
        let back = decapsulate::<MlKem768Q>(&seed, &ct1).expect("decaps");
        assert_eq!(back, ss1);
        assert_eq!(ss1.len(), confium_tc_ml_kem::SHARED_SECRET_SIZE);
        assert_eq!(ct1.len(), MlKem768Q::NCT);
    }

    /// Implicit rejection: a corrupted ciphertext decapsulates to a
    /// different pseudorandom secret without erroring.
    #[test]
    fn tampered_ciphertext_rejects_implicitly() {
        let mut seed = [0u8; 64];
        crate::random_bytes(&mut seed).expect("rng");
        let ek = encapsulation_key::<MlKem1024Q>(&seed).expect("ek");
        let (ss, mut ct) =
            encapsulate_derand::<MlKem1024Q>(&ek, &[0x64; ML_KEM_RANDOMNESS_SIZE]).expect("encaps");
        ct[3] ^= 0x40;
        let rejected = decapsulate::<MlKem1024Q>(&seed, &ct).expect("implicit rejection");
        assert_ne!(rejected, ss);
    }

    /// Wrong-size seeds and ciphertexts carry typed length errors.
    #[test]
    fn length_errors_are_typed() {
        let err = decapsulate::<MlKem768Q>(&[0u8; 32], &[0u8; 1088]).expect_err("short seed");
        assert!(matches!(
            err,
            Error::InvalidSeedLength {
                expected: 64,
                found: 32
            }
        ));
        assert_eq!(err.code(), crate::error::HYBRID_KEM_ERROR_BASE | 0x01);
        let err = decapsulate::<MlKem768Q>(&[0u8; 64], &[0u8; 10]).expect_err("short ct");
        assert!(matches!(
            err,
            Error::InvalidCiphertextLength {
                expected: 1088,
                found: 10
            }
        ));
    }
}
