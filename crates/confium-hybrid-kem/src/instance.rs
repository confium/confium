//! The CG framework engine (draft-irtf-cfrg-hybrid-kems §CG Framework:
//! C2PRI Combiner with a Nominal Group) and the concrete instances of
//! draft-irtf-cfrg-concrete-hybrid-kems §Concrete Hybrid KEM
//! Instances:
//!
//! | Instance | Framework | Label | Defined by |
//! |----------|-----------|-------|------------|
//! | [`MlKem768X25519`] | CG | `\.//^\` | draft §MLKEM768-X25519 (identical to X-Wing) |
//! | [`MlKem768P256`] | CG | `MLKEM768-P256` | draft §MLKEM768-P256 |
//! | [`MlKem1024P384`] | CG | `MLKEM1024-P384` | draft §MLKEM1024-P384 |
//! | [`MlKem1024P521`] | CG | `MLKEM1024-P521` | Confium extension following the P-384 pattern |
//!
//! All four share the engine below, implementing the draft
//! pseudocode literally: `expandDecapsKeyG` (SHAKE256 over the hybrid
//! seed, split into the component seeds), `prepareEncapsG`,
//! `prepareDecapsG`, and the `C2PRICombiner`.

use zeroize::Zeroize as _;

use crate::combiner::c2pri_combiner;
use crate::error::{Error, Result};
use crate::group::Group;
use crate::pq::MlKemVariant;
use crate::prg::prg_shake256;
use crate::threshold::{ThresholdEncapsulation, ThresholdKeygenOutput};

/// `KEM_H.Nseed = KEM_H.Ndk = 32`: the hybrid decapsulation key is the
/// 32-byte hybrid seed (framework §Key Generation: "the dk is always
/// in seed format").
pub const SEED_SIZE: usize = 32;

/// `KEM_H.Nss = 32` for every instance (SHA3-256 KDF output).
pub const SHARED_SECRET_SIZE: usize = 32;

/// Split the hybrid encapsulation key into its components
/// (`KEM_PQ.Nek`, `Group_T.Nelem`).
pub(crate) fn split_ek<PQ: MlKemVariant, T: Group>(ek: &[u8]) -> Result<(&[u8], &[u8])> {
    let expected = PQ::NEK + T::NELEM;
    if ek.len() != expected {
        return Err(Error::InvalidEncapsulationKeyLength {
            expected,
            found: ek.len(),
        });
    }
    Ok(ek.split_at(PQ::NEK))
}

/// Split the hybrid ciphertext into its components
/// (`KEM_PQ.Nct`, `Group_T.Nelem`).
pub(crate) fn split_ct<PQ: MlKemVariant, T: Group>(ct: &[u8]) -> Result<(&[u8], &[u8])> {
    let expected = PQ::NCT + T::NELEM;
    if ct.len() != expected {
        return Err(Error::InvalidCiphertextLength {
            expected,
            found: ct.len(),
        });
    }
    Ok(ct.split_at(PQ::NCT))
}

/// Split the deterministic-encapsulation randomness into the ML-KEM
/// message (32 bytes) and the ephemeral-scalar seed (`Group_T.Nseed`).
pub(crate) fn split_randomness<T: Group>(randomness: &[u8]) -> Result<(&[u8], &[u8])> {
    let expected = crate::pq::ML_KEM_RANDOMNESS_SIZE + T::NSEED;
    if randomness.len() != expected {
        return Err(Error::InvalidRandomnessLength {
            expected,
            found: randomness.len(),
        });
    }
    Ok(randomness.split_at(crate::pq::ML_KEM_RANDOMNESS_SIZE))
}

/// `NRANDOM_SIZE` for an instance: the ML-KEM message plus the
/// traditional seed.
pub(crate) fn nrandom_size<T: Group>() -> usize {
    crate::pq::ML_KEM_RANDOMNESS_SIZE + T::NSEED
}

/// The component keys of `expandDecapsKeyG`, zeroized on drop.
struct ExpandedKeys {
    /// `seed_PQ` — the 64-byte ML-KEM decapsulation seed.
    seed_pq: Vec<u8>,
    /// `ek_PQ` — the ML-KEM encapsulation key.
    ek_pq: Vec<u8>,
    /// `ek_T` — the recipient's public element (draft encoding).
    ek_t: Vec<u8>,
    /// `dk_T` — the traditional decapsulation scalar (canonical).
    dk_t: Vec<u8>,
}

impl Drop for ExpandedKeys {
    fn drop(&mut self) {
        self.seed_pq.zeroize();
        self.dk_t.zeroize();
    }
}

/// `expandDecapsKeyG(seed)`: `PRG(seed)` split into the component
/// seeds, the ML-KEM key pair derived from `seed_PQ`, and the
/// traditional scalar from `seed_T`.
fn expand_decaps_key<PQ: MlKemVariant, T: Group>(seed: &[u8]) -> Result<ExpandedKeys> {
    let mut seed_full = vec![0u8; crate::pq::ML_KEM_SEED_SIZE + T::NSEED];
    prg_shake256(seed, &mut seed_full);
    let seed_pq = seed_full[..crate::pq::ML_KEM_SEED_SIZE].to_vec();
    let ek_pq = crate::pq::encapsulation_key::<PQ>(&seed_pq)?;
    let dk_t = T::random_scalar(&seed_full[crate::pq::ML_KEM_SEED_SIZE..])?;
    seed_full.zeroize();
    let ek_t = T::base_mult(&dk_t)?;
    Ok(ExpandedKeys {
        seed_pq,
        ek_pq,
        ek_t,
        dk_t,
    })
}

/// CG `DeriveKeyPair(seed)`: returns `(seed, concat(ek_PQ, ek_T))`.
///
/// # Errors
///
/// [`Error::InvalidSeedLength`] for a wrong-size seed, and derivation
/// failures for a degenerate seed ([`Error::ScalarDerivationFailed`]).
pub(crate) fn derive_key_pair<PQ: MlKemVariant, T: Group>(
    seed: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    if seed.len() != SEED_SIZE {
        return Err(Error::InvalidSeedLength {
            expected: SEED_SIZE,
            found: seed.len(),
        });
    }
    let expanded = expand_decaps_key::<PQ, T>(seed)?;
    let ek = [expanded.ek_pq.as_slice(), expanded.ek_t.as_slice()].concat();
    Ok((seed.to_vec(), ek))
}

/// CG `Encaps(ek)` with fresh OS randomness.
///
/// # Errors
///
/// [`Error::InvalidEncapsulationKeyLength`] for a wrong-size key, and
/// randomness/component failures.
pub(crate) fn encapsulate<PQ: MlKemVariant, T: Group>(
    label: &[u8],
    ek: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut randomness = vec![0u8; nrandom_size::<T>()];
    getrandom::fill(&mut randomness).map_err(|e| Error::Randomness(e.to_string()))?;
    let out = encapsulate_derand::<PQ, T>(label, ek, &randomness);
    randomness.zeroize();
    out
}

/// CG `EncapsDerand(ek, randomness)`: deterministic encapsulation with
/// `NRANDOM_SIZE` bytes (`PQ.Nrandom = 32` for the ML-KEM message,
/// then `Group_T.Nseed` for the ephemeral scalar seed).
///
/// # Errors
///
/// [`Error::InvalidEncapsulationKeyLength`] /
/// [`Error::InvalidRandomnessLength`] for wrong-size inputs, and
/// component failures.
pub(crate) fn encapsulate_derand<PQ: MlKemVariant, T: Group>(
    label: &[u8],
    ek: &[u8],
    randomness: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let (ek_pq, ek_t) = split_ek::<PQ, T>(ek)?;
    let (m, seed_e) = split_randomness::<T>(randomness)?;

    // prepareEncapsG: ss_PQ from the PQ encapsulation; a fresh
    // ephemeral scalar for the traditional side.
    let (ss_pq, ct_pq) = crate::pq::encapsulate_derand::<PQ>(ek_pq, m)?;
    let mut sk_e = T::random_scalar(seed_e)?;
    let ct_t = T::base_mult(&sk_e)?;
    let ss_t = T::element_dh(&sk_e, ek_t);
    sk_e.zeroize();
    let ss_t = ss_t?;
    let shared_secret = c2pri_combiner(&ss_pq, &ss_t, &ct_t, ek_t, label);
    let ciphertext = [ct_pq, ct_t].concat();
    Ok((shared_secret, ciphertext))
}

/// CG `Decaps(dk, ct)`: recompute the component keys from the hybrid
/// seed, decapsulate both components, and combine.
///
/// # Errors
///
/// [`Error::InvalidSeedLength`] / [`Error::InvalidCiphertextLength`]
/// for wrong-size inputs, [`Error::InvalidGroupElement`] for a
/// rejected traditional element.
pub(crate) fn decapsulate<PQ: MlKemVariant, T: Group>(
    label: &[u8],
    dk: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>> {
    if dk.len() != SEED_SIZE {
        return Err(Error::InvalidSeedLength {
            expected: SEED_SIZE,
            found: dk.len(),
        });
    }
    let (ct_pq, ct_t) = split_ct::<PQ, T>(ct)?;
    let expanded = expand_decaps_key::<PQ, T>(dk)?;
    let ss_pq = crate::pq::decapsulate::<PQ>(&expanded.seed_pq, ct_pq)?;
    let ss_t = T::element_dh(&expanded.dk_t, ct_t)?;
    Ok(c2pri_combiner(&ss_pq, &ss_t, ct_t, &expanded.ek_t, label))
}

/// Define one concrete hybrid KEM instance over its components.
macro_rules! hybrid_instance {
    ($name:ident, $pq:ty, $group:ty, $label:expr, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct $name;

        impl $name {
            /// The instance's registered label
            /// (draft-irtf-cfrg-concrete-hybrid-kems IANA table).
            pub const LABEL: &'static [u8] = $label;
            /// `KEM_H.Nseed` = `KEM_H.Ndk` = 32.
            pub const SEED_SIZE: usize = SEED_SIZE;
            /// `KEM_H.Nss` = 32.
            pub const NSS_SIZE: usize = SHARED_SECRET_SIZE;
            /// `KEM_H.Nek = KEM_PQ.Nek + Group_T.Nelem`.
            pub const NEK_SIZE: usize = <$pq as MlKemVariant>::NEK + <$group as Group>::NELEM;
            /// `KEM_H.Nct = KEM_PQ.Nct + Group_T.Nelem`.
            pub const NCT_SIZE: usize = <$pq as MlKemVariant>::NCT + <$group as Group>::NELEM;
            /// `Nrandom`: the 32-byte ML-KEM message plus the
            /// traditional seed (`Group_T.Nseed`).
            pub const NRANDOM_SIZE: usize =
                crate::pq::ML_KEM_RANDOMNESS_SIZE + <$group as Group>::NSEED;

            /// Fresh key generation: a random 32-byte hybrid seed and
            /// its encapsulation key.
            ///
            /// # Errors
            ///
            /// [`Error::Randomness`] if the OS randomness source fails,
            /// or a derivation failure for a degenerate seed.
            pub fn generate_key_pair() -> Result<(Vec<u8>, Vec<u8>)> {
                let mut seed = [0u8; SEED_SIZE];
                getrandom::fill(&mut seed).map_err(|e| Error::Randomness(e.to_string()))?;
                let out = Self::derive_key_pair(&seed);
                seed.zeroize();
                out
            }

            /// CG `DeriveKeyPair(seed)`: `(seed, concat(ek_PQ, ek_T))`.
            ///
            /// # Errors
            ///
            /// [`Error::InvalidSeedLength`] for a wrong-size seed.
            pub fn derive_key_pair(seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
                derive_key_pair::<$pq, $group>(seed)
            }

            /// CG `Encaps(ek)` with fresh OS randomness.
            ///
            /// # Errors
            ///
            /// See [`Self::encapsulate_derand`].
            pub fn encapsulate(ek: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
                encapsulate::<$pq, $group>(Self::LABEL, ek)
            }

            /// CG `EncapsDerand(ek, randomness)`:
            /// deterministic encapsulation for test vectors
            /// (`NRANDOM_SIZE` bytes).
            ///
            /// # Errors
            ///
            /// [`Error::InvalidEncapsulationKeyLength`] /
            /// [`Error::InvalidRandomnessLength`] for wrong-size inputs.
            pub fn encapsulate_derand(ek: &[u8], randomness: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
                encapsulate_derand::<$pq, $group>(Self::LABEL, ek, randomness)
            }

            /// CG `Decaps(dk, ct)`.
            ///
            /// # Errors
            ///
            /// [`Error::InvalidSeedLength`] /
            /// [`Error::InvalidCiphertextLength`] for wrong-size
            /// inputs, [`Error::InvalidGroupElement`] for a rejected
            /// traditional element.
            pub fn decapsulate(dk: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
                decapsulate::<$pq, $group>(Self::LABEL, dk, ct)
            }

            /// Threshold key generation: dealer-share both component
            /// decapsulation keys derived from the shared seed (see the
            /// crate's `threshold` module).
            ///
            /// # Errors
            ///
            /// [`Error::ThresholdUnsupportedGroup`] for instances
            /// without threshold support, [`Error::InvalidSeedLength`],
            /// and component ceremony failures.
            pub fn threshold_derive_key_pair(
                seed: &[u8],
                threshold: u32,
                party_count: u32,
            ) -> Result<ThresholdKeygenOutput> {
                crate::threshold::threshold_derive_key_pair::<$pq, $group>(
                    seed,
                    threshold,
                    party_count,
                )
            }

            /// Threshold encapsulation with fresh OS randomness. The
            /// PQ side needs no ceremony; the traditional side runs the
            /// threshold-ECDH agreement on a dealer-split ephemeral
            /// scalar (T-of-N demonstration).
            ///
            /// # Errors
            ///
            /// See [`Self::threshold_encapsulate_derand`].
            pub fn threshold_encapsulate(
                ek: &[u8],
                threshold: u32,
                party_count: u32,
            ) -> Result<ThresholdEncapsulation> {
                let mut randomness = vec![0u8; Self::NRANDOM_SIZE];
                getrandom::fill(&mut randomness).map_err(|e| Error::Randomness(e.to_string()))?;
                let out =
                    Self::threshold_encapsulate_derand(ek, &randomness, threshold, party_count);
                randomness.zeroize();
                out
            }

            /// Threshold encapsulation with caller-supplied randomness.
            ///
            /// # Errors
            ///
            /// [`Error::ThresholdUnsupportedGroup`] for instances
            /// without threshold support, input-length errors, and
            /// component ceremony failures.
            pub fn threshold_encapsulate_derand(
                ek: &[u8],
                randomness: &[u8],
                threshold: u32,
                party_count: u32,
            ) -> Result<ThresholdEncapsulation> {
                crate::threshold::threshold_encapsulate_derand::<$pq, $group>(
                    Self::LABEL,
                    ek,
                    randomness,
                    threshold,
                    party_count,
                )
            }

            /// Threshold decapsulation: any `threshold`-of-`N`
            /// coalition's share blobs for both components plus the
            /// standard ciphertext.
            ///
            /// # Errors
            ///
            /// [`Error::ShareCountMismatch`] when a component's share
            /// count does not equal `threshold`,
            /// [`Error::ShareComponentMismatch`] on foreign share
            /// blobs, [`Error::InvalidCiphertextLength`], and component
            /// ceremony failures.
            pub fn threshold_decapsulate(
                ecdh_shares: &[Vec<u8>],
                ml_kem_shares: &[Vec<u8>],
                threshold: u32,
                ct: &[u8],
            ) -> Result<Vec<u8>> {
                crate::threshold::threshold_decapsulate::<$pq, $group>(
                    Self::LABEL,
                    ecdh_shares,
                    ml_kem_shares,
                    threshold,
                    ct,
                )
            }
        }
    };
}

#[cfg(feature = "x25519")]
hybrid_instance!(
    MlKem768X25519,
    crate::pq::MlKem768Q,
    crate::group::X25519Group,
    br"\.//^\",
    "MLKEM768-X25519 — ML-KEM-768 + Curve25519 via the CG framework,\ndraft-irtf-cfrg-concrete-hybrid-kems §MLKEM768-X25519 (identical to\nthe X-Wing construction); label `\\.//^\\`."
);

#[cfg(feature = "p256")]
hybrid_instance!(
    MlKem768P256,
    crate::pq::MlKem768Q,
    crate::group::P256Group,
    b"MLKEM768-P256",
    "MLKEM768-P256 — ML-KEM-768 + P-256 via the CG framework,\ndraft-irtf-cfrg-concrete-hybrid-kems §MLKEM768-P256."
);

#[cfg(feature = "p384")]
hybrid_instance!(
    MlKem1024P384,
    crate::pq::MlKem1024Q,
    crate::group::P384Group,
    b"MLKEM1024-P384",
    "MLKEM1024-P384 — ML-KEM-1024 + P-384 via the CG framework,\ndraft-irtf-cfrg-concrete-hybrid-kems §MLKEM1024-P384."
);

#[cfg(feature = "p521")]
hybrid_instance!(
    MlKem1024P521,
    crate::pq::MlKem1024Q,
    crate::group::P521Group,
    b"MLKEM1024-P521",
    "MLKEM1024-P521 — ML-KEM-1024 + P-521. A Confium extension\nfollowing the draft's P-384 construction pattern (the concrete draft\ndoes not define a P-521 instance; see the crate README for the two\ndocumented deviations). The threshold methods return\n[`crate::Error::ThresholdUnsupportedGroup`]: P-521 has no\n`confium-tc-ecdh` support yet."
);

#[cfg(test)]
mod tests {
    use super::*;

    /// Instance size constants follow the draft's IANA table.
    #[test]
    fn instance_sizes_match_the_draft() {
        #[cfg(feature = "x25519")]
        {
            assert_eq!(MlKem768X25519::LABEL, b"\\.//^\\");
            assert_eq!(MlKem768X25519::NEK_SIZE, 1216);
            assert_eq!(MlKem768X25519::NCT_SIZE, 1120);
            assert_eq!(MlKem768X25519::NRANDOM_SIZE, 64);
        }
        #[cfg(feature = "p256")]
        {
            assert_eq!(MlKem768P256::LABEL, b"MLKEM768-P256");
            assert_eq!(MlKem768P256::NEK_SIZE, 1249);
            assert_eq!(MlKem768P256::NCT_SIZE, 1153);
            assert_eq!(MlKem768P256::NRANDOM_SIZE, 160);
        }
        #[cfg(feature = "p384")]
        {
            assert_eq!(MlKem1024P384::LABEL, b"MLKEM1024-P384");
            assert_eq!(MlKem1024P384::NEK_SIZE, 1665);
            assert_eq!(MlKem1024P384::NCT_SIZE, 1665);
            assert_eq!(MlKem1024P384::NRANDOM_SIZE, 80);
        }
        #[cfg(feature = "p521")]
        {
            assert_eq!(MlKem1024P521::LABEL, b"MLKEM1024-P521");
            assert_eq!(MlKem1024P521::NEK_SIZE, 1701);
            assert_eq!(MlKem1024P521::NCT_SIZE, 1701);
            assert_eq!(MlKem1024P521::NRANDOM_SIZE, 164);
        }
    }

    /// Round trip for every enabled instance.
    #[test]
    fn round_trip_all_instances() {
        #[cfg(feature = "x25519")]
        round_trip::<crate::pq::MlKem768Q, crate::group::X25519Group>(MlKem768X25519::LABEL);
        #[cfg(feature = "p256")]
        round_trip::<crate::pq::MlKem768Q, crate::group::P256Group>(MlKem768P256::LABEL);
        #[cfg(feature = "p384")]
        round_trip::<crate::pq::MlKem1024Q, crate::group::P384Group>(MlKem1024P384::LABEL);
        #[cfg(feature = "p521")]
        round_trip::<crate::pq::MlKem1024Q, crate::group::P521Group>(MlKem1024P521::LABEL);
    }

    fn round_trip<PQ: MlKemVariant, T: Group>(label: &[u8]) {
        let mut seed = [0u8; SEED_SIZE];
        getrandom::fill(&mut seed).expect("rng");
        let (dk, ek) = derive_key_pair::<PQ, T>(&seed).expect("keygen");
        assert_eq!(dk.len(), SEED_SIZE);
        assert_eq!(ek.len(), PQ::NEK + T::NELEM);
        let (ss, ct) = encapsulate::<PQ, T>(label, &ek).expect("encaps");
        assert_eq!(ct.len(), PQ::NCT + T::NELEM);
        assert_eq!(ss.len(), SHARED_SECRET_SIZE);
        let back = decapsulate::<PQ, T>(label, &dk, &ct).expect("decaps");
        assert_eq!(back, ss);
    }

    /// Typed input-length errors on every instance.
    #[test]
    fn length_errors_are_typed() {
        let err = decapsulate::<crate::pq::MlKem768Q, crate::group::X25519Group>(
            MlKem768X25519::LABEL,
            &[0u8; 16],
            &[0u8; 1120],
        )
        .expect_err("short seed");
        assert!(matches!(
            err,
            Error::InvalidSeedLength {
                expected: 32,
                found: 16
            }
        ));
    }
}
