//! Standard single-party FIPS 205 operations via the RustCrypto
//! [`slh_dsa`] crate.
//!
//! Byte encodings are exactly what the `slh-dsa` crate emits and
//! accepts:
//!
//! - **Verification key (vk)** — the FIPS 205 public key
//!   `PK.seed ‖ PK.root` (`VerifyingKey::to_bytes`), `2n` bytes for the
//!   parameter set's `n`. Encoders and decoders are the unmodified
//!   crate's, so any standards-conformant verifier accepts signatures
//!   produced here and vice versa.
//! - **Signing seed** — the FIPS 205 private-key pair
//!   `(SK.seed, SK.prf)`, concatenated into one `2n`-byte buffer. This
//!   is the value the dealer secret-shares in this crate; the public
//!   `PK.seed` is *not* part of the secret, it travels inside the
//!   verification key and is fed back when the reconstructed seed is
//!   turned into a signing key (`slh_keygen_internal` is deterministic
//!   in `(SK.seed, SK.prf, PK.seed)`).
//!
//! Signing is the standard deterministic FIPS 205 path (`opt_rand =
//! PK.seed`): the same seed and message always produce the same
//! signature, which is what makes the byte-equality property tests
//! against a plain single-party key exact.
//!
//! Note the cost property documented in [`crate::SECURITY`]: FIPS 205
//! signing is inherently serial (FORS + hypertree over the whole
//! message digest). There is no per-party partial signing to aggregate —
//! the threshold layer adds sharing, custody, and quorum control, and
//! the signing computation itself is the standard single-holder cost.

use slh_dsa::signature::{Keypair as _, Signer as _, Verifier as _};
use zeroize::Zeroize as _;

use crate::error::{Error, Result};
use crate::params::ParameterSet;

/// Dispatch on [`ParameterSet`], binding the concrete `slh-dsa`
/// parameter type to `$set` and its `n` to `$n` in each arm. This is
/// the single place where the enum-to-type mapping lives; adding a
/// parameter set means one enum variant and one arm here — nothing
/// else.
macro_rules! for_set {
    ($params:expr => |$set:ident, $n:ident| $body:expr) => {
        match $params {
            ParameterSet::Shake128s => {
                type $set = slh_dsa::Shake128s;
                let $n = 16;
                $body
            }
            ParameterSet::Shake128f => {
                type $set = slh_dsa::Shake128f;
                let $n = 16;
                $body
            }
            ParameterSet::Shake192s => {
                type $set = slh_dsa::Shake192s;
                let $n = 24;
                $body
            }
            ParameterSet::Shake192f => {
                type $set = slh_dsa::Shake192f;
                let $n = 24;
                $body
            }
            ParameterSet::Shake256s => {
                type $set = slh_dsa::Shake256s;
                let $n = 32;
                $body
            }
            ParameterSet::Shake256f => {
                type $set = slh_dsa::Shake256f;
                let $n = 32;
                $body
            }
            ParameterSet::Sha2_128s => {
                type $set = slh_dsa::Sha2_128s;
                let $n = 16;
                $body
            }
            ParameterSet::Sha2_128f => {
                type $set = slh_dsa::Sha2_128f;
                let $n = 16;
                $body
            }
            ParameterSet::Sha2_192s => {
                type $set = slh_dsa::Sha2_192s;
                let $n = 24;
                $body
            }
            ParameterSet::Sha2_192f => {
                type $set = slh_dsa::Sha2_192f;
                let $n = 24;
                $body
            }
            ParameterSet::Sha2_256s => {
                type $set = slh_dsa::Sha2_256s;
                let $n = 32;
                $body
            }
            ParameterSet::Sha2_256f => {
                type $set = slh_dsa::Sha2_256f;
                let $n = 32;
                $body
            }
        }
    };
}
pub(crate) use for_set;

/// A freshly generated SLH-DSA keypair in standard byte encodings.
///
/// The seed buffer is the caller's to zeroize; use [`zeroize_seed`]
/// after a dealer ceremony has consumed it.
#[derive(Debug, Clone)]
pub struct KeypairOutput {
    /// Standard FIPS 205 encoded verification key (`PK.seed ‖ PK.root`).
    pub verification_key: Vec<u8>,
    /// The `2n`-byte signing seed `(SK.seed ‖ SK.prf)` for the
    /// keypair's parameter set.
    pub seed: Vec<u8>,
}

/// Zeroize a caller-owned signing-seed buffer.
///
/// Provided so callers do not need a direct `zeroize` dependency for the
/// post-ceremony cleanup of key material they already hold.
pub fn zeroize_seed(seed: &mut [u8]) {
    seed.zeroize();
}

/// Validate a dealer-shaped seed buffer: exactly `SK.seed ‖ SK.prf`.
fn validate_seed(seed: &[u8], expected: usize) -> Result<()> {
    if seed.len() != expected {
        return Err(Error::InvalidSeedLength {
            expected,
            found: seed.len(),
        });
    }
    Ok(())
}

/// Validate a verification-key buffer and return the `PK.seed` half.
fn pk_seed_of(verification_key: &[u8], n: usize) -> Result<&[u8]> {
    if verification_key.len() != 2 * n {
        return Err(Error::InvalidVerificationKeyLength {
            expected: 2 * n,
            found: verification_key.len(),
        });
    }
    Ok(&verification_key[..n])
}

/// Build the standard signing key for a seed buffer and a verification
/// key. The verification key supplies the public `PK.seed`;
/// `PK.root` is recomputed deterministically and the session layer
/// self-verifies the produced signature against the full key, so a
/// mismatched verification key aborts instead of emitting a bad
/// signature.
fn signing_key_for<P: slh_dsa::ParameterSet>(
    seed: &[u8],
    verification_key: &[u8],
    n: usize,
) -> Result<slh_dsa::SigningKey<P>> {
    validate_seed(seed, 2 * n)?;
    let pk_seed = pk_seed_of(verification_key, n)?;
    Ok(slh_dsa::SigningKey::<P>::slh_keygen_internal(
        &seed[..n],
        &seed[n..],
        pk_seed,
    ))
}

/// Derive the standard FIPS 205 `2n`-byte verification key (`PK.seed ‖ PK.root`)
/// deterministically from `(SK.seed ‖ SK.prf)` and `PK.seed` (control-grade
/// reference used by the dealer-less DKG tests; the distributed layers
/// evaluate `PK.root` under MPC instead).
#[cfg(test)]
pub(crate) fn derive_verification_key(
    params: ParameterSet,
    seed: &[u8],
    pk_seed: &[u8],
) -> Result<Vec<u8>> {
    for_set!(params => |Set, n| {
        validate_seed(seed, 2 * n)?;
        if pk_seed.len() != n {
            return Err(Error::InvalidVerificationKeyLength {
                expected: 2 * n,
                found: pk_seed.len(),
            });
        }
        let signing = slh_dsa::SigningKey::<Set>::slh_keygen_internal(
            &seed[..n],
            &seed[n..],
            pk_seed,
        );
        Ok(signing.verifying_key().to_vec())
    })
}

/// Keygen path for one concrete `slh-dsa` parameter type.
fn keygen_generic<P: slh_dsa::ParameterSet + 'static>(n: usize) -> Result<KeypairOutput> {
    use rand_core::RngCore as _;
    let mut sk_seed = vec![0u8; n];
    let mut sk_prf = vec![0u8; n];
    let mut pk_seed = vec![0u8; n];
    rand_core::OsRng.fill_bytes(&mut sk_seed);
    rand_core::OsRng.fill_bytes(&mut sk_prf);
    rand_core::OsRng.fill_bytes(&mut pk_seed);
    let signing = slh_dsa::SigningKey::<P>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
    // The shared secret buffer is the concatenated pair
    // (SK.seed ‖ SK.prf); the SigningKey itself zeroizes on drop
    // (slh-dsa `zeroize` feature).
    let mut seed = Vec::with_capacity(2 * n);
    seed.extend_from_slice(&sk_seed);
    seed.extend_from_slice(&sk_prf);
    sk_seed.zeroize();
    sk_prf.zeroize();
    let verification_key = signing.verifying_key().to_vec();
    Ok(KeypairOutput {
        verification_key,
        seed,
    })
}

/// Sign path for one concrete `slh-dsa` parameter type.
fn sign_generic<P: slh_dsa::ParameterSet>(
    seed: &[u8],
    verification_key: &[u8],
    message: &[u8],
    n: usize,
) -> Result<Vec<u8>> {
    let signing = signing_key_for::<P>(seed, verification_key, n)?;
    Ok(signing.sign(message).to_vec())
}

/// Verify path for one concrete `slh-dsa` parameter type.
fn verify_generic<P: slh_dsa::ParameterSet>(
    verification_key: &[u8],
    message: &[u8],
    signature: &[u8],
    expected_sig_size: usize,
) -> Result<()> {
    if signature.len() != expected_sig_size {
        return Err(Error::InvalidSignatureLength {
            expected: expected_sig_size,
            found: signature.len(),
        });
    }
    let vk = slh_dsa::VerifyingKey::<P>::try_from(verification_key)
        .map_err(|_e| Error::InvalidVerificationKey)?;
    let sig = <slh_dsa::Signature<P>>::try_from(signature)
        .map_err(|_e| Error::InvalidSignatureEncoding)?;
    vk.verify(message, &sig)
        .map_err(|_e| Error::SignatureVerificationFailed)
}

/// Generate a fresh SLH-DSA keypair for `params`.
///
/// Returns the standard FIPS 205 verification key (`PK.seed ‖ PK.root`,
/// `2n` bytes) and the `2n`-byte signing seed `(SK.seed ‖ SK.prf)`. The
/// caller owns the seed and should zeroize it ([`zeroize_seed`]) once a
/// dealer ceremony has consumed it.
///
/// # Errors
///
/// Only [`Error::Internal`] is theoretically possible; OS randomness
/// failure aborts the process per the `getrandom` convention.
pub fn keygen(params: ParameterSet) -> Result<KeypairOutput> {
    for_set!(params => |Set, n| keygen_generic::<Set>(n))
}

/// Deterministically sign `message` with an existing signing seed.
///
/// `seed` is the `2n`-byte `(SK.seed ‖ SK.prf)` buffer and
/// `verification_key` the `2n`-byte `PK.seed ‖ PK.root` key the
/// signature will verify under; `PK.seed` is taken from the
/// verification key. The signature is the standard FIPS 205 encoding —
/// identical to what a plain single-party key built from the same
/// values produces.
///
/// # Errors
///
/// [`Error::InvalidSeedLength`] or
/// [`Error::InvalidVerificationKeyLength`] for wrong-size inputs.
pub fn sign(
    params: ParameterSet,
    seed: &[u8],
    verification_key: &[u8],
    message: &[u8],
) -> Result<Vec<u8>> {
    for_set!(params => |Set, n| sign_generic::<Set>(seed, verification_key, message, n))
}

/// Verify a standard FIPS 205 signature with the standard verifier.
///
/// # Errors
///
/// [`Error::InvalidVerificationKeyLength`] for a wrong-size key,
/// [`Error::InvalidVerificationKey`] when the key fails the standard
/// decoder, [`Error::InvalidSignatureLength`] for a wrong-size
/// signature, [`Error::InvalidSignatureEncoding`] when the signature
/// bytes fail the standard decoder, and
/// [`Error::SignatureVerificationFailed`] when verification rejects.
pub fn verify(
    params: ParameterSet,
    verification_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    for_set!(params => |Set, n| {
        pk_seed_of(verification_key, n)?;
        verify_generic::<Set>(
            verification_key,
            message,
            signature,
            params.signature_size(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sets the default-test crypto loops exercise: the original
    /// SHAKE-128 coverage, whose debug-build signing cost fits the CI
    /// budget. Every other set is exercised by the round trips in
    /// `tests/parameter_sets.rs` (192/256 `s` variants are
    /// minutes-scale in a debug build and run there, explicitly).
    const LOOP_SETS: [ParameterSet; 2] = [ParameterSet::Shake128s, ParameterSet::Shake128f];

    #[test]
    fn keygen_emits_standard_sizes() {
        for set in LOOP_SETS {
            let kp = keygen(set).expect("keygen");
            assert_eq!(kp.verification_key.len(), set.verification_key_size());
            assert_eq!(kp.seed.len(), set.seed_size());
        }
    }

    #[test]
    fn deterministic_sign_and_standard_verify() {
        for set in LOOP_SETS {
            let kp = keygen(set).expect("keygen");
            let msg = b"stateless hash-based threshold signing";
            let a = sign(set, &kp.seed, &kp.verification_key, msg).expect("sign a");
            let b = sign(set, &kp.seed, &kp.verification_key, msg).expect("sign b");
            assert_eq!(
                a, b,
                "FIPS 205 signing is deterministic (opt_rand = PK.seed)"
            );
            assert_eq!(a.len(), set.signature_size());
            verify(set, &kp.verification_key, msg, &a).expect("verify");
            assert!(verify(set, &kp.verification_key, b"other", &a).is_err());
            let mut bad = a.clone();
            bad[100] ^= 1;
            assert!(verify(set, &kp.verification_key, msg, &bad).is_err());
        }
    }

    #[test]
    fn mismatched_verification_key_yields_nonverifying_signature() {
        // A verification key whose PK.seed differs from the one the seed
        // was generated with produces a signature the standard verifier
        // rejects — the session self-check catches ceremony mistakes.
        let kp = keygen(ParameterSet::Shake128s).expect("keygen");
        let other = keygen(ParameterSet::Shake128s).expect("other keygen");
        let msg = b"m";
        let sig = sign(
            ParameterSet::Shake128s,
            &kp.seed,
            &other.verification_key,
            msg,
        )
        .expect("sign with wrong vk");
        assert!(verify(ParameterSet::Shake128s, &other.verification_key, msg, &sig).is_err());
    }

    #[test]
    fn wrong_size_inputs_rejected() {
        let kp = keygen(ParameterSet::Shake128s).expect("keygen");
        assert!(matches!(
            sign(
                ParameterSet::Shake128s,
                &[0u8; 31],
                &kp.verification_key,
                b"m"
            ),
            Err(Error::InvalidSeedLength {
                expected: 32,
                found: 31
            })
        ));
        assert!(matches!(
            sign(
                ParameterSet::Shake128s,
                &kp.seed,
                &kp.verification_key[..31],
                b"m"
            ),
            Err(Error::InvalidVerificationKeyLength {
                expected: 32,
                found: 31
            })
        ));
        assert!(matches!(
            verify(
                ParameterSet::Shake128s,
                &kp.verification_key,
                b"m",
                &[0u8; 10]
            ),
            Err(Error::InvalidSignatureLength {
                expected: 7856,
                found: 10
            })
        ));
        assert!(matches!(
            verify(
                ParameterSet::Shake128s,
                &kp.verification_key,
                b"m",
                &[0u8; 7856]
            ),
            Err(Error::SignatureVerificationFailed)
        ));
    }

    #[test]
    fn wrong_size_inputs_rejected_at_higher_levels() {
        // The same length validation against the 192/256-level sizes
        // (2n = 48/64). The length checks fire before any FIPS 205
        // computation, so no expensive keygen is needed.
        for set in [ParameterSet::Shake192s, ParameterSet::Sha2_256f] {
            let short_seed = vec![0u8; set.seed_size() - 1];
            let full_seed = vec![0u8; set.seed_size()];
            let short_vk = vec![0u8; set.verification_key_size() - 1];
            let full_vk = vec![0u8; set.verification_key_size()];
            assert!(matches!(
                sign(set, &short_seed, &full_vk, b"m"),
                Err(Error::InvalidSeedLength { expected, found })
                    if expected == set.seed_size() && found == set.seed_size() - 1
            ));
            assert!(matches!(
                sign(set, &full_seed, &short_vk, b"m"),
                Err(Error::InvalidVerificationKeyLength { expected, found })
                    if expected == set.verification_key_size()
                        && found == set.verification_key_size() - 1
            ));
            assert!(matches!(
                verify(set, &full_vk, b"m", &[0u8; 10]),
                Err(Error::InvalidSignatureLength { expected, .. })
                    if expected == set.signature_size()
            ));
        }
    }

    #[test]
    fn zeroize_seed_helper_clears_caller_buffers() {
        let mut seed = vec![0xABu8; ParameterSet::Shake128s.seed_size()];
        zeroize_seed(&mut seed);
        assert!(seed.iter().all(|&b| b == 0));
    }
}
