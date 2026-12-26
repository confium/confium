//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::tc_bls` (feature `research`); this crate's API is not a
//! stable surface.
//!
//! Threshold BLS signatures over BLS12-381.
//!
//! Real BLS12-381 cryptography (the `min_pk` ciphersuite: 48-byte
//! compressed G1 public keys and 96-byte compressed G2 signatures) with
//! Shamir secret sharing and Lagrange-weighted threshold aggregation:
//!
//! - [`keygen`] deals a random degree-`t-1` polynomial `f` over the
//!   BLS12-381 scalar field: share `i` is `f(i)` and the group public
//!   key is `f(0)·G1`.
//! - [`partial_sign`] signs the message's hash-to-curve point `H(msg)`
//!   (RFC 9380 `BLS12381G2_XMD:SHA-256_SSWU_RO` with the
//!   draft-irtf-cfrg-bls-signature "basic" DST) with the share scalar:
//!   `σ_i = f(i)·H(msg)`.
//! - [`aggregate_partials`] interpolates the partial signatures at
//!   zero: `σ = Σ λ_i·σ_i = f(0)·H(msg)` — a standard BLS12-381
//!   signature that verifies under any standard implementation (`blst`,
//!   `py_ecc`, ...).
//! - [`aggregate_signatures`] / [`aggregate_public_keys`] are the
//!   native BLS aggregation property for same-message signatures from
//!   independent keys.
//!
//! BLS signatures natively aggregate: many signatures over the same
//! message under different public keys combine into one short
//! signature, and the same holds for the threshold form above. This is
//! useful for OIML MAA: multiple IAs co-sign a single CNML certificate,
//! aggregated into one.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use bls12_381::hash_to_curve::{ExpandMsgXmd, HashToCurve};
use bls12_381::{G1Affine, G1Projective, G2Affine, G2Projective, Scalar, pairing};
use serde::{Deserialize, Serialize};
use sha2_v10::Sha256;

/// Algorithm identifier.
pub const ALGORITHM: &str = "BLS-threshold";

/// Domain separation tag of the draft-irtf-cfrg-bls-signature "Basic"
/// scheme for the BLS12-381 `min_pk` ciphersuite (`NUL` = no augment).
pub const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_";

/// Compressed G1 public key length on BLS12-381.
pub const PUBLIC_KEY_LEN: usize = 48;

/// Compressed G2 signature length on BLS12-381.
pub const SIGNATURE_LEN: usize = 96;

/// Scalar share length (canonical little-endian scalar encoding).
pub const SHARE_LEN: usize = 32;

/// A BLS12-381 public key: a compressed G1 point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKey {
    /// Compressed G1 point (`PUBLIC_KEY_LEN` bytes).
    pub bytes: Vec<u8>,
}

impl PublicKey {
    /// Wrap a compressed G1 encoding, validating the point (on-curve and
    /// in the prime-order subgroup).
    pub fn from_compressed(bytes: &[u8]) -> Result<Self, BlsError> {
        let encoded = to_array::<PUBLIC_KEY_LEN>(bytes)
            .ok_or(BlsError::Malformed("public key must be 48 bytes"))?;
        Option::<G1Affine>::from(G1Affine::from_compressed(&encoded))
            .ok_or(BlsError::Malformed("invalid BLS12-381 G1 public key"))?;
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    fn to_affine(&self) -> Result<G1Affine, BlsError> {
        let encoded = to_array::<PUBLIC_KEY_LEN>(&self.bytes)
            .ok_or(BlsError::Malformed("public key must be 48 bytes"))?;
        Option::<G1Affine>::from(G1Affine::from_compressed(&encoded))
            .ok_or(BlsError::Malformed("invalid BLS12-381 G1 public key"))
    }
}

/// A BLS12-381 signature: a compressed G2 point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    /// Compressed G2 point (`SIGNATURE_LEN` bytes).
    pub bytes: Vec<u8>,
}

impl Signature {
    /// Wrap a compressed G2 encoding, validating the point (on-curve and
    /// in the prime-order subgroup).
    pub fn from_compressed(bytes: &[u8]) -> Result<Self, BlsError> {
        let encoded = to_array::<SIGNATURE_LEN>(bytes)
            .ok_or(BlsError::Malformed("signature must be 96 bytes"))?;
        Option::<G2Affine>::from(G2Affine::from_compressed(&encoded))
            .ok_or(BlsError::Malformed("invalid BLS12-381 G2 signature"))?;
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    fn to_affine(&self) -> Result<G2Affine, BlsError> {
        let encoded = to_array::<SIGNATURE_LEN>(&self.bytes)
            .ok_or(BlsError::Malformed("signature must be 96 bytes"))?;
        Option::<G2Affine>::from(G2Affine::from_compressed(&encoded))
            .ok_or(BlsError::Malformed("invalid BLS12-381 G2 signature"))
    }
}

/// A threshold share of the BLS signing key: the scalar `f(i)` for
/// party `party_index` (1-based).
///
/// The secret `bytes` field is zeroized on drop.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Share {
    /// Party index, `1..=party_count`.
    pub party_index: u32,
    /// Share scalar (`SHARE_LEN` bytes, canonical little-endian).
    pub bytes: Vec<u8>,
}

impl Share {
    fn to_scalar(&self) -> Result<Scalar, BlsError> {
        let encoded = to_array::<SHARE_LEN>(&self.bytes)
            .ok_or(BlsError::Malformed("share must be 32 bytes"))?;
        Option::<Scalar>::from(Scalar::from_bytes(&encoded))
            .ok_or(BlsError::Malformed("share is not a canonical scalar"))
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.bytes.zeroize();
    }
}

/// Errors during BLS operations.
///
/// `#[non_exhaustive]`: match with a wildcard arm — new failure modes
/// may be added without a breaking change.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BlsError {
    /// Fewer than T partial signatures were supplied to an aggregation
    /// call. The threshold was set during DKG; the caller must collect
    /// at least T partials before aggregating.
    /// Caller action: wait for more partials from peers.
    #[error("threshold not met")]
    ThresholdNotMet,
    /// Aggregation failed — typically because the supplied partials
    /// are inconsistent (different messages, wrong group operation).
    /// The string describes the specific failure.
    /// Caller action: inspect the message; restart the round if needed.
    #[error("aggregation failed: {0}")]
    AggregationFailed(String),
    /// The aggregated signature failed verification against the joint
    /// public key. Indicates either a Byzantine participant or a
    /// corrupted public key / message.
    /// Caller action: re-run the verification with a known-good key
    /// before reporting the issue.
    #[error("invalid signature")]
    InvalidSignature,
    /// The threshold parameters are unusable (threshold of zero, threshold
    /// above the party count, mismatched partial/index slices).
    #[error("invalid threshold parameters: {0}")]
    InvalidParameters(String),
    /// A point or scalar encoding was malformed.
    #[error("malformed encoding: {0}")]
    Malformed(&'static str),
    /// The same party index was supplied more than once to an aggregation.
    #[error("duplicate party index {0}")]
    DuplicatePartyIndex(u32),
    /// A party index was zero. Party indices are 1-based (share `i` is
    /// `f(i)`).
    #[error("invalid party index {0}: indices are 1-based")]
    InvalidPartyIndex(u32),
    /// The operating-system randomness source failed.
    #[error("randomness source failed: {0}")]
    Rng(String),
}

/// Output of a dealer-based threshold key ceremony ([`keygen`]).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeygenOutput {
    /// One share per party, `party_index` running `1..=party_count`.
    pub shares: Vec<Share>,
    /// Public key of each share (`f(i)·G1`), aligned with [`Self::shares`];
    /// verifies that party's partial signatures with [`verify`].
    pub share_public_keys: Vec<PublicKey>,
    /// The group public key `f(0)·G1`.
    pub public_key: PublicKey,
}

/// Deal a random `threshold`-of-`party_count` BLS12-381 key split.
///
/// Draws a degree-`threshold-1` polynomial over the scalar field with a
/// random constant term `f(0)`; share `i` is `f(i)` and the group
/// public key is `f(0)·G1`.
pub fn keygen(threshold: u32, party_count: usize) -> Result<KeygenOutput, BlsError> {
    if threshold == 0 || threshold as usize > party_count || party_count == 0 {
        return Err(BlsError::InvalidParameters(format!(
            "threshold {threshold} of {party_count} parties is not a valid split"
        )));
    }
    if party_count > u32::MAX as usize {
        return Err(BlsError::InvalidParameters(
            "party count exceeds the u32 index space".into(),
        ));
    }

    let mut coeffs = Vec::with_capacity(threshold as usize);
    for _ in 0..threshold {
        coeffs.push(random_scalar()?);
    }

    let generator = G1Projective::generator();
    let mut shares = Vec::with_capacity(party_count);
    let mut share_public_keys = Vec::with_capacity(party_count);
    for i in 1..=party_count as u32 {
        let x = Scalar::from(u64::from(i));
        let y = eval_polynomial(&coeffs, &x);
        shares.push(Share {
            party_index: i,
            bytes: y.to_bytes().to_vec(),
        });
        let pk = G1Affine::from(generator * y).to_compressed();
        share_public_keys.push(PublicKey { bytes: pk.to_vec() });
    }

    let public_key = PublicKey {
        bytes: G1Affine::from(generator * coeffs[0])
            .to_compressed()
            .to_vec(),
    };
    Ok(KeygenOutput {
        shares,
        share_public_keys,
        public_key,
    })
}

/// Sign `message` with one party's share scalar: `σ_i = f(i)·H(msg)`.
pub fn partial_sign(share: &Share, message: &[u8]) -> Result<Signature, BlsError> {
    let scalar = share.to_scalar()?;
    let hashed = hash_to_g2(message);
    let sig = G2Affine::from(hashed * scalar);
    Ok(Signature {
        bytes: sig.to_compressed().to_vec(),
    })
}

/// Combine partial signatures into the threshold signature.
///
/// `indices[k]` is the party index of `partials[k]` (the same indices
/// the shares carry). The Lagrange coefficients at zero reconstruct the
/// signature `σ = Σ λ_i·σ_i = f(0)·H(msg)`; with at least `threshold`
/// valid partials the result is identical for every qualifying subset.
pub fn aggregate_partials(
    partials: &[Signature],
    indices: &[u32],
    threshold: u32,
) -> Result<Signature, BlsError> {
    if partials.len() != indices.len() {
        return Err(BlsError::InvalidParameters(format!(
            "{} partial signatures for {} party indices",
            partials.len(),
            indices.len()
        )));
    }
    if partials.len() < threshold as usize {
        return Err(BlsError::ThresholdNotMet);
    }

    let xs: Vec<Scalar> = indices
        .iter()
        .map(|&i| Scalar::from(u64::from(i)))
        .collect();
    let mut acc = G2Projective::identity();

    for (k, sig) in partials.iter().enumerate() {
        if indices[k] == 0 {
            return Err(BlsError::InvalidPartyIndex(0));
        }
        let point = sig.to_affine()?;

        // Lagrange coefficient λ_k = Π_{j≠k} x_j / (x_j − x_k).
        let mut num = Scalar::one();
        let mut den = Scalar::one();
        for (j, xj) in xs.iter().enumerate() {
            if j == k {
                continue;
            }
            num *= xj;
            den *= xj - xs[k];
        }
        if den == Scalar::zero() {
            return Err(BlsError::DuplicatePartyIndex(indices[k]));
        }
        let den_inv = Option::<Scalar>::from(den.invert())
            .ok_or(BlsError::DuplicatePartyIndex(indices[k]))?;
        let lambda = num * den_inv;
        acc += G2Projective::from(point) * lambda;
    }

    Ok(Signature {
        bytes: G2Affine::from(acc).to_compressed().to_vec(),
    })
}

/// Verify a BLS12-381 signature: `e(pk, H(msg)) == e(G1, σ)`.
///
/// Returns `false` for malformed encodings as well as for invalid
/// signatures.
pub fn verify(public_key: &PublicKey, message: &[u8], signature: &Signature) -> bool {
    let Ok(pk) = public_key.to_affine() else {
        return false;
    };
    let Ok(sig) = signature.to_affine() else {
        return false;
    };
    let hashed = G2Affine::from(hash_to_g2(message));
    pairing(&pk, &hashed) == pairing(&G1Affine::generator(), &sig)
}

/// Aggregate same-message BLS signatures from independent keys into one.
///
/// The result verifies under the aggregate public key
/// ([`aggregate_public_keys`]) over the same message.
pub fn aggregate_signatures(signatures: &[Signature]) -> Result<Signature, BlsError> {
    if signatures.is_empty() {
        return Err(BlsError::AggregationFailed(
            "no signatures to aggregate".into(),
        ));
    }
    let mut acc = G2Projective::identity();
    for sig in signatures {
        acc += G2Projective::from(sig.to_affine()?);
    }
    Ok(Signature {
        bytes: G2Affine::from(acc).to_compressed().to_vec(),
    })
}

/// Aggregate public keys for [`aggregate_signatures`]: the sum of the
/// signer keys `pk_1 + ... + pk_n`.
pub fn aggregate_public_keys(keys: &[PublicKey]) -> Result<PublicKey, BlsError> {
    if keys.is_empty() {
        return Err(BlsError::AggregationFailed(
            "no public keys to aggregate".into(),
        ));
    }
    let mut acc = G1Projective::identity();
    for key in keys {
        acc += G1Projective::from(key.to_affine()?);
    }
    Ok(PublicKey {
        bytes: G1Affine::from(acc).to_compressed().to_vec(),
    })
}

fn hash_to_g2(message: &[u8]) -> G2Projective {
    <G2Projective as HashToCurve<ExpandMsgXmd<Sha256>>>::hash_to_curve([message], DST)
}

fn eval_polynomial(coeffs: &[Scalar], x: &Scalar) -> Scalar {
    let mut acc = Scalar::zero();
    for coeff in coeffs.iter().rev() {
        acc = acc * x + coeff;
    }
    acc
}

fn random_scalar() -> Result<Scalar, BlsError> {
    let mut bytes = [0u8; 64];
    getrandom::fill(&mut bytes).map_err(|e| BlsError::Rng(e.to_string()))?;
    Ok(Scalar::from_bytes_wide(&bytes))
}

fn to_array<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    bytes.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn partial_pair(kg: &KeygenOutput, msg: &[u8], a: usize, b: usize) -> Signature {
        let p0 = partial_sign(&kg.shares[a], msg).unwrap();
        let p1 = partial_sign(&kg.shares[b], msg).unwrap();
        aggregate_partials(
            &[p0, p1],
            &[kg.shares[a].party_index, kg.shares[b].party_index],
            2,
        )
        .unwrap()
    }

    #[test]
    fn threshold_sign_verify_roundtrip() {
        let kg = keygen(2, 3).unwrap();
        let msg = b"confium threshold bls message";
        let sig = partial_pair(&kg, msg, 0, 2);
        assert!(verify(&kg.public_key, msg, &sig));
        assert!(!verify(&kg.public_key, b"another message", &sig));
    }

    #[test]
    fn every_threshold_subset_agrees() {
        let kg = keygen(2, 3).unwrap();
        let msg = b"subset independence";
        let s01 = partial_pair(&kg, msg, 0, 1);
        let s02 = partial_pair(&kg, msg, 0, 2);
        let s12 = partial_pair(&kg, msg, 1, 2);
        assert_eq!(s01.bytes, s02.bytes);
        assert_eq!(s02.bytes, s12.bytes);
        assert!(verify(&kg.public_key, msg, &s01));
    }

    #[test]
    fn share_public_keys_verify_partials() {
        let kg = keygen(2, 3).unwrap();
        let msg = b"partial verification";
        let partial = partial_sign(&kg.shares[1], msg).unwrap();
        assert!(verify(&kg.share_public_keys[1], msg, &partial));
        assert!(!verify(&kg.share_public_keys[0], msg, &partial));
    }

    #[test]
    fn below_threshold_is_rejected() {
        let kg = keygen(3, 5).unwrap();
        let msg = b"too few";
        let p = partial_sign(&kg.shares[0], msg).unwrap();
        assert!(matches!(
            aggregate_partials(&[p], &[1], 3),
            Err(BlsError::ThresholdNotMet)
        ));
    }

    #[test]
    fn duplicate_indices_are_rejected() {
        let kg = keygen(2, 3).unwrap();
        let msg = b"dup";
        let p0 = partial_sign(&kg.shares[0], msg).unwrap();
        let p1 = partial_sign(&kg.shares[1], msg).unwrap();
        assert!(matches!(
            aggregate_partials(&[p0, p1], &[1, 1], 2),
            Err(BlsError::DuplicatePartyIndex(1))
        ));
    }

    #[test]
    fn zero_index_is_rejected() {
        let kg = keygen(2, 3).unwrap();
        let msg = b"zero index";
        let p0 = partial_sign(&kg.shares[0], msg).unwrap();
        assert!(matches!(
            aggregate_partials(&[p0], &[0], 1),
            Err(BlsError::InvalidPartyIndex(0))
        ));
    }

    #[test]
    fn invalid_keygen_parameters() {
        assert!(matches!(keygen(0, 3), Err(BlsError::InvalidParameters(_))));
        assert!(matches!(keygen(4, 3), Err(BlsError::InvalidParameters(_))));
    }

    #[test]
    fn malformed_encodings_are_rejected() {
        assert!(matches!(
            PublicKey::from_compressed(&[0u8; 5]),
            Err(BlsError::Malformed(_))
        ));
        assert!(matches!(
            Signature::from_compressed(&[0u8; 5]),
            Err(BlsError::Malformed(_))
        ));
        let bad = Signature {
            bytes: vec![0u8; SIGNATURE_LEN],
        };
        assert!(!verify(
            &PublicKey {
                bytes: vec![0u8; PUBLIC_KEY_LEN]
            },
            b"m",
            &bad
        ));
    }

    #[test]
    fn empty_aggregation_fails() {
        assert!(aggregate_signatures(&[]).is_err());
        assert!(aggregate_public_keys(&[]).is_err());
    }

    #[test]
    fn aggregate_independent_signers() {
        // Two independent keys sign the same message; aggregate the
        // signatures and verify under the aggregate public key.
        let k1 = keygen(1, 1).unwrap();
        let k2 = keygen(1, 1).unwrap();
        let msg = b"native aggregation";
        let s1 = partial_sign(&k1.shares[0], msg).unwrap();
        let s2 = partial_sign(&k2.shares[0], msg).unwrap();
        let agg = aggregate_signatures(&[s1, s2]).unwrap();
        let agg_pk =
            aggregate_public_keys(&[k1.public_key.clone(), k2.public_key.clone()]).unwrap();
        assert!(verify(&agg_pk, msg, &agg));
    }

    #[test]
    fn verified_by_reference_blst() {
        use blst::min_pk::{PublicKey as BlstPk, Signature as BlstSig};

        let kg = keygen(2, 3).unwrap();
        let msg = b"cross-verify with the blst reference implementation";
        let sig = partial_pair(&kg, msg, 0, 1);

        let pk = BlstPk::from_bytes(&kg.public_key.bytes).expect("blst accepts the public key");
        let s = BlstSig::from_bytes(&sig.bytes).expect("blst accepts the signature");
        let res = s.verify(true, msg, DST, &[], &pk, true);
        assert!(matches!(res, blst::BLST_ERROR::BLST_SUCCESS));
    }

    #[test]
    fn blst_signature_verifies_here() {
        use blst::min_pk::SecretKey as BlstSk;

        let scalar = [7u8; 32];
        let sk = BlstSk::from_bytes(&scalar).expect("valid blst secret key");
        let msg = b"signed by blst";
        let sig = sk.sign(msg, DST, &[]);
        let pk = sk.sk_to_pk();
        let sig_bytes = sig.to_bytes();
        let pk_bytes = pk.to_bytes();

        assert!(verify(
            &PublicKey {
                bytes: pk_bytes.to_vec()
            },
            msg,
            &Signature {
                bytes: sig_bytes.to_vec()
            }
        ));
    }
}
