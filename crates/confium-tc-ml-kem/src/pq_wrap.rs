//! ML-KEM-wrapped share envelopes — post-quantum confidentiality for
//! threshold shares at rest and in transit (issue #389).
//!
//! A [`ShareEnvelope`] carries
//! only an HMAC integrity tag: anyone holding the bytes can read the
//! share. This module adds a wrap layer that encrypts the serialized
//! envelope once per recipient under a fresh FIPS 203 ML-KEM
//! encapsulation, so a wrapped share decrypts only with the intended
//! recipient's decapsulation seed.
//!
//! # Wire format (v1, binary)
//!
//! ```text
//! magic       5B   b"CPQW1"
//! params      2B   BE ML-KEM parameter-set tag (512/768/1024)
//! count       4B   BE recipient count
//! per recipient:
//!   kem_ct    4B   BE length || ML-KEM ciphertext
//!   nonce     12B  4B random prefix || 8B BE recipient index
//!   payload   4B   BE length || AES-256-GCM ciphertext (tag appended)
//! ```
//!
//! The payload plaintext is the envelope's `to_bytes()` JSON. The
//! per-recipient KEK is
//! `SHA3-256("confium-pq-share-wrap-v1" || ss || kem_ct)`, binding the
//! KEM ciphertext into the key. Nonces never repeat for a given KEK
//! (random prefix per wrap + recipient index within it).
//!
//! Decapsulation follows FIPS 203 implicit rejection: a wrong seed or
//! tampered ciphertext yields a pseudorandom secret, and the AEAD open
//! fails deterministically — every failure mode surfaces as
//! [`PqWrapError::Aead`], never as silent share material.
//!
//! # Example
//!
//! ```
//! use confium_tc::share_envelope::ShareEnvelope;
//! use confium_tc_ml_kem::kem::keygen;
//! use confium_tc_ml_kem::pq_wrap::{unwrap_share, wrap_share};
//! use confium_tc_ml_kem::ParameterSet;
//!
//! let envelope = ShareEnvelope::wrap("CMP20", "q-1", 1, 2, 3, vec![7u8; 32], b"hmac-key").unwrap();
//! let r1 = keygen(ParameterSet::MlKem768).unwrap();
//! let r2 = keygen(ParameterSet::MlKem768).unwrap();
//! let wrapped = wrap_share(
//!     &envelope,
//!     ParameterSet::MlKem768,
//!     &[r1.encapsulation_key.clone(), r2.encapsulation_key.clone()],
//! )
//! .unwrap();
//!
//! // Recipient 2 recovers the envelope with their seed; a ciphertext
//! // slot opens only under the seed of the recipient it addresses.
//! let opened = unwrap_share(&wrapped, &r2.decapsulation_seed).unwrap();
//! assert_eq!(opened.share_data, vec![7u8; 32]);
//! ```

use crate::SEED_SIZE;
use crate::SHARED_SECRET_SIZE;
use crate::kem::decapsulate;
use crate::kem::encapsulate;
use crate::params::ParameterSet;
use aes_gcm::Aes256Gcm;
use aes_gcm::Nonce;
use aes_gcm::aead::Aead as _;
use aes_gcm::aead::KeyInit as _;
use getrandom::fill as fill_random;
use sha3::Digest as _;
use sha3::Sha3_256;
use zeroize::Zeroize as _;

use confium_tc::share_envelope::ShareEnvelope;

/// Wire-format magic and version for the PQ share wrap (`b"CPQW1"`).
pub const WRAP_MAGIC: &[u8; 5] = b"CPQW1";

/// Domain string mixed into every per-recipient KEK derivation.
const KEK_DOMAIN: &[u8] = b"confium-pq-share-wrap-v1";

/// Errors from wrapping or unwrapping share envelopes.
#[derive(Debug, thiserror::Error)]
pub enum PqWrapError {
    /// The blob does not start with [`WRAP_MAGIC`] or truncates early.
    #[error("malformed PQ-wrapped share blob")]
    Malformed,
    /// The declared ML-KEM parameter-set tag is not one of
    /// [`ParameterSet::ALL`].
    #[error("unknown ML-KEM parameter-set tag: {0}")]
    UnknownParams(u16),
    /// No recipient ciphertext opened under the provided seed.
    #[error("share not addressed to this key (AEAD open failed)")]
    Aead,
    /// ML-KEM encapsulation or envelope serialization failed.
    #[error("ml-kem error: {0}")]
    Kem(String),
}

fn push_len_prefixed(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

/// Allocation-free failure of a 4-byte big-endian length prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LenPrefixError {
    Truncated,
    OutOfBounds { len: usize, available: usize },
}

/// Allocation-free bounds check of a `u32` big-endian length prefix:
/// returns `(prefix_len, field_end)` relative to `cursor`. Kept
/// separate so it can be model-checked directly with Kani.
fn len_prefixed_bounds(cursor: &[u8]) -> Result<(usize, usize), LenPrefixError> {
    if cursor.len() < 4 {
        return Err(LenPrefixError::Truncated);
    }
    let len = u32::from_be_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]) as usize;
    let available = cursor.len();
    let Some(end) = 4usize.checked_add(len) else {
        return Err(LenPrefixError::OutOfBounds { len, available });
    };
    if available < end {
        return Err(LenPrefixError::OutOfBounds { len, available });
    }
    Ok((4, end))
}

fn take_len_prefixed<'a>(cursor: &mut &'a [u8]) -> Result<&'a [u8], PqWrapError> {
    let (start, end) = len_prefixed_bounds(cursor).map_err(|_| PqWrapError::Malformed)?;
    let (data, rest) = cursor.split_at(end);
    *cursor = rest;
    Ok(&data[start..end])
}

fn kek_for(secret: &[u8; SHARED_SECRET_SIZE], kem_ct: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(KEK_DOMAIN);
    hasher.update(secret);
    hasher.update(kem_ct);
    hasher.finalize().into()
}

/// A share envelope encrypted once per ML-KEM recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqWrappedShare {
    bytes: Vec<u8>,
}

impl PqWrappedShare {
    /// The binary wire encoding.
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Parse a wrapped share from its wire encoding, validating the
    /// magic, parameter-set tag, and per-recipient length framing.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqWrapError> {
        Self::parse(bytes)?;
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    /// The wrapped parameter set and recipient count.
    pub fn describe(&self) -> Result<(ParameterSet, usize), PqWrapError> {
        Self::parse(&self.bytes)
    }

    fn parse(bytes: &[u8]) -> Result<(ParameterSet, usize), PqWrapError> {
        if bytes.len() < 11 || &bytes[..5] != WRAP_MAGIC {
            return Err(PqWrapError::Malformed);
        }
        let tag = u16::from_be_bytes(bytes[5..7].try_into().expect("2 bytes"));
        let params = ParameterSet::from_tag(tag).ok_or(PqWrapError::UnknownParams(tag))?;
        let count = u32::from_be_bytes(bytes[7..11].try_into().expect("4 bytes")) as usize;
        let mut cursor = &bytes[11..];
        for _ in 0..count {
            take_len_prefixed(&mut cursor)?;
            if cursor.len() < 12 {
                return Err(PqWrapError::Malformed);
            }
            cursor = &cursor[12..];
            take_len_prefixed(&mut cursor)?;
        }
        Ok((params, count))
    }
}

/// Encrypt `envelope` once per recipient ML-KEM encapsulation key.
///
/// Recipient order is preserved: recipient `i`'s ciphertext slot is at
/// position `i`. Every slot encrypts the same envelope bytes under its
/// recipient's own KEK.
pub fn wrap_share(
    envelope: &ShareEnvelope,
    params: ParameterSet,
    recipient_eks: &[Vec<u8>],
) -> Result<PqWrappedShare, PqWrapError> {
    if recipient_eks.is_empty() {
        return Err(PqWrapError::Kem(
            "at least one recipient encapsulation key required".into(),
        ));
    }
    let plaintext = envelope
        .to_bytes()
        .map_err(|e| PqWrapError::Kem(format!("envelope serialization: {e}")))?;

    let mut prefix = [0u8; 4];
    fill_random(&mut prefix).map_err(|e| PqWrapError::Kem(format!("rng: {e}")))?;

    let mut body = Vec::new();
    body.extend_from_slice(WRAP_MAGIC);
    body.extend_from_slice(&params.tag().to_be_bytes());
    body.extend_from_slice(&(recipient_eks.len() as u32).to_be_bytes());

    for (idx, ek) in recipient_eks.iter().enumerate() {
        let (kem_ct, ss) = encapsulate(params, ek).map_err(|e| PqWrapError::Kem(e.to_string()))?;
        let kek = kek_for(
            ss.as_slice()
                .try_into()
                .map_err(|_| PqWrapError::Kem("shared secret size".into()))?,
            &kem_ct,
        );
        let cipher =
            Aes256Gcm::new_from_slice(&kek).map_err(|e| PqWrapError::Kem(e.to_string()))?;
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..4].copy_from_slice(&prefix);
        nonce_bytes[4..].copy_from_slice(&(idx as u64).to_be_bytes());
        let nonce = Nonce::try_from(&nonce_bytes[..]).expect("12-byte nonce");
        let payload_ct = cipher
            .encrypt(&nonce, plaintext.as_slice())
            .map_err(|_| PqWrapError::Aead)?;

        push_len_prefixed(&mut body, &kem_ct);
        body.extend_from_slice(&nonce);
        push_len_prefixed(&mut body, &payload_ct);
    }

    Ok(PqWrappedShare { bytes: body })
}

/// Open a wrapped share with a recipient decapsulation seed.
///
/// Recipient ciphertext slots are tried in order (FIPS 203 implicit
/// rejection makes wrong-recipient decapsulations deterministic but
/// useless); the first whose payload AEAD-opens yields the envelope.
pub fn unwrap_share(wrapped: &PqWrappedShare, seed: &[u8]) -> Result<ShareEnvelope, PqWrapError> {
    let bytes = &wrapped.bytes;
    if bytes.len() < 11 || &bytes[..5] != WRAP_MAGIC {
        return Err(PqWrapError::Malformed);
    }
    let tag = u16::from_be_bytes(bytes[5..7].try_into().expect("2 bytes"));
    let params = ParameterSet::from_tag(tag).ok_or(PqWrapError::UnknownParams(tag))?;
    if seed.len() != SEED_SIZE {
        return Err(PqWrapError::Kem(format!(
            "seed must be {} bytes",
            SEED_SIZE
        )));
    }
    let count = u32::from_be_bytes(bytes[7..11].try_into().expect("4 bytes")) as usize;
    let mut cursor = &bytes[11..];
    for _ in 0..count {
        let kem_ct = take_len_prefixed(&mut cursor)?;
        if cursor.len() < 12 {
            return Err(PqWrapError::Malformed);
        }
        let (nonce, rest) = cursor.split_at(12);
        cursor = rest;
        let payload_ct = take_len_prefixed(&mut cursor)?;

        let ss = decapsulate(params, seed, kem_ct).map_err(|e| PqWrapError::Kem(e.to_string()))?;
        let mut secret = ss
            .as_slice()
            .try_into()
            .map_err(|_| PqWrapError::Kem("shared secret size".into()))?;
        let kek = kek_for(&secret, kem_ct);
        secret.zeroize();
        let cipher =
            Aes256Gcm::new_from_slice(&kek).map_err(|e| PqWrapError::Kem(e.to_string()))?;
        let nonce = Nonce::try_from(nonce).expect("12-byte nonce");
        if let Ok(plaintext) = cipher.decrypt(&nonce, payload_ct) {
            return ShareEnvelope::from_bytes(&plaintext)
                .map_err(|e| PqWrapError::Kem(format!("envelope deserialization: {e}")));
        }
    }
    Err(PqWrapError::Aead)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::KeypairOutput;
    use crate::kem::keygen;

    fn envelope() -> ShareEnvelope {
        ShareEnvelope::wrap(
            "CMP20",
            "quorum-pq",
            2,
            3,
            5,
            vec![0xAB; 32],
            b"integrity-key-32-bytes-long!!!!!!",
        )
        .expect("envelope")
    }

    fn recipients() -> Vec<KeypairOutput> {
        (0..3)
            .map(|_| keygen(ParameterSet::MlKem768).expect("keygen"))
            .collect()
    }

    fn eks_of(r: &[KeypairOutput]) -> Vec<Vec<u8>> {
        r.iter().map(|k| k.encapsulation_key.clone()).collect()
    }

    #[test]
    fn each_recipient_opens_their_own_wrap() {
        let r = recipients();
        let wrapped = wrap_share(&envelope(), ParameterSet::MlKem768, &eks_of(&r)).expect("wrap");
        for key in &r {
            let opened = unwrap_share(&wrapped, &key.decapsulation_seed).expect("unwrap");
            assert_eq!(opened.share_data, vec![0xAB; 32]);
            assert_eq!(opened.scheme, "CMP20");
            assert_eq!(opened.integrity_tag, envelope().integrity_tag);
        }
    }

    #[test]
    fn wrong_seed_opens_nothing() {
        let r = recipients();
        let wrapped = wrap_share(&envelope(), ParameterSet::MlKem768, &eks_of(&r)).expect("wrap");
        let outsider = keygen(ParameterSet::MlKem768).expect("keygen");
        assert!(matches!(
            unwrap_share(&wrapped, &outsider.decapsulation_seed),
            Err(PqWrapError::Aead)
        ));
    }

    #[test]
    fn tampered_wire_rejected() {
        // Single recipient: any flip anywhere in the wrap must prevent
        // opening (parse failure or AEAD rejection).
        let r = vec![keygen(ParameterSet::MlKem768).expect("keygen")];
        let wrapped = wrap_share(&envelope(), ParameterSet::MlKem768, &eks_of(&r)).expect("wrap");
        for flip_at in [
            11,
            wrapped.to_bytes().len() / 2,
            wrapped.to_bytes().len() - 1,
        ] {
            let mut tampered = wrapped.clone();
            tampered.bytes[flip_at] ^= 0x01;
            let parsed = PqWrappedShare::from_bytes(tampered.to_bytes());
            match parsed {
                Ok(w) => assert!(
                    matches!(
                        unwrap_share(&w, &r[0].decapsulation_seed),
                        Err(PqWrapError::Aead) | Err(PqWrapError::Malformed)
                    ),
                    "flip at byte {flip_at} must not open"
                ),
                Err(PqWrapError::Malformed) => {}
                Err(e) => panic!("unexpected error at byte {flip_at}: {e}"),
            }
        }
    }

    #[test]
    fn recipient_slots_are_independent() {
        // Tampering one recipient's slot must not affect the others':
        // r[0] opens their intact slot even though r[2]'s is corrupted.
        let r = recipients();
        let wrapped = wrap_share(&envelope(), ParameterSet::MlKem768, &eks_of(&r)).expect("wrap");
        let mut tampered = wrapped.clone();
        let last = tampered.bytes.len() - 1;
        tampered.bytes[last] ^= 0x01;
        let w = PqWrappedShare::from_bytes(tampered.to_bytes()).expect("framing intact");
        let opened = unwrap_share(&w, &r[0].decapsulation_seed).expect("recipient 0 unaffected");
        assert_eq!(opened.share_data, vec![0xAB; 32]);
        assert!(matches!(
            unwrap_share(&w, &r[2].decapsulation_seed),
            Err(PqWrapError::Aead)
        ));
    }

    #[test]
    fn wrong_seed_size_rejected() {
        let r = vec![keygen(ParameterSet::MlKem768).expect("keygen")];
        let wrapped = wrap_share(&envelope(), ParameterSet::MlKem768, &eks_of(&r)).expect("wrap");
        assert!(matches!(
            unwrap_share(&wrapped, &[0u8; 32]),
            Err(PqWrapError::Kem(_))
        ));
    }

    #[test]
    fn empty_recipient_list_rejected() {
        assert!(matches!(
            wrap_share(&envelope(), ParameterSet::MlKem512, &[]),
            Err(PqWrapError::Kem(_))
        ));
    }

    #[test]
    fn wire_round_trip_and_describe() {
        let r = recipients();
        let wrapped = wrap_share(&envelope(), ParameterSet::MlKem768, &eks_of(&r)).expect("wrap");
        let reparsed = PqWrappedShare::from_bytes(wrapped.to_bytes()).expect("parse");
        assert_eq!(reparsed, wrapped);
        let (params, count) = reparsed.describe().expect("valid");
        assert_eq!(params, ParameterSet::MlKem768);
        assert_eq!(count, 3);
    }

    #[test]
    fn malformed_blobs_rejected() {
        assert!(matches!(
            PqWrappedShare::from_bytes(b"NOPE!"),
            Err(PqWrapError::Malformed)
        ));
        let good = {
            let r = vec![keygen(ParameterSet::MlKem768).expect("keygen")];
            wrap_share(&envelope(), ParameterSet::MlKem768, &eks_of(&r)).expect("wrap")
        };
        let mut truncated = good.clone();
        truncated.bytes.truncate(truncated.bytes.len() - 4);
        assert!(matches!(
            PqWrappedShare::from_bytes(truncated.to_bytes()),
            Err(PqWrapError::Malformed)
        ));
        assert!(matches!(
            unwrap_share(&truncated, &[0u8; 64]),
            Err(PqWrapError::Malformed)
        ));
    }

    #[test]
    fn unknown_params_tag_rejected() {
        let mut blob = WRAP_MAGIC.to_vec();
        blob.extend_from_slice(&256u16.to_be_bytes());
        blob.extend_from_slice(&1u32.to_be_bytes());
        assert!(matches!(
            PqWrappedShare::from_bytes(&blob),
            Err(PqWrapError::UnknownParams(256))
        ));
    }

    #[test]
    fn all_parameter_sets_work() {
        for params in ParameterSet::ALL {
            let r = keygen(params).expect("keygen");
            let wrapped = wrap_share(
                &envelope(),
                params,
                std::slice::from_ref(&r.encapsulation_key),
            )
            .expect("wrap");
            let opened = unwrap_share(&wrapped, &r.decapsulation_seed).expect("unwrap");
            assert_eq!(opened.share_data, vec![0xAB; 32]);
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{LenPrefixError, len_prefixed_bounds};

    /// `len_prefixed_bounds` is bounded and exact: on success the field
    /// starts at 4, ends at `4 + declared_len`, and never exceeds the
    /// input; on truncation/oversize the reported `available` equals
    /// the input length and `len` equals the decoded prefix.
    #[kani::proof]
    #[kani::unwind(8)]
    fn len_prefixed_bounds_are_bounded_and_exact() {
        let buf: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let input = &buf[..len];
        match len_prefixed_bounds(input) {
            Ok((start, end)) => {
                let declared =
                    u32::from_be_bytes([input[0], input[1], input[2], input[3]]) as usize;
                assert_eq!(start, 4);
                assert_eq!(end, 4 + declared);
                assert!(end <= len);
            }
            Err(LenPrefixError::Truncated) => {
                assert!(len < 4);
            }
            Err(LenPrefixError::OutOfBounds {
                len: reported,
                available,
            }) => {
                let declared =
                    u32::from_be_bytes([input[0], input[1], input[2], input[3]]) as usize;
                assert_eq!(reported, declared);
                assert_eq!(available, len);
                assert!(available >= 4);
                assert!(reported > available - 4);
            }
        }
    }
}
