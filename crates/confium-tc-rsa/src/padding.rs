//! RSA padding: PKCS#1 v1.5 (SHA-2 DigestInfo) and PSS (RFC 8017).
//!
//! The signed integer is the EMSA-encoded message `m`; the threshold
//! ceremony signs it with the shared private exponent and the result is
//! a standard RSA signature.

use num_bigint::BigUint;
use num_traits::Zero;
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::error::{Result, RsaError};

/// Hash algorithm for the encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl Hash {
    /// Wire identifier.
    #[must_use]
    pub fn id(self) -> u8 {
        match self {
            Self::Sha256 => 1,
            Self::Sha384 => 2,
            Self::Sha512 => 3,
        }
    }

    /// Parse the wire identifier.
    #[must_use]
    pub fn from_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Self::Sha256),
            2 => Some(Self::Sha384),
            3 => Some(Self::Sha512),
            _ => None,
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }

    fn out_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    fn digest_info_prefix(self) -> &'static [u8] {
        match self {
            Self::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            Self::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            Self::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }
}

/// Padding mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PadMode {
    /// PKCS#1 v1.5 signature encoding.
    Pkcs1v15,
    /// PSS with salt length equal to the hash length.
    Pss,
}

impl PadMode {
    /// Wire identifier.
    #[must_use]
    pub fn id(self) -> u8 {
        match self {
            Self::Pkcs1v15 => 1,
            Self::Pss => 2,
        }
    }

    /// Parse the wire identifier.
    #[must_use]
    pub fn from_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Self::Pkcs1v15),
            2 => Some(Self::Pss),
            _ => None,
        }
    }
}

/// Session input: padding mode, hash, optional PSS salt, and the message.
#[derive(Debug, Clone)]
pub struct SignRequest {
    /// Padding mode.
    pub mode: PadMode,
    /// Hash algorithm.
    pub hash: Hash,
    /// PSS salt (empty for v1.5).
    pub salt: Vec<u8>,
    /// The message to sign.
    pub message: Vec<u8>,
}

impl SignRequest {
    /// Encode the request into the session message field.
    ///
    /// Layout: `mode[1] | hash[1] | salt_len[1] | salt | message`. Every
    /// session in one ceremony receives the identical bytes, so PSS
    /// signs the same salt (its randomization comes from the caller).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(3 + self.salt.len() + self.message.len());
        out.push(self.mode.id());
        out.push(self.hash.id());
        out.push(u8::try_from(self.salt.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.message);
        out
    }

    /// Parse the session message field.
    ///
    /// # Errors
    ///
    /// [`RsaError::UnsupportedPadding`] for unknown identifiers or a
    /// truncated header.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 3 {
            return Err(RsaError::UnsupportedPadding("request header too short"));
        }
        let mode = PadMode::from_id(bytes[0])
            .ok_or(RsaError::UnsupportedPadding("unknown padding mode"))?;
        let hash = Hash::from_id(bytes[1])
            .ok_or(RsaError::UnsupportedPadding("unknown hash identifier"))?;
        let salt_len = usize::from(bytes[2]);
        if bytes.len() < 3 + salt_len {
            return Err(RsaError::UnsupportedPadding("truncated salt"));
        }
        Ok(Self {
            mode,
            hash,
            salt: bytes[3..3 + salt_len].to_vec(),
            message: bytes[3 + salt_len..].to_vec(),
        })
    }

    /// Produce the EMSA-encoded message integer for a modulus of
    /// `mod_bits` bits.
    ///
    /// # Errors
    ///
    /// [`RsaError::UnsupportedPadding`] when the modulus is too small for
    /// the encoding.
    pub fn encode(&self, mod_bits: u64) -> Result<BigUint> {
        let k = usize::try_from(mod_bits.div_ceil(8))
            .map_err(|_| RsaError::UnsupportedPadding("modulus too large"))?;
        let em = match self.mode {
            PadMode::Pkcs1v15 => pkcs1v15_encode(self.hash, &self.message, k)?,
            PadMode::Pss => {
                if self.salt.len() != self.hash.out_len() {
                    return Err(RsaError::UnsupportedPadding(
                        "PSS salt length must equal the hash length",
                    ));
                }
                pss_encode(self.hash, &self.message, &self.salt, mod_bits)?
            }
        };
        Ok(BigUint::from_bytes_be(&em))
    }
}

/// EMSA-PKCS1-v1_5 encoding: `0x00 || 0x01 || PS || 0x00 || T`.
fn pkcs1v15_encode(hash: Hash, message: &[u8], k: usize) -> Result<Vec<u8>> {
    let t_len = hash.digest_info_prefix().len() + hash.out_len();
    if k < t_len + 11 {
        return Err(RsaError::UnsupportedPadding(
            "modulus too small for PKCS#1 v1.5",
        ));
    }
    let mut em = Vec::with_capacity(k);
    em.push(0x00);
    em.push(0x01);
    em.extend(std::iter::repeat_n(0xFF, k - t_len - 3));
    em.push(0x00);
    em.extend_from_slice(hash.digest_info_prefix());
    em.extend_from_slice(&hash.digest(message));
    debug_assert_eq!(em.len(), k);
    Ok(em)
}

/// EMSA-PSS encoding (RFC 8017 section 9.1.1) with a caller-supplied salt.
fn pss_encode(hash: Hash, message: &[u8], salt: &[u8], mod_bits: u64) -> Result<Vec<u8>> {
    let h_len = hash.out_len();
    let s_len = salt.len();
    let em_bits = mod_bits
        .checked_sub(1)
        .ok_or(RsaError::UnsupportedPadding("modulus too small"))?;
    let em_len = usize::try_from(em_bits.div_ceil(8))
        .map_err(|_| RsaError::UnsupportedPadding("modulus too large"))?;
    if em_len < h_len + s_len + 2 {
        return Err(RsaError::UnsupportedPadding("modulus too small for PSS"));
    }
    let m_hash = hash.digest(message);
    let mut m_prime = Vec::with_capacity(8 + h_len + s_len);
    m_prime.extend_from_slice(&[0u8; 8]);
    m_prime.extend_from_slice(&m_hash);
    m_prime.extend_from_slice(salt);
    let h = hash.digest(&m_prime);

    let db_len = em_len - h_len - 1;
    let mut db = vec![0u8; db_len];
    db[db_len - s_len - 1] = 0x01;
    db[db_len - s_len..].copy_from_slice(salt);
    let db_mask = mgf1(hash, &h, db_len);
    for (d, m) in db.iter_mut().zip(db_mask) {
        *d ^= m;
    }
    let unused_bits = u32::try_from(8 * em_len as u64 - em_bits).unwrap_or(0);
    if unused_bits > 0 {
        db[0] &= 0xFFu8 >> unused_bits;
    }
    let mut em = Vec::with_capacity(em_len);
    em.extend_from_slice(&db);
    em.extend_from_slice(&h);
    em.push(0xBC);
    Ok(em)
}

/// MGF1 mask generation.
fn mgf1(hash: Hash, seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut counter: u32 = 0;
    while out.len() < len {
        let mut input = Vec::with_capacity(seed.len() + 4);
        input.extend_from_slice(seed);
        input.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&hash.digest(&input));
        counter = counter.wrapping_add(1);
    }
    out.truncate(len);
    out
}

/// Sanity check used by tests: the encoded integer is non-zero.
#[must_use]
pub fn is_nonzero(m: &BigUint) -> bool {
    !m.is_zero()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkcs1v15_layout() {
        let req = SignRequest {
            mode: PadMode::Pkcs1v15,
            hash: Hash::Sha512,
            salt: Vec::new(),
            message: b"hello".to_vec(),
        };
        let em = pkcs1v15_encode(Hash::Sha512, &req.message, 256).expect("encode");
        assert_eq!(em.len(), 256);
        assert_eq!(em[0], 0x00);
        assert_eq!(em[1], 0x01);
        assert_eq!(
            Some(&em[em.len() - 1]),
            Sha512::digest(b"hello").to_vec().last()
        );
        assert!(em[2..em.len() - 64 - 19 - 1].iter().all(|b| *b == 0xFF));
    }

    #[test]
    fn pss_round_trips_size() {
        let salt = [7u8; 64];
        let em = pss_encode(Hash::Sha512, b"hello", &salt, 2048).expect("encode");
        assert_eq!(em.len(), 256);
        assert_eq!(em[255], 0xBC);
    }

    #[test]
    fn request_round_trip() {
        let req = SignRequest {
            mode: PadMode::Pss,
            hash: Hash::Sha384,
            salt: vec![9u8; 48],
            message: b"payload".to_vec(),
        };
        let back = SignRequest::from_bytes(&req.to_bytes()).expect("parse");
        assert_eq!(back.mode, PadMode::Pss);
        assert_eq!(back.hash, Hash::Sha384);
        assert_eq!(back.salt, req.salt);
        assert_eq!(back.message, req.message);
    }

    #[test]
    fn unknown_ids_rejected() {
        assert!(SignRequest::from_bytes(&[9, 1, 0]).is_err());
        assert!(SignRequest::from_bytes(&[1, 9, 0]).is_err());
    }
}
