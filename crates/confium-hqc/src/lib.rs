//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::hqc` (feature `threshold`); this crate's API is not a
//! stable surface.
//!
//! HQC (FIPS 207) — the NIST alternate post-quantum KEM.
//!
//! HQC (Hamming Quasi-Cyclic) is the code-based KEM selected by NIST in
//! 2025 as the alternate to ML-KEM and standardized as FIPS 207. This
//! crate provides standard-artifact support — key generation,
//! encapsulation and decapsulation — for the three FIPS 207 parameter
//! sets, backed by the pure-Rust [`hqc-kem`](https://crates.io/crates/hqc-kem)
//! crate (0.1.0-rc.3).
//!
//! Threshold sharing for HQC is a follow-on (issue #523); no threshold
//! path is exposed here.
//!
//! # Parameter sets
//!
//! | Set | NIST category | Public key | Secret key | Ciphertext | Shared secret |
//! |---|---|---|---|---|---|
//! | `HQC-128` | 1 | 2,241 B | 2,321 B | 4,433 B | 32 B |
//! | `HQC-192` | 3 | 4,514 B | 4,602 B | 8,978 B | 32 B |
//! | `HQC-256` | 5 | 7,237 B | 7,333 B | 14,421 B | 32 B |
//!
//! # Example
//!
//! ```
//! use confium_hqc::{ParameterSet, decapsulate, encapsulate, keygen};
//!
//! let kp = keygen(ParameterSet::Hqc128);
//! let (ct, ss1) = encapsulate(ParameterSet::Hqc128, &kp.encapsulation_key)?;
//! let ss2 = decapsulate(ParameterSet::Hqc128, &kp.decapsulation_key, &ct)?;
//! assert_eq!(ss1, ss2);
//! # Ok::<(), confium_hqc::Error>(())
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use hqc_kem::{
    Ciphertext, DecapsulationKey, EncapsulationKey, Hqc128Params, Hqc192Params, Hqc256Params,
    HqcKem, HqcParams,
};

/// Shared-secret length in bytes for every HQC parameter set.
pub const SHARED_SECRET_SIZE: usize = 32;

/// Salt length in bytes for deterministic encapsulation.
pub const SALT_BYTES: usize = 16;

/// FIPS 207 HQC parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ParameterSet {
    /// HQC-128 — NIST security category 1.
    Hqc128,
    /// HQC-192 — NIST security category 3.
    Hqc192,
    /// HQC-256 — NIST security category 5.
    Hqc256,
}

impl ParameterSet {
    /// Every FIPS 207 parameter set.
    pub const ALL: [ParameterSet; 3] = [Self::Hqc128, Self::Hqc192, Self::Hqc256];

    /// FIPS 207 algorithm identifier (`HQC-128`, `HQC-192`, `HQC-256`).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Hqc128 => "HQC-128",
            Self::Hqc192 => "HQC-192",
            Self::Hqc256 => "HQC-256",
        }
    }

    /// Parse a FIPS 207 algorithm identifier.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.name() == name)
    }

    /// NIST security category (1, 3 or 5).
    #[must_use]
    pub fn security_category(self) -> u8 {
        match self {
            Self::Hqc128 => 1,
            Self::Hqc192 => 3,
            Self::Hqc256 => 5,
        }
    }

    /// Encapsulation-key length in bytes.
    #[must_use]
    pub fn encapsulation_key_size(self) -> usize {
        match self {
            Self::Hqc128 => Hqc128Params::PK_BYTES,
            Self::Hqc192 => Hqc192Params::PK_BYTES,
            Self::Hqc256 => Hqc256Params::PK_BYTES,
        }
    }

    /// Decapsulation-key length in bytes.
    #[must_use]
    pub fn decapsulation_key_size(self) -> usize {
        match self {
            Self::Hqc128 => Hqc128Params::SK_BYTES,
            Self::Hqc192 => Hqc192Params::SK_BYTES,
            Self::Hqc256 => Hqc256Params::SK_BYTES,
        }
    }

    /// Ciphertext length in bytes.
    #[must_use]
    pub fn ciphertext_size(self) -> usize {
        match self {
            Self::Hqc128 => Hqc128Params::CT_BYTES,
            Self::Hqc192 => Hqc192Params::CT_BYTES,
            Self::Hqc256 => Hqc256Params::CT_BYTES,
        }
    }

    /// Deterministic-encapsulation message length in bytes (`k`).
    #[must_use]
    pub fn message_size(self) -> usize {
        match self {
            Self::Hqc128 => 16,
            Self::Hqc192 => 24,
            Self::Hqc256 => 32,
        }
    }
}

/// Errors from HQC operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The parameter-set identifier is not `HQC-128`, `HQC-192` or `HQC-256`.
    #[error("unknown HQC parameter set: {0}")]
    UnknownParameterSet(String),
    /// A key, ciphertext or message has the wrong length for the set.
    #[error("{algorithm}: invalid {what} length: expected {expected}, got {got}")]
    InvalidLength {
        /// Algorithm identifier the artifact was submitted under.
        algorithm: &'static str,
        /// Which artifact was wrong-length.
        what: &'static str,
        /// Expected length in bytes.
        expected: usize,
        /// Supplied length in bytes.
        got: usize,
    },
}

/// Output of [`keygen`]: the standard FIPS 207 key encodings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeypairOutput {
    /// Standard encapsulation key (public key).
    pub encapsulation_key: Vec<u8>,
    /// Standard decapsulation key (secret key).
    pub decapsulation_key: Vec<u8>,
}

fn keygen_with<P: HqcParams>() -> KeypairOutput {
    let mut rng = rand_v10::rng();
    let (ek, dk) = HqcKem::<P>::generate_key(&mut rng);
    KeypairOutput {
        encapsulation_key: ek.as_ref().to_vec(),
        decapsulation_key: dk.as_ref().to_vec(),
    }
}

fn keygen_deterministic_with<P: HqcParams>(seed: &[u8; 32]) -> KeypairOutput {
    let (ek, dk) = HqcKem::<P>::generate_key_deterministic(seed);
    KeypairOutput {
        encapsulation_key: ek.as_ref().to_vec(),
        decapsulation_key: dk.as_ref().to_vec(),
    }
}

fn encapsulate_with<P: HqcParams>(
    params: ParameterSet,
    encapsulation_key: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let ek =
        EncapsulationKey::<P>::try_from(encapsulation_key).map_err(|_| Error::InvalidLength {
            algorithm: params.name(),
            what: "encapsulation key",
            expected: P::PK_BYTES,
            got: encapsulation_key.len(),
        })?;
    let mut rng = rand_v10::rng();
    let (ct, ss) = ek.encapsulate(&mut rng);
    Ok((ct.as_ref().to_vec(), ss.as_ref().to_vec()))
}

fn encapsulate_deterministic_with<P: HqcParams>(
    params: ParameterSet,
    encapsulation_key: &[u8],
    message: &[u8],
    salt: &[u8; SALT_BYTES],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let ek =
        EncapsulationKey::<P>::try_from(encapsulation_key).map_err(|_| Error::InvalidLength {
            algorithm: params.name(),
            what: "encapsulation key",
            expected: P::PK_BYTES,
            got: encapsulation_key.len(),
        })?;
    if message.len() != params.message_size() {
        return Err(Error::InvalidLength {
            algorithm: params.name(),
            what: "message",
            expected: params.message_size(),
            got: message.len(),
        });
    }
    let (ct, ss) =
        ek.encapsulate_deterministic(message, salt)
            .map_err(|_| Error::InvalidLength {
                algorithm: params.name(),
                what: "message",
                expected: params.message_size(),
                got: message.len(),
            })?;
    Ok((ct.as_ref().to_vec(), ss.as_ref().to_vec()))
}

fn decapsulate_with<P: HqcParams>(
    params: ParameterSet,
    decapsulation_key: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    let dk =
        DecapsulationKey::<P>::try_from(decapsulation_key).map_err(|_| Error::InvalidLength {
            algorithm: params.name(),
            what: "decapsulation key",
            expected: P::SK_BYTES,
            got: decapsulation_key.len(),
        })?;
    let ct = Ciphertext::<P>::try_from(ciphertext).map_err(|_| Error::InvalidLength {
        algorithm: params.name(),
        what: "ciphertext",
        expected: P::CT_BYTES,
        got: ciphertext.len(),
    })?;
    Ok(dk.decapsulate(&ct).as_ref().to_vec())
}

/// Generate an HQC key pair from OS randomness.
#[must_use]
pub fn keygen(params: ParameterSet) -> KeypairOutput {
    match params {
        ParameterSet::Hqc128 => keygen_with::<Hqc128Params>(),
        ParameterSet::Hqc192 => keygen_with::<Hqc192Params>(),
        ParameterSet::Hqc256 => keygen_with::<Hqc256Params>(),
    }
}

/// Generate an HQC key pair deterministically from a 32-byte seed.
#[must_use]
pub fn keygen_deterministic(params: ParameterSet, seed: &[u8; 32]) -> KeypairOutput {
    match params {
        ParameterSet::Hqc128 => keygen_deterministic_with::<Hqc128Params>(seed),
        ParameterSet::Hqc192 => keygen_deterministic_with::<Hqc192Params>(seed),
        ParameterSet::Hqc256 => keygen_deterministic_with::<Hqc256Params>(seed),
    }
}

/// Encapsulate to a standard HQC encapsulation key.
///
/// Returns `(ciphertext, shared_secret)`.
///
/// # Errors
///
/// [`Error::InvalidLength`] when `encapsulation_key` does not have the
/// set's key length.
pub fn encapsulate(
    params: ParameterSet,
    encapsulation_key: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    match params {
        ParameterSet::Hqc128 => encapsulate_with::<Hqc128Params>(params, encapsulation_key),
        ParameterSet::Hqc192 => encapsulate_with::<Hqc192Params>(params, encapsulation_key),
        ParameterSet::Hqc256 => encapsulate_with::<Hqc256Params>(params, encapsulation_key),
    }
}

/// Deterministic encapsulation from a message and 16-byte salt.
///
/// `message` must be `params.message_size()` bytes (16 / 24 / 32 for
/// HQC-128 / 192 / 256).
///
/// # Errors
///
/// [`Error::InvalidLength`] for a wrong-size encapsulation key or message.
pub fn encapsulate_deterministic(
    params: ParameterSet,
    encapsulation_key: &[u8],
    message: &[u8],
    salt: &[u8; SALT_BYTES],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    match params {
        ParameterSet::Hqc128 => {
            encapsulate_deterministic_with::<Hqc128Params>(params, encapsulation_key, message, salt)
        }
        ParameterSet::Hqc192 => {
            encapsulate_deterministic_with::<Hqc192Params>(params, encapsulation_key, message, salt)
        }
        ParameterSet::Hqc256 => {
            encapsulate_deterministic_with::<Hqc256Params>(params, encapsulation_key, message, salt)
        }
    }
}

/// Decapsulate a ciphertext with a standard HQC decapsulation key.
///
/// # Errors
///
/// [`Error::InvalidLength`] when the decapsulation key or ciphertext does
/// not have the set's length.
pub fn decapsulate(
    params: ParameterSet,
    decapsulation_key: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    match params {
        ParameterSet::Hqc128 => {
            decapsulate_with::<Hqc128Params>(params, decapsulation_key, ciphertext)
        }
        ParameterSet::Hqc192 => {
            decapsulate_with::<Hqc192Params>(params, decapsulation_key, ciphertext)
        }
        ParameterSet::Hqc256 => {
            decapsulate_with::<Hqc256Params>(params, decapsulation_key, ciphertext)
        }
    }
}
