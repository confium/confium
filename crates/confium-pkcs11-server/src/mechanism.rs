//! PKCS#11 v3.0 signature mechanism layer: classical mechanisms mapped
//! onto Confium threshold schemes.
//!
//! This is the mechanism-to-threshold dispatch for Mode 2: a standard
//! PKCS#11 consumer sees standard signatures while the quorum signs.
//! RSA PKCS#1 v1.5 and PSS map onto Shoup threshold-RSA shares
//! (`confium-tc-rsa`); ECDSA maps onto CMP20 P-256 / P-384 shares
//! (`confium-tc-cmp20`).
//!
//! ## Input contract
//!
//! Mechanisms in this layer sign *digest bytes*: the caller hashes the
//! message with the mechanism's hash (SHA-256, SHA-384 or SHA-512 as
//! named by the mechanism) and submits the digest. The layer validates
//! the digest length against the mechanism, builds the scheme's signing
//! request ([`wire_request`]) and either returns it for the quorum
//! dispatcher or runs the ceremony in-process ([`sign_digest`]). The
//! scheme applies its standard hashing/encoding to those bytes, so the
//! returned signature verifies with the corresponding standard verifier
//! over the *same digest bytes* that were submitted:
//!
//! - `CKM_SHA{256,384,512}_RSA_PKCS`: `rsa::pkcs1v15::VerifyingKey::<ShaN>`
//! - `CKM_SHA512_RSA_PKCS_PSS`: `rsa::pss::VerifyingKey::<Sha512>` (salt
//!   length = hash output length, the PKCS#11 PSS default)
//! - `CKM_ECDSA_SHA256` / `CKM_ECDSA_SHA384`: the curve's
//!   `ecdsa::VerifyingKey` over P-256 / P-384 respectively
//!
//! ## Mechanism support table
//!
//! | Mechanism | Code | Threshold scheme | Supported |
//! |---|---|---|---|
//! | `CKM_SHA256_RSA_PKCS` | `0x00000040` | Shoup-RSA (2048/3072/4096) | yes |
//! | `CKM_SHA384_RSA_PKCS` | `0x00000044` | Shoup-RSA (2048/3072/4096) | yes |
//! | `CKM_SHA512_RSA_PKCS` | `0x00000045` | Shoup-RSA (2048/3072/4096) | yes |
//! | `CKM_SHA512_RSA_PKCS_PSS` | `0x00000046` | Shoup-RSA (2048/3072/4096) | yes |
//! | `CKM_ECDSA_SHA256` | `0x00001044` | CMP20-ECDSA-P256 | yes |
//! | `CKM_ECDSA_SHA384` | `0x00001045` | CMP20-ECDSA-P384 | yes |
//! | `CKM_RSA_PKCS` | `0x00000001` | — | no: caller-encoded DigestInfo block |
//! | `CKM_RSA_X_509` | `0x00000003` | — | no: raw-integer RSA |
//! | `CKM_RSA_PKCS_PSS` | `0x000000BE` | — | no: needs `CK_RSA_PKCS_PSS_PARAMS` |
//! | `CKM_ECDSA` | `0x00001041` | — | no: exact-digest signing |
//!
//! Composite PQC mechanisms (PKCS#11 v3.2 ML-DSA and friends) are
//! **explicitly out of scope** for this layer: they require the v3.2
//! mechanism surface and a ML-DSA threshold scheme, and are future work.

use confium_tc::inprocess as tc_driver;
use confium_tc_cmp20::{
    DEALER_SCHEME_NAME, DKG_SCHEME_NAME, P384_DEALER_SCHEME_NAME, P384_DKG_SCHEME_NAME,
    P384_SIGN_SCHEME_NAME, SIGN_SCHEME_NAME,
};
use confium_tc_rsa::SignRequest;
use confium_tc_rsa::{
    Hash, PadMode, RSA2048_SCHEME_NAME, RSA3072_SCHEME_NAME, RSA4096_SCHEME_NAME,
};
use serde::{Deserialize, Serialize};

/// `CKM_RSA_PKCS` — PKCS#1 v1.5 signatures on a caller-encoded block.
pub const CKM_RSA_PKCS: u32 = 0x0000_0001;
/// `CKM_RSA_X_509` — raw RSA on a caller-supplied integer.
pub const CKM_RSA_X_509: u32 = 0x0000_0003;
/// `CKM_SHA256_RSA_PKCS` — PKCS#1 v1.5 with SHA-256.
pub const CKM_SHA256_RSA_PKCS: u32 = 0x0000_0040;
/// `CKM_SHA384_RSA_PKCS` — PKCS#1 v1.5 with SHA-384.
pub const CKM_SHA384_RSA_PKCS: u32 = 0x0000_0044;
/// `CKM_SHA512_RSA_PKCS` — PKCS#1 v1.5 with SHA-512.
pub const CKM_SHA512_RSA_PKCS: u32 = 0x0000_0045;
/// `CKM_SHA512_RSA_PKCS_PSS` — PSS with SHA-512 (salt length = 64).
pub const CKM_SHA512_RSA_PKCS_PSS: u32 = 0x0000_0046;
/// `CKM_RSA_PKCS_PSS` — PSS with caller-supplied mechanism parameters.
pub const CKM_RSA_PKCS_PSS: u32 = 0x0000_00BE;
/// `CKM_ECDSA` — ECDSA over a caller-supplied digest.
pub const CKM_ECDSA: u32 = 0x0000_1041;
/// `CKM_ECDSA_SHA256` — ECDSA with SHA-256.
pub const CKM_ECDSA_SHA256: u32 = 0x0000_1044;
/// `CKM_ECDSA_SHA384` — ECDSA with SHA-384.
pub const CKM_ECDSA_SHA384: u32 = 0x0000_1045;

/// Algorithm family shared by a mechanism and a threshold key scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyFamily {
    /// RSA — Shoup threshold-RSA shares.
    Rsa,
    /// ECDSA — CMP20 shares over a NIST curve.
    Ecdsa,
}

/// The PKCS#11 v3.0 signature mechanisms this layer knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MechanismKind {
    /// `CKM_RSA_PKCS` — PKCS#1 v1.5 on a caller-encoded DigestInfo block.
    RsaPkcs,
    /// `CKM_RSA_X_509` — raw RSA on a caller-supplied integer.
    RsaX509,
    /// `CKM_SHA256_RSA_PKCS` — PKCS#1 v1.5 with SHA-256.
    Sha256RsaPkcs,
    /// `CKM_SHA384_RSA_PKCS` — PKCS#1 v1.5 with SHA-384.
    Sha384RsaPkcs,
    /// `CKM_SHA512_RSA_PKCS` — PKCS#1 v1.5 with SHA-512.
    Sha512RsaPkcs,
    /// `CKM_RSA_PKCS_PSS` — PSS with caller-supplied parameters.
    RsaPkcsPss,
    /// `CKM_SHA512_RSA_PKCS_PSS` — SHA-512 PSS with server defaults.
    Sha512RsaPkcsPss,
    /// `CKM_ECDSA` — ECDSA on a caller-supplied digest, no re-hashing.
    Ecdsa,
    /// `CKM_ECDSA_SHA256` — ECDSA with SHA-256.
    EcdsaSha256,
    /// `CKM_ECDSA_SHA384` — ECDSA with SHA-384.
    EcdsaSha384,
}

impl MechanismKind {
    /// Parse a PKCS#11 mechanism code.
    ///
    /// Returns `None` for codes outside the layer's table — notably the
    /// PKCS#11 v3.2 ML-DSA placeholders, which are future work.
    #[must_use]
    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            CKM_RSA_PKCS => Some(Self::RsaPkcs),
            CKM_RSA_X_509 => Some(Self::RsaX509),
            CKM_SHA256_RSA_PKCS => Some(Self::Sha256RsaPkcs),
            CKM_SHA384_RSA_PKCS => Some(Self::Sha384RsaPkcs),
            CKM_SHA512_RSA_PKCS => Some(Self::Sha512RsaPkcs),
            CKM_SHA512_RSA_PKCS_PSS => Some(Self::Sha512RsaPkcsPss),
            CKM_RSA_PKCS_PSS => Some(Self::RsaPkcsPss),
            CKM_ECDSA => Some(Self::Ecdsa),
            CKM_ECDSA_SHA256 => Some(Self::EcdsaSha256),
            CKM_ECDSA_SHA384 => Some(Self::EcdsaSha384),
            _ => None,
        }
    }

    /// The PKCS#11 mechanism code.
    #[must_use]
    pub fn code(self) -> u32 {
        match self {
            Self::RsaPkcs => CKM_RSA_PKCS,
            Self::RsaX509 => CKM_RSA_X_509,
            Self::Sha256RsaPkcs => CKM_SHA256_RSA_PKCS,
            Self::Sha384RsaPkcs => CKM_SHA384_RSA_PKCS,
            Self::Sha512RsaPkcs => CKM_SHA512_RSA_PKCS,
            Self::Sha512RsaPkcsPss => CKM_SHA512_RSA_PKCS_PSS,
            Self::RsaPkcsPss => CKM_RSA_PKCS_PSS,
            Self::Ecdsa => CKM_ECDSA,
            Self::EcdsaSha256 => CKM_ECDSA_SHA256,
            Self::EcdsaSha384 => CKM_ECDSA_SHA384,
        }
    }

    /// Algorithm family of the key this mechanism signs with.
    #[must_use]
    pub fn family(self) -> KeyFamily {
        match self {
            Self::RsaPkcs
            | Self::RsaX509
            | Self::Sha256RsaPkcs
            | Self::Sha384RsaPkcs
            | Self::Sha512RsaPkcs
            | Self::RsaPkcsPss
            | Self::Sha512RsaPkcsPss => KeyFamily::Rsa,
            Self::Ecdsa | Self::EcdsaSha256 | Self::EcdsaSha384 => KeyFamily::Ecdsa,
        }
    }

    /// Why the mechanism is not dispatchable to a threshold scheme, or
    /// `None` when it is supported.
    #[must_use]
    pub fn unsupported_reason(self) -> Option<&'static str> {
        match self {
            Self::RsaPkcs => Some(
                "requires a caller-encoded PKCS#1 v1.5 DigestInfo block; threshold RSA signs \
                 layer-built encodings, use CKM_SHA256_RSA_PKCS/CKM_SHA384_RSA_PKCS/\
                 CKM_SHA512_RSA_PKCS",
            ),
            Self::RsaX509 => Some(
                "raw-integer RSA is not exposed by the threshold scheme; use \
                 CKM_SHA256_RSA_PKCS/CKM_SHA384_RSA_PKCS/CKM_SHA512_RSA_PKCS",
            ),
            Self::RsaPkcsPss => Some(
                "requires CK_RSA_PKCS_PSS_PARAMS (hash/MGF/salt length); parameterized PSS is \
                 not plumbed, use CKM_SHA512_RSA_PKCS_PSS",
            ),
            Self::Ecdsa => Some(
                "requires signing the exact digest without re-hashing; CMP20 applies its curve \
                 hash, use CKM_ECDSA_SHA256 or CKM_ECDSA_SHA384",
            ),
            Self::Sha256RsaPkcs
            | Self::Sha384RsaPkcs
            | Self::Sha512RsaPkcs
            | Self::Sha512RsaPkcsPss
            | Self::EcdsaSha256
            | Self::EcdsaSha384 => None,
        }
    }

    /// Digest length the mechanism accepts (the mechanism's hash output
    /// length), or `None` for unsupported mechanisms.
    #[must_use]
    pub fn digest_len(self) -> Option<usize> {
        match self {
            Self::Sha256RsaPkcs => Some(32),
            Self::Sha384RsaPkcs => Some(48),
            Self::Sha512RsaPkcs | Self::Sha512RsaPkcsPss => Some(64),
            Self::EcdsaSha256 => Some(32),
            Self::EcdsaSha384 => Some(48),
            Self::RsaPkcs | Self::RsaX509 | Self::RsaPkcsPss | Self::Ecdsa => None,
        }
    }

    /// Whether the mechanism may sign a key of scheme `scheme`.
    ///
    /// RSA digest mechanisms accept any Shoup-RSA key size; ECDSA hash
    /// mechanisms bind the curve (the mechanism's hash must equal the
    /// CMP20 curve hash). Unsupported mechanisms are compatible with
    /// nothing.
    #[must_use]
    pub fn is_compatible_with(self, scheme: KeyScheme) -> bool {
        match self {
            Self::Sha256RsaPkcs
            | Self::Sha384RsaPkcs
            | Self::Sha512RsaPkcs
            | Self::Sha512RsaPkcsPss => matches!(
                scheme,
                KeyScheme::Rsa2048 | KeyScheme::Rsa3072 | KeyScheme::Rsa4096
            ),
            Self::EcdsaSha256 => scheme == KeyScheme::EcdsaP256,
            Self::EcdsaSha384 => scheme == KeyScheme::EcdsaP384,
            Self::RsaPkcs | Self::RsaX509 | Self::RsaPkcsPss | Self::Ecdsa => false,
        }
    }
}

/// The threshold signing scheme a share set belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyScheme {
    /// Shoup threshold RSA, 2048-bit modulus.
    Rsa2048,
    /// Shoup threshold RSA, 3072-bit modulus.
    Rsa3072,
    /// Shoup threshold RSA, 4096-bit modulus.
    Rsa4096,
    /// CMP20 threshold ECDSA over P-256.
    EcdsaP256,
    /// CMP20 threshold ECDSA over P-384.
    EcdsaP384,
}

impl KeyScheme {
    /// Classify a scheme name as stored in a key description.
    ///
    /// Accepts the CMP20 DKG, dealer and signing aliases (they share the
    /// share format) and the Shoup-RSA scheme names.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            RSA2048_SCHEME_NAME => Some(Self::Rsa2048),
            RSA3072_SCHEME_NAME => Some(Self::Rsa3072),
            RSA4096_SCHEME_NAME => Some(Self::Rsa4096),
            DKG_SCHEME_NAME | SIGN_SCHEME_NAME | DEALER_SCHEME_NAME => Some(Self::EcdsaP256),
            P384_DKG_SCHEME_NAME | P384_SIGN_SCHEME_NAME | P384_DEALER_SCHEME_NAME => {
                Some(Self::EcdsaP384)
            }
            _ => None,
        }
    }

    /// Canonical signing-scheme name — the registry name signing
    /// sessions run under.
    #[must_use]
    pub fn sign_name(self) -> &'static str {
        match self {
            Self::Rsa2048 => RSA2048_SCHEME_NAME,
            Self::Rsa3072 => RSA3072_SCHEME_NAME,
            Self::Rsa4096 => RSA4096_SCHEME_NAME,
            Self::EcdsaP256 => SIGN_SCHEME_NAME,
            Self::EcdsaP384 => P384_SIGN_SCHEME_NAME,
        }
    }

    /// Algorithm family of the scheme.
    #[must_use]
    pub fn family(self) -> KeyFamily {
        match self {
            Self::Rsa2048 | Self::Rsa3072 | Self::Rsa4096 => KeyFamily::Rsa,
            Self::EcdsaP256 | Self::EcdsaP384 => KeyFamily::Ecdsa,
        }
    }
}

/// A threshold share set description: scheme name plus shares.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThresholdKey {
    /// Scheme name the shares were created under (see [`KeyScheme`]).
    pub scheme: String,
    /// Shares required for one signing ceremony.
    pub threshold: u32,
    /// Scheme-encoded share blobs.
    pub shares: Vec<Vec<u8>>,
}

/// A completed mechanism signing: standard signature bytes ready for a
/// PKCS#11 `C_Sign` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignOutcome {
    /// Mechanism the signature was produced under.
    pub mechanism: MechanismKind,
    /// Canonical scheme name the shares signed under.
    pub scheme: String,
    /// Signature bytes: RSA — modulus-length big-endian `s`; ECDSA —
    /// raw `r||s`.
    pub signature: Vec<u8>,
}

/// Errors from the PKCS#11 mechanism layer.
#[derive(Debug, thiserror::Error)]
pub enum MechanismError {
    /// Mechanism code is not known to this layer — notably the
    /// PKCS#11 v3.2 ML-DSA placeholders (future work).
    #[error("unknown PKCS#11 mechanism code 0x{0:08X}")]
    UnknownMechanism(u32),
    /// Mechanism is standardized but not dispatchable to a threshold
    /// scheme (raw-integer RSA, parameterized PSS, raw ECDSA).
    #[error("mechanism {kind:?} not supported: {reason}")]
    UnsupportedMechanism {
        /// The rejected mechanism.
        kind: MechanismKind,
        /// Why it cannot be dispatched.
        reason: &'static str,
    },
    /// Digest length does not match the mechanism's hash output.
    #[error("mechanism {kind:?} requires a {expected}-byte digest, got {got} bytes")]
    DigestLengthMismatch {
        /// The mechanism whose hash was violated.
        kind: MechanismKind,
        /// Required digest length.
        expected: usize,
        /// Supplied digest length.
        got: usize,
    },
    /// Mechanism and key scheme disagree (family or curve hash).
    #[error("mechanism {kind:?} is not compatible with scheme {scheme:?}")]
    SchemeMismatch {
        /// The rejected mechanism.
        kind: MechanismKind,
        /// The key's canonical scheme name.
        scheme: String,
    },
    /// The scheme name in the key description is not known.
    #[error("unknown signing scheme {0:?}")]
    UnknownScheme(String),
    /// The threshold key description is not usable.
    #[error("invalid threshold key: {0}")]
    BadKey(&'static str),
    /// The threshold ceremony failed.
    #[error("threshold signing failed: {0}")]
    Scheme(String),
}

/// Map a mechanism plus digest onto the scheme-specific signing request
/// wire bytes — the session `message` field the scheme's dispatcher
/// receives.
///
/// RSA digest mechanisms produce the `confium_tc_rsa::SignRequest`
/// encoding (PSS gets a fresh per-ceremony salt of hash-output length,
/// the PKCS#11 PSS default); CMP20 mechanisms receive the raw digest
/// bytes. The quorum coordinator routes these bytes by the slot's
/// signing scheme.
///
/// # Errors
///
/// [`MechanismError::UnsupportedMechanism`] for mechanisms that cannot
/// be dispatched, [`MechanismError::DigestLengthMismatch`] when the
/// digest does not match the mechanism's hash output.
pub fn wire_request(mechanism: MechanismKind, digest: &[u8]) -> Result<Vec<u8>, MechanismError> {
    if let Some(reason) = mechanism.unsupported_reason() {
        return Err(MechanismError::UnsupportedMechanism {
            kind: mechanism,
            reason,
        });
    }
    let expected = mechanism
        .digest_len()
        .ok_or(MechanismError::UnknownMechanism(mechanism.code()))?;
    if digest.len() != expected {
        return Err(MechanismError::DigestLengthMismatch {
            kind: mechanism,
            expected,
            got: digest.len(),
        });
    }
    match mechanism.family() {
        KeyFamily::Rsa => {
            let (mode, hash) = rsa_padding(mechanism);
            let salt = match mode {
                PadMode::Pkcs1v15 => Vec::new(),
                // PSS salt length = hash output length (PKCS#11 PSS
                // default); fresh per ceremony, carried in the request
                // bytes so every party signs the same encoded block.
                PadMode::Pss => {
                    let mut salt = vec![0u8; expected];
                    getrandom::fill(&mut salt)
                        .map_err(|_| MechanismError::Scheme("OS randomness unavailable".into()))?;
                    salt
                }
            };
            Ok(SignRequest {
                mode,
                hash,
                salt,
                message: digest.to_vec(),
            }
            .to_bytes())
        }
        KeyFamily::Ecdsa => Ok(digest.to_vec()),
    }
}

/// Padding mapping for the supported RSA mechanisms.
fn rsa_padding(mechanism: MechanismKind) -> (PadMode, Hash) {
    match mechanism {
        MechanismKind::Sha256RsaPkcs => (PadMode::Pkcs1v15, Hash::Sha256),
        MechanismKind::Sha384RsaPkcs => (PadMode::Pkcs1v15, Hash::Sha384),
        MechanismKind::Sha512RsaPkcs => (PadMode::Pkcs1v15, Hash::Sha512),
        MechanismKind::Sha512RsaPkcsPss => (PadMode::Pss, Hash::Sha512),
        // `wire_request` filters unsupported mechanisms before this map.
        _ => unreachable!("RSA mechanism without a padding mapping"),
    }
}

/// Sign `digest` under `mechanism` with the key's threshold share set,
/// running the ceremony in-process. The signature bytes verify with the
/// standard verifier named by the mechanism over the same digest bytes
/// (see the [module input contract](self#input-contract)).
///
/// # Errors
///
/// [`MechanismError::UnknownScheme`] for an unrecognized scheme name,
/// [`MechanismError::SchemeMismatch`] when mechanism and key disagree,
/// [`MechanismError::BadKey`] for an unusable share set,
/// [`MechanismError::UnsupportedMechanism`] / [`MechanismError::DigestLengthMismatch`]
/// per [`wire_request`], and [`MechanismError::Scheme`] when the
/// ceremony itself fails.
pub fn sign_digest(
    key: &ThresholdKey,
    mechanism: MechanismKind,
    digest: &[u8],
) -> Result<SignOutcome, MechanismError> {
    let scheme = KeyScheme::from_name(&key.scheme)
        .ok_or_else(|| MechanismError::UnknownScheme(key.scheme.clone()))?;
    // Unsupported-ness is a property of the mechanism alone, so it is
    // reported before any mechanism-vs-key comparison.
    if let Some(reason) = mechanism.unsupported_reason() {
        return Err(MechanismError::UnsupportedMechanism {
            kind: mechanism,
            reason,
        });
    }
    if !mechanism.is_compatible_with(scheme) {
        return Err(MechanismError::SchemeMismatch {
            kind: mechanism,
            scheme: scheme.sign_name().to_string(),
        });
    }
    if key.shares.is_empty() {
        return Err(MechanismError::BadKey("empty share set"));
    }
    let threshold = usize::try_from(key.threshold)
        .map_err(|_| MechanismError::BadKey("threshold out of range"))?;
    if threshold == 0 || threshold > key.shares.len() {
        return Err(MechanismError::BadKey(
            "threshold must be within 1..=share count",
        ));
    }
    let wire = wire_request(mechanism, digest)?;
    let signature = tc_driver::run_sign(scheme.sign_name(), &key.shares, key.threshold, &wire)
        .map_err(|e| MechanismError::Scheme(e.to_string()))?;
    Ok(SignOutcome {
        mechanism,
        scheme: scheme.sign_name().to_string(),
        signature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All table constants round-trip through their codes.
    #[test]
    fn codes_round_trip() {
        let all = [
            (CKM_RSA_PKCS, MechanismKind::RsaPkcs),
            (CKM_RSA_X_509, MechanismKind::RsaX509),
            (CKM_SHA256_RSA_PKCS, MechanismKind::Sha256RsaPkcs),
            (CKM_SHA384_RSA_PKCS, MechanismKind::Sha384RsaPkcs),
            (CKM_SHA512_RSA_PKCS, MechanismKind::Sha512RsaPkcs),
            (CKM_SHA512_RSA_PKCS_PSS, MechanismKind::Sha512RsaPkcsPss),
            (CKM_RSA_PKCS_PSS, MechanismKind::RsaPkcsPss),
            (CKM_ECDSA, MechanismKind::Ecdsa),
            (CKM_ECDSA_SHA256, MechanismKind::EcdsaSha256),
            (CKM_ECDSA_SHA384, MechanismKind::EcdsaSha384),
        ];
        for (code, kind) in all {
            assert_eq!(MechanismKind::from_code(code), Some(kind));
            assert_eq!(kind.code(), code);
        }
    }

    /// PKCS#11 v3.2 ML-DSA placeholder: not in this layer's table.
    #[test]
    fn ml_dsa_placeholder_is_unknown() {
        assert_eq!(MechanismKind::from_code(0x0000_0051), None);
    }

    /// CMP20 scheme-name aliases classify to one scheme and normalize
    /// to the signing registry name.
    #[test]
    fn cmp20_name_aliases() {
        for name in [DKG_SCHEME_NAME, SIGN_SCHEME_NAME, DEALER_SCHEME_NAME] {
            assert_eq!(KeyScheme::from_name(name), Some(KeyScheme::EcdsaP256));
        }
        for name in [
            P384_DKG_SCHEME_NAME,
            P384_SIGN_SCHEME_NAME,
            P384_DEALER_SCHEME_NAME,
        ] {
            assert_eq!(KeyScheme::from_name(name), Some(KeyScheme::EcdsaP384));
        }
        assert_eq!(KeyScheme::EcdsaP256.sign_name(), SIGN_SCHEME_NAME);
        assert_eq!(KeyScheme::EcdsaP384.sign_name(), P384_SIGN_SCHEME_NAME);
    }

    /// RSA v1.5 wire bytes parse back to the intended request shape.
    #[test]
    fn wire_request_rsa_pkcs1v15_parses_back() {
        let digest = [0xA5u8; 64];
        let wire = wire_request(MechanismKind::Sha512RsaPkcs, &digest).expect("wire");
        let req = SignRequest::from_bytes(&wire).expect("parse");
        assert_eq!(req.mode, PadMode::Pkcs1v15);
        assert_eq!(req.hash, Hash::Sha512);
        assert!(req.salt.is_empty());
        assert_eq!(req.message, digest);
    }

    /// PSS wire bytes carry a fresh salt of hash-output length.
    #[test]
    fn wire_request_rsa_pss_carries_hash_len_salt() {
        let digest = [0x5Au8; 64];
        let wire = wire_request(MechanismKind::Sha512RsaPkcsPss, &digest).expect("wire");
        let req = SignRequest::from_bytes(&wire).expect("parse");
        assert_eq!(req.mode, PadMode::Pss);
        assert_eq!(req.hash, Hash::Sha512);
        assert_eq!(req.salt.len(), 64);
        assert_ne!(req.salt, vec![0u8; 64], "salt must be fresh randomness");
        assert_eq!(req.message, digest);
    }

    /// ECDSA wire bytes are the digest passed through.
    #[test]
    fn wire_request_ecdsa_passes_digest_through() {
        let digest = [0x77u8; 48];
        let wire = wire_request(MechanismKind::EcdsaSha384, &digest).expect("wire");
        assert_eq!(wire, digest);
    }

    /// Digest length mismatches are rejected per mechanism.
    #[test]
    fn wire_request_rejects_wrong_digest_length() {
        for (kind, bad_len) in [
            (MechanismKind::Sha256RsaPkcs, 31),
            (MechanismKind::Sha384RsaPkcs, 49),
            (MechanismKind::Sha512RsaPkcs, 63),
            (MechanismKind::Sha512RsaPkcsPss, 0),
            (MechanismKind::EcdsaSha256, 33),
            (MechanismKind::EcdsaSha384, 47),
        ] {
            let err = wire_request(kind, &vec![0u8; bad_len]).expect_err("mismatch");
            match err {
                MechanismError::DigestLengthMismatch {
                    kind: got_kind,
                    expected,
                    got,
                } => {
                    assert_eq!(got_kind, kind);
                    assert_eq!(expected, kind.digest_len().expect("supported"));
                    assert_eq!(got, bad_len);
                }
                other => panic!("expected DigestLengthMismatch, got {other:?}"),
            }
        }
    }

    /// Standardized-but-unmapped mechanisms are rejected with a reason.
    #[test]
    fn wire_request_rejects_unsupported_mechanisms() {
        for kind in [
            MechanismKind::RsaPkcs,
            MechanismKind::RsaX509,
            MechanismKind::RsaPkcsPss,
            MechanismKind::Ecdsa,
        ] {
            let err = wire_request(kind, &[0u8; 64]).expect_err("unsupported");
            match err {
                MechanismError::UnsupportedMechanism { kind: got, reason } => {
                    assert_eq!(got, kind);
                    assert!(!reason.is_empty());
                }
                other => panic!("expected UnsupportedMechanism, got {other:?}"),
            }
        }
    }
}
