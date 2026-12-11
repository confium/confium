//! PKCS#11 mechanism layer: classical (v3.0) and PQC (v3.2) mechanisms
//! mapped onto Confium threshold schemes.
//!
//! This is the mechanism-to-threshold dispatch for Mode 2: a standard
//! PKCS#11 consumer sees standard signatures and KEM outputs while the
//! quorum computes. RSA PKCS#1 v1.5 and PSS map onto Shoup threshold-RSA
//! shares (`confium-tc-rsa`); ECDSA maps onto CMP20 P-256 / P-384 shares
//! (`confium-tc-cmp20`); PKCS#11 v3.2 ML-DSA maps onto threshold
//! ML-DSA-44/65/87 shares (`confium-tc-ml-dsa`); v3.2 ML-KEM decapsulation
//! maps onto threshold ML-KEM-512/768/1024 share sets
//! (`confium-tc-ml-kem`); and v3.2 SLH-DSA maps onto the threshold
//! SLH-DSA research share sets (`confium-tc-slh-dsa`, twelve FIPS 205
//! parameter sets — research-grade, see that crate's SECURITY.md).
//!
//! ## Input contract
//!
//! Mechanisms in this layer take *pre-hashed or raw message bytes* from
//! the caller and validate them against the mechanism before building
//! the scheme's signing request ([`wire_request`]) — either returning it
//! for the quorum dispatcher or running the ceremony in-process
//! ([`sign_digest`]). The signature verifies with the corresponding
//! standard verifier over the *same bytes* that were submitted:
//!
//! - `CKM_SHA{256,384,512}_RSA_PKCS`: `rsa::pkcs1v15::VerifyingKey::<ShaN>`
//! - `CKM_SHA512_RSA_PKCS_PSS`: `rsa::pss::VerifyingKey::<Sha512>` (salt
//!   length = hash output length, the PKCS#11 PSS default)
//! - `CKM_ECDSA_SHA256` / `CKM_ECDSA_SHA384`: the curve's
//!   `ecdsa::VerifyingKey` over P-256 / P-384 respectively
//! - `CKM_ML_DSA`: `ml_dsa::VerifyingKey` with the empty context — the
//!   mechanism's input is the raw message M (PKCS#11 v3.2 §6.67.5, FIPS
//!   204 Algorithms 2/3), not a digest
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
//! | `CKM_ML_DSA` | `0x0000001D` | Threshold-ML-DSA-44/65/87 (key's `CKA_PARAMETER_SET`) | yes |
//! | `CKM_ML_KEM` | `0x00000017` | Threshold-ML-KEM-512/768/1024 (threshold decapsulation) | yes |
//! | `CKM_SLH_DSA` | `0x0000002E` | Threshold-SLH-DSA (all twelve FIPS 205 sets; research-grade) | yes |
//! | `CKM_RSA_PKCS` | `0x00000001` | — | no: caller-encoded DigestInfo block |
//! | `CKM_RSA_X_509` | `0x00000003` | — | no: raw-integer RSA |
//! | `CKM_RSA_PKCS_PSS` | `0x000000BE` | — | no: needs `CK_RSA_PKCS_PSS_PARAMS` |
//! | `CKM_ECDSA` | `0x00001041` | — | no: exact-digest signing |
//! | `CKM_ML_DSA_KEY_PAIR_GEN` | `0x0000001C` | — | no: quorum DKG (`C_GenerateKeyPair` takes no mechanism here) |
//! | `CKM_HASH_ML_DSA` | `0x0000001F` | — | no: pre-hash ML-DSA (FIPS 204 §5.4) |
//! | `CKM_HASH_ML_DSA_<hash>` | `0x00000023`–`0x0000002C` | — | no: pre-hash ML-DSA (FIPS 204 §5.4) |
//! | `CKM_SLH_DSA_KEY_PAIR_GEN` | `0x0000002D` | — | no: quorum DKG (`C_GenerateKeyPair` takes no mechanism here) |
//! | `CKM_HASH_SLH_DSA` | `0x0000002F` | — | no: pre-hash SLH-DSA (§6.69.4) |
//! | `CKM_HASH_SLH_DSA_<hash>` | `0x00000030`–`0x00000039` | — | no: pre-hash SLH-DSA (§6.69.4) |
//! | `CKM_ML_KEM_KEY_PAIR_GEN` | `0x0000000F` | — | no: quorum DKG (`C_GenerateKeyPair` takes no mechanism here) |
//!
//! ## PKCS#11 v3.2 codes
//!
//! Mechanism and parameter-set values follow the PKCS#11 v3.2
//! specification (OASIS, `pkcs11-spec-v3.2-os`): the ML-DSA mechanisms
//! are defined in §6.67 (`CKM_ML_DSA` in §6.67.5 signs the raw message;
//! parameter sets are `CK_ML_DSA_PARAMETER_SET_TYPE` values carried in
//! the key's `CKA_PARAMETER_SET` attribute, §6.67.1) and the ML-KEM
//! mechanisms in §6.68 (`CKM_ML_KEM` in §6.68.5 encapsulates and
//! decapsulates with no mechanism parameters; the parameter set again
//! lives on the key, §6.68.1). The numeric values mirror the v3.2 OS
//! publication's `include/pkcs11-v3.2/pkcs11t.h`. In this dispatch layer
//! the key's parameter set is the threshold scheme name carried in the
//! key description ([`KeyScheme`] / [`MlKemParameterSet`]).

use confium_tc::inprocess as tc_driver;
use confium_tc_cmp20::{
    DEALER_SCHEME_NAME, DKG_SCHEME_NAME, P384_DEALER_SCHEME_NAME, P384_DKG_SCHEME_NAME,
    P384_SIGN_SCHEME_NAME, SIGN_SCHEME_NAME,
};
use confium_tc_ml_dsa::scheme::SchemeSet;
use confium_tc_rsa::SignRequest;
use confium_tc_rsa::{
    Hash, PadMode, RSA2048_SCHEME_NAME, RSA3072_SCHEME_NAME, RSA4096_SCHEME_NAME,
};
use confium_tc_slh_dsa::params::ParameterSet as SlhDsaSet;
use ml_dsa::{MlDsa44, MlDsa65, MlDsa87};
use serde::{Deserialize, Serialize};

/// `CKM_ML_KEM_KEY_PAIR_GEN` — ML-KEM key pair generation (FIPS 203
/// Algorithm 19; PKCS#11 v3.2 §6.68.4).
pub const CKM_ML_KEM_KEY_PAIR_GEN: u32 = 0x0000_000F;
/// `CKM_ML_KEM` — ML-KEM encapsulation and decapsulation, no mechanism
/// parameters (FIPS 203 Algorithms 20/21; PKCS#11 v3.2 §6.68.5).
pub const CKM_ML_KEM: u32 = 0x0000_0017;
/// `CKM_ML_DSA_KEY_PAIR_GEN` — ML-DSA key pair generation (FIPS 204
/// §5.1; PKCS#11 v3.2 §6.67.4).
pub const CKM_ML_DSA_KEY_PAIR_GEN: u32 = 0x0000_001C;
/// `CKM_ML_DSA` — pure ML-DSA over the raw message with SHAKE256
/// (FIPS 204 Algorithms 2/3; PKCS#11 v3.2 §6.67.5).
pub const CKM_ML_DSA: u32 = 0x0000_001D;
/// `CKM_HASH_ML_DSA` — pre-hash ML-DSA over caller-hashed input
/// (FIPS 204 Algorithms 4/5; PKCS#11 v3.2 §6.67.6).
pub const CKM_HASH_ML_DSA: u32 = 0x0000_001F;
/// `CKM_HASH_ML_DSA_SHA224` — pre-hash ML-DSA with SHA-224
/// (PKCS#11 v3.2 §6.67.7).
pub const CKM_HASH_ML_DSA_SHA224: u32 = 0x0000_0023;
/// `CKM_HASH_ML_DSA_SHA256` — pre-hash ML-DSA with SHA-256
/// (PKCS#11 v3.2 §6.67.7).
pub const CKM_HASH_ML_DSA_SHA256: u32 = 0x0000_0024;
/// `CKM_HASH_ML_DSA_SHA384` — pre-hash ML-DSA with SHA-384
/// (PKCS#11 v3.2 §6.67.7).
pub const CKM_HASH_ML_DSA_SHA384: u32 = 0x0000_0025;
/// `CKM_HASH_ML_DSA_SHA512` — pre-hash ML-DSA with SHA-512
/// (PKCS#11 v3.2 §6.67.7).
pub const CKM_HASH_ML_DSA_SHA512: u32 = 0x0000_0026;
/// `CKM_HASH_ML_DSA_SHA3_224` — pre-hash ML-DSA with SHA3-224
/// (PKCS#11 v3.2 §6.67.7).
pub const CKM_HASH_ML_DSA_SHA3_224: u32 = 0x0000_0027;
/// `CKM_HASH_ML_DSA_SHA3_256` — pre-hash ML-DSA with SHA3-256
/// (PKCS#11 v3.2 §6.67.7).
pub const CKM_HASH_ML_DSA_SHA3_256: u32 = 0x0000_0028;
/// `CKM_HASH_ML_DSA_SHA3_384` — pre-hash ML-DSA with SHA3-384
/// (PKCS#11 v3.2 §6.67.7).
pub const CKM_HASH_ML_DSA_SHA3_384: u32 = 0x0000_0029;
/// `CKM_HASH_ML_DSA_SHA3_512` — pre-hash ML-DSA with SHA3-512
/// (PKCS#11 v3.2 §6.67.7).
pub const CKM_HASH_ML_DSA_SHA3_512: u32 = 0x0000_002A;
/// `CKM_HASH_ML_DSA_SHAKE128` — pre-hash ML-DSA with SHAKE128
/// (PKCS#11 v3.2 §6.67.7).
pub const CKM_HASH_ML_DSA_SHAKE128: u32 = 0x0000_002B;
/// `CKM_HASH_ML_DSA_SHAKE256` — pre-hash ML-DSA with SHAKE256
/// (PKCS#11 v3.2 §6.67.7).
pub const CKM_HASH_ML_DSA_SHAKE256: u32 = 0x0000_002C;
/// `CKM_SLH_DSA_KEY_PAIR_GEN` — SLH-DSA key pair generation (FIPS 205;
/// PKCS#11 v3.2 §6.69).
pub const CKM_SLH_DSA_KEY_PAIR_GEN: u32 = 0x0000_002D;
/// `CKM_SLH_DSA` — pure SLH-DSA over the raw message (PKCS#11 v3.2
/// §6.69; FIPS 205 signs the message itself).
pub const CKM_SLH_DSA: u32 = 0x0000_002E;
/// `CKM_HASH_SLH_DSA` — pre-hash SLH-DSA over caller-hashed input.
pub const CKM_HASH_SLH_DSA: u32 = 0x0000_002F;
/// `CKM_HASH_SLH_DSA_SHA224`.
pub const CKM_HASH_SLH_DSA_SHA224: u32 = 0x0000_0030;
/// `CKM_HASH_SLH_DSA_SHA256`.
pub const CKM_HASH_SLH_DSA_SHA256: u32 = 0x0000_0031;
/// `CKM_HASH_SLH_DSA_SHA384`.
pub const CKM_HASH_SLH_DSA_SHA384: u32 = 0x0000_0032;
/// `CKM_HASH_SLH_DSA_SHA512`.
pub const CKM_HASH_SLH_DSA_SHA512: u32 = 0x0000_0033;
/// `CKM_HASH_SLH_DSA_SHA3_224`.
pub const CKM_HASH_SLH_DSA_SHA3_224: u32 = 0x0000_0034;
/// `CKM_HASH_SLH_DSA_SHA3_256`.
pub const CKM_HASH_SLH_DSA_SHA3_256: u32 = 0x0000_0035;
/// `CKM_HASH_SLH_DSA_SHA3_384`.
pub const CKM_HASH_SLH_DSA_SHA3_384: u32 = 0x0000_0036;
/// `CKM_HASH_SLH_DSA_SHA3_512`.
pub const CKM_HASH_SLH_DSA_SHA3_512: u32 = 0x0000_0037;
/// `CKM_HASH_SLH_DSA_SHAKE128`.
pub const CKM_HASH_SLH_DSA_SHAKE128: u32 = 0x0000_0038;
/// `CKM_HASH_SLH_DSA_SHAKE256`.
pub const CKM_HASH_SLH_DSA_SHAKE256: u32 = 0x0000_0039;

/// `CKK_ML_KEM` — ML-KEM key object type (PKCS#11 v3.2 §6.68.1).
pub const CKK_ML_KEM: u32 = 0x0000_0049;
/// `CKK_ML_DSA` — ML-DSA key object type (PKCS#11 v3.2 §6.67.1).
pub const CKK_ML_DSA: u32 = 0x0000_004A;
/// `CKK_SLH_DSA` — SLH-DSA private key class (PKCS#11 v3.2).
pub const CKK_SLH_DSA: u32 = 0x0000_004B;

/// `CKP_ML_DSA_44` — `CK_ML_DSA_PARAMETER_SET_TYPE` value selecting the
/// ML-DSA-44 parameter set (PKCS#11 v3.2 §6.67.1).
pub const CKP_ML_DSA_44: u32 = 0x0000_0001;
/// `CKP_ML_DSA_65` — `CK_ML_DSA_PARAMETER_SET_TYPE` value selecting the
/// ML-DSA-65 parameter set (PKCS#11 v3.2 §6.67.1).
pub const CKP_ML_DSA_65: u32 = 0x0000_0002;
/// `CKP_ML_DSA_87` — `CK_ML_DSA_PARAMETER_SET_TYPE` value selecting the
/// ML-DSA-87 parameter set (PKCS#11 v3.2 §6.67.1).
pub const CKP_ML_DSA_87: u32 = 0x0000_0003;

/// `CKP_ML_KEM_512` — `CK_ML_KEM_PARAMETER_SET_TYPE` value selecting the
/// ML-KEM-512 parameter set (PKCS#11 v3.2 §6.68.1).
pub const CKP_ML_KEM_512: u32 = 0x0000_0001;
/// `CKP_ML_KEM_768` — `CK_ML_KEM_PARAMETER_SET_TYPE` value selecting the
/// ML-KEM-768 parameter set (PKCS#11 v3.2 §6.68.1).
pub const CKP_ML_KEM_768: u32 = 0x0000_0002;
/// `CKP_ML_KEM_1024` — `CK_ML_KEM_PARAMETER_SET_TYPE` value selecting the
/// ML-KEM-1024 parameter set (PKCS#11 v3.2 §6.68.1).
pub const CKP_ML_KEM_1024: u32 = 0x0000_0003;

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

/// The named-hash variants of `CKM_HASH_ML_DSA_<hash>` (PKCS#11 v3.2
/// §6.67.7, Table 284): pre-hash ML-DSA where the token hashes the
/// message with the named function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MlDsaNamedHash {
    /// `CKM_HASH_ML_DSA_SHA224`.
    Sha224,
    /// `CKM_HASH_ML_DSA_SHA256`.
    Sha256,
    /// `CKM_HASH_ML_DSA_SHA384`.
    Sha384,
    /// `CKM_HASH_ML_DSA_SHA512`.
    Sha512,
    /// `CKM_HASH_ML_DSA_SHA3_224`.
    Sha3_224,
    /// `CKM_HASH_ML_DSA_SHA3_256`.
    Sha3_256,
    /// `CKM_HASH_ML_DSA_SHA3_384`.
    Sha3_384,
    /// `CKM_HASH_ML_DSA_SHA3_512`.
    Sha3_512,
    /// `CKM_HASH_ML_DSA_SHAKE128`.
    Shake128,
    /// `CKM_HASH_ML_DSA_SHAKE256`.
    Shake256,
}

impl MlDsaNamedHash {
    /// Parse the mechanism code of a named-hash HashML-DSA mechanism.
    #[must_use]
    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            CKM_HASH_ML_DSA_SHA224 => Some(Self::Sha224),
            CKM_HASH_ML_DSA_SHA256 => Some(Self::Sha256),
            CKM_HASH_ML_DSA_SHA384 => Some(Self::Sha384),
            CKM_HASH_ML_DSA_SHA512 => Some(Self::Sha512),
            CKM_HASH_ML_DSA_SHA3_224 => Some(Self::Sha3_224),
            CKM_HASH_ML_DSA_SHA3_256 => Some(Self::Sha3_256),
            CKM_HASH_ML_DSA_SHA3_384 => Some(Self::Sha3_384),
            CKM_HASH_ML_DSA_SHA3_512 => Some(Self::Sha3_512),
            CKM_HASH_ML_DSA_SHAKE128 => Some(Self::Shake128),
            CKM_HASH_ML_DSA_SHAKE256 => Some(Self::Shake256),
            _ => None,
        }
    }

    /// The PKCS#11 mechanism code.
    #[must_use]
    pub fn code(self) -> u32 {
        match self {
            Self::Sha224 => CKM_HASH_ML_DSA_SHA224,
            Self::Sha256 => CKM_HASH_ML_DSA_SHA256,
            Self::Sha384 => CKM_HASH_ML_DSA_SHA384,
            Self::Sha512 => CKM_HASH_ML_DSA_SHA512,
            Self::Sha3_224 => CKM_HASH_ML_DSA_SHA3_224,
            Self::Sha3_256 => CKM_HASH_ML_DSA_SHA3_256,
            Self::Sha3_384 => CKM_HASH_ML_DSA_SHA3_384,
            Self::Sha3_512 => CKM_HASH_ML_DSA_SHA3_512,
            Self::Shake128 => CKM_HASH_ML_DSA_SHAKE128,
            Self::Shake256 => CKM_HASH_ML_DSA_SHAKE256,
        }
    }
}

/// Named-hash HashSLH-DSA mechanism variants (PKCS#11 v3.2 section
/// 6.69.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SlhDsaNamedHash {
    /// `CKM_HASH_SLH_DSA_SHA224`.
    Sha224,
    /// `CKM_HASH_SLH_DSA_SHA256`.
    Sha256,
    /// `CKM_HASH_SLH_DSA_SHA384`.
    Sha384,
    /// `CKM_HASH_SLH_DSA_SHA512`.
    Sha512,
    /// `CKM_HASH_SLH_DSA_SHA3_224`.
    Sha3_224,
    /// `CKM_HASH_SLH_DSA_SHA3_256`.
    Sha3_256,
    /// `CKM_HASH_SLH_DSA_SHA3_384`.
    Sha3_384,
    /// `CKM_HASH_SLH_DSA_SHA3_512`.
    Sha3_512,
    /// `CKM_HASH_SLH_DSA_SHAKE128`.
    Shake128,
    /// `CKM_HASH_SLH_DSA_SHAKE256`.
    Shake256,
}

impl SlhDsaNamedHash {
    /// Parse the mechanism code of a named-hash HashSLH-DSA mechanism.
    #[must_use]
    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            CKM_HASH_SLH_DSA_SHA224 => Some(Self::Sha224),
            CKM_HASH_SLH_DSA_SHA256 => Some(Self::Sha256),
            CKM_HASH_SLH_DSA_SHA384 => Some(Self::Sha384),
            CKM_HASH_SLH_DSA_SHA512 => Some(Self::Sha512),
            CKM_HASH_SLH_DSA_SHA3_224 => Some(Self::Sha3_224),
            CKM_HASH_SLH_DSA_SHA3_256 => Some(Self::Sha3_256),
            CKM_HASH_SLH_DSA_SHA3_384 => Some(Self::Sha3_384),
            CKM_HASH_SLH_DSA_SHA3_512 => Some(Self::Sha3_512),
            CKM_HASH_SLH_DSA_SHAKE128 => Some(Self::Shake128),
            CKM_HASH_SLH_DSA_SHAKE256 => Some(Self::Shake256),
            _ => None,
        }
    }

    /// The PKCS#11 mechanism code.
    #[must_use]
    pub fn code(self) -> u32 {
        match self {
            Self::Sha224 => CKM_HASH_SLH_DSA_SHA224,
            Self::Sha256 => CKM_HASH_SLH_DSA_SHA256,
            Self::Sha384 => CKM_HASH_SLH_DSA_SHA384,
            Self::Sha512 => CKM_HASH_SLH_DSA_SHA512,
            Self::Sha3_224 => CKM_HASH_SLH_DSA_SHA3_224,
            Self::Sha3_256 => CKM_HASH_SLH_DSA_SHA3_256,
            Self::Sha3_384 => CKM_HASH_SLH_DSA_SHA3_384,
            Self::Sha3_512 => CKM_HASH_SLH_DSA_SHA3_512,
            Self::Shake128 => CKM_HASH_SLH_DSA_SHAKE128,
            Self::Shake256 => CKM_HASH_SLH_DSA_SHAKE256,
        }
    }
}

/// Algorithm family shared by a mechanism and a threshold key scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyFamily {
    /// RSA — Shoup threshold-RSA shares.
    Rsa,
    /// ECDSA — CMP20 shares over a NIST curve.
    Ecdsa,
    /// ML-DSA — threshold ML-DSA (FIPS 204) shares.
    MlDsa,
    /// SLH-DSA — threshold SLH-DSA (FIPS 205) shares (research-grade).
    SlhDsa,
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
    /// `CKM_ML_DSA` — pure ML-DSA over the raw message (the key's
    /// `CKA_PARAMETER_SET` selects the threshold scheme).
    MlDsa,
    /// `CKM_ML_DSA_KEY_PAIR_GEN` — ML-DSA key pair generation; key
    /// generation is quorum-driven in this layer.
    MlDsaKeyPairGen,
    /// `CKM_HASH_ML_DSA` — pre-hash ML-DSA over caller-hashed input.
    HashMlDsa,
    /// `CKM_HASH_ML_DSA_<hash>` — pre-hash ML-DSA with on-token hashing.
    HashMlDsaNamed(MlDsaNamedHash),
    /// `CKM_SLH_DSA` — pure SLH-DSA over the raw message (the key's
    /// `CKA_PARAMETER_SET` selects one of the twelve FIPS 205 sets).
    SlhDsa,
    /// `CKM_SLH_DSA_KEY_PAIR_GEN` — SLH-DSA key pair generation;
    /// generation is quorum-driven in this layer.
    SlhDsaKeyPairGen,
    /// `CKM_HASH_SLH_DSA` — pre-hash SLH-DSA over caller-hashed input.
    HashSlhDsa,
    /// `CKM_HASH_SLH_DSA_<hash>` — pre-hash SLH-DSA with on-token
    /// hashing.
    HashSlhDsaNamed(SlhDsaNamedHash),
}

impl MechanismKind {
    /// Parse a PKCS#11 mechanism code.
    ///
    /// Returns `None` for codes outside the layer's table.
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
            CKM_ML_DSA => Some(Self::MlDsa),
            CKM_ML_DSA_KEY_PAIR_GEN => Some(Self::MlDsaKeyPairGen),
            CKM_HASH_ML_DSA => Some(Self::HashMlDsa),
            CKM_SLH_DSA => Some(Self::SlhDsa),
            CKM_SLH_DSA_KEY_PAIR_GEN => Some(Self::SlhDsaKeyPairGen),
            CKM_HASH_SLH_DSA => Some(Self::HashSlhDsa),
            _ => MlDsaNamedHash::from_code(code)
                .map(Self::HashMlDsaNamed)
                .or_else(|| SlhDsaNamedHash::from_code(code).map(Self::HashSlhDsaNamed)),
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
            Self::MlDsa => CKM_ML_DSA,
            Self::MlDsaKeyPairGen => CKM_ML_DSA_KEY_PAIR_GEN,
            Self::HashMlDsa => CKM_HASH_ML_DSA,
            Self::HashMlDsaNamed(hash) => hash.code(),
            Self::SlhDsa => CKM_SLH_DSA,
            Self::SlhDsaKeyPairGen => CKM_SLH_DSA_KEY_PAIR_GEN,
            Self::HashSlhDsa => CKM_HASH_SLH_DSA,
            Self::HashSlhDsaNamed(hash) => hash.code(),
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
            Self::MlDsa | Self::MlDsaKeyPairGen | Self::HashMlDsa | Self::HashMlDsaNamed(_) => {
                KeyFamily::MlDsa
            }
            Self::SlhDsa | Self::SlhDsaKeyPairGen | Self::HashSlhDsa | Self::HashSlhDsaNamed(_) => {
                KeyFamily::SlhDsa
            }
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
            Self::MlDsaKeyPairGen => Some(
                "key-pair generation is quorum-driven in this dispatch layer (C_GenerateKeyPair \
                 takes no mechanism); provision ML-DSA keys via the quorum DKG ceremony",
            ),
            Self::HashMlDsa | Self::HashMlDsaNamed(_) => Some(
                "pre-hash ML-DSA (FIPS 204 section 5.4) is not implemented by the threshold \
                 scheme, which produces pure ML-DSA signatures; use CKM_ML_DSA over the raw \
                 message",
            ),
            Self::SlhDsaKeyPairGen => Some(
                "key-pair generation is quorum-driven in this dispatch layer (C_GenerateKeyPair \
                 takes no mechanism); provision SLH-DSA keys via the quorum dealer ceremony",
            ),
            Self::HashSlhDsa | Self::HashSlhDsaNamed(_) => Some(
                "pre-hash SLH-DSA (PKCS#11 v3.2 section 6.69.4) is not implemented by the \
                 threshold scheme, which produces pure SLH-DSA signatures; use CKM_SLH_DSA \
                 over the raw message",
            ),
            Self::Sha256RsaPkcs
            | Self::Sha384RsaPkcs
            | Self::Sha512RsaPkcs
            | Self::Sha512RsaPkcsPss
            | Self::EcdsaSha256
            | Self::EcdsaSha384
            | Self::MlDsa
            | Self::SlhDsa => None,
        }
    }

    /// Digest length the mechanism accepts (the mechanism's hash output
    /// length), or `None` when it has no fixed input length — unsupported
    /// mechanisms and `CKM_ML_DSA`, which signs a variable-length
    /// message M (PKCS#11 v3.2 §6.67.5).
    #[must_use]
    pub fn digest_len(self) -> Option<usize> {
        match self {
            Self::Sha256RsaPkcs => Some(32),
            Self::Sha384RsaPkcs => Some(48),
            Self::Sha512RsaPkcs | Self::Sha512RsaPkcsPss => Some(64),
            Self::EcdsaSha256 => Some(32),
            Self::EcdsaSha384 => Some(48),
            Self::RsaPkcs
            | Self::RsaX509
            | Self::RsaPkcsPss
            | Self::Ecdsa
            | Self::MlDsa
            | Self::MlDsaKeyPairGen
            | Self::HashMlDsa
            | Self::HashMlDsaNamed(_)
            | Self::SlhDsa
            | Self::SlhDsaKeyPairGen
            | Self::HashSlhDsa
            | Self::HashSlhDsaNamed(_) => None,
        }
    }

    /// Whether the mechanism may sign a key of scheme `scheme`.
    ///
    /// RSA digest mechanisms accept any Shoup-RSA key size; ECDSA hash
    /// mechanisms bind the curve (the mechanism's hash must equal the
    /// CMP20 curve hash); `CKM_ML_DSA` accepts any ML-DSA parameter set
    /// (the key's `CKA_PARAMETER_SET` selects the scheme). Unsupported
    /// mechanisms are compatible with nothing.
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
            Self::MlDsa => matches!(
                scheme,
                KeyScheme::MlDsa44 | KeyScheme::MlDsa65 | KeyScheme::MlDsa87
            ),
            Self::SlhDsa => matches!(scheme, KeyScheme::SlhDsa(_)),
            Self::RsaPkcs
            | Self::RsaX509
            | Self::RsaPkcsPss
            | Self::Ecdsa
            | Self::MlDsaKeyPairGen
            | Self::HashMlDsa
            | Self::HashMlDsaNamed(_)
            | Self::SlhDsaKeyPairGen
            | Self::HashSlhDsa
            | Self::HashSlhDsaNamed(_) => false,
        }
    }
}

/// ML-DSA parameter set — the `CK_ML_DSA_PARAMETER_SET_TYPE` values the
/// key's `CKA_PARAMETER_SET` attribute carries (PKCS#11 v3.2 §6.67.1).
/// The parameter set selects the security level and, in this layer, the
/// threshold scheme the shares sign under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MlDsaParameterSet {
    /// `CKP_ML_DSA_44` — ML-DSA-44 (FIPS 204).
    MlDsa44,
    /// `CKP_ML_DSA_65` — ML-DSA-65 (FIPS 204).
    MlDsa65,
    /// `CKP_ML_DSA_87` — ML-DSA-87 (FIPS 204).
    MlDsa87,
}

impl MlDsaParameterSet {
    /// Parse a `CK_ML_DSA_PARAMETER_SET_TYPE` value.
    #[must_use]
    pub fn from_ckp(value: u32) -> Option<Self> {
        match value {
            CKP_ML_DSA_44 => Some(Self::MlDsa44),
            CKP_ML_DSA_65 => Some(Self::MlDsa65),
            CKP_ML_DSA_87 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    /// The `CK_ML_DSA_PARAMETER_SET_TYPE` value.
    #[must_use]
    pub fn ckp(self) -> u32 {
        match self {
            Self::MlDsa44 => CKP_ML_DSA_44,
            Self::MlDsa65 => CKP_ML_DSA_65,
            Self::MlDsa87 => CKP_ML_DSA_87,
        }
    }

    /// FIPS 204 parameter-set name (`ML-DSA-44`, `ML-DSA-65`,
    /// `ML-DSA-87`).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => <MlDsa44 as SchemeSet>::NAME,
            Self::MlDsa65 => <MlDsa65 as SchemeSet>::NAME,
            Self::MlDsa87 => <MlDsa87 as SchemeSet>::NAME,
        }
    }

    /// Canonical signing scheme name — the registry name the
    /// parameter set's threshold shares sign under.
    #[must_use]
    pub fn sign_scheme(self) -> &'static str {
        match self {
            Self::MlDsa44 => <MlDsa44 as SchemeSet>::SIGN_SCHEME,
            Self::MlDsa65 => <MlDsa65 as SchemeSet>::SIGN_SCHEME,
            Self::MlDsa87 => <MlDsa87 as SchemeSet>::SIGN_SCHEME,
        }
    }
}

impl From<MlDsaParameterSet> for KeyScheme {
    fn from(set: MlDsaParameterSet) -> Self {
        match set {
            MlDsaParameterSet::MlDsa44 => Self::MlDsa44,
            MlDsaParameterSet::MlDsa65 => Self::MlDsa65,
            MlDsaParameterSet::MlDsa87 => Self::MlDsa87,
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
    /// Threshold ML-DSA-44 (FIPS 204; `CKP_ML_DSA_44`).
    MlDsa44,
    /// Threshold ML-DSA-65 (FIPS 204; `CKP_ML_DSA_65`).
    MlDsa65,
    /// Threshold ML-DSA-87 (FIPS 204; `CKP_ML_DSA_87`).
    MlDsa87,
    /// Threshold SLH-DSA (FIPS 205; `CKP_SLH_DSA_*` selects the set).
    /// Research-grade — see `confium-tc-slh-dsa`'s SECURITY.md.
    SlhDsa(SlhDsaSet),
}

impl KeyScheme {
    /// Classify a scheme name as stored in a key description.
    ///
    /// Accepts the CMP20 DKG, dealer and signing aliases (they share the
    /// share format), the Shoup-RSA scheme names, and the threshold
    /// ML-DSA signing and dealer scheme names.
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
            <MlDsa44 as SchemeSet>::SIGN_SCHEME | <MlDsa44 as SchemeSet>::DEALER_SCHEME => {
                Some(Self::MlDsa44)
            }
            <MlDsa65 as SchemeSet>::SIGN_SCHEME | <MlDsa65 as SchemeSet>::DEALER_SCHEME => {
                Some(Self::MlDsa65)
            }
            <MlDsa87 as SchemeSet>::SIGN_SCHEME | <MlDsa87 as SchemeSet>::DEALER_SCHEME => {
                Some(Self::MlDsa87)
            }
            other => SlhDsaSet::from_scheme_name(other).map(Self::SlhDsa),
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
            Self::MlDsa44 => <MlDsa44 as SchemeSet>::SIGN_SCHEME,
            Self::MlDsa65 => <MlDsa65 as SchemeSet>::SIGN_SCHEME,
            Self::MlDsa87 => <MlDsa87 as SchemeSet>::SIGN_SCHEME,
            Self::SlhDsa(set) => set.scheme_name(),
        }
    }

    /// The ML-DSA parameter set of the scheme (the `CKA_PARAMETER_SET`
    /// value the key carries), or `None` for non-ML-DSA schemes.
    #[must_use]
    pub fn ml_dsa_parameter_set(self) -> Option<MlDsaParameterSet> {
        match self {
            Self::MlDsa44 => Some(MlDsaParameterSet::MlDsa44),
            Self::MlDsa65 => Some(MlDsaParameterSet::MlDsa65),
            Self::MlDsa87 => Some(MlDsaParameterSet::MlDsa87),
            Self::Rsa2048
            | Self::Rsa3072
            | Self::Rsa4096
            | Self::EcdsaP256
            | Self::EcdsaP384
            | Self::SlhDsa(_) => None,
        }
    }

    /// Algorithm family of the scheme.
    #[must_use]
    pub fn family(self) -> KeyFamily {
        match self {
            Self::Rsa2048 | Self::Rsa3072 | Self::Rsa4096 => KeyFamily::Rsa,
            Self::EcdsaP256 | Self::EcdsaP384 => KeyFamily::Ecdsa,
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => KeyFamily::MlDsa,
            Self::SlhDsa(_) => KeyFamily::SlhDsa,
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
    /// raw `r||s`; ML-DSA — the standard FIPS 204 encoded signature
    /// (2420/3309/4627 bytes per parameter set).
    pub signature: Vec<u8>,
}

/// Errors from the PKCS#11 mechanism layer.
#[derive(Debug, thiserror::Error)]
pub enum MechanismError {
    /// Mechanism code is not known to this layer.
    #[error("unknown PKCS#11 mechanism code 0x{0:08X}")]
    UnknownMechanism(u32),
    /// Mechanism is standardized but not dispatchable to a threshold
    /// scheme (raw-integer RSA, parameterized PSS, raw ECDSA, ML-DSA
    /// key-pair generation, pre-hash ML-DSA).
    #[error("mechanism {kind:?} not supported: {reason}")]
    UnsupportedMechanism {
        /// The rejected mechanism.
        kind: MechanismKind,
        /// Why it cannot be dispatched.
        reason: &'static str,
    },
    /// KEM mechanism is standardized but not dispatchable (ML-KEM
    /// key-pair generation).
    #[error("mechanism {kind:?} not supported: {reason}")]
    UnsupportedKemMechanism {
        /// The rejected KEM mechanism.
        kind: KemMechanism,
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
    /// Ciphertext length does not match the ML-KEM parameter set.
    #[error("ML-KEM {set:?} decapsulation requires a {expected}-byte ciphertext, got {got} bytes")]
    CiphertextLengthMismatch {
        /// The ML-KEM parameter set whose ciphertext size was violated.
        set: MlKemParameterSet,
        /// Required ciphertext length.
        expected: usize,
        /// Supplied ciphertext length.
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
/// the PKCS#11 PSS default); CMP20 mechanisms and `CKM_ML_DSA` receive
/// the bytes passed through — for ML-DSA the raw message M, which FIPS
/// 204 signs directly (PKCS#11 v3.2 §6.67.5). The quorum coordinator
/// routes these bytes by the slot's signing scheme.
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
    // Mechanisms naming a hash pin the input length; ML-DSA signs a
    // variable-length message (`digest_len` is `None` there).
    if let Some(expected) = mechanism.digest_len() {
        if digest.len() != expected {
            return Err(MechanismError::DigestLengthMismatch {
                kind: mechanism,
                expected,
                got: digest.len(),
            });
        }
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
                    let mut salt = vec![0u8; mechanism.digest_len().unwrap_or(0)];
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
        KeyFamily::Ecdsa | KeyFamily::MlDsa | KeyFamily::SlhDsa => Ok(digest.to_vec()),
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
/// ML-DSA keys run the FIPS 204 rejection-retry signing driver of
/// `confium-tc-ml-dsa`; RSA/ECDSA keys run the framework's generic
/// in-process driver.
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
    let signature = match scheme {
        // The ML-DSA driver transparently re-runs the ceremony with
        // fresh masks when the FIPS 204 rejection checks reject an
        // aggregate; the generic driver would surface that as an error.
        KeyScheme::MlDsa44 => confium_tc_ml_dsa::inprocess::threshold_sign::<MlDsa44>(
            &key.shares,
            key.threshold,
            &wire,
        )
        .map_err(|e| MechanismError::Scheme(e.to_string()))?,
        KeyScheme::MlDsa65 => confium_tc_ml_dsa::inprocess::threshold_sign::<MlDsa65>(
            &key.shares,
            key.threshold,
            &wire,
        )
        .map_err(|e| MechanismError::Scheme(e.to_string()))?,
        KeyScheme::MlDsa87 => confium_tc_ml_dsa::inprocess::threshold_sign::<MlDsa87>(
            &key.shares,
            key.threshold,
            &wire,
        )
        .map_err(|e| MechanismError::Scheme(e.to_string()))?,
        _ => tc_driver::run_sign(scheme.sign_name(), &key.shares, key.threshold, &wire)
            .map_err(|e| MechanismError::Scheme(e.to_string()))?,
    };
    Ok(SignOutcome {
        mechanism,
        scheme: scheme.sign_name().to_string(),
        signature,
    })
}

/// The PKCS#11 v3.2 KEM mechanisms this layer knows (`C_EncapsulateKey`
/// / `C_DecapsulateKey` surface).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KemMechanism {
    /// `CKM_ML_KEM` — ML-KEM encapsulation and decapsulation, no
    /// mechanism parameters (PKCS#11 v3.2 §6.68.5; FIPS 203 Algorithms
    /// 20/21).
    MlKem,
    /// `CKM_ML_KEM_KEY_PAIR_GEN` — ML-KEM key pair generation; key
    /// generation is quorum-driven in this layer.
    MlKemKeyPairGen,
}

impl KemMechanism {
    /// Parse a PKCS#11 KEM mechanism code.
    ///
    /// Returns `None` for codes outside the layer's KEM table.
    #[must_use]
    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            CKM_ML_KEM => Some(Self::MlKem),
            CKM_ML_KEM_KEY_PAIR_GEN => Some(Self::MlKemKeyPairGen),
            _ => None,
        }
    }

    /// The PKCS#11 mechanism code.
    #[must_use]
    pub fn code(self) -> u32 {
        match self {
            Self::MlKem => CKM_ML_KEM,
            Self::MlKemKeyPairGen => CKM_ML_KEM_KEY_PAIR_GEN,
        }
    }

    /// Why the mechanism cannot dispatch a threshold decapsulation, or
    /// `None` when it is supported.
    #[must_use]
    pub fn unsupported_reason(self) -> Option<&'static str> {
        match self {
            Self::MlKem => None,
            Self::MlKemKeyPairGen => Some(
                "key-pair generation is quorum-driven in this dispatch layer (C_GenerateKeyPair \
                 takes no mechanism); provision ML-KEM keys via the quorum DKG ceremony",
            ),
        }
    }
}

/// ML-KEM parameter set — the `CK_ML_KEM_PARAMETER_SET_TYPE` values the
/// key's `CKA_PARAMETER_SET` attribute carries (PKCS#11 v3.2 §6.68.1).
/// The parameter set selects the ciphertext size and, in this layer, the
/// threshold decapsulation scheme the shares belong to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MlKemParameterSet {
    /// `CKP_ML_KEM_512` — ML-KEM-512 (FIPS 203).
    MlKem512,
    /// `CKP_ML_KEM_768` — ML-KEM-768 (FIPS 203).
    MlKem768,
    /// `CKP_ML_KEM_1024` — ML-KEM-1024 (FIPS 203).
    MlKem1024,
}

/// All ML-KEM parameter sets, smallest first.
pub const ML_KEM_PARAMETER_SETS: [MlKemParameterSet; 3] = [
    MlKemParameterSet::MlKem512,
    MlKemParameterSet::MlKem768,
    MlKemParameterSet::MlKem1024,
];

impl MlKemParameterSet {
    /// Parse a `CK_ML_KEM_PARAMETER_SET_TYPE` value.
    #[must_use]
    pub fn from_ckp(value: u32) -> Option<Self> {
        match value {
            CKP_ML_KEM_512 => Some(Self::MlKem512),
            CKP_ML_KEM_768 => Some(Self::MlKem768),
            CKP_ML_KEM_1024 => Some(Self::MlKem1024),
            _ => None,
        }
    }

    /// The `CK_ML_KEM_PARAMETER_SET_TYPE` value.
    #[must_use]
    pub fn ckp(self) -> u32 {
        match self {
            Self::MlKem512 => CKP_ML_KEM_512,
            Self::MlKem768 => CKP_ML_KEM_768,
            Self::MlKem1024 => CKP_ML_KEM_1024,
        }
    }

    /// Canonical decapsulation scheme name — the registry name the
    /// parameter set's threshold shares decapsulate under.
    #[must_use]
    pub fn scheme_name(self) -> &'static str {
        match self {
            Self::MlKem512 => confium_tc_ml_kem::ParameterSet::MlKem512.scheme_name(),
            Self::MlKem768 => confium_tc_ml_kem::ParameterSet::MlKem768.scheme_name(),
            Self::MlKem1024 => confium_tc_ml_kem::ParameterSet::MlKem1024.scheme_name(),
        }
    }

    /// Classify a scheme name as stored in a key description. Accepts
    /// the signing/decapsulation and dealer scheme names (they share the
    /// share format).
    #[must_use]
    pub fn from_scheme_name(name: &str) -> Option<Self> {
        confium_tc_ml_kem::ParameterSet::from_scheme_name(name).map(|set| match set {
            confium_tc_ml_kem::ParameterSet::MlKem512 => Self::MlKem512,
            confium_tc_ml_kem::ParameterSet::MlKem768 => Self::MlKem768,
            confium_tc_ml_kem::ParameterSet::MlKem1024 => Self::MlKem1024,
        })
    }

    /// FIPS 203 ciphertext size in bytes (`C_DecapsulateKey` input).
    #[must_use]
    pub fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem512 => confium_tc_ml_kem::ParameterSet::MlKem512.ciphertext_size(),
            Self::MlKem768 => confium_tc_ml_kem::ParameterSet::MlKem768.ciphertext_size(),
            Self::MlKem1024 => confium_tc_ml_kem::ParameterSet::MlKem1024.ciphertext_size(),
        }
    }
}

/// Map a KEM mechanism plus ciphertext onto the threshold decapsulation
/// request wire bytes — the session `message` field the scheme's
/// dispatcher receives.
///
/// `CKM_ML_KEM` has no mechanism parameters (PKCS#11 v3.2 §6.68.5); the
/// ciphertext is the FIPS 203 encapsulated ciphertext and is passed
/// through after a length check against the key's parameter set
/// (`ciphertext_len`). Encapsulation is single-holder by nature and is
/// not routed through the quorum: the encryptor encapsulates against the
/// standard encapsulation key directly.
///
/// # Errors
///
/// [`MechanismError::UnsupportedKemMechanism`] for mechanisms that
/// cannot dispatch a decapsulation, [`MechanismError::CiphertextLengthMismatch`]
/// when the ciphertext does not match the parameter set's FIPS 203
/// ciphertext size.
pub fn decapsulate_wire_request(
    mechanism: KemMechanism,
    set: MlKemParameterSet,
    ciphertext: &[u8],
) -> Result<Vec<u8>, MechanismError> {
    if let Some(reason) = mechanism.unsupported_reason() {
        return Err(MechanismError::UnsupportedKemMechanism {
            kind: mechanism,
            reason,
        });
    }
    let expected = set.ciphertext_len();
    if ciphertext.len() != expected {
        return Err(MechanismError::CiphertextLengthMismatch {
            set,
            expected,
            got: ciphertext.len(),
        });
    }
    Ok(ciphertext.to_vec())
}

/// A completed threshold decapsulation: the standard 32-byte FIPS 203
/// shared secret ready for a PKCS#11 `C_DecapsulateKey` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecapsulateOutcome {
    /// Canonical scheme name the shares decapsulated under.
    pub scheme: String,
    /// The 32-byte shared secret (FIPS 203 §7.2; `SHARED_SECRET_SIZE`).
    pub shared_secret: Vec<u8>,
}

/// Threshold-decapsulate `ciphertext` under `mechanism` with the key's
/// ML-KEM share set, running the ceremony in-process. The shared secret
/// matches what the standard `ml-kem` decapsulation of the same
/// ciphertext with the original key produces.
///
/// # Errors
///
/// [`MechanismError::UnknownScheme`] when the key description is not an
/// ML-KEM threshold scheme, [`MechanismError::UnsupportedKemMechanism`]
/// per [`decapsulate_wire_request`],
/// [`MechanismError::CiphertextLengthMismatch`] for a wrong-size
/// ciphertext, [`MechanismError::BadKey`] for an unusable share set, and
/// [`MechanismError::Scheme`] when the ceremony itself fails.
pub fn threshold_decapsulate(
    key: &ThresholdKey,
    mechanism: KemMechanism,
    ciphertext: &[u8],
) -> Result<DecapsulateOutcome, MechanismError> {
    let set = MlKemParameterSet::from_scheme_name(&key.scheme)
        .ok_or_else(|| MechanismError::UnknownScheme(key.scheme.clone()))?;
    // Unsupported-ness is a property of the mechanism alone, so it is
    // reported before any key validation.
    if let Some(reason) = mechanism.unsupported_reason() {
        return Err(MechanismError::UnsupportedKemMechanism {
            kind: mechanism,
            reason,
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
    decapsulate_wire_request(mechanism, set, ciphertext)?;
    let shared_secret =
        confium_tc_ml_kem::inprocess::threshold_decapsulate(&key.shares, key.threshold, ciphertext)
            .map_err(|e| MechanismError::Scheme(e.to_string()))?;
    Ok(DecapsulateOutcome {
        scheme: set.scheme_name().to_string(),
        shared_secret,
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
            (CKM_ML_DSA, MechanismKind::MlDsa),
            (CKM_ML_DSA_KEY_PAIR_GEN, MechanismKind::MlDsaKeyPairGen),
            (CKM_HASH_ML_DSA, MechanismKind::HashMlDsa),
        ];
        for (code, kind) in all {
            assert_eq!(MechanismKind::from_code(code), Some(kind));
            assert_eq!(kind.code(), code);
        }
        for hash in [
            MlDsaNamedHash::Sha224,
            MlDsaNamedHash::Sha256,
            MlDsaNamedHash::Sha384,
            MlDsaNamedHash::Sha512,
            MlDsaNamedHash::Sha3_224,
            MlDsaNamedHash::Sha3_256,
            MlDsaNamedHash::Sha3_384,
            MlDsaNamedHash::Sha3_512,
            MlDsaNamedHash::Shake128,
            MlDsaNamedHash::Shake256,
        ] {
            let kind = MechanismKind::HashMlDsaNamed(hash);
            assert_eq!(MechanismKind::from_code(hash.code()), Some(kind));
            assert_eq!(kind.code(), hash.code());
        }
        let kems = [
            (CKM_ML_KEM, KemMechanism::MlKem),
            (CKM_ML_KEM_KEY_PAIR_GEN, KemMechanism::MlKemKeyPairGen),
        ];
        for (code, kind) in kems {
            assert_eq!(KemMechanism::from_code(code), Some(kind));
            assert_eq!(kind.code(), code);
        }
    }

    /// PKCS#11 v3.2 ML-DSA signature code is in the table (it was a
    /// placeholder when this layer shipped v3.0 mechanisms only);
    /// codes outside the table stay unknown.
    #[test]
    fn ml_dsa_code_is_known_unknown_codes_are_not() {
        assert_eq!(
            MechanismKind::from_code(CKM_ML_DSA),
            Some(MechanismKind::MlDsa)
        );
        assert_eq!(MechanismKind::from_code(0x0000_0051), None);
        assert_eq!(MechanismKind::from_code(0x0000_0052), None);
        assert_eq!(MechanismKind::from_code(0x0000_0055), None);
    }

    /// The v3.2 ML-DSA parameter sets map onto the threshold schemes in
    /// both directions (`CK_ML_DSA_PARAMETER_SET_TYPE` ↔ scheme name).
    #[test]
    fn ml_dsa_parameter_sets_map_to_schemes() {
        let cases = [
            (CKP_ML_DSA_44, MlDsaParameterSet::MlDsa44, "ML-DSA-44"),
            (CKP_ML_DSA_65, MlDsaParameterSet::MlDsa65, "ML-DSA-65"),
            (CKP_ML_DSA_87, MlDsaParameterSet::MlDsa87, "ML-DSA-87"),
        ];
        for (ckp, set, name) in cases {
            assert_eq!(MlDsaParameterSet::from_ckp(ckp), Some(set));
            assert_eq!(set.ckp(), ckp);
            assert_eq!(set.name(), name);
            assert_eq!(
                KeyScheme::from_name(set.sign_scheme()),
                Some(KeyScheme::from(set))
            );
            assert_eq!(set.sign_scheme(), KeyScheme::from(set).sign_name());
            assert_eq!(
                KeyScheme::from(set).ml_dsa_parameter_set(),
                Some(set),
                "scheme must carry its parameter set"
            );
            // The dealer scheme names classify to the same scheme
            // (shared share format).
            let dealer = format!("{}-DEALER", set.sign_scheme());
            assert_eq!(KeyScheme::from_name(&dealer), Some(KeyScheme::from(set)));
        }
        assert_eq!(MlDsaParameterSet::from_ckp(0), None);
        assert_eq!(MlDsaParameterSet::from_ckp(4), None);
    }

    /// The v3.2 ML-KEM parameter sets map onto the threshold schemes in
    /// both directions, with the FIPS 203 ciphertext sizes.
    #[test]
    fn ml_kem_parameter_sets_map_to_schemes() {
        let cases = [
            (CKP_ML_KEM_512, MlKemParameterSet::MlKem512, 768),
            (CKP_ML_KEM_768, MlKemParameterSet::MlKem768, 1088),
            (CKP_ML_KEM_1024, MlKemParameterSet::MlKem1024, 1568),
        ];
        for (ckp, set, ct_len) in cases {
            assert_eq!(MlKemParameterSet::from_ckp(ckp), Some(set));
            assert_eq!(set.ckp(), ckp);
            assert_eq!(set.ciphertext_len(), ct_len);
            assert_eq!(
                MlKemParameterSet::from_scheme_name(set.scheme_name()),
                Some(set)
            );
        }
        // The dealer scheme names classify to the same set (shared
        // share format).
        for set in ML_KEM_PARAMETER_SETS {
            let dealer = format!("{}-DEALER", set.scheme_name());
            assert_eq!(
                MlKemParameterSet::from_scheme_name(&dealer),
                Some(set),
                "dealer alias {dealer}"
            );
        }
        assert_eq!(MlKemParameterSet::from_ckp(0), None);
        assert_eq!(MlKemParameterSet::from_ckp(4), None);
        assert_eq!(
            MlKemParameterSet::from_scheme_name("Threshold-ML-DSA-65"),
            None
        );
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

    /// `CKM_ML_DSA` wire bytes are the raw message passed through:
    /// FIPS 204 signs the message itself (PKCS#11 v3.2 §6.67.5), so any
    /// message length is accepted — including the empty message.
    #[test]
    fn wire_request_ml_dsa_passes_message_through() {
        for len in [0usize, 1, 32, 4627, 10_000] {
            let message = vec![0x5Au8; len];
            let wire = wire_request(MechanismKind::MlDsa, &message).expect("wire");
            assert_eq!(wire, message, "message length {len}");
        }
    }

    /// The standardized-but-unmapped v3.2 mechanisms (key-pair
    /// generation, pre-hash ML-DSA) are rejected with a reason.
    #[test]
    fn wire_request_rejects_v32_unsupported_mechanisms() {
        let kinds = [
            MechanismKind::MlDsaKeyPairGen,
            MechanismKind::HashMlDsa,
            MechanismKind::HashMlDsaNamed(MlDsaNamedHash::Sha256),
            MechanismKind::HashMlDsaNamed(MlDsaNamedHash::Shake256),
        ];
        for kind in kinds {
            let err = wire_request(kind, &[0u8; 64]).expect_err("unsupported");
            match err {
                MechanismError::UnsupportedMechanism { kind: got, reason } => {
                    assert_eq!(got, kind);
                    assert!(!reason.is_empty());
                }
                other => panic!("expected UnsupportedMechanism for {kind:?}, got {other:?}"),
            }
        }
    }

    /// `CKM_ML_KEM` wire bytes are the FIPS 203 ciphertext passed
    /// through at the parameter set's size; wrong sizes and the
    /// key-pair-generation mechanism are rejected.
    #[test]
    fn decapsulate_wire_request_validates_ciphertext() {
        for set in ML_KEM_PARAMETER_SETS {
            let ciphertext = vec![0xCu8; set.ciphertext_len()];
            let wire =
                decapsulate_wire_request(KemMechanism::MlKem, set, &ciphertext).expect("wire");
            assert_eq!(wire, ciphertext);

            let err = decapsulate_wire_request(KemMechanism::MlKem, set, &[0u8; 32])
                .expect_err("length mismatch");
            match err {
                MechanismError::CiphertextLengthMismatch {
                    set: got_set,
                    expected,
                    got,
                } => {
                    assert_eq!(got_set, set);
                    assert_eq!(expected, set.ciphertext_len());
                    assert_eq!(got, 32);
                }
                other => panic!("expected CiphertextLengthMismatch, got {other:?}"),
            }
        }
        let err = decapsulate_wire_request(
            KemMechanism::MlKemKeyPairGen,
            MlKemParameterSet::MlKem768,
            &[0u8; 1088],
        )
        .expect_err("unsupported");
        match err {
            MechanismError::UnsupportedKemMechanism { kind, reason } => {
                assert_eq!(kind, KemMechanism::MlKemKeyPairGen);
                assert!(!reason.is_empty());
            }
            other => panic!("expected UnsupportedKemMechanism, got {other:?}"),
        }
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
    #[test]
    fn slh_dsa_mechanism_codes_round_trip() {
        for kind in [
            MechanismKind::SlhDsa,
            MechanismKind::SlhDsaKeyPairGen,
            MechanismKind::HashSlhDsa,
            MechanismKind::HashSlhDsaNamed(SlhDsaNamedHash::Sha3_256),
            MechanismKind::HashSlhDsaNamed(SlhDsaNamedHash::Shake256),
        ] {
            assert_eq!(
                MechanismKind::from_code(kind.code()),
                Some(kind),
                "{kind:?} round trip"
            );
        }
    }

    #[test]
    fn slh_dsa_family_and_compatibility() {
        assert_eq!(MechanismKind::SlhDsa.family(), KeyFamily::SlhDsa);
        assert_eq!(MechanismKind::SlhDsa.unsupported_reason(), None);
        assert!(MechanismKind::SlhDsa.is_compatible_with(KeyScheme::SlhDsa(SlhDsaSet::Sha2_128s)));
        assert!(!MechanismKind::SlhDsa.is_compatible_with(KeyScheme::MlDsa87));
        assert!(!MechanismKind::SlhDsa.is_compatible_with(KeyScheme::Rsa2048));

        assert_eq!(
            MechanismKind::SlhDsaKeyPairGen.unsupported_reason(),
            Some(
                "key-pair generation is quorum-driven in this dispatch layer (C_GenerateKeyPair takes no mechanism); provision SLH-DSA keys via the quorum dealer ceremony"
            )
        );
        assert!(MechanismKind::HashSlhDsa.unsupported_reason().is_some());
        assert!(
            MechanismKind::HashSlhDsaNamed(SlhDsaNamedHash::Sha256)
                .unsupported_reason()
                .is_some()
        );
    }

    #[test]
    fn slh_dsa_key_scheme_names_round_trip() {
        for set in SlhDsaSet::ALL {
            let scheme = KeyScheme::SlhDsa(set);
            assert_eq!(KeyScheme::from_name(set.scheme_name()), Some(scheme));
            assert_eq!(
                KeyScheme::from_name(set.dealer_scheme_name()),
                Some(scheme),
                "dealer alias recognized for {}",
                set.scheme_name()
            );
            assert_eq!(scheme.family(), KeyFamily::SlhDsa);
            assert_eq!(scheme.sign_name(), set.scheme_name());
        }
        assert_eq!(
            KeyScheme::from_name("Threshold-SLH-DSA-SHA2-128s"),
            Some(KeyScheme::SlhDsa(SlhDsaSet::Sha2_128s))
        );
        assert!(KeyScheme::from_name("Threshold-SLH-DSA-NOPE-9z").is_none());
    }

    #[test]
    fn slh_dsa_wire_request_passes_message_through() {
        let message = b"FIPS 205 signs the message itself";
        let wire = wire_request(MechanismKind::SlhDsa, message).expect("wire");
        assert_eq!(wire, message);
    }
}
