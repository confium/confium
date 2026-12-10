//! FAEST — AES-based VC signatures, NIST Round 3 on-ramp.
//!
//! Backed by the maintained pure-Rust [`faest`] crate (0.3) written by
//! members of the FAEST team (ait-crypto/faest-rs, Apache-2.0 OR MIT)
//! — no vendored C and no `unsafe` anywhere in this path. Algorithm
//! identifiers follow the NIST submission naming.
//!
//! No CSOR OID is assigned for FAEST (see crate docs).

//! Verifies FAEST signatures by decoding the key and signature bytes
//! through the crate's typed encodings; a wrong-length artifact
//! simply fails to decode and surfaces as
//! [`Error::VerificationFailed`] (FAEST signatures have fixed
//! per-parameter-set lengths enforced by the decoder).

use crate::Error;
use faest::signature::Verifier;

/// FAEST-128s — NIST security category 1.
pub const FAEST_128S: &str = "FAEST-128s";
/// FAEST-128f — NIST security category 1.
pub const FAEST_128F: &str = "FAEST-128f";
/// FAEST-192s — NIST security category 3.
pub const FAEST_192S: &str = "FAEST-192s";
/// FAEST-192f — NIST security category 3.
pub const FAEST_192F: &str = "FAEST-192f";
/// FAEST-256s — NIST security category 5.
pub const FAEST_256S: &str = "FAEST-256s";
/// FAEST-256f — NIST security category 5.
pub const FAEST_256F: &str = "FAEST-256f";
/// FAEST-EM-128s — NIST security category 1.
pub const FAEST_EM_128S: &str = "FAEST-EM-128s";
/// FAEST-EM-128f — NIST security category 1.
pub const FAEST_EM_128F: &str = "FAEST-EM-128f";
/// FAEST-EM-192s — NIST security category 3.
pub const FAEST_EM_192S: &str = "FAEST-EM-192s";
/// FAEST-EM-192f — NIST security category 3.
pub const FAEST_EM_192F: &str = "FAEST-EM-192f";
/// FAEST-EM-256s — NIST security category 5.
pub const FAEST_EM_256S: &str = "FAEST-EM-256s";
/// FAEST-EM-256f — NIST security category 5.
pub const FAEST_EM_256F: &str = "FAEST-EM-256f";

/// All FAEST parameter sets covered by this crate.
pub const ALGORITHMS: &[&str] = &[
    FAEST_128S,
    FAEST_128F,
    FAEST_192S,
    FAEST_192F,
    FAEST_256S,
    FAEST_256F,
    FAEST_EM_128S,
    FAEST_EM_128F,
    FAEST_EM_192S,
    FAEST_EM_192F,
    FAEST_EM_256S,
    FAEST_EM_256F,
];

/// Verifies a FAEST signature over `msg` under the encoded public key
/// `pk`, dispatching on the `FAEST[-EM]-nnn{s,f}` algorithm identifier.
pub fn verify(algorithm: &str, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    macro_rules! run {
        ($vk:ty, $sig_ty:ty) => {{
            let vk = <$vk>::try_from(pk).map_err(|_| Error::VerificationFailed {
                algorithm: algorithm_name(algorithm),
            })?;
            let signature = <$sig_ty>::try_from(sig).map_err(|_| Error::VerificationFailed {
                algorithm: algorithm_name(algorithm),
            })?;
            vk.verify(msg, &signature)
        }};
    }

    let outcome = match algorithm {
        FAEST_128S => run!(faest::FAEST128sVerificationKey, faest::FAEST128sSignature),
        FAEST_128F => run!(faest::FAEST128fVerificationKey, faest::FAEST128fSignature),
        FAEST_192S => run!(faest::FAEST192sVerificationKey, faest::FAEST192sSignature),
        FAEST_192F => run!(faest::FAEST192fVerificationKey, faest::FAEST192fSignature),
        FAEST_256S => run!(faest::FAEST256sVerificationKey, faest::FAEST256sSignature),
        FAEST_256F => run!(faest::FAEST256fVerificationKey, faest::FAEST256fSignature),
        FAEST_EM_128S => run!(
            faest::FAESTEM128sVerificationKey,
            faest::FAESTEM128sSignature
        ),
        FAEST_EM_128F => run!(
            faest::FAESTEM128fVerificationKey,
            faest::FAESTEM128fSignature
        ),
        FAEST_EM_192S => run!(
            faest::FAESTEM192sVerificationKey,
            faest::FAESTEM192sSignature
        ),
        FAEST_EM_192F => run!(
            faest::FAESTEM192fVerificationKey,
            faest::FAESTEM192fSignature
        ),
        FAEST_EM_256S => run!(
            faest::FAESTEM256sVerificationKey,
            faest::FAESTEM256sSignature
        ),
        FAEST_EM_256F => run!(
            faest::FAESTEM256fVerificationKey,
            faest::FAESTEM256fSignature
        ),
        _ => return Err(Error::UnknownAlgorithm(algorithm.to_owned())),
    };
    outcome.map_err(|_| Error::VerificationFailed {
        algorithm: algorithm_name(algorithm),
    })
}

/// Maps a known identifier to its `'static` name.
fn algorithm_name(algorithm: &str) -> &'static str {
    ALGORITHMS
        .iter()
        .find(|a| **a == algorithm)
        .copied()
        .unwrap_or("FAEST")
}
