//! SDitH — syndrome-decoding-in-the-head signature, NIST Round 3
//! on-ramp candidate.
//!
//! Backed by the vendored official reference C implementation
//! (`sdith-sys`, reference-only build). Algorithm identifiers are the
//! official `CRYPTO_ALGNAME` names (e.g. `SDiTH-CAT1-SHORT`), not ASN.1
//! OIDs (no CSOR OID is assigned for SDitH).

use crate::Error;

/// SDiTH-CAT1-SHORT — NIST category 1, compact signature.
pub const CAT1_SHORT: &str = "SDiTH-CAT1-SHORT";
/// SDiTH-CAT1-SHORT-CIPHERPOW — NIST category 1, compact, proof-of-work.
pub const CAT1_SHORT_CIPHERPOW: &str = "SDiTH-CAT1-SHORT-CIPHERPOW";
/// SDiTH-CAT1-FAST — NIST category 1, fast verification.
pub const CAT1_FAST: &str = "SDiTH-CAT1-FAST";
/// SDiTH-CAT1-FAST-CIPHERPOW — NIST category 1, fast, proof-of-work.
pub const CAT1_FAST_CIPHERPOW: &str = "SDiTH-CAT1-FAST-CIPHERPOW";
/// SDiTH-CAT3-SHORT — NIST category 3, compact signature.
pub const CAT3_SHORT: &str = "SDiTH-CAT3-SHORT";
/// SDiTH-CAT3-SHORT-CIPHERPOW — NIST category 3, compact, proof-of-work.
pub const CAT3_SHORT_CIPHERPOW: &str = "SDiTH-CAT3-SHORT-CIPHERPOW";
/// SDiTH-CAT3-FAST — NIST category 3, fast verification.
pub const CAT3_FAST: &str = "SDiTH-CAT3-FAST";
/// SDiTH-CAT3-FAST-CIPHERPOW — NIST category 3, fast, proof-of-work.
pub const CAT3_FAST_CIPHERPOW: &str = "SDiTH-CAT3-FAST-CIPHERPOW";
/// SDiTH-CAT5-SHORT — NIST category 5, compact signature.
pub const CAT5_SHORT: &str = "SDiTH-CAT5-SHORT";
/// SDiTH-CAT5-SHORT-CIPHERPOW — NIST category 5, compact, proof-of-work.
pub const CAT5_SHORT_CIPHERPOW: &str = "SDiTH-CAT5-SHORT-CIPHERPOW";
/// SDiTH-CAT5-FAST — NIST category 5, fast verification.
pub const CAT5_FAST: &str = "SDiTH-CAT5-FAST";
/// SDiTH-CAT5-FAST-CIPHERPOW — NIST category 5, fast, proof-of-work.
pub const CAT5_FAST_CIPHERPOW: &str = "SDiTH-CAT5-FAST-CIPHERPOW";

/// All SDitH parameter sets covered by this crate.
pub const ALGORITHMS: &[&str] = &[
    CAT1_SHORT,
    CAT1_SHORT_CIPHERPOW,
    CAT1_FAST,
    CAT1_FAST_CIPHERPOW,
    CAT3_SHORT,
    CAT3_SHORT_CIPHERPOW,
    CAT3_FAST,
    CAT3_FAST_CIPHERPOW,
    CAT5_SHORT,
    CAT5_SHORT_CIPHERPOW,
    CAT5_FAST,
    CAT5_FAST_CIPHERPOW,
];

fn set_for(algorithm: &str) -> Option<sdith_sys::Set> {
    Some(match algorithm {
        CAT1_SHORT => sdith_sys::Set::Cat1Short,
        CAT1_SHORT_CIPHERPOW => sdith_sys::Set::Cat1ShortCipherpow,
        CAT1_FAST => sdith_sys::Set::Cat1Fast,
        CAT1_FAST_CIPHERPOW => sdith_sys::Set::Cat1FastCipherpow,
        CAT3_SHORT => sdith_sys::Set::Cat3Short,
        CAT3_SHORT_CIPHERPOW => sdith_sys::Set::Cat3ShortCipherpow,
        CAT3_FAST => sdith_sys::Set::Cat3Fast,
        CAT3_FAST_CIPHERPOW => sdith_sys::Set::Cat3FastCipherpow,
        CAT5_SHORT => sdith_sys::Set::Cat5Short,
        CAT5_SHORT_CIPHERPOW => sdith_sys::Set::Cat5ShortCipherpow,
        CAT5_FAST => sdith_sys::Set::Cat5Fast,
        CAT5_FAST_CIPHERPOW => sdith_sys::Set::Cat5FastCipherpow,
        _ => return None,
    })
}

/// Verifies an SDitH signature over `msg` under the encoded public key
/// `pk`, dispatching on the official algorithm identifier.
pub fn verify(algorithm: &str, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    let Some(set) = set_for(algorithm) else {
        return Err(Error::UnknownAlgorithm(algorithm.to_owned()));
    };
    let name = set.algorithm();
    let pk_len = set.public_key_length();
    if pk.len() != pk_len {
        return Err(Error::LengthMismatch {
            algorithm: name,
            expected: pk_len,
            got: pk.len(),
        });
    }
    let sig_len = set.signature_length();
    if sig.len() != sig_len {
        return Err(Error::LengthMismatch {
            algorithm: name,
            expected: sig_len,
            got: sig.len(),
        });
    }
    sdith_sys::verify(set, pk, msg, sig).map_err(|_| Error::VerificationFailed { algorithm: name })
}
