//! UOV — NIST Round 3 on-ramp candidate.
//!
//! Backed by the pure-Rust [`quadric-uov`](https://crates.io/crates/quadric-uov)
//! crate (0.3, uov-Ip / uov-Is / uov-III / uov-V, byte compatible with the
//! reference implementation). Algorithm identifiers are the parameter-set
//! names (`Params::name()`, e.g. `uov-Ip`).
//!
//! Both reference public-key formats are accepted: the classic
//! `P1 ‖ P2 ‖ P3` encoding and the compressed `pk_seed ‖ P3` encoding of
//! the pkc and pkc-skc formats. The parameter set fixes both lengths, so
//! the encoding is identified from the key length alone.
//!
//! No CSOR OID is assigned for UOV (see crate docs).

use crate::Error;
use quadric_uov::{CompressedPublicKey, Params, PublicKey, Signature};

/// All UOV algorithm identifiers covered by this crate (the four
/// parameter-set names, from [`Params::ALL`]).
#[must_use]
pub fn algorithms() -> Vec<&'static str> {
    Params::ALL.iter().map(Params::name).collect()
}

fn find_params(algorithm: &str) -> Option<&'static Params> {
    Params::ALL.iter().find(|p| p.name() == algorithm)
}

/// Verifies a UOV signature over `msg` under the encoded public key `pk`,
/// dispatching on the UOV parameter-set name.
///
/// `pk` may be either the classic `P1 ‖ P2 ‖ P3` public key or the
/// compressed `pk_seed ‖ P3` public key. Wrong-length artifacts fail to
/// decode and surface as [`Error::VerificationFailed`].
pub fn verify(algorithm: &str, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    let Some(params) = find_params(algorithm) else {
        return Err(Error::UnknownAlgorithm(algorithm.to_owned()));
    };
    let name = params.name();
    let failed = || Error::VerificationFailed { algorithm: name };

    let signature = Signature::from_bytes(params, sig).map_err(|_| failed())?;
    let ok = if pk.len() == params.expanded_pk_bytes() {
        let public = PublicKey::from_bytes(params, pk).map_err(|_| failed())?;
        public.verify(msg, &signature)
    } else if pk.len() == params.compressed_pk_bytes() {
        let public = CompressedPublicKey::from_bytes(params, pk).map_err(|_| failed())?;
        public.verify(msg, &signature)
    } else {
        return Err(failed());
    };
    if ok { Ok(()) } else { Err(failed()) }
}
