//! MQOM (MQ on my Mind) — NIST Round 3 on-ramp candidate.
//!
//! Backed by the pure-Rust [`quadric-mqom`](https://crates.io/crates/quadric-mqom)
//! crate (0.2, the 18 instances of specification v3.0, byte compatible
//! with the reference implementation). Algorithm identifiers are the
//! instance labels (`Params::name()`, e.g. `MQOM3-L1-gf16-fast-ct`).
//!
//! No CSOR OID is assigned for MQOM (see crate docs).

use crate::Error;
use quadric_mqom::{Params, PublicKey, Signature};

/// All MQOM algorithm identifiers covered by this crate (the 18
/// instance labels, from [`Params::ALL`]).
#[must_use]
pub fn algorithms() -> Vec<&'static str> {
    Params::ALL.iter().map(|p| p.name()).collect()
}

fn find_params(algorithm: &str) -> Option<&'static Params> {
    Params::ALL.iter().find(|p| p.name() == algorithm)
}

/// Verifies an MQOM signature over `msg` under the encoded public key
/// `pk`, dispatching on the MQOM instance label.
///
/// Wrong-length artifacts fail to decode and surface as
/// [`Error::VerificationFailed`].
pub fn verify(algorithm: &str, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    let Some(params) = find_params(algorithm) else {
        return Err(Error::UnknownAlgorithm(algorithm.to_owned()));
    };
    let name = params.name();
    let failed = || Error::VerificationFailed { algorithm: name };

    let public = PublicKey::from_bytes(params, pk).map_err(|_| failed())?;
    let signature = Signature::from_bytes(params, sig).map_err(|_| failed())?;
    if public.verify(msg, &signature) {
        Ok(())
    } else {
        Err(failed())
    }
}
