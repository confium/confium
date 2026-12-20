//! QR-UOV — NIST Round 3 on-ramp candidate.
//!
//! Backed by the pure-Rust [`quadric-qruov`](https://crates.io/crates/quadric-qruov)
//! crate (0.2, the 30 instances of specification v3.0, byte compatible
//! with the reference implementation). Algorithm identifiers are the
//! instance labels (`Params::name()`, e.g. `qruov1q127l3v156m54aes`).
//!
//! No CSOR OID is assigned for QR-UOV (see crate docs).

use crate::Error;
use quadric_qruov::{Params, PublicKey, Signature};

/// All QR-UOV algorithm identifiers covered by this crate (the 30
/// instance labels, from [`Params::ALL`]).
#[must_use]
pub fn algorithms() -> Vec<&'static str> {
    Params::ALL.iter().map(Params::name).collect()
}

fn find_params(algorithm: &str) -> Option<&'static Params> {
    Params::ALL.iter().find(|p| p.name() == algorithm)
}

/// Verifies a QR-UOV signature over `msg` under the encoded public key
/// `pk`, dispatching on the QR-UOV instance label.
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
