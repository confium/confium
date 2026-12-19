//! HAWK — lattice-based signature, NIST Round 3 on-ramp candidate.
//!
//! Backed by the pure-Rust [`hawk512`](https://crates.io/crates/hawk512)
//! crate (0.1, a KAT-validated port of the official HAWK reference).
//! Only the HAWK-512 parameter set is covered; the other HAWK parameter
//! sets have no maintained Rust implementation.
//!
//! No CSOR OID is assigned for HAWK (see crate docs).

use crate::Error;
use hawk512::{PublicKey, Signature};

/// HAWK-512 — NIST security category 1.
pub const HAWK_512: &str = "HAWK-512";

/// All HAWK parameter sets covered by this crate.
pub const ALGORITHMS: &[&str] = &[HAWK_512];

/// Verifies a HAWK-512 signature over `msg` under the encoded public
/// key `pk`.
///
/// Wrong-length artifacts fail to decode and surface as
/// [`Error::VerificationFailed`].
pub fn verify(algorithm: &str, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    match algorithm {
        HAWK_512 => verify_hawk512(algorithm, pk, msg, sig),
        _ => Err(Error::UnknownAlgorithm(algorithm.to_owned())),
    }
}

fn verify_hawk512(algorithm: &str, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    let failed = || Error::VerificationFailed {
        algorithm: algorithm_name(algorithm),
    };
    let pk = PublicKey::try_from(pk).map_err(|_| failed())?;
    let sig = Signature::try_from(sig).map_err(|_| failed())?;
    hawk512::verify(msg, &sig, &pk).map_err(|_| failed())
}

/// Maps a known identifier to its `'static` name.
fn algorithm_name(algorithm: &str) -> &'static str {
    ALGORITHMS
        .iter()
        .find(|a| **a == algorithm)
        .copied()
        .unwrap_or("HAWK")
}
