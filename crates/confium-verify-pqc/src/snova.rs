//! SNOVA — NIST Round 3 on-ramp candidate.
//!
//! Backed by the pure-Rust [`snova`](https://crates.io/crates/snova) crate
//! (0.1, SNOVA v3.1, byte-for-byte compatible with the reference
//! implementation under its SHAKE hash backend). Algorithm identifiers are
//! the official KAT names: the nine parameter sets `SNOVA_I_K` … `SNOVA_V_S`
//! and their `_AES` public-seed-expansion counterparts.
//!
//! No CSOR OID is assigned for SNOVA (see crate docs).

use crate::Error;
use snova::param::{
    L1B, L1BAes, L1K, L1KAes, L1S, L1SAes, L3B, L3BAes, L3K, L3KAes, L3S, L3SAes, L5B, L5BAes, L5K,
    L5KAes, L5S, L5SAes, Param,
};

/// All SNOVA algorithm identifiers covered by this crate (the nine
/// parameter sets, in the SHAKE and AES public-seed-expansion forms).
pub const ALGORITHMS: &[&str] = &[
    "SNOVA_I_K",
    "SNOVA_I_B",
    "SNOVA_I_S",
    "SNOVA_III_K",
    "SNOVA_III_B",
    "SNOVA_III_S",
    "SNOVA_V_K",
    "SNOVA_V_B",
    "SNOVA_V_S",
    "SNOVA_I_K_AES",
    "SNOVA_I_B_AES",
    "SNOVA_I_S_AES",
    "SNOVA_III_K_AES",
    "SNOVA_III_B_AES",
    "SNOVA_III_S_AES",
    "SNOVA_V_K_AES",
    "SNOVA_V_B_AES",
    "SNOVA_V_S_AES",
];

fn verify_with<P: Param>(
    msg: &[u8],
    pk: &[u8],
    sig: &[u8],
    name: &'static str,
) -> Result<(), Error> {
    let failed = || Error::VerificationFailed { algorithm: name };
    let verifier = snova::shake::Verifier::<P>::new(pk).map_err(|_| failed())?;
    if verifier.verify(msg, sig) {
        Ok(())
    } else {
        Err(failed())
    }
}

macro_rules! dispatch {
    ($algorithm:ident, $pk:ident, $msg:ident, $sig:ident; $( $name:literal => $param:ty ),* $(,)?) => {
        match $algorithm {
            $(
                $name => verify_with::<$param>($msg, $pk, $sig, $name),
            )*
            _ => Err(Error::UnknownAlgorithm($algorithm.to_owned())),
        }
    };
}

/// Verifies a SNOVA signature over `msg` under the encoded public key `pk`,
/// dispatching on the SNOVA algorithm identifier.
///
/// Wrong-length artifacts fail to decode and surface as
/// [`Error::VerificationFailed`].
pub fn verify(algorithm: &str, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    dispatch! {
        algorithm, pk, msg, sig;
        "SNOVA_I_K" => L1K,
        "SNOVA_I_B" => L1B,
        "SNOVA_I_S" => L1S,
        "SNOVA_III_K" => L3K,
        "SNOVA_III_B" => L3B,
        "SNOVA_III_S" => L3S,
        "SNOVA_V_K" => L5K,
        "SNOVA_V_B" => L5B,
        "SNOVA_V_S" => L5S,
        "SNOVA_I_K_AES" => L1KAes,
        "SNOVA_I_B_AES" => L1BAes,
        "SNOVA_I_S_AES" => L1SAes,
        "SNOVA_III_K_AES" => L3KAes,
        "SNOVA_III_B_AES" => L3BAes,
        "SNOVA_III_S_AES" => L3SAes,
        "SNOVA_V_K_AES" => L5KAes,
        "SNOVA_V_B_AES" => L5BAes,
        "SNOVA_V_S_AES" => L5SAes,
    }
}
