//! The PRG and KDF instances of the concrete draft:
//! draft-irtf-cfrg-concrete-hybrid-kems §Concrete PRG instances
//! (SHAKE256) and §Concrete KDF instances (SHA-3).
//!
//! - [`prg`] expands the hybrid decapsulation seed into the two
//!   component seeds: `SHAKE256(seed)`, output length
//!   `KEM_PQ.Nseed + Group_T.Nseed`.
//! - [`kdf`] is the combiner's KDF: `SHA3-256`, output length
//!   `KEM_H.Nss = 32`.

use sha3::{Digest, Sha3_256};

/// SHAKE256 PRG (FIPS 202): fill `output` from `seed` via SHAKE256.
///
/// The concrete draft uses `Nout == KEM_PQ.Nseed + Group_T.Nseed`.
pub(crate) fn prg_shake256(seed: &[u8], output: &mut [u8]) {
    use shake::digest::{ExtendableOutput as _, Update as _, XofReader as _};
    let mut sponge = shake::Shake256::default();
    sponge.update(seed);
    sponge.finalize_xof().read(output);
}

/// SHA3-256 KDF (FIPS 202): the concrete draft's combiner KDF, 32-byte
/// output.
pub(crate) fn kdf_sha3_256(input: &[u8]) -> [u8; 32] {
    Sha3_256::digest(input).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prg_is_deterministic_and_length_filling() {
        let mut a = [0u8; 96];
        prg_shake256(b"seed", &mut a);
        let mut b = [0u8; 96];
        prg_shake256(b"seed", &mut b);
        assert_eq!(a, b);
        // A different seed produces a different stream.
        let mut c = [0u8; 96];
        prg_shake256(b"seed2", &mut c);
        assert_ne!(a, c);
    }

    #[test]
    fn kdf_matches_sha3_256_of_the_input() {
        // NIST SHA3-256("abc") = 3a985da74fe225b2 045c172d6bd1c541 ...
        let out = kdf_sha3_256(b"abc");
        assert_eq!(
            hex::encode(out),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
        );
    }
}
