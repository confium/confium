//! Proactive share refresh for FROST-ed25519 (Herzberg et al. 1995).
//!
//! Each party generates a random polynomial `g_i(x)` of degree `T-1`
//! with `g_i(0) = 0`, distributes evaluations `g_i(j)` to party `j`,
//! and each party adds the received contributions to its share scalar.
//! Since `sum_i g_i(0) = 0`, the joint secret and public key are
//! unchanged while previously compromised shares become useless.
//!
//! The share blob is the DKG output encoding
//! (`[pk_len u32 BE][pk 32][share_len u32 BE][share 32]`, see
//! [`crate::dkg::parse_output`]).

use curve25519_dalek::rand_core::UnwrapErr;
use curve25519_dalek::scalar::Scalar;

use crate::dkg::{encode_dkg_output, parse_output};
use crate::error::Result;
use crate::group;

/// One party's refresh contribution:
/// `(source_party_index, target_party_index, refresh_scalar_bytes)`.
#[derive(Debug, Clone)]
pub struct RefreshContribution {
    /// Source party index (1-based).
    pub from_party: u32,
    /// Destination party index (1-based).
    pub to_party: u32,
    /// `g_i(j)` — the source party's refresh polynomial evaluated at the
    /// destination party's index (little-endian scalar bytes).
    pub bytes: [u8; 32],
}

/// Generate refresh contributions for all `N x N` party pairs.
///
/// Each party `i` samples a random polynomial `g_i(x)` of degree
/// `T-1` with `g_i(0) = 0` and evaluates it at every party index
/// `1..=N`.
pub fn generate_refresh_contributions(
    threshold: u32,
    party_count: u32,
) -> Vec<RefreshContribution> {
    let t = threshold as usize;
    let n = party_count as usize;
    let mut out = Vec::with_capacity(n * n);

    for i in 1..=n {
        let mut coeffs = Vec::with_capacity(t.max(1));
        coeffs.push(Scalar::ZERO); // g_i(0) = 0
        let mut rng = UnwrapErr(getrandom::SysRng);
        for _ in 1..t {
            coeffs.push(Scalar::random(&mut rng));
        }
        for j in 1..=n {
            let eval = evaluate_polynomial(&coeffs, j as u32);
            out.push(RefreshContribution {
                from_party: i as u32,
                to_party: j as u32,
                bytes: eval.to_bytes(),
            });
        }
    }

    out
}

/// Apply refresh contributions to a FROST-ed25519 DKG-output share blob:
/// the share scalar becomes `x_i + sum(g_j(i))`; the public key is
/// preserved.
pub fn apply_to_share(
    share_blob: &[u8],
    party_index: u32,
    contributions: &[RefreshContribution],
) -> Result<Vec<u8>> {
    let (pubkey, share_bytes) = parse_output(share_blob)?;
    let share = group::scalar_from_slice(&share_bytes)?;

    let mut refresh_sum = Scalar::ZERO;
    for c in contributions {
        if c.to_party == party_index {
            let s = group::scalar_from_slice(&c.bytes)?;
            refresh_sum += s;
        }
    }

    let new_share = share + refresh_sum;
    let new_bytes = group::scalar_to_bytes(&new_share);
    Ok(encode_dkg_output(&pubkey, &new_bytes))
}

fn evaluate_polynomial(coeffs: &[Scalar], x: u32) -> Scalar {
    let x_scalar = Scalar::from(u64::from(x));
    let mut result = Scalar::ZERO;
    for c in coeffs.iter().rev() {
        result = result * x_scalar + *c;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inprocess;

    #[test]
    fn refresh_preserves_public_key_and_signing() {
        let shares = inprocess::keygen(2, 3).expect("dkg");
        let (pk, _) = parse_output(&shares[0]).expect("parse");

        let contributions = generate_refresh_contributions(2, 3);
        let refreshed: Vec<Vec<u8>> = shares
            .iter()
            .enumerate()
            .map(|(i, share)| apply_to_share(share, (i as u32) + 1, &contributions).expect("apply"))
            .collect();
        assert_ne!(refreshed[0], shares[0], "share must change");

        let sig = inprocess::sign(&refreshed[..2], 2, b"after refresh").expect("sign");
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let vk = VerifyingKey::from_bytes(&pk).expect("vk");
        let sig = Signature::from_slice(&sig).expect("sig");
        vk.verify(b"after refresh", &sig).expect("verify");
    }
}
