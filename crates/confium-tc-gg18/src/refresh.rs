//! Proactive share refresh for GG18 threshold shares (Herzberg et al. 1995).
//!
//! Each party generates a random polynomial `g_i(x)` of degree `T-1`
//! with `g_i(0) = 0`, distributes evaluations `g_i(j)` to party `j`,
//! and each party adds the received refresh contributions to its
//! existing share.
//!
//! The invariant: `sum_i g_i(0) = 0`, so the joint secret and the
//! public key are unchanged while previously compromised shares become
//! useless. The API mirrors `confium-tc-cmp20::refresh` for P-256.

use elliptic_curve::rand_core::Rng;
use elliptic_curve::rand_core::UnwrapErr;
use getrandom::SysRng;
use p256::{FieldBytes, NonZeroScalar, Scalar, elliptic_curve::PrimeField};

use crate::error::{Gg18ErrorCode, Result, scheme_error};
use crate::share::Gg18Share;

/// One party's refresh contribution:
/// `(source_party_index, target_party_index, refresh_scalar_bytes)`.
#[derive(Debug, Clone)]
pub struct RefreshContribution {
    /// Source party index (1-based).
    pub from_party: u32,
    /// Destination party index (1-based).
    pub to_party: u32,
    /// `g_i(j)` — the source party's refresh polynomial evaluated at the
    /// destination party's index.
    pub bytes: [u8; 32],
}

/// Generate refresh contributions for all `N x N` party pairs.
///
/// Each party `i` generates a random polynomial `g_i(x)` of degree
/// `T-1` with `g_i(0) = 0` and evaluates it at every party index
/// `1..=N`. The returned vector has `N x N` entries.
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
        for _ in 1..t {
            coeffs.push(random_nonzero_scalar());
        }
        for j in 1..=n {
            let eval = evaluate_polynomial(&coeffs, j as u32);
            out.push(RefreshContribution {
                from_party: i as u32,
                to_party: j as u32,
                bytes: eval.to_bytes().into(),
            });
        }
    }

    out
}

/// Apply refresh contributions to a GG18 share blob: the share's scalar
/// `x_i` becomes `x_i + sum(g_j(i))` over all contributions directed at
/// `party_index`; the public key and party index are preserved.
pub fn apply_to_share(
    share_blob: &[u8],
    party_index: u32,
    contributions: &[RefreshContribution],
) -> Result<Vec<u8>> {
    let share = Gg18Share::from_bytes(share_blob)?;

    let mut refresh_sum = Scalar::ZERO;
    for c in contributions {
        if c.to_party == party_index {
            let fb = FieldBytes::from(c.bytes);
            let s = Option::<Scalar>::from(Scalar::from_repr(fb))
                .ok_or_else(|| scheme_error(Gg18ErrorCode::BAD_SHARE))?;
            refresh_sum += s;
        }
    }

    let new_scalar = *share.x_i + refresh_sum;
    let new_x = Option::<NonZeroScalar>::from(NonZeroScalar::new(new_scalar))
        .ok_or_else(|| scheme_error(Gg18ErrorCode::BAD_SHARE))?;
    let refreshed = Gg18Share::from_parts(new_x, share.public_key, share.party_idx);
    Ok(refreshed.to_bytes())
}

/// Check the contribution structure: every contribution carries a
/// 1-based source and destination party index.
///
/// Contributions alone cannot prove the constant term is zero without
/// Feldman commitments (same caveat as the CMP20 module); honest
/// generation guarantees `g_i(0) = 0`.
pub fn verify_zero_sum(contributions: &[RefreshContribution]) -> bool {
    contributions
        .iter()
        .all(|c| c.from_party >= 1 && c.to_party >= 1)
}

fn random_nonzero_scalar() -> Scalar {
    loop {
        let mut buf = [0u8; 32];
        UnwrapErr(SysRng).fill_bytes(&mut buf);
        let fb = FieldBytes::from(buf);
        if let Some(s) = Option::<Scalar>::from(Scalar::from_repr(fb)) {
            if s != Scalar::ZERO {
                return s;
            }
        }
    }
}

fn evaluate_polynomial(coeffs: &[Scalar], x: u32) -> Scalar {
    let mut x_bytes = [0u8; 32];
    x_bytes[28..32].copy_from_slice(&x.to_be_bytes());
    let x_scalar = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(x_bytes)))
        .expect("small index is a field element");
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
        let kg = inprocess::keygen(2, 3).expect("dkg");
        let original_pk = kg.public_key.clone();

        let contributions = generate_refresh_contributions(2, 3);
        let refreshed: Vec<Vec<u8>> = kg
            .shares
            .iter()
            .enumerate()
            .map(|(i, share)| apply_to_share(share, (i as u32) + 1, &contributions).expect("apply"))
            .collect();
        assert_ne!(refreshed[0], kg.shares[0], "share must change");

        let sig = inprocess::sign(&refreshed[..2], 2, b"after refresh").expect("sign");
        assert_eq!(sig.len(), 64);

        use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
        let pk = inprocess::decode_public_key(&original_pk).expect("pk");
        let vk = VerifyingKey::from_affine(pk).expect("vk");
        let s = Signature::from_slice(&sig).expect("sig");
        vk.verify(b"after refresh", &s).expect("verify");
    }

    #[test]
    fn refresh_changes_scalar_bytes() {
        let kg = inprocess::keygen(2, 3).expect("dkg");
        let contributions = generate_refresh_contributions(2, 3);
        let refreshed = apply_to_share(&kg.shares[0], 1, &contributions).expect("apply");
        assert_ne!(&kg.shares[0][5..37], &refreshed[5..37]);
    }
}
