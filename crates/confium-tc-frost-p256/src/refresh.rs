//! Proactive share refresh for FROST-P256 (Herzberg et al. 1995).
//!
//! Each party generates a random polynomial `g_i(x)` of degree `T-1`
//! with `g_i(0) = 0`, distributes evaluations `g_i(j)` to party `j`,
//! and each party adds the received contributions to its share scalar.
//! Since `sum_i g_i(0) = 0`, the joint secret and public key are
//! unchanged while previously compromised shares become useless.

use crate::scalar;
use crate::shamir::{Share, evaluate_polynomial, u32_to_scalar};
use p256::Scalar;

/// One party's refresh contribution:
/// `(source_party_index, target_party_index, refresh_scalar_bytes)`.
#[derive(Debug, Clone)]
pub struct RefreshContribution {
    /// Source party index (1-based).
    pub from_party: u32,
    /// Destination party index (1-based).
    pub to_party: u32,
    /// `g_i(j)` — the source party's refresh polynomial evaluated at the
    /// destination party's index (big-endian scalar bytes).
    pub bytes: [u8; 32],
}

/// Errors from applying refresh contributions.
#[derive(Debug, thiserror::Error)]
pub enum RefreshError {
    /// A contribution carried bytes that are not a valid P-256 scalar.
    #[error("refresh contribution from party {0} is not a valid P-256 scalar")]
    InvalidContribution(u32),
}

/// Generate refresh contributions for all `N x N` party pairs.
///
/// Each party `i` samples a random polynomial `g_i(x)` of degree `T-1`
/// with `g_i(0) = 0` and evaluates it at every party index `1..=N`.
#[must_use]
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
            coeffs.push(scalar::random_scalar());
        }
        for j in 1..=n {
            let eval = evaluate_polynomial(&coeffs, &u32_to_scalar(j as u32));
            out.push(RefreshContribution {
                from_party: i as u32,
                to_party: j as u32,
                bytes: scalar::scalar_to_bytes(&eval),
            });
        }
    }

    out
}

/// Apply refresh contributions to one party's share: the share scalar
/// becomes `y_i + sum_j(g_j(i))`; the party index is preserved.
///
/// # Errors
///
/// [`RefreshError::InvalidContribution`] when a contribution's bytes are
/// not a valid P-256 scalar.
pub fn apply_to_share(
    share: &Share,
    contributions: &[RefreshContribution],
) -> Result<Share, RefreshError> {
    let mut refresh_sum = Scalar::ZERO;
    for c in contributions {
        if c.to_party != share.x {
            continue;
        }
        let s = scalar::scalar_from_bytes(&c.bytes)
            .ok_or(RefreshError::InvalidContribution(c.from_party))?;
        refresh_sum = scalar::scalar_add(&refresh_sum, &s);
    }
    Ok(Share {
        x: share.x,
        y: scalar::scalar_add(&share.y, &refresh_sum),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{Keypair, public_key_for};
    use crate::shamir::{recover_secret, split_secret};
    use crate::sign::sign_message;
    use p256::ecdsa::signature::Verifier as _;

    #[test]
    fn refresh_preserves_secret_and_signing() {
        let secret = scalar::random_scalar();
        let shares = split_secret(&secret, 2, 3);
        let contributions = generate_refresh_contributions(2, 3);
        let refreshed: Vec<Share> = shares
            .iter()
            .map(|s| apply_to_share(s, &contributions).expect("apply"))
            .collect();

        assert_ne!(refreshed[0].y, shares[0].y, "share must change");
        let subset: Vec<&Share> = refreshed.iter().take(2).collect();
        let recovered = recover_secret(&subset).expect("recover");
        assert_eq!(recovered, secret, "refresh preserves the aggregate secret");

        let keypair = Keypair {
            secret_scalar: recovered,
            public_key: public_key_for(&recovered),
        };
        let message = b"after refresh";
        let signed = sign_message(&keypair, message).expect("sign");
        let verifying = keypair.to_verifying_key();
        let sig = p256::ecdsa::Signature::from_der(&signed.der_bytes).expect("der");
        verifying.verify(message, &sig).expect("verify");
    }

    #[test]
    fn invalid_contribution_is_rejected() {
        let secret = scalar::random_scalar();
        let shares = split_secret(&secret, 2, 3);
        let bad = vec![RefreshContribution {
            from_party: 1,
            to_party: 1,
            bytes: [0xFFu8; 32], // above the P-256 order
        }];
        assert!(matches!(
            apply_to_share(&shares[0], &bad),
            Err(RefreshError::InvalidContribution(1))
        ));
    }
}
