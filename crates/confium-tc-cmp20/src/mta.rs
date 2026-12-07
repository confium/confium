//! Multiplicative-to-Additive (MtA) sub-round.
//!
//! CMP20 signing needs to convert, for every pair `(i, j)`, the product
//! `k_i * x_j` into additive shares `alpha_{ij}` (held by `i`) and
//! `beta_{ji}` (held by `j`) such that `alpha_{ij} + beta_{ji} = k_i x_j`.
//!
//! The cryptographic way is Paillier homomorphic encryption (CMP20's
//! "key generation" already produces a Paillier keypair per party).
//! The in-process scheme path computes the MtA in the clear inside the
//! trusted test harness: `alpha_{ij} = 0` and `beta_{ji} = k_i x_j`.
//! The arithmetic outcome is identical to a real MtA; only the
//! cryptographic hiding is lost. The proved Paillier path lives in
//! [`crate::paillier_mta`]; see the crate-level docs for what a
//! production wiring requires.
//!
//! CMP20 folds the MtA products into the nonce-reveal round (round 2),
//! collapsing what would be two separate GG18 sub-rounds into one.

use elliptic_curve::Field;

use crate::curve::{Cmp20Curve, ScalarOf};

/// Collected per-party inputs for one signing session's MtA products.
#[derive(Clone, Debug)]
pub struct MtaInputs<C: Cmp20Curve = p256::NistP256> {
    pub ks: Vec<ScalarOf<C>>,
    pub xs: Vec<ScalarOf<C>>,
    pub indices: Vec<u64>,
}

impl<C: Cmp20Curve> MtaInputs<C> {
    /// Compute additive MtA products for every ordered pair `(i, j)`.
    ///
    /// Simplified path: `alphas[i][j] = 0`, `betas[j][i] = k_i * x_j`.
    pub fn products(&self) -> MtaProducts<C> {
        let n = self.ks.len();
        let alphas = vec![vec![ScalarOf::<C>::ZERO; n]; n];
        let mut betas = vec![vec![ScalarOf::<C>::ZERO; n]; n];
        // Indexed matrix access (betas[j][i]) is clearer here than
        // an iterator rewrite; suppress the needless_range_loop hint.
        #[allow(clippy::needless_range_loop)]
        for i in 0..n {
            #[allow(clippy::needless_range_loop)]
            for j in 0..n {
                if i == j {
                    continue;
                }
                betas[j][i] = self.ks[i] * self.xs[j];
            }
        }
        (alphas, betas)
    }
}

/// Matrix of per-pair MtA additive shares.
pub type MtaProducts<C> = (Vec<Vec<ScalarOf<C>>>, Vec<Vec<ScalarOf<C>>>);

/// Party `i`'s total MtA adjustment:
/// `delta_i = k_i x_i + sum_{j != i} (alphas[j][i] + betas[i][j])`.
pub fn party_mta_sum<C: Cmp20Curve>(
    i: usize,
    ks: &[ScalarOf<C>],
    xs: &[ScalarOf<C>],
    alphas: &[Vec<ScalarOf<C>>],
    betas: &[Vec<ScalarOf<C>>],
) -> ScalarOf<C> {
    let n = ks.len();
    let mut acc = ks[i] * xs[i];
    for j in 0..n {
        if j == i {
            continue;
        }
        acc += alphas[j][i];
        acc += betas[i][j];
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::curve::scalar_from_index;

    type C = p256::NistP256;

    #[test]
    fn mta_products_sum_to_ki_xj() {
        let ks = vec![
            scalar_from_index::<C>(2),
            scalar_from_index::<C>(3),
            scalar_from_index::<C>(5),
        ];
        let xs = vec![
            scalar_from_index::<C>(7),
            scalar_from_index::<C>(11),
            scalar_from_index::<C>(13),
        ];
        let inputs = MtaInputs::<C> {
            ks: ks.clone(),
            xs: xs.clone(),
            indices: vec![1, 2, 3],
        };
        let (alphas, betas) = inputs.products();
        for i in 0..3 {
            for j in 0..3 {
                if i == j {
                    continue;
                }
                let sum = alphas[i][j] + betas[j][i];
                assert_eq!(sum, ks[i] * xs[j], "pair ({}, {})", i, j);
            }
        }
    }

    #[test]
    fn party_mta_sum_matches_xi_sum_kj() {
        let ks = vec![
            scalar_from_index::<C>(2),
            scalar_from_index::<C>(3),
            scalar_from_index::<C>(5),
        ];
        let xs = vec![
            scalar_from_index::<C>(7),
            scalar_from_index::<C>(11),
            scalar_from_index::<C>(13),
        ];
        let inputs = MtaInputs::<C> {
            ks: ks.clone(),
            xs: xs.clone(),
            indices: vec![1, 2, 3],
        };
        let (alphas, betas) = inputs.products();
        let k_sum: ScalarOf<C> = ks.iter().copied().fold(ScalarOf::<C>::ZERO, |a, b| a + b);
        for i in 0..3 {
            let got = party_mta_sum::<C>(i, &ks, &xs, &alphas, &betas);
            assert_eq!(got, xs[i] * k_sum, "party {}", i);
        }
    }
}
