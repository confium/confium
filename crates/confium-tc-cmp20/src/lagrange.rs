//! Lagrange interpolation in the curve's scalar field.
//!
//! Both DKG verification and signing combine `T` per-party values that
//! were generated as evaluations of a degree-`T-1` polynomial. The
//! combination is a Lagrange-basis-weighted sum evaluated at `x = 0`:
//!
//! `f(0) = \sum_i \lambda_i \cdot y_i`, where
//! `\lambda_i = \prod_{j \ne i} \frac{-x_j}{x_i - x_j}` and `x_k` is
//! party `k`'s 1-based roster index.

use elliptic_curve::Field;

use crate::curve::{Cmp20Curve, ScalarOf};

/// Compute the Lagrange basis coefficient `\lambda_i` for evaluating
/// the polynomial at `x = 0`, given the full set of participating
/// x-coords `xs` and the specific coordinate `xi`.
pub fn lagrange_basis_scalar<C: Cmp20Curve>(xi: ScalarOf<C>, xs: &[ScalarOf<C>]) -> ScalarOf<C> {
    let mut num = ScalarOf::<C>::ONE;
    let mut den = ScalarOf::<C>::ONE;
    for &xj in xs {
        if xj == xi {
            continue;
        }
        num *= -xj;
        den *= xi - xj;
    }
    // Garbage-in-garbage-out on zero input; protocol callers pass
    // non-zero scalars (sweep ledger: SEC-audit-notes).
    let den_inv = den.invert().unwrap_or(ScalarOf::<C>::ZERO);
    num * den_inv
}

/// Apply Lagrange interpolation at `x = 0` to `(x_i, y_i)` pairs.
pub fn lagrange_weighted_sum<C: Cmp20Curve>(pairs: &[(ScalarOf<C>, ScalarOf<C>)]) -> ScalarOf<C> {
    let xs: Vec<ScalarOf<C>> = pairs.iter().map(|(x, _)| *x).collect();
    let mut acc = ScalarOf::<C>::ZERO;
    for (i, &(_, yi)) in pairs.iter().enumerate() {
        let lam = lagrange_basis_scalar::<C>(xs[i], &xs);
        acc += lam * yi;
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::curve::scalar_from_index;

    fn idx<C: Cmp20Curve>(i: u64) -> ScalarOf<C> {
        scalar_from_index::<C>(i)
    }

    #[test]
    fn lagrange_recovers_secret_for_2_of_3() {
        type C = p256::NistP256;
        let a0 = idx::<C>(42);
        let a1 = idx::<C>(7);
        let y1 = a0 + a1 * idx::<C>(1);
        let y2 = a0 + a1 * idx::<C>(2);
        let recovered = lagrange_weighted_sum::<C>(&[(idx::<C>(1), y1), (idx::<C>(2), y2)]);
        assert_eq!(recovered, a0);
    }

    #[test]
    fn lagrange_recovers_secret_for_3_of_3() {
        type C = p256::NistP256;
        let a0 = idx::<C>(123);
        let a1 = idx::<C>(4);
        let a2 = idx::<C>(9);
        let eval = |x: ScalarOf<C>| a0 + a1 * x + a2 * x * x;
        let recovered = lagrange_weighted_sum::<C>(&[
            (idx::<C>(1), eval(idx::<C>(1))),
            (idx::<C>(2), eval(idx::<C>(2))),
            (idx::<C>(3), eval(idx::<C>(3))),
        ]);
        assert_eq!(recovered, a0);
    }

    #[test]
    fn lagrange_p384_recovers_secret() {
        type C = p384::NistP384;
        let a0 = idx::<C>(99);
        let a1 = idx::<C>(2);
        let eval = |x: ScalarOf<C>| a0 + a1 * x;
        let all = [
            (idx::<C>(1), eval(idx::<C>(1))),
            (idx::<C>(2), eval(idx::<C>(2))),
            (idx::<C>(3), eval(idx::<C>(3))),
        ];
        for (i, j) in [(0usize, 1), (0, 2), (1, 2)] {
            let r = lagrange_weighted_sum::<C>(&[all[i], all[j]]);
            assert_eq!(r, a0, "P-384 2-of-3 subset must recover secret");
        }
        assert_eq!(lagrange_weighted_sum::<C>(&all), a0);
    }

    #[test]
    fn lagrange_p521_recovers_secret() {
        type C = p521::NistP521;
        let a0 = idx::<C>(99);
        let a1 = idx::<C>(2);
        let eval = |x: ScalarOf<C>| a0 + a1 * x;
        let all = [
            (idx::<C>(1), eval(idx::<C>(1))),
            (idx::<C>(2), eval(idx::<C>(2))),
            (idx::<C>(3), eval(idx::<C>(3))),
        ];
        for (i, j) in [(0usize, 1), (0, 2), (1, 2)] {
            let r = lagrange_weighted_sum::<C>(&[all[i], all[j]]);
            assert_eq!(r, a0, "P-521 2-of-3 subset must recover secret");
        }
        assert_eq!(lagrange_weighted_sum::<C>(&all), a0);
    }

    #[test]
    fn lagrange_any_t_subset_recovers_same_secret() {
        type C = p256::NistP256;
        let a0 = idx::<C>(99);
        let a1 = idx::<C>(2);
        let eval = |x: ScalarOf<C>| a0 + a1 * x;
        let all = [
            (idx::<C>(1), eval(idx::<C>(1))),
            (idx::<C>(2), eval(idx::<C>(2))),
            (idx::<C>(3), eval(idx::<C>(3))),
        ];
        for (i, j) in [(0usize, 1), (0, 2), (1, 2)] {
            let r = lagrange_weighted_sum::<C>(&[all[i], all[j]]);
            assert_eq!(r, a0, "2-of-3 subset must recover secret");
        }
        assert_eq!(lagrange_weighted_sum::<C>(&all), a0);
    }

    #[test]
    fn lagrange_handles_degree_zero() {
        type C = p256::NistP256;
        let a0 = idx::<C>(7);
        let r = lagrange_weighted_sum::<C>(&[(idx::<C>(1), a0)]);
        assert_eq!(r, a0);
    }
}
