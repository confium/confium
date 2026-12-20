//! Shamir sharing and Lagrange interpolation over Z_q.
//!
//! The dealer shares every secret coefficient with an independent
//! degree-(T−1) polynomial `f` with `f(0) = coefficient`; party `i`
//! (1-based x-coordinate) receives `f(i)`. Any T of the N shares
//! reconstruct `f(0)` through the Lagrange coefficients at zero:
//!
//! ```text
//! λ_i = ∏_{j∈S, j≠i} x_j / (x_j − x_i)   and   Σ_{i∈S} λ_i·f(x_i) = f(0)
//! ```
//!
//! q = 8380417 is prime, so every non-zero denominator has an inverse.

use crate::poly::Q;

/// Modular exponentiation `base^exp mod q`.
#[must_use]
pub fn mod_pow(base: u32, mut exp: u64) -> u32 {
    let modulus = u64::from(Q);
    let mut acc = 1u64;
    let mut b = u64::from(base) % modulus;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = (acc * b) % modulus;
        }
        b = (b * b) % modulus;
        exp >>= 1;
    }
    u32::try_from(acc).expect("value is reduced modulo q")
}

/// Multiplicative inverse mod q (q prime, x ≠ 0).
#[must_use]
pub fn mod_inverse(x: u32) -> u32 {
    debug_assert!(!x.is_multiple_of(Q), "0 has no inverse mod q");
    mod_pow(x, u64::from(Q) - 2)
}

/// Lagrange coefficients at zero for the participant set `xs`
/// (1-based share indices, all distinct).
///
/// # Panics
///
/// Panics if `xs` is empty, contains a zero or duplicate index, or
/// contains 256 or more distinct values packed into a `u16` — none of
/// which a validated session can produce.
#[must_use]
pub fn lagrange_coefficients(xs: &[u16]) -> Vec<u32> {
    assert!(!xs.is_empty(), "participant set must not be empty");
    let mut out = Vec::with_capacity(xs.len());
    for (i, &xi) in xs.iter().enumerate() {
        assert!(xi != 0, "party indices are 1-based");
        let mut numerator = 1u64;
        let mut denominator = 1u64;
        for (j, &xj) in xs.iter().enumerate() {
            if i == j {
                continue;
            }
            assert!(xi != xj, "duplicate participant index");
            numerator = (numerator * u64::from(xj)) % u64::from(Q);
            // (x_j − x_i) mod q
            let d = if xj >= xi {
                u64::from(xj - xi)
            } else {
                u64::from(xj) + u64::from(Q) - u64::from(xi)
            };
            denominator = (denominator * d) % u64::from(Q);
        }
        let denom_inv = mod_inverse(u32::try_from(denominator).expect("reduced mod q"));
        let lambda = (numerator % u64::from(Q)) * u64::from(denom_inv) % u64::from(Q);
        out.push(u32::try_from(lambda).expect("reduced mod q"));
    }
    out
}

/// Evaluate a polynomial with coefficients `[a0, a1, …]` at `x` in Z_q
/// (Horner's rule).
#[must_use]
pub fn eval_polynomial(coefficients: &[u32], x: u32) -> u32 {
    let mut acc = 0u32;
    for &c in coefficients.iter().rev() {
        acc = crate::poly::add(crate::poly::mul(acc, x), c);
    }
    acc
}

/// Split one secret coefficient into `party_count` Shamir shares for
/// the given `threshold`. Higher-degree coefficients are drawn from
/// `coeffs` (uniform mod q inputs) — pass `threshold - 1` values.
#[must_use]
pub fn shamir_share(secret: u32, threshold: u32, party_count: u32, coeffs: &[u32]) -> Vec<u32> {
    assert!(
        threshold >= 1 && threshold <= party_count,
        "invalid threshold"
    );
    let degree = usize::try_from(threshold - 1).expect("threshold fits usize");
    assert_eq!(
        coeffs.len(),
        degree,
        "one coefficient per non-constant term"
    );

    let mut f = Vec::with_capacity(degree + 1);
    f.push(secret);
    f.extend_from_slice(coeffs);

    (1..=party_count).map(|x| eval_polynomial(&f, x)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poly::{add, mul};

    #[test]
    fn mod_inverse_round_trip() {
        for x in [1u32, 2, 1753, 123456, Q - 1] {
            let inv = mod_inverse(x);
            assert_eq!(mul(x, inv), 1);
        }
    }

    #[test]
    fn lagrange_reconstructs_a_polynomial_constant_term() {
        // f(X) = 7 + 3X + 5X^2 over Z_q.
        let f = [7u32, 3, 5];
        for set in [
            vec![1u16, 2, 3],
            vec![1u16, 4, 5],
            vec![2u16, 3, 5],
            vec![1u16, 2, 3, 4, 5],
        ] {
            let xs: Vec<u32> = set.iter().map(|&x| u32::from(x)).collect();
            let lambdas = lagrange_coefficients(&set);
            let mut acc = 0u32;
            for (x, lambda) in xs.iter().zip(&lambdas) {
                acc = add(acc, mul(eval_polynomial(&f, *x), *lambda));
            }
            assert_eq!(acc, f[0], "lagrange over {set:?}");
        }
    }

    #[test]
    fn shamir_round_trip_through_lagrange() {
        for (t, n, set) in [
            (1u32, 1u32, vec![1u16]),
            (2, 3, vec![1u16, 2]),
            (2, 3, vec![2u16, 3]),
            (3, 5, vec![1u16, 3, 5]),
            (3, 5, vec![2u16, 4, 5]),
            (5, 5, vec![1u16, 2, 3, 4, 5]),
        ] {
            let secret = 987_654u32;
            let coeffs: Vec<u32> = (0..t - 1).map(|i| 111_111 + i * 7 + 3).collect();
            let shares = shamir_share(secret, t, n, &coeffs);
            assert_eq!(shares.len(), n as usize);
            let xs: Vec<u32> = set.iter().map(|&x| u32::from(x)).collect();
            let lambdas = lagrange_coefficients(&set);
            let mut acc = 0u32;
            for (x, lambda) in xs.iter().zip(&lambdas) {
                let idx = (*x as usize) - 1;
                acc = add(acc, mul(shares[idx], *lambda));
            }
            assert_eq!(acc, secret, "reconstruct t={t} set={set:?}");
        }
    }

    #[test]
    fn too_few_shares_do_not_reconstruct() {
        let secret = 424_242u32;
        let coeffs = [77u32, 99];
        let shares = shamir_share(secret, 3, 5, &coeffs);
        // Any 2 of a degree-2 sharing do not interpolate the constant.
        let lambdas = lagrange_coefficients(&[1, 2]);
        let acc = add(mul(shares[0], lambdas[0]), mul(shares[1], lambdas[1]));
        assert_ne!(acc, secret);
    }
}
