//! FIPS 204 polynomial arithmetic over R_q = Z_q\[X\]/(X^256 + 1).
//!
//! The `ml-dsa` crate does not expose its internal lattice arithmetic,
//! so this module re-implements the operations the threshold protocol
//! needs, following FIPS 204 (and the RustCrypto `ml-dsa` 0.1
//! implementation) exactly:
//!
//! - NTT / inverse NTT with the bit-reversed ζ table (FIPS 204
//!   Algorithms 41/42, Appendix B table),
//! - pointwise multiplication in the NTT domain (Algorithm 45),
//! - Power2Round / Decompose / HighBits / LowBits (Algorithms 35-38),
//! - the infinity norm used by the rejection checks.
//!
//! Coefficients are stored in the canonical range `[0, q)`. Signed
//! interpretations ("centered representatives") are produced on demand;
//! the `ml-dsa` encoding functions operate on canonical values the same
//! way, so packed encodings match bit-for-bit.

/// The ML-DSA field modulus q = 2^23 − 2^13 + 1 (FIPS 204 §4.1).
pub const Q: u32 = 8_380_417;

/// Number of coefficients per polynomial, n = 256 (FIPS 204 §4.1).
pub const N: usize = 256;

/// The primitive 8*256-th root of unity used by the NTT (FIPS 204
/// Appendix B).
const ZETA: u64 = 1753;

/// `n^-1 mod q` (n = 256): the inverse-NTT scale factor, `8_347_681`
/// per FIPS 204 Appendix B.
const INVERSE_OF_N: u32 = 8_347_681;

/// Degree of the Power2Round split: t = t1·2^D + t0 with D = 13.
pub const D: usize = 13;

/// `ZETA_POW_BITREV[i] = ζ^BitRev_8(i)` — the NTT twiddle table of
/// FIPS 204 Appendix B. Entry 0 is unused and kept zero, matching the
/// spec's `zetas` array layout.
#[allow(clippy::integer_division_remainder_used)]
const ZETA_POW_BITREV: [u32; N] = {
    const fn bitrev8(x: usize) -> usize {
        ((x & 0xFF) as u8).reverse_bits() as usize
    }

    let mut pow = [0u32; N];
    let mut pow_bitrev = [0u32; N];
    let mut i = 0;
    let mut curr: u64 = 1;
    while i < N {
        pow[i] = (curr % Q as u64) as u32;
        i += 1;
        curr = (curr * ZETA) % Q as u64;
    }
    let mut i = 1;
    while i < N {
        pow_bitrev[i] = pow[bitrev8(i)];
        i += 1;
    }
    pow_bitrev
};

/// Addition in Z_q. Inputs must be canonical (< [`Q`]).
#[must_use]
#[inline]
pub fn add(a: u32, b: u32) -> u32 {
    let s = a + b;
    if s >= Q { s - Q } else { s }
}

/// Subtraction in Z_q. Inputs must be canonical (< [`Q`]).
#[must_use]
#[inline]
pub fn sub(a: u32, b: u32) -> u32 {
    if a >= b { a - b } else { a + Q - b }
}

/// Negation in Z_q.
#[must_use]
#[inline]
pub fn neg(a: u32) -> u32 {
    if a == 0 { 0 } else { Q - a }
}

/// Multiplication in Z_q.
#[must_use]
#[inline]
pub fn mul(a: u32, b: u32) -> u32 {
    ((u64::from(a) * u64::from(b)) % u64::from(Q)) as u32
}

/// Centered representative of `x mod m` as a canonical field element:
/// the result is congruent to `x` and lies in `(−m/2, m/2]` (negative
/// values stored as `q − |x|`). `m` must be even and `m < q`.
#[must_use]
#[inline]
pub fn mod_pm_m(x: u32, m: u32) -> u32 {
    let raw = x % m;
    if raw > m >> 1 {
        // Negative branch: raw − m (as a field element).
        raw + Q - m
    } else {
        raw
    }
}

/// Const-generic convenience wrapper around [`mod_pm_m`].
#[must_use]
#[inline]
pub fn mod_pm<const M: u32>(x: u32) -> u32 {
    mod_pm_m(x, M)
}

/// Absolute value of the centered representative: `min(x, q − x)`.
#[must_use]
#[inline]
pub fn centered_abs(x: u32) -> u32 {
    let neg = Q - x;
    if neg < x { neg } else { x }
}

/// A polynomial in R_q with coefficients in `[0, q)`.
pub type Poly = [u32; N];

/// Coefficient-wise addition.
#[must_use]
pub fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0u32; N];
    for i in 0..N {
        out[i] = add(a[i], b[i]);
    }
    out
}

/// Coefficient-wise subtraction.
#[must_use]
pub fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0u32; N];
    for i in 0..N {
        out[i] = sub(a[i], b[i]);
    }
    out
}

/// Scalar multiplication in Z_q.
#[must_use]
pub fn poly_mul_scalar(a: &Poly, s: u32) -> Poly {
    let mut out = [0u32; N];
    for i in 0..N {
        out[i] = mul(a[i], s);
    }
    out
}

/// Pointwise multiplication of two NTT-domain polynomials
/// (FIPS 204 Algorithm 45).
#[must_use]
pub fn poly_pointwise(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0u32; N];
    for i in 0..N {
        out[i] = mul(a[i], b[i]);
    }
    out
}

/// NTT butterfly layer (`LEN`/`ITERATIONS` fixed at the call site so
/// loop bounds are compile-time constants, following the `ml-dsa`
/// implementation).
#[inline]
fn ntt_layer<const LEN: usize, const ITERATIONS: usize>(w: &mut Poly, m: &mut usize) {
    for i in 0..ITERATIONS {
        let start = i * 2 * LEN;
        *m += 1;
        let z = ZETA_POW_BITREV[*m];
        for j in start..start + LEN {
            let t = mul(z, w[j + LEN]);
            w[j + LEN] = sub(w[j], t);
            w[j] = add(w[j], t);
        }
    }
}

/// Inverse-NTT butterfly layer.
#[inline]
fn ntt_inverse_layer<const LEN: usize, const ITERATIONS: usize>(w: &mut Poly, m: &mut usize) {
    for i in 0..ITERATIONS {
        let start = i * 2 * LEN;
        *m -= 1;
        let z = neg(ZETA_POW_BITREV[*m]);
        for j in start..start + LEN {
            let t = w[j];
            w[j] = add(t, w[j + LEN]);
            w[j + LEN] = mul(z, sub(t, w[j + LEN]));
        }
    }
}

/// Number-theoretic transform (FIPS 204 Algorithm 41).
#[must_use]
pub fn ntt(f: &Poly) -> Poly {
    let mut w = *f;
    let mut m = 0usize;
    ntt_layer::<128, 1>(&mut w, &mut m);
    ntt_layer::<64, 2>(&mut w, &mut m);
    ntt_layer::<32, 4>(&mut w, &mut m);
    ntt_layer::<16, 8>(&mut w, &mut m);
    ntt_layer::<8, 16>(&mut w, &mut m);
    ntt_layer::<4, 32>(&mut w, &mut m);
    ntt_layer::<2, 64>(&mut w, &mut m);
    ntt_layer::<1, 128>(&mut w, &mut m);
    w
}

/// Inverse NTT (FIPS 204 Algorithm 42), including the n^-1 scale.
#[must_use]
pub fn ntt_inverse(f_hat: &Poly) -> Poly {
    let mut w = *f_hat;
    let mut m = N;
    ntt_inverse_layer::<1, 128>(&mut w, &mut m);
    ntt_inverse_layer::<2, 64>(&mut w, &mut m);
    ntt_inverse_layer::<4, 32>(&mut w, &mut m);
    ntt_inverse_layer::<8, 16>(&mut w, &mut m);
    ntt_inverse_layer::<16, 8>(&mut w, &mut m);
    ntt_inverse_layer::<32, 4>(&mut w, &mut m);
    ntt_inverse_layer::<64, 2>(&mut w, &mut m);
    ntt_inverse_layer::<128, 1>(&mut w, &mut m);
    poly_mul_scalar(&w, INVERSE_OF_N)
}

/// Multiplication in R_q via the NTT: `(f · g)` with reduction modulo
/// `X^256 + 1`.
#[must_use]
pub fn poly_mul(f: &Poly, g: &Poly) -> Poly {
    ntt_inverse(&poly_pointwise(&ntt(f), &ntt(g)))
}

/// FIPS 204 Algorithm 35 Power2Round: `t = t1·2^D + t0` with
/// `t0 ∈ (−2^(D−1), 2^(D−1)]`.
#[must_use]
pub fn power2round(t: &Poly) -> (Poly, Poly) {
    let mut t1 = [0u32; N];
    let mut t0 = [0u32; N];
    for i in 0..N {
        let r0 = mod_pm_m(t[i], 1 << D);
        let r1 = sub(t[i], r0) >> D;
        t1[i] = r1;
        t0[i] = r0;
    }
    (t1, t0)
}

/// FIPS 204 Algorithm 36 Decompose (runtime modulus): `(r1, r0)` with
/// `r = 2γ2·r1 + r0`, handling the `r − r0 = q − 1` edge case.
#[must_use]
pub fn decompose_m(r: u32, two_gamma2: u32) -> (u32, u32) {
    let r0 = mod_pm_m(r, two_gamma2);
    let diff = sub(r, r0);
    if diff == Q - 1 {
        (0, sub(r0, 1))
    } else {
        (diff / two_gamma2, r0)
    }
}

/// Const-generic convenience wrapper around [`decompose_m`].
#[must_use]
pub fn decompose<const TWO_GAMMA2: u32>(r: u32) -> (u32, u32) {
    decompose_m(r, TWO_GAMMA2)
}

/// FIPS 204 Algorithm 37 HighBits over a polynomial.
#[must_use]
pub fn poly_high_bits_m(w: &Poly, two_gamma2: u32) -> Poly {
    let mut out = [0u32; N];
    for i in 0..N {
        out[i] = decompose_m(w[i], two_gamma2).0;
    }
    out
}

/// Const-generic wrapper around [`poly_high_bits_m`].
#[must_use]
pub fn poly_high_bits<const TWO_GAMMA2: u32>(w: &Poly) -> Poly {
    poly_high_bits_m(w, TWO_GAMMA2)
}

/// FIPS 204 Algorithm 38 LowBits over a polynomial.
#[must_use]
pub fn poly_low_bits_m(w: &Poly, two_gamma2: u32) -> Poly {
    let mut out = [0u32; N];
    for i in 0..N {
        out[i] = decompose_m(w[i], two_gamma2).1;
    }
    out
}

/// Const-generic wrapper around [`poly_low_bits_m`].
#[must_use]
pub fn poly_low_bits<const TWO_GAMMA2: u32>(w: &Poly) -> Poly {
    poly_low_bits_m(w, TWO_GAMMA2)
}

/// Infinity norm of a polynomial: the largest centered absolute value.
#[must_use]
pub fn poly_infinity_norm(p: &Poly) -> u32 {
    let mut max = 0u32;
    for &c in p {
        let a = centered_abs(c);
        if a > max {
            max = a;
        }
    }
    max
}

/// Number of nonzero coefficients.
#[must_use]
pub fn poly_hamming_weight(p: &[bool]) -> usize {
    p.iter().filter(|b| **b).count()
}

/// FIPS 204 Algorithm 39 MakeHint for one coefficient (runtime
/// modulus): whether adding `z` to `r` changes its high bits.
#[must_use]
pub fn make_hint_m(z: u32, r: u32, two_gamma2: u32) -> bool {
    decompose_m(r, two_gamma2).0 != decompose_m(add(r, z), two_gamma2).0
}

/// Const-generic wrapper around [`make_hint_m`].
#[must_use]
pub fn make_hint<const TWO_GAMMA2: u32>(z: u32, r: u32) -> bool {
    make_hint_m(z, r, TWO_GAMMA2)
}

/// FIPS 204 Algorithm 40 UseHint for one coefficient (runtime modulus):
/// recover the adjusted high bits of `r` using the single-bit hint `h`.
#[must_use]
pub fn use_hint_m(h: bool, r: u32, two_gamma2: u32) -> u32 {
    let m = (Q - 1) / two_gamma2;
    let (r1, r0) = decompose_m(r, two_gamma2);
    if !h {
        return r1;
    }
    if r0 > 0 && r0 <= (Q >> 1) {
        (r1 + 1) % m
    } else {
        (r1 + m - 1) % m
    }
}

/// FIPS 204 bit-length helper: number of bits needed for `x > 0`.
#[must_use]
#[inline]
pub fn bit_len(x: u32) -> usize {
    usize::try_from(32 - x.leading_zeros()).expect("bit length fits usize")
}

#[cfg(test)]
#[allow(clippy::integer_division_remainder_used)]
mod tests {
    use super::*;

    /// Schoolbook multiplication in R_q for cross-checking the NTT.
    fn schoolbook_mul(lhs: &Poly, rhs: &Poly) -> Poly {
        let mut out = [0u32; N];
        for (i, &x) in lhs.iter().enumerate() {
            for (j, &y) in rhs.iter().enumerate() {
                let prod = mul(x, y);
                if i + j < N {
                    out[i + j] = add(out[i + j], prod);
                } else {
                    out[i + j - N] = sub(out[i + j - N], prod);
                }
            }
        }
        out
    }

    fn sample_poly(seed: u8) -> Poly {
        let mut p = [0u32; N];
        for (i, c) in p.iter_mut().enumerate() {
            let i32u = u32::try_from(i).expect("index fits u32");
            *c = mul(
                u32::from(seed).wrapping_add(i32u.wrapping_mul(2654435761)),
                40503,
            );
            *c %= Q;
        }
        p
    }

    #[test]
    fn ntt_is_involution_and_homomorphism() {
        let f = sample_poly(1);
        let g = sample_poly(2);

        assert_eq!(ntt_inverse(&ntt(&f)), f);

        // Multiplication matches the schoolbook reduction mod X^256 + 1.
        let fast = poly_mul(&f, &g);
        let slow = schoolbook_mul(&f, &g);
        assert_eq!(fast, slow);
    }

    #[test]
    fn zeta_table_matches_fips_204_appendix_b() {
        // The reference `zetas` table stores ζ^BitRev_8(i). Entry 0 is
        // unused (zero), entry 1 is ζ^128 = 25847, and bit-reversal
        // sends index 128 to exponent 1 and index 64 to exponent 2 —
        // hand-checkable anchors from the FIPS 204 table.
        // ζ = 1753 has order 512 (ζ^256 ≡ −1); the table stores
        // ζ^BitRev_8(i). Verified against the RustCrypto ml-dsa table.
        assert_eq!(ZETA_POW_BITREV[0], 0);
        assert_eq!(ZETA_POW_BITREV[1], 4_808_194); // ζ^128
        assert_eq!(ZETA_POW_BITREV[2], 3_765_607); // ζ^64
        assert_eq!(ZETA_POW_BITREV[3], 3_761_513); // ζ^192
        assert_eq!(ZETA_POW_BITREV[128], 1753); // BitRev_8(128) = 1
        assert_eq!(ZETA_POW_BITREV[64], 3_073_009); // BitRev_8(64) = 2, ζ^2
    }

    #[test]
    fn mod_pm_produces_centered_values() {
        const M: u32 = 95_232; // gamma2 for ML-DSA-44
        for x in 0..3 * M {
            let c = mod_pm::<M>(x);
            // Centered representative: signed value in (−M/2, M/2],
            // negative values stored as q − |x|.
            let centered = if c > Q >> 1 {
                i64::from(c) - i64::from(Q)
            } else {
                i64::from(c)
            };
            assert!(centered <= i64::from(M / 2));
            assert!(centered > -i64::from(M / 2));
            // Congruent mod M via the signed representative.
            let x_centered = {
                let raw = i64::from(x % M);
                if raw > i64::from(M / 2) {
                    raw - i64::from(M)
                } else {
                    raw
                }
            };
            assert_eq!(
                (centered - x_centered) % i64::from(M),
                0,
                "x={x} c={c} centered={centered} x_centered={x_centered}"
            );
        }
    }

    #[test]
    fn power2round_reconstructs() {
        let t = sample_poly(7);
        let (t1, t0) = power2round(&t);
        for i in 0..N {
            assert_eq!(add(mul(t1[i], 1 << D), t0[i]), t[i]);
            assert!(centered_abs(t0[i]) <= 1 << (D - 1));
        }
    }

    #[test]
    fn decompose_reconstructs_and_handles_edge() {
        const TWO_GAMMA2: u32 = 523_776; // ML-DSA-65/87
        for x in 0..2 * TWO_GAMMA2 {
            let (r1, r0) = decompose::<TWO_GAMMA2>(x);
            assert_eq!(add(mul(r1, TWO_GAMMA2), r0), x);
        }
        // Edge case r = q − 1: r1 = 0 and r0 = −1.
        let (r1, r0) = decompose::<TWO_GAMMA2>(Q - 1);
        assert_eq!(r1, 0);
        assert_eq!(r0, Q - 1);
        assert_eq!(add(mul(r1, TWO_GAMMA2), r0), Q - 1);
    }

    #[test]
    fn high_low_bits_consistent() {
        const TWO_GAMMA2: u32 = 523_776;
        let w = sample_poly(11);
        let hi = poly_high_bits::<TWO_GAMMA2>(&w);
        let lo = poly_low_bits::<TWO_GAMMA2>(&w);
        for i in 0..N {
            assert_eq!(add(mul(hi[i], TWO_GAMMA2), lo[i]), w[i]);
        }
    }

    #[test]
    fn infinity_norm_uses_centered_values() {
        let mut p = [0u32; N];
        p[0] = 5;
        p[1] = Q - 9; // −9
        p[2] = Q / 2;
        assert_eq!(poly_infinity_norm(&p), Q / 2);
        p[2] = 12;
        assert_eq!(poly_infinity_norm(&p), 12);
    }

    #[test]
    fn make_hint_matches_high_bits_definition() {
        const TWO_GAMMA2: u32 = 523_776;
        for r in [0u32, 1, 1000, Q / 2, Q - 1] {
            for z in [0u32, 1, TWO_GAMMA2 / 2, TWO_GAMMA2] {
                let expected = decompose::<TWO_GAMMA2>(r).0 != decompose::<TWO_GAMMA2>(add(r, z)).0;
                assert_eq!(make_hint::<TWO_GAMMA2>(z, r), expected);
            }
        }
    }

    #[test]
    fn bit_len_basics() {
        assert_eq!(bit_len(1), 1);
        assert_eq!(bit_len(15), 4);
        assert_eq!(bit_len(16), 5);
        assert_eq!(bit_len(Q), 23);
    }
}
