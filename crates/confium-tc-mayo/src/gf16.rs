//! Finite-field arithmetic, Shamir sharing, and linear algebra over
//! `GF(16) = F_2[x] / (x^4 + x + 1)`.

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

use crate::error::{Error, Result};

/// Maximum number of Shamir parties over `GF(16)` (`|F_16^*| = 15`).
pub const MAX_PARTIES: usize = 15;

/// Addition/subtraction in `GF(16)` (characteristic 2).
#[inline]
#[must_use]
pub const fn add(a: u8, b: u8) -> u8 {
    (a ^ b) & 0x0f
}

/// Multiplication in `GF(16) = F_2[x] / (x^4 + x + 1)`.
///
/// Branch-free carry-less multiply: each bit of `b` is expanded to a
/// full-width mask with `wrapping_sub` (passed through `black_box` so
/// LLVM cannot turn the loop-invariant scalar bits into unswitched
/// branches).
#[inline]
#[must_use]
pub const fn mul(a: u8, b: u8) -> u8 {
    let a = a & 0x0f;
    let b = b & 0x0f;
    let p = (a & core::hint::black_box(0u8.wrapping_sub(b & 1)))
        ^ ((a << 1) & core::hint::black_box(0u8.wrapping_sub((b >> 1) & 1)))
        ^ ((a << 2) & core::hint::black_box(0u8.wrapping_sub((b >> 2) & 1)))
        ^ ((a << 3) & core::hint::black_box(0u8.wrapping_sub((b >> 3) & 1)));
    let top = p & 0xf0;
    (p ^ (top >> 4) ^ (top >> 3)) & 0x0f
}

/// Multiplicative inverse in `GF(16)` (`0` maps to `0`).
///
/// Computed as `a^14 = a^2 · a^4 · a^8` by a fixed squaring chain —
/// branch-free, with no lookup indexed by the secret element. `0^14 = 0`
/// naturally.
#[inline]
#[must_use]
pub const fn inv(a: u8) -> u8 {
    let a2 = mul(a, a);
    let a4 = mul(a2, a2);
    let a8 = mul(a4, a4);
    mul(mul(a8, a4), a2)
}

/// Multiply 8 GF(16) elements stored in the low nibble of each byte of `b` by scalar `a`.
#[inline]
#[must_use]
const fn mul_fx8(a: u8, b: u64) -> u64 {
    let a = (a & 0x0f) as u64;
    let p = (b & core::hint::black_box(0u64.wrapping_sub(a & 1)))
        ^ ((b << 1) & core::hint::black_box(0u64.wrapping_sub((a >> 1) & 1)))
        ^ ((b << 2) & core::hint::black_box(0u64.wrapping_sub((a >> 2) & 1)))
        ^ ((b << 3) & core::hint::black_box(0u64.wrapping_sub((a >> 3) & 1)));
    let top = p & 0xf0f0_f0f0_f0f0_f0f0;
    (p ^ (top >> 4) ^ (top >> 3)) & 0x0f0f_0f0f_0f0f_0f0f
}

/// Multiply all 16 packed GF(16) nibbles in a `u64` limb by scalar `a`.
#[inline]
#[must_use]
pub const fn mul_limb(a: u8, limb: u64) -> u64 {
    let lo = mul_fx8(a, limb & 0x0f0f_0f0f_0f0f_0f0f);
    let hi = mul_fx8(a, (limb >> 4) & 0x0f0f_0f0f_0f0f_0f0f);
    lo | (hi << 4)
}

/// `dst[i] ^= mul_limb(scalar, src[i])` across `m_vec_limbs`.
///
/// The sweep is unconditional — a zero scalar still visits every limb
/// (each product is zero), so the loop never branches on the scalar.
#[inline]
pub fn mvec_mul_add(src: &[u64], scalar: u8, dst: &mut [u64]) {
    for (d, &s) in dst.iter_mut().zip(src) {
        *d ^= mul_limb(scalar, s);
    }
}

/// `dst[i] ^= src[i]` across `m_vec_limbs`.
#[inline]
pub fn mvec_add(src: &[u64], dst: &mut [u64]) {
    for (d, &s) in dst.iter_mut().zip(src) {
        *d ^= s;
    }
}

/// Decode `len` little-endian nibbles from `bytes` into `0..16` elements.
#[must_use]
pub fn decode_nibbles(bytes: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let b = bytes[i / 2];
        out.push(if i % 2 == 0 { b & 0x0f } else { b >> 4 });
    }
    out
}

/// Encode `0..16` elements into little-endian packed nibbles.
#[must_use]
pub fn encode_nibbles(vals: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; vals.len().div_ceil(2)];
    for (i, &v) in vals.iter().enumerate() {
        if i % 2 == 0 {
            out[i / 2] |= v & 0x0f;
        } else {
            out[i / 2] |= (v & 0x0f) << 4;
        }
    }
    out
}

/// Lagrange interpolation weights at `x = 0` for distinct nonzero `xs` in `GF(16)`.
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] if `xs` is empty, contains `0`, or has
/// duplicates or values `>= 16`.
pub fn lagrange_coefficients(xs: &[u8]) -> Result<Vec<u8>> {
    if xs.is_empty() || xs.len() > MAX_PARTIES {
        return Err(Error::InvalidConfig("participant count must be in 1..=15"));
    }
    for (i, &x) in xs.iter().enumerate() {
        if x == 0 || x >= 16 {
            return Err(Error::InvalidConfig("party index must be in 1..=15"));
        }
        if xs[i + 1..].contains(&x) {
            return Err(Error::InvalidConfig("duplicate party index"));
        }
    }
    let mut out = Vec::with_capacity(xs.len());
    for (i, &xi) in xs.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, &xj) in xs.iter().enumerate() {
            if i == j {
                continue;
            }
            num = mul(num, xj); // 0 - xj = xj in char 2
            den = mul(den, add(xi, xj));
        }
        out.push(mul(num, inv(den)));
    }
    Ok(out)
}

/// Shamir-share a slice of `GF(16)` elements across `1..=party_count` with
/// threshold `threshold` using fresh OS randomness.
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] or [`Error::Randomness`].
pub fn shamir_share_slice(
    secret: &[u8],
    threshold: usize,
    party_count: usize,
) -> Result<Vec<Vec<u8>>> {
    validate_roster(threshold, party_count)?;
    let degree = threshold - 1;
    let mut rand_bytes = vec![0u8; (secret.len() * degree).div_ceil(2)];
    if !rand_bytes.is_empty() {
        getrandom::fill(&mut rand_bytes).map_err(|e| Error::Randomness(e.to_string()))?;
    }
    let mut shares: Vec<Vec<u8>> = (0..party_count).map(|_| vec![0u8; secret.len()]).collect();
    let mut r_idx = 0usize;
    let mut coeffs = vec![0u8; degree];
    for (elem_idx, &s) in secret.iter().enumerate() {
        for c in &mut coeffs {
            let b = rand_bytes[r_idx / 2];
            *c = if r_idx.is_multiple_of(2) {
                b & 0x0f
            } else {
                b >> 4
            };
            r_idx += 1;
        }
        for (p, party_share) in shares.iter_mut().enumerate() {
            let x = (p + 1) as u8;
            // Horner evaluation: s + c_0*x + c_1*x^2 + ...
            let mut acc = 0u8;
            for &c in coeffs.iter().rev() {
                acc = add(mul(acc, x), c);
            }
            acc = add(mul(acc, x), s & 0x0f);
            party_share[elem_idx] = acc;
        }
    }
    Ok(shares)
}

/// Shamir-share a slice of packed `u64` limbs (`16` nibbles per limb) across
/// `1..=party_count` with threshold `threshold`.
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] or [`Error::Randomness`].
pub fn shamir_share_limbs(
    limbs: &[u64],
    threshold: usize,
    party_count: usize,
) -> Result<Vec<Vec<u64>>> {
    validate_roster(threshold, party_count)?;
    let degree = threshold - 1;
    let mut rand_bytes = vec![0u8; limbs.len() * degree * 8];
    if !rand_bytes.is_empty() {
        getrandom::fill(&mut rand_bytes).map_err(|e| Error::Randomness(e.to_string()))?;
    }
    let mut shares: Vec<Vec<u64>> = (0..party_count).map(|_| vec![0u64; limbs.len()]).collect();
    for (idx, &s_limb) in limbs.iter().enumerate() {
        for (p, party_share) in shares.iter_mut().enumerate() {
            let x = (p + 1) as u8;
            let mut acc = 0u64;
            for d in (0..degree).rev() {
                let off = (idx * degree + d) * 8;
                let c_limb =
                    u64::from_le_bytes(rand_bytes[off..off + 8].try_into().expect("8-byte chunk"));
                acc = mul_limb(x, acc) ^ c_limb;
            }
            party_share[idx] = mul_limb(x, acc) ^ s_limb;
        }
    }
    Ok(shares)
}

/// Validate `1 <= threshold <= party_count <= 15`.
pub fn validate_roster(threshold: usize, party_count: usize) -> Result<()> {
    if threshold == 0 || party_count == 0 || threshold > party_count || party_count > MAX_PARTIES {
        return Err(Error::InvalidConfig(
            "threshold and party_count must satisfy 1 <= threshold <= party_count <= 15",
        ));
    }
    Ok(())
}

/// Matrix multiplication over `GF(16)`: `C = A * B` where `A` is `rows x inner`
/// and `B` is `inner x cols` (row-major, one field element per byte).
///
/// The coefficient loop is unconditional: zero entries still multiply
/// through (the product is zero), so no branch depends on `A`'s values.
#[must_use]
pub fn mat_mul(a: &[u8], b: &[u8], rows: usize, inner: usize, cols: usize) -> Vec<u8> {
    debug_assert_eq!(a.len(), rows * inner);
    debug_assert_eq!(b.len(), inner * cols);
    let mut c = vec![0u8; rows * cols];
    for r in 0..rows {
        let a_row = &a[r * inner..(r + 1) * inner];
        let c_row = &mut c[r * cols..(r + 1) * cols];
        for (k, &aik) in a_row.iter().enumerate() {
            let b_row = &b[k * cols..(k + 1) * cols];
            for (dst, &bkj) in c_row.iter_mut().zip(b_row) {
                *dst ^= mul(aik, bkj);
            }
        }
    }
    c
}

/// Matrix-vector product `A * v` over `GF(16)`.
#[must_use]
pub fn mat_vec_mul(a: &[u8], v: &[u8], rows: usize, cols: usize) -> Vec<u8> {
    mat_mul(a, v, rows, cols, 1)
}

/// Element-wise XOR addition of two `GF(16)` slices.
#[must_use]
pub fn vec_add(a: &[u8], b: &[u8]) -> Vec<u8> {
    debug_assert_eq!(a.len(), b.len());
    a.iter().zip(b).map(|(&x, &y)| add(x, y)).collect()
}

/// Sample a uniform random `n` vector over `GF(16)`.
///
/// # Errors
///
/// Returns [`Error::Randomness`] if the OS RNG fails.
pub fn random_vec(len: usize) -> Result<Vec<u8>> {
    let mut bytes = vec![0u8; len.div_ceil(2)];
    getrandom::fill(&mut bytes).map_err(|e| Error::Randomness(e.to_string()))?;
    Ok(decode_nibbles(&bytes, len))
}

/// Sample a uniformly random invertible `dim x dim` matrix in `GL_dim(GF(16))`.
///
/// # Errors
///
/// Returns [`Error::Randomness`] if the OS RNG fails.
pub fn random_invertible_matrix(dim: usize) -> Result<Vec<u8>> {
    loop {
        let candidate = random_vec(dim * dim)?;
        if is_full_rank(&candidate, dim, dim) {
            return Ok(candidate);
        }
    }
}

/// Masked pivot search: the first unused row whose `col` entry is nonzero.
///
/// Returns `(row, found)`; `row` is only meaningful when `found` is set —
/// otherwise it is `0` and every caller masks its use.
fn select_pivot(a: &[u8], used: &[Choice], rows: usize, cols: usize, col: usize) -> (u32, Choice) {
    let mut found = Choice::from(0u8);
    let mut row = 0u32;
    for r in 0..rows {
        let take = a[r * cols + col].ct_ne(&0u8) & !used[r] & !found;
        row = u32::conditional_select(&row, &(r as u32), take);
        found |= take;
    }
    (row, found)
}

/// Check whether an `rows x cols` matrix over `GF(16)` has full row rank (`rows`).
///
/// Branch-free Gauss-Jordan elimination: every column is processed, the
/// pivot row is chosen by masked selection over all rows, and both the
/// row normalization and the elimination are written through constant-time
/// selects — no secret-dependent branch and no secret-indexed memory
/// access.
#[must_use]
pub fn is_full_rank(mat: &[u8], rows: usize, cols: usize) -> bool {
    let mut a = mat.to_vec();
    let mut used = vec![Choice::from(0u8); rows];
    let mut piv = vec![0u8; cols];
    let mut rank = 0u32;
    for col in 0..cols {
        let (pivot, found) = select_pivot(&a, &used, rows, cols, col);
        // Extract the chosen row into `piv` without indexing by `pivot`.
        for r in 0..rows {
            let hit = found & (r as u32).ct_eq(&pivot);
            for (c, slot) in piv.iter_mut().enumerate() {
                *slot = u8::conditional_select(slot, &a[r * cols + c], hit);
            }
        }
        // Normalize: multiply by inv(piv[col]) when a pivot was found,
        // otherwise by 1 (a no-op).
        let scale = u8::conditional_select(&1u8, &inv(piv[col]), found);
        for slot in &mut piv {
            *slot = mul(*slot, scale);
        }
        // Write the normalized pivot row back and eliminate every row.
        for r in 0..rows {
            let is_pivot = found & (r as u32).ct_eq(&pivot);
            let factor = u8::conditional_select(&0u8, &a[r * cols + col], found & !is_pivot);
            for c in 0..cols {
                let eliminated = a[r * cols + c] ^ mul(factor, piv[c]);
                a[r * cols + c] = u8::conditional_select(&eliminated, &piv[c], is_pivot);
            }
            used[r] |= is_pivot;
        }
        rank += u32::from(found.unwrap_u8());
    }
    rank as usize == rows
}

/// Solve `A * x = y` over `GF(16)` where `A` is `rows x cols` (`cols >= rows`),
/// setting free variables to `0`. Returns `None` if `rank(A) < rows`.
///
/// Branch-free Gauss-Jordan elimination with the same masked pivot-row
/// construction as [`is_full_rank`]; the final scatter into `x` is a
/// masked select over all columns, so no memory access is indexed by a
/// secret-derived pivot position.
#[must_use]
pub fn solve_linear_system(a_in: &[u8], y_in: &[u8], rows: usize, cols: usize) -> Option<Vec<u8>> {
    debug_assert_eq!(a_in.len(), rows * cols);
    debug_assert_eq!(y_in.len(), rows);
    let mut a = a_in.to_vec();
    let mut y = y_in.to_vec();
    let mut used = vec![Choice::from(0u8); rows];
    let mut pivot_col_of_row = vec![0u32; rows];
    let mut piv = vec![0u8; cols];
    let mut rank = 0u32;
    for col in 0..cols {
        let (pivot, found) = select_pivot(&a, &used, rows, cols, col);
        for r in 0..rows {
            let hit = found & (r as u32).ct_eq(&pivot);
            for (c, slot) in piv.iter_mut().enumerate() {
                *slot = u8::conditional_select(slot, &a[r * cols + c], hit);
            }
        }
        let mut piv_y = 0u8;
        for (r, &yr) in y.iter().enumerate().take(rows) {
            let hit = found & (r as u32).ct_eq(&pivot);
            piv_y = u8::conditional_select(&piv_y, &yr, hit);
        }
        let scale = u8::conditional_select(&1u8, &inv(piv[col]), found);
        for slot in &mut piv {
            *slot = mul(*slot, scale);
        }
        piv_y = mul(piv_y, scale);

        for r in 0..rows {
            let is_pivot = found & (r as u32).ct_eq(&pivot);
            let factor = u8::conditional_select(&0u8, &a[r * cols + col], found & !is_pivot);
            for c in 0..cols {
                let eliminated = a[r * cols + c] ^ mul(factor, piv[c]);
                a[r * cols + c] = u8::conditional_select(&eliminated, &piv[c], is_pivot);
            }
            let y_eliminated = y[r] ^ mul(factor, piv_y);
            y[r] = u8::conditional_select(&y_eliminated, &piv_y, is_pivot);
            used[r] |= is_pivot;
            pivot_col_of_row[r] =
                u32::conditional_select(&pivot_col_of_row[r], &(col as u32), is_pivot);
        }
        rank += u32::from(found.unwrap_u8());
    }

    if (rank as usize) < rows {
        return None;
    }

    let mut x = vec![0u8; cols];
    for r in 0..rows {
        for (c, slot) in x.iter_mut().enumerate().take(cols) {
            let hit = (c as u32).ct_eq(&pivot_col_of_row[r]);
            *slot = u8::conditional_select(slot, &y[r], hit);
        }
    }
    Some(x)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf16_field_axioms_and_limb_mul() {
        // Expected inverses, pinned against the reference polynomial.
        let inv_expected: [u8; 16] = [0, 1, 9, 14, 13, 11, 7, 6, 15, 2, 12, 5, 10, 4, 3, 8];
        for a in 0..16u8 {
            assert_eq!(inv(a), inv_expected[a as usize], "inv({a})");
            assert_eq!(inv(a) & 0x0f, inv(a), "inv({a}) stays in the field");
            if a != 0 {
                assert_eq!(mul(a, inv(a)), 1);
            }
            for b in 0..16u8 {
                assert_eq!(mul(a, b), mul(b, a));
                let limb = u64::from(b) | (u64::from(b) << 4) | (u64::from(b) << 60);
                let prod = mul_limb(a, limb);
                let expected = u64::from(mul(a, b));
                assert_eq!(prod & 0x0f, expected);
                assert_eq!((prod >> 4) & 0x0f, expected);
                assert_eq!((prod >> 60) & 0x0f, expected);
            }
        }
    }

    #[test]
    fn shamir_reconstructs_for_arbitrary_subsets() {
        let secret: Vec<u8> = (0..64).map(|i| (i % 16) as u8).collect();
        let shares = shamir_share_slice(&secret, 3, 7).expect("share");
        let subset = [1usize, 4, 6];
        let xs: Vec<u8> = subset.iter().map(|&i| (i + 1) as u8).collect();
        let lambdas = lagrange_coefficients(&xs).expect("lagrange");
        let mut rec = vec![0u8; secret.len()];
        for (&idx, &lam) in subset.iter().zip(&lambdas) {
            for (dst, &s) in rec.iter_mut().zip(&shares[idx]) {
                *dst ^= mul(lam, s);
            }
        }
        assert_eq!(rec, secret);
    }

    #[test]
    fn linear_solve_round_trips() {
        let m = 16;
        let cols = 18;
        let a = random_invertible_matrix(m).expect("inv");
        let mut rect = vec![0u8; m * cols];
        for r in 0..m {
            rect[r * cols..r * cols + m].copy_from_slice(&a[r * m..(r + 1) * m]);
        }
        let y = random_vec(m).expect("y");
        let x = solve_linear_system(&rect, &y, m, cols).expect("solve");
        assert_eq!(mat_vec_mul(&rect, &x, m, cols), y);
    }

    #[test]
    fn rank_deficient_and_edge_cases() {
        // 2x2 zero matrix: rank 0.
        assert!(!is_full_rank(&[0u8; 4], 2, 2));
        assert_eq!(solve_linear_system(&[0u8; 4], &[1, 0], 2, 2), None);
        // Identity is full rank and inverts trivially.
        let id = [1u8, 0, 0, 1];
        assert!(is_full_rank(&id, 2, 2));
        assert_eq!(
            solve_linear_system(&id, &[0xA, 0xB], 2, 2),
            Some(vec![0xA, 0xB])
        );
        // Duplicate rows have rank 1.
        let dup = [1u8, 2, 1, 2];
        assert!(!is_full_rank(&dup, 2, 2));
        assert_eq!(solve_linear_system(&dup, &[1, 1], 2, 2), None);
        // A zero column does not prevent full row rank.
        let zero_col = [1u8, 0, 0, 0, 1, 0];
        assert!(is_full_rank(&zero_col, 2, 3));
        assert_eq!(
            solve_linear_system(&zero_col, &[3, 4], 2, 3),
            Some(vec![3, 4, 0])
        );
        // Underdetermined single row: free variable set to zero.
        assert_eq!(solve_linear_system(&[1, 2], &[7], 1, 2), Some(vec![7, 0]));
        // Empty matrices.
        assert!(is_full_rank(&[], 0, 5));
        assert_eq!(solve_linear_system(&[], &[], 0, 3), Some(vec![0, 0, 0]));
    }

    /// Straightforward Gaussian elimination used only as the oracle for
    /// the masked implementation.
    fn reference_solve(a_in: &[u8], y_in: &[u8], rows: usize, cols: usize) -> Option<Vec<u8>> {
        let mut a = a_in.to_vec();
        let mut y = y_in.to_vec();
        let mut pivot_cols = Vec::new();
        let mut pivot_row = 0usize;
        for col in 0..cols {
            if pivot_row == rows {
                break;
            }
            let Some(found) = (pivot_row..rows).find(|&r| a[r * cols + col] != 0) else {
                continue;
            };
            if found != pivot_row {
                for c in col..cols {
                    a.swap(pivot_row * cols + c, found * cols + c);
                }
                y.swap(pivot_row, found);
            }
            let inv_p = inv(a[pivot_row * cols + col]);
            for c in col..cols {
                a[pivot_row * cols + c] = mul(a[pivot_row * cols + c], inv_p);
            }
            y[pivot_row] = mul(y[pivot_row], inv_p);
            for r in 0..rows {
                if r == pivot_row {
                    continue;
                }
                let factor = a[r * cols + col];
                if factor != 0 {
                    for c in col..cols {
                        let pv = a[pivot_row * cols + c];
                        a[r * cols + c] ^= mul(factor, pv);
                    }
                    y[r] ^= mul(factor, y[pivot_row]);
                }
            }
            pivot_cols.push(col);
            pivot_row += 1;
        }
        if pivot_row < rows {
            return None;
        }
        let mut x = vec![0u8; cols];
        for (r, &col) in pivot_cols.iter().enumerate() {
            x[col] = y[r];
        }
        Some(x)
    }

    #[test]
    fn masked_elimination_matches_reference_solver() {
        let mut seed = 0x1234_5678u32;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for rows in 0..=5usize {
            for cols in 0..=6usize {
                for _ in 0..40 {
                    let a: Vec<u8> = (0..rows * cols).map(|_| (next() & 0x0f) as u8).collect();
                    let y: Vec<u8> = (0..rows).map(|_| (next() & 0x0f) as u8).collect();
                    let reference = reference_solve(&a, &y, rows, cols);
                    assert_eq!(
                        is_full_rank(&a, rows, cols),
                        reference.is_some(),
                        "rank mismatch: {rows}x{cols} {a:?}"
                    );
                    assert_eq!(
                        solve_linear_system(&a, &y, rows, cols),
                        reference,
                        "solve mismatch: {rows}x{cols} {a:?} y={y:?}"
                    );
                }
            }
        }
    }
}
