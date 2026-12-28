//! ML-DSA `Decompose`, `MakeHint` and norm-bound circuits over `Z_q`.
//!
//! Every polynomial is processed in 64-coefficient bit-sliced batches:
//! additive shares over `Z_q` are converted to 23-bit Boolean shares by
//! [`a2b_64`] (`daBits`/Beaver adder), then `FIPS 204` Algorithm 36
//! (`Decompose`) and the rejection predicates are evaluated as Boolean
//! circuits whose only public output is the bits the signature publishes
//! (`w1`, the hint, and the acceptance bit).
//!
//! The circuits are exact: differential tests against the plaintext
//! implementations in [`crate::poly`] cover both parameter-set moduli
//! (`2γ₂ = (q−1)/44` for ML-DSA-44 and `(q−1)/16` for ML-DSA-65/87),
//! including the `q − 1` edge case. They are generic over the
//! [`BooleanBackend`] (semi-honest XOR sharing or SPDZ-authenticated lanes).

use crate::error::{Error, Result};
use crate::mpc::backend::{BoolShare, BooleanBackend};
use crate::mpc::circuit::{
    Q_BITS, SlicedBits, const_sliced, mpc_add, mpc_add_const, mpc_eq_const, mpc_lt, mpc_mux,
    mpc_or_reduce, mpc_sub_const, not, open_lanes, open_planes, unpack_values, xor_const,
    zero_sliced,
};
use crate::params::Params;
use crate::poly::{N, Poly, Q, bit_len};

/// `(r1, r0)` high/low output of the bit-sliced `Decompose` circuit.
pub(crate) type DecomposeBits<W> = (SlicedBits<W>, SlicedBits<W>);

/// Number of 64-coefficient lanes in one polynomial.
pub(crate) const CHUNKS_PER_POLY: usize = N / 64;

/// Pack 64 additive-share coefficients (one party's) into a `SlicedBits`
/// whose owning party is `owner`.
///
/// # Errors
///
/// Propagates preprocessing randomness failures from the backend.
fn pack_party<B: BooleanBackend>(
    values: &[u32],
    owner: usize,
    be: &B,
) -> Result<SlicedBits<B::Word>> {
    let n = be.party_count();
    let mut s: SlicedBits<B::Word> = zero_sliced(Q_BITS, n);
    for (bit, plane) in s.iter_mut().enumerate() {
        let word = values.iter().enumerate().fold(0u64, |acc, (lane, &v)| {
            acc | (((u64::from(v) >> bit) & 1) << lane)
        });
        let shares = be.owner_share(owner, word)?;
        for (p, slot) in plane.iter_mut().enumerate() {
            *slot = shares[p].clone();
        }
    }
    Ok(s)
}

/// Convert 64 additive shares modulo `q` into 23-bit Boolean shares of
/// `(Σ_p share_p) mod q`.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] on a party-count mismatch or propagates
/// backend gate errors.
pub(crate) fn a2b_64<B: BooleanBackend>(
    shares: &[&[u32]],
    be: &mut B,
) -> Result<SlicedBits<B::Word>> {
    let n = be.party_count();
    if shares.len() != n {
        return Err(Error::RosterConfig("party count mismatch"));
    }
    if shares.iter().any(|s| s.len() != 64) {
        return Err(Error::MalformedShare("a2b batch must hold 64 lanes"));
    }

    let mut acc = pack_party(shares[0], 0, be)?;
    for (p, vals) in shares.iter().enumerate().skip(1) {
        let rhs = pack_party(vals, p, be)?;
        // Two values in `[0, q)` sum to `< 2q < 2^24`: a 24-bit adder suffices.
        let sum = mpc_add(&acc, &rhs, be)?;
        let (diff, borrow) = mpc_sub_const(&sum, u64::from(Q), be)?;
        acc = mpc_mux(&borrow, &sum[..Q_BITS], &diff[..Q_BITS], be)?;
    }
    Ok(acc)
}

/// Convert a polynomial vector's additive shares into bit-sliced Boolean
/// shares, one `SlicedBits` per 64-coefficient chunk.
///
/// `shares[party][poly][coeff]`; the output has `polys * 4` entries.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] on a party-count mismatch or propagates
/// backend gate errors.
pub(crate) fn a2b_polys<B: BooleanBackend>(
    shares: &[Vec<Poly>],
    be: &mut B,
) -> Result<Vec<SlicedBits<B::Word>>> {
    let n = be.party_count();
    if shares.len() != n {
        return Err(Error::RosterConfig("party count mismatch"));
    }
    let polys = shares[0].len();
    let mut out = Vec::with_capacity(polys * CHUNKS_PER_POLY);
    for poly_idx in 0..polys {
        for chunk in 0..CHUNKS_PER_POLY {
            let base = chunk * 64;
            let slices: Vec<&[u32]> = shares
                .iter()
                .map(|party| &party[poly_idx][base..base + 64])
                .collect();
            out.push(a2b_64(&slices, be)?);
        }
    }
    Ok(out)
}

/// Bit-sliced FIPS 204 Algorithm 36 `Decompose` on 64 shared coefficients.
///
/// Returns `(r1, r0)`: `r1` is `params.w1_bits` wide, `r0` is a 23-bit
/// field-representation share (negative low bits stored as `q − |r0|`).
///
/// # Errors
///
/// Returns [`Error::MalformedShare`] on a wrong operand width or propagates
/// backend gate errors.
pub(crate) fn decompose_64<B: BooleanBackend>(
    x: &SlicedBits<B::Word>,
    params: &Params,
    be: &mut B,
) -> Result<DecomposeBits<B::Word>> {
    let n = be.party_count();
    if x.len() != Q_BITS {
        return Err(Error::MalformedShare("decompose operand must be 23 bits"));
    }
    let q = u64::from(Q);
    let m = u64::from(params.two_gamma2);
    let big_m = (q - 1) / m; // 44 for ML-DSA-44, 16 for ML-DSA-65/87
    let j_max = bit_len(u32::try_from(big_m).expect("fits u32")) - 1;
    let r1_width = 6usize;

    // Restoring long division x = m * quotient + remainder.
    let mut rem = x.clone();
    let mut quotient: Vec<Vec<B::Word>> = vec![vec![B::Word::default(); n]; j_max + 1];
    for j in (0..=j_max).rev() {
        let (diff, borrow) = mpc_sub_const(&rem, m << j, be)?;
        let ge = not(&borrow, be); // rem >= m * 2^j
        rem = mpc_mux(&ge, &diff, &rem, be)?;
        quotient[j] = ge;
    }

    // `raw = rem` in `[0, m)`; `too_high = raw >= m/2 + 1`.
    let (_, borrow) = mpc_sub_const(&rem, m / 2 + 1, be)?;
    let too_high = not(&borrow, be);

    // `r0 = too_high ? raw + (q − m) : raw`, both field reps in `[0, q)`.
    let neg = mpc_add_const(&rem, q - m, be)?;
    let r0 = mpc_mux(&too_high, &neg[..Q_BITS], &rem, be)?;

    // `r1_pre = quotient + too_high`; the `q − 1` edge case is
    // `m * r1_pre == q − 1`, i.e. `r1_pre == (q − 1)/m`.
    let mut q_ext: SlicedBits<B::Word> = zero_sliced(r1_width, n);
    for (j, bit) in quotient.iter().enumerate() {
        q_ext[j] = bit.clone();
    }
    let mut th: SlicedBits<B::Word> = zero_sliced(r1_width, n);
    th[0] = too_high;
    let r1_sum = mpc_add(&q_ext, &th, be)?;
    let r1_pre: SlicedBits<B::Word> = r1_sum[..r1_width].to_vec();
    let edge = mpc_eq_const(&r1_pre, big_m, be)?;

    let zero_r1: SlicedBits<B::Word> = zero_sliced(r1_width, n);
    let r1_full = mpc_mux(&edge, &zero_r1, &r1_pre, be)?;
    let r1 = r1_full[..params.w1_bits].to_vec();

    // `r0' = edge ? (r0 − 1 mod q) : r0`.
    let (dec, borrow) = mpc_sub_const(&r0, 1, be)?;
    let qm1 = const_sliced(q - 1, Q_BITS, be);
    let r0_dec = mpc_mux(&borrow, &qm1, &dec, be)?;
    let r0 = mpc_mux(&edge, &r0_dec, &r0, be)?;

    Ok((r1, r0))
}

/// Bit-sliced `MakeHint` on 64 shared coefficients:
/// `1` (lane-wise) iff `r1_a != r1_b`.
///
/// # Errors
///
/// Returns [`Error::MalformedShare`] on operand-width mismatch or propagates
/// backend gate errors.
pub(crate) fn hint_64<B: BooleanBackend>(
    r1_a: &SlicedBits<B::Word>,
    r1_b: &SlicedBits<B::Word>,
    be: &mut B,
) -> Result<Vec<B::Word>> {
    let n = be.party_count();
    if r1_a.len() != r1_b.len() {
        return Err(Error::MalformedShare("hint operand width mismatch"));
    }
    let planes: Vec<Vec<B::Word>> = r1_a
        .iter()
        .zip(r1_b)
        .map(|(pa, pb)| (0..n).map(|p| pa[p].share_xor(&pb[p])).collect())
        .collect();
    mpc_or_reduce(&planes, be)
}

/// `1` (lane-wise) iff the centered absolute value of the shared field
/// element is `< bound` (`‖·‖∞ < bound` per coefficient).
///
/// # Errors
///
/// Returns [`Error::MalformedShare`] on a wrong operand width or propagates
/// backend gate errors.
pub(crate) fn norm_bound_64<B: BooleanBackend>(
    x: &SlicedBits<B::Word>,
    bound: u32,
    be: &mut B,
) -> Result<Vec<B::Word>> {
    if x.len() != Q_BITS {
        return Err(Error::MalformedShare("norm operand must be 23 bits"));
    }
    // `neg = q − x` as a 23-bit value: `(~x) + (q + 1)` mod 2^23.
    let not_x = xor_const(x, u64::MAX, be);
    let neg_all = mpc_add_const(&not_x, u64::from(Q) + 1, be)?;
    let neg = neg_all[..Q_BITS].to_vec();
    // `abs = min(x, q − x)`.
    let lt = mpc_lt(&neg, x, be)?;
    let abs = mpc_mux(&lt, &neg, x, be)?;
    let (_, borrow) = mpc_sub_const(&abs, u64::from(bound), be)?;
    Ok(borrow)
}

/// Open bit-sliced chunks into public polynomials (`polys` polynomials,
/// 4 chunks each, `width`-bit values).
pub(crate) fn open_polys<B: BooleanBackend>(
    chunks: &[SlicedBits<B::Word>],
    width: usize,
    polys: usize,
    be: &mut B,
) -> Vec<Poly> {
    let mut out = vec![[0u32; N]; polys];
    for (idx, chunk) in chunks.iter().enumerate() {
        let opened = open_planes(chunk, be);
        let values = unpack_values(&opened, 64, width);
        let poly = idx / CHUNKS_PER_POLY;
        let base = (idx % CHUNKS_PER_POLY) * 64;
        out[poly][base..base + 64].copy_from_slice(&values);
    }
    out
}

/// Open 1-bit lane chunks into public hint polynomials.
pub(crate) fn open_hint<B: BooleanBackend>(
    chunks: &[Vec<B::Word>],
    polys: usize,
    be: &mut B,
) -> Vec<Vec<bool>> {
    let mut out = vec![vec![false; N]; polys];
    for (idx, chunk) in chunks.iter().enumerate() {
        let word = open_lanes(chunk, be);
        let poly = idx / CHUNKS_PER_POLY;
        let base = (idx % CHUNKS_PER_POLY) * 64;
        for lane in 0..64 {
            out[poly][base + lane] = (word >> lane) & 1 == 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mpc::beaver::LaneBeaverPool;
    use crate::mpc::circuit::open_planes;
    use crate::poly::{centered_abs, decompose_m, make_hint_m};
    use ml_dsa::{MlDsa44, MlDsa65};

    fn test_values(seed: u32, count: usize) -> Vec<u32> {
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            // xorshift-like spread over [0, q).
            let v = seed
                .wrapping_mul(2_654_435_761)
                .wrapping_add((i as u32).wrapping_mul(97_531_249));
            out.push(v % Q);
        }
        out
    }

    fn additive_shares(values: &[u32], n: usize) -> Vec<Vec<u32>> {
        let mut shares = vec![vec![0u32; values.len()]; n];
        for (i, &v) in values.iter().enumerate() {
            let mut sum = 0u32;
            for (p, share) in shares.iter_mut().enumerate().take(n - 1) {
                let s = (u32::try_from(i + 1)
                    .expect("fits u32")
                    .wrapping_mul(7919)
                    .wrapping_add(
                        u32::try_from(p + 1)
                            .expect("fits u32")
                            .wrapping_mul(104_729),
                    ))
                .wrapping_mul(37)
                    % Q;
                share[i] = s;
                sum = crate::poly::add(sum, s);
            }
            shares[n - 1][i] = crate::poly::sub(v, sum);
        }
        shares
    }

    fn boundary_values(params: &Params, seed: u32) -> Vec<u32> {
        let m = params.two_gamma2;
        let big_m = (Q - 1) / m;
        let mut values = vec![
            0,
            1,
            Q - 1,
            Q - 2,
            m,
            m - 1,
            m / 2,
            m / 2 + 1,
            m / 2 + 2,
            m + m / 2,
            m + m / 2 + 1,
            2 * m,
            2 * m - 1,
            // `r1_pre == (q−1)/2γ2` through the `too_high` branch (the edge case).
            big_m * m - m / 2 + 1,
            big_m * m - 1,
        ];
        values.extend(test_values(seed, 64 - values.len()));
        assert_eq!(values.len(), 64);
        values
    }

    /// Both party-count parities are covered: XOR-share negation and constant
    /// handling must not depend on `n` being odd (the original `mpc_sub` bug).
    const PARTY_COUNTS: [usize; 4] = [2, 3, 4, 5];

    #[test]
    fn a2b_and_decompose_match_plaintext_for_both_moduli() {
        for n in PARTY_COUNTS {
            let mut pool = LaneBeaverPool::generate(n, 4096).expect("pool");
            for (params, seed) in [
                (Params::of::<MlDsa44>(), 11u32),
                (Params::of::<MlDsa65>(), 37u32),
            ] {
                let values = boundary_values(&params, seed);
                let shares = additive_shares(&values, n);
                let slices: Vec<&[u32]> = shares.iter().map(|s| s.as_slice()).collect();
                let x = a2b_64(&slices, &mut pool).expect("a2b");
                let (r1, r0) = decompose_64(&x, &params, &mut pool).expect("decompose");
                let r1_open = open_planes(&r1, &mut pool);
                let r0_open = open_planes(&r0, &mut pool);
                let r1_vals = unpack_values(&r1_open, 64, params.w1_bits);
                let r0_vals = unpack_values(&r0_open, 64, Q_BITS);
                for (i, &v) in values.iter().enumerate() {
                    let (want_r1, want_r0) = decompose_m(v, params.two_gamma2);
                    assert_eq!(r1_vals[i], want_r1, "r1 mismatch at x={v}, n={n}");
                    assert_eq!(r0_vals[i], want_r0, "r0 mismatch at x={v}, n={n}");
                }
            }
        }
    }

    #[test]
    fn norm_bound_and_hint_match_plaintext() {
        let params = Params::of::<MlDsa44>();
        let bound = params.gamma2_minus_beta;
        let mut values = vec![
            0,
            1,
            bound - 1,
            bound,
            bound + 1,
            Q - bound - 1,
            Q - bound,
            Q - bound + 1,
            Q - 1,
            Q - 2,
            bound / 2,
            Q - bound / 2,
            params.gamma2,
            Q - params.gamma2,
        ];
        values.extend(test_values(53, 64 - values.len()));

        for n in PARTY_COUNTS {
            let shares = additive_shares(&values, n);
            let slices: Vec<&[u32]> = shares.iter().map(|s| s.as_slice()).collect();
            let mut pool = LaneBeaverPool::generate(n, 4096).expect("pool");
            let x = a2b_64(&slices, &mut pool).expect("a2b");
            let ok = norm_bound_64(&x, bound, &mut pool).expect("norm");
            let ok_word = open_planes(&[ok], &mut pool)[0];
            for (i, &v) in values.iter().enumerate() {
                let want = centered_abs(v) < bound;
                assert_eq!(
                    (ok_word >> i) & 1 == 1,
                    want,
                    "norm mismatch at x={v}, n={n}"
                );
            }

            let (r1, _) = decompose_64(&x, &params, &mut pool).expect("decompose");
            let shifted: Vec<u32> = values
                .iter()
                .map(|&v| crate::poly::add(v, 12_345))
                .collect();
            let shares2 = additive_shares(&shifted, n);
            let slices2: Vec<&[u32]> = shares2.iter().map(|s| s.as_slice()).collect();
            let x2 = a2b_64(&slices2, &mut pool).expect("a2b");
            let (r1_b, _) = decompose_64(&x2, &params, &mut pool).expect("decompose");
            let h = hint_64(&r1, &r1_b, &mut pool).expect("hint");
            let h_word = open_planes(&[h], &mut pool)[0];
            for (i, &v) in values.iter().enumerate() {
                let want = make_hint_m(12_345, v, params.two_gamma2);
                assert_eq!(
                    (h_word >> i) & 1 == 1,
                    want,
                    "hint mismatch at x={v}, n={n}"
                );
            }
        }
    }
}
