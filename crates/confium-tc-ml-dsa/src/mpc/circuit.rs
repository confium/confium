//! Bit-sliced Boolean-MPC gates over 64-lane `u64` words.
//!
//! `SlicedBits[bit][party]` holds bit `bit` of 64 independent secret
//! values in the 64 bit-lanes of a `u64`, XOR-shared across parties.
//! Every gate below operates on 64 coefficients at once; an AND costs one
//! Beaver triple regardless of the number of lanes.
//!
//! Shares are XOR-additive Boolean shares (semi-honest model — see
//! `docs/FULL-MPC-RESEARCH.md`). "Opening" is implemented in the
//! simulator by XOR-summing the parties' shares.

use crate::error::{Error, Result};
use crate::mpc::beaver::LaneBeaverPool;

/// Bit-width of a canonical `Z_q` coefficient (`q = 8380417 < 2^23`).
pub(crate) const Q_BITS: usize = 23;

/// A bit-sliced shared vector: `planes[bit][party]` is one `u64` holding
/// bit `bit` of 64 values in its 64 bit-lanes.
pub(crate) type SlicedBits = Vec<Vec<u64>>;

/// All-zero `SlicedBits` of the given width.
pub(crate) fn zero_sliced(width: usize, n: usize) -> SlicedBits {
    vec![vec![0u64; n]; width]
}

/// Public constant `val` as a `SlicedBits`: party 0 holds the set bits on
/// every lane (the XOR of all parties equals the constant on every lane).
pub(crate) fn const_sliced(val: u64, width: usize, n: usize) -> SlicedBits {
    let mut out = zero_sliced(width, n);
    for (bit, plane) in out.iter_mut().enumerate() {
        if (val >> bit) & 1 == 1 {
            plane[0] = u64::MAX;
        }
    }
    out
}

/// XOR a public constant into a shared value (free wiring).
pub(crate) fn xor_const(a: &SlicedBits, val: u64) -> SlicedBits {
    let mut out = a.clone();
    for (bit, plane) in out.iter_mut().enumerate() {
        if (val >> bit) & 1 == 1 {
            plane[0] ^= u64::MAX;
        }
    }
    out
}

/// Bitwise NOT of a lane-bit vector (free wiring).
pub(crate) fn not(bits: &[u64]) -> Vec<u64> {
    let mut out = bits.to_vec();
    if let Some(first) = out.first_mut() {
        *first ^= u64::MAX;
    }
    out
}

/// Bit-sliced ripple-carry adder of two `w`-bit values (`w + 1`-bit output).
///
/// One AND per bit (`carry' = carry ^ ((a ^ carry) & (b ^ carry))`).
///
/// # Errors
///
/// Propagates Beaver pool errors.
pub(crate) fn mpc_add(
    a: &SlicedBits,
    b: &SlicedBits,
    pool: &mut LaneBeaverPool,
) -> Result<SlicedBits> {
    let w = a.len();
    let n = pool.party_count();
    if b.len() != w {
        return Err(Error::MalformedShare("adder operand width mismatch"));
    }
    let mut out = zero_sliced(w + 1, n);
    let mut carry = vec![0u64; n];
    for bit in 0..w {
        for p in 0..n {
            out[bit][p] = a[bit][p] ^ b[bit][p] ^ carry[p];
        }
        if bit == 0 {
            carry = pool.and_one(&a[0], &b[0])?;
        } else {
            let ac: Vec<u64> = (0..n).map(|p| a[bit][p] ^ carry[p]).collect();
            let bc: Vec<u64> = (0..n).map(|p| b[bit][p] ^ carry[p]).collect();
            let prod = pool.and_one(&ac, &bc)?;
            for p in 0..n {
                carry[p] ^= prod[p];
            }
        }
    }
    out[w] = carry;
    Ok(out)
}

/// Add a public constant `c` to a `w`-bit shared value (`w + 1`-bit output).
///
/// # Errors
///
/// Propagates Beaver pool errors.
pub(crate) fn mpc_add_const(
    a: &SlicedBits,
    c: u64,
    pool: &mut LaneBeaverPool,
) -> Result<SlicedBits> {
    let b = const_sliced(c, a.len(), pool.party_count());
    mpc_add(a, &b, pool)
}

/// Subtract public constant `c` from a `w`-bit shared value using two's
/// complement, returning `(diff, borrow)` where `borrow == 1` iff `a < c`.
///
/// # Errors
///
/// Propagates Beaver pool errors.
pub(crate) fn mpc_sub_const(
    a: &SlicedBits,
    c: u64,
    pool: &mut LaneBeaverPool,
) -> Result<(SlicedBits, Vec<u64>)> {
    let w = a.len();
    if w == 0 || w >= 64 {
        return Err(Error::MalformedShare("unsupported subtractor width"));
    }
    let mask = (1u64 << w) - 1;
    let neg_c = c.wrapping_neg() & mask;
    let mut sum = mpc_add_const(a, neg_c, pool)?;
    let mut borrow = sum.pop().expect("carry bit");
    borrow[0] ^= u64::MAX;
    Ok((sum, borrow))
}

/// Bit-sliced ripple-borrow subtractor of two `w`-bit shared values
/// (`w`-bit diff, final borrow `1` iff `a < b`).
///
/// One AND per bit on the majority form
/// `borrow' = maj(~a, b, borrow) = borrow ^ ((~a ^ borrow) & (b ^ borrow))`.
///
/// # Errors
///
/// Propagates Beaver pool errors.
pub(crate) fn mpc_sub(
    a: &SlicedBits,
    b: &SlicedBits,
    pool: &mut LaneBeaverPool,
) -> Result<(SlicedBits, Vec<u64>)> {
    let w = a.len();
    let n = pool.party_count();
    if b.len() != w {
        return Err(Error::MalformedShare("subtractor operand width mismatch"));
    }
    let mut out = zero_sliced(w, n);
    let mut borrow = vec![0u64; n];
    for bit in 0..w {
        for p in 0..n {
            out[bit][p] = a[bit][p] ^ b[bit][p] ^ borrow[p];
        }
        // `~a` flips only lane-party 0's share: XOR of all shares negates for
        // any party count. Flipping every share would only negate for odd `n`.
        let mut not_a: Vec<u64> = a[bit].clone();
        not_a[0] ^= u64::MAX;
        let lhs: Vec<u64> = (0..n).map(|p| not_a[p] ^ borrow[p]).collect();
        let rhs: Vec<u64> = (0..n).map(|p| b[bit][p] ^ borrow[p]).collect();
        let prod = pool.and_one(&lhs, &rhs)?;
        for p in 0..n {
            borrow[p] ^= prod[p];
        }
    }
    Ok((out, borrow))
}

/// `1` (lane-wise) iff `a < b` for two `w`-bit shared values.
///
/// # Errors
///
/// Propagates Beaver pool errors.
pub(crate) fn mpc_lt(
    a: &SlicedBits,
    b: &SlicedBits,
    pool: &mut LaneBeaverPool,
) -> Result<Vec<u64>> {
    Ok(mpc_sub(a, b, pool)?.1)
}

/// Oblivious lane-wise mux: `sel ? if_true : if_false` over `w` bits
/// (`w` triples, one round).
///
/// # Errors
///
/// Propagates Beaver pool errors.
pub(crate) fn mpc_mux(
    sel: &[u64],
    if_true: &[Vec<u64>],
    if_false: &[Vec<u64>],
    pool: &mut LaneBeaverPool,
) -> Result<SlicedBits> {
    let w = if_true.len();
    let n = pool.party_count();
    if if_false.len() != w {
        return Err(Error::MalformedShare("mux operand width mismatch"));
    }
    let mut sel_mat = vec![vec![0u64; w]; n];
    let mut diff_mat = vec![vec![0u64; w]; n];
    for p in 0..n {
        for bit in 0..w {
            sel_mat[p][bit] = sel[p];
            diff_mat[p][bit] = if_true[bit][p] ^ if_false[bit][p];
        }
    }
    let masked = pool.and_lanes(&sel_mat, &diff_mat)?;
    let mut out = zero_sliced(w, n);
    for (bit, plane) in out.iter_mut().enumerate() {
        for (p, dst) in plane.iter_mut().enumerate() {
            *dst = if_false[bit][p] ^ masked[p][bit];
        }
    }
    Ok(out)
}

/// OR-reduce lane-wise 1-bit values (`b0 | b1 | ...`).
///
/// # Errors
///
/// Returns [`Error::MalformedShare`] on an empty list or propagates pool errors.
pub(crate) fn mpc_or_reduce(planes: &[Vec<u64>], pool: &mut LaneBeaverPool) -> Result<Vec<u64>> {
    let first = planes
        .first()
        .ok_or(Error::MalformedShare("empty OR-reduce"))?;
    let mut acc = first.clone();
    for b in &planes[1..] {
        let prod = pool.and_one(&acc, b)?;
        for p in 0..acc.len() {
            acc[p] ^= b[p] ^ prod[p];
        }
    }
    Ok(acc)
}

/// `1` (lane-wise) iff the `w`-bit shared value equals public constant `c`.
///
/// # Errors
///
/// Propagates Beaver pool errors.
pub(crate) fn mpc_eq_const(a: &SlicedBits, c: u64, pool: &mut LaneBeaverPool) -> Result<Vec<u64>> {
    let diff = xor_const(a, c);
    let or = mpc_or_reduce(&diff, pool)?;
    Ok(not(&or))
}

/// AND of every bit across `chunks` and across all 64 lanes; the result is
/// in lane 0.
///
/// # Errors
///
/// Returns [`Error::MalformedShare`] on an empty list or propagates pool errors.
pub(crate) fn mpc_and_all_lanes(
    chunks: &[Vec<u64>],
    pool: &mut LaneBeaverPool,
) -> Result<Vec<u64>> {
    let first = chunks
        .first()
        .ok_or(Error::MalformedShare("empty AND-reduce"))?;
    let mut acc = first.clone();
    for c in &chunks[1..] {
        acc = pool.and_one(&acc, c)?;
    }
    let mut shift = 32usize;
    while shift > 0 {
        let hi: Vec<u64> = acc.iter().map(|p| p >> shift).collect();
        let mut prod = pool.and_one(&acc, &hi)?;
        let mask = (1u64 << shift) - 1;
        for word in &mut prod {
            *word &= mask;
        }
        acc = prod;
        shift >>= 1;
    }
    Ok(acc)
}

/// `1` (in lane 0) iff the total number of set bits across all `planes` and
/// all 64 lanes is `<= bound`.
///
/// Sums the planes lane-wise with a pairwise adder tree, folds the 64 lanes
/// horizontally, then compares the 11-bit total against `bound + 1`.
///
/// # Errors
///
/// Returns [`Error::MalformedShare`] on an empty list or propagates pool errors.
pub(crate) fn mpc_sum_lanes_le(
    planes: &[Vec<u64>],
    bound: u64,
    pool: &mut LaneBeaverPool,
) -> Result<Vec<u64>> {
    let n = pool.party_count();
    if planes.is_empty() {
        return Ok(not(&vec![0u64; n]));
    }
    // Lane-parallel pairwise sum of the 1-bit planes.
    let mut level: Vec<SlicedBits> = planes.iter().map(|p| vec![p.clone()]).collect();
    while level.len() > 1 {
        let mut next: Vec<SlicedBits> = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if let [a, b] = pair {
                next.push(mpc_add(a, b, pool)?);
            } else {
                next.push(pair[0].clone());
            }
        }
        // Non-power-of-two plane counts leave a narrower leftover at a higher
        // level; zero-extend every partial sum to the widest width so the next
        // level's operands match.
        let width = next.iter().map(SlicedBits::len).max().unwrap_or(0);
        for entry in &mut next {
            while entry.len() < width {
                entry.push(vec![0u64; n]);
            }
        }
        level = next;
    }
    let mut sum = level.pop().expect("level is non-empty");

    // Horizontal fold: lane `l` of `sum` holds a partial count.
    let mut shift = 32usize;
    while shift > 0 {
        let hi: SlicedBits = sum
            .iter()
            .map(|plane| plane.iter().map(|p| p >> shift).collect())
            .collect();
        sum = mpc_add(&sum, &hi, pool)?;
        let mask = (1u64 << shift) - 1;
        for plane in &mut sum {
            for p in plane {
                *p &= mask;
            }
        }
        shift >>= 1;
    }
    let (_, borrow) = mpc_sub_const(&sum, bound + 1, pool)?;
    Ok(borrow)
}

/// Open (XOR-sum) a `SlicedBits` into public per-plane lane words.
pub(crate) fn open_planes(bits: &[Vec<u64>]) -> Vec<u64> {
    let mut out = vec![0u64; bits.len()];
    for (plane, o) in bits.iter().zip(out.iter_mut()) {
        for &p in plane {
            *o ^= p;
        }
    }
    out
}

/// Open (XOR-sum) one 1-bit lane vector into a public lane word.
pub(crate) fn open_lanes(bits: &[u64]) -> u64 {
    bits.iter().fold(0u64, |acc, &p| acc ^ p)
}

/// Unpack `lanes` values of `width` bits from public per-plane lane words.
pub(crate) fn unpack_values(opened: &[u64], lanes: usize, width: usize) -> Vec<u32> {
    let mut out = vec![0u32; lanes];
    for (lane, dst) in out.iter_mut().enumerate() {
        let mut v = 0u32;
        for (bit, word) in opened.iter().enumerate().take(width) {
            if (word >> lane) & 1 == 1 {
                v |= 1 << bit;
            }
        }
        *dst = v;
    }
    out
}
