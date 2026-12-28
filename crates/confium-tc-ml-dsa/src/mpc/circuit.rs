//! Bit-sliced Boolean-MPC gates over 64-lane share words.
//!
//! `SlicedBits[bit][party]` holds bit `bit` of 64 independent secret
//! values in the 64 bit-lanes of one share word, XOR-shared across parties.
//! Every gate below operates on 64 coefficients at once; an AND costs one
//! Beaver triple regardless of the number of lanes.
//!
//! The circuits are generic over [`BooleanBackend`]: the semi-honest XOR
//! simulator (`u64` words, [`LaneBeaverPool`]) and the actively secure
//! SPDZ/TinyOT backend (`AuthLane` words, [`SpdzContext`]) evaluate the
//! same code. "Opening" is recorded for the batch MAC check on the
//! authenticated backend.

use crate::error::{Error, Result};
use crate::mpc::backend::{BoolShare, BooleanBackend, xor_public};

/// Bit-width of a canonical `Z_q` coefficient (`q = 8380417 < 2^23`).
pub(crate) const Q_BITS: usize = 23;

/// A bit-sliced shared vector: `planes[bit][party]` is one share word
/// holding bit `bit` of 64 values in its 64 bit-lanes.
pub(crate) type SlicedBits<W = u64> = Vec<Vec<W>>;

/// Shared difference and final borrow vector from a bit-sliced subtractor.
pub(crate) type SubBorrow<W> = (SlicedBits<W>, Vec<W>);

/// All-zero `SlicedBits` of the given width.
pub(crate) fn zero_sliced<W: Clone + Default>(width: usize, n: usize) -> SlicedBits<W> {
    vec![vec![W::default(); n]; width]
}

/// Public constant `val` as a `SlicedBits`: party 0 carries the set bits
/// on every lane (on the authenticated backend, every party carries its
/// `alpha`-weighted MAC share).
pub(crate) fn const_sliced<B: BooleanBackend>(
    val: u64,
    width: usize,
    be: &B,
) -> SlicedBits<B::Word> {
    let n = be.party_count();
    let mut out = zero_sliced(width, n);
    for (bit, plane) in out.iter_mut().enumerate() {
        if (val >> bit) & 1 == 1 {
            for (p, slot) in plane.iter_mut().enumerate() {
                *slot = be.public_lane(p, u64::MAX);
            }
        }
    }
    out
}

/// XOR a public constant into a shared value (free wiring).
pub(crate) fn xor_const<B: BooleanBackend>(
    a: &SlicedBits<B::Word>,
    val: u64,
    be: &B,
) -> SlicedBits<B::Word> {
    let mut out = a.clone();
    for (bit, plane) in out.iter_mut().enumerate() {
        if (val >> bit) & 1 == 1 {
            *plane = xor_public(plane, u64::MAX, be);
        }
    }
    out
}

/// Bitwise NOT of a lane-bit vector (free wiring).
pub(crate) fn not<B: BooleanBackend>(bits: &[B::Word], be: &B) -> Vec<B::Word> {
    xor_public(bits, u64::MAX, be)
}

/// Bit-sliced ripple-carry adder of two `w`-bit values (`w + 1`-bit output).
///
/// One AND per bit (`carry' = carry ^ ((a ^ carry) & (b ^ carry))`).
///
/// # Errors
///
/// Propagates backend gate errors.
pub(crate) fn mpc_add<B: BooleanBackend>(
    a: &SlicedBits<B::Word>,
    b: &SlicedBits<B::Word>,
    be: &mut B,
) -> Result<SlicedBits<B::Word>> {
    let w = a.len();
    let n = be.party_count();
    if b.len() != w {
        return Err(Error::MalformedShare("adder operand width mismatch"));
    }
    let mut out: SlicedBits<B::Word> = zero_sliced(w + 1, n);
    let mut carry: Vec<B::Word> = vec![B::Word::default(); n];
    for bit in 0..w {
        for p in 0..n {
            out[bit][p] = a[bit][p].share_xor(&b[bit][p]).share_xor(&carry[p]);
        }
        if bit == 0 {
            carry = be.and_one(&a[0], &b[0])?;
        } else {
            let ac: Vec<B::Word> = (0..n).map(|p| a[bit][p].share_xor(&carry[p])).collect();
            let bc: Vec<B::Word> = (0..n).map(|p| b[bit][p].share_xor(&carry[p])).collect();
            let prod = be.and_one(&ac, &bc)?;
            for p in 0..n {
                carry[p] = carry[p].share_xor(&prod[p]);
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
/// Propagates backend gate errors.
pub(crate) fn mpc_add_const<B: BooleanBackend>(
    a: &SlicedBits<B::Word>,
    c: u64,
    be: &mut B,
) -> Result<SlicedBits<B::Word>> {
    let b = const_sliced(c, a.len(), be);
    mpc_add(a, &b, be)
}

/// Subtract public constant `c` from a `w`-bit shared value using two's
/// complement, returning `(diff, borrow)` where `borrow == 1` iff `a < c`.
///
/// # Errors
///
/// Propagates backend gate errors.
pub(crate) fn mpc_sub_const<B: BooleanBackend>(
    a: &SlicedBits<B::Word>,
    c: u64,
    be: &mut B,
) -> Result<SubBorrow<B::Word>> {
    let w = a.len();
    if w == 0 || w >= 64 {
        return Err(Error::MalformedShare("unsupported subtractor width"));
    }
    let mask = (1u64 << w) - 1;
    let neg_c = c.wrapping_neg() & mask;
    let mut sum = mpc_add_const(a, neg_c, be)?;
    let borrow = sum.pop().expect("carry bit");
    let borrow = not(&borrow, be);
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
/// Propagates backend gate errors.
pub(crate) fn mpc_sub<B: BooleanBackend>(
    a: &SlicedBits<B::Word>,
    b: &SlicedBits<B::Word>,
    be: &mut B,
) -> Result<SubBorrow<B::Word>> {
    let w = a.len();
    let n = be.party_count();
    if b.len() != w {
        return Err(Error::MalformedShare("subtractor operand width mismatch"));
    }
    let mut out: SlicedBits<B::Word> = zero_sliced(w, n);
    let mut borrow: Vec<B::Word> = vec![B::Word::default(); n];
    for bit in 0..w {
        for p in 0..n {
            out[bit][p] = a[bit][p].share_xor(&b[bit][p]).share_xor(&borrow[p]);
        }
        // `~a` is a public XOR on the shared bit: party 0's share flips and
        // the authenticated backend adjusts every party's MAC share with it.
        let not_a = not(&a[bit], be);
        let lhs: Vec<B::Word> = (0..n).map(|p| not_a[p].share_xor(&borrow[p])).collect();
        let rhs: Vec<B::Word> = (0..n).map(|p| b[bit][p].share_xor(&borrow[p])).collect();
        let prod = be.and_one(&lhs, &rhs)?;
        for p in 0..n {
            borrow[p] = borrow[p].share_xor(&prod[p]);
        }
    }
    Ok((out, borrow))
}

/// `1` (lane-wise) iff `a < b` for two `w`-bit shared values.
///
/// # Errors
///
/// Propagates backend gate errors.
pub(crate) fn mpc_lt<B: BooleanBackend>(
    a: &SlicedBits<B::Word>,
    b: &SlicedBits<B::Word>,
    be: &mut B,
) -> Result<Vec<B::Word>> {
    Ok(mpc_sub(a, b, be)?.1)
}

/// Oblivious lane-wise mux: `sel ? if_true : if_false` over `w` bits
/// (`w` triples, one round).
///
/// # Errors
///
/// Propagates backend gate errors.
pub(crate) fn mpc_mux<B: BooleanBackend>(
    sel: &[B::Word],
    if_true: &[Vec<B::Word>],
    if_false: &[Vec<B::Word>],
    be: &mut B,
) -> Result<SlicedBits<B::Word>> {
    let w = if_true.len();
    let n = be.party_count();
    if if_false.len() != w {
        return Err(Error::MalformedShare("mux operand width mismatch"));
    }
    let mut sel_mat: Vec<Vec<B::Word>> = vec![vec![B::Word::default(); w]; n];
    let mut diff_mat: Vec<Vec<B::Word>> = vec![vec![B::Word::default(); w]; n];
    for p in 0..n {
        for bit in 0..w {
            sel_mat[p][bit] = sel[p].clone();
            diff_mat[p][bit] = if_true[bit][p].share_xor(&if_false[bit][p]);
        }
    }
    let masked = be.and_lanes(&sel_mat, &diff_mat)?;
    let mut out: SlicedBits<B::Word> = zero_sliced(w, n);
    for (bit, plane) in out.iter_mut().enumerate() {
        for (p, dst) in plane.iter_mut().enumerate() {
            *dst = if_false[bit][p].share_xor(&masked[p][bit]);
        }
    }
    Ok(out)
}

/// OR-reduce lane-wise 1-bit values (`b0 | b1 | ...`).
///
/// # Errors
///
/// Returns [`Error::MalformedShare`] on an empty list or propagates backend
/// gate errors.
pub(crate) fn mpc_or_reduce<B: BooleanBackend>(
    planes: &[Vec<B::Word>],
    be: &mut B,
) -> Result<Vec<B::Word>> {
    let first = planes
        .first()
        .ok_or(Error::MalformedShare("empty OR-reduce"))?;
    let mut acc = first.clone();
    for b in &planes[1..] {
        let prod = be.and_one(&acc, b)?;
        for p in 0..acc.len() {
            acc[p] = acc[p].share_xor(&b[p]).share_xor(&prod[p]);
        }
    }
    Ok(acc)
}

/// `1` (lane-wise) iff the `w`-bit shared value equals public constant `c`.
///
/// # Errors
///
/// Propagates backend gate errors.
pub(crate) fn mpc_eq_const<B: BooleanBackend>(
    a: &SlicedBits<B::Word>,
    c: u64,
    be: &mut B,
) -> Result<Vec<B::Word>> {
    let diff = xor_const(a, c, be);
    let or = mpc_or_reduce(&diff, be)?;
    Ok(not(&or, be))
}

/// AND of every bit across `chunks` and across all 64 lanes; the result is
/// in lane 0.
///
/// # Errors
///
/// Returns [`Error::MalformedShare`] on an empty list or propagates backend
/// gate errors.
pub(crate) fn mpc_and_all_lanes<B: BooleanBackend>(
    chunks: &[Vec<B::Word>],
    be: &mut B,
) -> Result<Vec<B::Word>> {
    let first = chunks
        .first()
        .ok_or(Error::MalformedShare("empty AND-reduce"))?;
    let mut acc = first.clone();
    for c in &chunks[1..] {
        acc = be.and_one(&acc, c)?;
    }
    let mut shift = 32u32;
    while shift > 0 {
        let hi: Vec<B::Word> = acc.iter().map(|w| w.share_shr(shift)).collect();
        let mut prod = be.and_one(&acc, &hi)?;
        let mask = (1u64 << shift) - 1;
        for word in &mut prod {
            *word = word.share_and_public(mask);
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
/// horizontally, then compares the total against `bound + 1`.
///
/// # Errors
///
/// Returns [`Error::MalformedShare`] on an empty list or propagates backend
/// gate errors.
pub(crate) fn mpc_sum_lanes_le<B: BooleanBackend>(
    planes: &[Vec<B::Word>],
    bound: u64,
    be: &mut B,
) -> Result<Vec<B::Word>> {
    let n = be.party_count();
    if planes.is_empty() {
        return Ok(not(&vec![B::Word::default(); n], be));
    }
    // Lane-parallel pairwise sum of the 1-bit planes.
    let mut level: Vec<SlicedBits<B::Word>> = planes.iter().map(|p| vec![p.clone()]).collect();
    while level.len() > 1 {
        let mut next: Vec<SlicedBits<B::Word>> = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if let [a, b] = pair {
                next.push(mpc_add(a, b, be)?);
            } else {
                next.push(pair[0].clone());
            }
        }
        // Non-power-of-two plane counts leave a narrower leftover at a higher
        // level; zero-extend every partial sum to the widest width so the next
        // level's operands match.
        let width = next.iter().map(Vec::len).max().unwrap_or(0);
        for entry in &mut next {
            while entry.len() < width {
                entry.push(vec![B::Word::default(); n]);
            }
        }
        level = next;
    }
    let mut sum = level.pop().expect("level is non-empty");

    // Horizontal fold: lane `l` of `sum` holds a partial count.
    let mut shift = 32u32;
    while shift > 0 {
        let hi: SlicedBits<B::Word> = sum
            .iter()
            .map(|plane| plane.iter().map(|w| w.share_shr(shift)).collect())
            .collect();
        sum = mpc_add(&sum, &hi, be)?;
        let mask = (1u64 << shift) - 1;
        for plane in &mut sum {
            for w in plane {
                *w = w.share_and_public(mask);
            }
        }
        shift >>= 1;
    }
    let (_, borrow) = mpc_sub_const(&sum, bound + 1, be)?;
    Ok(borrow)
}

/// Open a `SlicedBits` into public per-plane lane words (recorded for the
/// batch MAC check on the authenticated backend).
pub(crate) fn open_planes<B: BooleanBackend>(bits: &[Vec<B::Word>], be: &mut B) -> Vec<u64> {
    bits.iter().map(|plane| be.open_lane(plane)).collect()
}

/// Open one 1-bit lane vector into a public lane word.
pub(crate) fn open_lanes<B: BooleanBackend>(bits: &[B::Word], be: &mut B) -> u64 {
    be.open_lane(bits)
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
