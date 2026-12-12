//! Vectorized Boolean-MPC `A2B` / `Compress_d` and `daBit` `B2A` / `CBD`
//! circuits over `q = 3329` for FIPS 203 MPC-over-FO ML-KEM (#417).
//!
//! Arithmetic shares modulo `q = 3329` are converted to 12-bit Boolean shares
//! in 64-coefficient SIMD-in-software batches (`u64` lanes) via a mod-3329
//! ripple-carry adder + oblivious subtract mux. `Compress_d` for
//! `d ∈ {4, 5, 10, 11}` runs as an exact fixed-point constant multiplication
//! (`floor(((x << d) + 1664) / 3329) == (((x << d) + 1664) * M) >> 35`) with
//! zero approximation error over all `x ∈ [0, 3329)`.
//!
//! Boolean-to-arithmetic conversion (`B2A`) for `SamplePolyCBD_eta` uses
//! preprocessed 1-bit `daBits` (`([d]_B, [d]_A mod 3329)`), converting every
//! secret PRF bit to `Z_3329` in 1 round with zero multiplications.

use zeroize::Zeroize;

use crate::error::{Error, Result};
use crate::mpc_fo::{ML_KEM_N, ML_KEM_Q, q_add, q_mul, q_sub};
use crate::mpc_keccak::LaneBeaverPool;

/// Magic Barrett multiplier `ceil(2^35 / 3329) = 10_321_340` for exact
/// division by `3329` over all `num = (x << d) + 1664 < 2^23` (`d <= 11`).
const BARRETT_M: u64 = 10_321_340;
const BARRETT_SHIFT: usize = 35;

/// One party's share of a 1-bit `daBit` (`XOR_p b_p == (SUM_p a_p) mod 3329`).
#[derive(Debug, Clone, Copy, Default)]
pub struct DaBitShare {
    /// Boolean XOR share in `GF(2)`.
    pub bit: bool,
    /// Arithmetic additive share in `Z_3329`.
    pub arith: u16,
}

impl Zeroize for DaBitShare {
    fn zeroize(&mut self) {
        self.bit = false;
        self.arith.zeroize();
    }
}

/// Pool of preprocessed `daBits` shared across `n_parties`.
pub struct DaBitPool {
    n_parties: usize,
    per_party: Vec<Vec<DaBitShare>>,
    cursor: usize,
}

impl Drop for DaBitPool {
    fn drop(&mut self) {
        for party in &mut self.per_party {
            for d in party.iter_mut() {
                d.zeroize();
            }
        }
    }
}

impl DaBitPool {
    /// Generate `count` fresh `daBits` across `n_parties`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] or [`Error::Randomness`].
    pub fn generate(n_parties: usize, count: usize) -> Result<Self> {
        if n_parties == 0 {
            return Err(Error::RosterConfig("party count must be positive"));
        }
        let mut per_party: Vec<Vec<DaBitShare>> =
            (0..n_parties).map(|_| Vec::with_capacity(count)).collect();
        // Bulk randomness: n_parties bits + 2*(n_parties - 1) bytes per daBit.
        let mut bit_bytes = vec![0u8; (count * n_parties).div_ceil(8)];
        let mut arith_bytes = vec![0u8; count * (n_parties - 1) * 2];
        if !bit_bytes.is_empty() {
            getrandom::fill(&mut bit_bytes).map_err(|e| Error::Randomness(e.to_string()))?;
        }
        if !arith_bytes.is_empty() {
            getrandom::fill(&mut arith_bytes).map_err(|e| Error::Randomness(e.to_string()))?;
        }
        let mut b_cur = 0usize;
        let mut a_cur = 0usize;

        for _ in 0..count {
            let mut b_sum = false;
            let mut b_sh = Vec::with_capacity(n_parties);
            for _ in 0..n_parties {
                let b = (bit_bytes[b_cur / 8] >> (b_cur % 8)) & 1 == 1;
                b_cur += 1;
                b_sum ^= b;
                b_sh.push(b);
            }
            let target = u16::from(b_sum);
            let mut a_sum = 0u16;
            for p in 0..n_parties {
                let a = if p + 1 < n_parties {
                    let raw = u16::from_le_bytes([arith_bytes[a_cur], arith_bytes[a_cur + 1]]);
                    a_cur += 2;
                    let v = raw % ML_KEM_Q;
                    a_sum = q_add(a_sum, v);
                    v
                } else {
                    q_sub(target, a_sum)
                };
                per_party[p].push(DaBitShare {
                    bit: b_sh[p],
                    arith: a,
                });
            }
        }
        bit_bytes.zeroize();
        arith_bytes.zeroize();
        Ok(Self {
            n_parties,
            per_party,
            cursor: 0,
        })
    }

    /// Convert a batch of Boolean-shared bits (`bit_shares[party][idx]`) into
    /// additive arithmetic shares in `Z_3329` in 1 communication round.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] or [`Error::MalformedShare`] on pool exhaustion.
    pub fn b2a_bits(&mut self, bit_shares: &[Vec<bool>]) -> Result<Vec<Vec<u16>>> {
        let n = self.n_parties;
        if bit_shares.len() != n {
            return Err(Error::RosterConfig("party count mismatch"));
        }
        let count = bit_shares[0].len();
        if self.per_party[0].len().saturating_sub(self.cursor) < count {
            return Err(Error::MalformedShare("insufficient daBits"));
        }
        let start = self.cursor;
        self.cursor += count;

        // Open `e = b ^ d` (1 bit per value; uniformly masked by `d`).
        let mut e_open = vec![false; count];
        for (p, party_bits) in bit_shares.iter().enumerate() {
            for (i, &b) in party_bits.iter().enumerate() {
                e_open[i] ^= b ^ self.per_party[p][start + i].bit;
            }
        }

        // `[b]_A = e + (1 - 2*e) * [d]_A mod 3329`:
        // - if e == 0: `[b]_A = [d]_A`
        // - if e == 1: `[b]_A = 1 - [d]_A` (party 0 adds 1, every party negates its share).
        let mut out = vec![vec![0u16; count]; n];
        for (p, party_out) in out.iter_mut().enumerate() {
            for (i, dst) in party_out.iter_mut().enumerate() {
                let d_a = self.per_party[p][start + i].arith;
                *dst = if e_open[i] {
                    let neg = q_sub(0, d_a);
                    if p == 0 { q_add(1, neg) } else { neg }
                } else {
                    d_a
                };
            }
        }
        Ok(out)
    }
}

/// 64-way bit-sliced `W`-bit unsigned vector shared across `n` parties:
/// `bits[bit_index][party]` is a `u64` holding bit `bit_index` of 64 values simultaneously.
pub type SlicedBits = Vec<Vec<u64>>;

fn zero_sliced(width: usize, n: usize) -> SlicedBits {
    vec![vec![0u64; n]; width]
}

fn const_sliced(val: u64, width: usize, n: usize) -> SlicedBits {
    let mut out = zero_sliced(width, n);
    for (b, slot) in out.iter_mut().enumerate() {
        if (val >> b) & 1 == 1 {
            slot[0] = u64::MAX;
        }
    }
    out
}

/// Bit-sliced ripple-carry adder of two `W`-bit secret-shared integers (`W + 1`-bit output).
fn mpc_add(a: &SlicedBits, b: &SlicedBits, pool: &mut LaneBeaverPool) -> Result<SlicedBits> {
    let w = a.len();
    let n = pool.party_count();
    debug_assert_eq!(b.len(), w);
    let mut out = zero_sliced(w + 1, n);
    let mut carry = vec![0u64; n];

    for bit in 0..w {
        // sum_bit = a ^ b ^ carry
        for p in 0..n {
            out[bit][p] = a[bit][p] ^ b[bit][p] ^ carry[p];
        }
        if bit == 0 {
            carry = pool.and_one(&a[0], &b[0])?;
        } else {
            // next_carry = carry ^ ((a ^ carry) & (b ^ carry)) — 1 AND per bit!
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

/// Add a public constant `c` to a `W`-bit secret-shared integer (`W + 1`-bit output).
fn mpc_add_const(a: &SlicedBits, c: u64, pool: &mut LaneBeaverPool) -> Result<SlicedBits> {
    let b = const_sliced(c, a.len(), pool.party_count());
    mpc_add(a, &b, pool)
}

/// Subtract public constant `c` from a `W`-bit secret-shared integer using two's complement
/// (`a + (2^W - c)`), returning `(diff_w_bits, borrow_bit)` where `borrow == 1` iff `a < c`.
fn mpc_sub_const(
    a: &SlicedBits,
    c: u64,
    pool: &mut LaneBeaverPool,
) -> Result<(SlicedBits, Vec<u64>)> {
    let w = a.len();
    let n = pool.party_count();
    let mask = if w == 64 { u64::MAX } else { (1u64 << w) - 1 };
    let neg_c = (c.wrapping_neg()) & mask;
    let mut sum = mpc_add_const(a, neg_c, pool)?;
    // Carry-out == 1 iff `a >= c`; borrow = !carry_out.
    let mut borrow = sum.pop().expect("carry bit");
    borrow[0] ^= u64::MAX;
    debug_assert_eq!(sum.len(), w);
    debug_assert_eq!(borrow.len(), n);
    Ok((sum, borrow))
}

/// Bit-sliced oblivious mux: `sel ? if_true : if_false` over `W` bits in parallel (1 round).
fn mpc_mux(
    sel: &[u64],
    if_true: &SlicedBits,
    if_false: &SlicedBits,
    pool: &mut LaneBeaverPool,
) -> Result<SlicedBits> {
    let w = if_true.len();
    let n = pool.party_count();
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
    for p in 0..n {
        for bit in 0..w {
            out[bit][p] = if_false[bit][p] ^ masked[p][bit];
        }
    }
    Ok(out)
}

/// Convert 64 additive arithmetic shares modulo `q = 3329` (`arith[party][0..64]`)
/// into 12-bit bit-sliced Boolean shares of `(SUM_p arith[p]) mod 3329`.
///
/// # Errors
///
/// Propagates Beaver pool errors.
pub fn a2b_64_mod_q(arith_shares: &[&[u16]], pool: &mut LaneBeaverPool) -> Result<SlicedBits> {
    let n = pool.party_count();
    if arith_shares.len() != n {
        return Err(Error::RosterConfig("party count mismatch"));
    }

    // Pack one party's 64 12-bit values into a single-party SlicedBits (other parties 0).
    let pack_party = |party: usize, vals: &[u16]| -> SlicedBits {
        let mut s = zero_sliced(12, n);
        for (lane, &v) in vals.iter().enumerate() {
            let v = u64::from(v % ML_KEM_Q);
            for (bit, slot) in s.iter_mut().enumerate() {
                if (v >> bit) & 1 == 1 {
                    slot[party] |= 1u64 << lane;
                }
            }
        }
        s
    };

    let mut acc = pack_party(0, arith_shares[0]);
    for (p, vals) in arith_shares.iter().enumerate().skip(1) {
        let rhs = pack_party(p, vals);
        // sum is 13 bits in `[0, 2*q - 2] = [0, 6656]`.
        let sum13 = mpc_add(&acc, &rhs, pool)?;
        let (diff13, borrow) = mpc_sub_const(&sum13, u64::from(ML_KEM_Q), pool)?;
        let sum12: SlicedBits = sum13[..12].to_vec();
        let diff12: SlicedBits = diff13[..12].to_vec();
        acc = mpc_mux(&borrow, &sum12, &diff12, pool)?;
    }
    Ok(acc)
}

/// Exact Boolean-MPC FIPS 203 `Compress_1(x)` on 64 12-bit shared coefficients:
/// returns 1-bit share (`Vec<u64>`, 1 bit per lane) equal to `1` iff `833 <= x <= 2496`.
///
/// # Errors
///
/// Propagates Beaver pool errors.
pub fn mpc_compress_1_64(x12: &SlicedBits, pool: &mut LaneBeaverPool) -> Result<Vec<u64>> {
    let (_, lt_833) = mpc_sub_const(x12, 833, pool)?;
    let (_, lt_2497) = mpc_sub_const(x12, 2497, pool)?;
    // ge_833 = !lt_833
    let mut ge_833 = lt_833;
    ge_833[0] ^= u64::MAX;
    pool.and_one(&ge_833, &lt_2497)
}

/// Exact Boolean-MPC FIPS 203 `Compress_d(x)` (`d ∈ {4, 5, 10, 11}`) on 64
/// 12-bit shared coefficients: returns `d`-bit bit-sliced shares of
/// `floor(((x << d) + 1664) / 3329) mod 2^d`.
///
/// Uses the exact Barrett multiplier `M = ceil(2^35 / 3329) = 10_321_340`
/// (verified bit-exact for every `x ∈ [0, 3329)` and `d ∈ {4, 5, 10, 11}`).
///
/// # Errors
///
/// Propagates Beaver pool errors.
pub fn mpc_compress_d_64(
    x12: &SlicedBits,
    d: usize,
    pool: &mut LaneBeaverPool,
) -> Result<SlicedBits> {
    let n = pool.party_count();
    // Form 23-bit `num = (x << d) + 1664`.
    // Shifting by `d` is free wiring; adding 1664 to low 12+d bits fits in 23 bits.
    let mut shifted = zero_sliced(12 + d, n);
    shifted[d..(12 + d)].clone_from_slice(&x12[..12]);
    let num_all = mpc_add_const(&shifted, 1664, pool)?;
    let num = &num_all[..num_all.len().min(23)];

    // Multiply 23-bit `num` by public 24-bit `BARRETT_M` via shift-and-add over set bits.
    // Result fits in 47 bits; we only need bits `BARRETT_SHIFT .. BARRETT_SHIFT + d`.
    let total_w = BARRETT_SHIFT + d;
    let mut acc = zero_sliced(total_w, n);
    for bit_pos in 0..24usize {
        if (BARRETT_M >> bit_pos) & 1 == 0 {
            continue;
        }
        let mut term = zero_sliced(total_w, n);
        for j in 0..num.len() {
            if bit_pos + j < total_w {
                term[bit_pos + j] = num[j].clone();
            }
        }
        let sum = mpc_add(&acc, &term, pool)?;
        acc = sum[..total_w].to_vec();
    }

    Ok(acc[BARRETT_SHIFT..BARRETT_SHIFT + d].to_vec())
}

/// Convert a full 256-coefficient polynomial of arithmetic shares mod 3329
/// into 32 bytes of Boolean-shared `Compress_1` bits (FIPS 203 message `m'`).
///
/// # Errors
///
/// Propagates Beaver pool errors.
pub fn mpc_poly_compress_1(
    poly_shares: &[[u16; ML_KEM_N]],
    pool: &mut LaneBeaverPool,
) -> Result<Vec<Vec<u8>>> {
    let n = pool.party_count();
    let mut out = vec![vec![0u8; 32]; n];
    for chunk in 0..4 {
        let base = chunk * 64;
        let slices: Vec<&[u16]> = poly_shares.iter().map(|p| &p[base..base + 64]).collect();
        let x12 = a2b_64_mod_q(&slices, pool)?;
        let bits = mpc_compress_1_64(&x12, pool)?;
        for p in 0..n {
            let bytes = bits[p].to_le_bytes();
            out[p][chunk * 8..(chunk + 1) * 8].copy_from_slice(&bytes);
        }
    }
    Ok(out)
}

/// Compress and bit-pack a 256-coefficient polynomial of arithmetic shares mod 3329
/// into `32 * d` bytes of Boolean-shared `ByteEncode_d(Compress_d(poly))`.
///
/// # Errors
///
/// Propagates Beaver pool errors.
pub fn mpc_poly_compress_and_encode(
    poly_shares: &[[u16; ML_KEM_N]],
    d: usize,
    pool: &mut LaneBeaverPool,
) -> Result<Vec<Vec<u8>>> {
    let n = pool.party_count();
    let total_bytes = 32 * d;
    let mut out = vec![vec![0u8; total_bytes]; n];

    for chunk in 0..4 {
        let base = chunk * 64;
        let slices: Vec<&[u16]> = poly_shares.iter().map(|p| &p[base..base + 64]).collect();
        let x12 = a2b_64_mod_q(&slices, pool)?;
        let comp = mpc_compress_d_64(&x12, d, pool)?;
        // Pack 64 `d`-bit integers little-endian into `8 * d` bytes per party (pure wiring!).
        for (p, party_out) in out.iter_mut().enumerate() {
            let mut bit_cursor = chunk * 64 * d;
            for lane in 0..64 {
                for bit_plane in comp.iter().take(d) {
                    let b = ((bit_plane[p] >> lane) & 1) as u8;
                    party_out[bit_cursor / 8] |= b << (bit_cursor % 8);
                    bit_cursor += 1;
                }
            }
        }
    }
    Ok(out)
}

/// Evaluate FIPS 203 `SamplePolyCBD_eta` directly on Boolean-shared PRF output
/// bytes (`64 * eta` bytes per party), producing additive arithmetic shares of
/// the noise polynomial in `R_3329` via `daBit` B2A.
///
/// # Errors
///
/// Returns [`Error::MalformedShare`] on wrong length or insufficient `daBits`.
pub fn mpc_sample_poly_cbd(
    prf_byte_shares: &[Vec<u8>],
    eta: usize,
    dabits: &mut DaBitPool,
) -> Result<Vec<[u16; ML_KEM_N]>> {
    let n = prf_byte_shares.len();
    let expected_bytes = 64 * eta;
    if prf_byte_shares.iter().any(|b| b.len() != expected_bytes) {
        return Err(Error::MalformedShare("CBD PRF buffer length mismatch"));
    }
    let total_bits = ML_KEM_N * 2 * eta;
    let mut bit_shares = vec![Vec::with_capacity(total_bits); n];
    for p in 0..n {
        for &byte in &prf_byte_shares[p] {
            for b in 0..8 {
                bit_shares[p].push((byte >> b) & 1 == 1);
            }
        }
    }

    let arith_bits = dabits.b2a_bits(&bit_shares)?;
    let mut polys = vec![[0u16; ML_KEM_N]; n];
    for (p, poly) in polys.iter_mut().enumerate() {
        for (i, coeff) in poly.iter_mut().enumerate() {
            let base = 2 * i * eta;
            let mut x = 0u16;
            let mut y = 0u16;
            for j in 0..eta {
                x = q_add(x, arith_bits[p][base + j]);
                y = q_add(y, arith_bits[p][base + eta + j]);
            }
            *coeff = q_sub(x, y);
        }
    }
    Ok(polys)
}

/// Convert Boolean-shared message bytes `[m']` (32 B = 256 bits) to arithmetic
/// shares of `Decompress_1(m') = 1665 * m'_i mod 3329` via 256 `daBits`.
///
/// # Errors
///
/// Propagates `daBit` pool errors.
pub fn mpc_decompress_1_message(
    msg_byte_shares: &[Vec<u8>],
    dabits: &mut DaBitPool,
) -> Result<Vec<[u16; ML_KEM_N]>> {
    let n = msg_byte_shares.len();
    let mut bit_shares = vec![Vec::with_capacity(ML_KEM_N); n];
    for p in 0..n {
        for &byte in &msg_byte_shares[p] {
            for b in 0..8 {
                bit_shares[p].push((byte >> b) & 1 == 1);
            }
        }
    }
    let arith_bits = dabits.b2a_bits(&bit_shares)?;
    let half_q = ML_KEM_Q.div_ceil(2); // 1665 = round(3329 / 2)
    let mut polys = vec![[0u16; ML_KEM_N]; n];
    for p in 0..n {
        for i in 0..ML_KEM_N {
            polys[p][i] = q_mul(arith_bits[p][i], half_q);
        }
    }
    Ok(polys)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn barrett_multiplier_is_bit_exact_for_all_fips203_compress_parameters() {
        for d in [1usize, 4, 5, 10, 11] {
            let mask = (1u64 << d) - 1;
            for x in 0..u64::from(ML_KEM_Q) {
                let num = (x << d) + 1664;
                let exact = (num / u64::from(ML_KEM_Q)) & mask;
                let barrett = ((num * BARRETT_M) >> BARRETT_SHIFT) & mask;
                assert_eq!(barrett, exact, "mismatch at d={d} x={x}");
            }
        }
    }

    #[test]
    fn a2b_and_compress_match_plaintext_for_all_d() {
        let n = 3usize;
        let mut plain = [0u16; ML_KEM_N];
        for (i, slot) in plain.iter_mut().enumerate() {
            *slot = ((i * 13 + 7) % usize::from(ML_KEM_Q)) as u16;
        }
        // Build 3-party additive shares mod 3329.
        let mut shares = vec![[0u16; ML_KEM_N]; n];
        for i in 0..ML_KEM_N {
            shares[0][i] = ((i * 997 + 1) % usize::from(ML_KEM_Q)) as u16;
            shares[1][i] = ((i * 1777 + 5) % usize::from(ML_KEM_Q)) as u16;
            shares[2][i] = q_sub(plain[i], q_add(shares[0][i], shares[1][i]));
        }

        let mut pool = LaneBeaverPool::generate(n, 200_000).expect("pool");

        // Test Compress_1.
        let c1_shares = mpc_poly_compress_1(&shares, &mut pool).expect("c1");
        let mut c1_open = [0u8; 32];
        for s in &c1_shares {
            for (dst, &b) in c1_open.iter_mut().zip(s) {
                *dst ^= b;
            }
        }
        for i in 0..ML_KEM_N {
            let got = (c1_open[i / 8] >> (i % 8)) & 1;
            let expected = (((u32::from(plain[i]) << 1) + 1664) / 3329) & 1;
            assert_eq!(u32::from(got), expected, "Compress_1 mismatch at {i}");
        }

        // Test Compress_d for d = 4, 5, 10, 11.
        for d in [4usize, 5, 10, 11] {
            let enc_shares = mpc_poly_compress_and_encode(&shares, d, &mut pool).expect("cd");
            let mut open = vec![0u8; 32 * d];
            for s in &enc_shares {
                for (dst, &b) in open.iter_mut().zip(s) {
                    *dst ^= b;
                }
            }
            let mask = (1u32 << d) - 1;
            for (i, &pv) in plain.iter().enumerate() {
                let mut got = 0u32;
                for bit in 0..d {
                    let pos = i * d + bit;
                    if (open[pos / 8] >> (pos % 8)) & 1 == 1 {
                        got |= 1u32 << bit;
                    }
                }
                let expected = (((u32::from(pv) << d) + 1664) / 3329) & mask;
                assert_eq!(got, expected, "Compress_{d} mismatch at coeff {i}");
            }
        }
    }

    #[test]
    fn dabit_b2a_and_cbd_match_plaintext() {
        let n = 3usize;
        for eta in [2usize, 3] {
            let mut prf = vec![0u8; 64 * eta];
            getrandom::fill(&mut prf).expect("rng");

            let mut prf_shares = vec![vec![0u8; prf.len()]; n];
            for share in prf_shares.iter_mut().take(n - 1) {
                getrandom::fill(share).expect("rng");
            }
            for i in 0..prf.len() {
                prf_shares[n - 1][i] = prf[i] ^ prf_shares[0][i] ^ prf_shares[1][i];
            }

            let mut dabits = DaBitPool::generate(n, ML_KEM_N * 2 * eta).expect("dabits");
            let poly_shares = mpc_sample_poly_cbd(&prf_shares, eta, &mut dabits).expect("cbd");

            let p0 = &poly_shares[0];
            let p1 = &poly_shares[1];
            let p2 = &poly_shares[2];
            for (i, ((&c0, &c1), &c2)) in p0.iter().zip(p1).zip(p2).enumerate() {
                let got = q_add(q_add(c0, c1), c2);
                let base = 2 * i * eta;
                let mut x = 0u16;
                let mut y = 0u16;
                for j in 0..eta {
                    let bx = (prf[(base + j) / 8] >> ((base + j) % 8)) & 1;
                    let by = (prf[(base + eta + j) / 8] >> ((base + eta + j) % 8)) & 1;
                    x += u16::from(bx);
                    y += u16::from(by);
                }
                let expected = q_sub(x, y);
                assert_eq!(got, expected, "CBD_{eta} mismatch at {i}");
            }
        }
    }
}
