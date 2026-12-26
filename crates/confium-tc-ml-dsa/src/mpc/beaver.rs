//! Preprocessed material for the in-process Boolean-MPC simulator.
//!
//! Two artefacts model the *offline* phase of a deployed protocol:
//!
//! - [`LaneBeaverPool`] — 64-lane Boolean Beaver triples for AND gates.
//! - [`DaBitPool`] — 1-bit daBits (`([d]_B, [d]_A mod q)`) for B2A.
//!
//! Both are generated from OS randomness by the simulator, which therefore
//! plays the role of the trusted preprocessor. In a deployed protocol the
//! same material is produced by an OT-based preprocessing phase
//! (MASCOT/SPDZ-style) that no single party controls; see
//! `docs/FULL-MPC-RESEARCH.md` for that boundary and for the active-security
//! gap.

use zeroize::Zeroize;

use crate::error::{Error, Result};
use crate::poly::{Q, neg};

/// Triples are refilled in chunks of this size when a circuit outgrows the pool.
const REFILL_TRIPLES: usize = 4096;

/// One party's share of a 64-lane Boolean Beaver triple.
pub(crate) struct LaneTriple {
    a: u64,
    b: u64,
    c: u64,
}

impl Zeroize for LaneTriple {
    fn zeroize(&mut self) {
        self.a.zeroize();
        self.b.zeroize();
        self.c.zeroize();
    }
}

fn sample_triples(n_parties: usize, count: usize) -> Result<Vec<Vec<LaneTriple>>> {
    let mut per_party: Vec<Vec<LaneTriple>> =
        (0..n_parties).map(|_| Vec::with_capacity(count)).collect();
    let bytes_per_triple = (3 * n_parties - 1) * 8;
    let mut buf = vec![0u8; count * bytes_per_triple];
    if !buf.is_empty() {
        getrandom::fill(&mut buf).map_err(|e| Error::Randomness(e.to_string()))?;
    }
    let mut off = 0usize;
    let mut next_u64 = || -> u64 {
        let v = u64::from_le_bytes(buf[off..off + 8].try_into().expect("8B chunk"));
        off += 8;
        v
    };
    for _ in 0..count {
        let mut a_sum = 0u64;
        let mut b_sum = 0u64;
        let mut c_sum = 0u64;
        let mut a_sh = Vec::with_capacity(n_parties);
        let mut b_sh = Vec::with_capacity(n_parties);
        let mut c_sh = Vec::with_capacity(n_parties);
        for p in 0..n_parties {
            let a = next_u64();
            let b = next_u64();
            a_sum ^= a;
            b_sum ^= b;
            a_sh.push(a);
            b_sh.push(b);
            if p + 1 < n_parties {
                let c = next_u64();
                c_sum ^= c;
                c_sh.push(c);
            }
        }
        c_sh.push((a_sum & b_sum) ^ c_sum);
        for p in 0..n_parties {
            per_party[p].push(LaneTriple {
                a: a_sh[p],
                b: b_sh[p],
                c: c_sh[p],
            });
        }
    }
    buf.zeroize();
    Ok(per_party)
}

/// Pool of 64-lane Boolean Beaver triples shared across `n_parties`.
///
/// Each triple holds 64 independent AND gates in the 64 bit-lanes of a
/// `u64`; one triple evaluates 64 simultaneous AND gates. The pool refills
/// itself from OS randomness when a circuit outgrows the initial allocation.
pub(crate) struct LaneBeaverPool {
    n_parties: usize,
    per_party: Vec<Vec<LaneTriple>>,
    cursor: usize,
}

impl Drop for LaneBeaverPool {
    fn drop(&mut self) {
        for party in &mut self.per_party {
            for t in party.iter_mut() {
                t.zeroize();
            }
        }
    }
}

impl LaneBeaverPool {
    /// Create a pool for `n_parties` parties with `count` pre-generated triples.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] for a zero party count, or
    /// [`Error::Randomness`] if the OS RNG fails.
    pub(crate) fn generate(n_parties: usize, count: usize) -> Result<Self> {
        if n_parties == 0 {
            return Err(Error::RosterConfig("party count must be positive"));
        }
        let per_party = sample_triples(n_parties, count)?;
        Ok(Self {
            n_parties,
            per_party,
            cursor: 0,
        })
    }

    /// Number of parties this pool serves.
    pub(crate) const fn party_count(&self) -> usize {
        self.n_parties
    }

    /// Number of triples consumed so far.
    pub(crate) const fn consumed(&self) -> usize {
        self.cursor
    }

    fn remaining(&self) -> usize {
        self.per_party[0].len().saturating_sub(self.cursor)
    }

    fn ensure(&mut self, count: usize) -> Result<()> {
        if self.remaining() >= count {
            return Ok(());
        }
        let extra = (count - self.remaining()).max(REFILL_TRIPLES);
        let more = sample_triples(self.n_parties, extra)?;
        for (party, triples) in self.per_party.iter_mut().zip(more) {
            party.extend(triples);
        }
        Ok(())
    }

    /// Evaluate `width` parallel 64-lane bitwise Beaver AND gates.
    ///
    /// `x_shares[p]` and `y_shares[p]` each have length `width`; returns
    /// XOR-additive shares of `x[i] & y[i]` for every `i`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] or [`Error::MalformedShare`] on dimension
    /// mismatch or a failed refill.
    pub(crate) fn and_lanes(
        &mut self,
        x_shares: &[Vec<u64>],
        y_shares: &[Vec<u64>],
    ) -> Result<Vec<Vec<u64>>> {
        let n = self.n_parties;
        if x_shares.len() != n || y_shares.len() != n {
            return Err(Error::RosterConfig("party count mismatch"));
        }
        let width = x_shares[0].len();
        self.ensure(width)?;
        let start = self.cursor;
        self.cursor += width;

        let mut d_open = vec![0u64; width];
        let mut e_open = vec![0u64; width];
        for p in 0..n {
            for i in 0..width {
                let t = &self.per_party[p][start + i];
                d_open[i] ^= x_shares[p][i] ^ t.a;
                e_open[i] ^= y_shares[p][i] ^ t.b;
            }
        }

        let mut out = vec![vec![0u64; width]; n];
        for (p, party_out) in out.iter_mut().enumerate() {
            for (i, dst) in party_out.iter_mut().enumerate() {
                let t = &self.per_party[p][start + i];
                let mut z = (d_open[i] & t.b) ^ (t.a & e_open[i]) ^ t.c;
                if p == 0 {
                    z ^= d_open[i] & e_open[i];
                }
                *dst = z;
            }
        }
        Ok(out)
    }

    /// Single-gate convenience wrapper around [`Self::and_lanes`].
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::and_lanes`].
    pub(crate) fn and_one(&mut self, x_shares: &[u64], y_shares: &[u64]) -> Result<Vec<u64>> {
        let n = self.n_parties;
        if x_shares.len() != n || y_shares.len() != n {
            return Err(Error::RosterConfig("party count mismatch"));
        }
        self.ensure(1)?;
        let idx = self.cursor;
        self.cursor += 1;

        let mut d_open = 0u64;
        let mut e_open = 0u64;
        for p in 0..n {
            let t = &self.per_party[p][idx];
            d_open ^= x_shares[p] ^ t.a;
            e_open ^= y_shares[p] ^ t.b;
        }
        let mut out = vec![0u64; n];
        for (p, dst) in out.iter_mut().enumerate() {
            let t = &self.per_party[p][idx];
            let mut z = (d_open & t.b) ^ (t.a & e_open) ^ t.c;
            if p == 0 {
                z ^= d_open & e_open;
            }
            *dst = z;
        }
        Ok(out)
    }
}

/// One party's share of a 1-bit daBit over `Z_q`:
/// `XOR_p bit_p == (SUM_p arith_p) mod q`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct DaBit {
    bit: bool,
    arith: u32,
}

impl Zeroize for DaBit {
    fn zeroize(&mut self) {
        self.bit = false;
        self.arith.zeroize();
    }
}

/// Pool of preprocessed daBits shared across `n_parties`.
pub(crate) struct DaBitPool {
    n_parties: usize,
    per_party: Vec<Vec<DaBit>>,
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
    /// Generate `count` fresh daBits across `n_parties`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] or [`Error::Randomness`].
    pub(crate) fn generate(n_parties: usize, count: usize) -> Result<Self> {
        if n_parties == 0 {
            return Err(Error::RosterConfig("party count must be positive"));
        }
        let mut per_party: Vec<Vec<DaBit>> =
            (0..n_parties).map(|_| Vec::with_capacity(count)).collect();
        let mut bit_bytes = vec![0u8; (count * n_parties).div_ceil(8)];
        let mut arith_bytes = vec![0u8; count * (n_parties - 1) * 4];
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
            let target = u32::from(b_sum);
            let mut a_sum = 0u32;
            for (p, &bit) in b_sh.iter().enumerate() {
                let a = if p + 1 < n_parties {
                    let raw = u32::from_le_bytes([
                        arith_bytes[a_cur],
                        arith_bytes[a_cur + 1],
                        arith_bytes[a_cur + 2],
                        arith_bytes[a_cur + 3],
                    ]);
                    a_cur += 4;
                    let v = raw % Q;
                    a_sum = crate::poly::add(a_sum, v);
                    v
                } else {
                    crate::poly::sub(target, a_sum)
                };
                per_party[p].push(DaBit { bit, arith: a });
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

    /// Number of daBits consumed so far.
    pub(crate) const fn consumed(&self) -> usize {
        self.cursor
    }

    /// Convert XOR-shared bits (`bit_shares[party][idx]`) into additive shares
    /// in `Z_q` in one opening round.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] on a party-count mismatch or
    /// [`Error::MalformedShare`] on pool exhaustion.
    pub(crate) fn b2a_bits(&mut self, bit_shares: &[Vec<bool>]) -> Result<Vec<Vec<u32>>> {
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

        // Open `e = b ^ d`; uniformly masked by `d`.
        let mut e_open = vec![false; count];
        for (p, party_bits) in bit_shares.iter().enumerate() {
            for (i, &b) in party_bits.iter().enumerate() {
                e_open[i] ^= b ^ self.per_party[p][start + i].bit;
            }
        }

        // `[b]_A = e + (1 - 2*e) * [d]_A mod q`.
        let mut out = vec![vec![0u32; count]; n];
        for (p, party_out) in out.iter_mut().enumerate() {
            for (i, dst) in party_out.iter_mut().enumerate() {
                let d_a = self.per_party[p][start + i].arith;
                *dst = if e_open[i] {
                    let negated = neg(d_a);
                    if p == 0 {
                        crate::poly::add(1, negated)
                    } else {
                        negated
                    }
                } else {
                    d_a
                };
            }
        }
        Ok(out)
    }
}
