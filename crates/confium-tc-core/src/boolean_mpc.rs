//! Shared 64-lane Boolean-MPC primitives.
//!
//! One implementation of the XOR-shared Beaver triple pool
//! ([`LaneBeaverPool`]), the SPDZ/TinyOT `GF(2^64)` authenticated-lane layer
//! ([`spdz`]), the SPDZ `Z_q` arithmetic MAC layer for authenticated additive
//! shares ([`zq_spdz`]), the authenticated Keccak-f[1600] permutation
//! ([`spdz_keccak`]), the Boolean-MPC SHA-256 / SHA-512 compression circuits
//! ([`sha2`]) and the OT preprocessing stack ([`ot`]: Chou–Orlandi
//! base OT, IKNP OT extension, COT/ROT and two-party triple/daBit generation;
//! [`ot_n`]: n-party authenticated triple/daBit generation over the same
//! pairwise OT stack; [`ot_transport`]: per-party transport-driven two-party
//! OT rounds) used by every Boolean-MPC layer in the workspace — the
//! ML-KEM MPC-over-FO
//! circuits (`confium-tc-ml-kem`), the full-MPC ML-DSA circuits
//! (`confium-tc-ml-dsa`) and the SLH-DSA MPC-PRF layers
//! (`confium-tc-slh-dsa`).
//!
//! # Representation
//!
//! A triple is one `u64` word per party for each of `a`, `b`, `c = a & b`, so
//! its 64 bit-lanes are 64 independent AND gates that evaluate together:
//! `(XOR_p a_p) & (XOR_p b_p) == XOR_p c_p`.
//!
//! # Trust boundary
//!
//! By default triples come from the OS RNG: the caller's process plays the
//! trusted preprocessor. The OT preprocessing stack ([`ot`]) removes that
//! assumption for two parties — the streaming [`ot::TwoPartyOtPreprocessor`],
//! [`spdz::SpdzContext::from_two_party_ot`] and
//! [`spdz::SpdzContext::from_preprocessed_two_party`] derive MAC key shares,
//! triples, daBits and owned-input authentication from base OT + IKNP
//! extension + COT, with bounded on-demand batch refills. [`ot_transport`]
//! exposes the same two-party protocol as a per-party state machine for
//! round messages carried over any transport (the `confium-net-noise` e2e
//! lives in `confium-it`). For `n > 2`,
//! [`ot_n::preprocess_n_party`] generates n-party authenticated triples and
//! daBits over the same pairwise OT stack (with a pre-reshare consistency
//! check and identifiable additive-phase abort), consumed through
//! [`spdz::SpdzContext::from_preprocessed`] /
//! [`zq_spdz::ZqContext::from_preprocessed`]; the OS-RNG generator remains
//! only as the explicit trusted-dealer test seam.

use zeroize::Zeroize;

/// Triples are refilled in chunks of this size when a circuit outgrows the pool.
const REFILL_TRIPLES: usize = 4096;

/// Error type of the shared Boolean-MPC primitives.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BooleanMpcError {
    /// The party count must be positive.
    #[error("party count must be positive")]
    PartyCountZero,
    /// A gate operand vector did not have one entry per party.
    #[error("party count mismatch: expected {expected}, got {got}")]
    PartyCountMismatch {
        /// Party count the pool was generated for.
        expected: usize,
        /// Party count found in the operand.
        got: usize,
    },
    /// The OS RNG failed while generating preprocessing material.
    #[error("randomness unavailable: {0}")]
    Randomness(String),
    /// A protocol requires at least two parties.
    #[error("at least {min} parties are required, got {got}")]
    TooFewParties {
        /// Minimum party count.
        min: usize,
        /// Party count supplied.
        got: usize,
    },
    /// The SPDZ `GF(2^64)` batch MAC check failed. `parties` lists the
    /// party indices located as corrupt by the degree-1 Shamir/RS MAC
    /// consistency check; it is empty when the fault cannot be attributed
    /// (a corrupted opened value, `n = 2`, or more than one corrupt share).
    #[error("SPDZ GF(2^64) MAC check failed: active corruption detected (parties {parties:?})")]
    MacCheckFailed {
        /// Offending party indices, ascending.
        parties: Vec<usize>,
    },
    /// The SPDZ `Z_q` arithmetic MAC check failed. `parties` lists the party
    /// indices located as corrupt by the degree-1 Shamir/RS code over `Z_q`
    /// (empty when the fault cannot be attributed).
    #[error("SPDZ Z_q MAC check failed: active corruption detected (parties {parties:?})")]
    ZqMacCheckFailed {
        /// Offending party indices, ascending.
        parties: Vec<usize>,
    },
    /// An OT-layer error surfaced during distributed preprocessing.
    #[error("OT preprocessing error: {0}")]
    Ot(String),
}

pub mod ot;
pub mod ot_error;
pub mod ot_n;
pub mod ot_transport;
pub mod sha2;
pub mod spdz;
pub mod spdz_keccak;
pub mod zq_spdz;

/// One party's share of a 64-lane Boolean Beaver triple.
#[derive(Debug, Clone, Copy, Default)]
pub struct LaneBeaverShare {
    /// Share of `a`.
    pub a: u64,
    /// Share of `b`.
    pub b: u64,
    /// Share of `c = a & b`.
    pub c: u64,
}

impl Zeroize for LaneBeaverShare {
    fn zeroize(&mut self) {
        self.a.zeroize();
        self.b.zeroize();
        self.c.zeroize();
    }
}

fn sample_triples(
    n_parties: usize,
    count: usize,
) -> Result<Vec<Vec<LaneBeaverShare>>, BooleanMpcError> {
    let mut per_party: Vec<Vec<LaneBeaverShare>> =
        (0..n_parties).map(|_| Vec::with_capacity(count)).collect();
    let bytes_per_triple = (3 * n_parties - 1) * 8;
    let mut buf = vec![0u8; count * bytes_per_triple];
    if !buf.is_empty() {
        getrandom::fill(&mut buf).map_err(|e| BooleanMpcError::Randomness(e.to_string()))?;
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
            per_party[p].push(LaneBeaverShare {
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
/// Each triple evaluates 64 simultaneous lane-wise AND gates. The pool
/// refills itself from OS randomness when a circuit outgrows the initial
/// allocation, so callers may start it empty (`count == 0`).
pub struct LaneBeaverPool {
    n_parties: usize,
    per_party: Vec<Vec<LaneBeaverShare>>,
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
    /// Returns [`BooleanMpcError::PartyCountZero`] for a zero party count, or
    /// [`BooleanMpcError::Randomness`] if the OS RNG fails.
    pub fn generate(n_parties: usize, count: usize) -> Result<Self, BooleanMpcError> {
        if n_parties == 0 {
            return Err(BooleanMpcError::PartyCountZero);
        }
        let per_party = sample_triples(n_parties, count)?;
        Ok(Self {
            n_parties,
            per_party,
            cursor: 0,
        })
    }

    /// Number of parties this pool serves.
    #[must_use]
    pub const fn party_count(&self) -> usize {
        self.n_parties
    }

    /// Number of unconsumed triples remaining per party.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.per_party[0].len().saturating_sub(self.cursor)
    }

    /// Number of triples consumed so far.
    #[must_use]
    pub const fn consumed(&self) -> usize {
        self.cursor
    }

    /// Evaluate `width` parallel 64-lane bitwise Beaver AND gates.
    ///
    /// `x_shares[p]` and `y_shares[p]` each have length `width`; returns
    /// XOR-additive shares of `x[i] & y[i]` for every `i` without revealing
    /// `x` or `y` (each gate opens the masked `d = x ^ a` and `e = y ^ b`).
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::PartyCountMismatch`] on a dimension
    /// mismatch or [`BooleanMpcError::Randomness`] on a failed refill.
    pub fn and_lanes(
        &mut self,
        x_shares: &[Vec<u64>],
        y_shares: &[Vec<u64>],
    ) -> Result<Vec<Vec<u64>>, BooleanMpcError> {
        let n = self.n_parties;
        if x_shares.len() != n || y_shares.len() != n {
            return Err(BooleanMpcError::PartyCountMismatch {
                expected: n,
                got: x_shares.len().max(y_shares.len()),
            });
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
    pub fn and_one(
        &mut self,
        x_shares: &[u64],
        y_shares: &[u64],
    ) -> Result<Vec<u64>, BooleanMpcError> {
        let n = self.n_parties;
        if x_shares.len() != n || y_shares.len() != n {
            return Err(BooleanMpcError::PartyCountMismatch {
                expected: n,
                got: x_shares.len().max(y_shares.len()),
            });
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

    fn ensure(&mut self, count: usize) -> Result<(), BooleanMpcError> {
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn and_gates_match_plaintext_for_every_party_count() {
        for n in 2usize..=5 {
            let x: Vec<u64> = (0..n as u64).map(|p| p ^ 0x1234_5678_9abc_def0).collect();
            let y: Vec<u64> = (0..n as u64).map(|p| p ^ 0x0fed_cba9_8765_4321).collect();
            let want = x.iter().fold(0u64, |a, v| a ^ v) & y.iter().fold(0u64, |a, v| a ^ v);

            // Pre-generated pool.
            let mut pool = LaneBeaverPool::generate(n, 4).expect("pool");
            let z = pool.and_one(&x, &y).expect("and_one");
            assert_eq!(z.iter().fold(0u64, |a, v| a ^ v), want);
            assert_eq!(pool.consumed(), 1);
            assert_eq!(pool.remaining(), 3);

            // Empty pool with lazy refill: two 64-lane gates in parallel.
            let mut lazy = LaneBeaverPool::generate(n, 0).expect("lazy pool");
            let xs: Vec<Vec<u64>> = (0..n).map(|p| vec![x[p], x[p] ^ 0xFF]).collect();
            let ys: Vec<Vec<u64>> = (0..n).map(|p| vec![y[p], y[p] ^ 0x0F]).collect();
            let want_second =
                x.iter().fold(0u64, |a, v| a ^ v ^ 0xFF) & y.iter().fold(0u64, |a, v| a ^ v ^ 0x0F);
            let w = lazy.and_lanes(&xs, &ys).expect("and_lanes");
            for (gate, want_gate) in [want, want_second].into_iter().enumerate() {
                let xor = (0..n).fold(0u64, |acc, p| acc ^ w[p][gate]);
                assert_eq!(xor, want_gate);
            }
            assert_eq!(lazy.consumed(), 2);
            assert!(lazy.remaining() >= REFILL_TRIPLES - 2);
        }
    }

    #[test]
    fn rejects_zero_party_count_and_operand_mismatch() {
        assert!(matches!(
            LaneBeaverPool::generate(0, 1),
            Err(BooleanMpcError::PartyCountZero)
        ));
        let mut pool = LaneBeaverPool::generate(3, 1).expect("pool");
        let err = pool
            .and_one(&[1u64, 2u64], &[1u64, 2u64, 3u64])
            .unwrap_err();
        assert_eq!(
            err,
            BooleanMpcError::PartyCountMismatch {
                expected: 3,
                got: 3
            }
        );
    }
}
