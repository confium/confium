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

pub(crate) use confium_tc::boolean_mpc::LaneBeaverPool;

impl From<confium_tc::boolean_mpc::BooleanMpcError> for Error {
    fn from(e: confium_tc::boolean_mpc::BooleanMpcError) -> Self {
        match e {
            confium_tc::boolean_mpc::BooleanMpcError::PartyCountZero => {
                Error::RosterConfig("party count must be positive")
            }
            confium_tc::boolean_mpc::BooleanMpcError::PartyCountMismatch { .. } => {
                Error::RosterConfig("party count mismatch")
            }
            confium_tc::boolean_mpc::BooleanMpcError::Randomness(msg) => Error::Randomness(msg),
            confium_tc::boolean_mpc::BooleanMpcError::TooFewParties { .. } => {
                Error::RosterConfig("at least two parties are required")
            }
            confium_tc::boolean_mpc::BooleanMpcError::MacCheckFailed { parties }
            | confium_tc::boolean_mpc::BooleanMpcError::ZqMacCheckFailed { parties } => {
                Error::MacCheckFailed { parties }
            }
            confium_tc::boolean_mpc::BooleanMpcError::Ot(_) => {
                Error::MalformedShare("OT preprocessing failed")
            }
        }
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
