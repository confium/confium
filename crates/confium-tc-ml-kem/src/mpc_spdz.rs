//! Maliciously-secure TinyOT/SPDZ `GF(2^64)` MAC layer for Boolean-MPC
//! `Keccak-f[1600]` and FO-transform openings (issue #489).
//!
//! Upgrades [`crate::mpc_keccak`] from semi-honest online security to
//! **active malicious security with abort** (`2^{-64}` soundness error):
//!
//! - Every secret-shared 64-bit lane carries per-bit information-theoretic
//!   `GF(2^64)` MAC shares (`[m_j] = [alpha] * bit_j(x)` under irreducible
//!   polynomial `X^64 + X^4 + X^3 + X + 1`, where `alpha = XOR_p alpha_p` is
//!   the secret-shared global MAC key).
//! - All linear Keccak operations (`theta`, `rho` bit rotations, `pi`, `iota`
//!   public constants) preserve the MAC invariant locally with **zero
//!   interaction** (rotating a lane permutes its 64 per-bit MACs).
//! - Every `chi` Beaver AND gate records its opened `(d_open, e_open)` values
//!   along with their authenticated MAC shares into the internal MAC transcript.
//! - Before revealing any final output (`K`), parties execute a 1-round batch
//!   Fiat-Shamir MAC check ([`SpdzContext::verify_mac_batch`]): any active
//!   single-bit corruption of ANY opened Beaver value anywhere in the circuit
//!   fails with probability `>= 1 - 2^{-64}` and aborts with
//!   [`Error::MalformedShare`].

use sha3::{Digest as _, Sha3_256};
use zeroize::Zeroize;

use crate::error::{Error, Result};

/// Irreducible reduction constant for `GF(2^64) = GF(2)[X] / (X^64 + X^4 + X^3 + X + 1)`.
const GF64_POLY: u64 = 0x1b;

/// Keccak-f[1600] round constants (FIPS 202 §3.2.5).
const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Keccak-f[1600] rotation offsets indexed by `x + 5 * y`.
const RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

/// Multiplication in `GF(2^64)` modulo `X^64 + X^4 + X^3 + X + 1`.
#[must_use]
pub const fn gf2_64_mul(mut a: u64, mut b: u64) -> u64 {
    let mut acc = 0u64;
    let mut i = 0;
    while i < 64 {
        let mask = 0u64.wrapping_sub(b & 1);
        acc ^= a & mask;
        let carry = a >> 63;
        a = (a << 1) ^ (0u64.wrapping_sub(carry) & GF64_POLY);
        b >>= 1;
        i += 1;
    }
    acc
}

/// One party's TinyOT/SPDZ authenticated 64-bit lane share:
/// `val` holds 64 packed bit shares, and `macs[j]` holds party `p`'s 64-bit
/// MAC share on bit `j`, satisfying `XOR_p macs_p[j] == alpha * bit_j(XOR_p val_p)`.
#[derive(Debug, Clone, Copy)]
pub struct AuthLane {
    /// 64 packed bit shares.
    pub val: u64,
    /// Per-bit 64-bit MAC shares in `GF(2^64)`.
    pub macs: [u64; 64],
}

impl Default for AuthLane {
    fn default() -> Self {
        Self {
            val: 0,
            macs: [0u64; 64],
        }
    }
}

impl Zeroize for AuthLane {
    fn zeroize(&mut self) {
        self.val.zeroize();
        self.macs.zeroize();
    }
}

impl AuthLane {
    /// Bitwise XOR of two authenticated lanes (0 rounds).
    #[must_use]
    pub fn xor(&self, rhs: &Self) -> Self {
        let mut macs = [0u64; 64];
        for (dst, (&l, &r)) in macs.iter_mut().zip(self.macs.iter().zip(rhs.macs.iter())) {
            *dst = l ^ r;
        }
        Self {
            val: self.val ^ rhs.val,
            macs,
        }
    }

    /// XOR a public 64-bit constant `c` into this party's authenticated lane
    /// (party 0 flips `val`, every party adjusts MAC shares by `alpha_p`).
    #[must_use]
    pub fn xor_public(&self, c: u64, is_party_zero: bool, alpha_share: u64) -> Self {
        let mut macs = self.macs;
        for (bit, dst) in macs.iter_mut().enumerate() {
            let mask = 0u64.wrapping_sub((c >> bit) & 1);
            *dst ^= alpha_share & mask;
        }
        Self {
            val: if is_party_zero {
                self.val ^ c
            } else {
                self.val
            },
            macs,
        }
    }

    /// Multiply each bit of this authenticated lane by a public 64-bit mask `pub_bits`
    /// (`bit_j(out) = bit_j(pub_bits) & bit_j(self)`, 0 rounds).
    #[must_use]
    pub fn and_public(&self, pub_bits: u64) -> Self {
        let mut macs = [0u64; 64];
        for (bit, dst) in macs.iter_mut().enumerate() {
            let mask = 0u64.wrapping_sub((pub_bits >> bit) & 1);
            *dst = self.macs[bit] & mask;
        }
        Self {
            val: self.val & pub_bits,
            macs,
        }
    }

    /// Rotate bits left by `r` (`0..64`), permuting the per-bit MACs in tandem (0 rounds).
    #[must_use]
    pub fn rotate_left(&self, r: u32) -> Self {
        let shift = (r as usize) & 63;
        let mut macs = [0u64; 64];
        for j in 0..64 {
            macs[(j + shift) & 63] = self.macs[j];
        }
        Self {
            val: self.val.rotate_left(r),
            macs,
        }
    }
}

/// Authenticated 64-bit Boolean Beaver triple share `(a, b, c)` where `a & b == c`
/// and every bit of `a`, `b`, `c` is MAC-authenticated under global `alpha`.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuthLaneBeaverShare {
    /// Authenticated `a`.
    pub a: AuthLane,
    /// Authenticated `b`.
    pub b: AuthLane,
    /// Authenticated `c = a & b`.
    pub c: AuthLane,
}

impl Zeroize for AuthLaneBeaverShare {
    fn zeroize(&mut self) {
        self.a.zeroize();
        self.b.zeroize();
        self.c.zeroize();
    }
}

/// Optional fault-injection hook for testing active malicious security.
#[derive(Debug, Clone, Copy, Default)]
pub struct ActiveFaultInjection {
    /// Zero-based gate index whose opened `d_open` word will be corrupted.
    pub target_gate: Option<usize>,
    /// Non-zero bitmask XORed into `d_open` at `target_gate`.
    pub flip_mask: u64,
}

/// One recorded opened 64-bit lane plus each party's per-bit MAC shares for
/// deferred batch SPDZ verification.
struct OpenedRecord {
    opened_val: u64,
    party_macs: Vec<[u64; 64]>,
}

/// SPDZ/TinyOT active-security session holding secret-shared `alpha`,
/// preprocessed authenticated Beaver triples, and the MAC check transcript.
pub struct SpdzContext {
    n_parties: usize,
    alpha_shares: Vec<u64>,
    triples: Vec<Vec<AuthLaneBeaverShare>>,
    cursor: usize,
    opened: Vec<OpenedRecord>,
    gates_evaluated: usize,
    fault: ActiveFaultInjection,
}

impl Drop for SpdzContext {
    fn drop(&mut self) {
        self.alpha_shares.zeroize();
        for party in &mut self.triples {
            for t in party.iter_mut() {
                t.zeroize();
            }
        }
        for rec in &mut self.opened {
            for m in &mut rec.party_macs {
                m.zeroize();
            }
        }
    }
}

fn fill_u64s(count: usize) -> Result<Vec<u64>> {
    let mut raw = vec![0u8; count * 8];
    if !raw.is_empty() {
        getrandom::fill(&mut raw).map_err(|e| Error::Randomness(e.to_string()))?;
    }
    let out: Vec<u64> = raw
        .chunks_exact(8)
        .map(|c| u64::from_le_bytes(c.try_into().expect("8B")))
        .collect();
    raw.zeroize();
    Ok(out)
}

fn share_auth_lane(
    val: u64,
    alpha: u64,
    n: usize,
    rng: &mut impl Iterator<Item = u64>,
) -> Vec<AuthLane> {
    let mut out = vec![AuthLane::default(); n];
    let mut val_sum = 0u64;
    for slot in out.iter_mut().take(n - 1) {
        let v = rng.next().expect("rng");
        slot.val = v;
        val_sum ^= v;
    }
    out[n - 1].val = val ^ val_sum;

    for bit in 0..64 {
        let target_mac = if (val >> bit) & 1 == 1 { alpha } else { 0 };
        let mut mac_sum = 0u64;
        for slot in out.iter_mut().take(n - 1) {
            let m = rng.next().expect("rng");
            slot.macs[bit] = m;
            mac_sum ^= m;
        }
        out[n - 1].macs[bit] = target_mac ^ mac_sum;
    }
    out
}

impl SpdzContext {
    /// Preprocess a fresh global MAC key `[alpha]` and `triple_count`
    /// authenticated 64-bit lane Beaver triples across `n_parties`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] or [`Error::Randomness`].
    pub fn generate(n_parties: usize, triple_count: usize) -> Result<Self> {
        if n_parties < 2 {
            return Err(Error::RosterConfig("SPDZ requires at least 2 parties"));
        }
        let alpha_shares = fill_u64s(n_parties)?;
        let alpha = alpha_shares.iter().fold(0u64, |a, &b| a ^ b);

        // Randomness per triple: 2 plain words (a, b) + 3 * (n-1) * 65 words for sharing (a,b,c).
        let words_per_triple = 2 + 3 * (n_parties - 1) * 65;
        let rands = fill_u64s(triple_count * words_per_triple)?;
        let mut iter = rands.into_iter();

        let mut triples: Vec<Vec<AuthLaneBeaverShare>> = (0..n_parties)
            .map(|_| Vec::with_capacity(triple_count))
            .collect();
        for _ in 0..triple_count {
            let a_plain = iter.next().expect("a");
            let b_plain = iter.next().expect("b");
            let c_plain = a_plain & b_plain;
            let a_sh = share_auth_lane(a_plain, alpha, n_parties, &mut iter);
            let b_sh = share_auth_lane(b_plain, alpha, n_parties, &mut iter);
            let c_sh = share_auth_lane(c_plain, alpha, n_parties, &mut iter);
            for p in 0..n_parties {
                triples[p].push(AuthLaneBeaverShare {
                    a: a_sh[p],
                    b: b_sh[p],
                    c: c_sh[p],
                });
            }
        }

        Ok(Self {
            n_parties,
            alpha_shares,
            triples,
            cursor: 0,
            opened: Vec::new(),
            gates_evaluated: 0,
            fault: ActiveFaultInjection::default(),
        })
    }

    /// Configure an active fault injection (for testing malicious corruption detection).
    pub fn set_fault_injection(&mut self, fault: ActiveFaultInjection) {
        self.fault = fault;
    }

    /// Number of participating parties.
    #[must_use]
    pub const fn party_count(&self) -> usize {
        self.n_parties
    }

    /// Authenticate a secret byte slice (XOR-shared across parties) by attaching
    /// preprocessed `GF(2^64)` per-bit MAC shares.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] or [`Error::Randomness`].
    pub fn authenticate_lanes(&self, plain_lanes: &[u64]) -> Result<Vec<Vec<AuthLane>>> {
        let alpha = self.alpha_shares.iter().fold(0u64, |a, &b| a ^ b);
        let rands = fill_u64s(plain_lanes.len() * (self.n_parties - 1) * 65)?;
        let mut iter = rands.into_iter();
        let mut per_party = vec![Vec::with_capacity(plain_lanes.len()); self.n_parties];
        for &lane in plain_lanes {
            let sh = share_auth_lane(lane, alpha, self.n_parties, &mut iter);
            for p in 0..self.n_parties {
                per_party[p].push(sh[p]);
            }
        }
        Ok(per_party)
    }

    /// Evaluate `width` parallel authenticated 64-bit Beaver AND gates,
    /// recording all opened `(d_open, e_open)` values in the MAC transcript.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] or [`Error::MalformedShare`].
    pub fn and_auth_lanes(
        &mut self,
        x_shares: &[Vec<AuthLane>],
        y_shares: &[Vec<AuthLane>],
    ) -> Result<Vec<Vec<AuthLane>>> {
        let n = self.n_parties;
        if x_shares.len() != n || y_shares.len() != n {
            return Err(Error::RosterConfig("party count mismatch"));
        }
        let width = x_shares[0].len();
        if self.triples[0].len().saturating_sub(self.cursor) < width {
            return Err(Error::MalformedShare(
                "insufficient authenticated Beaver triples",
            ));
        }
        let start = self.cursor;
        self.cursor += width;

        let mut d_open = vec![0u64; width];
        let mut e_open = vec![0u64; width];
        let mut d_macs = vec![vec![[0u64; 64]; n]; width];
        let mut e_macs = vec![vec![[0u64; 64]; n]; width];

        for i in 0..width {
            for p in 0..n {
                let t = &self.triples[p][start + i];
                let d_p = x_shares[p][i].xor(&t.a);
                let e_p = y_shares[p][i].xor(&t.b);
                d_open[i] ^= d_p.val;
                e_open[i] ^= e_p.val;
                d_macs[i][p] = d_p.macs;
                e_macs[i][p] = e_p.macs;
            }
            if self.fault.target_gate == Some(self.gates_evaluated) {
                d_open[i] ^= self.fault.flip_mask;
            }
            self.gates_evaluated += 1;

            self.opened.push(OpenedRecord {
                opened_val: d_open[i],
                party_macs: std::mem::take(&mut d_macs[i]),
            });
            self.opened.push(OpenedRecord {
                opened_val: e_open[i],
                party_macs: std::mem::take(&mut e_macs[i]),
            });
        }

        let mut out = vec![vec![AuthLane::default(); width]; n];
        for (p, party_out) in out.iter_mut().enumerate() {
            let alpha_p = self.alpha_shares[p];
            for (i, dst) in party_out.iter_mut().enumerate() {
                let t = &self.triples[p][start + i];
                // [z] = (d & [b]) ^ (e & [a]) ^ [c] ^ (d & e)
                let db = t.b.and_public(d_open[i]);
                let ea = t.a.and_public(e_open[i]);
                let sum = db.xor(&ea).xor(&t.c);
                *dst = sum.xor_public(d_open[i] & e_open[i], p == 0, alpha_p);
            }
        }
        Ok(out)
    }

    /// Record a final output lane opening into the MAC transcript and return
    /// the opened value (caller MUST call [`Self::verify_mac_batch`] before
    /// trusting or releasing the opened bytes!).
    pub fn open_and_record(&mut self, lane_shares: &[AuthLane]) -> u64 {
        let mut val = 0u64;
        let mut macs = Vec::with_capacity(self.n_parties);
        for sh in lane_shares {
            val ^= sh.val;
            macs.push(sh.macs);
        }
        self.opened.push(OpenedRecord {
            opened_val: val,
            party_macs: macs,
        });
        val
    }

    /// Execute the 1-round SPDZ/TinyOT batch MAC check over every opened bit
    /// in the transcript using a Fiat-Shamir `GF(2^64)` challenge `chi`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MalformedShare`] if ANY opened bit failed MAC
    /// verification (active malicious tampering detected with `>= 1 - 2^{-64}`
    /// probability).
    pub fn verify_mac_batch(&mut self) -> Result<()> {
        // Derive Fiat-Shamir challenge chi ∈ GF(2^64) \ {0} over all opened words.
        let mut h = Sha3_256::new();
        sha3::Digest::update(&mut h, b"confium-spdz-gf2-64-mac-check-v1");
        for rec in &self.opened {
            sha3::Digest::update(&mut h, rec.opened_val.to_le_bytes());
        }
        let digest = h.finalize();
        let mut chi = u64::from_le_bytes(digest[..8].try_into().expect("8B"));
        if chi == 0 {
            chi = 1;
        }

        // Accumulate V = XOR_k chi^k * v_k and per-party M_p = XOR_k chi^k * m_{k, p}.
        let mut v_acc = 0u64;
        let mut m_acc = vec![0u64; self.n_parties];
        let mut weight = 1u64;

        for rec in &self.opened {
            for bit in 0..64 {
                if (rec.opened_val >> bit) & 1 == 1 {
                    v_acc ^= weight;
                }
                for (dst, macs) in m_acc.iter_mut().zip(rec.party_macs.iter()) {
                    *dst ^= gf2_64_mul(weight, macs[bit]);
                }
                weight = gf2_64_mul(weight, chi);
            }
        }

        // Each party computes sigma_p = M_p ^ (alpha_p * V); sum must be 0.
        let mut sigma_sum = 0u64;
        for (&m_p, &alpha_p) in m_acc.iter().zip(self.alpha_shares.iter()) {
            let sigma_p = m_p ^ gf2_64_mul(alpha_p, v_acc);
            sigma_sum ^= sigma_p;
        }
        self.opened.clear();

        if sigma_sum != 0 {
            return Err(Error::MalformedShare(
                "SPDZ GF(2^64) MAC check failed: active corruption detected",
            ));
        }
        Ok(())
    }
}

/// Evaluate `Keccak-f[1600]` with full TinyOT/SPDZ `GF(2^64)` MAC
/// authentication (`600` authenticated lane Beaver triples, 24 online rounds).
///
/// # Errors
///
/// Propagates errors from [`SpdzContext::and_auth_lanes`].
pub fn mpc_spdz_keccak_f1600(states: &mut [[AuthLane; 25]], ctx: &mut SpdzContext) -> Result<()> {
    let n = states.len();
    if n != ctx.party_count() {
        return Err(Error::RosterConfig("SPDZ state party count mismatch"));
    }

    let mut b_states = vec![[AuthLane::default(); 25]; n];
    let mut lhs = vec![vec![AuthLane::default(); 25]; n];
    let mut rhs = vec![vec![AuthLane::default(); 25]; n];

    for &rc in &RC {
        for p in 0..n {
            let a = &states[p];
            let alpha_p = ctx.alpha_shares[p];
            let mut c = [AuthLane::default(); 5];
            for x in 0..5 {
                c[x] = a[x]
                    .xor(&a[x + 5])
                    .xor(&a[x + 10])
                    .xor(&a[x + 15])
                    .xor(&a[x + 20]);
            }
            let mut d = [AuthLane::default(); 5];
            for x in 0..5 {
                d[x] = c[(x + 4) % 5].xor(&c[(x + 1) % 5].rotate_left(1));
            }
            let b = &mut b_states[p];
            for y in 0..5 {
                for (x, dx) in d.iter().enumerate() {
                    let idx = x + 5 * y;
                    let after_theta = a[idx].xor(dx);
                    let pi_x = y;
                    let pi_y = (2 * x + 3 * y) % 5;
                    b[pi_x + 5 * pi_y] = after_theta.rotate_left(RHO[idx]);
                }
            }
            // Chi inputs: lhs = ~B[x+1, y] (XOR public u64::MAX), rhs = B[x+2, y].
            for y in 0..5 {
                for x in 0..5 {
                    let idx = x + 5 * y;
                    let b1 = b[((x + 1) % 5) + 5 * y];
                    let b2 = b[((x + 2) % 5) + 5 * y];
                    lhs[p][idx] = b1.xor_public(u64::MAX, p == 0, alpha_p);
                    rhs[p][idx] = b2;
                }
            }
        }

        let prod = ctx.and_auth_lanes(&lhs, &rhs)?;

        for p in 0..n {
            for idx in 0..25 {
                states[p][idx] = b_states[p][idx].xor(&prod[p][idx]);
            }
            states[p][0] = states[p][0].xor_public(rc, p == 0, ctx.alpha_shares[p]);
        }
    }

    for st in &mut b_states {
        for lane in st {
            lane.zeroize();
        }
    }
    Ok(())
}

/// Evaluate authenticated Boolean-MPC `SHA3-512` over secret-shared 64-byte
/// input (e.g. `m' || H(ek)`), verify ALL `600 * 2 + 8` opened lane MACs via
/// SPDZ batch check, and return the authenticated 64-byte digest ONLY if the
/// MAC check passes.
///
/// # Errors
///
/// Returns [`Error::MalformedShare`] if active tampering is detected.
pub fn mpc_spdz_sha3_512_verified(
    secret_input_64: &[u8; 64],
    ctx: &mut SpdzContext,
) -> Result<[u8; 64]> {
    let mut plain_lanes = [0u64; 8];
    for (i, chunk) in secret_input_64.chunks_exact(8).enumerate() {
        plain_lanes[i] = u64::from_le_bytes(chunk.try_into().expect("8B"));
    }
    let auth_in = ctx.authenticate_lanes(&plain_lanes)?;
    plain_lanes.zeroize();

    let n = ctx.party_count();
    let mut states = vec![[AuthLane::default(); 25]; n];
    for p in 0..n {
        states[p][..8].copy_from_slice(&auth_in[p]);
        // SHA3-512 rate = 72 bytes (9 lanes): lane 8 holds domain sep 0x06 at byte 0 and 0x80 at byte 7.
        let pad_lane: u64 = 0x06u64 | (0x80u64 << 56);
        states[p][8] = states[p][8].xor_public(pad_lane, p == 0, ctx.alpha_shares[p]);
    }

    mpc_spdz_keccak_f1600(&mut states, ctx)?;

    // Open output lanes into transcript, THEN run batch MAC check before releasing.
    let mut digest = [0u8; 64];
    for lane_idx in 0..8 {
        let shares: Vec<AuthLane> = states.iter().map(|st| st[lane_idx]).collect();
        let word = ctx.open_and_record(&shares);
        digest[lane_idx * 8..(lane_idx + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    for st in &mut states {
        for lane in st {
            lane.zeroize();
        }
    }

    ctx.verify_mac_batch()?;
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::Sha3_512;

    #[test]
    fn gf2_64_field_axioms_hold() {
        let a = 0x8000_0000_1234_5678u64;
        let b = 0xdead_beef_cafe_babeu64;
        let c = 0x0123_4567_89ab_cdefu64;
        assert_eq!(gf2_64_mul(a, 1), a);
        assert_eq!(gf2_64_mul(a, 0), 0);
        assert_eq!(gf2_64_mul(a, b), gf2_64_mul(b, a));
        assert_eq!(
            gf2_64_mul(a, b ^ c),
            gf2_64_mul(a, b) ^ gf2_64_mul(a, c),
            "distributivity"
        );
        assert_eq!(
            gf2_64_mul(gf2_64_mul(a, b), c),
            gf2_64_mul(a, gf2_64_mul(b, c)),
            "associativity"
        );
    }

    #[test]
    fn spdz_sha3_512_honest_matches_sha3_crate_bit_for_bit() {
        let mut input = [0u8; 64];
        getrandom::fill(&mut input).expect("rng");
        let expected: [u8; 64] = Sha3_512::digest(input).into();

        let mut ctx = SpdzContext::generate(3, 600).expect("spdz ctx");
        let got = mpc_spdz_sha3_512_verified(&input, &mut ctx).expect("honest spdz sha3_512");
        assert_eq!(got, expected);
    }

    #[test]
    fn spdz_detects_single_bit_active_corruption_mid_keccak_and_aborts() {
        let mut input = [0u8; 64];
        getrandom::fill(&mut input).expect("rng");

        // Flip ONE single bit in gate #317 (round 12 of Keccak-f[1600])!
        let mut ctx = SpdzContext::generate(3, 600).expect("spdz ctx");
        ctx.set_fault_injection(ActiveFaultInjection {
            target_gate: Some(317),
            flip_mask: 1u64 << 41,
        });
        let err = mpc_spdz_sha3_512_verified(&input, &mut ctx)
            .expect_err("single-bit active fault MUST abort SPDZ MAC check");
        assert!(
            matches!(err, Error::MalformedShare(_)),
            "expected MalformedShare MAC abort, got {err:?}"
        );
    }
}
