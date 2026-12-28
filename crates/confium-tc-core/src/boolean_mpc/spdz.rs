//! SPDZ/TinyOT `GF(2^64)` MAC layer for 64-lane Boolean-MPC shares.
//!
//! Upgrades the semi-honest XOR-shared [`super::LaneBeaverPool`] protocol to
//! **active malicious security with abort** (`2^{-64}` soundness error):
//!
//! - Every secret-shared 64-bit lane carries per-bit information-theoretic
//!   `GF(2^64)` MAC shares (`[m_j] = [alpha] * bit_j(x)` under the irreducible
//!   polynomial `X^64 + X^4 + X^3 + X + 1`, where `alpha = XOR_p alpha_p` is
//!   the secret-shared global MAC key).
//! - Linear operations on lanes (`xor`, `xor_public`, `and_public`,
//!   `rotate_left`) preserve the MAC invariant locally with zero interaction.
//! - Every Beaver AND gate records its opened `(d_open, e_open)` values along
//!   with their authenticated MAC shares in the internal MAC transcript.
//! - Before revealing any final output, parties run a 1-round batch
//!   Fiat–Shamir MAC check ([`SpdzContext::verify_mac_batch`]): any active
//!   single-bit corruption of any opened Beaver value anywhere in the circuit
//!   fails with probability `>= 1 - 2^{-64}` and aborts with
//!   [`BooleanMpcError::MacCheckFailed`].
//!
//! Shared by the ML-KEM MPC-over-FO Keccak/FO layer (`confium-tc-ml-kem`,
//! re-exported as `mpc_spdz`) and the planned full-MPC ML-DSA / SLH-DSA
//! upgrades. Like the rest of this module, the preprocessing (MAC key and
//! authenticated triples) comes from the OS RNG: the caller's process models
//! the trusted preprocessor.

use sha3::{Digest as _, Sha3_256};
use zeroize::Zeroize;

use super::BooleanMpcError;

/// Multiplication in `GF(2^64) = GF(2)[X] / (X^64 + X^4 + X^3 + X + 1)`.
///
/// Branch-free and table-free: the carryless product accumulates 64 masked
/// shifted copies of `a` as a `(lo, hi)` 128-bit pair, then the high 64 bits
/// are folded twice (`x^64 = x^4 + x^3 + x + 1`). No secret-dependent
/// branches or memory accesses, so the batch MAC check keeps the module's
/// constant-time posture.
#[must_use]
pub const fn gf2_64_mul(a: u64, b: u64) -> u64 {
    let mut lo = 0u64;
    let mut hi = 0u64;
    let mut p_lo = a;
    let mut p_hi = 0u64;
    let mut i = 0;
    while i < 64 {
        let mask = 0u64.wrapping_sub((b >> i) & 1);
        lo ^= p_lo & mask;
        hi ^= p_hi & mask;
        p_hi = (p_hi << 1) | (p_lo >> 63);
        p_lo <<= 1;
        i += 1;
    }
    // Fold the high 64 bits: x^64 = x^4 + x^3 + x + 1, then fold the
    // (at most 4-bit) carry of the first fold the same way.
    let hi128 = hi as u128;
    let folded = (lo as u128) ^ hi128 ^ (hi128 << 1) ^ (hi128 << 3) ^ (hi128 << 4);
    let top = (folded >> 64) as u64;
    (folded as u64) ^ top ^ (top << 1) ^ (top << 3) ^ (top << 4)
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

    /// Shift the 64 bit-lanes right by `r` (public lane permutation, 0 rounds):
    /// output lane `l` equals input lane `l + r` (zero for the top `r` lanes),
    /// and each per-bit MAC moves with its lane.
    #[must_use]
    pub fn shift_right(&self, r: u32) -> Self {
        let shift = r as usize;
        if shift >= 64 {
            return Self::default();
        }
        let mut macs = [0u64; 64];
        for (j, dst) in macs.iter_mut().enumerate().take(64 - shift) {
            *dst = self.macs[j + shift];
        }
        Self {
            val: self.val >> shift,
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

/// Flat MAC-check transcript: record `i` has opened value `vals[i]` and
/// per-party per-bit MAC shares `macs[i * n_parties .. (i + 1) * n_parties]`.
struct OpenedTranscript {
    vals: Vec<u64>,
    macs: Vec<[u64; 64]>,
    n_parties: usize,
}

impl OpenedTranscript {
    fn new(n_parties: usize) -> Self {
        Self {
            vals: Vec::new(),
            macs: Vec::new(),
            n_parties,
        }
    }

    fn clear(&mut self) {
        self.vals.clear();
        self.macs.clear();
    }
}

/// SPDZ/TinyOT active-security session holding secret-shared `alpha`,
/// preprocessed authenticated Beaver triples, and the MAC check transcript.
pub struct SpdzContext {
    n_parties: usize,
    alpha_shares: Vec<u64>,
    triples: Vec<Vec<AuthLaneBeaverShare>>,
    cursor: usize,
    total_consumed: usize,
    opened: OpenedTranscript,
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
        for m in &mut self.opened.macs {
            m.zeroize();
        }
    }
}

fn fill_u64s(count: usize) -> Result<Vec<u64>, BooleanMpcError> {
    let mut raw = vec![0u8; count * 8];
    if !raw.is_empty() {
        getrandom::fill(&mut raw).map_err(|e| BooleanMpcError::Randomness(e.to_string()))?;
    }
    let out: Vec<u64> = raw
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| u64::from_le_bytes(*c))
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
        let target_mac = alpha & 0u64.wrapping_sub((val >> bit) & 1);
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

/// Authenticated triples are refilled in chunks of this size when a circuit
/// outgrows the context's initial allocation.
const REFILL_AUTH_TRIPLES: usize = 4096;

fn sample_auth_triples(
    n_parties: usize,
    triple_count: usize,
    alpha: u64,
) -> Result<Vec<Vec<AuthLaneBeaverShare>>, BooleanMpcError> {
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
    Ok(triples)
}

impl SpdzContext {
    /// Preprocess a fresh global MAC key `[alpha]` and `triple_count`
    /// authenticated 64-bit lane Beaver triples across `n_parties`.
    ///
    /// The context refills its triple pool from OS randomness when a circuit
    /// outgrows the initial allocation, so callers may start it empty
    /// (`triple_count == 0`).
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::TooFewParties`] when `n_parties < 2`, or
    /// [`BooleanMpcError::Randomness`] if the OS RNG fails.
    pub fn generate(n_parties: usize, triple_count: usize) -> Result<Self, BooleanMpcError> {
        if n_parties < 2 {
            return Err(BooleanMpcError::TooFewParties {
                min: 2,
                got: n_parties,
            });
        }
        let alpha_shares = fill_u64s(n_parties)?;
        let alpha = alpha_shares.iter().fold(0u64, |a, &b| a ^ b);
        let triples = sample_auth_triples(n_parties, triple_count, alpha)?;

        Ok(Self {
            n_parties,
            alpha_shares,
            triples,
            cursor: 0,
            total_consumed: 0,
            opened: OpenedTranscript::new(n_parties),
            gates_evaluated: 0,
            fault: ActiveFaultInjection::default(),
        })
    }

    fn ensure_triples(&mut self, count: usize) -> Result<(), BooleanMpcError> {
        let have = self.triples[0].len().saturating_sub(self.cursor);
        if have >= count {
            return Ok(());
        }
        let extra = (count - have).max(REFILL_AUTH_TRIPLES);
        let alpha = self.alpha_shares.iter().fold(0u64, |a, &b| a ^ b);
        let more = sample_auth_triples(self.n_parties, extra, alpha)?;
        for (party, triples) in self.triples.iter_mut().zip(more) {
            party.extend(triples);
        }
        Ok(())
    }

    /// Total number of authenticated triples consumed over the context's
    /// lifetime (consumed storage is reclaimed periodically, so this is not
    /// `triples.len()`).
    #[must_use]
    pub const fn triples_consumed(&self) -> usize {
        self.total_consumed
    }

    /// Authenticated value share held by `party` for the public 64-bit
    /// constant `c`: party 0 carries the value word and every party carries
    /// its `alpha`-weighted MAC share of `c`'s bits.
    #[must_use]
    pub fn public_lane(&self, party: usize, c: u64) -> AuthLane {
        let alpha = self.alpha_shares[party];
        let mut macs = [0u64; 64];
        for (bit, dst) in macs.iter_mut().enumerate() {
            if (c >> bit) & 1 == 1 {
                *dst = alpha;
            }
        }
        AuthLane {
            val: if party == 0 { c } else { 0 },
            macs,
        }
    }

    /// Authenticate a 64-lane word that belongs to party `owner`: the owner's
    /// value share carries `word`, every other value share is zero, and every
    /// party receives a random MAC share so the MACs XOR to `alpha * bits(word)`.
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::PartyCountMismatch`] if `owner` is out of
    /// range, or [`BooleanMpcError::Randomness`] if the OS RNG fails.
    pub fn authenticate_owned_lane(
        &self,
        owner: usize,
        word: u64,
    ) -> Result<Vec<AuthLane>, BooleanMpcError> {
        let n = self.n_parties;
        if owner >= n {
            return Err(BooleanMpcError::PartyCountMismatch {
                expected: n,
                got: owner + 1,
            });
        }
        let alpha = self.alpha_shares.iter().fold(0u64, |a, &b| a ^ b);
        let rands = fill_u64s((n - 1) * 64)?;
        let mut iter = rands.into_iter();
        let mut out = vec![AuthLane::default(); n];
        out[owner].val = word;
        for bit in 0..64 {
            let target = alpha & 0u64.wrapping_sub((word >> bit) & 1);
            let mut mac_sum = 0u64;
            for slot in out.iter_mut().take(n - 1) {
                let m = iter.next().expect("rng");
                slot.macs[bit] = m;
                mac_sum ^= m;
            }
            out[n - 1].macs[bit] = target ^ mac_sum;
        }
        Ok(out)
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

    /// Party `party`'s share of the global MAC key `alpha`.
    ///
    /// # Panics
    ///
    /// Panics if `party >= party_count()`.
    #[must_use]
    pub fn alpha_share(&self, party: usize) -> u64 {
        self.alpha_shares[party]
    }

    /// XOR a public 64-bit constant `c` into party `party`'s share of an
    /// authenticated lane: party 0's value flips, and every party's MAC is
    /// adjusted by its own `alpha` share (0 rounds).
    #[must_use]
    pub fn xor_public(&self, lane: &AuthLane, party: usize, c: u64) -> AuthLane {
        lane.xor_public(c, party == 0, self.alpha_shares[party])
    }

    /// Authenticate a plain lane layout by attaching preprocessed `GF(2^64)`
    /// per-bit MAC shares (the simulator's input-sharing step).
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::Randomness`] if the OS RNG fails.
    pub fn authenticate_lanes(
        &self,
        plain_lanes: &[u64],
    ) -> Result<Vec<Vec<AuthLane>>, BooleanMpcError> {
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
    /// Returns [`BooleanMpcError::PartyCountMismatch`] on a dimension
    /// mismatch or [`BooleanMpcError::InsufficientTriples`] on pool exhaustion.
    pub fn and_auth_lanes(
        &mut self,
        x_shares: &[Vec<AuthLane>],
        y_shares: &[Vec<AuthLane>],
    ) -> Result<Vec<Vec<AuthLane>>, BooleanMpcError> {
        let n = self.n_parties;
        if x_shares.len() != n || y_shares.len() != n {
            return Err(BooleanMpcError::PartyCountMismatch {
                expected: n,
                got: x_shares.len().max(y_shares.len()),
            });
        }
        let width = x_shares[0].len();
        self.ensure_triples(width)?;
        let start = self.cursor;
        self.cursor += width;
        self.total_consumed += width;

        let mut d_open = vec![0u64; width];
        let mut e_open = vec![0u64; width];
        let base = self.opened.macs.len();
        self.opened.macs.resize(base + width * 2 * n, [0u64; 64]);

        for i in 0..width {
            for p in 0..n {
                let t = &self.triples[p][start + i];
                let d_p = x_shares[p][i].xor(&t.a);
                let e_p = y_shares[p][i].xor(&t.b);
                d_open[i] ^= d_p.val;
                e_open[i] ^= e_p.val;
                self.opened.macs[base + (2 * i) * n + p] = d_p.macs;
                self.opened.macs[base + (2 * i + 1) * n + p] = e_p.macs;
            }
            if self.fault.target_gate == Some(self.gates_evaluated) {
                d_open[i] ^= self.fault.flip_mask;
            }
            self.gates_evaluated += 1;

            self.opened.vals.push(d_open[i]);
            self.opened.vals.push(e_open[i]);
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

        // Reclaim consumed triple storage once it reaches two refill chunks so
        // long circuits (thousands of Keccak permutations) stay bounded.
        if self.cursor >= 2 * REFILL_AUTH_TRIPLES {
            let consumed = self.cursor;
            for party in &mut self.triples {
                for t in &mut party[..consumed] {
                    t.zeroize();
                }
                party.drain(..consumed);
            }
            self.cursor = 0;
        }
        Ok(out)
    }

    /// Record a final output lane opening into the MAC transcript and return
    /// the opened value (caller MUST call [`Self::verify_mac_batch`] before
    /// trusting or releasing the opened bytes).
    pub fn open_and_record(&mut self, lane_shares: &[AuthLane]) -> u64 {
        let mut val = 0u64;
        for sh in lane_shares {
            val ^= sh.val;
            self.opened.macs.push(sh.macs);
        }
        self.opened.vals.push(val);
        val
    }

    /// Execute the 1-round SPDZ/TinyOT batch MAC check over every opened bit
    /// in the transcript with independent Fiat-Shamir `GF(2^64)` coefficients
    /// expanded from a SHAKE256 transcript hash.
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::MacCheckFailed`] if ANY opened bit failed
    /// MAC verification (active malicious tampering detected with
    /// `>= 1 - 2^{-64}` probability).
    pub fn verify_mac_batch(&mut self) -> Result<(), BooleanMpcError> {
        use shake::digest::{ExtendableOutput as _, Update as _, XofReader as _};
        let n = self.opened.n_parties;
        let mut h = Sha3_256::new();
        sha3::Digest::update(&mut h, b"confium-spdz-gf2-64-mac-check-v2");
        for v in &self.opened.vals {
            sha3::Digest::update(&mut h, v.to_le_bytes());
        }
        let seed = h.finalize();
        let mut xof = shake::Shake256::default();
        xof.update(&seed);
        let mut reader = xof.finalize_xof();
        let mut coef_bytes = vec![0u8; 64 * 8];
        let mut coefs = [0u64; 64];

        // Accumulate V = XOR_b r_b * v_b and per-party M_p = XOR_b r_b * m_{b, p}
        // with independent random coefficients r_b from the Fiat-Shamir stream.
        let mut v_acc = 0u64;
        let mut m_acc = vec![0u64; n];

        for (idx, &v) in self.opened.vals.iter().enumerate() {
            let macs = &self.opened.macs[idx * n..(idx + 1) * n];
            reader.read(&mut coef_bytes);
            for (dst, chunk) in coefs.iter_mut().zip(coef_bytes.as_chunks::<8>().0) {
                *dst = u64::from_le_bytes(*chunk);
            }
            for bit in 0..64 {
                let r = coefs[bit];
                v_acc ^= r & 0u64.wrapping_sub((v >> bit) & 1);
                for (dst, mac) in m_acc.iter_mut().zip(macs.iter()) {
                    *dst ^= gf2_64_mul(r, mac[bit]);
                }
            }
        }
        coef_bytes.zeroize();

        // Each party computes sigma_p = M_p ^ (alpha_p * V); the batch check
        // passes iff the XOR of all sigma_p is zero.
        let mut sigma = 0u64;
        for (&m_p, &alpha_p) in m_acc.iter().zip(self.alpha_shares.iter()) {
            sigma ^= m_p ^ gf2_64_mul(alpha_p, v_acc);
        }
        self.opened.clear();

        if sigma != 0 {
            return Err(BooleanMpcError::MacCheckFailed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf2_64_field_axioms_hold() {
        // Identity, commutativity, associativity on samples; inverse of a != 0.
        for a in [1u64, 0x2, 0xdead_beef_cafe_babe, 0xffff_ffff_ffff_ffff] {
            assert_eq!(gf2_64_mul(a, 1), a);
            assert_eq!(gf2_64_mul(1, a), a);
            assert_eq!(gf2_64_mul(a, 0), 0);
        }
        let a = 0x0123_4567_89ab_cdef;
        let b = 0xfedc_ba98_7654_3210;
        let c = 0x5555_aaaa_3333_cccc;
        assert_eq!(gf2_64_mul(a, b), gf2_64_mul(b, a));
        assert_eq!(
            gf2_64_mul(gf2_64_mul(a, b), c),
            gf2_64_mul(a, gf2_64_mul(b, c))
        );
        // a^2 * a^{-1} style check: a^(2^64 - 2) is the inverse in GF(2^64).
        let mut acc = a;
        for _ in 0..62 {
            acc = gf2_64_mul(acc, acc);
            acc = gf2_64_mul(acc, a);
        }
        acc = gf2_64_mul(acc, acc);
        assert_eq!(gf2_64_mul(a, acc), 1);
    }

    #[test]
    fn gf2_64_mul_matches_carryless_reference_on_samples() {
        // Bit-by-bit reference implementation.
        const fn reference(a: u64, b: u64) -> u64 {
            let mut acc = 0u64;
            let mut i = 0;
            while i < 64 {
                if (b >> i) & 1 == 1 {
                    let mut v = 0u128;
                    let mut j = 0;
                    while j < 64 {
                        if (a >> j) & 1 == 1 {
                            v ^= 1u128 << (i as u32 + j as u32);
                        }
                        j += 1;
                    }
                    acc ^= v as u64 ^ fold_high((v >> 64) as u64);
                }
                i += 1;
            }
            acc
        }
        const fn fold_high(hi: u64) -> u64 {
            let hi128 = hi as u128;
            let folded = hi128 ^ (hi128 << 1) ^ (hi128 << 3) ^ (hi128 << 4);
            let top = (folded >> 64) as u64;
            (folded as u64) ^ top ^ (top << 1) ^ (top << 3) ^ (top << 4)
        }
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..64 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let a = state;
            state = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
            let b = state;
            assert_eq!(gf2_64_mul(a, b), reference(a, b));
        }
    }

    #[test]
    fn authenticated_and_matches_plaintext_and_detects_tampering() {
        for n in 2usize..=4 {
            let mut ctx = SpdzContext::generate(n, 4).expect("ctx");
            let xs = vec![0x1234_5678_9abc_def0u64, 0x0fed_cba9_8765_4321];
            let ys = vec![0x00ff_00ff_00ff_00ffu64, 0xffff_0000_ffff_0000];
            let xa = ctx.authenticate_lanes(&xs).expect("auth x");
            let ya = ctx.authenticate_lanes(&ys).expect("auth y");
            let za = ctx.and_auth_lanes(&xa, &ya).expect("and");
            let mut opened = Vec::new();
            for (gate, (&x, &y)) in xs.iter().zip(ys.iter()).enumerate() {
                let shares: Vec<AuthLane> = (0..n).map(|p| za[p][gate]).collect();
                opened.push(ctx.open_and_record(&shares));
                assert_eq!(opened[gate], x & y);
            }
            ctx.verify_mac_batch().expect("honest mac check");

            // Fault injection: flip a bit in the opened d value of gate 0.
            let mut ctx = SpdzContext::generate(n, 4).expect("ctx");
            ctx.set_fault_injection(ActiveFaultInjection {
                target_gate: Some(0),
                flip_mask: 1,
            });
            let xa = ctx.authenticate_lanes(&xs).expect("auth x");
            let ya = ctx.authenticate_lanes(&ys).expect("auth y");
            let za = ctx.and_auth_lanes(&xa, &ya).expect("and");
            let shares: Vec<AuthLane> = (0..n).map(|p| za[p][0]).collect();
            ctx.open_and_record(&shares);
            assert!(matches!(
                ctx.verify_mac_batch(),
                Err(BooleanMpcError::MacCheckFailed)
            ));
        }
    }

    #[test]
    fn triple_storage_is_reclaimed_and_total_consumed_stays_exact() {
        let mut ctx = SpdzContext::generate(2, 0).expect("ctx");
        let width = 3000usize;
        for _ in 0..3 {
            let x = vec![vec![AuthLane::default(); width]; 2];
            let y = vec![vec![AuthLane::default(); width]; 2];
            ctx.and_auth_lanes(&x, &y).expect("and");
        }
        assert_eq!(ctx.triples_consumed(), 3 * width);
        // Consumed storage was drained once it crossed two refill chunks.
        assert!(
            ctx.triples[0].len() < 2 * REFILL_AUTH_TRIPLES + width,
            "unreclaimed triple storage: {}",
            ctx.triples[0].len()
        );
    }

    #[test]
    fn shift_right_moves_lanes_and_macs_and_authenticated_ops_verify() {
        for n in 2usize..=3 {
            let mut ctx = SpdzContext::generate(n, 0).expect("ctx");
            let words = [0xfedc_ba98_7654_3210u64];
            let sh = ctx.authenticate_lanes(&words).expect("auth");
            let mut shifted: Vec<AuthLane> = (0..n).map(|p| sh[p][0].shift_right(16)).collect();
            // Re-authenticate the shifted plaintext: the shifted shares must open
            // to the same value and pass the MAC check.
            let opened = ctx.open_and_record(&shifted);
            ctx.verify_mac_batch().expect("shifted sharing stays valid");
            assert_eq!(opened, words[0] >> 16);

            // Out-of-range shift zeroes the lane and its MACs.
            shifted = (0..n).map(|p| sh[p][0].shift_right(64)).collect();
            assert!(shifted.iter().all(|l| l.val == 0 && l.macs == [0u64; 64]));

            // Public-lane and owner-lane authentication both pass the MAC check.
            let pub_shares: Vec<AuthLane> = (0..n).map(|p| ctx.public_lane(p, 0x1234)).collect();
            assert_eq!(ctx.open_and_record(&pub_shares), 0x1234);
            let own = ctx.authenticate_owned_lane(1, 0xabcd_ef01).expect("owned");
            assert_eq!(ctx.open_and_record(&own), 0xabcd_ef01);
            ctx.verify_mac_batch()
                .expect("public and owned lanes verify");
        }
    }
}
