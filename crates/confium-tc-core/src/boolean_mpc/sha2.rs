//! Boolean-MPC `SHA-256` / `SHA-512` compression circuits over 64-lane shares.
//!
//! Bit-sliced SHA-2 compression on the shared 64-lane Boolean-MPC
//! representation: a secret 32-bit (SHA-256) or 64-bit (SHA-512) word is a
//! *shared lane* — one lane share per party — whose 64 bits are 64 parallel
//! Boolean wires. Linear steps (XOR, public-constant XOR, shifts/rotations,
//! public masks) are local; additions are Kogge-Stone parallel-prefix adders
//! and multi-operand sums use 3:2 carry-save adders, so a whole compression
//! costs ~4.1k (SHA-256) / ~5.2k (SHA-512) 64-lane AND gates.
//!
//! The circuits are generic over [`Sha2Backend`] so the same code runs on:
//!
//! - the SPDZ/TinyOT `GF(2^64)` authenticated lane layer
//!   ([`SpdzContext`] / [`AuthLane`], implemented here) — every gate is one
//!   authenticated Beaver triple recorded in the MAC-check transcript;
//! - the semi-honest XOR-shared lane pool ([`LaneBeaverPool`] / `u64`,
//!   implemented here), and the SLH-DSA crate's streaming Beaver source.
//!
//! [`Sha2Workspace`] holds the wire arena (reused across compressions) and
//! the gate batch scratch buffers, so a compression does not allocate per
//! round. [`sha256_hash`] / [`sha512_hash`] assemble padded multi-block
//! messages from public and secret-shared byte lanes and squeeze the digest.
//!
//! Used by `confium-tc-slh-dsa` for the FIPS 205 `SLH-DSA-SHA2-*` parameter
//! sets (issue #740): `PRF`, `F`, the HMAC-based `PRF_msg` and the SHA-2
//! midstate-prefixed public hashes.

use super::spdz::{AuthLane, SpdzContext};
use super::{BooleanMpcError, LaneBeaverPool};

/// SHA-256 initial hash value (FIPS 180-4 §5.3.3).
pub const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// SHA-512 initial hash value (FIPS 180-4 §5.3.5).
pub const SHA512_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

/// SHA-256 round constants (FIPS 180-4 §4.2.2).
#[rustfmt::skip]
pub const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

/// SHA-512 round constants (FIPS 180-4 §4.2.3).
#[rustfmt::skip]
pub const SHA512_K: [u64; 80] = [
    0x428a_2f98_d728_ae22, 0x7137_4491_23ef_65cd, 0xb5c0_fbcf_ec4d_3b2f, 0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538, 0x59f1_11f1_b605_d019, 0x923f_82a4_af19_4f9b, 0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242, 0x1283_5b01_4570_6fbe, 0x2431_85be_4ee4_b28c, 0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f, 0x80de_b1fe_3b16_96b1, 0x9bdc_06a7_25c7_1235, 0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2, 0xefbe_4786_384f_25e3, 0x0fc1_9dc6_8b8c_d5b5, 0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275, 0x4a74_84aa_6ea6_e483, 0x5cb0_a9dc_bd41_fbd4, 0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab, 0xa831_c66d_2db4_3210, 0xb003_27c8_98fb_213f, 0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2, 0xd5a7_9147_930a_a725, 0x06ca_6351_e003_826f, 0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc, 0x2e1b_2138_5c26_c926, 0x4d2c_6dfc_5ac4_2aed, 0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de, 0x766a_0abb_3c77_b2a8, 0x81c2_c92e_47ed_aee6, 0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364, 0xa81a_664b_bc42_3001, 0xc24b_8b70_d0f8_9791, 0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218, 0xd699_0624_5565_a910, 0xf40e_3585_5771_202a, 0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8, 0x1e37_6c08_5141_ab53, 0x2748_774c_df8e_eb99, 0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63, 0x4ed8_aa4a_e341_8acb, 0x5b9c_ca4f_7763_e373, 0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc, 0x78a5_636f_4317_2f60, 0x84c8_7814_a1f0_ab72, 0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28, 0xa450_6ceb_de82_bde9, 0xbef9_a3f7_b2c6_7915, 0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c, 0xd186_b8c7_21c0_c207, 0xeada_7dd6_cde0_eb1e, 0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba, 0x0a63_7dc5_a2c8_98a6, 0x113f_9804_bef9_0dae, 0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84, 0x32ca_ab7b_40c7_2493, 0x3c9e_be0a_15c9_bebc, 0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6, 0x597f_299c_fc65_7e2a, 0x5fcb_6fab_3ad6_faec, 0x6c44_198c_4a47_5817,
];

/// SHA-256 chaining value after absorbing one 64-byte block from the
/// standard IV: the public midstate of a FIPS 205 `PK.seed` prefix block
/// (`PK.seed ‖ 0^(64−n)`), computed in the clear.
#[must_use]
pub fn sha256_midstate(block: &[u8; 64]) -> [u32; 8] {
    let mut state = SHA256_IV;
    sha2::block_api::compress256(&mut state, &[*block]);
    state
}

/// SHA-512 chaining value after absorbing one 128-byte block from the
/// standard IV: the public midstate of a FIPS 205 `PK.seed` prefix block
/// (`PK.seed ‖ 0^(128−n)`), computed in the clear.
#[must_use]
pub fn sha512_midstate(block: &[u8; 128]) -> [u64; 8] {
    let mut state = SHA512_IV;
    sha2::block_api::compress512(&mut state, &[*block]);
    state
}

/// One party's share of a single 64-bit lane word used by the SHA-2 circuits.
///
/// Linear operations must preserve the backend's invariant (XOR-additive
/// shares for the semi-honest backend, per-bit `GF(2^64)` MACs for the
/// authenticated backend) with zero interaction.
pub trait Sha2Lane: Copy + Default {
    /// XOR of two lane shares.
    fn share_xor(&self, rhs: &Self) -> Self;
    /// XOR a public 64-bit constant into party `party`'s lane share.
    fn share_xor_public(&self, party: usize, alpha_share: u64, c: u64) -> Self;
    /// Multiply every one of the 64 bit-lanes by the corresponding bit of
    /// the public mask.
    fn share_and_public(&self, mask: u64) -> Self;
    /// Shift the 64 bit-lanes left by `r` (bits shifted out are zero).
    fn share_shl(&self, r: u32) -> Self;
    /// Shift the 64 bit-lanes right by `r` (bits shifted out are zero).
    fn share_shr(&self, r: u32) -> Self;
}

impl Sha2Lane for u64 {
    fn share_xor(&self, rhs: &Self) -> Self {
        self ^ rhs
    }

    fn share_xor_public(&self, party: usize, _alpha_share: u64, c: u64) -> Self {
        if party == 0 { self ^ c } else { *self }
    }

    fn share_and_public(&self, mask: u64) -> Self {
        self & mask
    }

    fn share_shl(&self, r: u32) -> Self {
        if r >= 64 { 0 } else { self << r }
    }

    fn share_shr(&self, r: u32) -> Self {
        if r >= 64 { 0 } else { self >> r }
    }
}

impl Sha2Lane for AuthLane {
    fn share_xor(&self, rhs: &Self) -> Self {
        AuthLane::xor(self, rhs)
    }

    fn share_xor_public(&self, party: usize, alpha_share: u64, c: u64) -> Self {
        AuthLane::xor_public(self, c, party == 0, alpha_share)
    }

    fn share_and_public(&self, mask: u64) -> Self {
        AuthLane::and_public(self, mask)
    }

    fn share_shl(&self, r: u32) -> Self {
        AuthLane::shift_left(self, r)
    }

    fn share_shr(&self, r: u32) -> Self {
        AuthLane::shift_right(self, r)
    }
}

/// Backend supplying the 64-lane AND gates of the SHA-2 circuits.
///
/// `and_lanes_into` evaluates `width` parallel 64-lane AND gates given
/// party-major operands (`xs[party][gate]`, `ys[party][gate]`) and writes
/// the party-major output shares into `zs[party][gate]`. On the SPDZ layer
/// every gate records its opened `(d, e)` values and MAC shares in the
/// [`SpdzContext`] MAC transcript; the caller runs
/// [`SpdzContext::verify_mac_batch`] before trusting any opened output.
pub trait Sha2Backend {
    /// Lane share type of this backend.
    type Lane: Sha2Lane;

    /// Number of parties.
    fn party_count(&self) -> usize;

    /// Party `party`'s share of the global MAC key (`0` for semi-honest
    /// XOR sharing).
    fn alpha_share(&self, party: usize) -> u64;

    /// Evaluate `width` parallel 64-lane AND gates into `zs`.
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::PartyCountMismatch`] on a dimension
    /// mismatch or propagates the backend's preprocessing/gate errors.
    fn and_lanes_into(
        &mut self,
        xs: &[Vec<Self::Lane>],
        ys: &[Vec<Self::Lane>],
        zs: &mut [Vec<Self::Lane>],
    ) -> Result<(), BooleanMpcError>;
}

impl Sha2Backend for LaneBeaverPool {
    type Lane = u64;

    fn party_count(&self) -> usize {
        LaneBeaverPool::party_count(self)
    }

    fn alpha_share(&self, _party: usize) -> u64 {
        0
    }

    fn and_lanes_into(
        &mut self,
        xs: &[Vec<u64>],
        ys: &[Vec<u64>],
        zs: &mut [Vec<u64>],
    ) -> Result<(), BooleanMpcError> {
        let z = LaneBeaverPool::and_lanes(self, xs, ys)?;
        for (dst, src) in zs.iter_mut().zip(z) {
            *dst = src;
        }
        Ok(())
    }
}

impl Sha2Backend for SpdzContext {
    type Lane = AuthLane;

    fn party_count(&self) -> usize {
        SpdzContext::party_count(self)
    }

    fn alpha_share(&self, party: usize) -> u64 {
        SpdzContext::alpha_share(self, party)
    }

    fn and_lanes_into(
        &mut self,
        xs: &[Vec<AuthLane>],
        ys: &[Vec<AuthLane>],
        zs: &mut [Vec<AuthLane>],
    ) -> Result<(), BooleanMpcError> {
        let z = SpdzContext::and_auth_lanes(self, xs, ys)?;
        for (dst, src) in zs.iter_mut().zip(z) {
            *dst = src;
        }
        Ok(())
    }
}

impl<T: Sha2Backend + ?Sized> Sha2Backend for &mut T {
    type Lane = T::Lane;

    fn party_count(&self) -> usize {
        (**self).party_count()
    }

    fn alpha_share(&self, party: usize) -> u64 {
        (**self).alpha_share(party)
    }

    fn and_lanes_into(
        &mut self,
        xs: &[Vec<Self::Lane>],
        ys: &[Vec<Self::Lane>],
        zs: &mut [Vec<Self::Lane>],
    ) -> Result<(), BooleanMpcError> {
        (**self).and_lanes_into(xs, ys, zs)
    }
}

/// Per-party shares of the public 64-bit constant `c` (party 0 carries the
/// value, every party its `alpha`-weighted MAC share on the authenticated
/// backend).
#[must_use]
pub fn public_lane<B: Sha2Backend>(be: &B, c: u64) -> Vec<B::Lane> {
    (0..be.party_count())
        .map(|p| B::Lane::default().share_xor_public(p, be.alpha_share(p), c))
        .collect()
}

/// A message segment for [`sha256_hash`] / [`sha512_hash`]: public bytes or
/// per-party byte-lane shares (each lane holds one byte in its low 8 bits).
pub enum Sha2Segment<'a, L> {
    /// Public message bytes.
    Public(&'a [u8]),
    /// Secret-shared message bytes in party-major layout: `rows[party][byte]`
    /// where the low 8 bits of each lane hold that party's byte share.
    Shared(&'a [Vec<L>]),
}

#[derive(Debug, Clone, Copy)]
struct PendingGate {
    dst: usize,
    a: usize,
    b: usize,
}

/// Reusable wire arena and gate-batch scratch buffers for the SHA-2
/// compression circuits.
///
/// A compression is a straight-line circuit over *wires* (64-lane shared
/// words): linear operations execute locally into the arena, AND gates are
/// queued and flushed to the [`Sha2Backend`] in one batch per dependency
/// level. Wire slots are reclaimed by a mark/release bump allocator, so the
/// arena grows to a small bounded size (≈200 wires) and is reused across
/// compressions without per-round allocation.
pub struct Sha2Workspace<L: Sha2Lane> {
    arena: Vec<Vec<L>>,
    xs: Vec<Vec<L>>,
    ys: Vec<Vec<L>>,
    zs: Vec<Vec<L>>,
    pending: Vec<PendingGate>,
    next_wire: usize,
    alphas: Vec<u64>,
}

impl<L: Sha2Lane> Default for Sha2Workspace<L> {
    fn default() -> Self {
        Self::new()
    }
}

impl<L: Sha2Lane> Sha2Workspace<L> {
    /// Fresh empty workspace (party count is taken from the backend on the
    /// first compression).
    #[must_use]
    pub fn new() -> Self {
        Self {
            arena: Vec::new(),
            xs: Vec::new(),
            ys: Vec::new(),
            zs: Vec::new(),
            pending: Vec::new(),
            next_wire: 0,
            alphas: Vec::new(),
        }
    }

    /// Number of parties the workspace is currently sized for.
    #[must_use]
    pub fn party_count(&self) -> usize {
        self.arena.len()
    }

    fn start<B: Sha2Backend<Lane = L>>(&mut self, be: &B) {
        let n = be.party_count();
        if self.arena.len() != n {
            self.arena = vec![Vec::new(); n];
            self.xs = vec![Vec::new(); n];
            self.ys = vec![Vec::new(); n];
            self.zs = vec![Vec::new(); n];
        }
        self.alphas.clear();
        self.alphas.extend((0..n).map(|p| be.alpha_share(p)));
        self.next_wire = 0;
        self.pending.clear();
    }

    fn alloc(&mut self) -> usize {
        let id = self.next_wire;
        self.next_wire += 1;
        for row in &mut self.arena {
            if row.len() <= id {
                row.push(L::default());
            }
        }
        id
    }

    fn mark(&self) -> usize {
        self.next_wire
    }

    fn release(&mut self, mark: usize) {
        self.next_wire = mark;
    }

    fn copy(&mut self, dst: usize, a: usize) {
        for row in &mut self.arena {
            row[dst] = row[a];
        }
    }

    fn xor(&mut self, dst: usize, a: usize, b: usize) {
        for row in &mut self.arena {
            let v = row[a].share_xor(&row[b]);
            row[dst] = v;
        }
    }

    fn and_public(&mut self, dst: usize, a: usize, mask: u64) {
        for row in &mut self.arena {
            let v = row[a].share_and_public(mask);
            row[dst] = v;
        }
    }

    fn shl_raw(&mut self, dst: usize, a: usize, r: u32) {
        for row in &mut self.arena {
            let v = row[a].share_shl(r);
            row[dst] = v;
        }
    }

    fn shr_raw(&mut self, dst: usize, a: usize, r: u32) {
        for row in &mut self.arena {
            let v = row[a].share_shr(r);
            row[dst] = v;
        }
    }

    fn mask_w(w: u32) -> u64 {
        if w >= 64 { u64::MAX } else { (1u64 << w) - 1 }
    }

    /// `dst = (a << r) mod 2^w`.
    fn shl(&mut self, dst: usize, a: usize, r: u32, w: u32) {
        if r >= w {
            for row in &mut self.arena {
                row[dst] = L::default();
            }
            return;
        }
        if r == 0 {
            self.copy(dst, a);
            return;
        }
        self.shl_raw(dst, a, r);
        if w < 64 {
            self.and_public(dst, dst, Self::mask_w(w));
        }
    }

    /// `dst = ROTR^r(a)` within the low `w` bits (`w` ∈ {32, 64}).
    fn rotr(&mut self, dst: usize, a: usize, r: u32, w: u32) {
        let r = r % w;
        if r == 0 {
            self.copy(dst, a);
            return;
        }
        let mark = self.mark();
        let lo = self.alloc();
        self.shr_raw(lo, a, r);
        let hi = self.alloc();
        self.shl(hi, a, w - r, w);
        self.xor(dst, lo, hi);
        self.release(mark);
    }

    /// Queue a 64-lane AND gate `dst = a & b`.
    fn gate(&mut self, dst: usize, a: usize, b: usize) {
        self.pending.push(PendingGate { dst, a, b });
    }

    /// Evaluate every queued gate in one backend batch.
    fn flush<B: Sha2Backend<Lane = L>>(&mut self, be: &mut B) -> Result<(), BooleanMpcError> {
        let width = self.pending.len();
        if width == 0 {
            return Ok(());
        }
        for (xs_row, (ys_row, zs_row)) in self
            .xs
            .iter_mut()
            .zip(self.ys.iter_mut().zip(self.zs.iter_mut()))
        {
            xs_row.resize(width, L::default());
            ys_row.resize(width, L::default());
            zs_row.resize(width, L::default());
        }
        for (i, g) in self.pending.iter().enumerate() {
            for (p, xs_row) in self.xs.iter_mut().enumerate() {
                xs_row[i] = self.arena[p][g.a];
            }
            for (p, ys_row) in self.ys.iter_mut().enumerate() {
                ys_row[i] = self.arena[p][g.b];
            }
        }
        be.and_lanes_into(&self.xs, &self.ys, &mut self.zs)?;
        for (i, g) in self.pending.iter().enumerate() {
            for (p, row) in self.arena.iter_mut().enumerate() {
                row[g.dst] = self.zs[p][i];
            }
        }
        self.pending.clear();
        Ok(())
    }

    /// 3:2 carry-save adder: `sum = a ^ b ^ c`, `carry = MAJ(a, b, c) << 1`.
    #[allow(clippy::too_many_arguments)]
    fn csa<B: Sha2Backend<Lane = L>>(
        &mut self,
        sum: usize,
        carry: usize,
        a: usize,
        b: usize,
        c: usize,
        w: u32,
        be: &mut B,
    ) -> Result<(), BooleanMpcError> {
        let mark = self.mark();
        let t = self.alloc();
        self.xor(t, a, b);
        let ab = self.alloc();
        self.gate(ab, a, b);
        let ct = self.alloc();
        self.gate(ct, c, t);
        self.flush(be)?;
        self.xor(sum, t, c);
        self.xor(ab, ab, ct);
        self.shl(carry, ab, 1, w);
        self.release(mark);
        Ok(())
    }

    /// `dst = Ch(e, f, g) = g ^ (e & (f ^ g))` (one AND gate).
    fn ch<B: Sha2Backend<Lane = L>>(
        &mut self,
        dst: usize,
        e: usize,
        f: usize,
        g: usize,
        be: &mut B,
    ) -> Result<(), BooleanMpcError> {
        let mark = self.mark();
        let t = self.alloc();
        self.xor(t, f, g);
        let prod = self.alloc();
        self.gate(prod, e, t);
        self.flush(be)?;
        self.xor(dst, prod, g);
        self.release(mark);
        Ok(())
    }

    /// `dst = MAJ(a, b, c) = (a & b) ^ (c & (a ^ b))` (two AND gates).
    fn maj<B: Sha2Backend<Lane = L>>(
        &mut self,
        dst: usize,
        a: usize,
        b: usize,
        c: usize,
        be: &mut B,
    ) -> Result<(), BooleanMpcError> {
        let mark = self.mark();
        let t = self.alloc();
        self.xor(t, a, b);
        let ab = self.alloc();
        self.gate(ab, a, b);
        let ct = self.alloc();
        self.gate(ct, c, t);
        self.flush(be)?;
        self.xor(dst, ab, ct);
        self.release(mark);
        Ok(())
    }

    /// Kogge-Stone parallel-prefix adder: `dst = (a + b) mod 2^w`.
    ///
    /// `log2(w)` carry-lookahead levels, each a single backend batch of two
    /// AND gates (`G ^= P & (G << s)`, `P &= P << s`).
    fn add<B: Sha2Backend<Lane = L>>(
        &mut self,
        dst: usize,
        a: usize,
        b: usize,
        w: u32,
        be: &mut B,
    ) -> Result<(), BooleanMpcError> {
        let mark = self.mark();
        let g = self.alloc();
        let p = self.alloc();
        let p0 = self.alloc();
        self.gate(g, a, b);
        self.flush(be)?;
        self.xor(p, a, b);
        self.xor(p0, a, b);
        let mut shift = 1u32;
        while shift < w {
            let mark2 = self.mark();
            let gs = self.alloc();
            self.shl(gs, g, shift, w);
            let ps = self.alloc();
            self.shl(ps, p, shift, w);
            let gp = self.alloc();
            self.gate(gp, p, gs);
            let pp = self.alloc();
            self.gate(pp, p, ps);
            self.flush(be)?;
            self.xor(g, g, gp);
            self.copy(p, pp);
            self.release(mark2);
            shift <<= 1;
        }
        let g1 = self.alloc();
        self.shl(g1, g, 1, w);
        self.xor(dst, p0, g1);
        self.release(mark);
        Ok(())
    }

    /// `dst = ROTR^r1(x) ^ ROTR^r2(x) ^ ROTR^r3(x)` within the low `w` bits.
    fn sigma_rot(&mut self, dst: usize, x: usize, r1: u32, r2: u32, r3: u32, w: u32) {
        let mark = self.mark();
        let t1 = self.alloc();
        self.rotr(t1, x, r1, w);
        let t2 = self.alloc();
        self.rotr(t2, x, r2, w);
        let t3 = self.alloc();
        self.rotr(t3, x, r3, w);
        self.xor(dst, t1, t2);
        self.xor(dst, dst, t3);
        self.release(mark);
    }

    /// `dst = ROTR^r1(x) ^ ROTR^r2(x) ^ (x >> shr)` within the low `w` bits.
    fn sigma_rot_shr(&mut self, dst: usize, x: usize, r1: u32, r2: u32, shr: u32, w: u32) {
        let mark = self.mark();
        let t1 = self.alloc();
        self.rotr(t1, x, r1, w);
        let t2 = self.alloc();
        self.rotr(t2, x, r2, w);
        let t3 = self.alloc();
        self.shr_raw(t3, x, shr);
        self.xor(dst, t1, t2);
        self.xor(dst, dst, t3);
        self.release(mark);
    }

    /// One SHA-256 compression (FIPS 180-4 §6.2.2) over shared 32-bit words
    /// held in the low half of each lane.
    ///
    /// `state` is `[party][8]` and `block` is `[party][16]` (party-major);
    /// `state` is updated in place.
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::PartyCountMismatch`] on a dimension
    /// mismatch or propagates backend gate errors.
    pub fn sha256_compress<B: Sha2Backend<Lane = L>>(
        &mut self,
        be: &mut B,
        state: &mut [Vec<L>],
        block: &[Vec<L>],
    ) -> Result<(), BooleanMpcError> {
        let n = be.party_count();
        if state.len() != n
            || block.len() != n
            || state.iter().any(|r| r.len() != 8)
            || block.iter().any(|r| r.len() != 16)
        {
            return Err(BooleanMpcError::PartyCountMismatch {
                expected: n,
                got: state.len().max(block.len()),
            });
        }
        self.start(be);

        let mut st = [0usize; 8];
        for (i, slot) in st.iter_mut().enumerate() {
            let id = self.alloc();
            for (row_arena, row_state) in self.arena.iter_mut().zip(state.iter()) {
                row_arena[id] = row_state[i];
            }
            *slot = id;
        }
        let mut w = [0usize; 64];
        for (j, slot) in w.iter_mut().take(16).enumerate() {
            let id = self.alloc();
            for (row_arena, row_block) in self.arena.iter_mut().zip(block.iter()) {
                row_arena[id] = row_block[j];
            }
            *slot = id;
        }
        let mut k = [0usize; 64];
        for (t, slot) in k.iter_mut().enumerate() {
            let id = self.alloc();
            let c = u64::from(SHA256_K[t]);
            for (p, row) in self.arena.iter_mut().enumerate() {
                row[id] = L::default().share_xor_public(p, self.alphas[p], c);
            }
            *slot = id;
        }
        // Message schedule: W_t = σ1(W_{t−2}) + W_{t−7} + σ0(W_{t−15}) + W_{t−16}.
        for t in 16..64 {
            let dst = self.alloc();
            let mark = self.mark();
            let s1 = self.alloc();
            self.sigma_rot_shr(s1, w[t - 2], 17, 19, 10, 32);
            let s0 = self.alloc();
            self.sigma_rot_shr(s0, w[t - 15], 7, 18, 3, 32);
            let a_s = self.alloc();
            let a_c = self.alloc();
            self.csa(a_s, a_c, s1, w[t - 7], s0, 32, be)?;
            let b_s = self.alloc();
            let b_c = self.alloc();
            self.csa(b_s, b_c, a_s, a_c, w[t - 16], 32, be)?;
            self.add(dst, b_s, b_c, 32, be)?;
            self.release(mark);
            w[t] = dst;
        }
        let mut wa = st[0];
        let mut wb = st[1];
        let mut wc = st[2];
        let mut wd = st[3];
        let mut we = st[4];
        let mut wf = st[5];
        let mut wg = st[6];
        let mut wh = st[7];
        for t in 0..64 {
            let new_a = self.alloc();
            let new_e = self.alloc();
            let mark = self.mark();
            let s1 = self.alloc();
            self.sigma_rot(s1, we, 6, 11, 25, 32);
            let ch = self.alloc();
            self.ch(ch, we, wf, wg, be)?;
            let s0 = self.alloc();
            self.sigma_rot(s0, wa, 2, 13, 22, 32);
            let maj = self.alloc();
            self.maj(maj, wa, wb, wc, be)?;
            // T1 = h + Σ1(e) + Ch(e,f,g) + W_t + K_t via a carry-save tree.
            let c1s = self.alloc();
            let c1c = self.alloc();
            self.csa(c1s, c1c, wh, s1, ch, 32, be)?;
            let c2s = self.alloc();
            let c2c = self.alloc();
            self.csa(c2s, c2c, c1s, c1c, w[t], 32, be)?;
            let c3s = self.alloc();
            let c3c = self.alloc();
            self.csa(c3s, c3c, c2s, c2c, k[t], 32, be)?;
            let t1 = self.alloc();
            self.add(t1, c3s, c3c, 32, be)?;
            let t2 = self.alloc();
            self.add(t2, s0, maj, 32, be)?;
            self.add(new_e, wd, t1, 32, be)?;
            self.add(new_a, t1, t2, 32, be)?;
            self.release(mark);
            (wa, wb, wc, wd, we, wf, wg, wh) = (new_a, wa, wb, wc, new_e, we, wf, wg);
        }
        let mark = self.mark();
        for (i, var) in [wa, wb, wc, wd, we, wf, wg, wh].into_iter().enumerate() {
            let out = self.alloc();
            self.add(out, st[i], var, 32, be)?;
            for (row_state, row_arena) in state.iter_mut().zip(self.arena.iter()) {
                row_state[i] = row_arena[out];
            }
        }
        self.release(mark);
        Ok(())
    }

    /// One SHA-512 compression (FIPS 180-4 §6.4.2) over shared 64-bit words.
    ///
    /// `state` is `[party][8]` and `block` is `[party][16]` (party-major);
    /// `state` is updated in place.
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::PartyCountMismatch`] on a dimension
    /// mismatch or propagates backend gate errors.
    pub fn sha512_compress<B: Sha2Backend<Lane = L>>(
        &mut self,
        be: &mut B,
        state: &mut [Vec<L>],
        block: &[Vec<L>],
    ) -> Result<(), BooleanMpcError> {
        let n = be.party_count();
        if state.len() != n
            || block.len() != n
            || state.iter().any(|r| r.len() != 8)
            || block.iter().any(|r| r.len() != 16)
        {
            return Err(BooleanMpcError::PartyCountMismatch {
                expected: n,
                got: state.len().max(block.len()),
            });
        }
        self.start(be);

        let mut st = [0usize; 8];
        for (i, slot) in st.iter_mut().enumerate() {
            let id = self.alloc();
            for (row_arena, row_state) in self.arena.iter_mut().zip(state.iter()) {
                row_arena[id] = row_state[i];
            }
            *slot = id;
        }
        let mut w = [0usize; 80];
        for (j, slot) in w.iter_mut().take(16).enumerate() {
            let id = self.alloc();
            for (row_arena, row_block) in self.arena.iter_mut().zip(block.iter()) {
                row_arena[id] = row_block[j];
            }
            *slot = id;
        }
        let mut k = [0usize; 80];
        for (t, slot) in k.iter_mut().enumerate() {
            let id = self.alloc();
            let c = SHA512_K[t];
            for (p, row) in self.arena.iter_mut().enumerate() {
                row[id] = L::default().share_xor_public(p, self.alphas[p], c);
            }
            *slot = id;
        }
        for t in 16..80 {
            let dst = self.alloc();
            let mark = self.mark();
            let s1 = self.alloc();
            self.sigma_rot_shr(s1, w[t - 2], 19, 61, 6, 64);
            let s0 = self.alloc();
            self.sigma_rot_shr(s0, w[t - 15], 1, 8, 7, 64);
            let a_s = self.alloc();
            let a_c = self.alloc();
            self.csa(a_s, a_c, s1, w[t - 7], s0, 64, be)?;
            let b_s = self.alloc();
            let b_c = self.alloc();
            self.csa(b_s, b_c, a_s, a_c, w[t - 16], 64, be)?;
            self.add(dst, b_s, b_c, 64, be)?;
            self.release(mark);
            w[t] = dst;
        }
        let mut wa = st[0];
        let mut wb = st[1];
        let mut wc = st[2];
        let mut wd = st[3];
        let mut we = st[4];
        let mut wf = st[5];
        let mut wg = st[6];
        let mut wh = st[7];
        for t in 0..80 {
            let new_a = self.alloc();
            let new_e = self.alloc();
            let mark = self.mark();
            let s1 = self.alloc();
            self.sigma_rot(s1, we, 14, 18, 41, 64);
            let ch = self.alloc();
            self.ch(ch, we, wf, wg, be)?;
            let s0 = self.alloc();
            self.sigma_rot(s0, wa, 28, 34, 39, 64);
            let maj = self.alloc();
            self.maj(maj, wa, wb, wc, be)?;
            let c1s = self.alloc();
            let c1c = self.alloc();
            self.csa(c1s, c1c, wh, s1, ch, 64, be)?;
            let c2s = self.alloc();
            let c2c = self.alloc();
            self.csa(c2s, c2c, c1s, c1c, w[t], 64, be)?;
            let c3s = self.alloc();
            let c3c = self.alloc();
            self.csa(c3s, c3c, c2s, c2c, k[t], 64, be)?;
            let t1 = self.alloc();
            self.add(t1, c3s, c3c, 64, be)?;
            let t2 = self.alloc();
            self.add(t2, s0, maj, 64, be)?;
            self.add(new_e, wd, t1, 64, be)?;
            self.add(new_a, t1, t2, 64, be)?;
            self.release(mark);
            (wa, wb, wc, wd, we, wf, wg, wh) = (new_a, wa, wb, wc, new_e, we, wf, wg);
        }
        let mark = self.mark();
        for (i, var) in [wa, wb, wc, wd, we, wf, wg, wh].into_iter().enumerate() {
            let out = self.alloc();
            self.add(out, st[i], var, 64, be)?;
            for (row_state, row_arena) in state.iter_mut().zip(self.arena.iter()) {
                row_state[i] = row_arena[out];
            }
        }
        self.release(mark);
        Ok(())
    }
}

/// Evaluate `SHA-256(prefix_block ‖ segments)` in Boolean MPC from the
/// public midstate after `prefix_block`, returning `out_len` digest bytes as
/// per-party byte-lane shares (`[party][byte]`, byte in the low 8 bits).
///
/// `prefix_len` is the byte length already absorbed into `initial_state`
/// (`64` when `initial_state` is [`sha256_midstate`] of a FIPS 205
/// `PK.seed ‖ 0^(64−n)` block, `0` for the standard IV); it enters the
/// padding length field. Padding (`0x80`, zeros, 8-byte big-endian bit
/// length) is appended in the clear.
///
/// # Errors
///
/// Returns [`BooleanMpcError::PartyCountMismatch`] on malformed segments or
/// propagates backend gate errors.
///
/// # Panics
///
/// Panics if `out_len > 32` (the SHA-256 digest size).
pub fn sha256_hash<B: Sha2Backend>(
    ws: &mut Sha2Workspace<B::Lane>,
    be: &mut B,
    initial_state: [u32; 8],
    prefix_len: usize,
    segments: &[Sha2Segment<'_, B::Lane>],
    out_len: usize,
) -> Result<Vec<Vec<B::Lane>>, BooleanMpcError> {
    assert!(out_len <= 32, "SHA-256 output exceeds the 32-byte digest");
    let n = be.party_count();
    let total = segments_len(segments, n)?;
    let blocks = (total + 9).div_ceil(64);
    let padded = blocks * 64;
    let mut bytes: Vec<Vec<B::Lane>> = vec![vec![B::Lane::default(); padded]; n];
    fill_segments(&mut bytes, segments, be);
    let bit_len = ((prefix_len + total) as u64) * 8;
    write_public(&mut bytes, total, &[0x80], be);
    write_public(&mut bytes, padded - 8, &bit_len.to_be_bytes(), be);

    let mut state: Vec<Vec<B::Lane>> = vec![vec![B::Lane::default(); 8]; n];
    for (i, word) in initial_state.into_iter().enumerate() {
        let lane = public_lane(be, u64::from(word));
        for (row, lane_p) in state.iter_mut().zip(lane.iter()) {
            row[i] = *lane_p;
        }
    }
    for b in 0..blocks {
        let mut block: Vec<Vec<B::Lane>> = vec![vec![B::Lane::default(); 16]; n];
        for (p, block_row) in block.iter_mut().enumerate() {
            for (j, word) in block_row.iter_mut().enumerate() {
                let mut acc = B::Lane::default();
                let start = b * 64 + j * 4;
                for (k, byte) in bytes[p][start..start + 4].iter().enumerate() {
                    let shift = (8 * (3 - k)) as u32;
                    acc = acc.share_xor(&byte.share_shl(shift));
                }
                *word = acc;
            }
        }
        ws.sha256_compress(be, &mut state, &block)?;
    }
    Ok(extract_digest(&state, out_len, 4))
}

/// Evaluate `SHA-512(prefix_block ‖ segments)` in Boolean MPC from the
/// public midstate after `prefix_block`, returning `out_len` digest bytes as
/// per-party byte-lane shares.
///
/// `prefix_len` is the byte length already absorbed into `initial_state`
/// (`128` when `initial_state` is [`sha512_midstate`] of a FIPS 205
/// `PK.seed ‖ 0^(128−n)` block, `0` for the standard IV); it enters the
/// 16-byte padding length field.
///
/// # Errors
///
/// Returns [`BooleanMpcError::PartyCountMismatch`] on malformed segments or
/// propagates backend gate errors.
///
/// # Panics
///
/// Panics if `out_len > 64` (the SHA-512 digest size).
pub fn sha512_hash<B: Sha2Backend>(
    ws: &mut Sha2Workspace<B::Lane>,
    be: &mut B,
    initial_state: [u64; 8],
    prefix_len: usize,
    segments: &[Sha2Segment<'_, B::Lane>],
    out_len: usize,
) -> Result<Vec<Vec<B::Lane>>, BooleanMpcError> {
    assert!(out_len <= 64, "SHA-512 output exceeds the 64-byte digest");
    let n = be.party_count();
    let total = segments_len(segments, n)?;
    let blocks = (total + 17).div_ceil(128);
    let padded = blocks * 128;
    let mut bytes: Vec<Vec<B::Lane>> = vec![vec![B::Lane::default(); padded]; n];
    fill_segments(&mut bytes, segments, be);
    let bit_len = ((prefix_len + total) as u128) * 8;
    write_public(&mut bytes, total, &[0x80], be);
    write_public(&mut bytes, padded - 16, &bit_len.to_be_bytes(), be);

    let mut state: Vec<Vec<B::Lane>> = vec![vec![B::Lane::default(); 8]; n];
    for (i, word) in initial_state.into_iter().enumerate() {
        let lane = public_lane(be, word);
        for (row, lane_p) in state.iter_mut().zip(lane.iter()) {
            row[i] = *lane_p;
        }
    }
    for b in 0..blocks {
        let mut block: Vec<Vec<B::Lane>> = vec![vec![B::Lane::default(); 16]; n];
        for (p, block_row) in block.iter_mut().enumerate() {
            for (j, word) in block_row.iter_mut().enumerate() {
                let mut acc = B::Lane::default();
                let start = b * 128 + j * 8;
                for (k, byte) in bytes[p][start..start + 8].iter().enumerate() {
                    let shift = (8 * (7 - k)) as u32;
                    acc = acc.share_xor(&byte.share_shl(shift));
                }
                *word = acc;
            }
        }
        ws.sha512_compress(be, &mut state, &block)?;
    }
    Ok(extract_digest(&state, out_len, 8))
}

fn segments_len<L: Copy>(
    segments: &[Sha2Segment<'_, L>],
    n: usize,
) -> Result<usize, BooleanMpcError> {
    let mut total = 0usize;
    for seg in segments {
        match seg {
            Sha2Segment::Public(bytes) => total += bytes.len(),
            Sha2Segment::Shared(rows) => {
                if rows.len() != n {
                    return Err(BooleanMpcError::PartyCountMismatch {
                        expected: n,
                        got: rows.len(),
                    });
                }
                let len = rows.first().map_or(0, Vec::len);
                if let Some(bad) = rows.iter().find(|r| r.len() != len) {
                    return Err(BooleanMpcError::PartyCountMismatch {
                        expected: len,
                        got: bad.len(),
                    });
                }
                total += len;
            }
        }
    }
    Ok(total)
}

fn fill_segments<B: Sha2Backend>(
    bytes: &mut [Vec<B::Lane>],
    segments: &[Sha2Segment<'_, B::Lane>],
    be: &B,
) {
    let mut off = 0usize;
    for seg in segments {
        match seg {
            Sha2Segment::Public(pub_bytes) => {
                let lanes: Vec<Vec<B::Lane>> = pub_bytes
                    .iter()
                    .map(|&b| public_lane(be, u64::from(b)))
                    .collect();
                let len = pub_bytes.len();
                for (p, row) in bytes.iter_mut().enumerate() {
                    for (slot, lane) in row[off..off + len].iter_mut().zip(lanes.iter()) {
                        *slot = lane[p];
                    }
                }
                off += len;
            }
            Sha2Segment::Shared(rows) => {
                let len = rows[0].len();
                for (row, src) in bytes.iter_mut().zip(rows.iter()) {
                    row[off..off + len].copy_from_slice(src);
                }
                off += len;
            }
        }
    }
}

fn write_public<B: Sha2Backend>(
    bytes: &mut [Vec<B::Lane>],
    offset: usize,
    public_bytes: &[u8],
    be: &B,
) {
    for (i, &b) in public_bytes.iter().enumerate() {
        let lane = public_lane(be, u64::from(b));
        for (row, lane_p) in bytes.iter_mut().zip(lane.iter()) {
            row[offset + i] = *lane_p;
        }
    }
}

fn extract_digest<L: Sha2Lane>(state: &[Vec<L>], out_len: usize, word_bytes: usize) -> Vec<Vec<L>> {
    let n = state.len();
    let mut out = vec![vec![L::default(); out_len]; n];
    for (out_row, state_row) in out.iter_mut().zip(state.iter()) {
        for (i, slot) in out_row.iter_mut().enumerate() {
            let word = i / word_bytes;
            let shift = (8 * (word_bytes - 1 - (i % word_bytes))) as u32;
            *slot = state_row[word].share_shr(shift).share_and_public(0xFF);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest as _, Sha256, Sha512};

    fn shared_u64(be: &LaneBeaverPool, value: u64) -> Vec<u64> {
        let n = be.party_count();
        let mut out = vec![0u64; n];
        out[0] = value;
        out
    }

    fn block_from_bytes(be: &LaneBeaverPool, block: &[u8]) -> Vec<Vec<u64>> {
        let n = be.party_count();
        let mut out = vec![vec![0u64; 16]; n];
        for (j, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            let word = u32::from_be_bytes(*chunk);
            let w = shared_u64(be, u64::from(word));
            for (row, val) in out.iter_mut().zip(w.iter()) {
                row[j] = *val;
            }
        }
        out
    }

    #[test]
    fn kogge_stone_adder_matches_plain_addition() {
        for w in [32u32, 64u32] {
            let mask = if w == 32 { 0xFFFF_FFFFu64 } else { u64::MAX };
            let mut be = LaneBeaverPool::generate(2, 0).expect("pool");
            let cases = [
                (0u64, 0u64),
                (1, 1),
                (0xFFFF_FFFF & mask, 1),
                (0x1234_5678 & mask, 0x9ABC_DEF0 & mask),
                (mask, mask),
                (0xAAAA_AAAA_AAAA_AAAA & mask, 0x5555_5555_5555_5555 & mask),
            ];
            for (a, b) in cases {
                let mut ws = Sha2Workspace::new();
                ws.start(&be);
                let wa = ws.alloc();
                let wb = ws.alloc();
                let dst = ws.alloc();
                for (p, row) in ws.arena.iter_mut().enumerate() {
                    row[wa] = if p == 0 { a } else { 0 };
                    row[wb] = if p == 0 { b } else { 0 };
                }
                ws.add(dst, wa, wb, w, &mut be).expect("add");
                let got = ws.arena[0][dst] ^ ws.arena[1][dst];
                assert_eq!(got, a.wrapping_add(b) & mask, "w={w} a={a:x} b={b:x}");
            }
        }
    }

    #[test]
    fn sha256_compress_matches_sha2_crate_for_random_inputs() {
        let mut rng = 0x0123_4567_89ab_cdefu64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        for _ in 0..8 {
            let iv: [u32; 8] = core::array::from_fn(|_| next() as u32);
            let mut block_bytes = [0u8; 64];
            for chunk in block_bytes.chunks_mut(8) {
                chunk.copy_from_slice(&next().to_le_bytes());
            }
            let mut want = iv;
            sha2::block_api::compress256(&mut want, &[block_bytes]);

            let mut be = LaneBeaverPool::generate(3, 0).expect("pool");
            let mut state: Vec<Vec<u64>> = (0..3)
                .map(|p| {
                    (0..8)
                        .map(|i| if p == 0 { u64::from(iv[i]) } else { 0 })
                        .collect()
                })
                .collect();
            let block = block_from_bytes(&be, &block_bytes);
            let mut ws = Sha2Workspace::new();
            ws.sha256_compress(&mut be, &mut state, &block)
                .expect("sha256 compress");
            for (i, want_word) in want.iter().enumerate() {
                let got = state.iter().fold(0u64, |acc, row| acc ^ row[i]) as u32;
                assert_eq!(got, *want_word, "word {i}");
            }
        }
    }

    #[test]
    fn sha512_compress_matches_sha2_crate_for_random_inputs() {
        let mut rng = 0xfedc_ba98_7654_3210u64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        for _ in 0..4 {
            let iv: [u64; 8] = core::array::from_fn(|_| next());
            let mut block_bytes = [0u8; 128];
            for chunk in block_bytes.chunks_mut(8) {
                chunk.copy_from_slice(&next().to_le_bytes());
            }
            let mut want = iv;
            sha2::block_api::compress512(&mut want, &[block_bytes]);

            let mut be = LaneBeaverPool::generate(2, 0).expect("pool");
            let mut state: Vec<Vec<u64>> = (0..2)
                .map(|p| (0..8).map(|i| if p == 0 { iv[i] } else { 0 }).collect())
                .collect();
            let mut block = vec![vec![0u64; 16]; 2];
            for (j, chunk) in block_bytes.as_chunks::<8>().0.iter().enumerate() {
                block[0][j] = u64::from_be_bytes(*chunk);
            }
            let mut ws = Sha2Workspace::new();
            ws.sha512_compress(&mut be, &mut state, &block)
                .expect("sha512 compress");
            for (i, want_word) in want.iter().enumerate() {
                let got = state[0][i] ^ state[1][i];
                assert_eq!(got, *want_word, "word {i}");
            }
        }
    }

    /// Build a shared segment (`[party][byte]`) from plain bytes.
    fn shared_seg(parties: usize, plain: &[u8]) -> Vec<Vec<u64>> {
        (0..parties)
            .map(|p| {
                plain
                    .iter()
                    .map(|&b| if p == 0 { u64::from(b) } else { 0 })
                    .collect()
            })
            .collect()
    }

    fn digest_bytes(out: &[Vec<u64>]) -> Vec<u8> {
        (0..out[0].len())
            .map(|i| out.iter().fold(0u64, |acc, row| acc ^ row[i]) as u8)
            .collect()
    }

    #[test]
    fn sha256_hash_matches_sha2_crate_across_block_boundaries() {
        let mut be = LaneBeaverPool::generate(2, 0).expect("pool");
        let cases: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = vec![
            (b"".to_vec(), b"".to_vec(), b"".to_vec()),
            (b"abc".to_vec(), b"".to_vec(), b"".to_vec()),
            (b"".to_vec(), b"secret middle".to_vec(), b"".to_vec()),
            (
                b"prefix".to_vec(),
                vec![0x5a; 16],
                b"public suffix".to_vec(),
            ),
            // 55 bytes: one byte short of forcing a second block.
            (vec![0x11; 16], vec![0x22; 16], vec![0x33; 23]),
            // 56 bytes: padding pushes into a second block.
            (vec![0x11; 16], vec![0x22; 16], vec![0x33; 24]),
            // Multi-block secret segment (padded to 17 bytes after prefix).
            (b"hdr:".to_vec(), vec![0x77; 200], b"tail".to_vec()),
        ];
        for (a, b, c) in cases {
            let mut h = Sha256::new();
            h.update(&a);
            h.update(&b);
            h.update(&c);
            let want = h.finalize();
            let seg_a = shared_seg(2, &a);
            let seg_b = shared_seg(2, &b);
            let seg_c = shared_seg(2, &c);
            let segments = [
                Sha2Segment::Shared(&seg_a),
                Sha2Segment::Shared(&seg_b),
                Sha2Segment::Shared(&seg_c),
            ];
            let mut ws = Sha2Workspace::new();
            let out = sha256_hash(&mut ws, &mut be, SHA256_IV, 0, &segments, want.len())
                .expect("sha256 hash");
            let got = digest_bytes(&out);
            assert_eq!(
                got,
                want.as_slice(),
                "len a={} b={} c={}",
                a.len(),
                b.len(),
                c.len()
            );
        }
    }

    #[test]
    fn sha256_hash_matches_sha2_crate_from_public_midstate() {
        let mut be = LaneBeaverPool::generate(2, 0).expect("pool");
        let mut pk_seed = [0u8; 16];
        for (i, b) in pk_seed.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        let mut prefix = [0u8; 64];
        prefix[..16].copy_from_slice(&pk_seed);
        let mid = sha256_midstate(&prefix);

        let adrs_c = b"ADRS-compressed-bytes!";
        let secret = [0xabu8; 16];
        let mut h = Sha256::new();
        h.update(prefix);
        h.update(adrs_c);
        h.update(secret);
        let want = h.finalize();

        let seg_adrs = shared_seg(2, adrs_c);
        let seg_secret = shared_seg(2, &secret);
        let mut ws = Sha2Workspace::new();
        let out = sha256_hash(
            &mut ws,
            &mut be,
            mid,
            64,
            &[
                Sha2Segment::Shared(&seg_adrs),
                Sha2Segment::Shared(&seg_secret),
            ],
            16,
        )
        .expect("sha256 hash");
        assert_eq!(digest_bytes(&out), want[..16].to_vec());
    }

    #[test]
    fn sha512_hash_matches_sha2_crate_across_block_boundaries() {
        let mut be = LaneBeaverPool::generate(2, 0).expect("pool");
        let cases: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = vec![
            (b"".to_vec(), b"".to_vec(), b"".to_vec()),
            (b"abc".to_vec(), b"".to_vec(), b"".to_vec()),
            (b"prefix".to_vec(), vec![0x42; 24], b"suffix".to_vec()),
            // 111 bytes: one short of forcing a second 128-byte block.
            (vec![0x11; 32], vec![0x22; 32], vec![0x33; 47]),
            // 112 bytes: padding pushes into a second block.
            (vec![0x11; 32], vec![0x22; 32], vec![0x33; 48]),
            (b"hdr:".to_vec(), vec![0x99; 300], b"tail".to_vec()),
        ];
        for (a, b, c) in cases {
            let mut h = Sha512::new();
            h.update(&a);
            h.update(&b);
            h.update(&c);
            let want = h.finalize();
            let seg_a = shared_seg(2, &a);
            let seg_b = shared_seg(2, &b);
            let seg_c = shared_seg(2, &c);
            let segments = [
                Sha2Segment::Shared(&seg_a),
                Sha2Segment::Shared(&seg_b),
                Sha2Segment::Shared(&seg_c),
            ];
            let mut ws = Sha2Workspace::new();
            let out = sha512_hash(&mut ws, &mut be, SHA512_IV, 0, &segments, want.len())
                .expect("sha512 hash");
            assert_eq!(
                digest_bytes(&out),
                want.as_slice(),
                "len a={} b={} c={}",
                a.len(),
                b.len(),
                c.len()
            );
        }
    }

    #[test]
    fn sha2_circuit_runs_on_spdz_authenticated_lanes() {
        let mut ctx = SpdzContext::generate(3, 0).expect("spdz ctx");
        let message = b"authenticated sha-256 circuit";
        let want = Sha256::digest(message);
        let n = ctx.party_count();
        // Public message bytes as public lanes (party 0 value + alpha MACs).
        let rows: Vec<Vec<AuthLane>> = (0..n)
            .map(|p| {
                message
                    .iter()
                    .map(|&b| ctx.public_lane(p, u64::from(b)))
                    .collect()
            })
            .collect();
        let mut ws = Sha2Workspace::new();
        let out = sha256_hash(
            &mut ws,
            &mut ctx,
            SHA256_IV,
            0,
            &[Sha2Segment::Shared(&rows)],
            want.len(),
        )
        .expect("spdz sha256 hash");
        let mut got = vec![0u8; want.len()];
        for (i, slot) in got.iter_mut().enumerate() {
            let shares: Vec<AuthLane> = (0..n).map(|p| out[p][i]).collect();
            *slot = ctx.open_and_record(&shares) as u8;
        }
        ctx.verify_mac_batch().expect("honest mac check");
        assert_eq!(got, want.as_slice());
        // A SHA-256 compression consumes ~4.1k authenticated triples.
        assert!(ctx.triples_consumed() > 3_000);
    }

    #[test]
    fn public_lane_opens_to_its_constant_on_both_backends() {
        let pool = LaneBeaverPool::generate(3, 0).expect("pool");
        let lanes = public_lane(&pool, 0x0123_4567_89ab_cdef);
        assert_eq!(lanes.iter().fold(0u64, |a, b| a ^ b), 0x0123_4567_89ab_cdef);

        let mut ctx = SpdzContext::generate(3, 0).expect("ctx");
        let lanes = public_lane(&ctx, 0x0123_4567_89ab_cdef);
        assert_eq!(ctx.open_and_record(&lanes), 0x0123_4567_89ab_cdef);
        ctx.verify_mac_batch().expect("mac check");
    }
}
