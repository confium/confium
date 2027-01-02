//! Computation-grade PRAWNS/Aker-style threshold-PRF SLH-DSA signing over
//! Boolean-MPC `Keccak-f[1600]` / `SHAKE256` and `SHA-256` / `SHA-512`
//! circuits (FIPS 205, issues #488 and #740).
//!
//! Aligns with the stateless hash-based threshold literature — **Aker**
//! (ePrint 2026/2899) and **PRAWNS** (ePrint 2026/2142) — by evaluating every
//! secret-dependent FIPS 205 hash primitive inside Boolean MPC over
//! XOR-additive shares derived in zero rounds (via `GF(2^8)` Lagrange
//! interpolation) from any `T`-of-`N` Shamir sharing of `(SK.seed ‖ SK.prf)`:
//!
//! - [`mpc_prf_msg`]: `PRF_msg([SK.prf], opt_rand, M)` (`SHAKE256` for the
//!   SHAKE sets; HMAC-SHA-256 / HMAC-SHA-512 for the SHA2 sets) -> opens
//!   ONLY the public `n`-byte message randomizer `R` (`SK.prf` is never
//!   reconstructed).
//! - [`mpc_prf_sk`]: `PRF(PK.seed, ADRS, [SK.seed])` (`SHAKE256` or the
//!   FIPS 205 SHA2 SHA-256 `PK.seed`-prefixed hash) -> returns secret-shared
//!   `[sk_val]` (`SK.seed` is never reconstructed).
//! - [`mpc_f_chain_and_open`]: iterates `F(PK.seed, ADRS, [val])` `steps` times inside
//!   Boolean MPC so non-signed FORS leaves (`steps = 1`) and WOTS+ chain
//!   endpoints (`steps = 15` for sibling XMSS leaves, `steps = m_i` for signed
//!   chains) open ONLY their public hash outputs — zero sibling WOTS+/FORS
//!   secret values are ever revealed.
//! - [`mpc_sign_shake`] / [`mpc_sign_shake_internal`]: full end-to-end
//!   computation-grade FIPS 205 signing for all six `SLH-DSA-SHAKE-*`
//!   parameter sets; [`mpc_sign_sha2`] / [`mpc_sign_sha2_internal`] the same
//!   for all six `SLH-DSA-SHA2-*` sets — producing byte-standard signatures
//!   verified by the unmodified `slh-dsa` crate (and byte-identical to
//!   deterministic single-holder signing when `opt_rand = PK.seed`).
//!
//! # Research caveats
//!
//! Offline 64-bit Boolean Beaver triples are streamed from a trusted
//! CSPRNG preprocessor (`SHAKE256` seeded from OS `getrandom`) and online
//! execution is semi-honest (no SPDZ MACs yet). Not constant-time.

#[cfg(test)]
use hmac::{Hmac, KeyInit as _, Mac};
use sha2::{Digest, Sha256, Sha512};
use shake::digest::{ExtendableOutput as _, Update as _, XofReader as _};
use zeroize::Zeroize;

use confium_tc::boolean_mpc::BooleanMpcError;
use confium_tc::boolean_mpc::sha2::{
    SHA256_IV, SHA512_IV, Sha2Backend, Sha2Segment, Sha2Workspace, sha256_hash, sha256_midstate,
    sha512_hash,
};

use crate::dealer::PartyShare;
use crate::error::{Error, Result};
use crate::gf;
use crate::params::{HashSuite, ParameterSet};
use crate::shamir;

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

/// Streaming offline 64-bit Boolean Beaver triple provider backed by an
/// OS-seeded `SHAKE256` XOF (constant memory across thousands of Keccak calls).
pub struct StreamingBeaverSource {
    n_parties: usize,
    reader: shake::Shake256Reader,
    buf: [u8; 4096],
    pos: usize,
    /// Scratch buffers reused across Keccak rounds to avoid per-round heap churn.
    b_states: Vec<[u64; 25]>,
    a_sh: Vec<[u64; 25]>,
    b_sh: Vec<[u64; 25]>,
    c_sh: Vec<[u64; 25]>,
    /// Scratch `[party][gate]` buffers reused by the SHA-2 circuit AND
    /// batches (`Sha2Backend::and_lanes_into`).
    lane_a: Vec<Vec<u64>>,
    lane_b: Vec<Vec<u64>>,
    lane_c: Vec<Vec<u64>>,
    lane_d: Vec<u64>,
    lane_e: Vec<u64>,
}

impl Drop for StreamingBeaverSource {
    fn drop(&mut self) {
        self.buf.zeroize();
        for s in &mut self.b_states {
            s.zeroize();
        }
        for s in &mut self.a_sh {
            s.zeroize();
        }
        for s in &mut self.b_sh {
            s.zeroize();
        }
        for s in &mut self.c_sh {
            s.zeroize();
        }
        for row in &mut self.lane_a {
            row.zeroize();
        }
        for row in &mut self.lane_b {
            row.zeroize();
        }
        for row in &mut self.lane_c {
            row.zeroize();
        }
        self.lane_d.zeroize();
        self.lane_e.zeroize();
    }
}

impl StreamingBeaverSource {
    /// Seed a fresh streaming Beaver triple provider from the OS RNG.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] or [`Error::Randomness`].
    pub fn new(n_parties: usize) -> Result<Self> {
        if n_parties == 0 {
            return Err(Error::RosterConfig("party count must be positive"));
        }
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| Error::Randomness(e.to_string()))?;
        let mut xof = shake::Shake256::default();
        xof.update(b"confium-tc-slh-dsa/mpc-beaver/v1");
        xof.update(&seed);
        seed.zeroize();
        let mut reader = xof.finalize_xof();
        let mut buf = [0u8; 4096];
        reader.read(&mut buf);
        Ok(Self {
            n_parties,
            reader,
            buf,
            pos: 0,
            b_states: vec![[0u64; 25]; n_parties],
            a_sh: vec![[0u64; 25]; n_parties],
            b_sh: vec![[0u64; 25]; n_parties],
            c_sh: vec![[0u64; 25]; n_parties],
            lane_a: Vec::new(),
            lane_b: Vec::new(),
            lane_c: Vec::new(),
            lane_d: Vec::new(),
            lane_e: Vec::new(),
        })
    }

    /// Number of participating parties.
    #[must_use]
    pub const fn party_count(&self) -> usize {
        self.n_parties
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        if self.pos + 8 > self.buf.len() {
            self.reader.read(&mut self.buf);
            self.pos = 0;
        }
        let v = u64::from_le_bytes(
            self.buf[self.pos..self.pos + 8]
                .try_into()
                .expect("8B chunk"),
        );
        self.pos += 8;
        v
    }

    /// Evaluate `Keccak-f[1600]` in Boolean MPC over XOR-shared 25-lane states
    /// (`600` 64-bit lane Beaver triples, 24 online `chi` rounds, zero heap
    /// allocation per call).
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] on party-count mismatch.
    pub fn keccak_f1600(&mut self, states: &mut [[u64; 25]]) -> Result<()> {
        let n = self.n_parties;
        if states.len() != n {
            return Err(Error::RosterConfig("state party count mismatch"));
        }

        for &rc in &RC {
            // Theta + Rho + Pi: 100% local per party (0 interaction).
            for (a, b) in states.iter().zip(self.b_states.iter_mut()) {
                let mut c = [0u64; 5];
                for x in 0..5 {
                    c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
                }
                let mut d = [0u64; 5];
                for x in 0..5 {
                    d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                }
                for y in 0..5 {
                    for (x, &dx) in d.iter().enumerate() {
                        let idx = x + 5 * y;
                        let after_theta = a[idx] ^ dx;
                        let pi_x = y;
                        let pi_y = (2 * x + 3 * y) % 5;
                        b[pi_x + 5 * pi_y] = after_theta.rotate_left(RHO[idx]);
                    }
                }
            }

            // Stream 25 fresh 64-bit lane Beaver triples across `n` parties.
            for idx in 0..25 {
                let mut a_sum = 0u64;
                let mut b_sum = 0u64;
                let mut c_sum = 0u64;
                for p in 0..n {
                    let av = self.next_u64();
                    let bv = self.next_u64();
                    a_sum ^= av;
                    b_sum ^= bv;
                    self.a_sh[p][idx] = av;
                    self.b_sh[p][idx] = bv;
                    if p + 1 < n {
                        let cv = self.next_u64();
                        c_sum ^= cv;
                        self.c_sh[p][idx] = cv;
                    }
                }
                self.c_sh[n - 1][idx] = (a_sum & b_sum) ^ c_sum;
            }

            // Chi: 1 online round across all 25 lanes in parallel.
            let mut d_open = [0u64; 25];
            let mut e_open = [0u64; 25];
            for p in 0..n {
                let b = &self.b_states[p];
                for y in 0..5 {
                    for x in 0..5 {
                        let idx = x + 5 * y;
                        let b1 = b[((x + 1) % 5) + 5 * y];
                        let b2 = b[((x + 2) % 5) + 5 * y];
                        let lhs = if p == 0 { !b1 } else { b1 };
                        d_open[idx] ^= lhs ^ self.a_sh[p][idx];
                        e_open[idx] ^= b2 ^ self.b_sh[p][idx];
                    }
                }
            }

            for (p, st) in states.iter_mut().enumerate() {
                for idx in 0..25 {
                    let mut prod = (d_open[idx] & self.b_sh[p][idx])
                        ^ (self.a_sh[p][idx] & e_open[idx])
                        ^ self.c_sh[p][idx];
                    if p == 0 {
                        prod ^= d_open[idx] & e_open[idx];
                    }
                    st[idx] = self.b_states[p][idx] ^ prod;
                }
            }
            states[0][0] ^= rc;
        }
        Ok(())
    }
}

/// `StreamingBeaverSource` as the semi-honest lane backend of the shared
/// `confium_tc::boolean_mpc::sha2` SHA-256 / SHA-512 compression circuits:
/// the same streaming OS-seeded off-line Beaver triple source that drives the
/// Keccak chi rounds supplies the 64-lane compound AND gates.
impl Sha2Backend for StreamingBeaverSource {
    type Lane = u64;

    fn party_count(&self) -> usize {
        self.n_parties
    }

    fn alpha_share(&self, _party: usize) -> u64 {
        0
    }

    fn and_lanes_into(
        &mut self,
        xs: &[Vec<u64>],
        ys: &[Vec<u64>],
        zs: &mut [Vec<u64>],
    ) -> std::result::Result<(), BooleanMpcError> {
        let n = self.n_parties;
        if xs.len() != n || ys.len() != n || zs.len() != n {
            return Err(BooleanMpcError::PartyCountMismatch {
                expected: n,
                got: xs.len().max(ys.len()).max(zs.len()),
            });
        }
        let width = xs[0].len();
        if xs.iter().any(|r| r.len() != width)
            || ys.iter().any(|r| r.len() != width)
            || zs.iter().any(|r| r.len() < width)
        {
            return Err(BooleanMpcError::PartyCountMismatch {
                expected: width,
                got: xs.iter().map(Vec::len).max().unwrap_or(0),
            });
        }
        if self.lane_a.len() != n {
            self.lane_a = vec![Vec::new(); n];
            self.lane_b = vec![Vec::new(); n];
            self.lane_c = vec![Vec::new(); n];
        }
        for (a, (b, c)) in self
            .lane_a
            .iter_mut()
            .zip(self.lane_b.iter_mut().zip(self.lane_c.iter_mut()))
        {
            a.resize(width, 0);
            b.resize(width, 0);
            c.resize(width, 0);
        }
        self.lane_d.resize(width, 0);
        self.lane_e.resize(width, 0);
        self.lane_d[..width].fill(0);
        self.lane_e[..width].fill(0);

        // Stream `width` fresh 64-lane Beaver triples: 3n - 1 words each.
        for i in 0..width {
            let mut a_sum = 0u64;
            let mut b_sum = 0u64;
            let mut c_sum = 0u64;
            for p in 0..n {
                let av = self.next_u64();
                let bv = self.next_u64();
                a_sum ^= av;
                b_sum ^= bv;
                self.lane_a[p][i] = av;
                self.lane_b[p][i] = bv;
                if p + 1 < n {
                    let cv = self.next_u64();
                    c_sum ^= cv;
                    self.lane_c[p][i] = cv;
                }
            }
            self.lane_c[n - 1][i] = (a_sum & b_sum) ^ c_sum;
        }
        for (xs_row, (ys_row, (a_row, b_row))) in xs
            .iter()
            .zip(ys.iter().zip(self.lane_a.iter().zip(self.lane_b.iter())))
        {
            for (i, (d, e)) in self
                .lane_d
                .iter_mut()
                .zip(self.lane_e.iter_mut())
                .enumerate()
                .take(width)
            {
                *d ^= xs_row[i] ^ a_row[i];
                *e ^= ys_row[i] ^ b_row[i];
            }
        }
        for (p, row) in zs.iter_mut().enumerate() {
            for (i, slot) in row.iter_mut().enumerate().take(width) {
                let mut z = (self.lane_d[i] & self.lane_b[p][i])
                    ^ (self.lane_a[p][i] & self.lane_e[i])
                    ^ self.lane_c[p][i];
                if p == 0 {
                    z ^= self.lane_d[i] & self.lane_e[i];
                }
                *slot = z;
            }
        }
        Ok(())
    }
}

#[inline]
fn xor_bytes_into_state(state: &mut [u64; 25], offset: usize, bytes: &[u8]) {
    for (i, &b) in bytes.iter().enumerate() {
        let pos = offset + i;
        state[pos / 8] ^= u64::from(b) << ((pos % 8) * 8);
    }
}

#[inline]
fn read_bytes_from_state(state: &[u64; 25], out: &mut [u8]) {
    for (i, dst) in out.iter_mut().enumerate() {
        *dst = ((state[i / 8] >> ((i % 8) * 8)) & 0xff) as u8;
    }
}

/// Evaluate Boolean-MPC `SHAKE256(public_prefix || secret_middle || public_suffix, out_len)`
/// (rate 136 B, domain sep `0x1f`) returning per-party XOR-additive output shares.
fn mpc_shake256_segments(
    public_prefix: &[u8],
    secret_middle: &[Vec<u8>],
    public_suffix: &[u8],
    out_len: usize,
    beaver: &mut StreamingBeaverSource,
) -> Result<Vec<Vec<u8>>> {
    const RATE: usize = 136;
    let n = beaver.party_count();
    if secret_middle.len() != n {
        return Err(Error::RosterConfig("secret share party count mismatch"));
    }
    let sec_len = secret_middle[0].len();
    if secret_middle.iter().any(|s| s.len() != sec_len) {
        return Err(Error::MalformedShare("secret share length mismatch"));
    }

    let mut states = vec![[0u64; 25]; n];
    let mut pos = 0usize;

    // 1. Absorb public prefix (party 0 only).
    let mut off = 0usize;
    while off < public_prefix.len() {
        let take = (RATE - pos).min(public_prefix.len() - off);
        xor_bytes_into_state(&mut states[0], pos, &public_prefix[off..off + take]);
        pos += take;
        off += take;
        if pos == RATE {
            beaver.keccak_f1600(&mut states)?;
            pos = 0;
        }
    }

    // 2. Absorb secret-shared middle across all parties.
    let mut s_off = 0usize;
    while s_off < sec_len {
        let take = (RATE - pos).min(sec_len - s_off);
        for (st, sh) in states.iter_mut().zip(secret_middle.iter()) {
            xor_bytes_into_state(st, pos, &sh[s_off..s_off + take]);
        }
        pos += take;
        s_off += take;
        if pos == RATE {
            beaver.keccak_f1600(&mut states)?;
            pos = 0;
        }
    }

    // 3. Absorb public suffix (party 0 only).
    let mut p_off = 0usize;
    while p_off < public_suffix.len() {
        let take = (RATE - pos).min(public_suffix.len() - p_off);
        xor_bytes_into_state(&mut states[0], pos, &public_suffix[p_off..p_off + take]);
        pos += take;
        p_off += take;
        if pos == RATE {
            beaver.keccak_f1600(&mut states)?;
            pos = 0;
        }
    }

    // 4. Pad10*1 (SHAKE256 domain separator 0x1f, party 0 only).
    xor_bytes_into_state(&mut states[0], pos, &[0x1f]);
    xor_bytes_into_state(&mut states[0], RATE - 1, &[0x80]);
    beaver.keccak_f1600(&mut states)?;

    // 5. Squeeze `out_len` bytes per party.
    let mut out = vec![vec![0u8; out_len]; n];
    let mut written = 0usize;
    while written < out_len {
        let take = RATE.min(out_len - written);
        for (st, dst) in states.iter().zip(out.iter_mut()) {
            read_bytes_from_state(st, &mut dst[written..written + take]);
        }
        written += take;
        if written < out_len {
            beaver.keccak_f1600(&mut states)?;
        }
    }

    for st in &mut states {
        st.zeroize();
    }
    Ok(out)
}

pub(crate) fn xor_open(shares: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0u8; shares[0].len()];
    for s in shares {
        for (d, &b) in out.iter_mut().zip(s) {
            *d ^= b;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// FIPS 205 SHA2 hash primitives (public clear-text reference and helpers)
// ---------------------------------------------------------------------------

/// FIPS 205 §11.2.1 `ADRS^c`: the compressed 22-byte address
/// (`ADRS[3] ‖ ADRS[8..16] ‖ ADRS[19] ‖ ADRS[20..32]` — layer, tree, type,
/// key pair / chain / hash address fields).
pub(crate) fn adrs_compressed(adrs: &[u8; 32]) -> [u8; 22] {
    let mut out = [0u8; 22];
    out[0] = adrs[3];
    out[1..9].copy_from_slice(&adrs[8..16]);
    out[9] = adrs[19];
    out[10..22].copy_from_slice(&adrs[20..32]);
    out
}

/// FIPS 205 §11.2.1 SHA-256 `PK.seed` prefix block: `PK.seed ‖ 0^(64−n)`.
pub(crate) fn sha256_pk_seed_block(pk_seed: &[u8]) -> [u8; 64] {
    let mut block = [0u8; 64];
    block[..pk_seed.len()].copy_from_slice(pk_seed);
    block
}

/// FIPS 205 §11.2.1 SHA-512 `PK.seed` prefix block: `PK.seed ‖ 0^(128−n)`.
pub(crate) fn sha512_pk_seed_block(pk_seed: &[u8]) -> [u8; 128] {
    let mut block = [0u8; 128];
    block[..pk_seed.len()].copy_from_slice(pk_seed);
    block
}

/// FIPS 205 SHA2 `PRF` / `F` in the clear:
/// `Trunc_n(SHA-256(PK.seed ‖ 0^(64−n) ‖ ADRS^c ‖ data))`.
pub(crate) fn sha2_f_public(pk_seed: &[u8], adrs: &[u8; 32], data: &[u8]) -> Vec<u8> {
    let n = pk_seed.len();
    let mut h = Sha256::new();
    Digest::update(&mut h, sha256_pk_seed_block(pk_seed));
    Digest::update(&mut h, adrs_compressed(adrs));
    Digest::update(&mut h, data);
    h.finalize()[..n].to_vec()
}

/// FIPS 205 SHA2 `H` / `T_l` in the clear:
/// `Trunc_n(Hash(PK.seed ‖ 0^(block−n) ‖ ADRS^c ‖ parts))` with SHA-256 at
/// category 1 (`Sha2L1`) and SHA-512 at categories 3/5 (`Sha2L35`).
fn sha2_h_public(suite: HashSuite, pk_seed: &[u8], adrs: &[u8; 32], parts: &[&[u8]]) -> Vec<u8> {
    let n = pk_seed.len();
    let adrs_c = adrs_compressed(adrs);
    if suite == HashSuite::Sha2L35 {
        let mut h = Sha512::new();
        Digest::update(&mut h, sha512_pk_seed_block(pk_seed));
        Digest::update(&mut h, adrs_c);
        for p in parts {
            Digest::update(&mut h, p);
        }
        h.finalize()[..n].to_vec()
    } else {
        let mut h = Sha256::new();
        Digest::update(&mut h, sha256_pk_seed_block(pk_seed));
        Digest::update(&mut h, adrs_c);
        for p in parts {
            Digest::update(&mut h, p);
        }
        h.finalize()[..n].to_vec()
    }
}

/// MGF1 with SHA-256 (FIPS 205 §11.2.1 `H_msg` mask generation function).
fn mgf1_sha256(seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len + 32);
    let mut counter = 0u32;
    while out.len() < out_len {
        let mut h = Sha256::new();
        Digest::update(&mut h, seed);
        Digest::update(&mut h, counter.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(out_len);
    out
}

/// MGF1 with SHA-512.
fn mgf1_sha512(seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len + 64);
    let mut counter = 0u32;
    while out.len() < out_len {
        let mut h = Sha512::new();
        Digest::update(&mut h, seed);
        Digest::update(&mut h, counter.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(out_len);
    out
}

/// FIPS 205 SHA2 category-1 `H_msg`:
/// `MGF1-SHA-256(R ‖ PK.seed ‖ SHA-256(R ‖ PK.seed ‖ PK.root ‖ M), m)`.
fn sha2_h_msg_256(
    randomizer: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    msg: &[u8],
    out_len: usize,
) -> Vec<u8> {
    let mut h = Sha256::new();
    Digest::update(&mut h, randomizer);
    Digest::update(&mut h, pk_seed);
    Digest::update(&mut h, pk_root);
    Digest::update(&mut h, msg);
    let digest = h.finalize();
    let mut seed = Vec::with_capacity(randomizer.len() + pk_seed.len() + digest.len());
    seed.extend_from_slice(randomizer);
    seed.extend_from_slice(pk_seed);
    seed.extend_from_slice(&digest);
    mgf1_sha256(&seed, out_len)
}

/// FIPS 205 SHA2 categories 3/5 `H_msg`:
/// `MGF1-SHA-512(R ‖ PK.seed ‖ SHA-512(R ‖ PK.seed ‖ PK.root ‖ M), m)`.
fn sha2_h_msg_512(
    randomizer: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    msg: &[u8],
    out_len: usize,
) -> Vec<u8> {
    let mut h = Sha512::new();
    Digest::update(&mut h, randomizer);
    Digest::update(&mut h, pk_seed);
    Digest::update(&mut h, pk_root);
    Digest::update(&mut h, msg);
    let digest = h.finalize();
    let mut seed = Vec::with_capacity(randomizer.len() + pk_seed.len() + digest.len());
    seed.extend_from_slice(randomizer);
    seed.extend_from_slice(pk_seed);
    seed.extend_from_slice(&digest);
    mgf1_sha512(&seed, out_len)
}

/// HMAC-SHA-256 of `parts` keyed by `key`, truncated to `out_len` bytes
/// (clear-text reference used by the FIPS 205 SHA2 tests).
#[cfg(test)]
fn hmac_sha256(key: &[u8], parts: &[&[u8]], out_len: usize) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    for p in parts {
        Mac::update(&mut mac, p);
    }
    mac.finalize().into_bytes()[..out_len].to_vec()
}

/// HMAC-SHA-512 of `parts` keyed by `key`, truncated to `out_len` bytes
/// (clear-text reference used by the FIPS 205 SHA2 tests).
#[cfg(test)]
fn hmac_sha512(key: &[u8], parts: &[&[u8]], out_len: usize) -> Vec<u8> {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts any key length");
    for p in parts {
        Mac::update(&mut mac, p);
    }
    mac.finalize().into_bytes()[..out_len].to_vec()
}

/// Per-party XOR byte shares of one HMAC key block: `(K padded to
/// `block_size`) XOR pad`. The public `pad` constant lives in party 0's
/// share.
pub(crate) fn hmac_pad_shares(key_shares: &[Vec<u8>], pad: u8, block_size: usize) -> Vec<Vec<u8>> {
    let key_len = key_shares.first().map_or(0, Vec::len);
    key_shares
        .iter()
        .enumerate()
        .map(|(p, key)| {
            (0..block_size)
                .map(|i| {
                    let k = if i < key_len { key[i] } else { 0 };
                    k ^ if p == 0 { pad } else { 0 }
                })
                .collect()
        })
        .collect()
}

/// FIPS 205 `F(PK.seed, ADRS, M)` on public data, dispatched on the hash
/// suite (`SHAKE256` or the SHA2 `PK.seed`-prefixed SHA-256).
pub(crate) fn pub_f(suite: HashSuite, pk_seed: &[u8], adrs: &[u8; 32], m: &[u8]) -> Vec<u8> {
    match suite {
        HashSuite::Shake => shake256_pub(&[pk_seed, adrs, m], pk_seed.len()),
        HashSuite::Sha2L1 | HashSuite::Sha2L35 => sha2_f_public(pk_seed, adrs, m),
    }
}

/// FIPS 205 `H` / `T_l(PK.seed, ADRS, parts)` on public data (the `parts`
/// are concatenated: two `n`-byte children for `H`, the `l` `n`-byte chunks
/// for `T_l`).
pub(crate) fn pub_h(suite: HashSuite, pk_seed: &[u8], adrs: &[u8; 32], parts: &[&[u8]]) -> Vec<u8> {
    match suite {
        HashSuite::Shake => {
            let mut joined = Vec::new();
            for p in parts {
                joined.extend_from_slice(p);
            }
            shake256_pub(&[pk_seed, adrs, &joined], pk_seed.len())
        }
        HashSuite::Sha2L1 | HashSuite::Sha2L35 => sha2_h_public(suite, pk_seed, adrs, parts),
    }
}

/// FIPS 205 `H_msg(R, PK.seed, PK.root, M)` on public data, returning
/// `out_len = m` bytes.
pub(crate) fn pub_h_msg(
    suite: HashSuite,
    randomizer: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    msg: &[u8],
    out_len: usize,
) -> Vec<u8> {
    match suite {
        HashSuite::Shake => shake256_pub(&[randomizer, pk_seed, pk_root, msg], out_len),
        HashSuite::Sha2L1 => sha2_h_msg_256(randomizer, pk_seed, pk_root, msg, out_len),
        HashSuite::Sha2L35 => sha2_h_msg_512(randomizer, pk_seed, pk_root, msg, out_len),
    }
}

/// FIPS 205 `PRF_msg(SK.prf, opt_rand, M)` on public data (clear-text
/// reference used by the FIPS 205 SHA2 tests).
#[cfg(test)]
pub(crate) fn pub_prf_msg(suite: HashSuite, sk_prf: &[u8], opt_rand: &[u8], msg: &[u8]) -> Vec<u8> {
    let n = sk_prf.len();
    match suite {
        HashSuite::Shake => shake256_pub(&[sk_prf, opt_rand, msg], n),
        HashSuite::Sha2L1 => hmac_sha256(sk_prf, &[opt_rand, msg], n),
        HashSuite::Sha2L35 => hmac_sha512(sk_prf, &[opt_rand, msg], n),
    }
}

/// Semi-honest message segment for the Boolean-MPC SHA-2 hashers: public
/// bytes or per-party XOR byte shares.
enum SemiSeg<'a> {
    /// Public message bytes.
    Public(&'a [u8]),
    /// Per-party XOR byte shares of a secret segment (`shares[party][byte]`).
    Shared(&'a [Vec<u8>]),
}

/// Convert semi-honest segments into the party-major byte-lane shares
/// (`[party][byte]`, byte in the low 8 bits) the tc-core SHA-2 hashers take.
fn semi_segments_to_lanes(parties: usize, segments: &[SemiSeg<'_>]) -> Result<Vec<Vec<Vec<u64>>>> {
    let mut lanes = Vec::with_capacity(segments.len());
    for seg in segments {
        let rows: Vec<Vec<u64>> = match seg {
            SemiSeg::Public(bytes) => (0..parties)
                .map(|p| {
                    bytes
                        .iter()
                        .map(|&b| if p == 0 { u64::from(b) } else { 0 })
                        .collect()
                })
                .collect(),
            SemiSeg::Shared(shares) => {
                if shares.len() != parties {
                    return Err(Error::RosterConfig("party count mismatch"));
                }
                let len = shares.first().map_or(0, Vec::len);
                if shares.iter().any(|s| s.len() != len) {
                    return Err(Error::MalformedShare("secret share length mismatch"));
                }
                shares
                    .iter()
                    .map(|s| s.iter().map(|&b| u64::from(b)).collect())
                    .collect()
            }
        };
        lanes.push(rows);
    }
    Ok(lanes)
}

/// Evaluate `SHA-256(prefix_block ‖ segments)` in Boolean MPC over
/// XOR-shared bytes, returning per-party byte shares of the first `out_len`
/// digest bytes.
fn mpc_sha256_segments(
    beaver: &mut StreamingBeaverSource,
    initial_state: [u32; 8],
    prefix_len: usize,
    segments: &[SemiSeg<'_>],
    out_len: usize,
) -> Result<Vec<Vec<u8>>> {
    let parties = beaver.party_count();
    let lanes = semi_segments_to_lanes(parties, segments)?;
    let tc_segs: Vec<Sha2Segment<'_, u64>> = lanes
        .iter()
        .map(|rows| Sha2Segment::Shared(rows.as_slice()))
        .collect();
    let mut ws = Sha2Workspace::<u64>::new();
    let out = sha256_hash(
        &mut ws,
        beaver,
        initial_state,
        prefix_len,
        &tc_segs,
        out_len,
    )?;
    Ok(out
        .iter()
        .map(|row| row.iter().map(|&v| (v & 0xff) as u8).collect())
        .collect())
}

/// Evaluate `SHA-512(prefix_block ‖ segments)` in Boolean MPC over
/// XOR-shared bytes, returning per-party byte shares of the first `out_len`
/// digest bytes.
fn mpc_sha512_segments(
    beaver: &mut StreamingBeaverSource,
    initial_state: [u64; 8],
    prefix_len: usize,
    segments: &[SemiSeg<'_>],
    out_len: usize,
) -> Result<Vec<Vec<u8>>> {
    let parties = beaver.party_count();
    let lanes = semi_segments_to_lanes(parties, segments)?;
    let tc_segs: Vec<Sha2Segment<'_, u64>> = lanes
        .iter()
        .map(|rows| Sha2Segment::Shared(rows.as_slice()))
        .collect();
    let mut ws = Sha2Workspace::<u64>::new();
    let out = sha512_hash(
        &mut ws,
        beaver,
        initial_state,
        prefix_len,
        &tc_segs,
        out_len,
    )?;
    Ok(out
        .iter()
        .map(|row| row.iter().map(|&v| (v & 0xff) as u8).collect())
        .collect())
}

/// FIPS 205 SHA2 `PRF` / `F` in Boolean MPC:
/// `Trunc_n(SHA-256(PK.seed ‖ 0^(64−n) ‖ ADRS^c ‖ secret))` over per-party
/// XOR secret byte shares.
fn mpc_sha2_prefixed(
    pk_seed: &[u8],
    adrs: &[u8; 32],
    secret_shares: &[Vec<u8>],
    beaver: &mut StreamingBeaverSource,
) -> Result<Vec<Vec<u8>>> {
    let mid = sha256_midstate(&sha256_pk_seed_block(pk_seed));
    let adrs_c = adrs_compressed(adrs);
    mpc_sha256_segments(
        beaver,
        mid,
        64,
        &[SemiSeg::Public(&adrs_c), SemiSeg::Shared(secret_shares)],
        pk_seed.len(),
    )
}

/// FIPS 205 SHA2 `PRF_msg`: HMAC-SHA-256 (`Sha2L1`) or HMAC-SHA-512
/// (`Sha2L35`) over the public `data_parts` keyed by XOR-shared `SK.prf`,
/// evaluated in Boolean MPC and truncated to `key.len()` bytes.
fn mpc_sha2_hmac(
    suite: HashSuite,
    key_shares: &[Vec<u8>],
    data_parts: &[&[u8]],
    beaver: &mut StreamingBeaverSource,
) -> Result<Vec<Vec<u8>>> {
    let key_len = key_shares.first().map_or(0, Vec::len);
    if key_shares.iter().any(|k| k.len() != key_len) {
        return Err(Error::MalformedShare("HMAC key share length mismatch"));
    }
    let (block_size, use_512) = match suite {
        HashSuite::Sha2L1 => (64usize, false),
        HashSuite::Sha2L35 => (128usize, true),
        HashSuite::Shake => {
            return Err(Error::RosterConfig("HMAC requires a SHA-2 hash suite"));
        }
    };
    if key_len > block_size {
        return Err(Error::RosterConfig("HMAC key exceeds the hash block size"));
    }
    let ipad = hmac_pad_shares(key_shares, 0x36, block_size);
    let opad = hmac_pad_shares(key_shares, 0x5c, block_size);
    let inner = if use_512 {
        let mut segs: Vec<SemiSeg<'_>> = Vec::with_capacity(1 + data_parts.len());
        segs.push(SemiSeg::Shared(&ipad));
        for p in data_parts {
            segs.push(SemiSeg::Public(p));
        }
        mpc_sha512_segments(beaver, SHA512_IV, 0, &segs, 64)?
    } else {
        let mut segs: Vec<SemiSeg<'_>> = Vec::with_capacity(1 + data_parts.len());
        segs.push(SemiSeg::Shared(&ipad));
        for p in data_parts {
            segs.push(SemiSeg::Public(p));
        }
        mpc_sha256_segments(beaver, SHA256_IV, 0, &segs, 32)?
    };
    let outer_segs = [SemiSeg::Shared(&opad), SemiSeg::Shared(&inner)];
    if use_512 {
        mpc_sha512_segments(beaver, SHA512_IV, 0, &outer_segs, key_len)
    } else {
        mpc_sha256_segments(beaver, SHA256_IV, 0, &outer_segs, key_len)
    }
}

/// XOR-additive per-party seed shares derived from `T`-of-`N` Shamir shares
/// via zero-round `GF(2^8)` Lagrange interpolation (zeroized on drop).
pub struct XorSeedShares {
    /// FIPS 205 parameter set.
    pub params: ParameterSet,
    /// Public verification key (`PK.seed ‖ PK.root`).
    pub verification_key: Vec<u8>,
    /// Per-party XOR shares of `SK.seed`.
    pub sk_seed: Vec<Vec<u8>>,
    /// Per-party XOR shares of `SK.prf`.
    pub sk_prf: Vec<Vec<u8>>,
}

impl Drop for XorSeedShares {
    fn drop(&mut self) {
        for s in &mut self.sk_seed {
            s.zeroize();
        }
        for s in &mut self.sk_prf {
            s.zeroize();
        }
    }
}

/// Zero-round conversion from `T`-of-`N` `GF(2^8)` Shamir shares of
/// `(SK.seed ‖ SK.prf)` into per-party XOR-additive [`XorSeedShares`].
///
/// Each party multiplies its own Shamir share bytes by its public Lagrange
/// coefficient `lambda_i(0)` in `GF(2^8)` locally, without ever reconstructing
/// `SK.seed` or `SK.prf`.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`], [`Error::BelowThreshold`], or
/// [`Error::ShareListMismatch`] on invalid subsets.
pub fn shamir_to_xor_seed_shares(shares: &[&PartyShare]) -> Result<XorSeedShares> {
    if shares.is_empty() {
        return Err(Error::RosterConfig("at least one share required"));
    }
    let first = shares[0];
    let params = first.params();
    let t = usize::try_from(first.threshold()).expect("threshold fits");
    if shares.len() < t {
        return Err(Error::BelowThreshold {
            have: shares.len(),
            need: first.threshold(),
        });
    }
    let active = &shares[..t];
    let vk = first.verification_key().to_vec();
    for s in active {
        if s.params() != params
            || s.threshold() != first.threshold()
            || s.verification_key() != vk.as_slice()
        {
            return Err(Error::ShareListMismatch(
                "shares disagree on params, threshold, or verification key",
            ));
        }
    }
    let xs: Vec<u8> = active.iter().map(|s| s.party_index() as u8).collect();
    let lambdas = shamir::lagrange_at_zero(&xs)?;
    let n = params.n();

    let mut sk_seed = Vec::with_capacity(t);
    let mut sk_prf = Vec::with_capacity(t);
    for (s, &lam) in active.iter().zip(lambdas.iter()) {
        let raw = s.share_bytes();
        let seed_part: Vec<u8> = raw[..n].iter().map(|&b| gf::mul(b, lam)).collect();
        let prf_part: Vec<u8> = raw[n..2 * n].iter().map(|&b| gf::mul(b, lam)).collect();
        sk_seed.push(seed_part);
        sk_prf.push(prf_part);
    }
    Ok(XorSeedShares {
        params,
        verification_key: vk,
        sk_seed,
        sk_prf,
    })
}

/// FIPS 205 `PRF_msg([SK.prf], opt_rand, M)` evaluated in Boolean MPC over
/// XOR-shared `SK.prf`, returning the public `n`-byte message randomizer `R`.
///
/// `suite` selects the FIPS 205 instantiation: `SHAKE256([SK.prf] ‖
/// opt_rand ‖ M)` for the SHAKE sets, HMAC-SHA-256 (`Sha2L1`) or
/// HMAC-SHA-512 (`Sha2L35`) over `opt_rand ‖ M` keyed by `[SK.prf]` for the
/// SHA2 sets.
///
/// No party ever observes `SK.prf`.
///
/// # Errors
///
/// Propagates errors from the Boolean-MPC layer, or
/// [`Error::MalformedShare`] on a `SK.prf` share length mismatch.
pub fn mpc_prf_msg(
    suite: HashSuite,
    sk_prf_shares: &[Vec<u8>],
    opt_rand: &[u8],
    msg: &[u8],
    beaver: &mut StreamingBeaverSource,
) -> Result<Vec<u8>> {
    let n = opt_rand.len();
    if sk_prf_shares.iter().any(|s| s.len() != n) {
        return Err(Error::MalformedShare("SK.prf share length mismatch"));
    }
    let r_shares = match suite {
        HashSuite::Shake => {
            let mut suffix = Vec::with_capacity(n + msg.len());
            suffix.extend_from_slice(opt_rand);
            suffix.extend_from_slice(msg);
            mpc_shake256_segments(&[], sk_prf_shares, &suffix, n, beaver)?
        }
        HashSuite::Sha2L1 | HashSuite::Sha2L35 => {
            mpc_sha2_hmac(suite, sk_prf_shares, &[opt_rand, msg], beaver)?
        }
    };
    Ok(xor_open(&r_shares))
}

/// FIPS 205 `PRF(PK.seed, [SK.seed], ADRS)` evaluated in Boolean MPC over
/// XOR-shared `SK.seed`, returning secret-shared `[sk_val]` (`n` bytes per party).
///
/// `suite` selects `SHAKE256(PK.seed ‖ ADRS ‖ [SK.seed])` (SHAKE sets) or
/// the FIPS 205 SHA2 `Trunc_n(SHA-256(PK.seed ‖ 0^(64−n) ‖ ADRS^c ‖ [SK.seed]))`
/// (SHA2 sets).
///
/// # Errors
///
/// Propagates errors from the Boolean-MPC layer.
pub fn mpc_prf_sk(
    suite: HashSuite,
    pk_seed: &[u8],
    adrs: &[u8; 32],
    sk_seed_shares: &[Vec<u8>],
    beaver: &mut StreamingBeaverSource,
) -> Result<Vec<Vec<u8>>> {
    match suite {
        HashSuite::Shake => {
            let mut prefix = Vec::with_capacity(pk_seed.len() + 32);
            prefix.extend_from_slice(pk_seed);
            prefix.extend_from_slice(adrs);
            mpc_shake256_segments(&prefix, sk_seed_shares, &[], pk_seed.len(), beaver)
        }
        HashSuite::Sha2L1 | HashSuite::Sha2L35 => {
            mpc_sha2_prefixed(pk_seed, adrs, sk_seed_shares, beaver)
        }
    }
}

/// Evaluate `steps` consecutive applications of FIPS 205 `F(PK.seed, ADRS, [val])`
/// inside Boolean MPC (incrementing `ADRS.hash_adrs` from `start` to `start + steps - 1`)
/// and open ONLY the final public `n`-byte chain element.
///
/// For `steps == 0`, opens the input directly (used only when WOTS+ digit `m_i == 0`
/// where FIPS 205 signatures publish `sk_i` verbatim). For `steps >= 1` (FORS
/// sibling leaves and WOTS+ chains), the underlying `sk` is NEVER opened.
/// `suite` selects the FIPS 205 `F` instantiation (SHAKE256 or SHA2).
///
/// # Errors
///
/// Propagates errors from the Boolean-MPC layer.
pub fn mpc_f_chain_and_open(
    suite: HashSuite,
    pk_seed: &[u8],
    adrs_template: &[u8; 32],
    start: u32,
    steps: u32,
    mut val_shares: Vec<Vec<u8>>,
    beaver: &mut StreamingBeaverSource,
) -> Result<Vec<u8>> {
    let mut adrs = *adrs_template;
    for j in start..(start + steps) {
        adrs[28..32].copy_from_slice(&j.to_be_bytes());
        let next = match suite {
            HashSuite::Shake => {
                let mut prefix = Vec::with_capacity(pk_seed.len() + 32);
                prefix.extend_from_slice(pk_seed);
                prefix.extend_from_slice(&adrs);
                mpc_shake256_segments(&prefix, &val_shares, &[], pk_seed.len(), beaver)?
            }
            HashSuite::Sha2L1 | HashSuite::Sha2L35 => {
                mpc_sha2_prefixed(pk_seed, &adrs, &val_shares, beaver)?
            }
        };
        for s in &mut val_shares {
            s.zeroize();
        }
        val_shares = next;
    }
    let opened = xor_open(&val_shares);
    for s in &mut val_shares {
        s.zeroize();
    }
    Ok(opened)
}

/// Evaluate one FORS sibling leaf `F(PK.seed, ADRS_ForsTree(0, idx), [PRF(...)])`
/// inside Boolean MPC and open ONLY the public leaf digest.
///
/// # Errors
///
/// Propagates errors from the Boolean-MPC layer.
pub fn mpc_fors_leaf_and_open(
    suite: HashSuite,
    pk_seed: &[u8],
    idx_tree: u64,
    idx_leaf: u32,
    tree_index: u32,
    sk_seed_shares: &[Vec<u8>],
    beaver: &mut StreamingBeaverSource,
) -> Result<Vec<u8>> {
    let prf_adrs = adrs_fors_prf(idx_tree, idx_leaf, tree_index);
    let mut sk_shares = mpc_prf_sk(suite, pk_seed, &prf_adrs, sk_seed_shares, beaver)?;
    let leaf_adrs = adrs_fors_tree(idx_tree, idx_leaf, 0, tree_index);
    let leaf_shares = match suite {
        HashSuite::Shake => {
            let mut prefix = Vec::with_capacity(pk_seed.len() + 32);
            prefix.extend_from_slice(pk_seed);
            prefix.extend_from_slice(&leaf_adrs);
            mpc_shake256_segments(&prefix, &sk_shares, &[], pk_seed.len(), beaver)?
        }
        HashSuite::Sha2L1 | HashSuite::Sha2L35 => {
            mpc_sha2_prefixed(pk_seed, &leaf_adrs, &sk_shares, beaver)?
        }
    };
    for s in &mut sk_shares {
        s.zeroize();
    }
    Ok(xor_open(&leaf_shares))
}

// ---------------------------------------------------------------------------
// FIPS 205 parameters, ADRS builders, and public tree helpers
// ---------------------------------------------------------------------------

/// FIPS 205 dimensions and hash suite of a parameter set. Both hash families
/// share the dimensions of the same security level and signature variant.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SlhDims {
    pub(crate) n: usize,
    pub(crate) h: usize,
    pub(crate) d: usize,
    pub(crate) h_prime: usize,
    pub(crate) a: usize,
    pub(crate) k: usize,
    pub(crate) m: usize,
    pub(crate) md: usize,
    pub(crate) wots_len: usize,
    pub(crate) suite: HashSuite,
}

impl SlhDims {
    pub(crate) fn of(set: ParameterSet) -> Result<Self> {
        let suite = set.hash_suite();
        let dims = match set {
            ParameterSet::Shake128s | ParameterSet::Sha2_128s => Self {
                n: 16,
                h: 63,
                d: 7,
                h_prime: 9,
                a: 12,
                k: 14,
                m: 30,
                md: (12 * 14usize).div_ceil(8),
                wots_len: 35,
                suite,
            },
            ParameterSet::Shake128f | ParameterSet::Sha2_128f => Self {
                n: 16,
                h: 66,
                d: 22,
                h_prime: 3,
                a: 6,
                k: 33,
                m: 34,
                md: 25,
                wots_len: 35,
                suite,
            },
            ParameterSet::Shake192s | ParameterSet::Sha2_192s => Self {
                n: 24,
                h: 63,
                d: 7,
                h_prime: 9,
                a: 14,
                k: 17,
                m: 39,
                md: (14 * 17usize).div_ceil(8),
                wots_len: 51,
                suite,
            },
            ParameterSet::Shake192f | ParameterSet::Sha2_192f => Self {
                n: 24,
                h: 66,
                d: 22,
                h_prime: 3,
                a: 8,
                k: 33,
                m: 42,
                md: 33,
                wots_len: 51,
                suite,
            },
            ParameterSet::Shake256s | ParameterSet::Sha2_256s => Self {
                n: 32,
                h: 64,
                d: 8,
                h_prime: 8,
                a: 14,
                k: 22,
                m: 47,
                md: (14 * 22usize).div_ceil(8),
                wots_len: 67,
                suite,
            },
            ParameterSet::Shake256f | ParameterSet::Sha2_256f => Self {
                n: 32,
                h: 68,
                d: 17,
                h_prime: 4,
                a: 9,
                k: 35,
                m: 49,
                md: (35 * 9usize).div_ceil(8),
                wots_len: 67,
                suite,
            },
        };
        Ok(dims)
    }
}

pub(crate) fn adrs_wots_hash(
    layer: u32,
    tree: u64,
    key_pair: u32,
    chain: u32,
    hash: u32,
) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[0..4].copy_from_slice(&layer.to_be_bytes());
    a[8..16].copy_from_slice(&tree.to_be_bytes());
    a[16..20].copy_from_slice(&0u32.to_be_bytes());
    a[20..24].copy_from_slice(&key_pair.to_be_bytes());
    a[24..28].copy_from_slice(&chain.to_be_bytes());
    a[28..32].copy_from_slice(&hash.to_be_bytes());
    a
}

pub(crate) fn adrs_wots_pk(layer: u32, tree: u64, key_pair: u32) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[0..4].copy_from_slice(&layer.to_be_bytes());
    a[8..16].copy_from_slice(&tree.to_be_bytes());
    a[16..20].copy_from_slice(&1u32.to_be_bytes());
    a[20..24].copy_from_slice(&key_pair.to_be_bytes());
    a
}

pub(crate) fn adrs_hash_tree(layer: u32, tree: u64, height: u32, index: u32) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[0..4].copy_from_slice(&layer.to_be_bytes());
    a[8..16].copy_from_slice(&tree.to_be_bytes());
    a[16..20].copy_from_slice(&2u32.to_be_bytes());
    a[24..28].copy_from_slice(&height.to_be_bytes());
    a[28..32].copy_from_slice(&index.to_be_bytes());
    a
}

pub(crate) fn adrs_fors_tree(tree: u64, key_pair: u32, height: u32, index: u32) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[8..16].copy_from_slice(&tree.to_be_bytes());
    a[16..20].copy_from_slice(&3u32.to_be_bytes());
    a[20..24].copy_from_slice(&key_pair.to_be_bytes());
    a[24..28].copy_from_slice(&height.to_be_bytes());
    a[28..32].copy_from_slice(&index.to_be_bytes());
    a
}

pub(crate) fn adrs_fors_roots(tree: u64, key_pair: u32) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[8..16].copy_from_slice(&tree.to_be_bytes());
    a[16..20].copy_from_slice(&4u32.to_be_bytes());
    a[20..24].copy_from_slice(&key_pair.to_be_bytes());
    a
}

pub(crate) fn adrs_wots_prf(layer: u32, tree: u64, key_pair: u32, chain: u32) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[0..4].copy_from_slice(&layer.to_be_bytes());
    a[8..16].copy_from_slice(&tree.to_be_bytes());
    a[16..20].copy_from_slice(&5u32.to_be_bytes());
    a[20..24].copy_from_slice(&key_pair.to_be_bytes());
    a[24..28].copy_from_slice(&chain.to_be_bytes());
    a
}

pub(crate) fn adrs_fors_prf(tree: u64, key_pair: u32, index: u32) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[8..16].copy_from_slice(&tree.to_be_bytes());
    a[16..20].copy_from_slice(&6u32.to_be_bytes());
    a[20..24].copy_from_slice(&key_pair.to_be_bytes());
    a[28..32].copy_from_slice(&index.to_be_bytes());
    a
}

pub(crate) fn shake256_pub(parts: &[&[u8]], out_len: usize) -> Vec<u8> {
    let mut xof = shake::Shake256::default();
    for p in parts {
        xof.update(p);
    }
    let mut out = vec![0u8; out_len];
    xof.finalize_xof().read(&mut out);
    out
}

/// Decode `(idx_tree, idx_leaf)` from the `m`-byte `H_msg` digest for `dims`.
pub(crate) fn h_msg_indices(dims: SlhDims, digest: &[u8]) -> (u64, u32) {
    let idx_tree_size = (dims.h - dims.h_prime).div_ceil(8);
    let idx_leaf_size = dims.h_prime.div_ceil(8);
    let mut tree_buf = [0u8; 8];
    let mut leaf_buf = [0u8; 4];
    tree_buf[8 - idx_tree_size..].copy_from_slice(&digest[dims.md..dims.md + idx_tree_size]);
    leaf_buf[4 - idx_leaf_size..]
        .copy_from_slice(&digest[dims.md + idx_tree_size..dims.md + idx_tree_size + idx_leaf_size]);
    let tree_mask = 1u64
        .checked_shl((dims.h - dims.h_prime) as u32)
        .unwrap_or(0)
        .wrapping_sub(1);
    let idx_tree = u64::from_be_bytes(tree_buf) & tree_mask;
    let idx_leaf = u32::from_be_bytes(leaf_buf) & ((1u32 << dims.h_prime) - 1);
    (idx_tree, idx_leaf)
}

pub(crate) fn base_2b(x: &[u8], b: usize, out_len: usize) -> Vec<u16> {
    let mut out = Vec::with_capacity(out_len);
    let mut bits = 0usize;
    let mut i = 0usize;
    let mut total = 0usize;
    let mask = (1usize << b) - 1;
    for _ in 0..out_len {
        while bits < b {
            total = (total << 8) + usize::from(x[i]);
            bits += 8;
            i += 1;
        }
        bits -= b;
        out.push(((total >> bits) & mask) as u16);
        total &= (1usize << bits) - 1;
    }
    out
}

pub(crate) fn wots_digits(msg: &[u8]) -> Vec<u32> {
    let msg_chunks = base_2b(msg, 4, msg.len() * 2);
    let csum: u16 = msg_chunks.iter().map(|&x| 15 - x).sum::<u16>() << 4;
    let csum_chunks = base_2b(&csum.to_be_bytes(), 4, 3);
    msg_chunks
        .into_iter()
        .chain(csum_chunks)
        .map(u32::from)
        .collect()
}

pub(crate) fn pub_f_chain(
    suite: HashSuite,
    pk_seed: &[u8],
    adrs_template: &[u8; 32],
    start: u32,
    steps: u32,
    x: &[u8],
) -> Vec<u8> {
    let mut adrs = *adrs_template;
    let mut cur = x.to_vec();
    for j in start..(start + steps) {
        adrs[28..32].copy_from_slice(&j.to_be_bytes());
        cur = pub_f(suite, pk_seed, &adrs, &cur);
    }
    cur
}

pub(crate) struct MpcTreeCtx<'a> {
    pub(crate) dims: SlhDims,
    pub(crate) pk_seed: &'a [u8],
    pub(crate) sk_seed_shares: &'a [Vec<u8>],
}

pub(crate) struct ForsTreeResult {
    pub(crate) selected_sk: Vec<u8>,
    pub(crate) auth: Vec<Vec<u8>>,
    pub(crate) root: Vec<u8>,
}

/// Build a full FORS binary tree bottom-up (evaluating every leaf once in MPC)
/// and extract `(selected_sk, auth_path, tree_root)` for tree `tree_idx`.
pub(crate) fn mpc_fors_tree(
    ctx: &MpcTreeCtx<'_>,
    idx_tree: u64,
    idx_leaf: u32,
    tree_idx: u32,
    selected_local: u32,
    beaver: &mut StreamingBeaverSource,
) -> Result<ForsTreeResult> {
    let dims = ctx.dims;
    let pk_seed = ctx.pk_seed;
    let leaf_count = 1u32 << dims.a;
    let base_idx = tree_idx << dims.a;
    let mut level: Vec<Vec<u8>> = Vec::with_capacity(leaf_count as usize);
    let mut selected_sk = Vec::new();

    for local in 0..leaf_count {
        let global_idx = base_idx + local;
        if local == selected_local {
            // Selected FORS secret leaf is part of the public signature; hash F publicly.
            let prf_adrs = adrs_fors_prf(idx_tree, idx_leaf, global_idx);
            let mut sk_sh = mpc_prf_sk(dims.suite, pk_seed, &prf_adrs, ctx.sk_seed_shares, beaver)?;
            let sk = xor_open(&sk_sh);
            for s in &mut sk_sh {
                s.zeroize();
            }
            let leaf_adrs = adrs_fors_tree(idx_tree, idx_leaf, 0, global_idx);
            let leaf_hash = pub_f(dims.suite, pk_seed, &leaf_adrs, &sk);
            selected_sk = sk;
            level.push(leaf_hash);
        } else {
            // Sibling leaf: evaluate F([sk]) inside Boolean MPC — sibling `sk` is NEVER opened.
            let leaf_hash = mpc_fors_leaf_and_open(
                dims.suite,
                pk_seed,
                idx_tree,
                idx_leaf,
                global_idx,
                ctx.sk_seed_shares,
                beaver,
            )?;
            level.push(leaf_hash);
        }
    }

    let mut auth = Vec::with_capacity(dims.a);
    let mut cur_local = selected_local as usize;
    for height in 0..dims.a {
        auth.push(level[cur_local ^ 1].clone());
        let mut next = Vec::with_capacity(level.len() / 2);
        let h_u32 = (height + 1) as u32;
        for (pair_idx, pair) in level.as_chunks::<2>().0.iter().enumerate() {
            let global_node = (tree_idx << (dims.a - height - 1)) + pair_idx as u32;
            let adrs = adrs_fors_tree(idx_tree, idx_leaf, h_u32, global_node);
            next.push(pub_h(dims.suite, pk_seed, &adrs, &[&pair[0], &pair[1]]));
        }
        level = next;
        cur_local >>= 1;
    }

    Ok(ForsTreeResult {
        selected_sk,
        auth,
        root: level.pop().expect("FORS root"),
    })
}

/// Compute one XMSS tree layer (`2^{h_prime}` WOTS+ leaves) in MPC, returning
/// `(wots_sig_and_auth_bytes, xmss_root)`.
pub(crate) fn mpc_xmss_layer(
    ctx: &MpcTreeCtx<'_>,
    layer: u32,
    idx_tree: u64,
    idx_leaf: u32,
    msg_n: &[u8],
    beaver: &mut StreamingBeaverSource,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let dims = ctx.dims;
    let pk_seed = ctx.pk_seed;
    let leaf_count = 1u32 << dims.h_prime;
    let digits = wots_digits(msg_n);
    let mut level: Vec<Vec<u8>> = Vec::with_capacity(leaf_count as usize);
    let mut wots_sig = Vec::with_capacity(dims.wots_len * dims.n);

    for leaf in 0..leaf_count {
        let mut pk_inputs = Vec::with_capacity(dims.wots_len * dims.n);
        if leaf == idx_leaf {
            for (c, &d) in digits.iter().enumerate() {
                let prf_adrs = adrs_wots_prf(layer, idx_tree, leaf, c as u32);
                let sk_sh = mpc_prf_sk(dims.suite, pk_seed, &prf_adrs, ctx.sk_seed_shares, beaver)?;
                let hash_adrs = adrs_wots_hash(layer, idx_tree, leaf, c as u32, 0);
                // Open ONLY the public WOTS+ signature element F^d(sk).
                let sig_elem =
                    mpc_f_chain_and_open(dims.suite, pk_seed, &hash_adrs, 0, d, sk_sh, beaver)?;
                // Finish remaining (15 - d) steps publicly to obtain the WOTS+ public key element.
                let pk_elem = pub_f_chain(dims.suite, pk_seed, &hash_adrs, d, 15 - d, &sig_elem);
                wots_sig.extend_from_slice(&sig_elem);
                pk_inputs.extend_from_slice(&pk_elem);
            }
        } else {
            // Sibling WOTS+ leaf: iterate all 15 F steps inside Boolean MPC — zero sk leaked.
            for c in 0..dims.wots_len {
                let prf_adrs = adrs_wots_prf(layer, idx_tree, leaf, c as u32);
                let sk_sh = mpc_prf_sk(dims.suite, pk_seed, &prf_adrs, ctx.sk_seed_shares, beaver)?;
                let hash_adrs = adrs_wots_hash(layer, idx_tree, leaf, c as u32, 0);
                let pk_elem =
                    mpc_f_chain_and_open(dims.suite, pk_seed, &hash_adrs, 0, 15, sk_sh, beaver)?;
                pk_inputs.extend_from_slice(&pk_elem);
            }
        }
        let pk_adrs = adrs_wots_pk(layer, idx_tree, leaf);
        level.push(pub_h(dims.suite, pk_seed, &pk_adrs, &[&pk_inputs]));
    }

    let mut sig_out = wots_sig;
    let mut cur = idx_leaf as usize;
    for height in 0..dims.h_prime {
        sig_out.extend_from_slice(&level[cur ^ 1]);
        let mut next = Vec::with_capacity(level.len() / 2);
        let h_u32 = (height + 1) as u32;
        for (pair_idx, pair) in level.as_chunks::<2>().0.iter().enumerate() {
            let adrs = adrs_hash_tree(layer, idx_tree, h_u32, pair_idx as u32);
            next.push(pub_h(dims.suite, pk_seed, &adrs, &[&pair[0], &pair[1]]));
        }
        level = next;
        cur >>= 1;
    }

    Ok((sig_out, level.pop().expect("XMSS root")))
}

/// Hash-family selector for the signing entry points: the `*_shake*`
/// functions accept only the six `SLH-DSA-SHAKE-*` sets, the `*_sha2*`
/// functions only the six `SLH-DSA-SHA2-*` sets.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FamilyFilter {
    Shake,
    Sha2,
    Any,
}

pub(crate) fn check_family(dims: &SlhDims, want: FamilyFilter) -> Result<()> {
    match (dims.suite.is_sha2(), want) {
        (_, FamilyFilter::Any) | (false, FamilyFilter::Shake) | (true, FamilyFilter::Sha2) => {
            Ok(())
        }
        _ => Err(Error::RosterConfig(match want {
            FamilyFilter::Shake => "mpc_sign_shake supports the six SLH-DSA-SHAKE-* parameter sets",
            FamilyFilter::Sha2 => "mpc_sign_sha2 supports the six SLH-DSA-SHA2-* parameter sets",
            FamilyFilter::Any => "unsupported parameter set",
        })),
    }
}

/// Computation-grade internal FIPS 205 `slh_sign_internal` over `T`-of-`N`
/// Shamir shares for any of the six `SLH-DSA-SHAKE-*` parameter sets.
///
/// Neither `SK.seed` nor `SK.prf` is ever reconstructed; non-signed FORS and
/// WOTS+ secret leaves never leave Boolean MPC. When `opt_rand` is `None`,
/// uses deterministic `opt_rand = PK.seed` (matching `slh-dsa` bit-for-bit).
///
/// # Errors
///
/// Returns [`Error::RosterConfig`], [`Error::BelowThreshold`],
/// [`Error::ShareListMismatch`], or [`Error::Randomness`].
pub fn mpc_sign_shake_internal(
    shares: &[&PartyShare],
    msg: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<Vec<u8>> {
    Ok(mpc_sign_internal_impl(
        shares,
        msg,
        opt_rand,
        TopLayerEngine::SemiHonest,
        FamilyFilter::Shake,
    )?
    .0)
}

/// Computation-grade internal FIPS 205 `slh_sign_internal` over `T`-of-`N`
/// Shamir shares for any of the six `SLH-DSA-SHA2-*` parameter sets (#740).
///
/// The SHA-256 / SHA-512 hash circuits run in Boolean MPC on the shared
/// `confium_tc::boolean_mpc::sha2` lane layer: `PRF_msg` (HMAC-SHA-256 /
/// HMAC-SHA-512), `PRF` and every `F` chain step execute over XOR-shared
/// `(SK.seed, SK.prf)` without reconstructing either seed or opening sibling
/// secret leaves; the public `H_msg` (MGF1), `H` and `T_l` hashes run in the
/// clear on the opened inputs. When `opt_rand` is `None`, uses deterministic
/// `opt_rand = PK.seed` (matching `slh-dsa` bit-for-bit).
///
/// # Errors
///
/// Returns [`Error::RosterConfig`], [`Error::BelowThreshold`],
/// [`Error::ShareListMismatch`], or [`Error::Randomness`].
pub fn mpc_sign_sha2_internal(
    shares: &[&PartyShare],
    msg: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<Vec<u8>> {
    Ok(mpc_sign_internal_impl(
        shares,
        msg,
        opt_rand,
        TopLayerEngine::SemiHonest,
        FamilyFilter::Sha2,
    )?
    .0)
}

/// Engine for the top (last) XMSS hypertree layer of a signing run.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TopLayerEngine {
    /// Semi-honest in-process Boolean MPC simulator (default).
    SemiHonest,
    /// In-process SPDZ/TinyOT authenticated lanes ([`crate::mpc_spdz_prf`]).
    InProcessSpdz,
    /// Networked `SPDZ-KECCAK-MPC` sessions over the framework round engine
    /// ([`crate::xmss_session`]).
    SessionSpdz,
    /// Networked `SPDZ-KECCAK-MPC` (SHAKE) / `SPDZ-SHA2-MPC` (SHA2) sessions
    /// whose preprocessing is the streaming two-party OT stack
    /// ([`crate::xmss_session::SessionSponge::new_two_party_ot_for_suite`],
    /// #739, #767 — works for both SHAKE and SHA2 suites).
    SessionSpdzOtTwoParty,
}

/// Same as [`mpc_sign_shake_internal`], but the **top XMSS tree** (the last
/// hypertree layer, whose root is `PK.root`) is evaluated under
/// SPDZ-authenticated Boolean MPC (#664) instead of the semi-honest
/// simulator; the output is byte-identical to the standard deterministic
/// FIPS 205 signature.
///
/// # Errors
///
/// Same as [`mpc_sign_shake_internal`], plus
/// [`Error::MacCheckFailed`] if active tampering is detected in the
/// authenticated top layer.
fn mpc_sign_shake_internal_top_spdz(
    shares: &[&PartyShare],
    msg: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<Vec<u8>> {
    Ok(mpc_sign_internal_impl(
        shares,
        msg,
        opt_rand,
        TopLayerEngine::InProcessSpdz,
        FamilyFilter::Shake,
    )?
    .0)
}

/// Same as [`mpc_sign_sha2_internal`], but the top XMSS tree runs on the
/// in-process SPDZ-authenticated SHA-2 circuit layer (#740).
///
/// # Errors
///
/// Same as [`mpc_sign_sha2_internal`], plus
/// [`Error::MacCheckFailed`] if active tampering is detected in the
/// authenticated top layer.
fn mpc_sign_sha2_internal_top_spdz(
    shares: &[&PartyShare],
    msg: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<Vec<u8>> {
    Ok(mpc_sign_internal_impl(
        shares,
        msg,
        opt_rand,
        TopLayerEngine::InProcessSpdz,
        FamilyFilter::Sha2,
    )?
    .0)
}

/// Same as [`mpc_sign_shake_internal_top_spdz`], but the top XMSS tree runs
/// hash-by-hash as `SPDZ-KECCAK-MPC` sessions over the framework round
/// engine ([`crate::xmss_session`]). Returns the signature and the
/// authenticated triples consumed by the session-evaluated layer.
///
/// Covers the six `SLH-DSA-SHAKE-*` sets (the SHA2 sets use
/// [`mpc_sign_sha2_internal_top_session_spdz`]).
///
/// # Errors
///
/// Same as [`mpc_sign_shake_internal`], plus
/// [`Error::MacCheckFailed`] if active tampering is detected in the
/// authenticated top layer.
pub(crate) fn mpc_sign_shake_internal_top_session_spdz(
    shares: &[&PartyShare],
    msg: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<(Vec<u8>, usize)> {
    mpc_sign_internal_impl(
        shares,
        msg,
        opt_rand,
        TopLayerEngine::SessionSpdz,
        FamilyFilter::Shake,
    )
}

/// Same as [`mpc_sign_sha2_internal_top_spdz`], but the top XMSS tree runs
/// compression-by-compression as `SPDZ-SHA2-MPC` sessions over the framework
/// round engine ([`crate::xmss_session`], #767). Returns the signature and
/// the authenticated triples consumed by the session-evaluated layer.
///
/// Covers the six `SLH-DSA-SHA2-*` sets (the SHAKE sets use
/// [`mpc_sign_shake_internal_top_session_spdz`]).
///
/// # Errors
///
/// Same as [`mpc_sign_sha2_internal`], plus [`Error::MacCheckFailed`] if
/// active tampering is detected in the authenticated top layer.
pub(crate) fn mpc_sign_sha2_internal_top_session_spdz(
    shares: &[&PartyShare],
    msg: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<(Vec<u8>, usize)> {
    mpc_sign_internal_impl(
        shares,
        msg,
        opt_rand,
        TopLayerEngine::SessionSpdz,
        FamilyFilter::Sha2,
    )
}

/// Same as [`mpc_sign_shake_internal_top_session_spdz`], but the top XMSS
/// tree's `SPDZ-KECCAK-MPC` sessions draw their preprocessing from the
/// streaming two-party OT stack (#739, no trusted preprocessor).
pub(crate) fn mpc_sign_shake_internal_top_session_spdz_ot_two_party(
    shares: &[&PartyShare],
    msg: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<(Vec<u8>, usize)> {
    mpc_sign_internal_impl(
        shares,
        msg,
        opt_rand,
        TopLayerEngine::SessionSpdzOtTwoParty,
        FamilyFilter::Shake,
    )
}

/// Same as [`mpc_sign_sha2_internal_top_session_spdz`], but the top XMSS
/// tree's `SPDZ-SHA2-MPC` sessions draw their preprocessing from the
/// streaming two-party OT stack (#767, no trusted preprocessor).
pub(crate) fn mpc_sign_sha2_internal_top_session_spdz_ot_two_party(
    shares: &[&PartyShare],
    msg: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<(Vec<u8>, usize)> {
    mpc_sign_internal_impl(
        shares,
        msg,
        opt_rand,
        TopLayerEngine::SessionSpdzOtTwoParty,
        FamilyFilter::Sha2,
    )
}

fn mpc_sign_internal_impl(
    shares: &[&PartyShare],
    msg: &[u8],
    opt_rand: Option<&[u8]>,
    top_layer: TopLayerEngine,
    family: FamilyFilter,
) -> Result<(Vec<u8>, usize)> {
    let xor_shares = shamir_to_xor_seed_shares(shares)?;
    let params = xor_shares.params;
    let dims = SlhDims::of(params)?;
    check_family(&dims, family)?;
    let pk_seed = &xor_shares.verification_key[..dims.n];
    let pk_root = &xor_shares.verification_key[dims.n..2 * dims.n];
    let opt = opt_rand.unwrap_or(pk_seed);
    if opt.len() != dims.n {
        return Err(Error::RosterConfig("opt_rand must be n bytes"));
    }

    let mut beaver = StreamingBeaverSource::new(xor_shares.sk_seed.len())?;

    // Step 1: R = PRF_msg([SK.prf], opt_rand, msg) in Boolean MPC.
    let randomizer = mpc_prf_msg(dims.suite, &xor_shares.sk_prf, opt, msg, &mut beaver)?;

    // Step 2: Public digest H_msg(R, PK.seed, PK.root, msg) -> (md, idx_tree, idx_leaf).
    let digest = pub_h_msg(dims.suite, &randomizer, pk_seed, pk_root, msg, dims.m);
    let md = &digest[..dims.md];
    let (mut idx_tree, mut idx_leaf) = h_msg_indices(dims, &digest);

    let tree_ctx = MpcTreeCtx {
        dims,
        pk_seed,
        sk_seed_shares: &xor_shares.sk_seed,
    };

    // Step 3: FORS signing in Boolean MPC.
    let mut sig = Vec::with_capacity(params.signature_size());
    sig.extend_from_slice(&randomizer);

    let fors_indices = base_2b(md, dims.a, dims.k);
    let mut fors_roots = Vec::with_capacity(dims.k * dims.n);
    for (i, &sel) in fors_indices.iter().enumerate() {
        let res = mpc_fors_tree(
            &tree_ctx,
            idx_tree,
            idx_leaf,
            i as u32,
            u32::from(sel),
            &mut beaver,
        )?;
        sig.extend_from_slice(&res.selected_sk);
        for node in res.auth {
            sig.extend_from_slice(&node);
        }
        fors_roots.extend_from_slice(&res.root);
    }
    let fors_pk_adrs = adrs_fors_roots(idx_tree, idx_leaf);
    let mut cur_msg = pub_h(dims.suite, pk_seed, &fors_pk_adrs, &[&fors_roots]);

    // Step 4: Hypertree signing (layers 0..d) in Boolean MPC.
    let leaf_mask = (1u64 << dims.h_prime) - 1;
    let mut session_triples = 0usize;
    for layer in 0..dims.d {
        let (layer_sig, root) = if layer + 1 == dims.d {
            match top_layer {
                TopLayerEngine::SemiHonest => mpc_xmss_layer(
                    &tree_ctx,
                    layer as u32,
                    idx_tree,
                    idx_leaf,
                    &cur_msg,
                    &mut beaver,
                )?,
                TopLayerEngine::InProcessSpdz => {
                    let mut spdz_ctx = confium_tc::boolean_mpc::spdz::SpdzContext::generate(
                        xor_shares.sk_seed.len(),
                        0,
                    )?;
                    let mut ws = confium_tc::boolean_mpc::sha2::Sha2Workspace::new();
                    crate::mpc_spdz_prf::spdz_xmss_layer_with_ctx(
                        &tree_ctx,
                        layer as u32,
                        idx_tree,
                        idx_leaf,
                        &cur_msg,
                        &mut spdz_ctx,
                        &mut ws,
                    )?
                }
                TopLayerEngine::SessionSpdz | TopLayerEngine::SessionSpdzOtTwoParty => {
                    let mut sponge = if top_layer == TopLayerEngine::SessionSpdzOtTwoParty {
                        crate::xmss_session::SessionSponge::new_two_party_ot_for_suite(dims.suite)?
                    } else {
                        crate::xmss_session::SessionSponge::new_for_suite(
                            xor_shares.sk_seed.len(),
                            dims.suite,
                        )?
                    };
                    let out = crate::xmss_session::session_xmss_layer(
                        &tree_ctx,
                        layer as u32,
                        idx_tree,
                        idx_leaf,
                        &cur_msg,
                        &mut sponge,
                    )?;
                    session_triples = sponge.triples_consumed();
                    out
                }
            }
        } else {
            mpc_xmss_layer(
                &tree_ctx,
                layer as u32,
                idx_tree,
                idx_leaf,
                &cur_msg,
                &mut beaver,
            )?
        };
        sig.extend_from_slice(&layer_sig);
        cur_msg = root;
        idx_leaf = (idx_tree & leaf_mask) as u32;
        idx_tree >>= dims.h_prime;
    }

    debug_assert_eq!(sig.len(), params.signature_size());
    Ok((sig, session_triples))
}

/// FIPS 205 §10.2 external-signature framing: `[0x00, ctx.len(), ctx, msg]`.
pub(crate) fn frame_fips205(ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let ctx_len = u8::try_from(ctx.len())
        .map_err(|_| Error::RosterConfig("FIPS 205 context must be <= 255 bytes"))?;
    let mut framed = Vec::with_capacity(2 + ctx.len() + msg.len());
    framed.push(0x00);
    framed.push(ctx_len);
    framed.extend_from_slice(ctx);
    framed.extend_from_slice(msg);
    Ok(framed)
}

/// Computation-grade pure external FIPS 205 `SLH-DSA.Sign(M, ctx)` over
/// `T`-of-`N` Shamir shares for any `SLH-DSA-SHAKE-*` parameter set.
///
/// Prepends `[0x00, ctx.len(), ctx]` per FIPS 205 §10.2 and delegates to
/// [`mpc_sign_shake_internal`]. Emits byte-standard signatures verified by
/// `slh-dsa`'s `VerifyingKey::try_verify_with_context` (and `Verifier::verify`
/// when `ctx` is empty).
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] if `ctx.len() > 255` or propagates errors
/// from [`mpc_sign_shake_internal`].
pub fn mpc_sign_shake(
    shares: &[&PartyShare],
    msg: &[u8],
    ctx: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<Vec<u8>> {
    mpc_sign_shake_internal(shares, &frame_fips205(ctx, msg)?, opt_rand)
}

/// Computation-grade pure external FIPS 205 `SLH-DSA.Sign(M, ctx)` over
/// `T`-of-`N` Shamir shares for any `SLH-DSA-SHA2-*` parameter set (#740).
///
/// Prepends `[0x00, ctx.len(), ctx]` per FIPS 205 §10.2 and delegates to
/// [`mpc_sign_sha2_internal`]. Emits byte-standard signatures verified by
/// the unmodified `slh-dsa` verifier.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] if `ctx.len() > 255` or propagates errors
/// from [`mpc_sign_sha2_internal`].
pub fn mpc_sign_sha2(
    shares: &[&PartyShare],
    msg: &[u8],
    ctx: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<Vec<u8>> {
    mpc_sign_sha2_internal(shares, &frame_fips205(ctx, msg)?, opt_rand)
}

/// Full computation-grade SLH-DSA-SHAKE-* signing with the top XMSS tree
/// evaluated under SPDZ-authenticated Boolean MPC (#664).
///
/// The lower hypertree layers and FORS run on the semi-honest in-process
/// simulator; the last (top) XMSS layer whose root is `PK.root` runs on
/// SPDZ/TinyOT `GF(2^64)` authenticated lanes with a batch MAC check per
/// Keccak permutation and aborts with [`Error::MacCheckFailed`] on active
/// tampering. The signature is byte-identical to deterministic FIPS 205
/// signing and verifies with the unmodified `slh-dsa` verifier.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] if `ctx.len() > 255`, propagates
/// [`mpc_sign_shake_internal`] errors, plus [`Error::MacCheckFailed`] on
/// detected active corruption.
pub fn mpc_sign_shake_top_layer_spdz(
    shares: &[&PartyShare],
    msg: &[u8],
    ctx: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<Vec<u8>> {
    mpc_sign_shake_internal_top_spdz(shares, &frame_fips205(ctx, msg)?, opt_rand)
}

/// Full computation-grade SLH-DSA-SHA2-* signing with the top XMSS tree
/// evaluated under SPDZ-authenticated Boolean MPC (#740).
///
/// The lower hypertree layers and FORS run on the semi-honest in-process
/// simulator; the last (top) XMSS layer whose root is `PK.root` runs on the
/// SPDZ/TinyOT `GF(2^64)` authenticated SHA-2 circuit layer with a batch MAC
/// check per SHA-2 compression and aborts with [`Error::MacCheckFailed`] on
/// active tampering. The signature is byte-identical to deterministic
/// FIPS 205 signing and verifies with the unmodified `slh-dsa` verifier.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] if `ctx.len() > 255`, propagates
/// [`mpc_sign_sha2_internal`] errors, plus [`Error::MacCheckFailed`] on
/// detected active corruption.
pub fn mpc_sign_sha2_top_layer_spdz(
    shares: &[&PartyShare],
    msg: &[u8],
    ctx: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<Vec<u8>> {
    mpc_sign_sha2_internal_top_spdz(shares, &frame_fips205(ctx, msg)?, opt_rand)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dealer::{PartyShare, dealer_share, parse_share};
    use crate::inprocess as drv;
    use crate::sig;

    #[test]
    fn mpc_prf_msg_and_prf_sk_match_plaintext_all_twelve_sets() {
        for params in ParameterSet::ALL {
            let kp = sig::keygen(params).expect("keygen");
            let dealt = dealer_share(&kp.seed, &kp.verification_key, params, 2, 3).expect("deal");
            let parsed: Vec<PartyShare> = dealt
                .shares
                .iter()
                .map(|b| parse_share(b).expect("parse"))
                .collect();
            let subset = [&parsed[0], &parsed[2]];
            let xor = shamir_to_xor_seed_shares(&subset).expect("xor shares");
            let suite = params.hash_suite();

            let n = params.n();
            let sk_seed = &kp.seed[..n];
            let sk_prf = &kp.seed[n..2 * n];
            let pk_seed = &xor.verification_key[..n];
            let msg = b"prawns-aker mpc prf vector";

            let mut beaver = StreamingBeaverSource::new(2).expect("beaver");
            let got_r =
                mpc_prf_msg(suite, &xor.sk_prf, pk_seed, msg, &mut beaver).expect("mpc_prf_msg");
            let want_r = pub_prf_msg(suite, sk_prf, pk_seed, msg);
            assert_eq!(got_r, want_r, "{params:?} PRF_msg mismatch");

            let adrs = adrs_wots_prf(3, 42, 7, 11);
            let got_sk_sh =
                mpc_prf_sk(suite, pk_seed, &adrs, &xor.sk_seed, &mut beaver).expect("prf_sk");
            let hash_adrs = adrs_wots_hash(3, 42, 7, 11, 0);
            let got_chain =
                mpc_f_chain_and_open(suite, pk_seed, &hash_adrs, 0, 5, got_sk_sh, &mut beaver)
                    .expect("f_chain");
            let plain_sk = pub_f(suite, pk_seed, &adrs, sk_seed);
            let want_chain = pub_f_chain(suite, pk_seed, &hash_adrs, 0, 5, &plain_sk);
            assert_eq!(got_chain, want_chain, "{params:?} MPC WOTS+ chain mismatch");
        }
    }

    /// The clear-text FIPS 205 SHA2 hash primitives match an independent
    /// reference built directly from the `sha2` / `hmac` crates for every
    /// SHA2 parameter set (§11.2.1): compressed ADRS, `PK.seed` prefix
    /// padding, `H_msg` MGF1 and HMAC-based `PRF_msg`.
    #[test]
    fn fips205_sha2_public_hash_primitives_match_reference() {
        use hmac::{Hmac, KeyInit as _, Mac};

        let mgf1 = |seed: &[u8], out_len: usize, sha512: bool| -> Vec<u8> {
            let mut out = Vec::new();
            let mut counter = 0u32;
            while out.len() < out_len {
                let block: Vec<u8> = if sha512 {
                    let mut h = Sha512::new();
                    Digest::update(&mut h, seed);
                    Digest::update(&mut h, counter.to_be_bytes());
                    h.finalize().to_vec()
                } else {
                    let mut h = Sha256::new();
                    Digest::update(&mut h, seed);
                    Digest::update(&mut h, counter.to_be_bytes());
                    h.finalize().to_vec()
                };
                out.extend_from_slice(&block);
                counter += 1;
            }
            out.truncate(out_len);
            out
        };
        let sha = |parts: &[&[u8]], sha512: bool| -> Vec<u8> {
            if sha512 {
                let mut h = Sha512::new();
                for p in parts {
                    Digest::update(&mut h, p);
                }
                h.finalize().to_vec()
            } else {
                let mut h = Sha256::new();
                for p in parts {
                    Digest::update(&mut h, p);
                }
                h.finalize().to_vec()
            }
        };
        let adrs_c = |a: &[u8; 32]| -> Vec<u8> {
            let mut c = Vec::with_capacity(22);
            c.push(a[3]);
            c.extend_from_slice(&a[8..16]);
            c.push(a[19]);
            c.extend_from_slice(&a[20..32]);
            c
        };

        for params in [
            ParameterSet::Sha2_128s,
            ParameterSet::Sha2_128f,
            ParameterSet::Sha2_192s,
            ParameterSet::Sha2_192f,
            ParameterSet::Sha2_256s,
            ParameterSet::Sha2_256f,
        ] {
            let suite = params.hash_suite();
            let n = params.n();
            let m = match params {
                ParameterSet::Sha2_128s => 30,
                ParameterSet::Sha2_128f => 34,
                ParameterSet::Sha2_192s => 39,
                ParameterSet::Sha2_192f => 42,
                ParameterSet::Sha2_256s => 47,
                ParameterSet::Sha2_256f => 49,
                _ => unreachable!(),
            };
            let l1 = suite == HashSuite::Sha2L1;
            let pk_seed: Vec<u8> = (0..n)
                .map(|i| (i as u8).wrapping_mul(7).wrapping_add(1))
                .collect();
            let pk_root: Vec<u8> = (0..n)
                .map(|i| (i as u8).wrapping_mul(11).wrapping_add(5))
                .collect();
            let sk_seed: Vec<u8> = (0..n).map(|i| (i as u8).wrapping_mul(13)).collect();
            let sk_prf: Vec<u8> = (0..n).map(|i| (i as u8).wrapping_mul(17)).collect();
            let msg = b"fips205 sha2 reference vector";
            let adrs = adrs_wots_prf(2, 7, 3, 11);
            let ac = adrs_c(&adrs);

            // F / PRF: Trunc_n(SHA-256(PK.seed || 0^(64-n) || ADRS^c || M)).
            let mut pre = pk_seed.clone();
            pre.resize(64, 0);
            let want_f = sha(&[&pre, &ac, &sk_seed], false);
            assert_eq!(
                pub_f(suite, &pk_seed, &adrs, &sk_seed),
                want_f[..n].to_vec(),
                "{params:?} F"
            );
            // H: SHA-256 (L1) or SHA-512 (L3/L5) with the PK.seed block padding.
            let block = if l1 { 64 } else { 128 };
            let mut pre_h = pk_seed.clone();
            pre_h.resize(block, 0);
            let want_h = sha(&[&pre_h, &ac, &sk_seed, &pk_root], !l1);
            assert_eq!(
                pub_h(suite, &pk_seed, &adrs, &[&sk_seed, &pk_root]),
                want_h[..n].to_vec(),
                "{params:?} H"
            );
            // H_msg: MGF1-SHA-256/512(R || PK.seed || Hash(R || PK.seed || PK.root || M)).
            let r: Vec<u8> = (0..n).map(|i| (i as u8).wrapping_mul(3)).collect();
            let digest = sha(&[&r, &pk_seed, &pk_root, msg], !l1);
            let mut seed = r.clone();
            seed.extend_from_slice(&pk_seed);
            seed.extend_from_slice(&digest);
            assert_eq!(
                pub_h_msg(suite, &r, &pk_seed, &pk_root, msg, m),
                mgf1(&seed, m, !l1),
                "{params:?} H_msg"
            );
            // PRF_msg: HMAC-SHA-256 (L1) / HMAC-SHA-512 (L3/L5) truncated to n.
            let want_r = if l1 {
                let mut mac = Hmac::<Sha256>::new_from_slice(&sk_prf).expect("hmac");
                Mac::update(&mut mac, &r);
                Mac::update(&mut mac, msg);
                mac.finalize().into_bytes()[..n].to_vec()
            } else {
                let mut mac = Hmac::<Sha512>::new_from_slice(&sk_prf).expect("hmac");
                Mac::update(&mut mac, &r);
                Mac::update(&mut mac, msg);
                mac.finalize().into_bytes()[..n].to_vec()
            };
            assert_eq!(
                pub_prf_msg(suite, &sk_prf, &r, msg),
                want_r,
                "{params:?} PRF_msg"
            );
        }
    }

    #[test]
    fn full_mpc_sign_shake128f_matches_single_holder_bit_for_bit() {
        let params = ParameterSet::Shake128f;
        let kp = sig::keygen(params).expect("keygen");
        let dealt = dealer_share(&kp.seed, &kp.verification_key, params, 2, 3).expect("deal");
        let parsed: Vec<PartyShare> = dealt
            .shares
            .iter()
            .map(|b| parse_share(b).expect("parse"))
            .collect();
        // Non-prefix 2-of-3 subset {1, 3}.
        let subset = [&parsed[0], &parsed[2]];
        let msg = b"computation-grade FIPS 205 SLH-DSA via Boolean MPC";

        let mpc_sig = mpc_sign_shake(&subset, msg, &[], None).expect("mpc_sign_shake");
        assert_eq!(mpc_sig.len(), params.signature_size());

        // Must verify under the unmodified `slh-dsa` crate AND match deterministic single-holder
        // signing bit-for-bit!
        drv::verify(params, &kp.verification_key, msg, &mpc_sig).expect("std FIPS 205 verify");
        let plain_sig =
            sig::sign(params, &kp.seed, &kp.verification_key, msg).expect("single-holder sign");
        assert_eq!(
            mpc_sig, plain_sig,
            "MPC-PRF SLH-DSA signature must be bit-for-bit identical to FIPS 205 deterministic signing"
        );
    }

    /// Full FIPS 205 signature for a SHA2 parameter set over 2-of-3 Shamir
    /// shares in the semi-honest Boolean-MPC layer: verifies under the
    /// unmodified `slh-dsa` verifier and is bit-identical to deterministic
    /// single-holder signing.
    fn assert_full_mpc_sign_sha2_matches_single_holder(params: ParameterSet) {
        let kp = sig::keygen(params).expect("keygen");
        let dealt = dealer_share(&kp.seed, &kp.verification_key, params, 2, 3).expect("deal");
        let parsed: Vec<PartyShare> = dealt
            .shares
            .iter()
            .map(|b| parse_share(b).expect("parse"))
            .collect();
        let subset = [&parsed[0], &parsed[2]];
        let msg = format!(
            "computation-grade FIPS 205 {} via Boolean MPC",
            params.scheme_name()
        );

        let mpc_sig = mpc_sign_sha2(&subset, msg.as_bytes(), &[], None).expect("mpc_sign_sha2");
        assert_eq!(mpc_sig.len(), params.signature_size());
        drv::verify(params, &kp.verification_key, msg.as_bytes(), &mpc_sig)
            .expect("std FIPS 205 verify");
        let plain_sig = sig::sign(params, &kp.seed, &kp.verification_key, msg.as_bytes())
            .expect("single-holder sign");
        assert_eq!(
            mpc_sig, plain_sig,
            "{params:?} MPC-PRF SLH-DSA-SHA2 signature must be bit-for-bit identical to FIPS 205 deterministic signing"
        );
    }

    /// Full FIPS 205 SHA2-128f signature (~92k SHA-256 compressions): run
    /// with `cargo test -p confium-tc-slh-dsa --release -- --ignored
    /// full_mpc_sign_sha2_128f`.
    #[test]
    #[ignore = "heavy: full SHA2 MPC signing (~92k SHA-256 compressions for 128f); run with --release --ignored"]
    fn full_mpc_sign_sha2_128f_matches_single_holder_bit_for_bit() {
        assert_full_mpc_sign_sha2_matches_single_holder(ParameterSet::Sha2_128f);
    }

    /// Full FIPS 205 SHA2-128s signature (heavy: ~2.1M SHA-256 compressions):
    /// run with `cargo test -p confium-tc-slh-dsa --release -- --ignored
    /// full_mpc_sign_sha2_128s`.
    #[test]
    #[ignore = "heavy: full SHA2-128s MPC signing (~2.1M SHA-256 compressions); run with --release --ignored"]
    fn full_mpc_sign_sha2_128s_matches_single_holder_bit_for_bit() {
        assert_full_mpc_sign_sha2_matches_single_holder(ParameterSet::Sha2_128s);
    }

    /// Full FIPS 205 SHA2-192f signature (SHA-256 + SHA-512 + HMAC-SHA-512;
    /// heavy: ~165k compressions): run with `cargo test -p confium-tc-slh-dsa
    /// --release -- --ignored full_mpc_sign_sha2_192f`.
    #[test]
    #[ignore = "heavy: full SHA2-192f MPC signing (~165k compressions); run with --release --ignored"]
    fn full_mpc_sign_sha2_192f_matches_single_holder_bit_for_bit() {
        assert_full_mpc_sign_sha2_matches_single_holder(ParameterSet::Sha2_192f);
    }

    /// Full FIPS 205 SHA2-192s signature (SHA-256 `PRF`/`F` + SHA-512 `H`/
    /// `T_l`/HMAC-SHA-512; heavy: ~3.5M compressions): run with `cargo test
    /// -p confium-tc-slh-dsa --release -- --ignored full_mpc_sign_sha2_192s`.
    #[test]
    #[ignore = "heavy: full SHA2-192s MPC signing (~3.5M compressions); run with --release --ignored"]
    fn full_mpc_sign_sha2_192s_matches_single_holder_bit_for_bit() {
        assert_full_mpc_sign_sha2_matches_single_holder(ParameterSet::Sha2_192s);
    }

    /// Full FIPS 205 SHA2-256s signature (SHA-256 `PRF`/`F` + SHA-512 `H`/
    /// `T_l`/HMAC-SHA-512; heavy: ~2.9M compressions): run with `cargo test
    /// -p confium-tc-slh-dsa --release -- --ignored full_mpc_sign_sha2_256s`.
    #[test]
    #[ignore = "heavy: full SHA2-256s MPC signing (~2.9M compressions); run with --release --ignored"]
    fn full_mpc_sign_sha2_256s_matches_single_holder_bit_for_bit() {
        assert_full_mpc_sign_sha2_matches_single_holder(ParameterSet::Sha2_256s);
    }

    /// Full FIPS 205 SHA2-256f signature (SHA-256 `PRF`/`F` + SHA-512 `H`/
    /// `T_l`/HMAC-SHA-512; heavy: ~328k compressions): run with `cargo test
    /// -p confium-tc-slh-dsa --release -- --ignored full_mpc_sign_sha2_256f`.
    #[test]
    #[ignore = "heavy: full SHA2-256f MPC signing (~328k compressions); run with --release --ignored"]
    fn full_mpc_sign_sha2_256f_matches_single_holder_bit_for_bit() {
        assert_full_mpc_sign_sha2_matches_single_holder(ParameterSet::Sha2_256f);
    }

    /// SHA2-256f (n = 32: SHA-256 `PRF`/`F` over the `PK.seed` prefix,
    /// HMAC-SHA-512 `PRF_msg`): single-holder equivalence of the
    /// Boolean-MPC primitives over 2-of-3 dealer shares. The full 256f
    /// signature (~328k compressions) is `#[ignore]`d above.
    #[test]
    fn sha2_256f_mpc_prf_primitives_match_single_holder_hashes() {
        let params = ParameterSet::Sha2_256f;
        let suite = params.hash_suite();
        let kp = sig::keygen(params).expect("keygen");
        let dealt = dealer_share(&kp.seed, &kp.verification_key, params, 2, 3).expect("deal");
        let parsed: Vec<PartyShare> = dealt
            .shares
            .iter()
            .map(|b| parse_share(b).expect("parse"))
            .collect();
        let subset = [&parsed[0], &parsed[2]];
        let xor = shamir_to_xor_seed_shares(&subset).expect("xor shares");
        let n = params.n();
        let pk_seed = &xor.verification_key[..n];
        let mut beaver = StreamingBeaverSource::new(2).expect("beaver");
        let adrs = adrs_wots_prf(1, 2, 3, 4);
        let sk_sh = mpc_prf_sk(suite, pk_seed, &adrs, &xor.sk_seed, &mut beaver).expect("prf_sk");
        let opened = xor_open(&sk_sh);
        assert_eq!(opened, pub_f(suite, pk_seed, &adrs, &kp.seed[..n]));
        let r = mpc_prf_msg(suite, &xor.sk_prf, pk_seed, b"m", &mut beaver).expect("prf_msg");
        assert_eq!(r, pub_prf_msg(suite, &kp.seed[n..], pk_seed, b"m"));
    }
}
