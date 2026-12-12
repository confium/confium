//! End-to-end computation-grade FIPS 203 MPC-over-FO ML-KEM decapsulation
//! (ePrint 2026/2220, #417).
//!
//! Decapsulates standard FIPS 203 ML-KEM-512, ML-KEM-768, and ML-KEM-1024
//! ciphertexts across any `T`-of-`N` subset of key shares **without ever
//! reconstructing the decapsulation seed `(d, z)`, the secret polynomial vector
//! `s_hat`, the candidate plaintext `m'`, the re-encryption randomness `r'`,
//! the re-encrypted ciphertext `c'`, the implicit-rejection key `K_perp`, or
//! the equality bit `b`**:
//!
//! 1. **Key sharing** ([`mpc_fo_dealer_keygen`]): expands a standard FIPS 203
//!    64-byte seed `(d, z)` into `s_hat` (`k` NTT polynomials in `R_3329`),
//!    Shamir-shares `s_hat` over `Z_3329` and `z` over `GF(2^8)` (where
//!    addition is XOR), computes `ek` and `H(ek) = SHA3-256(ek)`, and zeroizes
//!    all plaintext secrets.
//! 2. **Online decapsulation** ([`mpc_fo_decapsulate`]):
//!    - Local K-PKE inner product `[w] = v - [s]^T u` in NTT domain over `R_3329`.
//!    - Bit-sliced `A2B` + `Compress_1` -> secret Boolean shares `[m']`.
//!    - Boolean-MPC `SHA3-512([m'] || H(ek))` -> `([K'], [r'])` and concurrent
//!      Boolean-MPC `SHAKE256([z] || c)` -> `[K_perp]`.
//!    - Boolean-MPC `PRF([r'], N)` + `daBit` `B2A` `SamplePolyCBD` -> arithmetic
//!      shares `[y], [e1], [e2]` in `R_3329`.
//!    - Local linear K-PKE re-encryption `[u'] = A^T y + e1`,
//!      `[v'] = t^T y + e2 + Decompress_1(m')`.
//!    - Bit-sliced `A2B` + exact Barrett `Compress_{d_u/d_v}` -> Boolean shares `[c']`.
//!    - Logarithmic-depth Beaver `oblivious_ct_equal([c'], c)` -> secret bit `[b]`.
//!    - 1-round Beaver `fo_oblivious_select([b], [K'], [K_perp])` -> opens only
//!      the final 32-byte shared secret `K` (matching `ml-kem` bit-for-bit on
//!      both valid and tampered ciphertexts).

use sha3::{Digest as _, Sha3_256, Sha3_512};
use shake::digest::{ExtendableOutput as _, Update as _, XofReader as _};
use zeroize::Zeroize;

use crate::error::{Error, Result};
use crate::gf;
use crate::mpc_circuits::{
    DaBitPool, mpc_decompress_1_message, mpc_poly_compress_1, mpc_poly_compress_and_encode,
    mpc_sample_poly_cbd,
};
use crate::mpc_fo::{
    KemPoly, KpkeSecretShare, ML_KEM_N, ML_KEM_Q, fo_oblivious_select, generate_bit_beaver_triples,
    lagrange_z3329, oblivious_ct_equal, poly_add, poly_scale, poly_sub, q_add, q_mul, q_sub,
    share_kpke_secret, triples_for_ct_equal,
};
use crate::mpc_keccak::{
    LaneBeaverPool, mpc_sha3_512, mpc_shake256, triples_for_sha3_512, triples_for_shake256,
};
use crate::params::{ParameterSet, SEED_SIZE, SHARED_SECRET_SIZE};
use crate::shamir;

/// FIPS 203 internal parameters per [`ParameterSet`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct Fips203Dims {
    pub(crate) k: usize,
    pub(crate) eta1: usize,
    pub(crate) eta2: usize,
    pub(crate) du: usize,
    pub(crate) dv: usize,
}

impl Fips203Dims {
    pub(crate) const fn of(set: ParameterSet) -> Self {
        match set {
            ParameterSet::MlKem512 => Self {
                k: 2,
                eta1: 3,
                eta2: 2,
                du: 10,
                dv: 4,
            },
            ParameterSet::MlKem768 => Self {
                k: 3,
                eta1: 2,
                eta2: 2,
                du: 10,
                dv: 4,
            },
            ParameterSet::MlKem1024 => Self {
                k: 4,
                eta1: 2,
                eta2: 2,
                du: 11,
                dv: 5,
            },
        }
    }
}

const fn q_pow(mut base: u16, mut exp: u32) -> u16 {
    let mut acc = 1u16;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = q_mul(acc, base);
        }
        base = q_mul(base, base);
        exp >>= 1;
    }
    acc
}

const fn bitrev7(i: usize) -> u32 {
    ((i as u8).reverse_bits() >> 1) as u32
}

/// FIPS 203 Algorithm 9: forward NTT over `R_3329`.
#[must_use]
pub fn ntt(f_in: &KemPoly) -> KemPoly {
    let mut f = *f_in;
    let mut i = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < ML_KEM_N {
            let zeta = q_pow(17, bitrev7(i));
            i += 1;
            for j in start..(start + len) {
                let t = q_mul(zeta, f[j + len]);
                f[j + len] = q_sub(f[j], t);
                f[j] = q_add(f[j], t);
            }
            start += 2 * len;
        }
        len /= 2;
    }
    f
}

/// FIPS 203 Algorithm 10: inverse NTT over `R_3329`.
#[must_use]
pub fn inv_ntt(f_in: &KemPoly) -> KemPoly {
    let mut f = *f_in;
    let mut i = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < ML_KEM_N {
            let zeta = q_pow(17, bitrev7(i));
            i = i.wrapping_sub(1);
            for j in start..(start + len) {
                let t = f[j];
                f[j] = q_add(t, f[j + len]);
                f[j + len] = q_mul(zeta, q_sub(f[j + len], t));
            }
            start += 2 * len;
        }
        len *= 2;
    }
    // 3303 ≡ 128^{-1} mod 3329
    for c in &mut f {
        *c = q_mul(*c, 3303);
    }
    f
}

/// FIPS 203 Algorithms 11 & 12: pointwise NTT multiplication over `R_3329`.
#[must_use]
pub fn mul_ntts(f: &KemPoly, g: &KemPoly) -> KemPoly {
    let mut h = [0u16; ML_KEM_N];
    for i in 0..128 {
        let gamma = q_pow(17, 2 * bitrev7(i) + 1);
        let a0 = f[2 * i];
        let a1 = f[2 * i + 1];
        let b0 = g[2 * i];
        let b1 = g[2 * i + 1];
        h[2 * i] = q_add(q_mul(a0, b0), q_mul(q_mul(a1, b1), gamma));
        h[2 * i + 1] = q_add(q_mul(a0, b1), q_mul(a1, b0));
    }
    h
}

/// FIPS 203 Algorithm 7: `SampleNTT(rho || b1 || b2)`.
#[must_use]
pub(crate) fn sample_ntt(rho: &[u8; 32], b1: u8, b2: u8) -> KemPoly {
    let mut xof = shake::Shake128::default();
    xof.update(rho);
    xof.update(&[b1, b2]);
    let mut reader = xof.finalize_xof();
    let mut out = [0u16; ML_KEM_N];
    let mut j = 0usize;
    let mut buf = [0u8; 3];
    while j < ML_KEM_N {
        reader.read(&mut buf);
        let d1 = u16::from(buf[0]) | (u16::from(buf[1] & 0x0f) << 8);
        let d2 = (u16::from(buf[1]) >> 4) | (u16::from(buf[2]) << 4);
        if d1 < ML_KEM_Q {
            out[j] = d1;
            j += 1;
        }
        if d2 < ML_KEM_Q && j < ML_KEM_N {
            out[j] = d2;
            j += 1;
        }
    }
    out
}

/// FIPS 203 Algorithm 8: `SamplePolyCBD_eta` (used only by dealer key expansion).
pub(crate) fn sample_poly_cbd(bytes: &[u8], eta: usize) -> KemPoly {
    let mut out = [0u16; ML_KEM_N];
    for (i, coeff) in out.iter_mut().enumerate() {
        let base = 2 * i * eta;
        let mut x = 0u16;
        let mut y = 0u16;
        for j in 0..eta {
            x += u16::from((bytes[(base + j) / 8] >> ((base + j) % 8)) & 1);
            y += u16::from((bytes[(base + eta + j) / 8] >> ((base + eta + j) % 8)) & 1);
        }
        *coeff = q_sub(x, y);
    }
    out
}

pub(crate) fn prf_plain(seed: &[u8; 32], nonce: u8, out_len: usize) -> Vec<u8> {
    let mut xof = shake::Shake256::default();
    xof.update(seed);
    xof.update(&[nonce]);
    let mut out = vec![0u8; out_len];
    xof.finalize_xof().read(&mut out);
    out
}

pub(crate) fn byte_encode_12(poly: &KemPoly) -> [u8; 384] {
    let mut out = [0u8; 384];
    for i in 0..128 {
        let a = poly[2 * i];
        let b = poly[2 * i + 1];
        out[3 * i] = (a & 0xff) as u8;
        out[3 * i + 1] = ((a >> 8) | ((b & 0x0f) << 4)) as u8;
        out[3 * i + 2] = (b >> 4) as u8;
    }
    out
}

fn byte_decode_d(bytes: &[u8], d: usize) -> KemPoly {
    let mut out = [0u16; ML_KEM_N];
    let mut bit_cursor = 0usize;
    for slot in &mut out {
        let mut val = 0u16;
        for bit in 0..d {
            let b = (bytes[bit_cursor / 8] >> (bit_cursor % 8)) & 1;
            val |= u16::from(b) << bit;
            bit_cursor += 1;
        }
        *slot = if d == 12 { val % ML_KEM_Q } else { val };
    }
    out
}

fn decompress_d(poly: &KemPoly, d: usize) -> KemPoly {
    let mut out = [0u16; ML_KEM_N];
    let half = 1u32 << (d - 1);
    for (dst, &y) in out.iter_mut().zip(poly) {
        *dst = (((u32::from(y) * u32::from(ML_KEM_Q)) + half) >> d) as u16;
    }
    out
}

/// One party's T-of-N share for computation-grade MPC-over-FO decapsulation.
///
/// Holds Shamir share of `s_hat` over `R_3329`, Shamir share of `z` over
/// `GF(2^8)`, and the public encapsulation key `ek` plus `H(ek)`. Dropping this
/// value zeroizes all secret shares.
pub struct MpcFoKeyShare {
    /// Parameter set (`MlKem512`, `MlKem768`, or `MlKem1024`).
    pub params: ParameterSet,
    /// 1-based Shamir party index (`1..=255`).
    pub party_index: u16,
    /// Threshold `T`.
    pub threshold: usize,
    /// Total party count `N`.
    pub party_count: usize,
    /// Public FIPS 203 encapsulation key `ek`.
    pub encapsulation_key: Vec<u8>,
    /// Public `H(ek) = SHA3-256(ek)`.
    pub h_ek: [u8; 32],
    /// Shamir share of NTT-domain secret vector `s_hat` over `R_3329`.
    pub s_hat_share: KpkeSecretShare,
    /// Shamir share of 32-byte rejection seed `z` over `GF(2^8)`.
    pub z_share: [u8; 32],
}

impl Drop for MpcFoKeyShare {
    fn drop(&mut self) {
        self.z_share.zeroize();
    }
}

/// Output of [`mpc_fo_dealer_keygen`].
pub struct MpcFoDealerOutput {
    /// Standard FIPS 203 encapsulation key (identical to `ml-kem`'s `ek`).
    pub encapsulation_key: Vec<u8>,
    /// One share per party (`shares[i]` has `party_index = i + 1`).
    pub shares: Vec<MpcFoKeyShare>,
}

/// Dealer-share an existing standard FIPS 203 64-byte ML-KEM seed `(d, z)` for
/// computation-grade MPC-over-FO decapsulation.
///
/// Reconstructs `s_hat` and `ek` per FIPS 203 Algorithm 13 (`G(d || [k])`),
/// Shamir-shares `s_hat` over `Z_3329` and `z` over `GF(2^8)` with threshold
/// `threshold` across `party_count` (`<= 255`), and zeroizes all plaintext
/// secret vectors before returning.
///
/// # Errors
///
/// Returns [`Error::InvalidKeyLength`], [`Error::RosterConfig`], or [`Error::Randomness`].
pub fn mpc_fo_dealer_keygen(
    params: ParameterSet,
    seed: &[u8],
    threshold: usize,
    party_count: usize,
) -> Result<MpcFoDealerOutput> {
    if seed.len() != SEED_SIZE {
        return Err(Error::InvalidKeyLength {
            expected: SEED_SIZE,
            found: seed.len(),
        });
    }
    if threshold == 0 || party_count == 0 || threshold > party_count || party_count > 255 {
        return Err(Error::RosterConfig(
            "threshold and party_count must satisfy 1 <= T <= N <= 255",
        ));
    }
    let dims = Fips203Dims::of(params);
    let d = &seed[..32];
    let z = &seed[32..64];

    // FIPS 203 Algorithm 13: `(rho, sigma) = G(d || [k])`.
    let mut g = Sha3_512::new();
    sha3::Digest::update(&mut g, d);
    sha3::Digest::update(&mut g, [dims.k as u8]);
    let mut g_out = g.finalize();
    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    rho.copy_from_slice(&g_out[..32]);
    sigma.copy_from_slice(&g_out[32..64]);
    g_out.zeroize();

    let mut s_hat = Vec::with_capacity(dims.k);
    let mut e_hat = Vec::with_capacity(dims.k);
    let mut nonce = 0u8;
    for _ in 0..dims.k {
        let mut buf = prf_plain(&sigma, nonce, 64 * dims.eta1);
        nonce += 1;
        s_hat.push(ntt(&sample_poly_cbd(&buf, dims.eta1)));
        buf.zeroize();
    }
    for _ in 0..dims.k {
        let mut buf = prf_plain(&sigma, nonce, 64 * dims.eta1);
        nonce += 1;
        e_hat.push(ntt(&sample_poly_cbd(&buf, dims.eta1)));
        buf.zeroize();
    }
    sigma.zeroize();

    // Derive standard `ek = ByteEncode_12(A_hat * s_hat + e_hat) || rho`.
    let mut ek = Vec::with_capacity(params.encapsulation_key_size());
    for (i, e_i) in e_hat.iter().enumerate() {
        let mut acc = *e_i;
        for (j, s_j) in s_hat.iter().enumerate() {
            let a_ij = sample_ntt(&rho, j as u8, i as u8);
            acc = poly_add(&acc, &mul_ntts(&a_ij, s_j));
        }
        ek.extend_from_slice(&byte_encode_12(&acc));
    }
    ek.extend_from_slice(&rho);
    debug_assert_eq!(ek.len(), params.encapsulation_key_size());

    let mut h_hasher = Sha3_256::new();
    sha3::Digest::update(&mut h_hasher, &ek);
    let h_ek: [u8; 32] = h_hasher.finalize().into();

    let s_shares = share_kpke_secret(&s_hat, threshold, party_count)?;
    let z_shares = shamir::share(z, threshold as u32, party_count as u32)?;

    for p in &mut s_hat {
        p.zeroize();
    }
    for p in &mut e_hat {
        p.zeroize();
    }

    let shares = s_shares
        .into_iter()
        .zip(z_shares)
        .enumerate()
        .map(|(i, (s_hat_share, z_vec))| MpcFoKeyShare {
            params,
            party_index: (i + 1) as u16,
            threshold,
            party_count,
            encapsulation_key: ek.clone(),
            h_ek,
            s_hat_share,
            z_share: z_vec.try_into().expect("32-byte z share"),
        })
        .collect();

    Ok(MpcFoDealerOutput {
        encapsulation_key: ek,
        shares,
    })
}

/// Full computation-grade FIPS 203 MPC-over-FO decapsulation across any
/// `T`-subset of [`MpcFoKeyShare`]s (ePrint 2026/2220).
///
/// Never reconstructs `s_hat`, `z`, `m'`, `r'`, `c'`, `K'`, `K_perp`, or `b`.
/// Produces the exact 32-byte FIPS 203 shared secret matching `ml-kem`'s
/// `Decapsulate::decapsulate` on both valid and tampered ciphertexts (real
/// implicit rejection).
///
/// # Errors
///
/// Returns [`Error::BelowThreshold`], [`Error::InvalidCiphertextLength`],
/// [`Error::MalformedShare`], [`Error::RosterConfig`], or [`Error::Randomness`].
pub fn mpc_fo_decapsulate(
    shares: &[&MpcFoKeyShare],
    ciphertext: &[u8],
) -> Result<[u8; SHARED_SECRET_SIZE]> {
    let Some(first) = shares.first() else {
        return Err(Error::BelowThreshold { have: 0, need: 1 });
    };
    let params = first.params;
    let dims = Fips203Dims::of(params);
    let t = first.threshold;
    if shares.len() < t {
        return Err(Error::BelowThreshold {
            have: shares.len(),
            need: t as u32,
        });
    }
    if ciphertext.len() != params.ciphertext_size() {
        return Err(Error::InvalidCiphertextLength {
            expected: params.ciphertext_size(),
            found: ciphertext.len(),
        });
    }
    let active = &shares[..t];
    for s in active {
        if s.params != params || s.threshold != t || s.h_ek != first.h_ek {
            return Err(Error::MalformedShare(
                "inconsistent key shares in MPC-over-FO decapsulation",
            ));
        }
    }

    // Extract public `t_hat` and `rho` from `ek`, and `u_hat`, `v` from `ciphertext`.
    let mut t_hat = Vec::with_capacity(dims.k);
    for i in 0..dims.k {
        t_hat.push(byte_decode_d(
            &first.encapsulation_key[i * 384..(i + 1) * 384],
            12,
        ));
    }
    let rho: [u8; 32] = first.encapsulation_key[dims.k * 384..]
        .try_into()
        .expect("32-byte rho");

    let c1_poly_bytes = 32 * dims.du;
    let mut u_hat = Vec::with_capacity(dims.k);
    for i in 0..dims.k {
        let u_i = decompress_d(
            &byte_decode_d(
                &ciphertext[i * c1_poly_bytes..(i + 1) * c1_poly_bytes],
                dims.du,
            ),
            dims.du,
        );
        u_hat.push(ntt(&u_i));
    }
    let v = decompress_d(
        &byte_decode_d(&ciphertext[dims.k * c1_poly_bytes..], dims.dv),
        dims.dv,
    );

    // -------------------------------------------------------------------------
    // Stage 1: Zero-round local K-PKE linear decryption `[w] = v - s^T u`
    //          and zero-round GF(2^8) Shamir -> XOR-additive `[z]` conversion.
    // -------------------------------------------------------------------------
    let xs_q: Vec<u16> = active.iter().map(|s| s.party_index).collect();
    let lambdas_q = lagrange_z3329(&xs_q)?;
    let xs_gf: Vec<u8> = active.iter().map(|s| s.party_index as u8).collect();
    let lambdas_gf = shamir::lagrange_at_zero(&xs_gf)?;

    let mut w_shares = Vec::with_capacity(t);
    let mut z_xor_shares = Vec::with_capacity(t);
    for (pos, share) in active.iter().enumerate() {
        let lam_q = lambdas_q[pos];
        let mut dot_hat = [0u16; ML_KEM_N];
        for (s_poly, u_poly) in share.s_hat_share.s_share.iter().zip(&u_hat) {
            let weighted = poly_scale(s_poly, lam_q);
            dot_hat = poly_add(&dot_hat, &mul_ntts(&weighted, u_poly));
        }
        let dot = inv_ntt(&dot_hat);
        let w_p = if pos == 0 {
            poly_sub(&v, &dot)
        } else {
            poly_sub(&[0u16; ML_KEM_N], &dot)
        };
        w_shares.push(w_p);

        let lam_gf = lambdas_gf[pos];
        let z_p: Vec<u8> = share.z_share.iter().map(|&b| gf::mul(lam_gf, b)).collect();
        z_xor_shares.push(z_p);
    }

    // Size offline Beaver-lane and daBit pools cleanly for this parameter set.
    let keccak_lanes = triples_for_sha3_512(64)
        + triples_for_shake256(32 + ciphertext.len(), 32)
        + dims.k * triples_for_shake256(33, 64 * dims.eta1)
        + (dims.k + 1) * triples_for_shake256(33, 64 * dims.eta2);
    // Conservative upper bound for A2B + Compress_1 + (k + 1) * Compress_{du/dv} (4 chunks each).
    let a2b_lanes = 4 * (t * 45 + 30) + (dims.k + 1) * 4 * (t * 45 + 1500);
    let mut lane_pool = LaneBeaverPool::generate(t, keccak_lanes + a2b_lanes)?;

    let total_dabits = ML_KEM_N * (1 + dims.k * 2 * dims.eta1 + (dims.k + 1) * 2 * dims.eta2);
    let mut dabit_pool = DaBitPool::generate(t, total_dabits)?;

    // -------------------------------------------------------------------------
    // Stage 2: A2B + Compress_1 -> secret Boolean shares `[m']` (32 B).
    // -------------------------------------------------------------------------
    let m_shares = mpc_poly_compress_1(&w_shares, &mut lane_pool)?;
    for w in &mut w_shares {
        w.zeroize();
    }

    // -------------------------------------------------------------------------
    // Stage 3: Boolean-MPC `G(m' || H(ek)) -> ([K'], [r'])` AND concurrent
    //          Boolean-MPC `J(z || c) -> [K_perp]`.
    // -------------------------------------------------------------------------
    let g_shares = mpc_sha3_512(&m_shares, &first.h_ek, &mut lane_pool)?;
    let mut k_real_shares = Vec::with_capacity(t);
    let mut r_shares = Vec::with_capacity(t);
    for g_p in &g_shares {
        let mut kr = [0u8; 32];
        kr.copy_from_slice(&g_p[..32]);
        k_real_shares.push(kr);
        r_shares.push(g_p[32..64].to_vec());
    }

    let k_perp_raw = mpc_shake256(&z_xor_shares, ciphertext, 32, &mut lane_pool)?;
    let k_perp_shares: Vec<[u8; 32]> = k_perp_raw
        .into_iter()
        .map(|v| v.try_into().expect("32-byte K_perp"))
        .collect();
    for z_p in &mut z_xor_shares {
        z_p.zeroize();
    }

    // -------------------------------------------------------------------------
    // Stage 4: Boolean-MPC PRF + daBit B2A CBD -> arithmetic `[y], [e1], [e2]`.
    // -------------------------------------------------------------------------
    let mut nonce = 0u8;
    let mut y_hat_shares: Vec<Vec<KemPoly>> = vec![Vec::with_capacity(dims.k); t];
    for _ in 0..dims.k {
        let prf_sh = mpc_shake256(&r_shares, &[nonce], 64 * dims.eta1, &mut lane_pool)?;
        nonce += 1;
        let y_poly_sh = mpc_sample_poly_cbd(&prf_sh, dims.eta1, &mut dabit_pool)?;
        for (p, y_poly) in y_poly_sh.iter().enumerate() {
            y_hat_shares[p].push(ntt(y_poly));
        }
    }
    let mut e1_shares: Vec<Vec<KemPoly>> = vec![Vec::with_capacity(dims.k); t];
    for _ in 0..dims.k {
        let prf_sh = mpc_shake256(&r_shares, &[nonce], 64 * dims.eta2, &mut lane_pool)?;
        nonce += 1;
        let e1_poly_sh = mpc_sample_poly_cbd(&prf_sh, dims.eta2, &mut dabit_pool)?;
        for (p, e_poly) in e1_poly_sh.into_iter().enumerate() {
            e1_shares[p].push(e_poly);
        }
    }
    let prf_e2 = mpc_shake256(&r_shares, &[nonce], 64 * dims.eta2, &mut lane_pool)?;
    let e2_shares = mpc_sample_poly_cbd(&prf_e2, dims.eta2, &mut dabit_pool)?;
    for r_p in &mut r_shares {
        r_p.zeroize();
    }

    // Decompress_1(m') in arithmetic shares via 256 daBits.
    let mu_shares = mpc_decompress_1_message(&m_shares, &mut dabit_pool)?;

    // -------------------------------------------------------------------------
    // Stage 5: Local linear K-PKE re-encryption `[u']`, `[v']` in R_3329, then
    //          A2B + exact Barrett Compress_{du/dv} -> Boolean shares `[c']`.
    // -------------------------------------------------------------------------
    let mut ct_prime_shares = vec![Vec::with_capacity(ciphertext.len()); t];
    for i in 0..dims.k {
        let a_col: Vec<KemPoly> = (0..dims.k)
            .map(|j| sample_ntt(&rho, i as u8, j as u8))
            .collect();
        let mut u_i_shares = Vec::with_capacity(t);
        for (p, (y_hat_p, e1_p)) in y_hat_shares.iter().zip(&e1_shares).enumerate() {
            let _ = p;
            let mut acc_hat = [0u16; ML_KEM_N];
            for (a_ji, y_j) in a_col.iter().zip(y_hat_p) {
                acc_hat = poly_add(&acc_hat, &mul_ntts(a_ji, y_j));
            }
            u_i_shares.push(poly_add(&inv_ntt(&acc_hat), &e1_p[i]));
        }
        let c1_i_shares = mpc_poly_compress_and_encode(&u_i_shares, dims.du, &mut lane_pool)?;
        for (p, bytes) in c1_i_shares.into_iter().enumerate() {
            ct_prime_shares[p].extend_from_slice(&bytes);
        }
    }

    let mut v_prime_shares = Vec::with_capacity(t);
    for p in 0..t {
        let mut acc_hat = [0u16; ML_KEM_N];
        for (t_j, y_j) in t_hat.iter().zip(&y_hat_shares[p]) {
            acc_hat = poly_add(&acc_hat, &mul_ntts(t_j, y_j));
        }
        let mut v_p = poly_add(&inv_ntt(&acc_hat), &e2_shares[p]);
        v_p = poly_add(&v_p, &mu_shares[p]);
        v_prime_shares.push(v_p);
    }
    let c2_shares = mpc_poly_compress_and_encode(&v_prime_shares, dims.dv, &mut lane_pool)?;
    for (p, bytes) in c2_shares.into_iter().enumerate() {
        ct_prime_shares[p].extend_from_slice(&bytes);
    }

    // -------------------------------------------------------------------------
    // Stage 6 & 7: Oblivious ciphertext equality `[b] = [c' == c]` + 1-round
    //              oblivious FO mux `[K] = [K_perp] ^ ([b] & ([K'] ^ [K_perp]))`.
    // -------------------------------------------------------------------------
    let bit_triples_need = triples_for_ct_equal(ciphertext.len()) + SHARED_SECRET_SIZE * 8;
    let mut bit_triples = generate_bit_beaver_triples(t, bit_triples_need)?;
    let b_shares = oblivious_ct_equal(&ct_prime_shares, ciphertext, &mut bit_triples)?;
    let k_shares =
        fo_oblivious_select(&b_shares, &k_real_shares, &k_perp_shares, &mut bit_triples)?;

    // Open ONLY the final selected 32-byte shared secret `K`.
    let mut shared = [0u8; SHARED_SECRET_SIZE];
    for ks in &k_shares {
        for (dst, &b) in shared.iter_mut().zip(ks) {
            *dst ^= b;
        }
    }
    Ok(shared)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem;
    use crate::mpc_fo::poly_mul;

    #[test]
    fn ntt_matches_schoolbook_poly_mul() {
        let mut a = [0u16; ML_KEM_N];
        let mut b = [0u16; ML_KEM_N];
        for i in 0..ML_KEM_N {
            a[i] = ((i * 73 + 11) % usize::from(ML_KEM_Q)) as u16;
            b[i] = ((i * 199 + 5) % usize::from(ML_KEM_Q)) as u16;
        }
        assert_eq!(inv_ntt(&ntt(&a)), a);
        assert_eq!(inv_ntt(&mul_ntts(&ntt(&a), &ntt(&b))), poly_mul(&a, &b));
    }

    #[test]
    fn dealer_keygen_ek_matches_ml_kem_crate_byte_for_byte_all_sets() {
        for set in ParameterSet::ALL {
            let kp = kem::keygen(set).expect("ml-kem keygen");
            let dealer =
                mpc_fo_dealer_keygen(set, &kp.decapsulation_seed, 2, 3).expect("mpc_fo keygen");
            assert_eq!(
                dealer.encapsulation_key, kp.encapsulation_key,
                "{set:?}: derived ek must match unmodified ml-kem crate byte-for-byte"
            );
        }
    }

    fn verify_end_to_end(
        set: ParameterSet,
        threshold: usize,
        party_count: usize,
        subset: &[usize],
    ) {
        let kp = kem::keygen(set).expect("keygen");
        let dealer = mpc_fo_dealer_keygen(set, &kp.decapsulation_seed, threshold, party_count)
            .expect("dealer share");
        assert_eq!(dealer.encapsulation_key, kp.encapsulation_key);

        let chosen: Vec<&MpcFoKeyShare> = subset.iter().map(|&i| &dealer.shares[i]).collect();

        // Valid ciphertext: must match ml-kem's encapsulated secret bit-for-bit.
        let (ct, expected_ss) = kem::encapsulate(set, &dealer.encapsulation_key).expect("encap");
        let got_ss = mpc_fo_decapsulate(&chosen, &ct).expect("mpc-fo decaps valid");
        assert_eq!(
            got_ss.as_slice(),
            expected_ss.as_slice(),
            "{set:?}: valid ciphertext decapsulation mismatch"
        );

        // Tampered ciphertext (1-bit flip in the last byte): must match ml-kem's
        // implicit rejection secret J(z || ct_bad) bit-for-bit!
        let mut bad_ct = ct.clone();
        let last = bad_ct.len() - 1;
        bad_ct[last] ^= 0x01;
        let expected_rej =
            kem::decapsulate(set, &kp.decapsulation_seed, &bad_ct).expect("ml-kem implicit reject");
        assert_ne!(expected_rej, expected_ss);

        let got_rej = mpc_fo_decapsulate(&chosen, &bad_ct).expect("mpc-fo decaps tampered");
        assert_eq!(
            got_rej.as_slice(),
            expected_rej.as_slice(),
            "{set:?}: tampered ciphertext implicit-rejection mismatch"
        );
    }

    #[test]
    fn full_mpc_fo_decapsulate_ml_kem_512_2_of_3() {
        verify_end_to_end(ParameterSet::MlKem512, 2, 3, &[0, 2]);
    }

    #[test]
    fn full_mpc_fo_decapsulate_ml_kem_768_3_of_5_non_prefix() {
        verify_end_to_end(ParameterSet::MlKem768, 3, 5, &[0, 2, 4]);
    }

    #[test]
    fn full_mpc_fo_decapsulate_ml_kem_1024_2_of_3() {
        verify_end_to_end(ParameterSet::MlKem1024, 2, 3, &[1, 2]);
    }
}
