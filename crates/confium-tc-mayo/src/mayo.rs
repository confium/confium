//! Pure-Rust NIST Round 3 MAYO primitives (key expansion, whipping, verification).
//!
//! Matches the exact byte layout of the official NIST Round 3 submission
//! (`mayo-sys`), including AES-128-CTR `P1/P2` expansion, SHAKE256 + AES-128-ECB
//! `lambda` derivation, MDS whipping schedules, and `f(z)` reduction.

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use shake::digest::{ExtendableOutput, Update, XofReader};
use zeroize::Zeroize;

use crate::error::{Error, Result};
use crate::gf16::{decode_nibbles, mul, mvec_add, mvec_mul_add};
use crate::params::{LAMBDA_SEED_BYTES, ParamSet, Params};

/// Expanded NIST Round 3 MAYO public key (`P1`, `P2`, `P3` as limb-packed `m`-vectors).
#[derive(Debug, Clone)]
pub struct ExpandedPublicKey {
    /// Parameter set.
    pub params: Params,
    /// Upper-triangular `v x v` `m`-vectors (`p1_vecs() * m_vec_limbs`).
    pub p1: Vec<u64>,
    /// `v x o` `m`-vectors (`p2_vecs() * m_vec_limbs`).
    pub p2: Vec<u64>,
    /// Upper-triangular `o x o` `m`-vectors (`p3_vecs() * m_vec_limbs`).
    pub p3: Vec<u64>,
}

/// Expanded NIST Round 3 MAYO secret key material used by the dealer.
pub struct ExpandedSecretKey {
    /// Parameter set.
    pub params: Params,
    /// Compact public key (`seed_pk || packed_P3`).
    pub cpk: Vec<u8>,
    /// Compact secret key seed (`csk_bytes`).
    pub csk: Vec<u8>,
    /// Upper-triangular `P1` (`m`-vectors).
    pub p1: Vec<u64>,
    /// Secret oil matrix `O` (`v * o` elements in `GF(16)`).
    pub o_mat: Vec<u8>,
    /// Secret derived linear matrix `L = (P1 + P1^T) * O + P2` (`v * o` `m`-vectors).
    pub l_mat: Vec<u64>,
}

impl Drop for ExpandedSecretKey {
    fn drop(&mut self) {
        self.csk.zeroize();
        self.o_mat.zeroize();
        self.l_mat.zeroize();
    }
}

/// SHAKE256 over concatenated inputs into `out`.
pub(crate) fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut xof = shake::Shake256::default();
    for part in parts {
        xof.update(part);
    }
    xof.finalize_xof().read(out);
}

/// AES-128-CTR with zero IV and big-endian 32-bit block counter in bytes `12..16`.
fn aes128_ctr_zero_iv(key: &[u8], out_len: usize) -> Vec<u8> {
    let key_arr: [u8; 16] = key.try_into().expect("16-byte AES-128 key");
    let cipher = Aes128::new(&key_arr.into());
    let mut out = vec![0u8; out_len];
    let mut ctr = 0u32;
    let mut off = 0usize;
    while off < out_len {
        let mut blk = [0u8; 16];
        blk[12..16].copy_from_slice(&ctr.to_be_bytes());
        cipher.encrypt_block((&mut blk).into());
        let take = (out_len - off).min(16);
        out[off..off + take].copy_from_slice(&blk[..take]);
        off += take;
        ctr = ctr.wrapping_add(1);
    }
    out
}

/// Unpack `count` packed `m_bytes`-wide `m`-vectors into padded `m_vec_limbs` `u64` slices.
pub(crate) fn unpack_mvecs(params: &Params, packed: &[u8], count: usize) -> Vec<u64> {
    let limbs = params.m_vec_limbs;
    let m_bytes = params.m_bytes;
    let mut out = vec![0u64; count * limbs];
    for i in 0..count {
        let src = &packed[i * m_bytes..(i + 1) * m_bytes];
        for l in 0..limbs {
            let start = l * 8;
            if start >= m_bytes {
                break;
            }
            let end = (start + 8).min(m_bytes);
            let mut buf = [0u8; 8];
            buf[..end - start].copy_from_slice(&src[start..end]);
            out[i * limbs + l] = u64::from_le_bytes(buf);
        }
    }
    out
}

/// Pack `count` limb-padded `m`-vectors back to contiguous `m_bytes` each.
pub(crate) fn pack_mvecs(params: &Params, limbs_in: &[u64], count: usize) -> Vec<u8> {
    let limbs = params.m_vec_limbs;
    let m_bytes = params.m_bytes;
    let mut out = vec![0u8; count * m_bytes];
    for i in 0..count {
        let dst = &mut out[i * m_bytes..(i + 1) * m_bytes];
        for l in 0..limbs {
            let start = l * 8;
            if start >= m_bytes {
                break;
            }
            let end = (start + 8).min(m_bytes);
            let bytes = limbs_in[i * limbs + l].to_le_bytes();
            dst[start..end].copy_from_slice(&bytes[..end - start]);
        }
    }
    out
}

/// Extract nibble `idx` (`0..m`) from an `m`-vector slice of `u64` limbs.
#[inline]
pub(crate) fn mvec_get_nibble(v: &[u64], idx: usize) -> u8 {
    ((v[idx / 16] >> ((idx % 16) * 4)) & 0x0f) as u8
}

/// Expand `(P1, P2)` from the 16-byte `seed_pk` via `AES-128-CTR`.
#[must_use]
pub fn expand_p1_p2(params: &Params, seed_pk: &[u8]) -> (Vec<u64>, Vec<u64>) {
    let stream = aes128_ctr_zero_iv(seed_pk, params.p1_bytes + params.p2_bytes);
    let p1 = unpack_mvecs(params, &stream[..params.p1_bytes], params.p1_vecs());
    let p2 = unpack_mvecs(params, &stream[params.p1_bytes..], params.p2_vecs());
    (p1, p2)
}

/// Derive the Round 3 hash-derived linear term `lambda` (`n` `m`-vectors) from
/// the 32-byte `seed = key (16B) || iv (16B)`.
#[must_use]
pub fn derive_lambda(params: &Params, seed: &[u8]) -> Vec<u64> {
    debug_assert_eq!(seed.len(), LAMBDA_SEED_BYTES);
    let key_arr: [u8; 16] = seed[..16].try_into().expect("16B AES key");
    let iv: [u8; 16] = seed[16..32].try_into().expect("16B IV");
    let cipher = Aes128::new(&key_arr.into());

    let nbytes = params.n * params.m / 2;
    let mut ks = vec![0u8; nbytes];
    let mut ctr = 0u32;
    let mut off = 0usize;
    while off < nbytes {
        let mut blk = iv;
        let c_be = ctr.to_be_bytes();
        for b in 0..4 {
            blk[12 + b] ^= c_be[b];
        }
        cipher.encrypt_block((&mut blk).into());
        let take = (nbytes - off).min(16);
        ks[off..off + take].copy_from_slice(&blk[..take]);
        off += take;
        ctr = ctr.wrapping_add(1);
    }
    unpack_mvecs(params, &ks, params.n)
}

/// Derive target vector `t` (`m` elements in `GF(16)`) and Round 3 `lambda`
/// (`n` `m`-vectors) from `(message, salt)`.
#[must_use]
pub fn derive_t_and_lambda(params: &Params, message: &[u8], salt: &[u8]) -> (Vec<u8>, Vec<u64>) {
    let mut digest = vec![0u8; params.digest_bytes];
    shake256(&[message], &mut digest);
    let mut t_and_seed = vec![0u8; params.m_bytes + LAMBDA_SEED_BYTES];
    shake256(&[&digest, salt], &mut t_and_seed);
    let t = decode_nibbles(&t_and_seed[..params.m_bytes], params.m);
    let lambda = derive_lambda(params, &t_and_seed[params.m_bytes..]);
    (t, lambda)
}

/// Expand a compact NIST Round 3 MAYO key from a `csk_bytes` seed.
///
/// # Errors
///
/// Returns [`Error::InvalidLength`] if `csk.len() != params.csk_bytes`.
pub fn expand_secret_key(set: ParamSet, csk: &[u8]) -> Result<ExpandedSecretKey> {
    let params = set.params();
    if csk.len() != params.csk_bytes {
        return Err(Error::InvalidLength {
            kind: "csk",
            expected: params.csk_bytes,
            got: csk.len(),
        });
    }

    let limbs = params.m_vec_limbs;
    let mut s_buf = vec![0u8; params.pk_seed_bytes + params.o_bytes];
    shake256(&[csk], &mut s_buf);
    let seed_pk = s_buf[..params.pk_seed_bytes].to_vec();
    let o_mat = decode_nibbles(&s_buf[params.pk_seed_bytes..], params.v * params.o);
    s_buf.zeroize();

    let (p1, p2) = expand_p1_p2(&params, &seed_pk);

    // Compute P1 * O + P2, then P3 = Upper(O^T * (P1 * O + P2)).
    let mut p1o_p2 = p2.clone();
    let mut used = 0usize;
    for r in 0..params.v {
        for c in r..params.v {
            let p1_vec = &p1[used * limbs..(used + 1) * limbs];
            for col in 0..params.o {
                let o_val = o_mat[c * params.o + col];
                mvec_mul_add(
                    p1_vec,
                    o_val,
                    &mut p1o_p2[(r * params.o + col) * limbs..(r * params.o + col + 1) * limbs],
                );
            }
            used += 1;
        }
    }

    let mut p3_full = vec![0u64; params.o * params.o * limbs];
    for r in 0..params.o {
        for c in 0..params.v {
            let o_val = o_mat[c * params.o + r];
            if o_val == 0 {
                continue;
            }
            for col in 0..params.o {
                let src = &p1o_p2[(c * params.o + col) * limbs..(c * params.o + col + 1) * limbs];
                let dst =
                    &mut p3_full[(r * params.o + col) * limbs..(r * params.o + col + 1) * limbs];
                mvec_mul_add(src, o_val, dst);
            }
        }
    }
    p1o_p2.zeroize();

    let mut p3_upper = vec![0u64; params.p3_vecs() * limbs];
    let mut idx = 0usize;
    for r in 0..params.o {
        for c in r..params.o {
            let dst = &mut p3_upper[idx * limbs..(idx + 1) * limbs];
            dst.copy_from_slice(
                &p3_full[(r * params.o + c) * limbs..(r * params.o + c + 1) * limbs],
            );
            if r != c {
                mvec_add(
                    &p3_full[(c * params.o + r) * limbs..(c * params.o + r + 1) * limbs],
                    dst,
                );
            }
            idx += 1;
        }
    }
    p3_full.zeroize();

    let mut cpk = Vec::with_capacity(params.cpk_bytes);
    cpk.extend_from_slice(&seed_pk);
    cpk.extend_from_slice(&pack_mvecs(&params, &p3_upper, params.p3_vecs()));
    debug_assert_eq!(cpk.len(), params.cpk_bytes);

    // Compute L = (P1 + P1^T) * O + P2 (diagonal of P1 + P1^T cancels in char 2).
    let mut l_mat = p2;
    let mut used = 0usize;
    for r in 0..params.v {
        for c in r..params.v {
            if r != c {
                let p1_vec = &p1[used * limbs..(used + 1) * limbs];
                for col in 0..params.o {
                    mvec_mul_add(
                        p1_vec,
                        o_mat[c * params.o + col],
                        &mut l_mat[(r * params.o + col) * limbs..(r * params.o + col + 1) * limbs],
                    );
                    mvec_mul_add(
                        p1_vec,
                        o_mat[r * params.o + col],
                        &mut l_mat[(c * params.o + col) * limbs..(c * params.o + col + 1) * limbs],
                    );
                }
            }
            used += 1;
        }
    }

    Ok(ExpandedSecretKey {
        params,
        cpk,
        csk: csk.to_vec(),
        p1,
        o_mat,
        l_mat,
    })
}

/// Expand a compact public key (`seed_pk || packed_P3`).
///
/// # Errors
///
/// Returns [`Error::InvalidLength`] if `cpk.len() != params.cpk_bytes`.
pub fn expand_pk(set: ParamSet, cpk: &[u8]) -> Result<ExpandedPublicKey> {
    let params = set.params();
    if cpk.len() != params.cpk_bytes {
        return Err(Error::InvalidLength {
            kind: "cpk",
            expected: params.cpk_bytes,
            got: cpk.len(),
        });
    }
    let (p1, p2) = expand_p1_p2(&params, &cpk[..params.pk_seed_bytes]);
    let p3 = unpack_mvecs(&params, &cpk[params.pk_seed_bytes..], params.p3_vecs());
    Ok(ExpandedPublicKey { params, p1, p2, p3 })
}

/// Compute the whipped sum of a `k x k` grid of `m`-vectors mod `f(z)` (matching
/// `compute_rhs` in `mayo.c` without subtracting `t`).
///
/// Linear over `GF(16)` in `grid`.
#[must_use]
pub fn whip_grid(params: &Params, grid: &[u64]) -> Vec<u8> {
    let m = params.m;
    let k = params.k;
    let limbs = params.m_vec_limbs;
    let pairs = k * (k + 1) / 2;
    let mut temp = vec![0u8; m];

    for l in (0..pairs).rev() {
        let row = usize::from(params.whip_pos[2 * l]);
        let col = usize::from(params.whip_pos[2 * l + 1]);

        // Multiply polynomial `temp(z)` by `z` and reduce mod `f(z)`.
        let top = temp[m - 1];
        for i in (1..m).rev() {
            temp[i] = temp[i - 1];
        }
        temp[0] = 0;
        if top != 0 {
            for (t, &ft) in params.f_tail.iter().enumerate() {
                if ft != 0 {
                    temp[t] ^= mul(ft, top);
                }
            }
        }

        let rc = &grid[(row * k + col) * limbs..(row * k + col + 1) * limbs];
        for (i, dst) in temp.iter_mut().enumerate() {
            *dst ^= mvec_get_nibble(rc, i);
        }
        if row != col {
            let cr = &grid[(col * k + row) * limbs..(col * k + row + 1) * limbs];
            for (i, dst) in temp.iter_mut().enumerate() {
                *dst ^= mvec_get_nibble(cr, i);
            }
        }
    }
    temp
}

/// Build the `m x (k * o)` whipped linear system matrix `A` from `k * o` `m`-vectors
/// `mtmp` (matching `compute_A` in `mayo.c`).
///
/// Linear over `GF(16)` in `mtmp`.
#[must_use]
pub fn compute_a_matrix(params: &Params, mtmp: &[u64]) -> Vec<u8> {
    let m = params.m;
    let k = params.k;
    let o = params.o;
    let ko = params.ko();
    let limbs = params.m_vec_limbs;
    let pairs = k * (k + 1) / 2;
    let mut ext = vec![0u8; (m + pairs) * ko];

    for l in 0..pairs {
        let row = usize::from(params.whip_pos[2 * l]);
        let col = usize::from(params.whip_pos[2 * l + 1]);
        let count = if row != col { 2 } else { 1 };
        for e in 0..count {
            let src_block = if e == 0 { col } else { row };
            let dst_block = if e == 0 { row } else { col };
            for c_idx in 0..o {
                let mvec =
                    &mtmp[(src_block * o + c_idx) * limbs..(src_block * o + c_idx + 1) * limbs];
                let dst_col = dst_block * o + c_idx;
                for deg in 0..m {
                    let val = mvec_get_nibble(mvec, deg);
                    if val != 0 {
                        ext[(deg + l) * ko + dst_col] ^= val;
                    }
                }
            }
        }
    }

    // Reduce degrees `m .. m + pairs` mod `f(z) = z^m + sum f_tail[t] z^t`.
    let mut out = vec![0u8; m * ko];
    out.copy_from_slice(&ext[..m * ko]);
    for deg in m..(m + pairs) {
        let shift = deg - m;
        let src_row = &ext[deg * ko..(deg + 1) * ko];
        for (t, &ft) in params.f_tail.iter().enumerate() {
            if ft == 0 {
                continue;
            }
            let dst_row = &mut out[(shift + t) * ko..(shift + t + 1) * ko];
            for (dst, &v) in dst_row.iter_mut().zip(src_row) {
                if v != 0 {
                    *dst ^= mul(ft, v);
                }
            }
        }
    }
    out
}

/// Verify a standard NIST Round 3 MAYO signature under a compact public key `cpk`.
///
/// # Errors
///
/// Returns [`Error::InvalidLength`] on wrong key/signature lengths or
/// [`Error::VerificationFailed`] if `P*(s) + L(s) != t`.
pub fn verify(set: ParamSet, cpk: &[u8], message: &[u8], sig: &[u8]) -> Result<()> {
    let epk = expand_pk(set, cpk)?;
    verify_expanded(&epk, message, sig)
}

/// Verify a standard NIST Round 3 MAYO signature under an expanded public key.
///
/// # Errors
///
/// Returns [`Error::InvalidLength`] or [`Error::VerificationFailed`].
pub fn verify_expanded(epk: &ExpandedPublicKey, message: &[u8], sig: &[u8]) -> Result<()> {
    let p = &epk.params;
    if sig.len() != p.sig_bytes {
        return Err(Error::InvalidLength {
            kind: "signature",
            expected: p.sig_bytes,
            got: sig.len(),
        });
    }

    let salt = &sig[p.sig_bytes - p.salt_bytes..];
    let (t, lambda) = derive_t_and_lambda(p, message, salt);
    let s = decode_nibbles(sig, p.k * p.n);
    let limbs = p.m_vec_limbs;

    // PS = P * S^T (`n x k` of `m`-vectors), then column 0 += `lambda`.
    let mut ps = vec![0u64; p.n * p.k * limbs];
    let mut p1_used = 0usize;
    for row in 0..p.v {
        for j in row..p.v {
            let p1_vec = &epk.p1[p1_used * limbs..(p1_used + 1) * limbs];
            for col in 0..p.k {
                let sv = s[col * p.n + j];
                mvec_mul_add(
                    p1_vec,
                    sv,
                    &mut ps[(row * p.k + col) * limbs..(row * p.k + col + 1) * limbs],
                );
            }
            p1_used += 1;
        }
        for j in 0..p.o {
            let p2_vec = &epk.p2[(row * p.o + j) * limbs..(row * p.o + j + 1) * limbs];
            for col in 0..p.k {
                let sv = s[col * p.n + p.v + j];
                mvec_mul_add(
                    p2_vec,
                    sv,
                    &mut ps[(row * p.k + col) * limbs..(row * p.k + col + 1) * limbs],
                );
            }
        }
    }
    let mut p3_used = 0usize;
    for row in p.v..p.n {
        for j in row..p.n {
            let p3_vec = &epk.p3[p3_used * limbs..(p3_used + 1) * limbs];
            for col in 0..p.k {
                let sv = s[col * p.n + j];
                mvec_mul_add(
                    p3_vec,
                    sv,
                    &mut ps[(row * p.k + col) * limbs..(row * p.k + col + 1) * limbs],
                );
            }
            p3_used += 1;
        }
    }

    for row in 0..p.n {
        mvec_add(
            &lambda[row * limbs..(row + 1) * limbs],
            &mut ps[(row * p.k) * limbs..(row * p.k + 1) * limbs],
        );
    }

    // SPS = S * PS (`k x k` of `m`-vectors).
    let mut sps = vec![0u64; p.k * p.k * limbs];
    for row in 0..p.k {
        for j in 0..p.n {
            let sv = s[row * p.n + j];
            if sv == 0 {
                continue;
            }
            for col in 0..p.k {
                let src = &ps[(j * p.k + col) * limbs..(j * p.k + col + 1) * limbs];
                let dst = &mut sps[(row * p.k + col) * limbs..(row * p.k + col + 1) * limbs];
                mvec_mul_add(src, sv, dst);
            }
        }
    }

    let whipped = whip_grid(p, &sps);
    if whipped == t {
        Ok(())
    } else {
        Err(Error::VerificationFailed)
    }
}
