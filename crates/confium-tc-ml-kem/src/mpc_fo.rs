//! MPC-over-FO threshold ML-KEM building blocks (ePrint 2026/2220, #417).
//!
//! Provides the algebraic and oblivious-FO primitives required to move from
//! control-grade seed reconstruction toward computation-grade threshold
//! ML-KEM where neither the secret key `s` nor the implicit-rejection bit `b`
//! is ever revealed:
//!
//! 1. **Distributed K-PKE inner product** over the FIPS 203 ring
//!    `R_q = Z_3329[X] / (X^256 + 1)`: T-of-N Shamir sharing of `s` over
//!    `Z_3329` and zero-round local computation of additive shares of
//!    `w = v - s^T u` without reconstructing `s`.
//! 2. **Oblivious ciphertext equality** ([`oblivious_ct_equal`]): logarithmic-depth
//!    Beaver-triple AND tree over `GF(2)` computing secret-shared bit
//!    `[b] = [c' == c]` without revealing `b` or which bytes differed.
//! 3. **Oblivious FO implicit-rejection mux** ([`fo_oblivious_select`]): 1-round
//!    Beaver-triple selection `[K] = [K_perp] XOR ([b] AND ([K_real] XOR [K_perp]))`
//!    combining concurrently computed `[K_real]` and `[K_perp]` so opening `K`
//!    never leaks `b` or the unselected key.
//!
//! See `docs/MPC-FO-ALIGNMENT.md` for the full ePrint 2026/2220 alignment and
//! the remaining Boolean Keccak-f / A2B circuits.

use zeroize::Zeroize;

use crate::error::{Error, Result};
use crate::params::SHARED_SECRET_SIZE;

/// FIPS 203 ML-KEM modulus `q = 3329`.
pub const ML_KEM_Q: u16 = 3329;

/// FIPS 203 polynomial degree `n = 256`.
pub const ML_KEM_N: usize = 256;

/// One polynomial in `R_q = Z_3329[X] / (X^256 + 1)` stored canonically in `[0, q)`.
pub type KemPoly = [u16; ML_KEM_N];

/// Add two elements modulo `q = 3329` (branch-free).
#[inline]
#[must_use]
pub const fn q_add(a: u16, b: u16) -> u16 {
    let s = a + b;
    let ge = 1 - (((s as u32).wrapping_sub(ML_KEM_Q as u32)) >> 31) as u16;
    s - ge * ML_KEM_Q
}

/// Subtract `b` from `a` modulo `q = 3329` (branch-free).
#[inline]
#[must_use]
pub const fn q_sub(a: u16, b: u16) -> u16 {
    let borrow = (((a as u32).wrapping_sub(b as u32)) >> 31) as u16;
    a.wrapping_sub(b).wrapping_add(borrow * ML_KEM_Q)
}

/// Multiply two elements modulo `q = 3329`.
#[inline]
#[must_use]
pub const fn q_mul(a: u16, b: u16) -> u16 {
    ((a as u32 * b as u32) % (ML_KEM_Q as u32)) as u16
}

/// Multiplicative inverse modulo prime `q = 3329` via Fermat's little theorem.
#[must_use]
pub const fn q_inv(a: u16) -> u16 {
    let mut base = a % ML_KEM_Q;
    let mut exp = ML_KEM_Q - 2;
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

/// Multiply two polynomials in `Z_3329[X] / (X^256 + 1)`.
///
/// The coefficient loop is unconditional (a zero `a[i]` still sweeps the
/// whole row, each product is zero) and the modular helpers are
/// branch-free, so no branch depends on the secret coefficients.
#[must_use]
pub fn poly_mul(a: &KemPoly, b: &KemPoly) -> KemPoly {
    let mut out = [0u16; ML_KEM_N];
    for (i, &ai) in a.iter().enumerate() {
        for (j, &bj) in b.iter().enumerate() {
            let prod = q_mul(ai, bj);
            if i + j < ML_KEM_N {
                out[i + j] = q_add(out[i + j], prod);
            } else {
                out[i + j - ML_KEM_N] = q_sub(out[i + j - ML_KEM_N], prod);
            }
        }
    }
    out
}

/// Add two polynomials in `R_q`.
#[must_use]
pub fn poly_add(a: &KemPoly, b: &KemPoly) -> KemPoly {
    let mut out = [0u16; ML_KEM_N];
    for i in 0..ML_KEM_N {
        out[i] = q_add(a[i], b[i]);
    }
    out
}

/// Subtract `b` from `a` in `R_q`.
#[must_use]
pub fn poly_sub(a: &KemPoly, b: &KemPoly) -> KemPoly {
    let mut out = [0u16; ML_KEM_N];
    for i in 0..ML_KEM_N {
        out[i] = q_sub(a[i], b[i]);
    }
    out
}

/// Scale a polynomial by a scalar in `Z_3329`.
#[must_use]
pub fn poly_scale(a: &KemPoly, s: u16) -> KemPoly {
    let mut out = [0u16; ML_KEM_N];
    for i in 0..ML_KEM_N {
        out[i] = q_mul(a[i], s);
    }
    out
}

/// Lagrange coefficients at `x = 0` over `Z_3329` for distinct nonzero `xs`.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] if `xs` is empty, contains `0`, `>= q`, or duplicates.
pub fn lagrange_z3329(xs: &[u16]) -> Result<Vec<u16>> {
    if xs.is_empty() {
        return Err(Error::RosterConfig("empty participant set"));
    }
    for (i, &x) in xs.iter().enumerate() {
        if x == 0 || x >= ML_KEM_Q {
            return Err(Error::RosterConfig("party index out of 1..3329 range"));
        }
        if xs[i + 1..].contains(&x) {
            return Err(Error::RosterConfig("duplicate party index"));
        }
    }
    let mut out = Vec::with_capacity(xs.len());
    for (i, &xi) in xs.iter().enumerate() {
        let mut num = 1u16;
        let mut den = 1u16;
        for (j, &xj) in xs.iter().enumerate() {
            if i == j {
                continue;
            }
            num = q_mul(num, q_sub(0, xj));
            den = q_mul(den, q_sub(xi, xj));
        }
        out.push(q_mul(num, q_inv(den)));
    }
    Ok(out)
}

/// One party's T-of-N Shamir share of the ML-KEM K-PKE secret vector `s` over `R_3329`.
pub struct KpkeSecretShare {
    /// 1-based Shamir party index.
    pub party_index: u16,
    /// Threshold `T`.
    pub threshold: usize,
    /// Module rank `k` (`2`, `3`, or `4` for ML-KEM-512/768/1024).
    pub k: usize,
    /// Share polynomials `s_i` (`k` polynomials in `R_3329`).
    pub s_share: Vec<KemPoly>,
}

impl Drop for KpkeSecretShare {
    fn drop(&mut self) {
        for p in &mut self.s_share {
            p.zeroize();
        }
    }
}

/// Shamir-share a K-PKE secret vector `s` (`k` polynomials in `R_3329`) across
/// `1..=party_count` with threshold `threshold`.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] or [`Error::Randomness`].
pub fn share_kpke_secret(
    s: &[KemPoly],
    threshold: usize,
    party_count: usize,
) -> Result<Vec<KpkeSecretShare>> {
    if threshold == 0
        || party_count == 0
        || threshold > party_count
        || party_count >= ML_KEM_Q as usize
    {
        return Err(Error::RosterConfig(
            "threshold and party_count must satisfy 1 <= T <= N < 3329",
        ));
    }
    let degree = threshold - 1;
    let k = s.len();
    let mut shares: Vec<Vec<KemPoly>> = (0..party_count)
        .map(|_| vec![[0u16; ML_KEM_N]; k])
        .collect();

    let mut rbuf = [0u8; 2];
    let mut coeffs = vec![0u16; degree];
    for poly_idx in 0..k {
        for coeff_idx in 0..ML_KEM_N {
            for c in &mut coeffs {
                // Rejection sample uniformly from [0, 3329).
                loop {
                    getrandom::fill(&mut rbuf).map_err(|e| Error::Randomness(e.to_string()))?;
                    let v = u16::from_le_bytes(rbuf) & 0x0fff;
                    if v < ML_KEM_Q {
                        *c = v;
                        break;
                    }
                }
            }
            let secret_coeff = s[poly_idx][coeff_idx] % ML_KEM_Q;
            for (p, party_polys) in shares.iter_mut().enumerate() {
                let x = (p + 1) as u16;
                let mut acc = 0u16;
                for &c in coeffs.iter().rev() {
                    acc = q_add(q_mul(acc, x), c);
                }
                acc = q_add(q_mul(acc, x), secret_coeff);
                party_polys[poly_idx][coeff_idx] = acc;
            }
        }
    }
    coeffs.zeroize();
    rbuf.zeroize();

    Ok(shares
        .into_iter()
        .enumerate()
        .map(|(i, s_share)| KpkeSecretShare {
            party_index: (i + 1) as u16,
            threshold,
            k,
            s_share,
        })
        .collect())
}

/// Zero-round local K-PKE linear decryption step: party `share` computes its
/// additive share of `w = v - s^T u` in `R_3329` for active subset `participants`.
///
/// The sum of the returned shares across `participants` equals `v - s^T u`
/// without any party ever reconstructing `s`.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] or [`Error::MalformedShare`] on dimension mismatch.
pub fn kpke_partial_decrypt(
    share: &KpkeSecretShare,
    participants: &[u16],
    u: &[KemPoly],
    v: &KemPoly,
) -> Result<KemPoly> {
    if u.len() != share.k {
        return Err(Error::MalformedShare("ciphertext vector rank mismatch"));
    }
    if participants.len() != share.threshold {
        return Err(Error::RosterConfig(
            "participant count must equal threshold",
        ));
    }
    let pos = participants
        .iter()
        .position(|&x| x == share.party_index)
        .ok_or(Error::RosterConfig("party not in active participant set"))?;
    let lam = lagrange_z3329(participants)?[pos];

    let mut dot = [0u16; ML_KEM_N];
    for (s_poly, u_poly) in share.s_share.iter().zip(u) {
        let weighted = poly_scale(s_poly, lam);
        let prod = poly_mul(&weighted, u_poly);
        dot = poly_add(&dot, &prod);
    }
    if pos == 0 {
        Ok(poly_sub(v, &dot))
    } else {
        Ok(poly_sub(&[0u16; ML_KEM_N], &dot))
    }
}

/// Additive Boolean Beaver triple share `(a, b, c)` over `GF(2)` for one party
/// (`(XOR a_p) AND (XOR b_p) == XOR c_p`).
#[derive(Debug, Clone, Copy)]
pub struct BitBeaverShare {
    /// Share of `a`.
    pub a: bool,
    /// Share of `b`.
    pub b: bool,
    /// Share of `c = a & b`.
    pub c: bool,
}

/// Generate `count` fresh `n_parties`-way additive Boolean Beaver triples over `GF(2)`.
///
/// Returns `per_party[p][i]` for party `p` and triple `i`.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] or [`Error::Randomness`].
pub fn generate_bit_beaver_triples(
    n_parties: usize,
    count: usize,
) -> Result<Vec<Vec<BitBeaverShare>>> {
    if n_parties == 0 {
        return Err(Error::RosterConfig("party count must be positive"));
    }
    let mut per_party: Vec<Vec<BitBeaverShare>> =
        (0..n_parties).map(|_| Vec::with_capacity(count)).collect();
    // Draw random bits in bulk (3 * n_parties bits per triple).
    let bits_needed = count * 3 * n_parties;
    let mut rand_bytes = vec![0u8; bits_needed.div_ceil(8)];
    if !rand_bytes.is_empty() {
        getrandom::fill(&mut rand_bytes).map_err(|e| Error::Randomness(e.to_string()))?;
    }
    let mut bit_cursor = 0usize;
    let mut next_bit = || -> bool {
        let b = (rand_bytes[bit_cursor / 8] >> (bit_cursor % 8)) & 1 == 1;
        bit_cursor += 1;
        b
    };

    for _ in 0..count {
        let mut a_sum = false;
        let mut b_sum = false;
        let mut c_sum = false;
        let mut a_shares = Vec::with_capacity(n_parties);
        let mut b_shares = Vec::with_capacity(n_parties);
        let mut c_shares = Vec::with_capacity(n_parties);
        for p in 0..n_parties {
            let a = next_bit();
            let b = next_bit();
            a_sum ^= a;
            b_sum ^= b;
            a_shares.push(a);
            b_shares.push(b);
            if p + 1 < n_parties {
                let c = next_bit();
                c_sum ^= c;
                c_shares.push(c);
            }
        }
        c_shares.push((a_sum & b_sum) ^ c_sum);
        for p in 0..n_parties {
            per_party[p].push(BitBeaverShare {
                a: a_shares[p],
                b: b_shares[p],
                c: c_shares[p],
            });
        }
    }
    rand_bytes.zeroize();
    Ok(per_party)
}

/// Evaluate one batch of parallel Boolean Beaver AND gates across `n_parties`:
/// returns per-party additive shares of `x[i] & y[i]` without revealing `x` or `y`.
fn beaver_and_batch(
    x_shares: &[Vec<bool>],
    y_shares: &[Vec<bool>],
    triples: &mut [Vec<BitBeaverShare>],
) -> Result<Vec<Vec<bool>>> {
    let n = x_shares.len();
    let width = x_shares.first().map_or(0, Vec::len);
    let mut d_open = vec![false; width];
    let mut e_open = vec![false; width];
    let mut used: Vec<Vec<BitBeaverShare>> = Vec::with_capacity(n);

    for p in 0..n {
        if triples[p].len() < width {
            return Err(Error::MalformedShare("insufficient Beaver triples"));
        }
        let slice: Vec<BitBeaverShare> = triples[p].drain(..width).collect();
        for i in 0..width {
            d_open[i] ^= x_shares[p][i] ^ slice[i].a;
            e_open[i] ^= y_shares[p][i] ^ slice[i].b;
        }
        used.push(slice);
    }

    let mut out = vec![vec![false; width]; n];
    for p in 0..n {
        for i in 0..width {
            let mut z = (d_open[i] & used[p][i].b) ^ (used[p][i].a & e_open[i]) ^ used[p][i].c;
            if p == 0 {
                z ^= d_open[i] & e_open[i];
            }
            out[p][i] = z;
        }
    }
    Ok(out)
}

/// Number of Boolean Beaver triples required by [`oblivious_ct_equal`] for a
/// ciphertext of `ct_len` bytes (`8 * ct_len - 1` AND gates in a balanced binary tree).
#[must_use]
pub const fn triples_for_ct_equal(ct_len: usize) -> usize {
    if ct_len == 0 { 0 } else { ct_len * 8 - 1 }
}

/// Logarithmic-depth Beaver-triple oblivious equality check `[b] = [c' == c]`
/// over `GF(2)`.
///
/// `reencrypted_ct_shares[p]` is party `p`'s XOR-additive share of the
/// re-encrypted ciphertext `c'` (same length as public `received_ct`). Returns
/// per-party XOR-additive shares of the single bit `b` (`XOR b_p == 1` iff
/// `c' == received_ct`), **without ever revealing `b` or any bit of `c' ^ c`**.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] or [`Error::MalformedShare`] on empty party
/// list, length mismatch, or insufficient triples.
pub fn oblivious_ct_equal(
    reencrypted_ct_shares: &[Vec<u8>],
    received_ct: &[u8],
    triples: &mut [Vec<BitBeaverShare>],
) -> Result<Vec<bool>> {
    let n = reencrypted_ct_shares.len();
    if n == 0 || triples.len() != n {
        return Err(Error::RosterConfig("mismatched party count"));
    }
    if reencrypted_ct_shares
        .iter()
        .any(|s| s.len() != received_ct.len())
    {
        return Err(Error::MalformedShare("ciphertext share length mismatch"));
    }
    let nbits = received_ct.len() * 8;
    if nbits == 0 {
        let mut ones = vec![false; n];
        ones[0] = true;
        return Ok(ones);
    }

    // Party 0 flips bit by `received_ct ^ 0xff` so bit `j` is additive share of `!(c'[j] ^ c[j])`.
    let mut layer: Vec<Vec<bool>> = vec![Vec::with_capacity(nbits); n];
    for p in 0..n {
        for (byte_idx, &share_byte) in reencrypted_ct_shares[p].iter().enumerate() {
            let eff = if p == 0 {
                share_byte ^ received_ct[byte_idx] ^ 0xff
            } else {
                share_byte
            };
            for bit in 0..8 {
                layer[p].push((eff >> bit) & 1 == 1);
            }
        }
    }

    // Balanced binary AND tree (`ceil(log2(nbits))` rounds, `nbits - 1` triples).
    while layer[0].len() > 1 {
        let cur_len = layer[0].len();
        let pairs = cur_len / 2;
        let has_odd = cur_len % 2 == 1;

        let lhs: Vec<Vec<bool>> = layer.iter().map(|v| v[..pairs].to_vec()).collect();
        let rhs: Vec<Vec<bool>> = layer.iter().map(|v| v[pairs..2 * pairs].to_vec()).collect();
        let mut next = beaver_and_batch(&lhs, &rhs, triples)?;
        if has_odd {
            for p in 0..n {
                next[p].push(layer[p][cur_len - 1]);
            }
        }
        layer = next;
    }

    Ok(layer.into_iter().map(|v| v[0]).collect())
}

/// 1-round Beaver-triple oblivious FO implicit-rejection select (ePrint 2026/2220):
/// computes `[K] = [K_perp] XOR ([b] AND ([K_real] XOR [K_perp]))` over 256 bits
/// in parallel and returns each party's 32-byte share of the selected key `K`.
///
/// Opening `XOR_p K_shares[p]` reveals ONLY the selected key (`K_real` if `b == 1`,
/// `K_perp` if `b == 0`); neither `b` nor the unselected candidate is revealed.
/// Consumes `256` Boolean Beaver triples per party.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] or [`Error::MalformedShare`] on dimension mismatch
/// or insufficient triples.
pub fn fo_oblivious_select(
    b_shares: &[bool],
    k_real_shares: &[[u8; SHARED_SECRET_SIZE]],
    k_perp_shares: &[[u8; SHARED_SECRET_SIZE]],
    triples: &mut [Vec<BitBeaverShare>],
) -> Result<Vec<[u8; SHARED_SECRET_SIZE]>> {
    let n = b_shares.len();
    if n == 0 || k_real_shares.len() != n || k_perp_shares.len() != n || triples.len() != n {
        return Err(Error::RosterConfig("mismatched party count"));
    }
    let width = SHARED_SECRET_SIZE * 8;
    let b_vec: Vec<Vec<bool>> = b_shares.iter().map(|&b| vec![b; width]).collect();
    let mut diff_bits: Vec<Vec<bool>> = vec![Vec::with_capacity(width); n];
    for p in 0..n {
        for byte_idx in 0..SHARED_SECRET_SIZE {
            let d = k_real_shares[p][byte_idx] ^ k_perp_shares[p][byte_idx];
            for bit in 0..8 {
                diff_bits[p].push((d >> bit) & 1 == 1);
            }
        }
    }

    let masked = beaver_and_batch(&b_vec, &diff_bits, triples)?;
    let mut out = vec![[0u8; SHARED_SECRET_SIZE]; n];
    for p in 0..n {
        for byte_idx in 0..SHARED_SECRET_SIZE {
            let mut m_byte = 0u8;
            for bit in 0..8 {
                m_byte |= u8::from(masked[p][byte_idx * 8 + bit]) << bit;
            }
            out[p][byte_idx] = k_perp_shares[p][byte_idx] ^ m_byte;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xor_share_bytes(secret: &[u8], n: usize) -> Vec<Vec<u8>> {
        let mut shares = vec![vec![0u8; secret.len()]; n];
        let mut acc = vec![0u8; secret.len()];
        for s in shares.iter_mut().take(n - 1) {
            getrandom::fill(s).expect("rng");
            for (a, &b) in acc.iter_mut().zip(s.iter()) {
                *a ^= b;
            }
        }
        for i in 0..secret.len() {
            shares[n - 1][i] = secret[i] ^ acc[i];
        }
        shares
    }

    fn xor_reconstruct_32(shares: &[[u8; 32]]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for s in shares {
            for (d, &b) in out.iter_mut().zip(s) {
                *d ^= b;
            }
        }
        out
    }

    #[test]
    fn q_add_q_sub_are_wrapping_mod_q() {
        let q = u32::from(ML_KEM_Q);
        let samples = [0u16, 1, 2, 1664, 3328];
        for &a in &samples {
            for &b in &samples {
                let expected_add = ((u32::from(a) + u32::from(b)) % q) as u16;
                assert_eq!(q_add(a, b), expected_add, "q_add({a}, {b})");
                let expected_sub = ((u32::from(a) + q - u32::from(b)) % q) as u16;
                assert_eq!(q_sub(a, b), expected_sub, "q_sub({a}, {b})");
            }
        }
        for a in 0..40u16 {
            for b in (0..ML_KEM_Q).step_by(37) {
                let expected_add = ((u32::from(a) + u32::from(b)) % q) as u16;
                assert_eq!(q_add(a, b), expected_add);
                let expected_sub = ((u32::from(a) + q - u32::from(b)) % q) as u16;
                assert_eq!(q_sub(a, b), expected_sub);
            }
        }
    }

    #[test]
    fn kpke_partial_decrypt_matches_direct_inner_product() {
        let k = 3; // ML-KEM-768 rank
        let mut s = vec![[0u16; ML_KEM_N]; k];
        let mut u = vec![[0u16; ML_KEM_N]; k];
        let mut v = [0u16; ML_KEM_N];
        for i in 0..k {
            for j in 0..ML_KEM_N {
                s[i][j] = ((i * 257 + j * 13 + 7) % (ML_KEM_Q as usize)) as u16;
                u[i][j] = ((i * 521 + j * 29 + 3) % (ML_KEM_Q as usize)) as u16;
            }
        }
        for (j, slot) in v.iter_mut().enumerate() {
            *slot = ((j * 41 + 19) % (ML_KEM_Q as usize)) as u16;
        }

        // Direct reference `w = v - s^T u`.
        let mut dot = [0u16; ML_KEM_N];
        for (sp, up) in s.iter().zip(&u) {
            dot = poly_add(&dot, &poly_mul(sp, up));
        }
        let expected = poly_sub(&v, &dot);

        // Threshold 3-of-5, non-prefix subset [1, 3, 5].
        let shares = share_kpke_secret(&s, 3, 5).expect("share");
        let subset_indices = [0usize, 2, 4];
        let participants: Vec<u16> = subset_indices
            .iter()
            .map(|&i| shares[i].party_index)
            .collect();

        let mut sum = [0u16; ML_KEM_N];
        for &idx in &subset_indices {
            let partial = kpke_partial_decrypt(&shares[idx], &participants, &u, &v).expect("part");
            sum = poly_add(&sum, &partial);
        }
        assert_eq!(sum, expected);
    }

    #[test]
    fn oblivious_fo_selects_real_on_match_and_perp_on_single_bit_flip() {
        let n = 3usize;
        let ct_len = 1088usize; // ML-KEM-768 ciphertext size
        let mut ct = vec![0u8; ct_len];
        getrandom::fill(&mut ct).expect("ct rng");

        let k_real = [0xAAu8; 32];
        let k_perp = [0x55u8; 32];
        let k_real_sh: Vec<[u8; 32]> = xor_share_bytes(&k_real, n)
            .into_iter()
            .map(|v| v.try_into().expect("32B"))
            .collect();
        let k_perp_sh: Vec<[u8; 32]> = xor_share_bytes(&k_perp, n)
            .into_iter()
            .map(|v| v.try_into().expect("32B"))
            .collect();

        // Case 1: re-encrypted ciphertext matches received ciphertext -> K_real.
        let ct_eq_shares = xor_share_bytes(&ct, n);
        let need = triples_for_ct_equal(ct_len) + 256;
        let mut triples = generate_bit_beaver_triples(n, need).expect("triples");
        let b_shares = oblivious_ct_equal(&ct_eq_shares, &ct, &mut triples).expect("eq");
        assert!(b_shares.iter().fold(false, |acc, &b| acc ^ b));
        let k_shares =
            fo_oblivious_select(&b_shares, &k_real_sh, &k_perp_sh, &mut triples).expect("mux");
        assert_eq!(xor_reconstruct_32(&k_shares), k_real);

        // Case 2: single bit differs at the very last byte -> K_perp (implicit rejection).
        let mut ct_bad = ct.clone();
        ct_bad[ct_len - 1] ^= 0x80;
        let ct_ne_shares = xor_share_bytes(&ct_bad, n);
        let mut triples2 = generate_bit_beaver_triples(n, need).expect("triples");
        let b_shares2 = oblivious_ct_equal(&ct_ne_shares, &ct, &mut triples2).expect("ne");
        assert!(!b_shares2.iter().fold(false, |acc, &b| acc ^ b));
        let k_shares2 =
            fo_oblivious_select(&b_shares2, &k_real_sh, &k_perp_sh, &mut triples2).expect("mux");
        assert_eq!(xor_reconstruct_32(&k_shares2), k_perp);
    }
}
