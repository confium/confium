//! FIPS 204 sampling routines: ExpandA, SampleInBall, ExpandMask and a
//! uniform sampler for additive masks.
//!
//! All expandable-output hashing follows the `ml-dsa` 0.1 crate (the
//! same `shake` SHAKE128/SHAKE256 sponges), so expansion results are
//! bit-compatible with the reference implementation.

use shake::digest::ExtendableOutput as _;
use shake::digest::Update as _;
use shake::digest::XofReader as _;
use shake::{Shake128, Shake256};

use crate::poly::{N, Poly, Q, sub};

/// Incremental SHAKE-256 sponge with streaming squeeze, mirroring the
/// `ml-dsa` `H` helper: absorb while fresh, squeeze-on-demand, and the
/// stream continues across successive `squeeze` calls.
pub(crate) struct Xof256 {
    sponge: Option<Shake256>,
    reader: Option<shake::Shake256Reader>,
}

impl Xof256 {
    /// Start a fresh absorb phase.
    pub(crate) fn new() -> Self {
        Xof256 {
            sponge: Some(Shake256::default()),
            reader: None,
        }
    }

    /// Absorb one byte string.
    pub(crate) fn absorb(&mut self, data: &[u8]) {
        if let Some(s) = self.sponge.as_mut() {
            s.update(data);
        }
    }

    /// Squeeze bytes, transitioning to the squeeze phase on first call.
    pub(crate) fn squeeze(&mut self, out: &mut [u8]) {
        if let Some(sponge) = self.sponge.take() {
            let reader = sponge.finalize_xof();
            self.reader = Some(reader);
        }
        if let Some(r) = self.reader.as_mut() {
            r.read(out);
        }
    }
}

/// SHAKE-128 sponge with streaming squeeze (used by RejNTTPoly).
pub(crate) struct Xof128 {
    sponge: Shake128,
    reader: Option<shake::Shake128Reader>,
}

impl Xof128 {
    /// Start a fresh absorb phase.
    pub(crate) fn new() -> Self {
        Xof128 {
            sponge: Shake128::default(),
            reader: None,
        }
    }

    /// Absorb one byte string.
    pub(crate) fn absorb(&mut self, data: &[u8]) {
        self.sponge.update(data);
    }

    /// Squeeze bytes from the sponge; the stream continues across
    /// successive calls.
    pub(crate) fn squeeze(&mut self, out: &mut [u8]) {
        if let Some(r) = self.reader.as_mut() {
            r.read(out);
            return;
        }
        let mut reader = self.sponge.clone().finalize_xof();
        reader.read(out);
        self.reader = Some(reader);
    }
}

/// FIPS 204 Algorithm 14 CoeffFromThreeBytes.
fn coeff_from_three_bytes(b: [u8; 3]) -> Option<u32> {
    let b2 = if b[2] > 127 { b[2] - 128 } else { b[2] };
    let z = (u32::from(b2) << 16) + (u32::from(b[1]) << 8) + u32::from(b[0]);
    (z < Q).then_some(z)
}

/// FIPS 204 Algorithm 30 RejNTTPoly: rejection-sample one NTT-domain
/// polynomial from SHAKE128(rho ‖ col ‖ row).
fn rej_ntt_poly(rho: &[u8], row: u8, col: u8) -> Poly {
    let mut j = 0usize;
    let mut xof = Xof128::new();
    xof.absorb(rho);
    xof.absorb(&[col]);
    xof.absorb(&[row]);

    // Five SHAKE128 blocks (840 bytes) almost always yield 256 accepted
    // coefficients (rejection probability ~0.1%).
    let mut buf = [0u8; 840];
    xof.squeeze(&mut buf);

    let mut a = [0u32; N];
    for chunk in buf.as_chunks::<3>().0 {
        if let Some(x) = coeff_from_three_bytes([chunk[0], chunk[1], chunk[2]]) {
            a[j] = x;
            j += 1;
            if j == N {
                return a;
            }
        }
    }

    // Fallback: astronomically unlikely (~10^-44), required for
    // correctness.
    let mut tmp = [0u8; 3];
    while j < N {
        xof.squeeze(&mut tmp);
        if let Some(x) = coeff_from_three_bytes(tmp) {
            a[j] = x;
            j += 1;
        }
    }
    a
}

/// FIPS 204 Algorithm 32 ExpandA: the k×l matrix of NTT-domain
/// polynomials derived from rho. Row-major, `a_hat[r][s]`.
#[must_use]
pub fn expand_a(rho: &[u8], k: usize, l: usize) -> Vec<Vec<Poly>> {
    let mut a_hat = Vec::with_capacity(k);
    for r in 0..k {
        let mut row = Vec::with_capacity(l);
        for s in 0..l {
            let r8 = u8::try_from(r)
                .unwrap_or_else(|_| unreachable!("ML-DSA matrix dimensions never exceed 255"));
            let s8 = u8::try_from(s)
                .unwrap_or_else(|_| unreachable!("ML-DSA matrix dimensions never exceed 255"));
            row.push(rej_ntt_poly(rho, r8, s8));
        }
        a_hat.push(row);
    }
    a_hat
}

/// FIPS 204 Algorithm 29 SampleInBall: the challenge polynomial c with
/// exactly `tau` nonzero coefficients in {−1, 1}, derived from c̃.
#[must_use]
pub fn sample_in_ball(c_tilde: &[u8], tau: usize) -> Poly {
    let mut c = [0u32; N];
    let mut xof = Xof256::new();
    xof.absorb(c_tilde);

    let mut s = [0u8; 8];
    xof.squeeze(&mut s);

    let mut j = [0u8; 1];
    for i in (N - tau)..N {
        xof.squeeze(&mut j);
        while usize::from(j[0]) > i {
            xof.squeeze(&mut j);
        }
        let j = usize::from(j[0]);
        c[i] = c[j];
        let bit = (s[(i + tau - N) >> 3] >> ((i + tau - N) & 7)) & 1;
        c[j] = if bit == 1 { Q - 1 } else { 1 };
    }
    c
}

/// FIPS 204 Algorithm 34 ExpandMask: l masking polynomials with
/// coefficients in `[−(γ1−1), γ1]` (canonical encoding), derived from
/// seed with nonce base `kappa`.
#[must_use]
pub fn expand_mask(seed: &[u8], kappa: u16, l: usize, gamma1: u32, bits: usize) -> Vec<Poly> {
    (0..l)
        .map(|r| {
            let nonce = kappa.wrapping_add(u16::try_from(r).unwrap_or(0));
            let mut xof = Xof256::new();
            xof.absorb(seed);
            xof.absorb(&nonce.to_le_bytes());
            let byte_len = (N * bits) / 8;
            let mut buf = vec![0u8; byte_len];
            xof.squeeze(&mut buf);
            bitunpack_range(&buf, gamma1 - 1, gamma1, bits)
        })
        .collect()
}

/// Sample a uniform polynomial in Z_q from a seeded XOF (used for the
/// additive one-time pads that mask per-party contributions). Uses
/// rejection sampling over 32-bit words so the distribution is exactly
/// uniform over Z_q.
#[must_use]
pub fn sample_uniform(seed: &[u8], domain: u8, x: u16) -> Poly {
    let mut xof = Xof256::new();
    xof.absorb(&[domain]);
    xof.absorb(&x.to_le_bytes());
    xof.absorb(seed);

    // Accept words below the largest multiple of q; the rejection rate
    // is below 2^-11.
    let limit = u64::from(u32::MAX) - (u64::from(u32::MAX) % u64::from(Q));
    let mut p = [0u32; N];
    let mut buf = [0u8; 4];
    let mut i = 0usize;
    while i < N {
        xof.squeeze(&mut buf);
        let w = u32::from_le_bytes(buf);
        if u64::from(w) < limit {
            p[i] = w % Q;
            i += 1;
        }
    }
    p
}

/// Decode a bit-packed polynomial whose coefficients were encoded as
/// `(hi − w) mod q` with width `bits` (FIPS 204 Algorithm 17
/// BitUnPack). Returns the canonical field element `w`.
///
/// `lo`/`hi` are the signed decoding range `[−lo, hi]`; encoded values
/// must lie in `[0, lo + hi]`.
#[must_use]
pub fn bitunpack_range(bytes: &[u8], lo: u32, hi: u32, bits: usize) -> Poly {
    debug_assert!(bits < 32);
    let max_value = lo + hi;
    debug_assert!(max_value < (1u32 << bits));
    let mask = (1u32 << bits) - 1;
    let mut out = [0u32; N];
    let mut acc: u64 = 0;
    let mut acc_bits = 0usize;
    let mut byte_index = 0usize;
    for coeff in out.iter_mut() {
        while acc_bits < bits {
            acc |= u64::from(bytes[byte_index]) << acc_bits;
            byte_index += 1;
            acc_bits += 8;
        }
        let z = (acc & u64::from(mask)) as u32;
        acc >>= bits;
        acc_bits -= bits;
        debug_assert!(z <= max_value);
        // w = (hi − z) mod q.
        *coeff = sub(hi, z);
    }
    out
}

/// Multiply a polynomial by the challenge c given `c_hat` (the NTT of
/// c): returns `c · s` in R_q.
#[must_use]
pub fn mul_by_ntt_challenge(c_hat: &Poly, s: &Poly) -> Poly {
    crate::poly::ntt_inverse(&crate::poly::poly_pointwise(c_hat, &crate::poly::ntt(s)))
}

/// Number of bytes used to encode one polynomial with `bits` bits per
/// coefficient.
#[must_use]
pub fn encoded_poly_bytes(bits: usize) -> usize {
    (N * bits).div_ceil(8)
}

/// Sanity: bit lengths used by the protocol are derived, not copied.
#[cfg(test)]
mod bits_check {
    #[test]
    fn encoded_poly_sizes() {
        assert_eq!(super::encoded_poly_bytes(13), 416);
        assert_eq!(super::encoded_poly_bytes(3), 96);
        assert_eq!(super::encoded_poly_bytes(4), 128);
        assert_eq!(super::encoded_poly_bytes(20), 640);
        assert_eq!(super::encoded_poly_bytes(18), 576);
        assert_eq!(crate::poly::bit_len(43), 6);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poly::{bit_len, mul, ntt, ntt_inverse, poly_pointwise};

    #[test]
    fn expand_a_is_deterministic_and_in_range() {
        let rho = [7u8; 32];
        let a1 = expand_a(&rho, 6, 5);
        let a2 = expand_a(&rho, 6, 5);
        assert_eq!(a1, a2);
        assert_eq!(a1.len(), 6);
        for row in &a1 {
            assert_eq!(row.len(), 5);
            for p in row {
                assert!(p.iter().all(|&c| c < Q));
            }
        }
    }

    #[test]
    fn sample_in_ball_has_tau_nonzero_pm1() {
        let c_tilde = [0x5Au8; 48];
        let c = sample_in_ball(&c_tilde, 49);
        let weight = c.iter().filter(|&&x| x != 0).count();
        assert_eq!(weight, 49);
        assert!(c.iter().all(|&x| x == 0 || x == 1 || x == Q - 1));
    }

    #[test]
    fn expand_mask_respects_bounds() {
        let seed = [3u8; 64];
        let gamma1 = 1 << 19;
        let ys = expand_mask(&seed, 0, 5, gamma1, bit_len(2 * gamma1 - 1));
        assert_eq!(ys.len(), 5);
        for y in ys {
            assert_eq!(y.len(), N);
            for &coeff in &y {
                let centered = if coeff > Q >> 1 {
                    i64::from(coeff) - i64::from(Q)
                } else {
                    i64::from(coeff)
                };
                assert!(centered >= -i64::from(gamma1 - 1));
                assert!(centered <= i64::from(gamma1));
            }
        }
    }

    #[test]
    fn uniform_sampler_stays_in_field() {
        let p = sample_uniform(&[9u8; 32], 1, 0);
        assert!(p.iter().all(|&c| c < Q));
        let p2 = sample_uniform(&[9u8; 32], 1, 0);
        assert_eq!(p, p2);
        let p3 = sample_uniform(&[9u8; 32], 2, 0);
        assert_ne!(p, p3);
    }

    #[test]
    fn mul_by_challenge_matches_ntt_pipeline() {
        let c = sample_in_ball(&[1u8; 64], 39);
        let s = sample_uniform(&[4u8; 32], 5, 1);
        let fast = mul_by_ntt_challenge(&ntt(&c), &s);
        let slow = ntt_inverse(&poly_pointwise(&ntt(&c), &ntt(&s)));
        assert_eq!(fast, slow);
    }

    #[test]
    fn bitunpack_range_round_trip_eta2() {
        // eta = 2: coefficients w ∈ [−2, 2], z = (2 − w) mod q, 3 bits.
        let mut bytes = vec![0u8; encoded_poly_bytes(3)];
        let values = [0u32, 1, 2, Q - 1, Q - 2]; // w = 0,1,2,−1,−2
        for (i, &w) in values.iter().enumerate() {
            let z = sub(2, w); // (2 − w) mod q ∈ [0, 4]
            assert!(z <= 4);
            let bit_index = i * 3;
            let byte = bit_index / 8;
            let off = bit_index % 8;
            bytes[byte] |= u8::try_from(z).expect("3-bit value") << off;
            if off > 5 {
                bytes[byte + 1] |= u8::try_from(z >> (8 - off)).expect("shift fits");
            }
        }
        let decoded = bitunpack_range(&bytes, 2, 2, 3);
        for (i, &v) in values.iter().enumerate() {
            assert_eq!(decoded[i], v);
        }
    }

    #[test]
    fn bitunpack_range_round_trip_t0() {
        // t0: 13 bits, range [−4095, 4096], z = (4096 − w) mod q.
        // Pack with the shared bit writer over the full 256-coefficient
        // vector (the tail encodes w = 4096, i.e. z = 0).
        let mut values = vec![0u32, 4096, Q - 4095, Q - 1, 123];
        values.resize(N, 4096);
        let zs: Vec<u32> = values.iter().map(|&w| sub(4096, w)).collect();
        let bytes = crate::encode::pack_bits(13, &zs);
        let decoded = bitunpack_range(&bytes, 4095, 4096, 13);
        for (i, &v) in values.iter().enumerate() {
            assert_eq!(decoded[i], v);
        }
    }
    #[test]
    fn xof256_streams_like_single_squeeze() {
        let mut a = Xof256::new();
        a.absorb(b"stream");
        let mut first = [0u8; 32];
        a.squeeze(&mut first);
        let mut second = [0u8; 32];
        a.squeeze(&mut second);

        let mut b = Xof256::new();
        b.absorb(b"stream");
        let mut whole = [0u8; 64];
        b.squeeze(&mut whole);
        assert_eq!(first, whole[..32]);
        assert_eq!(second, whole[32..]);
    }

    #[test]
    fn xof128_streams_like_single_squeeze() {
        let mut a = Xof128::new();
        a.absorb(b"wide stream");
        let mut first = [0u8; 840];
        a.squeeze(&mut first);
        let mut tail = [0u8; 16];
        a.squeeze(&mut tail);

        let mut b = Xof128::new();
        b.absorb(b"wide stream");
        let mut whole = [0u8; 856];
        b.squeeze(&mut whole);
        assert_eq!(first, whole[..840]);
        assert_eq!(tail, whole[840..]);
    }

    #[test]
    fn mul_helper_used_for_scalars() {
        assert_eq!(mul(5, 7), 35);
        assert_eq!(mul(Q, 1), 0);
    }
}
