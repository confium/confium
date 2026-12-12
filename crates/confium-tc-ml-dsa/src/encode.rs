//! FIPS 204 encodings used across the threshold protocol.
//!
//! Everything here operates on polynomials stored as canonical field
//! elements `[0, q)`; the packed forms match the `ml-dsa` crate's
//! `Encode`/`BitPack` output bit-for-bit (the integration tests verify
//! this against the unmodified verifier).

use crate::error::{Error, Result};
use crate::params::Params;
use crate::poly::{N, Poly, Q, sub};

/// Pack a slice of unsigned integers with a fixed bit width,
/// little-endian bit order (FIPS 204 `Encode`, Algorithm 17 layout).
#[must_use]
pub fn pack_bits(width: usize, values: &[u32]) -> Vec<u8> {
    debug_assert!(width > 0 && width < 64);
    let mut out = vec![0u8; (values.len() * width).div_ceil(8)];
    let mut acc: u64 = 0;
    let mut acc_bits = 0usize;
    let mut out_index = 0usize;
    for &v in values {
        debug_assert!(width >= 64 || v < (1u64 << width) as u32);
        acc |= u64::from(v) << acc_bits;
        acc_bits += width;
        while acc_bits >= 8 {
            out[out_index] = (acc & 0xFF) as u8;
            out_index += 1;
            acc >>= 8;
            acc_bits -= 8;
        }
    }
    if acc_bits > 0 {
        out[out_index] = (acc & 0xFF) as u8;
    }
    out
}

/// Unpack a fixed-width little-endian bit stream into `count` values,
/// validating each against `max_value`.
///
/// # Errors
///
/// Returns [`Error::MalformedShare`] if the buffer is too short or a
/// decoded value exceeds `max_value`.
pub fn unpack_bits(bytes: &[u8], width: usize, count: usize, max_value: u32) -> Result<Vec<u32>> {
    let need = (count * width).div_ceil(8);
    if bytes.len() < need {
        return Err(Error::MalformedShare("bit-packed buffer truncated"));
    }
    let mask = (1u64 << width) - 1;
    let mut out = Vec::with_capacity(count);
    let mut acc: u64 = 0;
    let mut acc_bits = 0usize;
    let mut byte_index = 0usize;
    for _ in 0..count {
        while acc_bits < width {
            acc |= u64::from(bytes[byte_index]) << acc_bits;
            byte_index += 1;
            acc_bits += 8;
        }
        let v = (acc & mask) as u32;
        acc >>= width;
        acc_bits -= width;
        if v > max_value {
            return Err(Error::MalformedShare("bit-packed value out of range"));
        }
        out.push(v);
    }
    Ok(out)
}

/// FIPS 204 `w1Encode`: k polynomials of values in `[0, (q−1)/(2γ2) − 1]`.
#[must_use]
pub fn encode_w1(params: &Params, w1: &[Poly]) -> Vec<u8> {
    let flat: Vec<u32> = w1.iter().flat_map(|p| p.iter().copied()).collect();
    debug_assert!(flat.iter().all(|&v| v < (Q - 1) / params.two_gamma2));
    pack_bits(params.w1_bits, &flat)
}

/// FIPS 204 `t1Encode`: k polynomials of 10-bit values.
#[must_use]
pub fn encode_t1(params: &Params, t1: &[Poly]) -> Vec<u8> {
    let flat: Vec<u32> = t1.iter().flat_map(|p| p.iter().copied()).collect();
    pack_bits(params.t1_bits, &flat)
}

/// Inverse of [`encode_t1`]: decode `k` polynomials of `t1_bits`-wide
/// unsigned coefficients from the tail of a FIPS 204 public key.
///
/// # Errors
///
/// Returns [`Error::MalformedShare`] on truncated or out-of-range input.
pub fn decode_t1(params: &Params, bytes: &[u8]) -> Result<Vec<Poly>> {
    let max_value = (1u32 << params.t1_bits) - 1;
    let values = unpack_bits(bytes, params.t1_bits, params.k * N, max_value)?;
    let mut out = Vec::with_capacity(params.k);
    for chunk in values.chunks(N) {
        let mut p = [0u32; N];
        p.copy_from_slice(chunk);
        out.push(p);
    }
    Ok(out)
}

/// FIPS 204 `BitPack` with the range `[−lo, hi]`: each canonical
/// coefficient is mapped to `(hi − w) mod q` and packed at
/// `bitlen(lo + hi)` bits.
#[must_use]
pub fn encode_range(lo: u32, hi: u32, polys: &[Poly]) -> Vec<u8> {
    let bits = crate::poly::bit_len(lo + hi);
    let mut flat = Vec::with_capacity(polys.len() * N);
    for p in polys {
        for &w in p.iter() {
            flat.push(sub(hi, w));
        }
    }
    pack_bits(bits, &flat)
}

/// FIPS 204 `BitUnPack` inverse of [`encode_range`].
///
/// # Errors
///
/// Returns [`Error::MalformedShare`] on truncated or out-of-range data.
pub fn decode_range(lo: u32, hi: u32, polys: usize, bytes: &[u8]) -> Result<Vec<Poly>> {
    let bits = crate::poly::bit_len(lo + hi);
    let values = unpack_bits(bytes, bits, polys * N, lo + hi)?;
    let mut out = Vec::with_capacity(polys);
    for chunk in values.chunks(N) {
        let mut p = [0u32; N];
        for (dst, &z) in p.iter_mut().zip(chunk) {
            *dst = sub(hi, z);
        }
        out.push(p);
    }
    Ok(out)
}

/// FIPS 204 `zEncode` on a polynomial vector with coefficients already
/// validated against the z norm bound.
#[must_use]
pub fn encode_z(params: &Params, z: &[Poly]) -> Vec<u8> {
    encode_range(params.gamma1 - 1, params.gamma1, z)
}

/// FIPS 204 `t0Encode` (range `[−2^(d−1)−1, 2^(d−1)]`, 13 bits).
#[must_use]
pub fn encode_t0(params: &Params, t0: &[Poly]) -> Vec<u8> {
    let lo = (1u32 << (params.t0_bits - 1)) - 1;
    encode_range(lo, 1 << (params.t0_bits - 1), t0)
}

/// FIPS 204 `skEncode`-style packing of s1/s2 (range `[−η, η]`).
#[must_use]
pub fn encode_eta(params: &Params, polys: &[Poly]) -> Vec<u8> {
    encode_range(params.eta, params.eta, polys)
}

/// Inverse of [`encode_eta`].
///
/// # Errors
///
/// Returns [`Error::MalformedShare`] on truncated or out-of-range data.
pub fn decode_eta(params: &Params, polys: usize, bytes: &[u8]) -> Result<Vec<Poly>> {
    decode_range(params.eta, params.eta, polys, bytes)
}

/// Inverse of [`encode_t0`].
///
/// # Errors
///
/// Returns [`Error::MalformedShare`] on truncated or out-of-range data.
pub fn decode_t0(params: &Params, polys: usize, bytes: &[u8]) -> Result<Vec<Poly>> {
    let lo = (1u32 << (params.t0_bits - 1)) - 1;
    decode_range(lo, 1 << (params.t0_bits - 1), polys, bytes)
}

/// FIPS 204 `hintEncode`: ω bytes of indices followed by k cut points.
#[must_use]
pub fn encode_hint(params: &Params, h: &[Vec<bool>]) -> Vec<u8> {
    let k = h.len();
    let mut out = vec![0u8; params.omega + k];
    let mut index = 0usize;
    for (i, poly) in h.iter().enumerate() {
        for (j, &bit) in poly.iter().enumerate() {
            if bit {
                out[index] = u8::try_from(j).expect("coefficient index fits a byte");
                index += 1;
            }
        }
        out[params.omega + i] = u8::try_from(index).expect("hint index fits a byte");
    }
    debug_assert!(index <= params.omega);
    out
}

/// Assemble the standard FIPS 204 signature `c̃ ‖ zEncode(z) ‖ hEncode(h)`.
#[must_use]
pub fn encode_signature(params: &Params, c_tilde: &[u8], z: &[Poly], h: &[Vec<bool>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(params.signature_bytes);
    out.extend_from_slice(c_tilde);
    out.extend(encode_z(params, z));
    out.extend(encode_hint(params, h));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{MlDsa44, MlDsa65, MlDsa87};

    fn sample_poly(seed: u8, lo: i64, hi: i64) -> Poly {
        let mut p = [0u32; N];
        let span = (hi - lo + 1) as u32;
        for (i, c) in p.iter_mut().enumerate() {
            let mut v = (u32::from(seed)
                .wrapping_mul(2654435761)
                .wrapping_add(i as u32 * 97))
                % span;
            v = v.wrapping_add(1) % span;
            let signed = lo + i64::from(v);
            *c = if signed < 0 {
                Q - u32::try_from(-signed).expect("small")
            } else {
                u32::try_from(signed).expect("small")
            };
        }
        p
    }

    #[test]
    fn pack_bits_round_trip() {
        let values: Vec<u32> = (0..700u32).map(|i| i % 1024).collect();
        let bytes = pack_bits(10, &values);
        assert_eq!(bytes.len(), (700usize * 10).div_ceil(8));
        let decoded = unpack_bits(&bytes, 10, 700, 1023).expect("decode");
        assert_eq!(decoded, values);
    }

    #[test]
    fn unpack_rejects_truncated_and_oversized() {
        let bytes = pack_bits(10, &[1023, 7]);
        assert!(unpack_bits(&bytes, 10, 3, 1023).is_err());
        assert!(unpack_bits(&bytes[..1], 10, 2, 1023).is_err());
        // A 10-bit field cannot hold 1024; oversize rejection is
        // exercised against the value bound instead.
        let bytes = pack_bits(10, &[1023, 7]);
        assert!(unpack_bits(&bytes, 10, 2, 511).is_err());
    }

    #[test]
    fn range_encode_round_trips_for_all_sets() {
        for p in [
            Params::of::<MlDsa44>(),
            Params::of::<MlDsa65>(),
            Params::of::<MlDsa87>(),
        ] {
            let polys: Vec<Poly> = (0..p.l)
                .map(|i| sample_poly(i as u8 + 1, -i64::from(p.eta), i64::from(p.eta)))
                .collect();
            let bytes = encode_eta(&p, &polys);
            assert_eq!(bytes.len(), p.expanded_s1_bytes());
            let decoded = decode_eta(&p, p.l, &bytes).expect("decode");
            assert_eq!(decoded, polys);
        }
    }

    #[test]
    fn t0_encode_round_trips_for_all_sets() {
        for p in [
            Params::of::<MlDsa44>(),
            Params::of::<MlDsa65>(),
            Params::of::<MlDsa87>(),
        ] {
            let polys: Vec<Poly> = (0..p.k)
                .map(|i| sample_poly(i as u8 + 9, -4095, 4096))
                .collect();
            let bytes = encode_t0(&p, &polys);
            assert_eq!(bytes.len(), p.expanded_t0_bytes());
            let decoded = decode_t0(&p, p.k, &bytes).expect("decode");
            assert_eq!(decoded, polys);
        }
    }

    #[test]
    fn hint_encode_layout() {
        let p = Params::of::<MlDsa65>();
        let mut h = vec![vec![false; N]; p.k];
        h[0][5] = true;
        h[0][7] = true;
        h[1][0] = true;
        let bytes = encode_hint(&p, &h);
        assert_eq!(bytes.len(), p.omega + p.k);
        assert_eq!(bytes[0], 5);
        assert_eq!(bytes[1], 7);
        assert_eq!(bytes[2], 0);
        assert_eq!(bytes[p.omega], 2); // cut after poly 0
        assert_eq!(bytes[p.omega + 1], 3); // cut after poly 1
    }

    #[test]
    fn w1_layout_matches_expected_size() {
        for p in [
            Params::of::<MlDsa44>(),
            Params::of::<MlDsa65>(),
            Params::of::<MlDsa87>(),
        ] {
            let w1 = vec![[0u32; N]; p.k];
            let bytes = encode_w1(&p, &w1);
            assert_eq!(bytes.len(), p.k * 32 * p.w1_bits);
        }
    }
}
