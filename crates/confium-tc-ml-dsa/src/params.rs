//! Runtime mirror of the FIPS 204 parameter sets, derived from the
//! `ml-dsa` crate's `MlDsaParams` types.
//!
//! Every value here is computed from the associated types and constants
//! of `ml_dsa::MlDsa44/65/87` — no parameter table is copied. In
//! particular:
//!
//! - `eta` is derived as `BETA / TAU` (both exposed by the parameter
//!   trait; FIPS 204 defines β = τ·η),
//! - bit widths are derived from q and from γ1/γ2 (`bitlen`),
//! - encoded sizes are derived from the widths and dimensions.
//!
//! ML-DSA-87 uses η = 2 (issue #364's "eta = 3" is incorrect); the
//! derivation makes that explicit and the tests pin it.

use ml_dsa::MlDsaParams;
use typenum::Unsigned;

use crate::poly::{D, N, Q, bit_len};

/// Derived FIPS 204 parameters and encoded-object sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    /// Matrix rows (k).
    pub k: usize,
    /// Matrix columns (l).
    pub l: usize,
    /// Secret/error coefficient bound η ∈ {2, 4}.
    pub eta: u32,
    /// Challenge weight τ.
    pub tau: usize,
    /// β = τ·η.
    pub beta: u32,
    /// Masking bound γ1 ∈ {2^17, 2^19}.
    pub gamma1: u32,
    /// Rounding range γ2 ∈ {(q−1)/88, (q−1)/32}.
    pub gamma2: u32,
    /// 2·γ2.
    pub two_gamma2: u32,
    /// Maximum hint weight ω.
    pub omega: usize,
    /// Challenge seed length in bytes (λ/4).
    pub c_tilde_bytes: usize,
    /// γ1 − β (the rejection bound on z).
    pub gamma1_minus_beta: u32,
    /// γ2 − β (the rejection bound on r0).
    pub gamma2_minus_beta: u32,
    /// Bits per coefficient in w1Encode: bitlen((q−1)/(2γ2) − 1).
    pub w1_bits: usize,
    /// Bits per coefficient in zEncode: bitlen(2γ1 − 1).
    pub z_bits: usize,
    /// Bits per coefficient in the s1/s2 packing: bitlen(2η).
    pub eta_bits: usize,
    /// Bits per coefficient in the t0 packing (d = 13).
    pub t0_bits: usize,
    /// Bits per coefficient in t1Encode: bitlen(q) − d.
    pub t1_bits: usize,
    /// Bits per coefficient in share blobs: Shamir shares are uniform
    /// field elements, so they are packed at bitlen(q−1).
    pub share_bits: usize,
    /// Encoded public key length: 32 + k·32·t1_bits bytes.
    pub public_key_bytes: usize,
    /// Encoded signature length: c̃ + z + hint bytes.
    pub signature_bytes: usize,
    /// Expanded signing key length: rho ‖ K ‖ tr ‖ s1 ‖ s2 ‖ t0.
    pub expanded_key_bytes: usize,
    /// Stable parameter tag (44, 65, or 87).
    pub tag: u8,
}

impl Params {
    /// Derive the runtime parameter view for a `ml-dsa` parameter type.
    #[must_use]
    pub fn of<P: MlDsaParams>() -> Self {
        let k = P::K::USIZE;
        let l = P::L::USIZE;
        let tau = P::TAU;
        let beta = P::BETA;
        let gamma1 = P::Gamma1::U32;
        let two_gamma2 = P::TwoGamma2::U32;
        let gamma2 = two_gamma2 / 2;
        let omega = P::Omega::USIZE;
        let c_tilde_bytes = P::Lambda::USIZE;

        assert!(tau > 0, "ML-DSA challenge weight must be positive");
        assert!(
            beta % (tau as u32) == 0,
            "FIPS 204 defines beta = tau * eta"
        );
        let eta = beta / (tau as u32);
        assert!(eta == 2 || eta == 4, "FIPS 204 eta is 2 or 4");

        let t0_bits = D;
        let w1_bits = bit_len((Q - 1) / two_gamma2 - 1);
        let z_bits = bit_len(2 * gamma1 - 1);
        let eta_bits = bit_len(2 * eta);
        let t1_bits = bit_len(Q) - D;
        let share_bits = bit_len(Q - 1);

        let public_key_bytes = 32 + k * 32 * t1_bits;
        let signature_bytes = c_tilde_bytes + l * 32 * z_bits + omega + k;
        let expanded_key_bytes =
            32 + 32 + 64 + l * 32 * eta_bits + k * 32 * eta_bits + k * 32 * t0_bits;

        Params {
            k,
            l,
            eta,
            tau,
            beta,
            gamma1,
            gamma2,
            two_gamma2,
            omega,
            c_tilde_bytes,
            gamma1_minus_beta: P::GAMMA1_MINUS_BETA,
            gamma2_minus_beta: P::GAMMA2_MINUS_BETA,
            w1_bits,
            z_bits,
            eta_bits,
            t0_bits,
            t1_bits,
            share_bits,
            public_key_bytes,
            signature_bytes,
            expanded_key_bytes,
            tag: u8::try_from(k * 10 + l).expect("parameter tag fits a byte"),
        }
    }

    /// Human-readable FIPS 204 name for this parameter set.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self.tag {
            44 => "ML-DSA-44",
            65 => "ML-DSA-65",
            87 => "ML-DSA-87",
            _ => "ML-DSA",
        }
    }

    /// Bytes per encoded polynomial at `bits` bits per coefficient.
    #[must_use]
    pub fn poly_bytes(&self, bits: usize) -> usize {
        (N * bits).div_ceil(8)
    }

    /// Bytes in the eta-packed s1 region of an expanded signing key.
    #[must_use]
    pub fn expanded_s1_bytes(&self) -> usize {
        self.l * self.poly_bytes(self.eta_bits)
    }

    /// Bytes in the eta-packed s2 region of an expanded signing key.
    #[must_use]
    pub fn expanded_s2_bytes(&self) -> usize {
        self.k * self.poly_bytes(self.eta_bits)
    }

    /// Bytes in the t0-packed region of an expanded signing key.
    #[must_use]
    pub fn expanded_t0_bytes(&self) -> usize {
        self.k * self.poly_bytes(self.t0_bits)
    }

    /// Bytes in a `polys`-polynomial share vector: Shamir shares are
    /// uniform field elements packed at [`Params::share_bits`].
    #[must_use]
    pub fn share_vector_bytes(&self, polys: usize) -> usize {
        polys * self.poly_bytes(self.share_bits)
    }

    /// Bytes in one party's s1 share vector.
    #[must_use]
    pub fn share_s1_bytes(&self) -> usize {
        self.share_vector_bytes(self.l)
    }

    /// Bytes in one party's s2 share vector.
    #[must_use]
    pub fn share_s2_bytes(&self) -> usize {
        self.share_vector_bytes(self.k)
    }

    /// Bytes in one party's t0 share vector.
    #[must_use]
    pub fn share_t0_bytes(&self) -> usize {
        self.share_vector_bytes(self.k)
    }

    /// Per-party bound for masking polynomials: with any T ≤ N
    /// participants the aggregate mask stays inside `[−γ1+1, γ1]`, so
    /// the FIPS 204 rejection checks can succeed.
    #[must_use]
    pub fn mask_bound(&self, party_count: u32) -> u32 {
        let n = party_count.max(1);
        (self.gamma1 - self.beta) / n
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{MlDsa44, MlDsa65, MlDsa87};

    #[test]
    fn ml_dsa_44_parameters() {
        let p = Params::of::<MlDsa44>();
        assert_eq!(p.k, 4);
        assert_eq!(p.l, 4);
        assert_eq!(p.eta, 2);
        assert_eq!(p.tau, 39);
        assert_eq!(p.beta, 78);
        assert_eq!(p.gamma1, 1 << 17);
        assert_eq!(p.gamma2, (Q - 1) / 88);
        assert_eq!(p.omega, 80);
        assert_eq!(p.c_tilde_bytes, 32);
        assert_eq!(p.w1_bits, 6);
        assert_eq!(p.z_bits, 18);
        assert_eq!(p.eta_bits, 3);
        assert_eq!(p.public_key_bytes, 1312);
        assert_eq!(p.signature_bytes, 2420);
        assert_eq!(p.expanded_key_bytes, 2560);
        assert_eq!(p.tag, 44);
    }

    #[test]
    fn ml_dsa_65_parameters() {
        let p = Params::of::<MlDsa65>();
        assert_eq!(p.k, 6);
        assert_eq!(p.l, 5);
        assert_eq!(p.eta, 4);
        assert_eq!(p.tau, 49);
        assert_eq!(p.beta, 196);
        assert_eq!(p.gamma1, 1 << 19);
        assert_eq!(p.gamma2, (Q - 1) / 32);
        assert_eq!(p.omega, 55);
        assert_eq!(p.c_tilde_bytes, 48);
        assert_eq!(p.w1_bits, 4);
        assert_eq!(p.z_bits, 20);
        assert_eq!(p.eta_bits, 4);
        assert_eq!(p.public_key_bytes, 1952);
        assert_eq!(p.signature_bytes, 3309);
        assert_eq!(p.expanded_key_bytes, 4032);
        assert_eq!(p.tag, 65);
    }

    #[test]
    fn ml_dsa_87_parameters_use_eta_two() {
        let p = Params::of::<MlDsa87>();
        assert_eq!(p.k, 8);
        assert_eq!(p.l, 7);
        // Issue #364 claims eta = 3; FIPS 204 says eta = 2.
        assert_eq!(p.eta, 2);
        assert_eq!(p.tau, 60);
        assert_eq!(p.beta, 120);
        assert_eq!(p.gamma1, 1 << 19);
        assert_eq!(p.gamma2, (Q - 1) / 32);
        assert_eq!(p.omega, 75);
        assert_eq!(p.c_tilde_bytes, 64);
        assert_eq!(p.w1_bits, 4);
        assert_eq!(p.z_bits, 20);
        assert_eq!(p.eta_bits, 3);
        assert_eq!(p.public_key_bytes, 2592);
        assert_eq!(p.signature_bytes, 4627);
        assert_eq!(p.expanded_key_bytes, 4896);
        assert_eq!(p.tag, 87);
    }

    #[test]
    fn mask_bounds_fit_the_fips_range() {
        for p in [
            Params::of::<MlDsa44>(),
            Params::of::<MlDsa65>(),
            Params::of::<MlDsa87>(),
        ] {
            for n in 1..=8u32 {
                assert!(p.mask_bound(n).saturating_mul(n) <= p.gamma1 - p.beta);
                assert!(p.mask_bound(n) > 0);
            }
        }
    }
}
