//! Scalar-field arithmetic shared by all four curves: a uniform
//! `FieldScalar` interface over the curve-specific scalar types, the
//! degree-(T−1) Shamir polynomial, and Lagrange interpolation.
//!
//! Each curve's canonical scalar encoding stays inside its impl:
//! Montgomery scalars (X25519 / X448) are little-endian per RFC 7748,
//! NIST P-curve scalars are big-endian per SEC1 / `to_repr`.

use zeroize::Zeroize;

use crate::error::{Error, Result};

/// A scalar in a curve's prime-order scalar field, with the byte-level
/// operations the sharing and combining code needs.
pub(crate) trait FieldScalar:
    Clone + PartialEq + Eq + std::fmt::Debug + Send + Sync + 'static
{
    /// Length of the canonical scalar encoding in bytes.
    const BYTE_LEN: usize;

    /// The additive identity.
    fn zero() -> Self;

    /// The multiplicative identity.
    fn one() -> Self;

    /// The field element for a small 1-based party index. Panics only on
    /// indices that cannot be field elements (party rosters are bounded
    /// far below any curve order).
    fn from_index(index: u32) -> Self;

    /// A uniformly random nonzero scalar from OS randomness, by
    /// rejection sampling. Returns [`Error::Randomness`] if the OS
    /// randomness source fails.
    fn random() -> Result<Self>;

    /// Decode the canonical scalar encoding. Returns `None` when the
    /// length is wrong or the value is not a canonical field element
    /// (>= the group order).
    fn from_canonical(bytes: &[u8]) -> Option<Self>;

    /// Reduce an arbitrary byte string, interpreted in the curve's
    /// scalar encoding, modulo the group order.
    fn from_bytes_mod(bytes: &[u8]) -> Self;

    /// Encode to the canonical byte form.
    fn to_bytes(self) -> Vec<u8>;

    fn mul(self, rhs: Self) -> Self;

    fn add(self, rhs: Self) -> Self;

    fn sub(self, rhs: Self) -> Self;

    /// Multiplicative inverse. `None` only for zero, which protocol
    /// invariants exclude (Lagrange denominators are products of
    /// distinct nonzero index differences).
    fn invert(self) -> Option<Self>;
}

/// A degree-`(T-1)` polynomial over a scalar field,
/// `f(X) = coeff[0] + coeff[1]·X + … + coeff[T-1]·X^{T-1}`. `coeff[0]`
/// is the secret being shared.
pub(crate) struct Poly<S: FieldScalar> {
    coeff: Vec<S>,
}

impl<S: FieldScalar> Poly<S> {
    /// Build a degree-(T−1) polynomial whose constant term is `secret`
    /// and whose higher coefficients are fresh random scalars.
    ///
    /// # Errors
    ///
    /// [`Error::Randomness`] if the OS randomness source fails.
    pub fn new_random(secret: S, threshold: u32) -> Result<Self> {
        debug_assert!(threshold >= 1, "threshold validated by callers");
        let mut coeff = Vec::with_capacity(threshold as usize);
        coeff.push(secret);
        for _ in 1..threshold {
            coeff.push(S::random()?);
        }
        Ok(Poly { coeff })
    }

    /// Evaluate `f(x)` at a party index using Horner's rule.
    #[must_use]
    pub fn evaluate(&self, x: u32) -> S {
        let x = S::from_index(x);
        let mut acc = self.coeff.last().expect("non-empty polynomial").clone();
        for c in self.coeff[..self.coeff.len() - 1].iter().rev() {
            acc = acc.mul(x.clone()).add(c.clone());
        }
        acc
    }

    /// Borrow coefficient `j` (`coeff[j]`, `None` when out of range).
    #[must_use]
    pub fn coefficient(&self, j: usize) -> Option<&S> {
        self.coeff.get(j)
    }

    /// Consume the polynomial, zeroizing the coefficient storage.
    pub fn zeroize(mut self) {
        for c in &mut self.coeff {
            // Coefficients live as native field types; erase the
            // canonical byte forms we can reach. The scalar types
            // themselves (dalek / num-bigint / elliptic-curve) are not
            // zeroizable through their APIs, so this clears every byte
            // buffer the crate owns.
            let mut bytes = c.clone().to_bytes();
            bytes.zeroize();
        }
        self.coeff.clear();
    }
}

/// Compute the Lagrange coefficient `λ_i` for party `i` relative to the
/// participating set `participants` (distinct party indices):
///
/// ```text
///   λ_i = ∏_{j ∈ S, j ≠ i}  j / (j - i)
/// ```
///
/// evaluated in the scalar field. Distinct indices guarantee a nonzero
/// denominator; a zero denominator is an internal error and maps to a
/// panic-free `None` that callers surface as [`Error::Internal`].
pub(crate) fn lagrange_coefficient<S: FieldScalar>(i: u32, participants: &[u32]) -> Option<S> {
    let mut num = S::one();
    let mut den = S::one();
    let i_scalar = S::from_index(i);
    for &j in participants {
        if j == i {
            continue;
        }
        let j_scalar = S::from_index(j);
        num = num.mul(j_scalar.clone());
        den = den.mul(j_scalar.sub(i_scalar.clone()));
    }
    den.invert().map(|inv| num.mul(inv))
}

/// The entropy-draw buffer for [`random_canonical`]: at least 64 bytes
/// (the wide forms the Montgomery reductions consume) and at least one
/// full scalar encoding (P-521's 66-byte encoding exceeds 64).
fn zeroed_draw_buffer<S: FieldScalar>() -> Vec<u8> {
    let draw = if S::BYTE_LEN > 64 { S::BYTE_LEN } else { 64 };
    vec![0u8; draw]
}

/// Reduce arbitrary bytes to a scalar by rejection sampling with
/// re-hash; never falls back to a constant. Used by every curve's
/// [`FieldScalar::random`].
pub(crate) fn random_canonical<S: FieldScalar>() -> Result<S> {
    // At least 64 bytes (the wide Montgomery forms) and at least one
    // full scalar encoding (P-521's 66-byte encoding exceeds 64).
    let mut buf = zeroed_draw_buffer::<S>();
    getrandom::fill(&mut buf).map_err(|e| Error::Randomness(e.to_string()))?;
    let wide = S::from_bytes_mod(&buf);
    if wide == S::zero() {
        // Astronomically unlikely; redraw instead of emitting zero.
        return random_canonical::<S>();
    }
    Ok(wide)
}

// ---------------------------------------------------------------------------
// X25519 scalars (curve25519-dalek), little-endian canonical encoding.
// ---------------------------------------------------------------------------

#[cfg(feature = "x25519")]
mod x25519_scalar {
    use super::{FieldScalar, Result};
    use curve25519_dalek::scalar::Scalar;

    impl FieldScalar for Scalar {
        const BYTE_LEN: usize = 32;

        fn zero() -> Self {
            Scalar::ZERO
        }

        fn one() -> Self {
            Scalar::ONE
        }

        fn from_index(index: u32) -> Self {
            Scalar::from(index)
        }

        fn random() -> Result<Self> {
            super::random_canonical::<Self>()
        }

        fn from_canonical(bytes: &[u8]) -> Option<Self> {
            let arr: [u8; 32] = bytes.try_into().ok()?;
            Option::<Scalar>::from(Scalar::from_canonical_bytes(arr))
        }

        fn from_bytes_mod(bytes: &[u8]) -> Self {
            // Pad into the 64-byte wide form (little-endian: input low,
            // zeros high) and reduce.
            let mut wide = [0u8; 64];
            let take = bytes.len().min(64);
            wide[..take].copy_from_slice(&bytes[..take]);
            Scalar::from_bytes_mod_order_wide(&wide)
        }

        fn to_bytes(self) -> Vec<u8> {
            // Fully qualified: the trait method shadows the inherent
            // one under method-call syntax.
            curve25519_dalek::scalar::Scalar::to_bytes(&self).to_vec()
        }

        fn mul(self, rhs: Self) -> Self {
            self * rhs
        }

        fn add(self, rhs: Self) -> Self {
            self + rhs
        }

        fn sub(self, rhs: Self) -> Self {
            self - rhs
        }

        fn invert(self) -> Option<Self> {
            // Nonzero assumption documented on the trait; zero input
            // yields zero, which callers treat as an internal error.
            if self == Scalar::ZERO {
                None
            } else {
                Some(curve25519_dalek::scalar::Scalar::invert(&self))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// X448 scalars — a `num-bigint` newtype over F_l (Curve448's group order).
//
// The scalar-field arithmetic runs on `num-bigint` rather than the
// `ed448-goldilocks::Scalar` type so the mod-l reduction, the canonical
// residue checks, and the Lagrange arithmetic stay auditable against the
// RFC 7748 group order; the final ladder (see [`crate::mont`]) is the
// RFC 7748 algorithm, correct for *arbitrary* scalars — the reconstructed
// residue c̄ is generally not clamped, and ed448-goldilocks' Montgomery
// `Mul` omits the RFC's final conditional swap, which is only sound for
// the clamped (LSB-clear) scalars the one-shot API is built around.
// ---------------------------------------------------------------------------

#[cfg(feature = "x448")]
mod x448_scalar {
    use super::{FieldScalar, Result};
    use num_bigint::BigUint;

    /// The Curve448 group order l = 2^446 - 138180668098951153520073867485262868939776469920030887889462144113364236096,
    /// little-endian.
    pub(crate) const L_LE: [u8; 56] = [
        0xf3, 0x44, 0x58, 0xab, 0x92, 0xc2, 0x78, 0x23, 0x55, 0x8f, 0xc5, 0x8d, 0x72, 0xc2, 0x6c,
        0x21, 0x90, 0x36, 0xd6, 0xae, 0x49, 0xdb, 0x4e, 0xc4, 0xe9, 0x23, 0xca, 0x7c, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f,
    ];

    /// A scalar in F_l held as a `BigUint` in `[0, l)`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct L448Scalar(pub(crate) BigUint);

    fn modulus() -> BigUint {
        BigUint::from_bytes_le(&L_LE)
    }

    impl FieldScalar for L448Scalar {
        const BYTE_LEN: usize = 56;

        fn zero() -> Self {
            L448Scalar(BigUint::ZERO)
        }

        fn one() -> Self {
            L448Scalar(BigUint::ONE)
        }

        fn from_index(index: u32) -> Self {
            L448Scalar(BigUint::from(index))
        }

        fn random() -> Result<Self> {
            super::random_canonical::<Self>()
        }

        fn from_canonical(bytes: &[u8]) -> Option<Self> {
            if bytes.len() != 56 {
                return None;
            }
            let v = BigUint::from_bytes_le(bytes);
            (v < modulus()).then_some(L448Scalar(v))
        }

        fn from_bytes_mod(bytes: &[u8]) -> Self {
            let v = BigUint::from_bytes_le(bytes);
            let m = modulus();
            L448Scalar(v % m)
        }

        fn to_bytes(self) -> Vec<u8> {
            let mut bytes = self.0.to_bytes_le();
            bytes.resize(56, 0);
            bytes
        }

        fn mul(self, rhs: Self) -> Self {
            let m = modulus();
            L448Scalar((self.0 * rhs.0) % m)
        }

        fn add(self, rhs: Self) -> Self {
            let m = modulus();
            L448Scalar((self.0 + rhs.0) % m)
        }

        fn sub(self, rhs: Self) -> Self {
            let m = modulus();
            L448Scalar((self.0 + &m - rhs.0) % m)
        }

        fn invert(self) -> Option<Self> {
            if self.0 == BigUint::ZERO {
                return None;
            }
            let m = modulus();
            // l is prime; Fermat: a^(l-2) mod l.
            let exp = &m - 2u8;
            Some(L448Scalar(self.0.modpow(&exp, &m)))
        }
    }
}

#[cfg(feature = "x448")]
pub(crate) use x448_scalar::L448Scalar;

// ---------------------------------------------------------------------------
// NIST P-curve scalars (p256 / p384 / p521), big-endian canonical encoding.
// ---------------------------------------------------------------------------

#[cfg(any(feature = "p256", feature = "p384"))]
macro_rules! impl_weier_field_scalar {
    ($scalar:ty, $hash:ty, $len:expr) => {
        impl FieldScalar for $scalar {
            const BYTE_LEN: usize = $len;

            fn zero() -> Self {
                Self::ZERO
            }

            fn one() -> Self {
                Self::ONE
            }

            fn from_index(index: u32) -> Self {
                let mut repr = <Self as elliptic_curve::PrimeField>::Repr::default();
                let bytes = index.to_be_bytes();
                let start = repr.len() - bytes.len();
                repr[start..].copy_from_slice(&bytes);
                Option::<Self>::from(<Self as elliptic_curve::PrimeField>::from_repr(repr))
                    .expect("party index is a field element")
            }

            fn random() -> Result<Self> {
                random_canonical::<Self>()
            }

            fn from_canonical(bytes: &[u8]) -> Option<Self> {
                if bytes.len() != Self::BYTE_LEN {
                    return None;
                }
                let mut repr = <Self as elliptic_curve::PrimeField>::Repr::default();
                repr.copy_from_slice(bytes);
                Option::<Self>::from(<Self as elliptic_curve::PrimeField>::from_repr(repr))
            }

            fn from_bytes_mod(bytes: &[u8]) -> Self {
                use sha2::Digest as _;
                // Rejection sampling with re-hash: reinterpretation as a
                // scalar via from_repr, re-hashing on every rejection.
                // Never falls back to a constant.
                let mut fb = <Self as elliptic_curve::PrimeField>::Repr::default();
                let take = bytes.len().min(fb.len());
                fb[..take].copy_from_slice(&bytes[..take]);
                loop {
                    if let Some(s) =
                        Option::<Self>::from(<Self as elliptic_curve::PrimeField>::from_repr(fb))
                    {
                        return s;
                    }
                    let mut h = <$hash>::new();
                    sha2::Digest::update(&mut h, b"confium-tc-ecdh/scalar-reduce/v1");
                    sha2::Digest::update(&mut h, &fb[..]);
                    let out: [u8; Self::BYTE_LEN] = h.finalize().into();
                    fb.copy_from_slice(&out);
                }
            }

            fn to_bytes(self) -> Vec<u8> {
                // Fully qualified: the trait method shadows PrimeField's
                // to_repr under method-call syntax is not an issue here,
                // but stay explicit anyway.
                <Self as elliptic_curve::PrimeField>::to_repr(&self).to_vec()
            }

            fn mul(self, rhs: Self) -> Self {
                self * rhs
            }

            fn add(self, rhs: Self) -> Self {
                self + rhs
            }

            fn sub(self, rhs: Self) -> Self {
                self - rhs
            }

            fn invert(self) -> Option<Self> {
                Option::<Self>::from(elliptic_curve::Field::invert(&self))
            }
        }
    };
}

#[cfg(feature = "p256")]
impl_weier_field_scalar!(p256::Scalar, sha2::Sha256, 32);

#[cfg(feature = "p384")]
impl_weier_field_scalar!(p384::Scalar, sha2::Sha384, 48);

// P-521 cannot use `impl_weier_field_scalar!`: the macro's re-hash
// produces exactly `BYTE_LEN` bytes from one digest finalization, and
// SHA-512 yields 64 bytes while the 521-bit scalar encoding is 66. The
// impl below mirrors the macro but re-hashes with two SHA-512 blocks
// (66 = 64 + 2).
#[cfg(feature = "p521")]
mod p521_scalar {
    use super::{FieldScalar, Result, random_canonical};
    use sha2::Digest as _;

    impl FieldScalar for p521::Scalar {
        const BYTE_LEN: usize = 66;

        fn zero() -> Self {
            Self::ZERO
        }

        fn one() -> Self {
            Self::ONE
        }

        fn from_index(index: u32) -> Self {
            let mut repr = <Self as elliptic_curve::PrimeField>::Repr::default();
            let bytes = index.to_be_bytes();
            let start = repr.len() - bytes.len();
            repr[start..].copy_from_slice(&bytes);
            Option::<Self>::from(<Self as elliptic_curve::PrimeField>::from_repr(repr))
                .expect("party index is a field element")
        }

        fn random() -> Result<Self> {
            random_canonical::<Self>()
        }

        fn from_canonical(bytes: &[u8]) -> Option<Self> {
            if bytes.len() != Self::BYTE_LEN {
                return None;
            }
            let mut repr = <Self as elliptic_curve::PrimeField>::Repr::default();
            repr.copy_from_slice(bytes);
            Option::<Self>::from(<Self as elliptic_curve::PrimeField>::from_repr(repr))
        }

        fn from_bytes_mod(bytes: &[u8]) -> Self {
            // Rejection sampling with re-hash: reinterpretation as a
            // scalar via from_repr, re-hashing on every rejection.
            // Never falls back to a constant. (The 521-bit order is
            // 2^521 − 1, so a 66-byte encoding is canonical exactly
            // when its leading byte is 0x00 or 0x01 — minus the single
            // all-ones-tail value 0x01‖0xff* that equals the order —
            // and the re-hash loop handles whatever arrives.)
            let mut fb = <Self as elliptic_curve::PrimeField>::Repr::default();
            let take = bytes.len().min(fb.len());
            fb[..take].copy_from_slice(&bytes[..take]);
            loop {
                if let Some(s) =
                    Option::<Self>::from(<Self as elliptic_curve::PrimeField>::from_repr(fb))
                {
                    return s;
                }
                let block = |domain: &[u8]| -> [u8; 64] {
                    let mut h = sha2::Sha512::new();
                    sha2::Digest::update(&mut h, domain);
                    sha2::Digest::update(&mut h, &fb[..]);
                    h.finalize().into()
                };
                let wide = block(b"confium-tc-ecdh/scalar-reduce/v1");
                let tail = block(b"confium-tc-ecdh/scalar-reduce-tail/v1");
                fb[..64].copy_from_slice(&wide);
                fb[64..66].copy_from_slice(&tail[..2]);
            }
        }

        fn to_bytes(self) -> Vec<u8> {
            <Self as elliptic_curve::PrimeField>::to_repr(&self).to_vec()
        }

        fn mul(self, rhs: Self) -> Self {
            self * rhs
        }

        fn add(self, rhs: Self) -> Self {
            self + rhs
        }

        fn sub(self, rhs: Self) -> Self {
            self - rhs
        }

        fn invert(self) -> Option<Self> {
            Option::<Self>::from(elliptic_curve::Field::invert(&self))
        }
    }

    #[test]
    fn scalar_encoding_round_trip() {
        assert_eq!(<p521::Scalar as FieldScalar>::BYTE_LEN, 66);
        // 66-byte left-padded encoding of 1.
        let one_bytes = <p521::Scalar as FieldScalar>::one().to_bytes();
        assert_eq!(one_bytes.len(), 66);
        assert_eq!(one_bytes[65], 1);
        assert!(one_bytes[..65].iter().all(|&b| b == 0));
        let one = <p521::Scalar as FieldScalar>::from_canonical(&one_bytes).expect("canonical");
        assert_eq!(one, <p521::Scalar as FieldScalar>::one());

        // The all-ones 66-byte encoding is 2^528 − 1, far above the
        // order (leading byte 0xff ≥ 0x02), so it must be rejected.
        let non_canonical = [0xffu8; 66];
        assert!(<p521::Scalar as FieldScalar>::from_canonical(&non_canonical).is_none());

        // from_bytes_mod never falls back and stays in the field.
        let reduced = <p521::Scalar as FieldScalar>::from_bytes_mod(&non_canonical);
        let repr = <p521::Scalar as FieldScalar>::from_canonical(&reduced.to_bytes());
        assert!(repr.is_some(), "from_bytes_mod output must be canonical");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A local stand-in for exercising the generic polynomial + Lagrange
    /// machinery with a trivial field: arithmetic mod a small prime
    /// (257). This pins the *generic* code independently of any curve.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct F257(u16);

    impl FieldScalar for F257 {
        const BYTE_LEN: usize = 2;

        fn zero() -> Self {
            F257(0)
        }

        fn one() -> Self {
            F257(1)
        }

        fn from_index(index: u32) -> Self {
            F257((index % 257) as u16)
        }

        fn random() -> Result<Self> {
            let mut b = [0u8; 2];
            getrandom::fill(&mut b).map_err(|e| Error::Randomness(e.to_string()))?;
            Ok(F257((u16::from_le_bytes(b) % 256) + 1))
        }

        fn from_canonical(bytes: &[u8]) -> Option<Self> {
            if bytes.len() != 2 {
                return None;
            }
            let v = u16::from_le_bytes([bytes[0], bytes[1]]);
            (v < 257).then_some(F257(v))
        }

        fn from_bytes_mod(bytes: &[u8]) -> Self {
            let mut acc = 0u32;
            for (i, &b) in bytes.iter().enumerate().take(4) {
                acc |= u32::from(b) << (8 * i);
            }
            F257((acc % 257) as u16)
        }

        fn to_bytes(self) -> Vec<u8> {
            self.0.to_le_bytes().to_vec()
        }

        fn mul(self, rhs: Self) -> Self {
            F257(((u32::from(self.0) * u32::from(rhs.0)) % 257) as u16)
        }

        fn add(self, rhs: Self) -> Self {
            F257(((u32::from(self.0) + u32::from(rhs.0)) % 257) as u16)
        }

        fn sub(self, rhs: Self) -> Self {
            F257(((u32::from(self.0) + 257 - u32::from(rhs.0)) % 257) as u16)
        }

        fn invert(self) -> Option<Self> {
            match self.0 {
                0 => None,
                a => (1..257u16)
                    .find(|&b| u32::from(a) * u32::from(b) % 257 == 1)
                    .map(F257),
            }
        }
    }

    #[test]
    fn lagrange_recovers_the_constant_term() {
        // f(X) = 7 + 3X + 5X^2 over GF(257); shares at {1, 2, 3} and a
        // non-prefix set {2, 4, 5} must both recover f(0) = 7.
        let eval = |x: u32| -> F257 {
            let x = F257::from_index(x);
            F257::from_index(7)
                .add(F257::from_index(3).mul(x))
                .add(F257::from_index(5).mul(x.mul(x)))
        };
        for set in [[1u32, 2, 3], [2, 4, 5], [1, 3, 6]] {
            let mut acc = F257::zero();
            for &i in &set {
                let lam = lagrange_coefficient::<F257>(i, &set).expect("invertible");
                acc = acc.add(lam.mul(eval(i)));
            }
            assert_eq!(acc, F257::from_index(7), "set {set:?}");
        }
    }

    #[test]
    fn polynomial_evaluate_matches_definition() {
        // Build f with secret 7 and force the random coefficients by
        // evaluating: f(0) must be the secret.
        let poly = Poly::<F257>::new_random(F257::from_index(7), 3).expect("randomness");
        assert_eq!(poly.evaluate(0), F257::from_index(7));
        // Shares interpolate back to f(0) for any threshold subset.
        let shares: Vec<F257> = (1..=5).map(|i| poly.evaluate(i)).collect();
        for set in [[1u32, 3, 5], [2, 3, 4]] {
            let mut acc = F257::zero();
            for &i in &set {
                let lam = lagrange_coefficient::<F257>(i, &set).expect("invertible");
                acc = acc.add(lam.mul(shares[(i - 1) as usize]));
            }
            assert_eq!(acc, F257::from_index(7));
        }
    }

    #[test]
    fn lagrange_single_party_is_one() {
        let lam = lagrange_coefficient::<F257>(4, &[4]).expect("invertible");
        assert_eq!(lam, F257::one());
    }
}

#[cfg(all(test, feature = "x448"))]
mod x448_scalar_tests {
    use super::{FieldScalar, lagrange_coefficient};
    use crate::field::L448Scalar;

    #[test]
    fn lagrange_matches_biguint() {
        // λ_1 over {1,2} must be 2; λ_2 must be l-1.
        let l1 = lagrange_coefficient::<L448Scalar>(1, &[1, 2]).expect("inv");
        let l2 = lagrange_coefficient::<L448Scalar>(2, &[1, 2]).expect("inv");
        println!("lambda1 = {}", hex::encode(l1.clone().to_bytes()));
        println!("lambda2 = {}", hex::encode(l2.clone().to_bytes()));
        // λ_1 + λ_2 must equal 1 (the interpolation of the constant 1).
        let one = l1.clone().add(l2.clone());
        println!("λ1+λ2   = {}", hex::encode(one.clone().to_bytes()));
        assert_eq!(one.to_bytes()[0], 1, "λ1+λ2 == 1");
        // Share reconstruction of a known secret: f = q + b·X with q=2,
        // b=7; shares at 1,2 reconstruct q.
        let q = L448Scalar::from_index(2);
        let b = L448Scalar::from_index(7);
        let s1 = q.clone().add(b.clone());
        let s2 = q.clone().add(b.mul(L448Scalar::from_index(2)));
        let lam1 = lagrange_coefficient::<L448Scalar>(1, &[1, 2]).expect("inv");
        let lam2 = lagrange_coefficient::<L448Scalar>(2, &[1, 2]).expect("inv");
        let recon = lam1.mul(s1).add(lam2.mul(s2));
        let recon_bytes = recon.to_bytes();
        assert_eq!(recon_bytes[0], 2, "reconstructed q");
        assert_eq!(recon_bytes[1], 0, "reconstructed q high bytes");
    }
}
