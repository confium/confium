//! Dealer-based Shamir sharing of an existing RSA private exponent.
//!
//! The dealer holds `(N, e, d)`, samples a degree-`T-1` integer
//! polynomial with `f(0) = d` and random coefficients, and sends party
//! `i` the evaluation `f(i)`. Feldman commitments `C_j = 2^{a_j} mod N`
//! let every recipient verify its share. The public key is unchanged.
//!
//! Exponents combine via Lagrange coefficients cleared by `Δ = n!`:
//! `Σ λ_i d_i = Δ·d` over the integers, which the signing ceremony uses
//! with Shoup's correction trick.

use num_bigint::{BigInt, BigUint, Sign};
use num_integer::Integer;
use num_traits::{One, Zero};
use zeroize::Zeroize;

use crate::error::{Result, RsaError};

const SHARE_MAGIC: [u8; 4] = *b"RSA1";
const SHARE_VERSION: u8 = 1;

/// Existing RSA key material the dealer shares.
#[derive(Clone)]
pub struct RsaKeyMaterial {
    /// Modulus.
    pub n: BigUint,
    /// Public exponent.
    pub e: BigUint,
    /// Private exponent.
    pub d: BigUint,
}

impl Drop for RsaKeyMaterial {
    fn drop(&mut self) {
        let mut bytes = self.d.to_bytes_be();
        bytes.zeroize();
    }
}

impl RsaKeyMaterial {
    /// Parse the dealer's session-message encoding:
    /// `n_len[2] | n | e_len[2] | e | d_len[4] | d` (big-endian).
    ///
    /// # Errors
    ///
    /// [`RsaError::InvalidKeyMaterial`] on truncated or inconsistent data.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 {
            return Err(RsaError::InvalidKeyMaterial("header too short"));
        }
        let n_len = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
        let rest = &bytes[2..];
        if rest.len() < n_len + 2 {
            return Err(RsaError::InvalidKeyMaterial("truncated modulus"));
        }
        let n = BigUint::from_bytes_be(&rest[..n_len]);
        let e_len = usize::from(u16::from_be_bytes([rest[n_len], rest[n_len + 1]]));
        let rest = &rest[n_len + 2..];
        if rest.len() < e_len + 4 {
            return Err(RsaError::InvalidKeyMaterial("truncated exponent"));
        }
        let e = BigUint::from_bytes_be(&rest[..e_len]);
        let d_len = usize::try_from(u32::from_be_bytes([
            rest[e_len],
            rest[e_len + 1],
            rest[e_len + 2],
            rest[e_len + 3],
        ]))
        .map_err(|_| RsaError::InvalidKeyMaterial("secret length overflow"))?;
        let rest = &rest[e_len + 4..];
        if rest.len() != d_len {
            return Err(RsaError::InvalidKeyMaterial("truncated secret exponent"));
        }
        let d = BigUint::from_bytes_be(rest);
        if n.is_zero() || !n.bit(0) || e.is_zero() || d.is_zero() {
            return Err(RsaError::InvalidKeyMaterial("invalid key values"));
        }
        Ok(Self { n, e, d })
    }

    /// Serialize for the dealer session message.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let n = self.n.to_bytes_be();
        let e = self.e.to_bytes_be();
        let d = self.d.to_bytes_be();
        let mut out = Vec::with_capacity(8 + n.len() + e.len() + d.len());
        out.extend_from_slice(&u16::try_from(n.len()).unwrap_or(u16::MAX).to_be_bytes());
        out.extend_from_slice(&n);
        out.extend_from_slice(&u16::try_from(e.len()).unwrap_or(u16::MAX).to_be_bytes());
        out.extend_from_slice(&e);
        out.extend_from_slice(&u32::try_from(d.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(&d);
        out
    }
}

/// One party's share of an existing RSA key.
#[derive(Clone)]
pub struct RsaShare {
    /// Modulus.
    pub n: BigUint,
    /// Public exponent.
    pub e: BigUint,
    /// This party's integer share `f(i)`.
    pub d_i: BigUint,
    /// Threshold.
    pub threshold: u32,
    /// Roster size.
    pub party_count: u32,
    /// 1-based party index.
    pub party_index: u32,
    /// Feldman commitments to the sharing polynomial.
    pub commitments: Vec<BigUint>,
}

impl std::fmt::Debug for RsaShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsaShare")
            .field("d_i", &"<redacted>")
            .field("party_index", &self.party_index)
            .finish_non_exhaustive()
    }
}

impl Drop for RsaShare {
    fn drop(&mut self) {
        let mut bytes = self.d_i.to_bytes_be();
        bytes.zeroize();
    }
}

impl RsaShare {
    /// Serialize the share.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let n = self.n.to_bytes_be();
        let e = self.e.to_bytes_be();
        let d = self.d_i.to_bytes_be();
        let mut out = Vec::new();
        out.extend_from_slice(&SHARE_MAGIC);
        out.push(SHARE_VERSION);
        out.push(self.party_index as u8);
        out.push(self.threshold as u8);
        out.push(self.party_count as u8);
        out.extend_from_slice(&u16::try_from(n.len()).unwrap_or(u16::MAX).to_be_bytes());
        out.extend_from_slice(&n);
        out.extend_from_slice(&u16::try_from(e.len()).unwrap_or(u16::MAX).to_be_bytes());
        out.extend_from_slice(&e);
        out.extend_from_slice(&u32::try_from(d.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(&d);
        out.push(self.commitments.len() as u8);
        for c in &self.commitments {
            let cb = c.to_bytes_be();
            out.extend_from_slice(&u16::try_from(cb.len()).unwrap_or(u16::MAX).to_be_bytes());
            out.extend_from_slice(&cb);
        }
        out
    }

    /// Parse and verify a share blob against its Feldman commitments.
    ///
    /// # Errors
    ///
    /// [`RsaError::BadShare`] on malformed data or a commitment mismatch.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 11 || bytes[..4] != SHARE_MAGIC || bytes[4] != SHARE_VERSION {
            return Err(RsaError::BadShare("bad magic or version"));
        }
        let party_index = u32::from(bytes[5]);
        let threshold = u32::from(bytes[6]);
        let party_count = u32::from(bytes[7]);
        if party_index == 0
            || party_index > party_count
            || threshold == 0
            || threshold > party_count
        {
            return Err(RsaError::BadShare("invalid roster indices"));
        }
        let mut pos = 8;
        let read_u16 = |pos: &mut usize| -> Result<usize> {
            if bytes.len() < *pos + 2 {
                return Err(RsaError::BadShare("truncated length"));
            }
            let v = usize::from(u16::from_be_bytes([bytes[*pos], bytes[*pos + 1]]));
            *pos += 2;
            Ok(v)
        };
        let n_len = read_u16(&mut pos)?;
        if bytes.len() < pos + n_len {
            return Err(RsaError::BadShare("truncated modulus"));
        }
        let n = BigUint::from_bytes_be(&bytes[pos..pos + n_len]);
        pos += n_len;
        let e_len = read_u16(&mut pos)?;
        if bytes.len() < pos + e_len {
            return Err(RsaError::BadShare("truncated exponent"));
        }
        let e = BigUint::from_bytes_be(&bytes[pos..pos + e_len]);
        pos += e_len;
        if bytes.len() < pos + 4 {
            return Err(RsaError::BadShare("truncated secret length"));
        }
        let d_len = usize::try_from(u32::from_be_bytes([
            bytes[pos],
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
        ]))
        .map_err(|_| RsaError::BadShare("secret length overflow"))?;
        pos += 4;
        if bytes.len() < pos + d_len + 1 {
            return Err(RsaError::BadShare("truncated secret"));
        }
        let d_i = BigUint::from_bytes_be(&bytes[pos..pos + d_len]);
        pos += d_len;
        let comm_len = usize::from(bytes[pos]);
        pos += 1;
        if comm_len < threshold as usize {
            return Err(RsaError::BadShare("too few commitments"));
        }
        let mut commitments = Vec::with_capacity(comm_len);
        for _ in 0..comm_len {
            let c_len = read_u16(&mut pos)?;
            if bytes.len() < pos + c_len {
                return Err(RsaError::BadShare("truncated commitment"));
            }
            commitments.push(BigUint::from_bytes_be(&bytes[pos..pos + c_len]));
            pos += c_len;
        }
        if pos != bytes.len() {
            return Err(RsaError::BadShare("trailing bytes"));
        }
        let share = Self {
            n,
            e,
            d_i,
            threshold,
            party_count,
            party_index,
            commitments,
        };
        share.verify()?;
        Ok(share)
    }

    /// Verify `2^{d_i} ≡ Π C_j^{i^j} (mod N)`.
    ///
    /// # Errors
    ///
    /// [`RsaError::BadShare`] when the commitment check fails.
    pub fn verify(&self) -> Result<()> {
        let g = BigUint::from(2u32);
        let lhs = g.modpow(&self.d_i, &self.n);
        let mut rhs = BigUint::one();
        let i = BigUint::from(self.party_index);
        let mut i_pow = BigUint::one();
        for c in &self.commitments {
            rhs = (rhs * c.modpow(&i_pow, &self.n)) % &self.n;
            i_pow *= &i;
        }
        if lhs == rhs {
            Ok(())
        } else {
            Err(RsaError::BadShare("share commitment mismatch"))
        }
    }

    /// The party's 1-based x-coordinate.
    #[must_use]
    pub fn x(&self) -> u64 {
        u64::from(self.party_index)
    }
}

/// Share an existing RSA key with a dealer ceremony.
///
/// Returns one share blob per party, in roster order. The dealer must
/// destroy the key material afterwards.
///
/// # Errors
///
/// [`RsaError::InvalidKeyMaterial`] for a bad key or roster.
pub fn dealer_share(
    material: &RsaKeyMaterial,
    threshold: u32,
    party_count: u32,
) -> Result<Vec<Vec<u8>>> {
    if threshold == 0 || threshold > party_count || party_count > 255 {
        return Err(RsaError::InvalidKeyMaterial(
            "invalid threshold or party count",
        ));
    }
    let t = threshold as usize;
    let n = material.n.clone();
    // Polynomial coefficients: a_0 = d, a_1..a_{t-1} random 256-bit.
    let mut coeffs = Vec::with_capacity(t);
    coeffs.push(material.d.clone());
    for _ in 1..t {
        let mut buf = [0u8; 32];
        getrandom::fill(&mut buf).map_err(|_| RsaError::Internal("OS randomness unavailable"))?;
        coeffs.push(BigUint::from_bytes_be(&buf));
    }
    // Feldman commitments C_j = 2^{a_j} mod N.
    let g = BigUint::from(2u32);
    let commitments: Vec<BigUint> = coeffs.iter().map(|a| g.modpow(a, &n)).collect();

    let mut shares = Vec::with_capacity(party_count as usize);
    for idx in 1..=party_count {
        let x = BigUint::from(idx);
        let mut acc = BigUint::zero();
        for a in coeffs.iter().rev() {
            acc = acc * &x + a;
        }
        let share = RsaShare {
            n: n.clone(),
            e: material.e.clone(),
            d_i: acc,
            threshold,
            party_count,
            party_index: idx,
            commitments: commitments.clone(),
        };
        share.verify()?;
        shares.push(share.to_bytes());
    }
    Ok(shares)
}

/// Interpolation coefficients at zero, cleared by `Δ = n!`.
///
/// Returns `(delta, lambdas)` where `lambdas[i]` is the signed integer
/// `Δ·L_i(0)` for participant `xs[i]`.
///
/// # Errors
///
/// [`RsaError::Internal`] if a denominator is zero (duplicate index).
pub fn lagrange_scaled(xs: &[u64], party_count: u32) -> Result<(BigUint, Vec<BigInt>)> {
    let delta = factorial(party_count);
    let mut lambdas = Vec::with_capacity(xs.len());
    for (i, &xi) in xs.iter().enumerate() {
        let mut num = BigInt::one();
        let mut den = BigInt::one();
        for (j, &xj) in xs.iter().enumerate() {
            if i == j {
                continue;
            }
            num *= BigInt::from(xj);
            den *= BigInt::from(xj) - BigInt::from(xi);
        }
        if den.is_zero() {
            return Err(RsaError::Internal("duplicate participant index"));
        }
        let scaled = BigInt::from(delta.clone()) * num / den;
        lambdas.push(scaled);
    }
    Ok((delta, lambdas))
}

/// `n!` as a BigUint.
#[must_use]
pub fn factorial(n: u32) -> BigUint {
    let mut acc = BigUint::one();
    for i in 2..=u64::from(n) {
        acc *= BigUint::from(i);
    }
    acc
}

/// Extended greatest common divisor over the integers.
///
/// Returns `(g, x, y)` with `a·x + b·y = g`.
#[must_use]
pub fn extended_gcd(a: &BigInt, b: &BigInt) -> (BigInt, BigInt, BigInt) {
    if b.is_zero() {
        (a.clone(), BigInt::one(), BigInt::zero())
    } else {
        let (g, x, y) = extended_gcd(b, &(a % b));
        (g, y.clone(), x - (a / b) * y)
    }
}

/// Modular inverse, or `None` when the value is not invertible.
#[must_use]
pub fn mod_inverse(value: &BigUint, modulus: &BigUint) -> Option<BigUint> {
    let (g, x, _) = extended_gcd(&BigInt::from(value.clone()), &BigInt::from(modulus.clone()));
    if !g.is_one() {
        return None;
    }
    Some(
        x.mod_floor(&BigInt::from(modulus.clone()))
            .to_biguint()
            .unwrap(),
    )
}

/// Signed exponentiation modulo `n` (negative exponents invert first).
///
/// # Errors
///
/// [`RsaError::Internal`] when a negative exponent meets a non-invertible
/// base.
pub fn signed_pow(base: &BigUint, exponent: &BigInt, n: &BigUint) -> Result<BigUint> {
    match exponent.sign() {
        Sign::Minus => {
            let inv = mod_inverse(base, n).ok_or(RsaError::Internal(
                "base not invertible for negative exponent",
            ))?;
            Ok(inv.modpow(&(-exponent).to_biguint().unwrap(), n))
        }
        _ => Ok(base.modpow(&exponent.to_biguint().unwrap(), n)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A known 2048-bit test key (generated with OpenSSL; test-only).
    fn test_material() -> RsaKeyMaterial {
        use rsa::pkcs1::DecodeRsaPrivateKey;
        use rsa::traits::{PrivateKeyParts, PublicKeyParts};
        let pem = include_str!("../tests/fixtures/rsa2048.pem");
        let key = rsa::PrivateKey::from_pkcs1_pem(pem).expect("fixture key");
        RsaKeyMaterial {
            n: BigUint::from_bytes_be(&key.n().to_be_bytes()),
            e: BigUint::from_bytes_be(&key.e().to_be_bytes()),
            d: BigUint::from_bytes_be(&key.d().to_be_bytes()),
        }
    }

    #[test]
    fn dealer_shares_verify_and_reconstruct() {
        let material = test_material();
        let shares = dealer_share(&material, 2, 3).expect("share");
        assert_eq!(shares.len(), 3);
        let parsed: Vec<RsaShare> = shares
            .iter()
            .map(|b| RsaShare::from_bytes(b).expect("parse"))
            .collect();
        // 2-of-3 reconstruction equals Δ·d.
        let (delta, lambdas) = lagrange_scaled(&[1, 2], 3).expect("lagrange");
        let mut acc = BigInt::zero();
        for (share, lambda) in parsed.iter().zip(&lambdas) {
            acc += BigInt::from(share.d_i.clone()) * lambda;
        }
        let expected = BigInt::from(material.d.clone()) * BigInt::from(delta);
        assert_eq!(acc, expected);
    }

    #[test]
    fn tampered_share_rejected() {
        let material = test_material();
        let mut shares = dealer_share(&material, 2, 3).expect("share");
        let last = shares[0].len() - 1;
        shares[0][last] ^= 0x01;
        assert!(RsaShare::from_bytes(&shares[0]).is_err());
    }

    #[test]
    fn invalid_rosters_rejected() {
        let material = test_material();
        assert!(dealer_share(&material, 0, 3).is_err());
        assert!(dealer_share(&material, 4, 3).is_err());
    }

    #[test]
    fn key_material_round_trip() {
        let material = test_material();
        let back = RsaKeyMaterial::from_bytes(&material.to_bytes()).expect("parse");
        assert_eq!(back.n, material.n);
        assert_eq!(back.e, material.e);
        assert_eq!(back.d, material.d);
    }
}
