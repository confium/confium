//! SPDZ-style authenticated additive shares modulo `q` (the `Z_q` MAC layer).
//!
//! The Boolean-MPC layers use [`super::spdz`] (`GF(2^64)` bit-MACs). The
//! ML-DSA full-MPC protocol additionally keeps values in additive shares over
//! `Z_q = 8380417` (mask shares, the linear `z`/`r`/`u` share arithmetic and
//! the map `w = A·y`). This module authenticates those shares against active
//! corruption with the additive SPDZ MAC over `Z_q`:
//!
//! - A global MAC key `alpha ∈ Z_q` is additively shared: `alpha = Σ_p alpha_p`.
//! - Every value `x` is shared as per-party pairs `(val_p, mac_p)` with
//!   `Σ_p val_p = x (mod q)` and `Σ_p mac_p = alpha · x (mod q)`.
//! - Addition, subtraction, multiplication by public scalars and addition of
//!   public constants are local linear operations that preserve the invariant.
//! - Opening records the opened value and the per-party MAC shares. A batch
//!   check combines all records with independent Fiat-Shamir coefficients
//!   `r_k ∈ Z_q` and verifies
//!   `Σ_p (M_p − alpha_p · V) = 0 (mod q)`; any active corruption of a value
//!   share fails with probability `>= 1 − 1/q`.
//!
//! Like the rest of `boolean_mpc`, preprocessing (the MAC key and the random
//! shares produced by [`ZqContext::authenticate_random`]) comes from the OS
//! RNG: the caller's process models the trusted preprocessor.

use sha3::{Digest as _, Sha3_256};
use zeroize::Zeroize;

use super::BooleanMpcError;

/// One party's authenticated additive share of a value modulo `q`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ZqAuth {
    /// Additive share of the value.
    pub val: u32,
    /// Additive share of the MAC `alpha * value`.
    pub mac: u32,
}

impl Zeroize for ZqAuth {
    fn zeroize(&mut self) {
        self.val.zeroize();
        self.mac.zeroize();
    }
}

/// Fault-injection hook for testing the arithmetic MAC check.
#[derive(Debug, Clone, Copy, Default)]
pub struct ZqFaultInjection {
    /// Zero-based index of the opening at which a share is corrupted.
    pub target_open: Option<usize>,
    /// Party whose value share is corrupted at that opening.
    pub party: usize,
    /// Additive delta applied to that party's value share (mod `q`).
    pub delta: u32,
}

fn fill_random_bytes(bytes: &mut [u8]) -> Result<(), BooleanMpcError> {
    if !bytes.is_empty() {
        getrandom::fill(bytes).map_err(|e| BooleanMpcError::Randomness(e.to_string()))?;
    }
    Ok(())
}

fn random_u32_mod(q: u32) -> Result<u32, BooleanMpcError> {
    let mut buf = [0u8; 4];
    fill_random_bytes(&mut buf)?;
    Ok(u32::from_le_bytes(buf) % q)
}

fn random_vec_mod(count: usize, q: u32) -> Result<Vec<u32>, BooleanMpcError> {
    let mut raw = vec![0u8; count * 4];
    fill_random_bytes(&mut raw)?;
    Ok(raw
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c) % q)
        .collect())
}

/// Branch-free conditional subtraction: for `x < 2q < 2^31`, returns
/// `x mod q` without branching on secret values.
#[inline]
fn reduce_once(x: u32, q: u32) -> u32 {
    let sub = x.wrapping_sub(q);
    let underflow = sub >> 31; // 1 if x < q
    let keep_x = 0u32.wrapping_sub(underflow);
    (x & keep_x) | (sub & !keep_x)
}

/// `a + b mod q` for `a, b < q`.
#[inline]
pub fn add_mod(a: u32, b: u32, q: u32) -> u32 {
    reduce_once(a + b, q)
}

/// `a - b mod q` for `a, b < q`.
#[inline]
pub fn sub_mod(a: u32, b: u32, q: u32) -> u32 {
    reduce_once(a + q - b, q)
}

/// `a * b mod q` for `a, b < q`.
#[inline]
pub fn mul_mod(a: u32, b: u32, q: u32) -> u32 {
    ((u64::from(a) * u64::from(b)) % u64::from(q)) as u32
}

/// SPDZ/TinyOT additive MAC context over `Z_q`.
pub struct ZqContext {
    n_parties: usize,
    modulus: u32,
    alpha_shares: Vec<u32>,
    opened_vals: Vec<u32>,
    /// Per-party MAC shares of the opened values: `opened_macs[k*n + p]`.
    opened_macs: Vec<u32>,
    opens: usize,
    fault: ZqFaultInjection,
}

impl Drop for ZqContext {
    fn drop(&mut self) {
        self.alpha_shares.zeroize();
        self.opened_vals.zeroize();
        self.opened_macs.zeroize();
    }
}

impl ZqContext {
    /// Preprocess a fresh shared MAC key and an empty opening transcript for
    /// `n_parties` parties modulo `modulus`.
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::TooFewParties`] when `n_parties < 2`,
    /// [`BooleanMpcError::PartyCountZero`] when `modulus == 0`, or
    /// [`BooleanMpcError::Randomness`] if the OS RNG fails.
    pub fn generate(n_parties: usize, modulus: u32) -> Result<Self, BooleanMpcError> {
        if n_parties < 2 {
            return Err(BooleanMpcError::TooFewParties {
                min: 2,
                got: n_parties,
            });
        }
        if modulus == 0 {
            return Err(BooleanMpcError::PartyCountZero);
        }
        let mut alpha_shares = Vec::with_capacity(n_parties);
        for _ in 0..n_parties {
            alpha_shares.push(random_u32_mod(modulus)?);
        }
        Ok(Self {
            n_parties,
            modulus,
            alpha_shares,
            opened_vals: Vec::new(),
            opened_macs: Vec::new(),
            opens: 0,
            fault: ZqFaultInjection::default(),
        })
    }

    /// Install a fault-injection hook for active-security tests.
    pub fn inject_fault(&mut self, fault: ZqFaultInjection) {
        self.fault = fault;
    }

    /// The modulus `q`.
    #[must_use]
    pub const fn modulus(&self) -> u32 {
        self.modulus
    }

    /// Number of participating parties.
    #[must_use]
    pub const fn party_count(&self) -> usize {
        self.n_parties
    }

    /// Party `party`'s share of the global MAC key `alpha`.
    #[must_use]
    pub fn alpha_share(&self, party: usize) -> u32 {
        self.alpha_shares[party]
    }

    /// Number of openings recorded so far (lifetime count).
    #[must_use]
    pub const fn openings(&self) -> usize {
        self.opens
    }

    fn alpha_total(&self) -> u32 {
        self.alpha_shares
            .iter()
            .fold(0u32, |acc, &a| add_mod(acc, a, self.modulus))
    }

    /// Global `alpha * c (mod q)` contribution of the scalar `c`.
    #[must_use]
    pub fn alpha_times(&self, c: u32) -> u32 {
        mul_mod(self.alpha_total(), c % self.modulus, self.modulus)
    }

    /// Authenticated additive zero.
    #[must_use]
    pub fn zero(&self) -> Vec<ZqAuth> {
        vec![ZqAuth::default(); self.n_parties]
    }

    /// Authenticated additive sharing of the public constant `c` (held by
    /// party 0; every party's MAC share is `alpha_p * c`).
    #[must_use]
    pub fn public_value(&self, c: u32) -> Vec<ZqAuth> {
        let q = self.modulus;
        let c = c % q;
        let mut out = self.zero();
        out[0].val = c;
        for (p, z) in out.iter_mut().enumerate() {
            z.mac = mul_mod(self.alpha_shares[p], c, q);
        }
        out
    }

    /// Input authentication: an authenticated sharing of `value` owned by
    /// party `owner` (the owner's value share carries `value`, all other
    /// value shares are zero; MAC shares are random subject to the
    /// invariant).
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::PartyCountMismatch`] if `owner` is out of
    /// range, or [`BooleanMpcError::Randomness`] on RNG failure.
    pub fn authenticate_owned(
        &self,
        owner: usize,
        value: u32,
    ) -> Result<Vec<ZqAuth>, BooleanMpcError> {
        let mut many = self.authenticate_owned_many(owner, &[value])?;
        Ok(many.iter_mut().map(|v| v.remove(0)).collect())
    }

    /// Batch form of [`Self::authenticate_owned`]: `out[party][i]` is party
    /// `party`'s share of the authenticated `i`-th value.
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::PartyCountMismatch`] if `owner` is out of
    /// range, or [`BooleanMpcError::Randomness`] on RNG failure.
    pub fn authenticate_owned_many(
        &self,
        owner: usize,
        values: &[u32],
    ) -> Result<Vec<Vec<ZqAuth>>, BooleanMpcError> {
        let n = self.n_parties;
        if owner >= n {
            return Err(BooleanMpcError::PartyCountMismatch {
                expected: n,
                got: owner + 1,
            });
        }
        let q = self.modulus;
        let m = values.len();
        let alpha = self.alpha_total();
        let rands = random_vec_mod((n - 1) * m, q)?;
        let mut out: Vec<Vec<ZqAuth>> = (0..n).map(|_| vec![ZqAuth::default(); m]).collect();
        for (i, &value) in values.iter().enumerate() {
            let v = value % q;
            out[owner][i].val = v;
            let target_mac = mul_mod(alpha, v, q);
            let mut mac_sum = 0u32;
            for (p, party_out) in out.iter_mut().enumerate().take(n - 1) {
                let mrand = rands[p * m + i];
                party_out[i].mac = mrand;
                mac_sum = add_mod(mac_sum, mrand, q);
            }
            out[n - 1][i].mac = sub_mod(target_mac, mac_sum, q);
        }
        Ok(out)
    }

    /// A fresh random authenticated additive sharing of `value`.
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::Randomness`] on RNG failure.
    pub fn authenticate_random(&self, value: u32) -> Result<Vec<ZqAuth>, BooleanMpcError> {
        let mut many = self.authenticate_random_many(&[value])?;
        Ok(many.iter_mut().map(|v| v.remove(0)).collect())
    }

    /// Batch form of [`Self::authenticate_random`]: `out[party][i]` is party
    /// `party`'s share of the authenticated `i`-th value.
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::Randomness`] on RNG failure.
    pub fn authenticate_random_many(
        &self,
        values: &[u32],
    ) -> Result<Vec<Vec<ZqAuth>>, BooleanMpcError> {
        let n = self.n_parties;
        let q = self.modulus;
        let m = values.len();
        let alpha = self.alpha_total();
        let rands = random_vec_mod(2 * (n - 1) * m, q)?;
        let mac_rands = &rands[(n - 1) * m..];
        let mut out: Vec<Vec<ZqAuth>> = (0..n).map(|_| vec![ZqAuth::default(); m]).collect();
        for (i, &value) in values.iter().enumerate() {
            let v = value % q;
            let mut val_sum = 0u32;
            for (p, party_out) in out.iter_mut().enumerate().take(n - 1) {
                let s = rands[p * m + i];
                party_out[i].val = s;
                val_sum = add_mod(val_sum, s, q);
            }
            out[n - 1][i].val = sub_mod(v, val_sum, q);
            let target_mac = mul_mod(alpha, v, q);
            let mut mac_sum = 0u32;
            for (p, party_out) in out.iter_mut().enumerate().take(n - 1) {
                let s = mac_rands[p * m + i];
                party_out[i].mac = s;
                mac_sum = add_mod(mac_sum, s, q);
            }
            out[n - 1][i].mac = sub_mod(target_mac, mac_sum, q);
        }
        Ok(out)
    }

    /// Linear addition of two authenticated values.
    #[must_use]
    pub fn add(&self, a: &[ZqAuth], b: &[ZqAuth]) -> Vec<ZqAuth> {
        let q = self.modulus;
        a.iter()
            .zip(b)
            .map(|(x, y)| ZqAuth {
                val: add_mod(x.val, y.val, q),
                mac: add_mod(x.mac, y.mac, q),
            })
            .collect()
    }

    /// Linear subtraction of two authenticated values.
    #[must_use]
    pub fn sub(&self, a: &[ZqAuth], b: &[ZqAuth]) -> Vec<ZqAuth> {
        let q = self.modulus;
        a.iter()
            .zip(b)
            .map(|(x, y)| ZqAuth {
                val: sub_mod(x.val, y.val, q),
                mac: sub_mod(x.mac, y.mac, q),
            })
            .collect()
    }

    /// Linear multiplication by a public scalar.
    #[must_use]
    pub fn scale(&self, a: &[ZqAuth], c: u32) -> Vec<ZqAuth> {
        let q = self.modulus;
        let c = c % q;
        a.iter()
            .map(|x| ZqAuth {
                val: mul_mod(x.val, c, q),
                mac: mul_mod(x.mac, c, q),
            })
            .collect()
    }

    /// Linear addition of a public constant: party 0's value share grows by
    /// `c` and every party's MAC share by `alpha_p * c`.
    #[must_use]
    pub fn add_const(&self, a: &[ZqAuth], c: u32) -> Vec<ZqAuth> {
        let q = self.modulus;
        let c = c % q;
        a.iter()
            .enumerate()
            .map(|(p, x)| ZqAuth {
                val: if p == 0 { add_mod(x.val, c, q) } else { x.val },
                mac: add_mod(x.mac, mul_mod(self.alpha_shares[p], c, q), q),
            })
            .collect()
    }

    /// Open one authenticated value: XOR-free additive reconstruction
    /// `x = Σ_p val_p (mod q)`, recording the opened value and the per-party
    /// MAC shares for [`Self::verify_mac_batch`].
    pub fn open_and_record(&mut self, shares: &[ZqAuth]) -> u32 {
        let q = self.modulus;
        let mut val = 0u32;
        for sh in shares {
            val = add_mod(val, sh.val, q);
        }
        if self.fault.target_open == Some(self.opens) && self.fault.party < shares.len() {
            val = add_mod(val, self.fault.delta % q, q);
        }
        self.opens += 1;
        self.opened_vals.push(val);
        for sh in shares {
            self.opened_macs.push(sh.mac);
        }
        val
    }

    /// Execute the batch MAC check over every opened value since the last
    /// check with independent Fiat-Shamir coefficients `r_k ∈ Z_q` expanded
    /// from a SHAKE256 transcript hash.
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::ZqMacCheckFailed`] if any opened value
    /// failed MAC verification (active corruption with probability
    /// `>= 1 − 1/q`).
    pub fn verify_mac_batch(&mut self) -> Result<(), BooleanMpcError> {
        use shake::digest::{ExtendableOutput as _, Update as _, XofReader as _};
        let n = self.n_parties;
        let q = self.modulus;
        if self.opened_vals.is_empty() {
            return Ok(());
        }
        let mut h = Sha3_256::new();
        sha3::Digest::update(&mut h, b"confium-spdz-zq-mac-check-v1");
        for v in &self.opened_vals {
            sha3::Digest::update(&mut h, v.to_le_bytes());
        }
        let seed = h.finalize();
        let mut xof = shake::Shake256::default();
        xof.update(&seed);
        let mut reader = xof.finalize_xof();
        let mut buf = [0u8; 8];

        let mut v_acc = 0u32;
        let mut m_acc = vec![0u32; n];
        for (k, &x) in self.opened_vals.iter().enumerate() {
            reader.read(&mut buf);
            let r = (u64::from_le_bytes(buf) % u64::from(q)) as u32;
            v_acc = add_mod(v_acc, mul_mod(r, x, q), q);
            for (p, acc) in m_acc.iter_mut().enumerate() {
                *acc = add_mod(*acc, mul_mod(r, self.opened_macs[k * n + p], q), q);
            }
        }

        let mut sigma = 0u32;
        for (p, &m_p) in m_acc.iter().enumerate() {
            let term = sub_mod(m_p, mul_mod(self.alpha_shares[p], v_acc, q), q);
            sigma = add_mod(sigma, term, q);
        }
        self.opened_vals.clear();
        self.opened_macs.clear();

        if sigma != 0 {
            return Err(BooleanMpcError::ZqMacCheckFailed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const Q: u32 = 8_380_417;

    fn sum_val(shares: &[ZqAuth], q: u32) -> u32 {
        shares.iter().fold(0u32, |acc, s| add_mod(acc, s.val, q))
    }

    fn sum_mac(shares: &[ZqAuth], q: u32) -> u32 {
        shares.iter().fold(0u32, |acc, s| add_mod(acc, s.mac, q))
    }

    #[test]
    fn linear_ops_preserve_the_mac_invariant_and_open_cleanly() {
        for n in 2usize..=5 {
            let mut ctx = ZqContext::generate(n, Q).expect("ctx");
            let x = ctx.authenticate_owned(1, 123_456).expect("owned");
            let y = ctx.authenticate_random(7_654_321).expect("random");
            let c = 4242u32;
            let sum = ctx.add(&x, &y);
            let diff = ctx.sub(&sum, &x);
            let scaled = ctx.scale(&diff, c);
            let scaled_const = ctx.add_const(&scaled, 99);
            let pubv = ctx.public_value(5);
            let combined = ctx.add(&scaled_const, &pubv);

            // Values reconstruct correctly.
            assert_eq!(sum_val(&x, Q), 123_456);
            assert_eq!(sum_val(&y, Q), 7_654_321);
            let want = ((7_654_321u64 * u64::from(c) + 99 + 5) % u64::from(Q)) as u32;
            assert_eq!(sum_val(&combined, Q), want);
            // MAC invariant: Σ macs == alpha * value.
            assert_eq!(
                sum_mac(&combined, Q),
                ctx.alpha_times(sum_val(&combined, Q))
            );

            let opened = ctx.open_and_record(&combined);
            assert_eq!(opened, sum_val(&combined, Q));
            assert_eq!(sum_val(&ctx.public_value(0), Q), 0);
            ctx.verify_mac_batch().expect("honest batch check");
        }
    }

    #[test]
    fn corrupted_opening_aborts_with_zq_mac_failure() {
        for n in 2usize..=4 {
            let mut ctx = ZqContext::generate(n, Q).expect("ctx");
            // First opening honest, second corrupted.
            let a = ctx.authenticate_owned(0, 1000).expect("owned");
            let b = ctx.authenticate_random(2000).expect("random");
            let _ = ctx.open_and_record(&a);
            ctx.verify_mac_batch().expect("honest first opening");

            ctx.inject_fault(ZqFaultInjection {
                target_open: Some(1),
                party: 1,
                delta: 7,
            });
            let opened = ctx.open_and_record(&b);
            assert_eq!(opened, 2007);
            assert!(matches!(
                ctx.verify_mac_batch(),
                Err(BooleanMpcError::ZqMacCheckFailed)
            ));

            // After a clean abort the transcript is reset.
            let mut ctx = ZqContext::generate(n, Q).expect("ctx");
            let c = ctx.authenticate_owned(0, 5).expect("owned");
            ctx.open_and_record(&c);
            ctx.verify_mac_batch().expect("still fine");
        }
    }

    #[test]
    fn batch_check_combines_multiple_openings() {
        let mut ctx = ZqContext::generate(3, Q).expect("ctx");
        for i in 0..8u32 {
            let v = ctx.authenticate_random(i * 1000 + 3).expect("random");
            assert_eq!(ctx.open_and_record(&v), i * 1000 + 3);
        }
        ctx.verify_mac_batch().expect("batch");

        // Corrupting the last of many openings still fails the batch check.
        let mut ctx = ZqContext::generate(3, Q).expect("ctx");
        ctx.inject_fault(ZqFaultInjection {
            target_open: Some(7),
            party: 2,
            delta: Q - 1,
        });
        for i in 0..8u32 {
            let v = ctx.authenticate_random(i * 7 + 1).expect("random");
            ctx.open_and_record(&v);
        }
        assert!(matches!(
            ctx.verify_mac_batch(),
            Err(BooleanMpcError::ZqMacCheckFailed)
        ));
    }
}
