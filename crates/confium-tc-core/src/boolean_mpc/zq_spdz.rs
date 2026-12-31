//! SPDZ-style authenticated additive shares modulo `q` (the `Z_q` MAC layer).
//!
//! The Boolean-MPC layers use [`super::spdz`] (`GF(2^64)` bit-MACs). The
//! ML-DSA full-MPC protocol additionally keeps values in additive shares over
//! `Z_q = 8380417` (mask shares, the linear `z`/`r`/`u` share arithmetic and
//! the map `w = A·y`). This module authenticates those shares against active
//! corruption with the additive SPDZ MAC over `Z_q`:
//!
//! - A global MAC key `alpha ∈ Z_q` is shared as the values at `x_p = p + 1`
//!   of a random degree-1 polynomial with constant term `alpha`.
//! - Every value `x` is shared as per-party pairs `(val_p, mac_p)` with
//!   `Σ_p val_p = x (mod q)` and `mac_p = alpha · x + b · x_p` for one random
//!   slope `b` (a degree-1 Shamir/Reed-Solomon sharing of the MAC).
//! - Addition, subtraction, multiplication by public scalars and addition of
//!   public constants are local linear operations that preserve the invariant.
//! - Opening records the opened value and the per-party MAC shares. A batch
//!   check combines all records with independent Fiat-Shamir coefficients
//!   `r_k ∈ Z_q` and verifies that the degree-1 MAC polynomial through the
//!   per-party evaluations has constant term `alpha · V`; any active
//!   corruption of a value share fails with probability `>= 1 − 1/q`. On
//!   failure the single corrupt MAC share is located for `n >= 3` (requires
//!   prime `q`) and reported in `ZqMacCheckFailed { parties }`.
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
    /// Party whose share is corrupted at that opening.
    pub party: usize,
    /// Additive delta applied to that party's value (or MAC) share (mod `q`).
    pub delta: u32,
    /// When true, corrupt `party`'s MAC share of the opened record instead of
    /// the opened value (models a cheating party; identified for `n >= 3`).
    pub corrupt_mac: bool,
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

/// Modular exponentiation `base^exp mod q` (public exponent).
fn pow_mod(mut base: u32, mut exp: u32, q: u32) -> u32 {
    let mut res = 1u32;
    while exp > 0 {
        if exp & 1 == 1 {
            res = mul_mod(res, base, q);
        }
        base = mul_mod(base, base, q);
        exp >>= 1;
    }
    res
}

/// Multiplicative inverse modulo the prime `q` (`a^(q-2) mod q`).
fn inv_mod(a: u32, q: u32) -> u32 {
    pow_mod(a, q - 2, q)
}

/// Public evaluation point `x_p = p + 1` of party `p` for the degree-1
/// Shamir/Reed-Solomon MAC sharing.
#[inline]
fn q_point(p: usize) -> u32 {
    p as u32 + 1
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
        let alpha = random_u32_mod(modulus)?;
        let alpha_slope = random_u32_mod(modulus)?;
        let alpha_shares: Vec<u32> = (0..n_parties)
            .map(|p| add_mod(alpha, mul_mod(alpha_slope, q_point(p), modulus), modulus))
            .collect();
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

    /// Build an n-party context (`n >= 2`) from distributed preprocessing key
    /// shares (per-party degree-1 `Z_q` alpha shares at the public points
    /// `x_p = p + 1`, e.g. from [`super::ot_n::preprocess_n_party`] for
    /// `n >= 3` or [`super::ot::authenticated_dabits_two_party`] for `n = 2`)
    /// instead of the OS-RNG generator [`Self::generate`].
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::PartyCountZero`] for a zero modulus, or
    /// [`BooleanMpcError::TooFewParties`] when fewer than two shares are
    /// supplied.
    pub fn from_preprocessed(
        alpha_shares: Vec<u32>,
        modulus: u32,
    ) -> Result<Self, BooleanMpcError> {
        if modulus == 0 {
            return Err(BooleanMpcError::PartyCountZero);
        }
        let n_parties = alpha_shares.len();
        if n_parties < 2 {
            return Err(BooleanMpcError::TooFewParties {
                min: 2,
                got: n_parties,
            });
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

    /// Build a two-party context from distributed preprocessing key shares
    /// (degree-1 `Z_q` alpha shares, e.g. from
    /// [`super::ot::authenticated_dabits_two_party`] via
    /// [`super::ot::AuthDaBitKey::zq_alpha_shares`]) instead of the OS-RNG
    /// generator [`Self::generate`].
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::PartyCountZero`] for a zero modulus.
    pub fn from_preprocessed_two_party(
        alpha_shares: [u32; 2],
        modulus: u32,
    ) -> Result<Self, BooleanMpcError> {
        Self::from_preprocessed(alpha_shares.to_vec(), modulus)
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
        // Evaluate the degree-1 key polynomial at 0 from parties 0 and 1
        // (x_0 = 1, x_1 = 2): λ_0 = 2, λ_1 = −1, so alpha = 2·a_0 − a_1.
        let q = self.modulus;
        sub_mod(mul_mod(2, self.alpha_shares[0], q), self.alpha_shares[1], q)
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
        let slopes = random_vec_mod(m, q)?;
        let mut out: Vec<Vec<ZqAuth>> = (0..n).map(|_| vec![ZqAuth::default(); m]).collect();
        for (i, &value) in values.iter().enumerate() {
            let v = value % q;
            out[owner][i].val = v;
            let target_mac = mul_mod(alpha, v, q);
            for (p, party_out) in out.iter_mut().enumerate() {
                party_out[i].mac = add_mod(target_mac, mul_mod(slopes[i], q_point(p), q), q);
            }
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
        let rands = random_vec_mod((n - 1) * m, q)?;
        let slopes = random_vec_mod(m, q)?;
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
            for (p, party_out) in out.iter_mut().enumerate() {
                party_out[i].mac = add_mod(target_mac, mul_mod(slopes[i], q_point(p), q), q);
            }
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
        let faulted = self.fault.target_open == Some(self.opens) && self.fault.party < shares.len();
        if faulted && !self.fault.corrupt_mac {
            val = add_mod(val, self.fault.delta % q, q);
        }
        self.opens += 1;
        self.opened_vals.push(val);
        for (p, sh) in shares.iter().enumerate() {
            let mut mac = sh.mac;
            if faulted && self.fault.corrupt_mac && p == self.fault.party {
                mac = add_mod(mac, self.fault.delta % q, q);
            }
            self.opened_macs.push(mac);
        }
        val
    }

    /// Execute the batch MAC check over every opened value since the last
    /// check with independent Fiat-Shamir coefficients `r_k ∈ Z_q` expanded
    /// from a SHAKE256 transcript hash.
    ///
    /// The batch MAC evaluations must lie on a degree-1 polynomial in `x_p`
    /// whose constant term is `alpha · V`. On failure the single corrupt MAC
    /// share is located for `n >= 3` and reported in
    /// [`BooleanMpcError::ZqMacCheckFailed`] (empty `parties` when a
    /// corrupted opened value, `n = 2`, or multiple corrupt shares make the
    /// fault unattributable).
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
        sha3::Digest::update(&mut h, b"confium-spdz-zq-mac-check-v2");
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
        let target = mul_mod(self.alpha_total(), v_acc, q);
        let offenders = locate_zq_fault(&m_acc, target, q);
        self.opened_vals.clear();
        self.opened_macs.clear();

        match offenders {
            None => Ok(()),
            Some(parties) => Err(BooleanMpcError::ZqMacCheckFailed { parties }),
        }
    }
}

/// Check the degree-1 MAC polynomial `M_p = target + slope * x_p` against
/// the per-party batch MAC evaluations `m_acc` modulo a prime `q`. Returns
/// `None` when consistent; otherwise `Some(parties)` with the located
/// offender indices (empty when unattributable).
fn locate_zq_fault(m_acc: &[u32], target: u32, q: u32) -> Option<Vec<usize>> {
    let n = m_acc.len();
    if n < 2 {
        return Some(Vec::new());
    }
    let on_line =
        |slope: u32, p: usize| m_acc[p] == add_mod(target, mul_mod(slope, q_point(p), q), q);
    // Points x_0 = 1, x_1 = 2: M_1 - M_0 = slope.
    let slope01 = sub_mod(m_acc[1], m_acc[0], q);
    if (0..n).all(|p| on_line(slope01, p)) {
        return None;
    }
    if n >= 3 {
        for i in 0..n {
            for j in (i + 1)..n {
                let dx = sub_mod(q_point(i), q_point(j), q);
                let slope = mul_mod(sub_mod(m_acc[i], m_acc[j], q), inv_mod(dx, q), q);
                let constant = sub_mod(m_acc[i], mul_mod(slope, q_point(i), q), q);
                if constant != target {
                    continue;
                }
                let valid =
                    |p: usize| m_acc[p] == add_mod(target, mul_mod(slope, q_point(p), q), q);
                let offenders: Vec<usize> = (0..n).filter(|&p| !valid(p)).collect();
                if offenders.len() <= 1 {
                    return Some(offenders);
                }
            }
        }
    }
    Some(Vec::new())
}

/// Per-party Fiat–Shamir batch MAC-check contribution
/// `σ_p = M_p − α_p · V (mod q)`: `M_p` is the party's weighted MAC-share sum
/// over its opened-value transcript (`own_macs` aligned with the public
/// opened values `vals`), `V` the weighted sum of the opened values, and
/// `alpha_share` the party's degree-1 `Z_q` MAC key share (`α_p = α + s·x_p`).
///
/// The Fiat–Shamir coefficients are derived from `vals` exactly as in
/// [`ZqContext::verify_mac_batch`]. Honest contributions lie on a degree-1
/// line through the origin (`σ_p = s · x_p`, `x_p = p + 1`); check the
/// revealed contributions of all parties with [`check_zq_sigma_line`].
#[must_use]
pub fn zq_mac_check_sigma(vals: &[u32], own_macs: &[u32], alpha_share: u32, modulus: u32) -> u32 {
    use shake::digest::{ExtendableOutput as _, Update as _, XofReader as _};
    debug_assert_eq!(vals.len(), own_macs.len());
    let q = modulus;
    let mut h = Sha3_256::new();
    sha3::Digest::update(&mut h, b"confium-spdz-zq-mac-check-v2");
    for v in vals {
        sha3::Digest::update(&mut h, v.to_le_bytes());
    }
    let seed = h.finalize();
    let mut xof = shake::Shake256::default();
    xof.update(&seed);
    let mut reader = xof.finalize_xof();
    let mut buf = [0u8; 8];
    let mut v_acc = 0u32;
    let mut m_acc = 0u32;
    for (&x, &mac) in vals.iter().zip(own_macs) {
        reader.read(&mut buf);
        let r = (u64::from_le_bytes(buf) % u64::from(q)) as u32;
        v_acc = add_mod(v_acc, mul_mod(r, x, q), q);
        m_acc = add_mod(m_acc, mul_mod(r, mac, q), q);
    }
    sub_mod(m_acc, mul_mod(alpha_share, v_acc, q), q)
}

/// Check the `n` revealed `Z_q` MAC-check contributions `σ_p` against the
/// degree-1 line through the origin `σ_p = s · x_p (mod q)` (`x_p = p + 1`).
///
/// On failure returns `Err(Some(p))` when party `p` is the single located
/// offender (`n >= 3`), `Err(None)` when the fault is unattributable
/// (`n = 2`, a corrupted opened value, or several corrupt shares).
///
/// # Errors
///
/// Returns `Err(offender)` describing the located corrupt party, if any.
pub fn check_zq_sigma_line(sigmas: &[u32], modulus: u32) -> std::result::Result<(), Option<usize>> {
    let q = modulus;
    let n = sigmas.len();
    if n < 2 {
        return Err(None);
    }
    if n == 2 {
        if mul_mod(2, sigmas[0], q) == sigmas[1] {
            return Ok(());
        }
        return Err(None);
    }
    for i in 0..n {
        for j in (i + 1)..n {
            // Collinear with the origin: σ_i · x_j == σ_j · x_i (mod q).
            if mul_mod(sigmas[i], q_point(j), q) != mul_mod(sigmas[j], q_point(i), q) {
                continue;
            }
            let slope = mul_mod(sigmas[i], inv_mod(q_point(i), q), q);
            let offenders: Vec<usize> = (0..n)
                .filter(|&p| sigmas[p] != mul_mod(slope, q_point(p), q))
                .collect();
            if offenders.is_empty() {
                return Ok(());
            }
            if offenders.len() == 1 {
                return Err(Some(offenders[0]));
            }
        }
    }
    Err(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    const Q: u32 = 8_380_417;

    fn sum_val(shares: &[ZqAuth], q: u32) -> u32 {
        shares.iter().fold(0u32, |acc, s| add_mod(acc, s.val, q))
    }

    /// Evaluate the degree-1 MAC polynomial at 0 from parties 0 and 1
    /// (x_0 = 1, x_1 = 2): 2·m_0 − m_1 mod q.
    fn interp0(macs: &[u32], q: u32) -> u32 {
        sub_mod(mul_mod(2, macs[0], q), macs[1], q)
    }

    fn check_mac_invariant(ctx: &ZqContext, shares: &[ZqAuth]) {
        let q = ctx.modulus();
        let macs: Vec<u32> = shares.iter().map(|s| s.mac).collect();
        let target = interp0(&macs, q);
        assert_eq!(target, ctx.alpha_times(sum_val(shares, q)));
        // Every share must lie on the same degree-1 polynomial.
        let slope = sub_mod(macs[1], macs[0], q);
        for (p, &m) in macs.iter().enumerate() {
            assert_eq!(m, add_mod(target, mul_mod(slope, q_point(p), q), q));
        }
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
            // MAC invariant: the degree-1 MAC polynomial has constant term
            // alpha * value and every share lies on it.
            check_mac_invariant(&ctx, &combined);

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
                corrupt_mac: false,
            });
            let opened = ctx.open_and_record(&b);
            assert_eq!(opened, 2007);
            assert!(matches!(
                ctx.verify_mac_batch(),
                Err(BooleanMpcError::ZqMacCheckFailed { .. })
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
            corrupt_mac: false,
        });
        for i in 0..8u32 {
            let v = ctx.authenticate_random(i * 7 + 1).expect("random");
            ctx.open_and_record(&v);
        }
        assert!(matches!(
            ctx.verify_mac_batch(),
            Err(BooleanMpcError::ZqMacCheckFailed { .. })
        ));
    }

    #[test]
    fn corrupted_zq_mac_share_is_identified_for_three_or_more_parties() {
        for n in 3usize..=5 {
            for cheater in 0..n {
                let mut ctx = ZqContext::generate(n, Q).expect("ctx");
                ctx.inject_fault(ZqFaultInjection {
                    target_open: Some(0),
                    party: cheater,
                    delta: 7,
                    corrupt_mac: true,
                });
                let v = ctx.authenticate_random(1234).expect("random");
                assert_eq!(ctx.open_and_record(&v), 1234);
                match ctx.verify_mac_batch() {
                    Err(BooleanMpcError::ZqMacCheckFailed { parties }) => {
                        assert_eq!(parties, vec![cheater], "n={n}");
                    }
                    other => panic!("expected ZqMacCheckFailed, got {other:?}"),
                }
            }
        }
    }

    #[test]
    fn corrupted_opened_value_and_two_party_are_not_attributed() {
        // Two parties cannot identify one of two (information-theoretic).
        let mut ctx = ZqContext::generate(2, Q).expect("ctx");
        ctx.inject_fault(ZqFaultInjection {
            target_open: Some(0),
            party: 0,
            delta: 1,
            corrupt_mac: true,
        });
        let v = ctx.authenticate_random(55).expect("random");
        ctx.open_and_record(&v);
        match ctx.verify_mac_batch() {
            Err(BooleanMpcError::ZqMacCheckFailed { parties }) => assert!(parties.is_empty()),
            other => panic!("expected ZqMacCheckFailed, got {other:?}"),
        }

        // A corrupted opened value (no MAC-share outlier) is unattributed
        // even for n >= 3.
        let mut ctx = ZqContext::generate(4, Q).expect("ctx");
        ctx.inject_fault(ZqFaultInjection {
            target_open: Some(0),
            party: 1,
            delta: 9,
            corrupt_mac: false,
        });
        let v = ctx.authenticate_random(55).expect("random");
        ctx.open_and_record(&v);
        match ctx.verify_mac_batch() {
            Err(BooleanMpcError::ZqMacCheckFailed { parties }) => assert!(parties.is_empty()),
            other => panic!("expected ZqMacCheckFailed, got {other:?}"),
        }
    }
}
