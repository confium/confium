//! Threshold MAYO protocol (ePrint 2026/710 upgraded to NIST Round 3 MAYO).
//!
//! Secret key `(O, L)` is Shamir-shared over `GF(16)` across `1..=N` (`N <= 15`)
//! with threshold `T`. Offline preprocessing generates message-independent
//! vinegar shares, blinding matrices `(R, S, r)`, precomputed `(O_blk*S, V+O_blk*r)`,
//! and two Beaver matrix triples over `GF(16)`. Online signing runs 4 rounds over
//! any `T`-subset `S` with explicit `salt`, solving `R * A * S * x_tilde = R * (y - A * r)`
//! obliviously without ever reconstructing `O`, `L`, `V`, `A`, `y`, `R`, `S`, or `r`,
//! and emits a byte-standard NIST Round 3 MAYO signature.

use zeroize::Zeroize;

use crate::error::{Error, Result};
use crate::gf16::{
    add, encode_nibbles, lagrange_coefficients, mat_mul, mat_vec_mul, mul, mul_limb, mvec_add,
    mvec_mul_add, random_invertible_matrix, random_vec, shamir_share_limbs, shamir_share_slice,
    solve_linear_system, validate_roster, vec_add,
};
use crate::mayo::{
    ExpandedSecretKey, compute_a_matrix, derive_t_and_lambda, expand_secret_key, verify, whip_grid,
};
use crate::params::{ParamSet, Params};

/// One party's threshold MAYO key share over `GF(16)`.
///
/// Dropping this value zeroizes the Shamir shares of `O` and `L`.
pub struct MayoKeyShare {
    params: Params,
    threshold: usize,
    party_count: usize,
    party_index: u8,
    cpk: Vec<u8>,
    o_share: Vec<u8>,
    l_share: Vec<u64>,
}

impl MayoKeyShare {
    /// Parameter set.
    #[must_use]
    pub const fn param_set(&self) -> ParamSet {
        self.params.set
    }

    /// 1-based Shamir party index in `1..=15`.
    #[must_use]
    pub const fn party_index(&self) -> u8 {
        self.party_index
    }

    /// Threshold `T`.
    #[must_use]
    pub const fn threshold(&self) -> usize {
        self.threshold
    }

    /// Party count `N`.
    #[must_use]
    pub const fn party_count(&self) -> usize {
        self.party_count
    }

    /// Standard NIST Round 3 compact public key.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.cpk
    }
}

impl Drop for MayoKeyShare {
    fn drop(&mut self) {
        self.o_share.zeroize();
        self.l_share.zeroize();
    }
}

/// Output of [`dealer_keygen`] or [`dealer_share_existing`].
pub struct DealerOutput {
    /// Standard NIST Round 3 compact public key (`seed_pk || packed_P3`).
    pub public_key: Vec<u8>,
    /// Per-party key shares (`shares[i]` has `party_index = i + 1`).
    pub shares: Vec<MayoKeyShare>,
    /// Dealer's expanded secret material kept only for offline presignature
    /// generation (drop/zeroize once preprocessing completes).
    pub preprocessing_context: PreprocessingContext,
}

/// Dealer context for generating offline presignature batches. Zeroized on drop.
pub struct PreprocessingContext {
    esk: ExpandedSecretKey,
    threshold: usize,
    party_count: usize,
}

impl PreprocessingContext {
    /// Parameter set.
    #[must_use]
    pub const fn param_set(&self) -> ParamSet {
        self.esk.params.set
    }

    /// Standard compact public key.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.esk.cpk
    }
}

/// Single-use offline presignature tuple for one party.
///
/// Intentionally not `Clone` so each vinegar/blinding/Beaver tuple is consumed
/// at most once; all secret vectors/matrices are zeroized on drop.
pub struct PresignatureShare {
    params: Params,
    threshold: usize,
    party_count: usize,
    party_index: u8,
    id: [u8; 16],
    v_share: Vec<u8>,
    m_base_share: Vec<u64>,
    vpv_base_share: Vec<u64>,
    r_mat_share: Vec<u8>,
    s_mat_share: Vec<u8>,
    r_vec_share: Vec<u8>,
    os_share: Vec<u8>,
    v_plus_or_share: Vec<u8>,
    // Beaver triple 1: `(m x ko) * (ko x (ko + 1))`
    u1_share: Vec<u8>,
    w1_share: Vec<u8>,
    z1_share: Vec<u8>,
    // Beaver triple 2: `(m x m) * (m x (ko + 1))`
    u2_share: Vec<u8>,
    w2_share: Vec<u8>,
    z2_share: Vec<u8>,
}

impl PresignatureShare {
    /// Presignature identifier binding all parties' shares together.
    #[must_use]
    pub const fn id(&self) -> &[u8; 16] {
        &self.id
    }

    /// 1-based party index.
    #[must_use]
    pub const fn party_index(&self) -> u8 {
        self.party_index
    }
}

impl Drop for PresignatureShare {
    fn drop(&mut self) {
        self.v_share.zeroize();
        self.m_base_share.zeroize();
        self.vpv_base_share.zeroize();
        self.r_mat_share.zeroize();
        self.s_mat_share.zeroize();
        self.r_vec_share.zeroize();
        self.os_share.zeroize();
        self.v_plus_or_share.zeroize();
        self.u1_share.zeroize();
        self.w1_share.zeroize();
        self.z1_share.zeroize();
        self.u2_share.zeroize();
        self.w2_share.zeroize();
        self.z2_share.zeroize();
    }
}

/// Generate a fresh standard NIST Round 3 MAYO keypair and Shamir-share `(O, L)`
/// over `GF(16)` with threshold `threshold` across `party_count` (`<= 15`).
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] or [`Error::Randomness`].
pub fn dealer_keygen(set: ParamSet, threshold: usize, party_count: usize) -> Result<DealerOutput> {
    validate_roster(threshold, party_count)?;
    let mut csk = vec![0u8; set.params().csk_bytes];
    getrandom::fill(&mut csk).map_err(|e| Error::Randomness(e.to_string()))?;
    let out = dealer_share_existing(set, &csk, threshold, party_count);
    csk.zeroize();
    out
}

/// Shamir-share an existing NIST Round 3 MAYO compact secret key (`csk`) over
/// `GF(16)`; the aggregate public key is unchanged.
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`], [`Error::InvalidLength`], or [`Error::Randomness`].
pub fn dealer_share_existing(
    set: ParamSet,
    csk: &[u8],
    threshold: usize,
    party_count: usize,
) -> Result<DealerOutput> {
    validate_roster(threshold, party_count)?;
    let esk = expand_secret_key(set, csk)?;
    let o_shares = shamir_share_slice(&esk.o_mat, threshold, party_count)?;
    let l_shares = shamir_share_limbs(&esk.l_mat, threshold, party_count)?;

    let public_key = esk.cpk.clone();
    let shares = o_shares
        .into_iter()
        .zip(l_shares)
        .enumerate()
        .map(|(i, (o_share, l_share))| MayoKeyShare {
            params: esk.params,
            threshold,
            party_count,
            party_index: (i + 1) as u8,
            cpk: public_key.clone(),
            o_share,
            l_share,
        })
        .collect();

    Ok(DealerOutput {
        public_key,
        shares,
        preprocessing_context: PreprocessingContext {
            esk,
            threshold,
            party_count,
        },
    })
}

/// Run offline, message-independent Threshold MAYO preprocessing to generate
/// `count` single-use presignature tuples per party.
///
/// Plaintext vinegar vectors, blinding matrices `(R, S, r)`, and Beaver triple
/// factors are zeroized immediately after Shamir-sharing.
///
/// # Errors
///
/// Returns [`Error::Randomness`] if the OS RNG fails.
pub fn preprocess_presignatures(
    ctx: &PreprocessingContext,
    count: usize,
) -> Result<Vec<Vec<PresignatureShare>>> {
    let p = &ctx.esk.params;
    let t = ctx.threshold;
    let n = ctx.party_count;
    let limbs = p.m_vec_limbs;
    let ko = p.ko();
    let kv = p.kv();
    let rhs_cols = ko + 1;

    let mut per_party: Vec<Vec<PresignatureShare>> =
        (0..n).map(|_| Vec::with_capacity(count)).collect();

    for _ in 0..count {
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).map_err(|e| Error::Randomness(e.to_string()))?;

        // Fresh vinegar V (`k x v`) and precomputed quadratic/bilinear terms.
        let mut v_mat = random_vec(kv)?;
        let mut m_base = compute_v_times_l(p, &v_mat, &ctx.esk.l_mat);
        let mut vpv_base = compute_vp1v(p, &v_mat, &ctx.esk.p1);

        // Random invertible blinding matrices R (`m x m`), S (`ko x ko`) and mask r (`ko`).
        let mut r_mat = random_invertible_matrix(p.m)?;
        let mut s_mat = random_invertible_matrix(ko)?;
        let mut r_vec = random_vec(ko)?;

        // Precompute `OS = diag(O, ..., O) * S` (`kv x ko`) and `V + diag(O, ..., O) * r` (`kv`).
        let mut os = vec![0u8; kv * ko];
        for blk in 0..p.k {
            let s_blk = &s_mat[blk * p.o * ko..(blk + 1) * p.o * ko];
            let prod = mat_mul(&ctx.esk.o_mat, s_blk, p.v, p.o, ko);
            os[blk * p.v * ko..(blk + 1) * p.v * ko].copy_from_slice(&prod);
        }
        let mut v_plus_or = v_mat.clone();
        for blk in 0..p.k {
            let r_blk = &r_vec[blk * p.o..(blk + 1) * p.o];
            let prod = mat_vec_mul(&ctx.esk.o_mat, r_blk, p.v, p.o);
            for i in 0..p.v {
                v_plus_or[blk * p.v + i] ^= prod[i];
            }
        }

        // Two Beaver matrix triples over GF(16).
        let mut u1 = random_vec(p.m * ko)?;
        let mut w1 = random_vec(ko * rhs_cols)?;
        let mut z1 = mat_mul(&u1, &w1, p.m, ko, rhs_cols);

        let mut u2 = random_vec(p.m * p.m)?;
        let mut w2 = random_vec(p.m * rhs_cols)?;
        let mut z2 = mat_mul(&u2, &w2, p.m, p.m, rhs_cols);

        let v_sh = shamir_share_slice(&v_mat, t, n)?;
        let mb_sh = shamir_share_limbs(&m_base, t, n)?;
        let vpv_sh = shamir_share_limbs(&vpv_base, t, n)?;
        let rmat_sh = shamir_share_slice(&r_mat, t, n)?;
        let smat_sh = shamir_share_slice(&s_mat, t, n)?;
        let rvec_sh = shamir_share_slice(&r_vec, t, n)?;
        let os_sh = shamir_share_slice(&os, t, n)?;
        let v_plus_or_sh = shamir_share_slice(&v_plus_or, t, n)?;
        let u1_sh = shamir_share_slice(&u1, t, n)?;
        let w1_sh = shamir_share_slice(&w1, t, n)?;
        let z1_sh = shamir_share_slice(&z1, t, n)?;
        let u2_sh = shamir_share_slice(&u2, t, n)?;
        let w2_sh = shamir_share_slice(&w2, t, n)?;
        let z2_sh = shamir_share_slice(&z2, t, n)?;

        v_mat.zeroize();
        m_base.zeroize();
        vpv_base.zeroize();
        r_mat.zeroize();
        s_mat.zeroize();
        r_vec.zeroize();
        os.zeroize();
        v_plus_or.zeroize();
        u1.zeroize();
        w1.zeroize();
        z1.zeroize();
        u2.zeroize();
        w2.zeroize();
        z2.zeroize();

        debug_assert_eq!(mb_sh[0].len(), p.k * p.o * limbs);
        for party in 0..n {
            per_party[party].push(PresignatureShare {
                params: *p,
                threshold: t,
                party_count: n,
                party_index: (party + 1) as u8,
                id,
                v_share: v_sh[party].clone(),
                m_base_share: mb_sh[party].clone(),
                vpv_base_share: vpv_sh[party].clone(),
                r_mat_share: rmat_sh[party].clone(),
                s_mat_share: smat_sh[party].clone(),
                r_vec_share: rvec_sh[party].clone(),
                os_share: os_sh[party].clone(),
                v_plus_or_share: v_plus_or_sh[party].clone(),
                u1_share: u1_sh[party].clone(),
                w1_share: w1_sh[party].clone(),
                z1_share: z1_sh[party].clone(),
                u2_share: u2_sh[party].clone(),
                w2_share: w2_sh[party].clone(),
                z2_share: z2_sh[party].clone(),
            });
        }
    }

    Ok(per_party)
}

/// Broadcast message from Online Round 1 (Beaver masks for `A * [S | r]`).
#[derive(Debug, Clone)]
pub struct Round1Message {
    /// 1-based party index.
    pub party_index: u8,
    /// `D1_p = A_p - U1_p` (`m x ko`).
    pub d1: Vec<u8>,
    /// `E1_p = [S_p | r_p] - W1_p` (`ko x (ko + 1)`).
    pub e1: Vec<u8>,
}

/// Broadcast message from Online Round 2 (Beaver masks for `R * [AS | y - Ar]`).
#[derive(Debug, Clone)]
pub struct Round2Message {
    /// 1-based party index.
    pub party_index: u8,
    /// `D2_p = R_p - U2_p` (`m x m`).
    pub d2: Vec<u8>,
    /// `E2_p = [AS_p | y_p - Ar_p] - W2_p` (`m x (ko + 1)`).
    pub e2: Vec<u8>,
}

/// Broadcast message from Online Round 3 (additive share of masked system `(R*A*S, R*(y - A*r))`).
#[derive(Debug, Clone)]
pub struct Round3Message {
    /// 1-based party index.
    pub party_index: u8,
    /// Share of `A_tilde = R * A * S` (`m x ko`).
    pub a_tilde_share: Vec<u8>,
    /// Share of `y_tilde = R * (y - A * r)` (`m`).
    pub y_tilde_share: Vec<u8>,
}

/// Broadcast message from Online Round 4 (additive shares of the public signature `s = [v + Ox | x]`).
#[derive(Debug, Clone)]
pub struct Round4Message {
    /// 1-based party index.
    pub party_index: u8,
    /// Share of oil coordinates `x = S * x_tilde + r` (`k * o`).
    pub x_share: Vec<u8>,
    /// Share of vinegar coordinates `s_vin = (V + O_blk*r) + (O_blk*S) * x_tilde` (`k * v`).
    pub s_vin_share: Vec<u8>,
}

/// Per-party state machine for one 4-round online Threshold MAYO signing attempt.
///
/// Consumes its [`PresignatureShare`] on creation and zeroizes all additive
/// shares on drop.
pub struct OnlineSigner {
    params: Params,
    party_index: u8,
    is_first: bool,
    y_add: Vec<u8>,
    r_mat_add: Vec<u8>,
    s_mat_add: Vec<u8>,
    r_vec_add: Vec<u8>,
    os_add: Vec<u8>,
    v_plus_or_add: Vec<u8>,
    u1_add: Vec<u8>,
    w1_add: Vec<u8>,
    z1_add: Vec<u8>,
    u2_add: Vec<u8>,
    w2_add: Vec<u8>,
    z2_add: Vec<u8>,
}

impl Drop for OnlineSigner {
    fn drop(&mut self) {
        self.y_add.zeroize();
        self.r_mat_add.zeroize();
        self.s_mat_add.zeroize();
        self.r_vec_add.zeroize();
        self.os_add.zeroize();
        self.v_plus_or_add.zeroize();
        self.u1_add.zeroize();
        self.w1_add.zeroize();
        self.z1_add.zeroize();
        self.u2_add.zeroize();
        self.w2_add.zeroize();
        self.z2_add.zeroize();
    }
}

impl OnlineSigner {
    /// Start Online Round 1 for participant `key` with explicit `salt`,
    /// consuming `presig` by value. `participants` is the sorted list of
    /// `T` distinct 1-based party indices taking part in this signing session.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`], [`Error::InvalidConfig`], or [`Error::Mismatch`].
    pub fn start_round1(
        key: &MayoKeyShare,
        presig: PresignatureShare,
        participants: &[u8],
        message: &[u8],
        salt: &[u8],
    ) -> Result<(Self, Round1Message)> {
        let p = key.params;
        if salt.len() != p.salt_bytes {
            return Err(Error::InvalidLength {
                kind: "salt",
                expected: p.salt_bytes,
                got: salt.len(),
            });
        }
        if presig.params.set != p.set
            || presig.party_index != key.party_index
            || presig.threshold != key.threshold
            || presig.party_count != key.party_count
        {
            return Err(Error::Mismatch("presignature does not match key share"));
        }
        if participants.len() != key.threshold {
            return Err(Error::BelowThreshold {
                have: participants.len(),
                need: key.threshold,
            });
        }

        let pos = participants
            .iter()
            .position(|&x| x == key.party_index)
            .ok_or(Error::Mismatch("signer not in participant list"))?;
        let lambdas = lagrange_coefficients(participants)?;
        let lam = lambdas[pos];
        let is_first = pos == 0;

        // Convert Shamir shares -> additive shares for subset `participants` in 0 rounds.
        let scale_vec = |s: &[u8]| -> Vec<u8> { s.iter().map(|&b| mul(lam, b)).collect() };
        let scale_limbs = |s: &[u64]| -> Vec<u64> { s.iter().map(|&w| mul_limb(lam, w)).collect() };

        let mut o_add = scale_vec(&key.o_share);
        let mut v_add = scale_vec(&presig.v_share);
        let mut m_add = scale_limbs(&presig.m_base_share);
        let mut vpv_add = scale_limbs(&presig.vpv_base_share);
        let r_mat_add = scale_vec(&presig.r_mat_share);
        let s_mat_add = scale_vec(&presig.s_mat_share);
        let r_vec_add = scale_vec(&presig.r_vec_share);
        let os_add = scale_vec(&presig.os_share);
        let v_plus_or_add = scale_vec(&presig.v_plus_or_share);
        let u1_add = scale_vec(&presig.u1_share);
        let w1_add = scale_vec(&presig.w1_share);
        let z1_add = scale_vec(&presig.z1_share);
        let u2_add = scale_vec(&presig.u2_share);
        let w2_add = scale_vec(&presig.w2_share);
        let z2_add = scale_vec(&presig.z2_share);
        drop(presig);

        // Fold Round 3 public `(t, lambda)` into additive shares locally.
        let (t_vec, lambda) = derive_t_and_lambda(&p, message, salt);
        let limbs = p.m_vec_limbs;

        // VPV[i, 0] += sum_{r=0..v} V_add[i, r] * lambda[r].
        for i in 0..p.k {
            let dst = &mut vpv_add[(i * p.k) * limbs..(i * p.k + 1) * limbs];
            for r in 0..p.v {
                mvec_mul_add(&lambda[r * limbs..(r + 1) * limbs], v_add[i * p.v + r], dst);
            }
        }
        // M[0, c] += sum_{r=0..v} O_add[r, c] * lambda[r] + (if is_first { lambda[v + c] } else { 0 }).
        for c in 0..p.o {
            let dst = &mut m_add[c * limbs..(c + 1) * limbs];
            for r in 0..p.v {
                mvec_mul_add(&lambda[r * limbs..(r + 1) * limbs], o_add[r * p.o + c], dst);
            }
            if is_first {
                mvec_add(&lambda[(p.v + c) * limbs..(p.v + c + 1) * limbs], dst);
            }
        }

        let mut a_add = compute_a_matrix(&p, &m_add);
        let mut y_add = whip_grid(&p, &vpv_add);
        if is_first {
            for (dst, &tv) in y_add.iter_mut().zip(&t_vec) {
                *dst = add(*dst, tv);
            }
        }

        o_add.zeroize();
        v_add.zeroize();
        m_add.zeroize();
        vpv_add.zeroize();

        // Pack `[S_add | r_add]` (`ko x (ko + 1)`) and emit Beaver masks `(D1, E1)`.
        let ko = p.ko();
        let rhs_cols = ko + 1;
        let mut sr_add = vec![0u8; ko * rhs_cols];
        for row in 0..ko {
            sr_add[row * rhs_cols..row * rhs_cols + ko]
                .copy_from_slice(&s_mat_add[row * ko..(row + 1) * ko]);
            sr_add[row * rhs_cols + ko] = r_vec_add[row];
        }

        let d1 = vec_add(&a_add, &u1_add);
        let e1 = vec_add(&sr_add, &w1_add);
        a_add.zeroize();
        sr_add.zeroize();

        let msg = Round1Message {
            party_index: key.party_index,
            d1,
            e1,
        };
        let state = Self {
            params: p,
            party_index: key.party_index,
            is_first,
            y_add,
            r_mat_add,
            s_mat_add,
            r_vec_add,
            os_add,
            v_plus_or_add,
            u1_add,
            w1_add,
            z1_add,
            u2_add,
            w2_add,
            z2_add,
        };
        Ok((state, msg))
    }

    /// Execute Online Round 2: combine all Round 1 Beaver masks to obtain additive
    /// share of `[A*S | y - A*r]` and emit Round 2 Beaver masks for `R * [A*S | y - A*r]`.
    pub fn round2(&self, r1_msgs: &[Round1Message]) -> Round2Message {
        let p = &self.params;
        let ko = p.ko();
        let rhs_cols = ko + 1;

        let mut d1 = vec![0u8; p.m * ko];
        let mut e1 = vec![0u8; ko * rhs_cols];
        for msg in r1_msgs {
            for (dst, &v) in d1.iter_mut().zip(&msg.d1) {
                *dst ^= v;
            }
            for (dst, &v) in e1.iter_mut().zip(&msg.e1) {
                *dst ^= v;
            }
        }

        // `[A * [S|r]]_p = (is_first ? D1*E1 : 0) + D1*W1_p + U1_p*E1 + Z1_p`.
        let mut as_ar = vec_add(
            &mat_mul(&d1, &self.w1_add, p.m, ko, rhs_cols),
            &mat_mul(&self.u1_add, &e1, p.m, ko, rhs_cols),
        );
        for (dst, &z) in as_ar.iter_mut().zip(&self.z1_add) {
            *dst ^= z;
        }
        if self.is_first {
            let de = mat_mul(&d1, &e1, p.m, ko, rhs_cols);
            for (dst, &v) in as_ar.iter_mut().zip(&de) {
                *dst ^= v;
            }
        }

        // Last column becomes `y_p - Ar_p` (`y_p ^ Ar_p` in char 2).
        for row in 0..p.m {
            as_ar[row * rhs_cols + ko] ^= self.y_add[row];
        }

        let d2 = vec_add(&self.r_mat_add, &self.u2_add);
        let e2 = vec_add(&as_ar, &self.w2_add);
        as_ar.zeroize();

        Round2Message {
            party_index: self.party_index,
            d2,
            e2,
        }
    }

    /// Execute Online Round 3: combine all Round 2 Beaver masks to produce this
    /// party's additive share of `(A_tilde = R*A*S, y_tilde = R*(y - A*r))`.
    pub fn round3(&self, r2_msgs: &[Round2Message]) -> Round3Message {
        let p = &self.params;
        let ko = p.ko();
        let rhs_cols = ko + 1;

        let mut d2 = vec![0u8; p.m * p.m];
        let mut e2 = vec![0u8; p.m * rhs_cols];
        for msg in r2_msgs {
            for (dst, &v) in d2.iter_mut().zip(&msg.d2) {
                *dst ^= v;
            }
            for (dst, &v) in e2.iter_mut().zip(&msg.e2) {
                *dst ^= v;
            }
        }

        let mut ay = vec_add(
            &mat_mul(&d2, &self.w2_add, p.m, p.m, rhs_cols),
            &mat_mul(&self.u2_add, &e2, p.m, p.m, rhs_cols),
        );
        for (dst, &z) in ay.iter_mut().zip(&self.z2_add) {
            *dst ^= z;
        }
        if self.is_first {
            let de = mat_mul(&d2, &e2, p.m, p.m, rhs_cols);
            for (dst, &v) in ay.iter_mut().zip(&de) {
                *dst ^= v;
            }
        }

        let mut a_tilde_share = vec![0u8; p.m * ko];
        let mut y_tilde_share = vec![0u8; p.m];
        for row in 0..p.m {
            a_tilde_share[row * ko..(row + 1) * ko]
                .copy_from_slice(&ay[row * rhs_cols..row * rhs_cols + ko]);
            y_tilde_share[row] = ay[row * rhs_cols + ko];
        }
        ay.zeroize();

        Round3Message {
            party_index: self.party_index,
            a_tilde_share,
            y_tilde_share,
        }
    }

    /// Execute Online Round 4: given the solved public vector `x_tilde`, compute
    /// this party's additive shares of the final signature `(x, s_vin)` locally
    /// using the precomputed `(O_blk * S, V + O_blk * r)` shares.
    pub fn round4(self, x_tilde: &[u8]) -> Round4Message {
        let p = &self.params;
        let ko = p.ko();
        let kv = p.kv();

        let x_share = vec_add(
            &mat_vec_mul(&self.s_mat_add, x_tilde, ko, ko),
            &self.r_vec_add,
        );
        let s_vin_share = vec_add(
            &mat_vec_mul(&self.os_add, x_tilde, kv, ko),
            &self.v_plus_or_add,
        );

        Round4Message {
            party_index: self.party_index,
            x_share,
            s_vin_share,
        }
    }
}

/// Publicly reconstruct `(A_tilde, y_tilde)` from Round 3 messages and solve
/// `A_tilde * x_tilde = y_tilde` over `GF(16)`.
///
/// # Errors
///
/// Returns [`Error::RestartRequired`] if `rank(A_tilde) < m` (probability `< 1/16`).
pub fn solve_masked_system(params: &Params, r3_msgs: &[Round3Message]) -> Result<Vec<u8>> {
    let ko = params.ko();
    let mut a_tilde = vec![0u8; params.m * ko];
    let mut y_tilde = vec![0u8; params.m];
    for msg in r3_msgs {
        for (dst, &v) in a_tilde.iter_mut().zip(&msg.a_tilde_share) {
            *dst ^= v;
        }
        for (dst, &v) in y_tilde.iter_mut().zip(&msg.y_tilde_share) {
            *dst ^= v;
        }
    }
    solve_linear_system(&a_tilde, &y_tilde, params.m, ko).ok_or(Error::RestartRequired)
}

/// Publicly assemble and self-verify the standard NIST Round 3 MAYO signature
/// from Round 4 messages and the explicit `salt`.
///
/// # Errors
///
/// Returns [`Error::InvalidLength`] or [`Error::VerificationFailed`].
pub fn assemble_signature(
    set: ParamSet,
    cpk: &[u8],
    message: &[u8],
    salt: &[u8],
    r4_msgs: &[Round4Message],
) -> Result<Vec<u8>> {
    let p = set.params();
    let ko = p.ko();
    let kv = p.kv();
    let mut x = vec![0u8; ko];
    let mut s_vin = vec![0u8; kv];
    for msg in r4_msgs {
        for (dst, &v) in x.iter_mut().zip(&msg.x_share) {
            *dst ^= v;
        }
        for (dst, &v) in s_vin.iter_mut().zip(&msg.s_vin_share) {
            *dst ^= v;
        }
    }

    let mut s = vec![0u8; p.k * p.n];
    for blk in 0..p.k {
        s[blk * p.n..blk * p.n + p.v].copy_from_slice(&s_vin[blk * p.v..(blk + 1) * p.v]);
        s[blk * p.n + p.v..(blk + 1) * p.n].copy_from_slice(&x[blk * p.o..(blk + 1) * p.o]);
    }
    let mut sig = encode_nibbles(&s);
    sig.extend_from_slice(salt);
    debug_assert_eq!(sig.len(), p.sig_bytes);

    verify(set, cpk, message, &sig)?;
    Ok(sig)
}

/// Run the full 4-round online Threshold MAYO signing protocol across a
/// `T`-subset of signers, consuming presignatures from their queues until a
/// full-rank masked system succeeds (typically on the first attempt, >93.75%).
///
/// # Errors
///
/// Returns [`Error::BelowThreshold`], [`Error::Mismatch`],
/// [`Error::AttemptsExhausted`], or [`Error::VerificationFailed`].
pub fn threshold_sign(
    keys: &[&MayoKeyShare],
    mut presig_queues: Vec<Vec<PresignatureShare>>,
    message: &[u8],
) -> Result<Vec<u8>> {
    let Some(first) = keys.first() else {
        return Err(Error::BelowThreshold { have: 0, need: 1 });
    };
    let threshold = first.threshold;
    let set = first.param_set();
    let p = first.params;
    if keys.len() < threshold {
        return Err(Error::BelowThreshold {
            have: keys.len(),
            need: threshold,
        });
    }
    if keys.len() != presig_queues.len() {
        return Err(Error::Mismatch(
            "presignature queue count differs from key count",
        ));
    }

    let active_keys = &keys[..threshold];
    let participants: Vec<u8> = active_keys.iter().map(|k| k.party_index).collect();
    let mut attempts = 0usize;

    loop {
        if presig_queues[..threshold].iter().any(Vec::is_empty) {
            return Err(Error::AttemptsExhausted { attempts });
        }
        attempts += 1;

        let mut salt = vec![0u8; p.salt_bytes];
        getrandom::fill(&mut salt).map_err(|e| Error::Randomness(e.to_string()))?;

        let mut signers = Vec::with_capacity(threshold);
        let mut r1_msgs = Vec::with_capacity(threshold);
        for (idx, &k) in active_keys.iter().enumerate() {
            let presig = presig_queues[idx].remove(0);
            let (st, m1) = OnlineSigner::start_round1(k, presig, &participants, message, &salt)?;
            signers.push(st);
            r1_msgs.push(m1);
        }

        let r2_msgs: Vec<Round2Message> = signers.iter().map(|s| s.round2(&r1_msgs)).collect();
        let r3_msgs: Vec<Round3Message> = signers.iter().map(|s| s.round3(&r2_msgs)).collect();

        let x_tilde = match solve_masked_system(&p, &r3_msgs) {
            Ok(sol) => sol,
            Err(Error::RestartRequired) => continue,
            Err(other) => return Err(other),
        };

        let r4_msgs: Vec<Round4Message> = signers.into_iter().map(|s| s.round4(&x_tilde)).collect();
        return assemble_signature(set, first.public_key(), message, &salt, &r4_msgs);
    }
}

fn compute_v_times_l(p: &Params, v_mat: &[u8], l_mat: &[u64]) -> Vec<u64> {
    let limbs = p.m_vec_limbs;
    let mut out = vec![0u64; p.k * p.o * limbs];
    for i in 0..p.k {
        for r in 0..p.v {
            let vv = v_mat[i * p.v + r];
            if vv == 0 {
                continue;
            }
            for c in 0..p.o {
                let src = &l_mat[(r * p.o + c) * limbs..(r * p.o + c + 1) * limbs];
                let dst = &mut out[(i * p.o + c) * limbs..(i * p.o + c + 1) * limbs];
                mvec_mul_add(src, vv, dst);
            }
        }
    }
    out
}

fn compute_vp1v(p: &Params, v_mat: &[u8], p1: &[u64]) -> Vec<u64> {
    let limbs = p.m_vec_limbs;
    // Pv = P1 * V^T (`v x k` of `m`-vectors).
    let mut pv = vec![0u64; p.v * p.k * limbs];
    let mut used = 0usize;
    for r in 0..p.v {
        for c in r..p.v {
            let p1_vec = &p1[used * limbs..(used + 1) * limbs];
            for j in 0..p.k {
                let vc = v_mat[j * p.v + c];
                mvec_mul_add(
                    p1_vec,
                    vc,
                    &mut pv[(r * p.k + j) * limbs..(r * p.k + j + 1) * limbs],
                );
            }
            used += 1;
        }
    }
    // VPV = V * Pv (`k x k` of `m`-vectors).
    let mut vpv = vec![0u64; p.k * p.k * limbs];
    for i in 0..p.k {
        for r in 0..p.v {
            let vv = v_mat[i * p.v + r];
            if vv == 0 {
                continue;
            }
            for j in 0..p.k {
                let src = &pv[(r * p.k + j) * limbs..(r * p.k + j + 1) * limbs];
                let dst = &mut vpv[(i * p.k + j) * limbs..(i * p.k + j + 1) * limbs];
                mvec_mul_add(src, vv, dst);
            }
        }
    }
    pv.zeroize();
    vpv
}
