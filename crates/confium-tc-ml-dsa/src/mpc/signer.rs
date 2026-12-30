//! Full-MPC threshold ML-DSA signing (in-process research prototype, #628).
//!
//! [`sign`] evaluates FIPS 204 signing with every secret intermediate kept
//! in additive shares over `Z_q` and every rejection predicate evaluated
//! under Boolean MPC. No participant ever learns `y`, `w`, `c·s2`, `c·t0`,
//! `r0`, or `c·s1`; the only values that leave the MPC are the bits the
//! signature itself publishes (`w1`, the hint `h`, `z`) and one acceptance
//! bit per attempt.
//!
//! # Protocol (one attempt)
//!
//! 1. **Distributed exact mask.** Each party samples a random bit-string
//!    `a_p`; `a = XOR_p a_p` is uniform in `[0, 2γ1)`. `daBit` B2A converts
//!    the XOR-shared bits to additive shares of `a`, and
//!    `y = γ1 − a ∈ [−γ1 + 1, γ1]` gets the exact FIPS 204 mask distribution.
//! 2. **`w = A·y`.** Each party evaluates `A·y_p` locally in the NTT domain.
//! 3. **`w1 = HighBits(w)`.** `A2B` + bit-sliced `Decompose`;
//!    only `w1` is opened. The challenge `c` is a public function of `μ, w1`.
//! 4. **Linear shared terms.** `z = y + c·s1`, `r = w − c·s2`,
//!    `u = r + c·t0` are local share arithmetic.
//! 5. **Predicates in MPC.** `‖LowBits(r)‖∞ < γ2 − β`,
//!    `‖z‖∞ < γ1 − β`, and `wt(hint) ≤ ω` (with
//!    `hint = [HighBits(r) ≠ HighBits(u)]`) are computed as Boolean circuits
//!    and combined with a Boolean AND; only the single acceptance bit is
//!    opened.
//! 6. **Open on accept.** `z` and `h` are opened only when the predicate is
//!    true, the standard signature is assembled, and it is verified with the
//!    unmodified `ml_dsa` verifier before being returned.
//!
//! # Trust boundary
//!
//! This is an **in-process simulator**: all parties' shares live in this
//! process, and `daBits` plus Beaver triples come from the OS RNG (the
//! simulator is the trusted preprocessor). [`sign`] uses plain XOR/additive
//! shares without MACs (semi-honest reference path);
//! [`sign_authenticated`] upgrades every Boolean gate and opening to
//! SPDZ/TinyOT `GF(2^64)` authenticated lanes, authenticates the `Z_q`
//! additive shares with SPDZ `Z_q` MACs, and links the two domains with
//! authenticated daBits; it aborts with [`crate::Error::MacCheckFailed`] on
//! active tampering. See `SECURITY.md` and `docs/FULL-MPC-RESEARCH.md`.

use confium_tc::boolean_mpc::spdz::{ActiveFaultInjection, AuthLane, SpdzContext};
use confium_tc::boolean_mpc::zq_spdz::{ZqContext, ZqFaultInjection};
use ml_dsa::{MlDsaParams, Signature, VerifyingKey};
use zeroize::Zeroize;

use crate::dealer::{PartyShare, parse_share};
use crate::encode::{encode_signature, encode_w1};
use crate::error::{Error, Result};
use crate::hash::{shake256, shake256_64};
use crate::lagrange::lagrange_coefficients;
use crate::mpc::arith::{
    AuthDaBitSource, a2b_polys_auth, authenticate_key_polyvec, open_auth_polyvec,
    sample_mask_shares_auth,
};
use crate::mpc::backend::{ArithBackend, BooleanBackend};
use crate::mpc::beaver::{DaBitPool, LaneBeaverPool};
use crate::mpc::circuit::{mpc_and_all_lanes, mpc_sum_lanes_le, open_lanes};
use crate::mpc::decompose::{
    a2b_polys, decompose_64, hint_64, norm_bound_64, open_hint, open_polys,
};
use crate::params::Params;
use crate::poly::{N, Poly, Q, add, mul, neg, ntt, poly_add, poly_mul_scalar, poly_sub, sub};
use crate::sampling::{expand_a, mul_by_ntt_challenge, sample_in_ball};
use crate::talus::{compute_mu, mul_matrix_vec};

/// Maximum signing attempts before the ceremony gives up.
pub(crate) const MAX_SIGN_ATTEMPTS: u32 = 256;

/// One participant's additive-share view for the full-MPC protocol.
///
/// Built by [`MpcKeyShare::from_share_blobs`]: the participant's Shamir
/// share is scaled by its Lagrange coefficient at zero, so the shares of a
/// qualifying `T`-subset sum to the secret. The share is zeroized on drop.
pub struct MpcKeyShare {
    params: Params,
    threshold: u32,
    party_index: u16,
    public_key: Vec<u8>,
    tr: [u8; 64],
    s1: Vec<Poly>,
    s2: Vec<Poly>,
    t0: Vec<Poly>,
}

impl std::fmt::Debug for MpcKeyShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MpcKeyShare")
            .field("params", &self.params.tag)
            .field("threshold", &self.threshold)
            .field("party_index", &self.party_index)
            .finish_non_exhaustive()
    }
}

impl Drop for MpcKeyShare {
    fn drop(&mut self) {
        self.s1.zeroize();
        self.s2.zeroize();
        self.t0.zeroize();
    }
}

impl MpcKeyShare {
    /// Parse dealer share blobs and derive additive shares for the given
    /// qualifying subset (`T` or more blobs of one key).
    ///
    /// # Errors
    ///
    /// Propagates [`parse_share`] errors, or returns [`Error::BelowThreshold`],
    /// [`Error::ShareThresholdMismatch`] / [`Error::MalformedShare`] if the
    /// blobs do not form a consistent qualifying subset of one key.
    pub fn from_share_blobs<P: MlDsaParams>(blobs: &[&[u8]]) -> Result<Vec<Self>> {
        let mut parsed = Vec::with_capacity(blobs.len());
        for blob in blobs {
            parsed.push(parse_share::<P>(blob)?);
        }
        Self::from_party_shares(&parsed)
    }

    /// Derive additive shares from already-parsed dealer shares.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] on an empty set,
    /// [`Error::BelowThreshold`] when fewer than `T` shares are supplied,
    /// threshold/party-count mismatch errors if the shares disagree, and
    /// [`Error::MalformedShare`] on mixed keys or duplicate indices.
    pub(crate) fn from_party_shares(shares: &[PartyShare]) -> Result<Vec<Self>> {
        let first = shares
            .first()
            .ok_or(Error::RosterConfig("at least one share is required"))?;
        let threshold_usize = usize::try_from(first.threshold).expect("threshold fits usize");
        if shares.len() < threshold_usize {
            return Err(Error::BelowThreshold {
                have: shares.len(),
                need: first.threshold,
            });
        }
        for share in shares {
            if share.params != first.params {
                return Err(Error::ShareParameterMismatch {
                    found: share.params.tag,
                    expected: first.params.tag,
                });
            }
            if share.threshold != first.threshold {
                return Err(Error::ShareThresholdMismatch {
                    share_threshold: share.threshold,
                    session_threshold: first.threshold,
                });
            }
            if share.party_count != first.party_count {
                return Err(Error::SharePartyCountMismatch {
                    share_party_count: share.party_count,
                    session_party_count: first.party_count,
                });
            }
            if share.public_key != first.public_key {
                return Err(Error::MalformedShare(
                    "shares belong to different public keys",
                ));
            }
        }
        for (i, a) in shares.iter().enumerate() {
            for b in shares.iter().skip(i + 1) {
                if a.party_index == b.party_index {
                    return Err(Error::MalformedMessage(
                        "duplicate party index in share set",
                    ));
                }
            }
        }

        let xs: Vec<u16> = shares.iter().map(|s| s.party_index).collect();
        let lambdas = lagrange_coefficients(&xs);
        let tr = shake256_64(&[&first.public_key]);
        let mut out = Vec::with_capacity(shares.len());
        for (share, &lambda) in shares.iter().zip(&lambdas) {
            out.push(Self {
                params: share.params,
                threshold: share.threshold,
                party_index: share.party_index,
                public_key: share.public_key.clone(),
                tr,
                s1: scale_polyvec(&share.s1, lambda),
                s2: scale_polyvec(&share.s2, lambda),
                t0: scale_polyvec(&share.t0, lambda),
            });
        }
        Ok(out)
    }

    /// Build an additive key share from already-additive share material
    /// (the dealer-less DKG wiring scales Shamir shares to additive shares
    /// and fills `t0` from the MPC key derivation).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_additive_parts(
        params: Params,
        threshold: u32,
        party_index: u16,
        public_key: Vec<u8>,
        tr: [u8; 64],
        s1: Vec<Poly>,
        s2: Vec<Poly>,
        t0: Vec<Poly>,
    ) -> Self {
        Self {
            params,
            threshold,
            party_index,
            public_key,
            tr,
            s1,
            s2,
            t0,
        }
    }

    /// Replace the additive `t0` share (filled by the full-MPC key derivation).
    pub(crate) fn set_t0(&mut self, t0: Vec<Poly>) {
        self.t0 = t0;
    }

    /// 1-based Shamir party index this share came from.
    #[must_use]
    pub fn party_index(&self) -> u16 {
        self.party_index
    }

    /// Threshold `T` of the sharing.
    #[must_use]
    pub fn threshold(&self) -> u32 {
        self.threshold
    }

    /// Standard FIPS 204 public key bytes.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Parameter-set view of this share.
    #[must_use]
    pub fn params(&self) -> Params {
        self.params
    }

    /// Additive shares of `s1` (used by the full-MPC key derivation).
    pub(crate) fn s1_additive(&self) -> &[Poly] {
        &self.s1
    }

    /// Additive shares of `s2` (used by the full-MPC key derivation).
    pub(crate) fn s2_additive(&self) -> &[Poly] {
        &self.s2
    }

    /// Additive shares of `t0` (used by the full-MPC key derivation and the
    /// networked preprocessing).
    pub(crate) fn t0_additive(&self) -> &[Poly] {
        &self.t0
    }
}

/// Output of a full-MPC signing ceremony.
#[derive(Debug, Clone)]
pub struct MpcSignature {
    /// Standard FIPS 204 signature bytes.
    pub signature: Vec<u8>,
    /// Number of attempts (rejections + 1).
    pub attempts: u32,
    /// Number of participants in the MPC.
    pub parties: usize,
    /// 64-lane Beaver triples consumed across all attempts.
    pub triples: usize,
    /// `daBits` consumed across all attempts.
    pub dabits: usize,
}

/// Run full-MPC threshold ML-DSA signing in the in-process simulator
/// (semi-honest XOR sharing — the fast reference implementation).
///
/// `keys` are the participants' additive shares for one qualifying subset
/// (see [`MpcKeyShare::from_share_blobs`]). Returns a standard FIPS 204
/// signature verified with the unmodified `ml_dsa` verifier.
///
/// # Errors
///
/// Returns [`Error::MalformedMessage`] if `ctx` exceeds 255 bytes or the
/// participants disagree, [`Error::ShareParameterMismatch`] for a wrong
/// parameter set, [`Error::Randomness`] on RNG failure, or
/// [`Error::RejectionBudgetExhausted`] if every attempt is rejected.
pub fn sign<P: MlDsaParams>(
    keys: &[MpcKeyShare],
    message: &[u8],
    ctx: &[u8],
) -> Result<MpcSignature> {
    sign_with::<P, LaneBeaverPool>(keys, message, ctx)
}

/// Run full-MPC threshold ML-DSA signing with SPDZ/TinyOT `GF(2^64)` MAC
/// authentication on the Boolean layer and SPDZ `Z_q` MAC authentication on
/// the additive-share layer (active security with abort).
///
/// Same protocol and standard FIPS 204 output as [`sign`], but every
/// Boolean-MPC AND gate and every opening runs on [`SpdzContext`]
/// authenticated lanes, and the `Z_q` additive shares (mask shares, key
/// shares, `w = A·y`, the linear `z`/`r`/`u` arithmetic and the final `z`
/// opening) are authenticated against active corruption with the additive
/// `Z_q` MAC layer (`confium_tc::boolean_mpc::zq_spdz`). Authenticated
/// daBits link the arithmetic and Boolean domains for every `A2B` conversion.
/// Any active corruption of an opened Boolean value, an arithmetic share or
/// an authenticated daBit makes the corresponding batch MAC check fail and
/// abort with [`Error::MacCheckFailed`]. Preprocessing (Beaver triples,
/// daBits, MAC keys) still comes from the OS RNG (trusted preprocessor) —
/// see `docs/FULL-MPC-RESEARCH.md` §7.
///
/// # Errors
///
/// Same as [`sign`], plus [`Error::MacCheckFailed`] on detected active
/// corruption.
pub fn sign_authenticated<P: MlDsaParams>(
    keys: &[MpcKeyShare],
    message: &[u8],
    ctx: &[u8],
) -> Result<MpcSignature> {
    sign_authenticated_with_faults::<P>(keys, message, ctx, None, None)
}

fn validate_signing_keys<'a>(keys: &'a [MpcKeyShare], params: &Params) -> Result<&'a MpcKeyShare> {
    let first = keys
        .first()
        .ok_or(Error::RosterConfig("at least one participant is required"))?;
    for k in keys {
        if k.params != *params {
            return Err(Error::ShareParameterMismatch {
                found: k.params.tag,
                expected: params.tag,
            });
        }
        if k.public_key != first.public_key {
            return Err(Error::MalformedShare(
                "participants hold different public keys",
            ));
        }
    }
    for (i, a) in keys.iter().enumerate() {
        for b in keys.iter().skip(i + 1) {
            if a.party_index == b.party_index {
                return Err(Error::MalformedMessage("duplicate party index"));
            }
        }
    }
    Ok(first)
}

fn sign_with<P: MlDsaParams, B: BooleanBackend>(
    keys: &[MpcKeyShare],
    message: &[u8],
    ctx: &[u8],
) -> Result<MpcSignature> {
    let params = Params::of::<P>();
    if ctx.len() > 255 {
        return Err(Error::MalformedMessage(
            "FIPS 204 context exceeds 255 bytes",
        ));
    }
    let first = validate_signing_keys(keys, &params)?;

    let n = keys.len();
    let a_hat = expand_a(&first.public_key[..32], params.k, params.l);
    let mu = compute_mu(&first.tr, message, ctx);

    let mut attempts = 0u32;
    let mut triples = 0usize;
    let mut dabits = 0usize;
    loop {
        attempts += 1;
        if attempts > MAX_SIGN_ATTEMPTS {
            return Err(Error::RejectionBudgetExhausted {
                attempts: MAX_SIGN_ATTEMPTS,
            });
        }
        let mut pool = B::fresh(n)?;
        let (y_shares, da_used) = sample_mask_shares(&params, n)?;
        dabits += da_used;
        let w_shares: Vec<Vec<Poly>> = y_shares.iter().map(|y| mul_matrix_vec(&a_hat, y)).collect();

        // w1 = HighBits(w), opened; the LowBits(w) shares are discarded.
        let w_chunks = a2b_polys(&w_shares, &mut pool)?;
        let mut w1_chunks = Vec::with_capacity(w_chunks.len());
        for chunk in &w_chunks {
            let (r1, _r0) = decompose_64(chunk, &params, &mut pool)?;
            w1_chunks.push(r1);
        }
        drop(w_chunks);
        let w1 = open_polys(&w1_chunks, params.w1_bits, params.k, &mut pool);
        pool.verify_opens()?;
        drop(w1_chunks);

        let w1_encoded = encode_w1(&params, &w1);
        let mut c_tilde = vec![0u8; params.c_tilde_bytes];
        shake256(&[&mu, &w1_encoded], &mut c_tilde);
        let c_hat = ntt(&sample_in_ball(&c_tilde, params.tau));

        // Linear, local share arithmetic: z = y + c·s1, r = w − c·s2,
        // u = r + c·t0.
        let mut z_shares = Vec::with_capacity(n);
        let mut r_shares = Vec::with_capacity(n);
        let mut u_shares = Vec::with_capacity(n);
        for (p, k) in keys.iter().enumerate() {
            let cs1 = scale_challenge(&c_hat, &k.s1);
            let cs2 = scale_challenge(&c_hat, &k.s2);
            let ct0 = scale_challenge(&c_hat, &k.t0);
            z_shares.push(polyvec_add(&y_shares[p], &cs1));
            let r_p = polyvec_sub(&w_shares[p], &cs2);
            u_shares.push(polyvec_add(&r_p, &ct0));
            r_shares.push(r_p);
        }

        // r0 norm check and hint bits in MPC.
        let r_chunks = a2b_polys(&r_shares, &mut pool)?;
        let u_chunks = a2b_polys(&u_shares, &mut pool)?;
        let mut r0_ok = Vec::with_capacity(r_chunks.len());
        let mut hint_planes = Vec::with_capacity(r_chunks.len());
        for (rc, uc) in r_chunks.iter().zip(&u_chunks) {
            let (r1_r, r0) = decompose_64(rc, &params, &mut pool)?;
            let (r1_u, _u0) = decompose_64(uc, &params, &mut pool)?;
            r0_ok.push(norm_bound_64(&r0, params.gamma2_minus_beta, &mut pool)?);
            hint_planes.push(hint_64(&r1_r, &r1_u, &mut pool)?);
        }
        drop(r_chunks);
        drop(u_chunks);

        // z norm check in MPC.
        let z_chunks = a2b_polys(&z_shares, &mut pool)?;
        let mut z_ok = Vec::with_capacity(z_chunks.len());
        for zc in &z_chunks {
            z_ok.push(norm_bound_64(zc, params.gamma1_minus_beta, &mut pool)?);
        }
        drop(z_chunks);

        // Acceptance predicate: ‖r0‖∞ < γ2 − β ∧ ‖z‖∞ < γ1 − β ∧ wt(h) ≤ ω.
        let r0_all = mpc_and_all_lanes(&r0_ok, &mut pool)?;
        let z_all = mpc_and_all_lanes(&z_ok, &mut pool)?;
        let weight_ok = mpc_sum_lanes_le(
            &hint_planes,
            u64::try_from(params.omega).expect("omega fits u64"),
            &mut pool,
        )?;
        let norms = pool.and_one(&r0_all, &z_all)?;
        let pass = pool.and_one(&norms, &weight_ok)?;
        triples += pool.consumed();
        let accept = open_lanes(&pass, &mut pool);
        pool.verify_opens()?;
        if accept & 1 == 0 {
            continue;
        }

        // Accepted: open z and h, assemble and self-verify the signature.
        let z = reconstruct_polyvec(&z_shares);
        let h = open_hint(&hint_planes, params.k, &mut pool);
        pool.verify_opens()?;
        let signature = encode_signature(&params, &c_tilde, &z, &h);
        verify_signature::<P>(&first.public_key, message, ctx, &signature)?;
        return Ok(MpcSignature {
            signature,
            attempts,
            parties: n,
            triples,
            dabits,
        });
    }
}

/// Inputs shared by every attempt of one authenticated signing run.
pub(crate) struct SigningContext<'a> {
    params: Params,
    /// The first participant (public-key / parameter reference).
    first: &'a MpcKeyShare,
    message: &'a [u8],
    ctx: &'a [u8],
    a_hat: Vec<Vec<Poly>>,
    mu: [u8; 64],
}

/// Validate `keys` and precompute the public inputs of an authenticated
/// full-MPC signing run (`A = ExpandA(rho)`, `μ = H(tr ‖ 0x00 ‖ |ctx| ‖ ctx ‖ M)`).
pub(crate) fn signing_context<'a, P: MlDsaParams>(
    keys: &'a [MpcKeyShare],
    message: &'a [u8],
    ctx: &'a [u8],
) -> Result<SigningContext<'a>> {
    let params = Params::of::<P>();
    if ctx.len() > 255 {
        return Err(Error::MalformedMessage(
            "FIPS 204 context exceeds 255 bytes",
        ));
    }
    let first = validate_signing_keys(keys, &params)?;
    let a_hat = expand_a(&first.public_key[..32], params.k, params.l);
    let mu = compute_mu(&first.tr, message, ctx);
    Ok(SigningContext {
        params,
        first,
        message,
        ctx,
        a_hat,
        mu,
    })
}

/// One FIPS 204 full-MPC signing attempt on the authenticated backends:
/// returns `Ok(Some(signature))` when the attempt is accepted and
/// `Ok(None)` after a (MAC-checked) rejection.
///
/// `keys[p]` is participant `p`'s additive key share; `pool` and `zq` are
/// the per-attempt Boolean and `Z_q` authenticated backends (fresh
/// preprocessing per attempt). The in-process simulator passes every
/// party's share; the networked session driver passes the same vector
/// shape with only this party's slot populated (backends read slot `p` only).
///
/// # Errors
///
/// Returns [`Error::MacCheckFailed`] on detected active corruption and
/// [`Error::AggregateVerificationFailed`] if the assembled signature does
/// not verify under the unmodified FIPS 204 verifier.
pub(crate) fn sign_authenticated_attempt<P, B, A>(
    sc: &SigningContext<'_>,
    keys: &[MpcKeyShare],
    pool: &mut B,
    zq: &mut A,
    dabits: &mut usize,
    triples: &mut usize,
    source: &mut AuthDaBitSource<'_>,
) -> Result<Option<Vec<u8>>>
where
    P: MlDsaParams,
    B: BooleanBackend<Word = AuthLane>,
    A: ArithBackend,
{
    let params = &sc.params;
    let a_hat = &sc.a_hat;
    let message = sc.message;
    let ctx = sc.ctx;

    // Authenticate the participants' additive key shares over Z_q.
    let s1_polys: Vec<&[Poly]> = keys.iter().map(|k| k.s1.as_slice()).collect();
    let s2_polys: Vec<&[Poly]> = keys.iter().map(|k| k.s2.as_slice()).collect();
    let t0_polys: Vec<&[Poly]> = keys.iter().map(|k| k.t0.as_slice()).collect();
    let s1_auth = authenticate_key_polyvec(zq, &s1_polys)?;
    let s2_auth = authenticate_key_polyvec(zq, &s2_polys)?;
    let t0_auth = authenticate_key_polyvec(zq, &t0_polys)?;

    // Distributed exact mask, authenticated over Z_q.
    let y_auth = sample_mask_shares_auth(params, pool, zq, dabits, source)?;

    // w = A·y (Z_q-linear map on the shares and the MAC shares).
    let w_auth = y_auth.map_polyvec(|polys| mul_matrix_vec(a_hat, polys));

    // w1 = HighBits(w), opened; the LowBits(w) shares are discarded.
    let w_chunks = a2b_polys_auth(&w_auth, pool, zq, dabits, source)?;
    let mut w1_chunks = Vec::with_capacity(w_chunks.len());
    for chunk in &w_chunks {
        let (r1, _r0) = decompose_64(chunk, params, pool)?;
        w1_chunks.push(r1);
    }
    drop(w_chunks);
    let w1 = open_polys(&w1_chunks, params.w1_bits, params.k, pool);
    pool.verify_opens()?;
    drop(w1_chunks);

    let w1_encoded = encode_w1(params, &w1);
    let mut c_tilde = vec![0u8; params.c_tilde_bytes];
    shake256(&[&sc.mu, &w1_encoded], &mut c_tilde);
    let c_hat = ntt(&sample_in_ball(&c_tilde, params.tau));

    // Linear, authenticated share arithmetic: z = y + c·s1,
    // r = w − c·s2, u = r + c·t0.
    let z_auth = y_auth.add(&s1_auth.map_polyvec(|p| scale_challenge(&c_hat, p)));
    let r_auth = w_auth.sub(&s2_auth.map_polyvec(|p| scale_challenge(&c_hat, p)));
    let u_auth = r_auth.add(&t0_auth.map_polyvec(|p| scale_challenge(&c_hat, p)));

    // r0 norm check and hint bits in MPC.
    let r_chunks = a2b_polys_auth(&r_auth, pool, zq, dabits, source)?;
    let u_chunks = a2b_polys_auth(&u_auth, pool, zq, dabits, source)?;
    let mut r0_ok = Vec::with_capacity(r_chunks.len());
    let mut hint_planes = Vec::with_capacity(r_chunks.len());
    for (rc, uc) in r_chunks.iter().zip(&u_chunks) {
        let (r1_r, r0) = decompose_64(rc, params, pool)?;
        let (r1_u, _u0) = decompose_64(uc, params, pool)?;
        r0_ok.push(norm_bound_64(&r0, params.gamma2_minus_beta, pool)?);
        hint_planes.push(hint_64(&r1_r, &r1_u, pool)?);
    }
    drop(r_chunks);
    drop(u_chunks);

    // z norm check in MPC.
    let z_chunks = a2b_polys_auth(&z_auth, pool, zq, dabits, source)?;
    let mut z_ok = Vec::with_capacity(z_chunks.len());
    for zc in &z_chunks {
        z_ok.push(norm_bound_64(zc, params.gamma1_minus_beta, pool)?);
    }
    drop(z_chunks);

    // Acceptance predicate: ‖r0‖∞ < γ2 − β ∧ ‖z‖∞ < γ1 − β ∧ wt(h) ≤ ω.
    let r0_all = mpc_and_all_lanes(&r0_ok, pool)?;
    let z_all = mpc_and_all_lanes(&z_ok, pool)?;
    let weight_ok = mpc_sum_lanes_le(
        &hint_planes,
        u64::try_from(params.omega).expect("omega fits u64"),
        pool,
    )?;
    let norms = pool.and_one(&r0_all, &z_all)?;
    let pass = pool.and_one(&norms, &weight_ok)?;
    *triples += pool.consumed();
    let accept = open_lanes(&pass, pool);
    pool.verify_opens()?;
    if accept & 1 == 0 {
        return Ok(None);
    }

    // Accepted: open z (Z_q MAC-checked) and h (Boolean SPDZ checked),
    // assemble and self-verify the signature.
    let z = open_auth_polyvec(&z_auth, zq)?;
    let h = open_hint(&hint_planes, params.k, pool);
    pool.verify_opens()?;
    let signature = encode_signature(params, &c_tilde, &z, &h);
    verify_signature::<P>(&sc.first.public_key, message, ctx, &signature)?;
    Ok(Some(signature))
}

fn sign_authenticated_with_faults<P: MlDsaParams>(
    keys: &[MpcKeyShare],
    message: &[u8],
    ctx: &[u8],
    bool_fault: Option<ActiveFaultInjection>,
    zq_fault: Option<ZqFaultInjection>,
) -> Result<MpcSignature> {
    let n = keys.len();
    let sc = signing_context::<P>(keys, message, ctx)?;

    let mut attempts = 0u32;
    let mut triples = 0usize;
    let mut dabits = 0usize;
    let mut dab_source = AuthDaBitSource::Trusted;
    loop {
        attempts += 1;
        if attempts > MAX_SIGN_ATTEMPTS {
            return Err(Error::RejectionBudgetExhausted {
                attempts: MAX_SIGN_ATTEMPTS,
            });
        }
        let mut pool = SpdzContext::fresh(n)?;
        if let Some(fault) = bool_fault {
            pool.set_fault_injection(fault);
        }
        let mut zq = ZqContext::generate(n, Q)?;
        if let Some(fault) = zq_fault {
            zq.inject_fault(fault);
        }
        let Some(signature) = sign_authenticated_attempt::<P, _, _>(
            &sc,
            keys,
            &mut pool,
            &mut zq,
            &mut dabits,
            &mut triples,
            &mut dab_source,
        )?
        else {
            continue;
        };
        return Ok(MpcSignature {
            signature,
            attempts,
            parties: n,
            triples,
            dabits,
        });
    }
}

/// Distributed exact ML-DSA mask shares with the FIPS 204 distribution
/// `y ∈ [−γ1 + 1, γ1]`.
///
/// Each party contributes a uniform `z_bits`-bit XOR share `a_p`; the XOR
/// `a` is uniform in `[0, 2γ1)`, `daBit` B2A yields additive shares of `a`,
/// and `y = γ1 − a` is shared additively.
fn sample_mask_shares(params: &Params, n: usize) -> Result<(Vec<Vec<Poly>>, usize)> {
    let bits_per_party = params.l * N * params.z_bits;
    let mut dabits = DaBitPool::generate(n, bits_per_party)?;
    let mut party_bits: Vec<Vec<bool>> = Vec::with_capacity(n);
    for _ in 0..n {
        let mut buf = vec![0u8; bits_per_party.div_ceil(8)];
        getrandom::fill(&mut buf).map_err(|e| Error::Randomness(e.to_string()))?;
        let bits: Vec<bool> = buf
            .iter()
            .flat_map(|byte| (0..8).map(move |b| (byte >> b) & 1 == 1))
            .take(bits_per_party)
            .collect();
        buf.zeroize();
        party_bits.push(bits);
    }
    let arith = dabits.b2a_bits(&party_bits)?;
    let da_used = dabits.consumed();
    let mut y = vec![vec![[0u32; N]; params.l]; n];
    for (p, party) in y.iter_mut().enumerate() {
        for (i, poly) in party.iter_mut().enumerate() {
            for (j, coeff) in poly.iter_mut().enumerate() {
                let base = (i * N + j) * params.z_bits;
                let mut a = 0u32;
                for bit in 0..params.z_bits {
                    a = add(a, mul(arith[p][base + bit], 1u32 << bit));
                }
                *coeff = if p == 0 {
                    sub(params.gamma1, a)
                } else {
                    neg(a)
                };
            }
        }
    }
    Ok((y, da_used))
}

fn scale_polyvec(polys: &[Poly], lambda: u32) -> Vec<Poly> {
    polys.iter().map(|p| poly_mul_scalar(p, lambda)).collect()
}

fn scale_challenge(c_hat: &Poly, secret: &[Poly]) -> Vec<Poly> {
    secret
        .iter()
        .map(|p| mul_by_ntt_challenge(c_hat, p))
        .collect()
}

fn polyvec_add(a: &[Poly], b: &[Poly]) -> Vec<Poly> {
    a.iter().zip(b).map(|(x, y)| poly_add(x, y)).collect()
}

fn polyvec_sub(a: &[Poly], b: &[Poly]) -> Vec<Poly> {
    a.iter().zip(b).map(|(x, y)| poly_sub(x, y)).collect()
}

fn reconstruct_polyvec(shares: &[Vec<Poly>]) -> Vec<Poly> {
    let polys = shares.first().map_or(0, Vec::len);
    let mut out = vec![[0u32; N]; polys];
    for party in shares {
        for (acc, poly) in out.iter_mut().zip(party) {
            *acc = poly_add(acc, poly);
        }
    }
    out
}

fn verify_signature<P: MlDsaParams>(
    public_key: &[u8],
    message: &[u8],
    ctx: &[u8],
    signature_bytes: &[u8],
) -> Result<()> {
    let vk_enc: ml_dsa::EncodedVerifyingKey<P> = public_key
        .try_into()
        .map_err(|_| Error::MalformedShare("public key does not fit parameter set"))?;
    let vk = VerifyingKey::<P>::decode(&vk_enc);
    let sig_enc: ml_dsa::EncodedSignature<P> = signature_bytes
        .try_into()
        .map_err(|_| Error::MalformedMessage("signature does not fit parameter set"))?;
    let sig = Signature::<P>::decode(&sig_enc).ok_or(Error::AggregateVerificationFailed)?;
    if !vk.verify_with_context(message, ctx, &sig) {
        return Err(Error::AggregateVerificationFailed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inprocess;
    use crate::poly::Q;
    use ml_dsa::MlDsa44;

    fn expanded(seed: u8) -> Vec<u8> {
        let ssk = ml_dsa::SigningKey::<MlDsa44>::from_seed(&[seed; 32].into());
        #[allow(deprecated)]
        ssk.expanded_key().to_expanded().to_vec()
    }

    #[test]
    fn additive_subsets_reconstruct_the_same_secret() {
        let out = inprocess::dealer_keygen::<MlDsa44>(&expanded(7), 2, 3).expect("dealer");
        let parsed: Vec<PartyShare> = out
            .shares
            .iter()
            .map(|b| parse_share::<MlDsa44>(b).expect("parse"))
            .collect();
        let all = MpcKeyShare::from_party_shares(&parsed).expect("3-share set");
        let recon = |keys: &[MpcKeyShare], secret: fn(&MpcKeyShare) -> &[Poly]| {
            let shares: Vec<Vec<Poly>> = keys.iter().map(|k| secret(k).to_vec()).collect();
            reconstruct_polyvec(&shares)
        };
        let want_s1 = recon(&all, |k| &k.s1);
        let want_s2 = recon(&all, |k| &k.s2);
        let want_t0 = recon(&all, |k| &k.t0);
        for subset in [&parsed[..2], &parsed[1..3]] {
            let keys = MpcKeyShare::from_party_shares(subset).expect("2-share set");
            assert_eq!(recon(&keys, |k| &k.s1), want_s1);
            assert_eq!(recon(&keys, |k| &k.s2), want_s2);
            assert_eq!(recon(&keys, |k| &k.t0), want_t0);
        }
    }

    #[test]
    fn authenticated_signing_aborts_on_tampered_opened_value() {
        use confium_tc::boolean_mpc::spdz::ActiveFaultInjection;
        let out = inprocess::dealer_keygen::<MlDsa44>(&expanded(7), 2, 3).expect("dealer");
        let blobs: Vec<&[u8]> = out.shares[..2].iter().map(Vec::as_slice).collect();
        let keys = MpcKeyShare::from_share_blobs::<MlDsa44>(&blobs).expect("shares");
        for (gate, mask) in [
            (0usize, 1u64),
            (100, 1 << 17),
            (10_000, 1 << 33),
            (28_000, 1 << 63),
        ] {
            let fault = ActiveFaultInjection {
                target_gate: Some(gate),
                flip_mask: mask,
                corrupt_party_mac: None,
            };
            let err =
                sign_authenticated_with_faults::<MlDsa44>(&keys, b"tamper", &[], Some(fault), None)
                    .expect_err("a tampered opened value must abort the MAC check");
            assert!(
                matches!(&err, Error::MacCheckFailed { parties } if parties.is_empty()),
                "gate {gate}: expected unattributed MacCheckFailed, got {err:?}"
            );
        }
        // The semi-honest reference path has no MACs and still signs.
        sign::<MlDsa44>(&keys, b"tamper", &[]).expect("semi-honest path signs");
    }

    #[test]
    fn authenticated_signing_aborts_on_tampered_zq_share() {
        use confium_tc::boolean_mpc::zq_spdz::ZqFaultInjection;
        let out = inprocess::dealer_keygen::<MlDsa44>(&expanded(7), 2, 3).expect("dealer");
        let blobs: Vec<&[u8]> = out.shares[..2].iter().map(Vec::as_slice).collect();
        let keys = MpcKeyShare::from_share_blobs::<MlDsa44>(&blobs).expect("shares");
        // Corrupt an arithmetic share at the first, middle and last openings
        // of the first A2B batch (w1 decomposition: 16 chunks x 64 lanes).
        for (open_idx, party, delta) in [(0usize, 0usize, 1u32), (63, 1, 17), (1023, 1, 12_345)] {
            let fault = ZqFaultInjection {
                target_open: Some(open_idx),
                party,
                delta,
                corrupt_mac: false,
            };
            let err =
                sign_authenticated_with_faults::<MlDsa44>(&keys, b"tamper", &[], None, Some(fault))
                    .expect_err("a tampered Z_q share must abort the arithmetic MAC check");
            assert!(
                matches!(&err, Error::MacCheckFailed { parties } if parties.is_empty()),
                "open {open_idx}: expected unattributed MacCheckFailed, got {err:?}"
            );
        }
    }

    #[test]
    fn authenticated_signing_identifies_the_cheating_party() {
        use confium_tc::boolean_mpc::spdz::ActiveFaultInjection;
        use confium_tc::boolean_mpc::zq_spdz::ZqFaultInjection;
        let out = inprocess::dealer_keygen::<MlDsa44>(&expanded(7), 2, 3).expect("dealer");
        // All three shares participate (n = 3: single-cheater identification
        // is possible for 3 or more parties).
        let blobs: Vec<&[u8]> = out.shares.iter().map(Vec::as_slice).collect();
        let keys = MpcKeyShare::from_share_blobs::<MlDsa44>(&blobs).expect("shares");
        for cheater in 0..3usize {
            // A cheating party submitting an inconsistent Boolean MAC share.
            let bool_fault = ActiveFaultInjection {
                target_gate: Some(0),
                flip_mask: 1,
                corrupt_party_mac: Some(cheater),
            };
            let err = sign_authenticated_with_faults::<MlDsa44>(
                &keys,
                b"tamper",
                &[],
                Some(bool_fault),
                None,
            )
            .expect_err("corrupted Boolean MAC share must abort");
            match err {
                Error::MacCheckFailed { parties } => assert_eq!(parties, vec![cheater]),
                other => panic!("expected MacCheckFailed, got {other:?}"),
            }

            // A cheating party submitting an inconsistent Z_q MAC share.
            let zq_fault = ZqFaultInjection {
                target_open: Some(0),
                party: cheater,
                delta: 5,
                corrupt_mac: true,
            };
            let err = sign_authenticated_with_faults::<MlDsa44>(
                &keys,
                b"tamper",
                &[],
                None,
                Some(zq_fault),
            )
            .expect_err("corrupted Z_q MAC share must abort");
            match err {
                Error::MacCheckFailed { parties } => assert_eq!(parties, vec![cheater]),
                other => panic!("expected MacCheckFailed, got {other:?}"),
            }
        }
    }

    #[test]
    fn mask_shares_reconstruct_the_exact_fips_range() {
        let params = Params::of::<MlDsa44>();
        let gamma1 = i64::from(params.gamma1);
        for n in [2usize, 3, 5] {
            let (shares, used) = sample_mask_shares(&params, n).expect("mask");
            assert_eq!(used, params.l * N * params.z_bits);
            let y = reconstruct_polyvec(&shares);
            assert_eq!(y.len(), params.l);
            let mut negatives = 0usize;
            for poly in &y {
                for &v in poly {
                    let centered = if v > Q / 2 {
                        i64::from(v) - i64::from(Q)
                    } else {
                        i64::from(v)
                    };
                    assert!(
                        centered >= -(gamma1 - 1) && centered <= gamma1,
                        "mask coefficient {centered} outside [−γ1+1, γ1] for n={n}"
                    );
                    if centered < 0 {
                        negatives += 1;
                    }
                }
            }
            let total = params.l * N;
            assert!(
                negatives > total / 4 && negatives < 3 * total / 4,
                "uniform mask must hit both signs: {negatives}/{total}"
            );
        }
    }
}
