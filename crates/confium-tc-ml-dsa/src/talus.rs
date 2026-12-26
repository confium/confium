//! One-round-online threshold ML-DSA following TALUS (arXiv:2603.22109).
//!
//! Splits threshold FIPS 204 signing into a message-independent offline
//! preprocessing phase and a single online round that emits byte-standard
//! ML-DSA-44, ML-DSA-65, or ML-DSA-87 signatures verifiable by an unmodified
//! FIPS 204 verifier.
//!
//! # Protocol overview
//!
//! 1. **Key distribution** ([`TalusKeyShare::from_party_share`]): signers hold
//!    degree-`(T-1)` Shamir shares of `s1` over `Z_q` plus the standard public
//!    key `pk = rho || t1Encode(t1)`. Neither `s2` nor `t0` is required during
//!    online signing.
//! 2. **Offline preprocessing** ([`preprocess_batch`]): samples uniform masks
//!    `y` in `[-(gamma1 - 1), gamma1]`, computes `w = A*y`, and applies the
//!    TALUS Bounded Carry Condition (BCC) filter `||LowBits(w)||_inf < gamma2 - beta`
//!    (theoretical pass rates ~43.2% for ML-DSA-44, ~31.7% for ML-DSA-65,
//!    ~39.1% for ML-DSA-87). Passing nonces are Shamir-shared across `1..=N`
//!    and published alongside `w1 = HighBits(w)` ONLY; `y` and `LowBits(w)` are
//!    immediately zeroized.
//! 3. **Single online round** ([`sign_partial`]): each signer in any T-subset
//!    consumes its [`PresignatureShare`] by value (preventing nonce reuse at
//!    compile time), derives `c_tilde = H(mu || w1Encode(w1))` locally, and
//!    emits `z_i = y_i + c * s1_i`. Because `z_i` is unscaled, signers do not
//!    need to know which other `T - 1` signers will respond.
//! 4. **Public aggregation** ([`combine`]): any aggregator interpolates `z` via
//!    Lagrange coefficients over the responding T-subset, checks
//!    `||z||_inf < gamma1 - beta`, computes `r = A*z - c*t1*2^d` purely from
//!    public data, derives `h` from `HighBits(r) != w1`, enforces `wt(h) <= omega`
//!    and `UseHint(h, r) == w1` (TALUS Safety Theorem), and self-verifies with
//!    the unmodified `ml-dsa` verifier.
//!
//! # Research trust boundary
//!
//! This module models TALUS's preprocessing enclave in software:
//! [`preprocess_batch`] transiently holds `(y, w)` to run the BCC filter
//! without exposing `LowBits(w)` (revealing `w` alongside `(z, c)` would expose
//! `c*(s2 - t0)` linearly). Production deployment replaces the in-process
//! preprocessor with an attested TEE or distributed MPC nonce generation.
//! Likewise, [`combine`] inspects candidate `z` values before applying the
//! `||z||_inf < gamma1 - beta` rejection check; aborted `z` candidates must not
//! be broadcast to untrusted parties.

use ml_dsa::{MlDsaParams, Signature, VerifyingKey};
use zeroize::Zeroize;

use crate::dealer::{PartyShare, parse_share};
use crate::encode::{decode_t1, encode_signature, encode_w1};
use crate::error::{Error, Result};
use crate::hash::{shake256, shake256_32, shake256_64};
use crate::lagrange::{lagrange_coefficients, shamir_share};
use crate::params::Params;
use crate::poly::{
    D, N, Poly, decompose_m, mul, ntt, ntt_inverse, poly_add, poly_high_bits_m, poly_infinity_norm,
    poly_low_bits_m, poly_mul_scalar, poly_pointwise, poly_sub, use_hint_m,
};
use crate::sampling::{
    expand_a, expand_mask, mul_by_ntt_challenge, sample_in_ball, sample_uniform,
};

const DOMAIN_PRESIG_ID: &[u8] = b"confium-tc-ml-dsa/talus/presig-id/v1";
const DOMAIN_SHARE_COEFF: u8 = 0x71;

/// One party's key material for TALUS one-round-online signing.
///
/// Holds only the party's Shamir share of `s1` and the public key; `s2` and
/// `t0` are never retained. Dropping this value zeroizes `s1`.
pub struct TalusKeyShare {
    params: Params,
    threshold: u32,
    party_count: u32,
    party_index: u16,
    public_key: Vec<u8>,
    tr: [u8; 64],
    s1: Vec<Poly>,
}

impl TalusKeyShare {
    /// Extract a TALUS key share from an existing dealer [`PartyShare`].
    #[must_use]
    pub fn from_party_share(share: &PartyShare) -> Self {
        let tr = shake256_64(&[&share.public_key]);
        Self {
            params: share.params,
            threshold: share.threshold,
            party_count: share.party_count,
            party_index: share.party_index,
            public_key: share.public_key.clone(),
            tr,
            s1: share.s1.clone(),
        }
    }

    /// Parse a serialized dealer share blob directly into a TALUS key share.
    ///
    /// # Errors
    ///
    /// Propagates validation errors from [`parse_share`].
    pub fn from_share_blob<P: MlDsaParams>(blob: &[u8]) -> Result<Self> {
        let parsed = parse_share::<P>(blob)?;
        Ok(Self::from_party_share(&parsed))
    }

    /// Construct a TALUS key share directly from dealer-less DKG outputs.
    #[must_use]
    pub(crate) fn from_parts(
        params: Params,
        threshold: u32,
        party_count: u32,
        party_index: u16,
        public_key: Vec<u8>,
        s1: Vec<Poly>,
    ) -> Self {
        let tr = shake256_64(&[&public_key]);
        Self {
            params,
            threshold,
            party_count,
            party_index,
            public_key,
            tr,
            s1,
        }
    }

    /// 1-based Shamir party index.
    #[must_use]
    pub fn party_index(&self) -> u16 {
        self.party_index
    }

    /// Threshold `T`.
    #[must_use]
    pub fn threshold(&self) -> u32 {
        self.threshold
    }

    /// Total party count `N`.
    #[must_use]
    pub fn party_count(&self) -> u32 {
        self.party_count
    }

    /// Standard FIPS 204 encoded public key.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Derived FIPS 204 parameters.
    #[must_use]
    pub fn params(&self) -> Params {
        self.params
    }
}

impl Drop for TalusKeyShare {
    fn drop(&mut self) {
        self.s1.zeroize();
    }
}

/// Single-use offline presignature share for one party.
///
/// Intentionally not `Clone`: [`sign_partial`] takes `PresignatureShare` by
/// value so a nonce share is consumed and zeroized on use.
pub struct PresignatureShare {
    id: [u8; 32],
    params_tag: u8,
    threshold: u32,
    party_count: u32,
    party_index: u16,
    w1: Vec<Poly>,
    y_share: Vec<Poly>,
}

impl PresignatureShare {
    /// Unique identifier tying all parties' shares of the same presignature.
    #[must_use]
    pub fn id(&self) -> &[u8; 32] {
        &self.id
    }

    /// 1-based Shamir party index this share belongs to.
    #[must_use]
    pub fn party_index(&self) -> u16 {
        self.party_index
    }

    /// High-bits commitment `w1 = HighBits(A*y)`.
    #[must_use]
    pub fn w1(&self) -> &[Poly] {
        &self.w1
    }
}

impl Drop for PresignatureShare {
    fn drop(&mut self) {
        self.y_share.zeroize();
    }
}

/// Statistics from an offline presignature preprocessing batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresignatureStats {
    /// Number of BCC-passing presignatures emitted.
    pub generated: usize,
    /// Total candidate nonces sampled before `generated` passed the BCC filter.
    pub attempts: usize,
}

/// Output of [`preprocess_batch`]: per-party queues of single-use presignature
/// shares plus BCC acceptance counters.
pub struct PresignatureBatch {
    /// `per_party[i]` holds the presignature shares for 1-based party `i + 1`.
    pub per_party: Vec<Vec<PresignatureShare>>,
    /// Empirical BCC filter counts.
    pub stats: PresignatureStats,
}

/// One signer's online-round contribution for a specific presignature.
#[derive(Debug, Clone)]
pub struct PartialSignature {
    /// Presignature identifier this partial responds to.
    pub presig_id: [u8; 32],
    /// 1-based Shamir party index of the signer.
    pub party_index: u16,
    /// Parameter set tag (44, 65, or 87).
    pub params_tag: u8,
    /// Challenge seed `c_tilde` derived from `(pk, message, ctx, w1)`.
    pub c_tilde: Vec<u8>,
    /// Public commitment `w1` bound to `presig_id`.
    pub w1: Vec<Poly>,
    /// Unscaled Shamir share `z_i = y_i + c * s1_i` in `R_q^l`.
    pub z_share: Vec<Poly>,
}

/// Run offline, message-independent TALUS presignature preprocessing.
///
/// Generates `count` presignatures passing the BCC filter
/// `||LowBits(A*y)||_inf < gamma2 - beta`, Shamir-shares each `y` across
/// `1..=party_count` with threshold `threshold`, and zeroizes `y` and `A*y`
/// before returning.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] on invalid `(threshold, party_count)`,
/// [`Error::MalformedShare`] if `public_key` has the wrong length, or
/// [`Error::Randomness`] if the OS RNG fails.
pub fn preprocess_batch<P: MlDsaParams>(
    public_key: &[u8],
    threshold: u32,
    party_count: u32,
    count: usize,
) -> Result<PresignatureBatch> {
    let params = Params::of::<P>();
    if threshold == 0 || party_count == 0 || threshold > party_count {
        return Err(Error::RosterConfig(
            "threshold must satisfy 1 <= threshold <= party_count",
        ));
    }
    if party_count > u32::from(u16::MAX) {
        return Err(Error::RosterConfig("party_count exceeds u16::MAX"));
    }
    if public_key.len() != params.public_key_bytes {
        return Err(Error::MalformedShare(
            "public key length does not match parameter set",
        ));
    }

    let n_parties = usize::try_from(party_count).expect("party_count fits usize");
    let degree = usize::try_from(threshold - 1).expect("threshold fits usize");
    let a_hat = expand_a(&public_key[..32], params.k, params.l);

    let mut per_party: Vec<Vec<PresignatureShare>> =
        (0..n_parties).map(|_| Vec::with_capacity(count)).collect();
    let mut generated = 0usize;
    let mut attempts = 0usize;

    while generated < count {
        attempts += 1;
        let mut mask_seed = [0u8; 64];
        getrandom::fill(&mut mask_seed).map_err(|e| Error::Randomness(e.to_string()))?;

        let mut y = expand_mask(&mask_seed, 0, params.l, params.gamma1, params.z_bits);
        mask_seed.zeroize();

        let mut w = mul_matrix_vec(&a_hat, &y);
        let bcc_ok = w.iter().all(|poly| {
            let low = poly_low_bits_m(poly, params.two_gamma2);
            poly_infinity_norm(&low) < params.gamma2_minus_beta
        });
        if !bcc_ok {
            y.zeroize();
            w.zeroize();
            continue;
        }

        let w1: Vec<Poly> = w
            .iter()
            .map(|poly| poly_high_bits_m(poly, params.two_gamma2))
            .collect();
        w.zeroize();

        let mut id_nonce = [0u8; 16];
        getrandom::fill(&mut id_nonce).map_err(|e| Error::Randomness(e.to_string()))?;
        let w1_encoded = encode_w1(&params, &w1);
        let id = shake256_32(&[
            DOMAIN_PRESIG_ID,
            &[params.tag],
            &public_key[..32],
            &w1_encoded,
            &id_nonce,
        ]);

        let y_shares = share_polynomial_vector(&y, threshold, party_count, degree)?;
        y.zeroize();

        for (party_slot, y_share) in y_shares.into_iter().enumerate() {
            let party_index = u16::try_from(party_slot + 1).expect("party_index fits u16");
            per_party[party_slot].push(PresignatureShare {
                id,
                params_tag: params.tag,
                threshold,
                party_count,
                party_index,
                w1: w1.clone(),
                y_share,
            });
        }
        generated += 1;
    }

    Ok(PresignatureBatch {
        per_party,
        stats: PresignatureStats {
            generated,
            attempts,
        },
    })
}

/// Execute the single TALUS online round for one signer.
///
/// Consumes `presig` by value so its nonce share is zeroized and cannot be
/// reused. `ctx` is the FIPS 204 domain-separation context (at most 255 bytes;
/// pass `&[]` for the standard empty context).
///
/// # Errors
///
/// Returns [`Error::MalformedMessage`] if `ctx.len() > 255`, or share-mismatch
/// errors if `presig` does not belong to `key`.
pub fn sign_partial(
    key: &TalusKeyShare,
    presig: PresignatureShare,
    message: &[u8],
    ctx: &[u8],
) -> Result<PartialSignature> {
    if ctx.len() > 255 {
        return Err(Error::MalformedMessage(
            "FIPS 204 context exceeds 255 bytes",
        ));
    }
    if presig.params_tag != key.params.tag {
        return Err(Error::ShareParameterMismatch {
            found: presig.params_tag,
            expected: key.params.tag,
        });
    }
    if presig.threshold != key.threshold {
        return Err(Error::ShareThresholdMismatch {
            share_threshold: presig.threshold,
            session_threshold: key.threshold,
        });
    }
    if presig.party_count != key.party_count {
        return Err(Error::SharePartyCountMismatch {
            share_party_count: presig.party_count,
            session_party_count: key.party_count,
        });
    }
    if presig.party_index != key.party_index {
        return Err(Error::SharePartyIndexMismatch {
            share_index: presig.party_index,
            session_index: key.party_index,
        });
    }

    let mu = compute_mu(&key.tr, message, ctx);
    let w1_encoded = encode_w1(&key.params, &presig.w1);
    let mut c_tilde = vec![0u8; key.params.c_tilde_bytes];
    shake256(&[&mu, &w1_encoded], &mut c_tilde);

    let c = sample_in_ball(&c_tilde, key.params.tau);
    let c_hat = ntt(&c);

    let mut z_share = Vec::with_capacity(key.params.l);
    for (y_poly, s1_poly) in presig.y_share.iter().zip(&key.s1) {
        let cs1 = mul_by_ntt_challenge(&c_hat, s1_poly);
        z_share.push(poly_add(y_poly, &cs1));
    }

    let partial = PartialSignature {
        presig_id: presig.id,
        party_index: key.party_index,
        params_tag: key.params.tag,
        c_tilde,
        w1: presig.w1.clone(),
        z_share,
    };
    drop(presig);
    Ok(partial)
}

/// Publicly combine at least `threshold` online partial signatures into a
/// standard FIPS 204 signature.
///
/// Requires only the public key and partials — no secret material (`s1`, `s2`,
/// or `t0`). Computes the hint from public `(A*z - c*t1*2^d, w1)` per the
/// TALUS Safety Theorem and verifies the assembled signature with the
/// unmodified `ml-dsa` verifier.
///
/// # Errors
///
/// Returns [`Error::BelowThreshold`], [`Error::MalformedMessage`],
/// [`Error::ShareParameterMismatch`], [`Error::RestartRequired`] when the
/// candidate fails the `z` norm bound, hint weight bound, or hint consistency,
/// or [`Error::AggregateVerificationFailed`] if final verification fails.
pub fn combine<P: MlDsaParams>(
    public_key: &[u8],
    threshold: u32,
    partials: &[PartialSignature],
    message: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>> {
    let params = Params::of::<P>();
    if ctx.len() > 255 {
        return Err(Error::MalformedMessage(
            "FIPS 204 context exceeds 255 bytes",
        ));
    }
    if public_key.len() != params.public_key_bytes {
        return Err(Error::MalformedShare(
            "public key length does not match parameter set",
        ));
    }
    let t = usize::try_from(threshold).expect("threshold fits usize");
    if t == 0 {
        return Err(Error::RosterConfig("threshold must be at least 1"));
    }
    if partials.len() < t {
        return Err(Error::BelowThreshold {
            have: partials.len(),
            need: threshold,
        });
    }

    let first = &partials[0];
    let mut seen_indices = Vec::with_capacity(partials.len());
    for p in partials {
        if p.params_tag != params.tag {
            return Err(Error::ShareParameterMismatch {
                found: p.params_tag,
                expected: params.tag,
            });
        }
        if p.party_index == 0 {
            return Err(Error::MalformedMessage("party index 0 is invalid"));
        }
        if seen_indices.contains(&p.party_index) {
            return Err(Error::MalformedMessage("duplicate party index in partials"));
        }
        if p.presig_id != first.presig_id
            || p.c_tilde != first.c_tilde
            || p.w1 != first.w1
            || p.z_share.len() != params.l
            || p.w1.len() != params.k
        {
            return Err(Error::MalformedMessage(
                "inconsistent presignature metadata across partials",
            ));
        }
        seen_indices.push(p.party_index);
    }

    let active = &partials[..t];
    let xs: Vec<u16> = active.iter().map(|p| p.party_index).collect();
    let lambdas = lagrange_coefficients(&xs);

    let mut z = vec![[0u32; N]; params.l];
    for (partial, &lambda) in active.iter().zip(&lambdas) {
        for (acc, share_poly) in z.iter_mut().zip(&partial.z_share) {
            let scaled = poly_mul_scalar(share_poly, lambda);
            *acc = poly_add(acc, &scaled);
        }
    }

    for poly in &z {
        if poly_infinity_norm(poly) >= params.gamma1_minus_beta {
            return Err(Error::RestartRequired);
        }
    }

    let tr = shake256_64(&[public_key]);
    let mu = compute_mu(&tr, message, ctx);
    let w1_encoded = encode_w1(&params, &first.w1);
    let mut expected_c_tilde = vec![0u8; params.c_tilde_bytes];
    shake256(&[&mu, &w1_encoded], &mut expected_c_tilde);
    if expected_c_tilde != first.c_tilde {
        return Err(Error::MalformedMessage(
            "challenge seed does not match public key, message, and w1",
        ));
    }

    let c = sample_in_ball(&first.c_tilde, params.tau);
    let c_hat = ntt(&c);
    let a_hat = expand_a(&public_key[..32], params.k, params.l);
    let az = mul_matrix_vec(&a_hat, &z);
    let t1 = decode_t1(&params, &public_key[32..])?;

    let mut h: Vec<Vec<bool>> = Vec::with_capacity(params.k);
    let mut hint_weight = 0usize;
    let scale = 1u32 << D;
    for i in 0..params.k {
        let mut t1_scaled = [0u32; N];
        for j in 0..N {
            t1_scaled[j] = mul(t1[i][j], scale);
        }
        let ct1_2d = mul_by_ntt_challenge(&c_hat, &t1_scaled);
        let r = poly_sub(&az[i], &ct1_2d);
        let mut bits = vec![false; N];
        for j in 0..N {
            let r1 = decompose_m(r[j], params.two_gamma2).0;
            let bit = r1 != first.w1[i][j];
            if use_hint_m(bit, r[j], params.two_gamma2) != first.w1[i][j] {
                return Err(Error::RestartRequired);
            }
            if bit {
                hint_weight += 1;
            }
            bits[j] = bit;
        }
        h.push(bits);
    }

    if hint_weight > params.omega {
        return Err(Error::RestartRequired);
    }

    let signature_bytes = encode_signature(&params, &first.c_tilde, &z, &h);
    debug_assert_eq!(signature_bytes.len(), params.signature_bytes);

    let vk_enc: ml_dsa::EncodedVerifyingKey<P> = public_key
        .try_into()
        .map_err(|_| Error::MalformedShare("public key does not fit parameter set"))?;
    let vk = VerifyingKey::<P>::decode(&vk_enc);
    let sig_enc: ml_dsa::EncodedSignature<P> = signature_bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::MalformedMessage("signature does not fit parameter set"))?;
    let sig = Signature::<P>::decode(&sig_enc).ok_or(Error::AggregateVerificationFailed)?;
    if !vk.verify_with_context(message, ctx, &sig) {
        return Err(Error::AggregateVerificationFailed);
    }

    Ok(signature_bytes)
}

/// Strictly one-round-online batched TALUS signing driver.
///
/// Each party in `keys` consumes its queue of `B` candidate presignature shares
/// in parallel (a single online round of `B` partials per signer) and the
/// aggregator returns the first candidate passing FIPS 204 rejection checks.
/// Sizing `B` to 16–32 yields >99.9% completion in a single online round.
///
/// # Errors
///
/// Returns [`Error::BelowThreshold`], [`Error::MalformedMessage`] on mismatched
/// batch sizes, [`Error::RejectionBudgetExhausted`] if every candidate in the
/// batch was rejected, or any error from [`sign_partial`] / [`combine`].
pub fn sign_one_round<P: MlDsaParams>(
    keys: &[TalusKeyShare],
    presigs_per_party: Vec<Vec<PresignatureShare>>,
    public_key: &[u8],
    threshold: u32,
    message: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>> {
    if (keys.len() as u32) < threshold {
        return Err(Error::BelowThreshold {
            have: keys.len(),
            need: threshold,
        });
    }
    if keys.len() != presigs_per_party.len() {
        return Err(Error::MalformedMessage(
            "presignature list count does not match key count",
        ));
    }
    let batch_len = presigs_per_party.first().map_or(0, Vec::len);
    if batch_len == 0 || presigs_per_party.iter().any(|q| q.len() != batch_len) {
        return Err(Error::MalformedMessage(
            "all participating parties must supply the same non-zero presignature batch length",
        ));
    }

    // Online round: every signer computes all batch partials locally in one shot.
    let mut partials_by_party: Vec<Vec<PartialSignature>> = Vec::with_capacity(keys.len());
    for (key, queue) in keys.iter().zip(presigs_per_party) {
        let mut party_partials = Vec::with_capacity(batch_len);
        for presig in queue {
            party_partials.push(sign_partial(key, presig, message, ctx)?);
        }
        partials_by_party.push(party_partials);
    }

    // Public aggregation: pick the first passing candidate.
    for candidate in 0..batch_len {
        let round_partials: Vec<PartialSignature> = partials_by_party
            .iter()
            .map(|p| p[candidate].clone())
            .collect();
        match combine::<P>(public_key, threshold, &round_partials, message, ctx) {
            Ok(sig) => return Ok(sig),
            Err(Error::RestartRequired) => continue,
            Err(other) => return Err(other),
        }
    }

    Err(Error::RejectionBudgetExhausted {
        attempts: u32::try_from(batch_len).unwrap_or(u32::MAX),
    })
}

pub(crate) fn compute_mu(tr: &[u8; 64], message: &[u8], ctx: &[u8]) -> [u8; 64] {
    let ctx_len = u8::try_from(ctx.len()).expect("ctx length checked <= 255");
    shake256_64(&[tr, &[0x00], &[ctx_len], ctx, message])
}

pub(crate) fn mul_matrix_vec(a_hat: &[Vec<Poly>], v: &[Poly]) -> Vec<Poly> {
    let v_hat: Vec<Poly> = v.iter().map(ntt).collect();
    let mut out = Vec::with_capacity(a_hat.len());
    for row in a_hat {
        let mut acc = [0u32; N];
        for (cell, v_poly) in row.iter().zip(&v_hat) {
            acc = poly_add(&acc, &poly_pointwise(cell, v_poly));
        }
        out.push(ntt_inverse(&acc));
    }
    out
}

fn share_polynomial_vector(
    polys: &[Poly],
    threshold: u32,
    party_count: u32,
    degree: usize,
) -> Result<Vec<Vec<Poly>>> {
    let parties = usize::try_from(party_count).expect("party_count fits usize");
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| Error::Randomness(e.to_string()))?;

    let mut out: Vec<Vec<Poly>> = (0..parties).map(|_| vec![[0u32; N]; polys.len()]).collect();
    let mut random_polys: Vec<Vec<Poly>> = Vec::with_capacity(polys.len());
    let mut xof_slot = 0u16;
    for _ in 0..polys.len() {
        let mut coeffs_for_poly = Vec::with_capacity(degree);
        for _ in 0..degree {
            coeffs_for_poly.push(sample_uniform(&seed, DOMAIN_SHARE_COEFF, xof_slot));
            xof_slot = xof_slot.wrapping_add(1);
        }
        random_polys.push(coeffs_for_poly);
    }
    seed.zeroize();

    let mut randoms = Vec::with_capacity(degree);
    for (poly_index, poly) in polys.iter().enumerate() {
        for (coeff_index, &coeff) in poly.iter().enumerate() {
            randoms.clear();
            for deg_poly in &random_polys[poly_index] {
                randoms.push(deg_poly[coeff_index]);
            }
            let shares = shamir_share(coeff, threshold, party_count, &randoms);
            for (party, &share) in shares.iter().enumerate() {
                out[party][poly_index][coeff_index] = share;
            }
        }
    }
    for vec in &mut random_polys {
        vec.zeroize();
    }
    randoms.zeroize();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inprocess;
    use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, SigningKey};

    fn test_keys<P: MlDsaParams>(
        seed_byte: u8,
        threshold: u32,
        party_count: u32,
    ) -> (Vec<u8>, Vec<TalusKeyShare>) {
        let ssk = SigningKey::<P>::from_seed(&[seed_byte; 32].into());
        #[allow(deprecated)]
        let expanded = ssk.expanded_key().to_expanded().to_vec();
        let dealer = inprocess::dealer_keygen::<P>(&expanded, threshold, party_count)
            .expect("dealer keygen");
        let shares: Vec<TalusKeyShare> = dealer
            .shares
            .iter()
            .map(|b| TalusKeyShare::from_share_blob::<P>(b).expect("parse talus share"))
            .collect();
        (dealer.public_key, shares)
    }

    fn run_roundtrip<P: MlDsaParams>(
        seed_byte: u8,
        threshold: u32,
        party_count: u32,
        subset: &[usize],
        ctx: &[u8],
    ) {
        let (pk, all_keys) = test_keys::<P>(seed_byte, threshold, party_count);
        let batch = preprocess_batch::<P>(&pk, threshold, party_count, 32).expect("preprocess");
        assert_eq!(batch.stats.generated, 32);
        assert!(batch.stats.attempts >= 32);

        let mut all_presigs = batch.per_party;
        let selected_keys: Vec<TalusKeyShare> = subset
            .iter()
            .map(|&idx| {
                let s = &all_keys[idx];
                TalusKeyShare {
                    params: s.params,
                    threshold: s.threshold,
                    party_count: s.party_count,
                    party_index: s.party_index,
                    public_key: s.public_key.clone(),
                    tr: s.tr,
                    s1: s.s1.clone(),
                }
            })
            .collect();
        let selected_presigs: Vec<Vec<PresignatureShare>> = subset
            .iter()
            .map(|&idx| std::mem::take(&mut all_presigs[idx]))
            .collect();

        let message = b"confium talus one-round threshold ml-dsa";
        let sig_bytes = sign_one_round::<P>(
            &selected_keys,
            selected_presigs,
            &pk,
            threshold,
            message,
            ctx,
        )
        .expect("one-round TALUS sign");
        assert_eq!(sig_bytes.len(), Params::of::<P>().signature_bytes);

        let vk_enc: ml_dsa::EncodedVerifyingKey<P> = pk.as_slice().try_into().expect("vk len");
        let vk = VerifyingKey::<P>::decode(&vk_enc);
        let sig_enc: ml_dsa::EncodedSignature<P> =
            sig_bytes.as_slice().try_into().expect("sig len");
        let sig = Signature::<P>::decode(&sig_enc).expect("sig decode");
        assert!(vk.verify_with_context(message, ctx, &sig));
        assert!(!vk.verify_with_context(b"tampered", ctx, &sig));
    }

    #[test]
    fn talus_one_round_ml_dsa_44_2_of_3() {
        run_roundtrip::<MlDsa44>(11, 2, 3, &[0, 2], &[]);
    }

    #[test]
    fn talus_one_round_ml_dsa_65_3_of_5_non_prefix_with_context() {
        run_roundtrip::<MlDsa65>(22, 3, 5, &[0, 2, 4], b"confium-ctx");
    }

    #[test]
    fn talus_one_round_ml_dsa_87_3_of_5() {
        run_roundtrip::<MlDsa87>(33, 3, 5, &[1, 3, 4], &[]);
    }

    #[test]
    fn talus_bcc_pass_rate_matches_theory_ballpark() {
        let (pk, _) = test_keys::<MlDsa44>(44, 2, 3);
        let batch = preprocess_batch::<MlDsa44>(&pk, 2, 3, 40).expect("preprocess");
        // Theoretical BCC pass rate for ML-DSA-44 is ~43.2% (attempts ~ 93 for 40 hits).
        // Wide statistical envelope [15%, 80%] avoids flake while proving BCC filtering ran.
        let rate = (batch.stats.generated as f64) / (batch.stats.attempts as f64);
        assert!(
            (0.15..=0.80).contains(&rate),
            "unexpected BCC pass rate {rate:.3} ({}/{})",
            batch.stats.generated,
            batch.stats.attempts
        );
    }

    #[test]
    fn talus_rejects_below_threshold_duplicate_and_bad_context() {
        let (pk, keys) = test_keys::<MlDsa44>(55, 2, 3);
        let mut batch = preprocess_batch::<MlDsa44>(&pk, 2, 3, 2).expect("preprocess");
        let p0 = batch.per_party[0].remove(0);
        let p1 = batch.per_party[1].remove(0);
        let p0_b = batch.per_party[0].remove(0);

        // Oversized context rejected at sign_partial.
        let big_ctx = [0u8; 256];
        assert!(matches!(
            sign_partial(&keys[0], p0_b, b"m", &big_ctx),
            Err(Error::MalformedMessage(_))
        ));

        let partial0 = sign_partial(&keys[0], p0, b"m", &[]).expect("p0");
        let mut partial1 = sign_partial(&keys[1], p1, b"m", &[]).expect("p1");

        // Below threshold rejected.
        assert!(matches!(
            combine::<MlDsa44>(&pk, 2, std::slice::from_ref(&partial0), b"m", &[]),
            Err(Error::BelowThreshold { have: 1, need: 2 })
        ));

        // Duplicate party index rejected.
        assert!(matches!(
            combine::<MlDsa44>(&pk, 2, &[partial0.clone(), partial0.clone()], b"m", &[]),
            Err(Error::MalformedMessage(_))
        ));

        // Corrupted partial signature fails norm/hint/verify check (never accepts).
        partial1.z_share[0][0] = crate::poly::add(partial1.z_share[0][0], 12345);
        assert!(combine::<MlDsa44>(&pk, 2, &[partial0, partial1], b"m", &[]).is_err());
    }
}
