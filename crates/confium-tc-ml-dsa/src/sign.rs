//! T-of-N aggregation for a standard FIPS 204 signature.
//!
//! # Protocol shape (research grade)
//!
//! Parties hold coefficient-wise Shamir shares (from the
//! [`crate::dealer`] module) of s1, s2, t0 against a threshold T over a
//! roster of N parties. One signing ceremony produces the standard
//! ML-DSA signature `(c̃, z, h)` for the aggregate key; the aggregate
//! arithmetic is linear, so plain addition reconstructs the
//! single-party values:
//!
//! ```text
//! y   = Σ_{i∈S} y_i          (aggregate mask)
//! s1  = Σ_{i∈S} λ_i·s1_i     (Lagrange over the participant set)
//! ```
//!
//! Five framework rounds:
//!
//! 1. **Commit** — each party draws a mask seed `ρ_y` (from which
//!    `y_i = ExpandMask(ρ_y, 0)`) and four pad seeds
//!    `σ_w, σ_z, σ_2, σ_0`, and broadcasts a binding hash of all five.
//! 2. **Reveal seeds** — parties broadcast the seeds; every peer checks
//!    them against the round-1 commitments. The participant set S and
//!    the pad canceller (lowest x) are fixed here.
//! 3. **Masked w shares** — each party broadcasts
//!    `p_i = A·y_i + ν_i^w` (k polynomials, one-time-pad masked). The
//!    pads cancel by construction, so the sum equals
//!    `w = A·Σ_{i∈S} y_i`. Every party derives the challenge
//!    `c̃ = H(μ ‖ w1Encode(HighBits(w)))` and `c = SampleInBall(c̃)`
//!    locally.
//! 4. **Masked responses** — each party broadcasts
//!    `ζ_i = y_i + λ_i·(c·s1_i) + ν_i^z` (l polynomials),
//!    `ξ_i^2 = λ_i·(c·s2_i) + ν_i^2` and `ξ_i^0 = λ_i·(c·t0_i) + ν_i^0`
//!    (k polynomials each). No party ever transmits its share.
//! 5. **Aggregate** — sums with cancelled pads give
//!    `z = Σ ζ_i`, `c·s2 = Σ ξ_i^2`, `c·t0 = Σ ξ_i^0`; the FIPS 204
//!    rejection checks run on the aggregate
//!    (`‖z‖∞ < γ1−β`, `‖r0‖∞ < γ2−β`, `‖c·t0‖∞ < γ2`, `wt(h) ≤ ω`);
//!    on failure the ceremony restarts with fresh masks. The assembled
//!    signature is verified against the aggregate public key with the
//!    unmodified `ml-dsa` verifier before being emitted.
//!
//! ## What is (and is not) protected
//!
//! Individual shares s1_i, s2_i, t0_i and individual masks y_i are
//! never transmitted; every secret-dependent transmission is a
//! one-time-pad masked vector whose pads cancel only in the sum. The
//! *aggregate* intermediates required by the FIPS 204 checks (w, c·s2,
//! c·t0, z) are visible to whoever performs the aggregation — in this
//! all-to-all model, every participant. See
//! [`SECURITY`](crate::SECURITY) for the full leakage analysis; this is
//! a research prototype with **no production claims**.

use std::collections::BTreeMap;
use std::marker::PhantomData;

use ml_dsa::{MlDsaParams, Signature, VerifyingKey};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::dealer::PartyShare;
use crate::encode::{encode_signature, encode_w1};
use crate::error::{Error, Result};
use crate::hash::{shake256, shake256_32, shake256_64};
use crate::lagrange::lagrange_coefficients;
use crate::params::Params;
use crate::poly::{
    N, Poly, Q, add, make_hint_m, neg, ntt, ntt_inverse, poly_add, poly_high_bits_m,
    poly_infinity_norm, poly_low_bits_m, poly_mul_scalar, poly_pointwise, poly_sub,
};
use crate::sampling::{
    expand_a, expand_mask, mul_by_ntt_challenge, sample_in_ball, sample_uniform,
};

/// Wire tag for the round-1 commitment broadcast.
const TAG_COMMIT: u8 = 0x11;
/// Wire tag for the round-2 seed reveal.
const TAG_SEEDS: u8 = 0x12;
/// Wire tag for the round-3 masked `A·y_i` share.
const TAG_MASKED_W: u8 = 0x13;
/// Wire tag for the round-4 masked response shares.
const TAG_RESPONSE: u8 = 0x14;

/// Domain separator for the signing commitment hash.
const DOMAIN_SIGN_COMMIT: &[u8] = b"confium-tc-ml-dsa/sign-commit/v1";

/// Pad domain for the masked `A·y_i` shares.
const PAD_DOMAIN_W: u8 = 0x21;
/// Pad domain for the masked response (`z`) shares.
const PAD_DOMAIN_Z: u8 = 0x22;
/// Pad domain for the masked `c·s2` shares.
const PAD_DOMAIN_S2: u8 = 0x23;
/// Pad domain for the masked `c·t0` shares.
const PAD_DOMAIN_T0: u8 = 0x24;

/// Total framework rounds in the signing ceremony.
pub(crate) const SIGN_ROUNDS: u8 = 5;

/// One party's zeroized secret state.
struct PartySecrets {
    x: u16,
    public_key: Vec<u8>,
    tr: [u8; 64],
    s1: Vec<Poly>,
    s2: Vec<Poly>,
    t0: Vec<Poly>,
}

impl Drop for PartySecrets {
    fn drop(&mut self) {
        self.tr.zeroize();
        self.s1.zeroize();
        self.s2.zeroize();
        self.t0.zeroize();
    }
}

/// Seeds revealed in round 2.
#[derive(Clone)]
struct PeerSeeds {
    rho_y: [u8; 32],
    sigma_w: [u8; 32],
    sigma_z: [u8; 32],
    sigma_2: [u8; 32],
    sigma_0: [u8; 32],
}

impl PeerSeeds {
    fn commit_hash(&self, params_tag: u8, x: u16) -> [u8; 32] {
        shake256_32(&[
            DOMAIN_SIGN_COMMIT,
            &[params_tag],
            &x.to_be_bytes(),
            &self.rho_y,
            &self.sigma_w,
            &self.sigma_z,
            &self.sigma_2,
            &self.sigma_0,
        ])
    }

    fn pad_seed(&self, domain: u8) -> &[u8; 32] {
        match domain {
            PAD_DOMAIN_W => &self.sigma_w,
            PAD_DOMAIN_Z => &self.sigma_z,
            PAD_DOMAIN_S2 => &self.sigma_2,
            _ => &self.sigma_0,
        }
    }
}

/// One party's in-process signing session. Implements
/// [`confium_tc::registry::SessionImpl`]; all sessions in the signing
/// subset converge on the same signature bytes.
pub(crate) struct SignSession<P: MlDsaParams> {
    params: Params,
    _set: PhantomData<fn() -> P>,
    party_id: String,
    /// Number of sessions in this ceremony (= participating subset |S|).
    /// The mask bound divides by this, not by the dealer threshold.
    session_parties: usize,
    threshold: u32,
    secrets: PartySecrets,
    message: Vec<u8>,
    round: u8,

    // Round-1 material (ours).
    rho_y: [u8; 32],
    sigma_w: [u8; 32],
    sigma_z: [u8; 32],
    sigma_2: [u8; 32],
    sigma_0: [u8; 32],
    y: Vec<Poly>,
    commit: [u8; 32],

    // Peer bookkeeping.
    peer_commits: BTreeMap<u16, [u8; 32]>,
    peer_seeds: BTreeMap<u16, PeerSeeds>,
    participants: Vec<u16>,

    // Our masked A·y share, computed in round 3 and reused in round 4.
    own_masked_w: Vec<Poly>,

    // Aggregate state.
    w: Vec<Poly>,
    c_tilde: Vec<u8>,
    c_hat: Poly,
    lambda: u32,
    own_response: Option<(Vec<Poly>, Vec<Poly>, Vec<Poly>)>,
    signature: Option<Vec<u8>>,
}

impl<P: MlDsaParams> Drop for SignSession<P> {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl<P: MlDsaParams> SignSession<P> {
    /// Zeroize every secret buffer held by the session.
    fn zeroize_secrets(&mut self) {
        self.rho_y.zeroize();
        self.sigma_w.zeroize();
        self.sigma_z.zeroize();
        self.sigma_2.zeroize();
        self.sigma_0.zeroize();
        for poly in self.y.iter_mut().chain(self.own_masked_w.iter_mut()) {
            poly.zeroize();
        }
        if let Some((z, cs2, ct0)) = &mut self.own_response {
            for poly in z.iter_mut().chain(cs2.iter_mut()).chain(ct0.iter_mut()) {
                poly.zeroize();
            }
        }
    }
}

impl<P: MlDsaParams> SignSession<P> {
    /// Build the party's signing session from a parsed share blob.
    ///
    /// `session_parties` is the number of sessions the driver built for
    /// this ceremony (the participating subset size |S|). The mask bound
    /// divides by |S| — not by the dealer threshold — because signing
    /// with more than T supplied shares is legal and every supplied
    /// share contributes a mask to the aggregate.
    pub(crate) fn new(
        params: &confium_tc::SessionParams,
        share: PartyShare,
        session_parties: usize,
    ) -> Result<Box<Self>> {
        let threshold = params.threshold;
        let party_count = params.parties.len();
        let roster: Vec<String> = params
            .parties
            .parties()
            .iter()
            .map(|p| p.id.clone())
            .collect();
        if threshold == 0 {
            return Err(Error::RosterConfig("threshold must be at least 1"));
        }
        if usize::try_from(threshold).map_err(|_| Error::RosterConfig("threshold overflow"))?
            > party_count
        {
            return Err(Error::RosterConfig("threshold exceeds party count"));
        }
        if share.threshold() != threshold {
            return Err(Error::ShareThresholdMismatch {
                share_threshold: share.threshold(),
                session_threshold: threshold,
            });
        }
        // The signing roster is the participating subset, so the share's
        // dealer-time party count may exceed it. The protocol identity of
        // this session is the share's dealer-assigned index, not the
        // driver's slot: any T-of-N subset must be signable.
        let _ = party_count;
        if share.public_key().len() != share.params.public_key_bytes {
            return Err(Error::MalformedShare("public key length mismatch"));
        }

        let tr = shake256_64(&[share.public_key()]);
        let party_id = roster[params.this_party_idx].clone();

        // Move the secret material out of the parsed share (which
        // zeroizes its own buffers on drop); `mem::take` leaves empty
        // vectors behind so the share's `Drop` stays valid.
        let mut share = share;
        let s1 = std::mem::take(&mut share.s1);
        let s2 = std::mem::take(&mut share.s2);
        let t0 = std::mem::take(&mut share.t0);
        let public_key = std::mem::take(&mut share.public_key);

        Ok(Box::new(SignSession {
            params: share.params,
            _set: PhantomData,
            party_id,
            session_parties,
            threshold,
            secrets: PartySecrets {
                x: share.party_index(),
                public_key,
                tr,
                s1,
                s2,
                t0,
            },
            message: params.message.clone().unwrap_or_default(),
            round: 0,
            rho_y: [0u8; 32],
            sigma_w: [0u8; 32],
            sigma_z: [0u8; 32],
            sigma_2: [0u8; 32],
            sigma_0: [0u8; 32],
            y: Vec::new(),
            commit: [0u8; 32],
            peer_commits: BTreeMap::new(),
            peer_seeds: BTreeMap::new(),
            participants: Vec::new(),
            own_masked_w: Vec::new(),
            w: Vec::new(),
            c_tilde: Vec::new(),
            c_hat: [0u32; N],
            lambda: 0,
            own_response: None,
            signature: None,
        }))
    }

    fn random_seed(out: &mut [u8; 32]) -> Result<()> {
        getrandom::fill(out).map_err(|e| Error::Randomness(e.to_string()))
    }

    fn round1(&mut self) -> Result<confium_tc::RoundResult> {
        Self::random_seed(&mut self.rho_y)?;
        Self::random_seed(&mut self.sigma_w)?;
        Self::random_seed(&mut self.sigma_z)?;
        Self::random_seed(&mut self.sigma_2)?;
        Self::random_seed(&mut self.sigma_0)?;
        // Each party samples a mask in (−B, B] with B = γ1/|S|, where |S|
        // is the participating-session count, so the aggregate mask Σy_i
        // stays inside the FIPS 204 range (−γ1, γ1]; a full-range
        // per-party mask would make the sum exceed γ1 and every aggregate
        // would be rejected. Dividing by the dealer threshold instead
        // would under-bound whenever the ceremony runs with more than T
        // supplied shares and make every aggregate reject.
        // Floor to a power of two so `ExpandMask`'s bit packing can
        // represent the full range [0, 2B) exactly; a non-power-of-two B
        // overflows the bit width and violates the range contract.
        let max_bound = self.params.gamma1
            / u32::try_from(self.session_parties.max(1))
                .map_err(|_| Error::RosterConfig("session party count overflow"))?;
        let mask_bound = 1u32 << (crate::poly::bit_len(max_bound.max(1)) - 1);
        let mask_bits = crate::poly::bit_len(2 * mask_bound - 1);
        self.y = expand_mask(&self.rho_y, 0, self.params.l, mask_bound, mask_bits);
        let seeds = PeerSeeds {
            rho_y: self.rho_y,
            sigma_w: self.sigma_w,
            sigma_z: self.sigma_z,
            sigma_2: self.sigma_2,
            sigma_0: self.sigma_0,
        };
        self.commit = seeds.commit_hash(self.params.tag, self.secrets.x);

        let mut payload = vec![TAG_COMMIT];
        payload.extend_from_slice(&self.secrets.x.to_be_bytes());
        payload.extend_from_slice(&self.commit);
        let msg = confium_tc::Message::broadcast(&self.party_id, 1, payload);
        Ok(confium_tc::RoundResult::new(vec![msg], false))
    }

    fn round2(&mut self, incoming: &[confium_tc::Message]) -> Result<confium_tc::RoundResult> {
        for m in incoming {
            if m.round != 1 || m.payload.first() != Some(&TAG_COMMIT) {
                continue;
            }
            if m.payload.len() != 35 {
                return Err(Error::MalformedMessage("bad commitment payload length"));
            }
            let x = u16::from_be_bytes([m.payload[1], m.payload[2]]);
            if x == self.secrets.x {
                return Err(Error::MalformedMessage("commitment claims our own index"));
            }
            let mut commit = [0u8; 32];
            commit.copy_from_slice(&m.payload[3..]);
            if self.peer_commits.insert(x, commit).is_some() {
                return Err(Error::MalformedMessage("duplicate commitment index"));
            }
        }
        let have = self.peer_commits.len() + 1;
        if have
            < usize::try_from(self.threshold)
                .map_err(|_| Error::RosterConfig("threshold overflow"))?
        {
            return Err(Error::BelowThreshold {
                have,
                need: self.threshold,
            });
        }

        let mut payload = vec![TAG_SEEDS];
        payload.extend_from_slice(&self.secrets.x.to_be_bytes());
        payload.extend_from_slice(&self.rho_y);
        payload.extend_from_slice(&self.sigma_w);
        payload.extend_from_slice(&self.sigma_z);
        payload.extend_from_slice(&self.sigma_2);
        payload.extend_from_slice(&self.sigma_0);
        let msg = confium_tc::Message::broadcast(&self.party_id, 2, payload);
        Ok(confium_tc::RoundResult::new(vec![msg], false))
    }

    fn round3(&mut self, incoming: &[confium_tc::Message]) -> Result<confium_tc::RoundResult> {
        for m in incoming {
            if m.round != 2 || m.payload.first() != Some(&TAG_SEEDS) {
                continue;
            }
            if m.payload.len() != 163 {
                return Err(Error::MalformedMessage("bad seed payload length"));
            }
            let x = u16::from_be_bytes([m.payload[1], m.payload[2]]);
            let mut fields = [[0u8; 32]; 5];
            for (i, field) in fields.iter_mut().enumerate() {
                field.copy_from_slice(&m.payload[3 + i * 32..3 + (i + 1) * 32]);
            }
            let seeds = PeerSeeds {
                rho_y: fields[0],
                sigma_w: fields[1],
                sigma_z: fields[2],
                sigma_2: fields[3],
                sigma_0: fields[4],
            };
            let Some(expected_commit) = self.peer_commits.get(&x) else {
                return Err(Error::InvalidCommitment { party: x });
            };
            if !bool::from(seeds.commit_hash(self.params.tag, x).ct_eq(expected_commit)) {
                return Err(Error::InvalidCommitment { party: x });
            }
            if self.peer_seeds.insert(x, seeds).is_some() {
                return Err(Error::MalformedMessage("duplicate seed index"));
            }
        }
        // Every committing peer must have revealed seeds.
        for &x in self.peer_commits.keys() {
            if !self.peer_seeds.contains_key(&x) {
                return Err(Error::MissingCommitment { party: x });
            }
        }

        // Fix the participant set (ascending by x); the pad canceller
        // is the lowest x.
        let mut participants: Vec<u16> = self.peer_seeds.keys().copied().collect();
        participants.push(self.secrets.x);
        participants.sort_unstable();
        self.participants = participants;

        // p_i = A·y_i + ν_i^w (masked A·y share).
        let pad_w = self.pads(PAD_DOMAIN_W);
        self.own_masked_w = self.masked_ay(&pad_w);

        let mut payload = vec![TAG_MASKED_W];
        payload.extend_from_slice(&self.secrets.x.to_be_bytes());
        for poly in &self.own_masked_w {
            payload.extend(encode_u32_poly(poly));
        }
        let msg = confium_tc::Message::broadcast(&self.party_id, 3, payload);
        Ok(confium_tc::RoundResult::new(vec![msg], false))
    }

    fn round4(&mut self, incoming: &[confium_tc::Message]) -> Result<confium_tc::RoundResult> {
        // Aggregate the masked w shares; the pads cancel, leaving
        // w = A·Σ y_i.
        let mut w: Vec<Poly> = vec![[0u32; N]; self.params.k];
        let mut seen_participants = 0usize;
        for m in incoming {
            if m.round != 3 || m.payload.first() != Some(&TAG_MASKED_W) {
                continue;
            }
            if m.payload.len() != 3 + self.params.k * 4 * N {
                return Err(Error::MalformedMessage("bad masked-w payload length"));
            }
            let x = u16::from_be_bytes([m.payload[1], m.payload[2]]);
            if x == self.secrets.x || !self.participants.contains(&x) {
                return Err(Error::MalformedMessage("masked-w from non-participant"));
            }
            for (i, poly) in w.iter_mut().enumerate() {
                let start = 3 + i * 4 * N;
                let received = decode_u32_poly(&m.payload[start..start + 4 * N])?;
                *poly = poly_add(poly, &received);
            }
            seen_participants += 1;
        }
        if seen_participants != self.participants.len() - 1 {
            let missing = self
                .participants
                .iter()
                .copied()
                .find(|&x| x != self.secrets.x)
                .unwrap_or(self.secrets.x);
            return Err(Error::MissingCommitment { party: missing });
        }
        for (i, poly) in w.iter_mut().enumerate() {
            *poly = poly_add(poly, &self.own_masked_w[i]);
        }
        self.w = w;

        // Challenge: c̃ = H(μ ‖ w1Encode(HighBits(w))), c = SampleInBall(c̃).
        let mu = self.compute_mu();
        let w1: Vec<Poly> = self
            .w
            .iter()
            .map(|p| poly_high_bits_m(p, self.params.two_gamma2))
            .collect();
        let w1_enc = encode_w1(&self.params, &w1);
        let mut c_tilde = vec![0u8; self.params.c_tilde_bytes];
        shake256(&[&mu, &w1_enc], &mut c_tilde);
        self.c_tilde = c_tilde;
        self.c_hat = ntt(&sample_in_ball(&self.c_tilde, self.params.tau));

        // Our Lagrange weight over the participant set.
        self.lambda = self.own_lambda();

        // Masked response shares (sent now, reused in round 5).
        // z_i = y_i + λ_i·(c·s1_i): the Lagrange weight applies to the
        // challenge term only — masks are additive shares, not Lagrange
        // shares, so they must not be scaled.
        let cs1: Vec<Poly> = self
            .y
            .iter()
            .zip(self.secrets.s1.iter())
            .map(|(y_poly, s1_poly)| {
                poly_add(
                    y_poly,
                    &poly_mul_scalar(&mul_by_ntt_challenge(&self.c_hat, s1_poly), self.lambda),
                )
            })
            .collect();
        let cs2: Vec<Poly> = self
            .secrets
            .s2
            .iter()
            .map(|s| mul_by_ntt_challenge(&self.c_hat, s))
            .map(|p| poly_mul_scalar(&p, self.lambda))
            .collect();
        let ct0: Vec<Poly> = self
            .secrets
            .t0
            .iter()
            .map(|s| mul_by_ntt_challenge(&self.c_hat, s))
            .map(|p| poly_mul_scalar(&p, self.lambda))
            .collect();

        let masked_z = self.apply_pads(PAD_DOMAIN_Z, &cs1);
        let masked_cs2 = self.apply_pads(PAD_DOMAIN_S2, &cs2);
        let masked_ct0 = self.apply_pads(PAD_DOMAIN_T0, &ct0);
        self.own_response = Some((masked_z.clone(), masked_cs2.clone(), masked_ct0.clone()));

        let mut payload = vec![TAG_RESPONSE];
        payload.extend_from_slice(&self.secrets.x.to_be_bytes());
        for poly in masked_z.iter().chain(&masked_cs2).chain(&masked_ct0) {
            payload.extend(encode_u32_poly(poly));
        }
        let msg = confium_tc::Message::broadcast(&self.party_id, 4, payload);
        Ok(confium_tc::RoundResult::new(vec![msg], false))
    }

    fn round5(&mut self, incoming: &[confium_tc::Message]) -> Result<confium_tc::RoundResult> {
        // Move our own response out of the session (no secret clones).
        let (mut z, mut cs2, mut ct0) =
            self.own_response.take().ok_or(Error::SessionNotComplete)?;
        let total_polys = self.params.l + 2 * self.params.k;

        let mut received = 0usize;
        for m in incoming {
            if m.round != 4 || m.payload.first() != Some(&TAG_RESPONSE) {
                continue;
            }
            if m.payload.len() != 3 + total_polys * 4 * N {
                return Err(Error::MalformedMessage("bad response payload length"));
            }
            let x = u16::from_be_bytes([m.payload[1], m.payload[2]]);
            if x == self.secrets.x || !self.participants.contains(&x) {
                return Err(Error::MalformedMessage("response from non-participant"));
            }
            let mut offset = 3;
            let accumulate = |polys: &mut [Poly], offset: &mut usize| -> Result<()> {
                for poly in polys.iter_mut() {
                    let chunk = &m.payload[*offset..*offset + 4 * N];
                    *poly = poly_add(poly, &decode_u32_poly(chunk)?);
                    *offset += 4 * N;
                }
                Ok(())
            };
            accumulate(&mut z, &mut offset)?;
            accumulate(&mut cs2, &mut offset)?;
            accumulate(&mut ct0, &mut offset)?;
            received += 1;
        }
        if received != self.participants.len() - 1 {
            let missing = self
                .participants
                .iter()
                .copied()
                .find(|&x| x != self.secrets.x)
                .unwrap_or(self.secrets.x);
            return Err(Error::MissingCommitment { party: missing });
        }

        self.finalize(z, cs2, ct0)?;
        Ok(confium_tc::RoundResult::done())
    }

    /// FIPS 204 rejection checks on the aggregate, hint computation,
    /// signature assembly, and verification with the unmodified
    /// `ml-dsa` verifier.
    fn finalize(&mut self, z: Vec<Poly>, cs2: Vec<Poly>, ct0: Vec<Poly>) -> Result<()> {
        let two_gamma2 = self.params.two_gamma2;

        // ‖z‖∞ < γ1 − β
        for poly in &z {
            if poly_infinity_norm(poly) >= self.params.gamma1_minus_beta {
                return Err(Error::RestartRequired);
            }
        }
        // r0 = LowBits(w − c·s2); ‖r0‖∞ < γ2 − β
        for (w_poly, cs2_poly) in self.w.iter().zip(&cs2) {
            let diff = poly_sub(w_poly, cs2_poly);
            let r0_poly = poly_low_bits_m(&diff, two_gamma2);
            if poly_infinity_norm(&r0_poly) >= self.params.gamma2_minus_beta {
                return Err(Error::RestartRequired);
            }
        }
        // ‖c·t0‖∞ < γ2
        for poly in &ct0 {
            if poly_infinity_norm(poly) >= self.params.gamma2 {
                return Err(Error::RestartRequired);
            }
        }

        // h = MakeHint(−c·t0, w − c·s2 + c·t0); wt(h) ≤ ω
        let mut h: Vec<Vec<bool>> = Vec::with_capacity(self.params.k);
        let mut hint_weight = 0usize;
        for (i, ct0_poly) in ct0.iter().enumerate() {
            let base = poly_sub(&self.w[i], &cs2[i]);
            let mut bits = vec![false; N];
            for (c, bit) in bits.iter_mut().enumerate() {
                let r = add(base[c], ct0_poly[c]);
                *bit = make_hint_m(neg(ct0_poly[c]), r, two_gamma2);
            }
            hint_weight += bits.iter().filter(|b| **b).count();
            h.push(bits);
        }
        if hint_weight > self.params.omega {
            return Err(Error::RestartRequired);
        }

        let signature_bytes = encode_signature(&self.params, &self.c_tilde, &z, &h);
        debug_assert_eq!(signature_bytes.len(), self.params.signature_bytes);

        // Verify with the unmodified FIPS 204 verifier against the
        // aggregate public key before emitting.
        let vk_enc: ml_dsa::EncodedVerifyingKey<P> = self
            .secrets
            .public_key
            .as_slice()
            .try_into()
            .map_err(|_| Error::MalformedShare("public key does not fit the parameter set"))?;
        let vk = VerifyingKey::<P>::decode(&vk_enc);
        let sig_enc: ml_dsa::EncodedSignature<P> = signature_bytes
            .as_slice()
            .try_into()
            .map_err(|_| Error::MalformedMessage("signature does not fit the parameter set"))?;
        let sig = Signature::<P>::decode(&sig_enc).ok_or(Error::AggregateVerificationFailed)?;
        if !vk.verify_with_context(&self.message, &[], &sig) {
            return Err(Error::AggregateVerificationFailed);
        }

        self.signature = Some(signature_bytes);
        Ok(())
    }

    /// μ = H(tr ‖ 0x00 ‖ |ctx| ‖ ctx ‖ M) with an empty context — the
    /// same value the standard `Verifier::verify` recomputes.
    fn compute_mu(&self) -> [u8; 64] {
        shake256_64(&[&self.secrets.tr, &[0x00], &[0x00], &self.message])
    }

    /// This party's Lagrange weight over the participant set.
    fn own_lambda(&self) -> u32 {
        let my_position = self
            .participants
            .iter()
            .position(|&x| x == self.secrets.x)
            .expect("own index is in the participant set");
        lagrange_coefficients(&self.participants)[my_position]
    }

    /// `A·y_i` plus this party's pad, k polynomials.
    fn masked_ay(&self, pad_w: &[Poly]) -> Vec<Poly> {
        let a_hat = expand_a(&self.secrets.public_key[..32], self.params.k, self.params.l);
        let y_hat: Vec<Poly> = self.y.iter().map(ntt).collect();
        let mut out = Vec::with_capacity(self.params.k);
        for (i, row) in a_hat.iter().enumerate() {
            let mut acc = [0u32; N];
            for (cell, y_hat_poly) in row.iter().zip(&y_hat) {
                acc = poly_add(&acc, &poly_pointwise(cell, y_hat_poly));
            }
            let ay = ntt_inverse(&acc);
            out.push(poly_add(&ay, &pad_w[i]));
        }
        out
    }

    /// This party's one-time pads for `domain` over all `count`
    /// polynomials. The lowest-x participant receives the negated sum of
    /// everyone else's pads so the pads cancel exactly in the sum; all
    /// other participants use their own seed's pads.
    fn pads(&self, domain: u8) -> Vec<Poly> {
        let count = self.pad_count(domain);
        let canceller = self.participants.first().copied().unwrap_or(self.secrets.x);
        if self.secrets.x != canceller {
            let seed = self.own_pad_seed(domain);
            let poly = sample_uniform(seed, domain, self.secrets.x);
            return vec![poly; count];
        }
        // Canceller: ν_c = −Σ_{p ≠ c} pad_p. Every slot of the domain
        // uses the same polynomial (see the non-canceller branch and
        // `vec![poly; count]`), so the accumulator is one polynomial
        // replicated across the domain's slots.
        let mut total = [0u32; N];
        for &x in self.participants.iter().filter(|&&p| p != self.secrets.x) {
            let Some(seeds) = self.peer_seeds.get(&x) else {
                continue;
            };
            let seed = seeds.pad_seed(domain);
            let poly = sample_uniform(seed, domain, x);
            for (t, c) in total.iter_mut().zip(poly.iter()) {
                *t = add(*t, *c);
            }
        }
        let mut out = [0u32; N];
        for (dst, &c) in out.iter_mut().zip(total.iter()) {
            *dst = neg(c);
        }
        vec![out; count]
    }

    fn own_pad_seed(&self, domain: u8) -> &[u8; 32] {
        match domain {
            PAD_DOMAIN_W => &self.sigma_w,
            PAD_DOMAIN_Z => &self.sigma_z,
            PAD_DOMAIN_S2 => &self.sigma_2,
            _ => &self.sigma_0,
        }
    }

    fn pad_count(&self, domain: u8) -> usize {
        if domain == PAD_DOMAIN_Z {
            self.params.l
        } else {
            self.params.k
        }
    }

    /// Pad a share vector with this party's pads for `domain`.
    fn apply_pads(&self, domain: u8, polys: &[Poly]) -> Vec<Poly> {
        let pads = self.pads(domain);
        polys
            .iter()
            .zip(pads)
            .map(|(p, pad)| poly_add(p, &pad))
            .collect()
    }
}

fn decode_u32_poly(bytes: &[u8]) -> Result<Poly> {
    if bytes.len() != 4 * N {
        return Err(Error::MalformedMessage(
            "polynomial payload must be 1024 bytes",
        ));
    }
    let mut p = [0u32; N];
    for (i, coeff) in p.iter_mut().enumerate() {
        let raw = u32::from_le_bytes([
            bytes[4 * i],
            bytes[4 * i + 1],
            bytes[4 * i + 2],
            bytes[4 * i + 3],
        ]);
        if raw >= Q {
            return Err(Error::MalformedMessage("coefficient out of field range"));
        }
        *coeff = raw;
    }
    Ok(p)
}

fn encode_u32_poly(p: &Poly) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 * N);
    for &c in p {
        out.extend_from_slice(&c.to_le_bytes());
    }
    out
}

impl<P: MlDsaParams> confium_tc::registry::SessionImpl for SignSession<P> {
    fn round(
        &mut self,
        incoming: &[confium_tc::Message],
    ) -> confium_tc::Result<confium_tc::RoundResult> {
        self.round += 1;
        let result = match self.round {
            1 => self.round1(),
            2 => self.round2(incoming),
            3 => self.round3(incoming),
            4 => self.round4(incoming),
            5 => self.round5(incoming),
            n => Err(Error::RoundOverflow { round: n }),
        };
        result.map_err(Error::framework)
    }

    fn result(&self) -> confium_tc::Result<Vec<u8>> {
        self.signature
            .clone()
            .ok_or_else(|| Error::SessionNotComplete.framework())
    }

    fn destroy(&mut self) {
        self.zeroize_secrets();
        self.y.clear();
        self.own_masked_w.clear();
        self.own_response = None;
        self.peer_seeds.clear();
        self.secrets.s1.clear();
        self.secrets.s2.clear();
        self.secrets.t0.clear();
    }
}
