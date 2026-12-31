//! Dealer-less Module-LWE Feldman VSS distributed key generation for
//! ML-DSA-44/65/87 (FIPS 204, issues #373, #489).
//!
//! Removes the trusted dealer from ML-DSA key generation completely and outputs
//! [`TalusKeyShare`] shares directly consumable by **TALUS one-round-online
//! threshold signing** ([`crate::talus::preprocess_batch`] +
//! [`crate::talus::sign_one_round`]), emitting standard FIPS 204 signatures
//! verified by the unmodified `ml-dsa` crate:
//!
//! 1. **Commit (`round1_commit`)**: each party `i ∈ 1..=N` draws `rho_i` (32 B)
//!    and broadcasts `SHAKE256("confium-mldsa-dkg-rho-v1" || i || rho_i)`.
//! 2. **Reveal (`round2_reveal_rho`)**: after receiving all `N` commitments,
//!    each party reveals `rho_i`.
//! 3. **Deal (`round3_deal`)**: each party checks every peer's `rho_j` against
//!    Round 1 (aborting with [`DkgComplaint`] on equivocation), derives
//!    unbiased `rho`, expands `A_hat = ExpandA(rho)`, samples local small
//!    `(s1_i, s2_i)` with coefficients in `[-eta_share, +eta_share]`, builds
//!    degree-`(T-1)` Shamir polynomials `S1_i(X)` (`l` polys) and `S2_i(X)`
//!    (`k` polys) over `R_q` (`q = 8380417`), and emits:
//!    - [`Round3Broadcast`] with public Module-LWE Feldman commitments
//!      `C_{i, m} = A_hat * NTT(a_{i, m}) + NTT(b_{i, m})` (`m = 0..T`,
//!      where `C_{i, 0} = t_hat_i`) plus per-recipient share digests `H_{i, j}`;
//!    - pairwise confidential [`Round3Share`] payloads (wire-serializable for
//!      delivery over `hybrid://`).
//! 4. **Verify & finalize (`round4_verify_and_finalize`)**: each party `j`
//!    verifies every peer's share against BOTH `H_{i, j}` AND the Module-LWE
//!    Feldman equation `A_hat * NTT(S1_i(j)) + NTT(S2_i(j)) == sum_m j^m * C_{i, m} (mod q)`,
//!    aborting with an identifiable [`DkgComplaint`] on any fault. When all
//!    peers verify, party `j` aggregates `s1_j = sum_i S1_i(j)`, computes
//!    `t = InvNTT(sum_i C_{i, 0})`, `(t1, _) = Power2Round(t)`,
//!    `pk = rho || encode_t1(t1)`, and returns its [`TalusKeyShare`].
//!
//! # Honest noise-width caveat (research prototype)
//!
//! Because `s1 = sum_{i=1}^N s1_i` and `s2 = sum_{i=1}^N s2_i`, per-party secret
//! coefficients are sampled uniformly from `[-1, 1]`. When `N <= params.eta`,
//! `||s1||_inf, ||s2||_inf <= eta` holds deterministically and TALUS online
//! acceptance keeps its design rate. Rosters with `N > eta` widen the
//! aggregate norm beyond the FIPS 204 bound and elevate the online rejection
//! rate (larger presignature batches compensate probabilistically); large
//! rosters should instead sample narrower per-party noise or run MPC CBD
//! during keygen.

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::encode::encode_t1;
use crate::error::{Error, Result};
use crate::hash::shake256_32;
use crate::params::Params;
use crate::poly::{
    N, Poly, Q, add, mul, ntt, ntt_inverse, poly_add, poly_mul_scalar, poly_pointwise, power2round,
    sub,
};
use crate::sampling::expand_a;
use crate::talus::TalusKeyShare;

const RHO_COMMIT_DOMAIN: &[u8] = b"confium-mldsa-dkg-rho-v1";
const RHO_FINAL_DOMAIN: &[u8] = b"confium-mldsa-dkg-rho-final-v1";
const SHARE_DIGEST_DOMAIN: &[u8] = b"confium-mldsa-dkg-share-v1";
const WIRE_MAGIC: &[u8; 4] = b"DDKG";
const WIRE_VERSION: u8 = 1;

/// Reason a peer was accused during dealer-less ML-DSA DKG verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComplaintReason {
    /// Round 2 `rho_share` did not match Round 1 `rho_commit`.
    RhoCommitMismatch,
    /// Received confidential share did not match the broadcast digest.
    ShareDigestMismatch,
    /// Received `(S1_i(j), S2_i(j))` violated the Module-LWE Feldman check
    /// `A_hat * NTT(S1_i(j)) + NTT(S2_i(j)) == sum_m j^m * C_{i, m} (mod q)`.
    FeldmanEquationMismatch,
    /// Missing or malformed peer broadcast / share payload.
    MalformedMessage,
}

/// Identifiable abort record accusing a specific Byzantine peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkgComplaint {
    /// 1-based index of the party that detected the fault.
    pub accuser: u16,
    /// 1-based index of the accused peer.
    pub accused: u16,
    /// Specific verification check that failed.
    pub reason: ComplaintReason,
}

/// Outcome of [`MlDsaDealerlessDkgParty::round3_deal`].
pub enum DkgDealOutcome {
    /// All Round 2 `rho` reveals verified; broadcast and pairwise shares emitted.
    Dealt {
        /// Public Module-LWE Feldman commitments and per-recipient share digests.
        broadcast: Round3Broadcast,
        /// Pairwise confidential shares (one per recipient `1..=N`).
        shares: Vec<Round3Share>,
    },
    /// One or more peers equivocated on `rho` reveal.
    Aborted(Vec<DkgComplaint>),
}

/// Outcome of [`MlDsaDealerlessDkgParty::round4_verify_and_finalize`].
pub enum DkgFinalizeOutcome {
    /// Ceremony succeeded: party holds its [`TalusKeyShare`] ready for TALUS
    /// one-round threshold signing.
    Complete(Box<TalusKeyShare>),
    /// Ceremony aborted with identifiable complaints accusing Byzantine peers.
    Aborted(Vec<DkgComplaint>),
}

/// One party's Shamir share of the dealer-less DKG aggregate secrets `s1`
/// and `s2`, for the full-MPC (SPDZ) signing path.
///
/// Unlike [`TalusKeyShare`] (which zeroizes `s2`, never needed by TALUS),
/// the full-MPC path needs both `s1` and `s2` Shamir shares so a qualifying
/// subset can convert them to additive shares and derive `t0` inside the
/// MPC ([`crate::mpc::keys_from_dealerless_dkg`]). Dropping this value
/// zeroizes `s1` and `s2`.
pub struct MpcDkgShare {
    params: Params,
    threshold: u32,
    party_count: u32,
    party_index: u16,
    public_key: Vec<u8>,
    s1: Vec<Poly>,
    s2: Vec<Poly>,
}

impl MpcDkgShare {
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

    /// Shamir evaluation of the aggregate `s1` polynomial at this party.
    #[must_use]
    pub(crate) fn s1_share(&self) -> &[Poly] {
        &self.s1
    }

    /// Shamir evaluation of the aggregate `s2` polynomial at this party.
    #[must_use]
    pub(crate) fn s2_share(&self) -> &[Poly] {
        &self.s2
    }
}

impl Drop for MpcDkgShare {
    fn drop(&mut self) {
        self.s1.zeroize();
        self.s2.zeroize();
    }
}

/// Outcome of [`MlDsaDealerlessDkgParty::round4_verify_and_finalize_mpc`].
pub enum MpcDkgFinalizeOutcome {
    /// Ceremony succeeded: the party holds its Shamir shares of the aggregate
    /// `(s1, s2)` and the public key (no `t0` yet).
    Complete(Box<MpcDkgShare>),
    /// Ceremony aborted with identifiable complaints accusing Byzantine peers.
    Aborted(Vec<DkgComplaint>),
}

enum Round4Aggregate {
    Complete {
        s1: Vec<Poly>,
        s2: Vec<Poly>,
        public_key: Vec<u8>,
    },
    Aborted(Vec<DkgComplaint>),
}

/// Round 1 broadcast: binding commitment to party `party_id`'s `rho` seed share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Round1Commitment {
    /// 1-based sender party index.
    pub party_id: u16,
    /// Domain-separated SHAKE256 commitment over `rho_share`.
    pub rho_commit: [u8; 32],
}

/// Round 2 broadcast: reveal of party `party_id`'s `rho` seed share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Round2RhoReveal {
    /// 1-based sender party index.
    pub party_id: u16,
    /// 32-byte `rho` seed contribution.
    pub rho_share: [u8; 32],
}

/// Round 3 public broadcast: NTT-domain Module-LWE Feldman commitments
/// `C_{i, 0..T}` (`len == threshold`, each `len == k`) and per-recipient
/// binding share digests `H_{i, 1..=N}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Round3Broadcast {
    /// 1-based sender party index.
    pub party_id: u16,
    /// Feldman commitment polynomial coefficients in NTT domain (`C_{i, 0} = t_hat_i`).
    pub feldman_commitments: Vec<Vec<Poly>>,
    /// Per-recipient share digests indexed by `recipient_index - 1`.
    pub share_digests: Vec<[u8; 32]>,
}

/// Round 3 pairwise confidential share sent from `from` to `to` (over `hybrid://`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Round3Share {
    /// 1-based sender party index.
    pub from: u16,
    /// 1-based recipient party index.
    pub to: u16,
    /// Evaluation `S1_from(to)` (`l` polynomials in standard domain mod `q`).
    pub s1_share: Vec<Poly>,
    /// Evaluation `S2_from(to)` (`k` polynomials in standard domain mod `q`),
    /// used only to check the Module-LWE Feldman equation and zeroized on drop.
    pub s2_share: Vec<Poly>,
}

impl Drop for Round3Share {
    fn drop(&mut self) {
        for p in &mut self.s1_share {
            p.zeroize();
        }
        for p in &mut self.s2_share {
            p.zeroize();
        }
    }
}

impl Round3Share {
    /// Serialize for transport over an authenticated confidential channel.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let l = self.s1_share.len();
        let k = self.s2_share.len();
        let mut out = Vec::with_capacity(11 + (l + k) * N * 4);
        out.extend_from_slice(WIRE_MAGIC);
        out.push(WIRE_VERSION);
        out.extend_from_slice(&self.from.to_le_bytes());
        out.extend_from_slice(&self.to.to_le_bytes());
        out.push(l as u8);
        out.push(k as u8);
        for poly in &self.s1_share {
            for &c in poly {
                out.extend_from_slice(&c.to_le_bytes());
            }
        }
        for poly in &self.s2_share {
            for &c in poly {
                out.extend_from_slice(&c.to_le_bytes());
            }
        }
        out
    }

    /// Deserialize a pairwise share received from a peer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MalformedShare`] on bad header, length, or coefficients `>= Q`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 11 || &bytes[..4] != WIRE_MAGIC || bytes[4] != WIRE_VERSION {
            return Err(Error::MalformedShare("invalid DDKG share header"));
        }
        let from = u16::from_le_bytes([bytes[5], bytes[6]]);
        let to = u16::from_le_bytes([bytes[7], bytes[8]]);
        let l = usize::from(bytes[9]);
        let k = usize::from(bytes[10]);
        if l == 0 || k == 0 || l > 8 || k > 8 {
            return Err(Error::MalformedShare(
                "invalid ML-DSA dimensions in DDKG share",
            ));
        }
        if bytes.len() != 11 + (l + k) * N * 4 {
            return Err(Error::MalformedShare("DDKG share length mismatch"));
        }
        let mut off = 11usize;
        let read_vec = |count: usize, off: &mut usize| -> Result<Vec<Poly>> {
            let mut vec = Vec::with_capacity(count);
            for _ in 0..count {
                let mut poly = [0u32; N];
                for slot in &mut poly {
                    let v = u32::from_le_bytes(bytes[*off..*off + 4].try_into().expect("4B coeff"));
                    *off += 4;
                    if v >= Q {
                        return Err(Error::MalformedShare("DDKG coefficient >= Q"));
                    }
                    *slot = v;
                }
                vec.push(poly);
            }
            Ok(vec)
        };
        let s1_share = read_vec(l, &mut off)?;
        let s2_share = read_vec(k, &mut off)?;
        Ok(Self {
            from,
            to,
            s1_share,
            s2_share,
        })
    }
}

fn rho_commit_hash(party_id: u16, rho_share: &[u8; 32]) -> [u8; 32] {
    shake256_32(&[RHO_COMMIT_DOMAIN, &party_id.to_le_bytes(), rho_share])
}

fn share_digest(share: &Round3Share) -> [u8; 32] {
    let wire = share.to_bytes();
    shake256_32(&[SHARE_DIGEST_DOMAIN, &wire])
}

fn mat_vec_plus_ntt(a_hat: &[Vec<Poly>], s1: &[Poly], s2: &[Poly]) -> Vec<Poly> {
    let s1_hat: Vec<Poly> = s1.iter().map(ntt).collect();
    a_hat
        .iter()
        .zip(s2.iter())
        .map(|(row, s2_i)| {
            let mut acc = ntt(s2_i);
            for (a_ij, s1_j) in row.iter().zip(s1_hat.iter()) {
                acc = poly_add(&acc, &poly_pointwise(a_ij, s1_j));
            }
            acc
        })
        .collect()
}

fn sample_small_poly() -> Result<Poly> {
    // Sample each coefficient uniformly in {-1, 0, +1} mod Q so small quorums
    // stay within FIPS 204's single-party secret norm bound.
    let mut poly = [0u32; N];
    let mut buf = [0u8; N * 2];
    getrandom::fill(&mut buf).map_err(|e| Error::Randomness(e.to_string()))?;
    let mut cursor = 0usize;
    for slot in &mut poly {
        loop {
            if cursor >= buf.len() {
                getrandom::fill(&mut buf).map_err(|e| Error::Randomness(e.to_string()))?;
                cursor = 0;
            }
            let b = buf[cursor];
            cursor += 1;
            if b < 252 {
                // 252 = 3 * 84: exact uniform mod 3.
                *slot = match b % 3 {
                    0 => 0,
                    1 => 1,
                    _ => sub(0, 1),
                };
                break;
            }
        }
    }
    buf.zeroize();
    Ok(poly)
}

fn sample_uniform_poly() -> Result<Poly> {
    let mut poly = [0u32; N];
    let mut buf = [0u8; 4];
    for slot in &mut poly {
        loop {
            getrandom::fill(&mut buf).map_err(|e| Error::Randomness(e.to_string()))?;
            let cand = u32::from_le_bytes(buf) & 0x007f_ffff;
            if cand < Q {
                *slot = cand;
                break;
            }
        }
    }
    Ok(poly)
}

fn eval_poly_vec(coeffs: &[Vec<Poly>], x: u32, len: usize) -> Vec<Poly> {
    let mut acc = vec![[0u32; N]; len];
    let mut x_pow = 1u32;
    for coeff_vec in coeffs {
        for (dst, poly) in acc.iter_mut().zip(coeff_vec.iter()) {
            *dst = poly_add(dst, &poly_mul_scalar(poly, x_pow));
        }
        x_pow = mul(x_pow, x);
    }
    acc
}

/// One party's state machine for dealer-less ML-DSA DKG.
pub struct MlDsaDealerlessDkgParty {
    params: Params,
    party_id: u16,
    threshold: u32,
    party_count: u32,
    rho_share: [u8; 32],
    rho_final: Option<[u8; 32]>,
    round1_commits: Vec<Round1Commitment>,
}

impl Drop for MlDsaDealerlessDkgParty {
    fn drop(&mut self) {
        self.rho_share.zeroize();
    }
}

impl MlDsaDealerlessDkgParty {
    /// Start a new dealer-less ML-DSA DKG ceremony for `party_id ∈ 1..=party_count`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] or [`Error::Randomness`].
    pub fn new(params: Params, party_id: u16, threshold: u32, party_count: u32) -> Result<Self> {
        if threshold == 0 || party_count == 0 || threshold > party_count || party_count > 255 {
            return Err(Error::RosterConfig(
                "threshold and party_count must satisfy 1 <= T <= N <= 255",
            ));
        }
        if party_id == 0 || u32::from(party_id) > party_count {
            return Err(Error::RosterConfig("party_id must be in 1..=party_count"));
        }
        let mut rho_share = [0u8; 32];
        getrandom::fill(&mut rho_share).map_err(|e| Error::Randomness(e.to_string()))?;
        Ok(Self {
            params,
            party_id,
            threshold,
            party_count,
            rho_share,
            rho_final: None,
            round1_commits: Vec::new(),
        })
    }

    /// 1-based party identifier.
    #[must_use]
    pub const fn party_id(&self) -> u16 {
        self.party_id
    }

    /// Round 1: broadcast binding commitment to this party's `rho` contribution.
    #[must_use]
    pub fn round1_commit(&self) -> Round1Commitment {
        Round1Commitment {
            party_id: self.party_id,
            rho_commit: rho_commit_hash(self.party_id, &self.rho_share),
        }
    }

    /// Round 2: record all `N` Round 1 commitments and reveal `rho_share`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] if commitments do not cover `1..=N` once.
    pub fn round2_reveal_rho(&mut self, commits: &[Round1Commitment]) -> Result<Round2RhoReveal> {
        let n = usize::try_from(self.party_count).expect("roster validated");
        if commits.len() != n {
            return Err(Error::RosterConfig("expected N Round 1 commitments"));
        }
        let mut sorted = commits.to_vec();
        sorted.sort_by_key(|c| c.party_id);
        for (idx, c) in sorted.iter().enumerate() {
            if usize::from(c.party_id) != idx + 1 {
                return Err(Error::RosterConfig(
                    "Round 1 commitments must cover party IDs 1..=N once",
                ));
            }
        }
        self.round1_commits = sorted;
        Ok(Round2RhoReveal {
            party_id: self.party_id,
            rho_share: self.rho_share,
        })
    }

    /// Round 3: verify all Round 2 `rho` reveals, derive `A_hat`, sample local
    /// `(s1_i, s2_i)`, and emit public Module-LWE Feldman commitments plus
    /// pairwise confidential shares.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] or [`Error::Randomness`].
    pub fn round3_deal(&mut self, reveals: &[Round2RhoReveal]) -> Result<DkgDealOutcome> {
        let n = usize::try_from(self.party_count).expect("roster validated");
        let t = usize::try_from(self.threshold).expect("threshold validated");
        if self.round1_commits.len() != n {
            return Err(Error::RosterConfig("round2_reveal_rho must run first"));
        }
        if reveals.len() != n {
            return Err(Error::RosterConfig("expected N Round 2 reveals"));
        }
        let mut sorted = reveals.to_vec();
        sorted.sort_by_key(|r| r.party_id);
        let mut complaints = Vec::new();
        for (idx, (commit, reveal)) in self.round1_commits.iter().zip(sorted.iter()).enumerate() {
            let expected_id = (idx + 1) as u16;
            if reveal.party_id != expected_id {
                complaints.push(DkgComplaint {
                    accuser: self.party_id,
                    accused: expected_id,
                    reason: ComplaintReason::MalformedMessage,
                });
                continue;
            }
            if !bool::from(
                rho_commit_hash(reveal.party_id, &reveal.rho_share).ct_eq(&commit.rho_commit),
            ) {
                complaints.push(DkgComplaint {
                    accuser: self.party_id,
                    accused: reveal.party_id,
                    reason: ComplaintReason::RhoCommitMismatch,
                });
            }
        }
        if !complaints.is_empty() {
            return Ok(DkgDealOutcome::Aborted(complaints));
        }

        let mut parts: Vec<&[u8]> = Vec::with_capacity(n + 1);
        parts.push(RHO_FINAL_DOMAIN);
        for r in &sorted {
            parts.push(&r.rho_share);
        }
        let rho_final = shake256_32(&parts);
        self.rho_final = Some(rho_final);

        let a_hat = expand_a(&rho_final, self.params.k, self.params.l);

        let mut s1_i = Vec::with_capacity(self.params.l);
        for _ in 0..self.params.l {
            s1_i.push(sample_small_poly()?);
        }
        let mut s2_i = Vec::with_capacity(self.params.k);
        for _ in 0..self.params.k {
            s2_i.push(sample_small_poly()?);
        }

        let mut s1_coeffs = Vec::with_capacity(t);
        let mut s2_coeffs = Vec::with_capacity(t);
        s1_coeffs.push(s1_i);
        s2_coeffs.push(s2_i);
        for _ in 1..t {
            let mut a_m = Vec::with_capacity(self.params.l);
            for _ in 0..self.params.l {
                a_m.push(sample_uniform_poly()?);
            }
            let mut b_m = Vec::with_capacity(self.params.k);
            for _ in 0..self.params.k {
                b_m.push(sample_uniform_poly()?);
            }
            s1_coeffs.push(a_m);
            s2_coeffs.push(b_m);
        }

        let feldman_commitments: Vec<Vec<Poly>> = s1_coeffs
            .iter()
            .zip(s2_coeffs.iter())
            .map(|(a_m, b_m)| mat_vec_plus_ntt(&a_hat, a_m, b_m))
            .collect();

        let mut shares = Vec::with_capacity(n);
        let mut share_digests = Vec::with_capacity(n);
        for idx in 1..=n {
            let to = idx as u16;
            let s1_eval = eval_poly_vec(&s1_coeffs, u32::from(to), self.params.l);
            let s2_eval = eval_poly_vec(&s2_coeffs, u32::from(to), self.params.k);
            let sh = Round3Share {
                from: self.party_id,
                to,
                s1_share: s1_eval,
                s2_share: s2_eval,
            };
            share_digests.push(share_digest(&sh));
            shares.push(sh);
        }

        for vec in &mut s1_coeffs {
            for p in vec {
                p.zeroize();
            }
        }
        for vec in &mut s2_coeffs {
            for p in vec {
                p.zeroize();
            }
        }

        Ok(DkgDealOutcome::Dealt {
            broadcast: Round3Broadcast {
                party_id: self.party_id,
                feldman_commitments,
                share_digests,
            },
            shares,
        })
    }

    /// Round 4: verify every peer's broadcast and pairwise share (binding
    /// digest + Module-LWE Feldman equation), returning either a ready-to-use
    /// [`TalusKeyShare`] or identifiable [`DkgComplaint`] records.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] on skipped prior rounds or wrong counts.
    pub fn round4_verify_and_finalize(
        &self,
        broadcasts: &[Round3Broadcast],
        received_shares: &[Round3Share],
    ) -> Result<DkgFinalizeOutcome> {
        match self.round4_verify_aggregate(broadcasts, received_shares)? {
            Round4Aggregate::Complete { s1, public_key, .. } => Ok(DkgFinalizeOutcome::Complete(
                Box::new(TalusKeyShare::from_parts(
                    self.params,
                    self.threshold,
                    self.party_count,
                    self.party_id,
                    public_key,
                    s1,
                )),
            )),
            Round4Aggregate::Aborted(complaints) => Ok(DkgFinalizeOutcome::Aborted(complaints)),
        }
    }

    /// Round 4 for the full-MPC signing path: identical verification and
    /// aggregation to [`Self::round4_verify_and_finalize`], but returns the
    /// party's Shamir shares of the aggregate `(s1, s2)` (no `t0`: the
    /// full-MPC key derivation [`crate::mpc::derive_t_from_s1_s2`] computes
    /// additive `t0` shares inside the MPC).
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] on skipped prior rounds or wrong counts.
    pub fn round4_verify_and_finalize_mpc(
        &self,
        broadcasts: &[Round3Broadcast],
        received_shares: &[Round3Share],
    ) -> Result<MpcDkgFinalizeOutcome> {
        match self.round4_verify_aggregate(broadcasts, received_shares)? {
            Round4Aggregate::Complete { s1, s2, public_key } => {
                Ok(MpcDkgFinalizeOutcome::Complete(Box::new(MpcDkgShare {
                    params: self.params,
                    threshold: self.threshold,
                    party_count: self.party_count,
                    party_index: self.party_id,
                    public_key,
                    s1,
                    s2,
                })))
            }
            Round4Aggregate::Aborted(complaints) => Ok(MpcDkgFinalizeOutcome::Aborted(complaints)),
        }
    }

    fn round4_verify_aggregate(
        &self,
        broadcasts: &[Round3Broadcast],
        received_shares: &[Round3Share],
    ) -> Result<Round4Aggregate> {
        let rho_final = self
            .rho_final
            .ok_or(Error::RosterConfig("round3_deal must run before round4"))?;
        let n = usize::try_from(self.party_count).expect("roster validated");
        let t = usize::try_from(self.threshold).expect("threshold validated");
        if broadcasts.len() != n || received_shares.len() != n {
            return Err(Error::RosterConfig(
                "expected N broadcasts and N received shares",
            ));
        }

        let a_hat = expand_a(&rho_final, self.params.k, self.params.l);
        let mut sorted_b = broadcasts.to_vec();
        sorted_b.sort_by_key(|b| b.party_id);
        let mut sorted_s = received_shares.to_vec();
        sorted_s.sort_by_key(|s| s.from);

        let mut complaints = Vec::new();
        for idx in 0..n {
            let sender = (idx + 1) as u16;
            let b = &sorted_b[idx];
            let s = &sorted_s[idx];

            if b.party_id != sender
                || s.from != sender
                || s.to != self.party_id
                || b.feldman_commitments.len() != t
                || b.share_digests.len() != n
                || b.feldman_commitments
                    .iter()
                    .any(|v| v.len() != self.params.k)
                || s.s1_share.len() != self.params.l
                || s.s2_share.len() != self.params.k
            {
                complaints.push(DkgComplaint {
                    accuser: self.party_id,
                    accused: sender,
                    reason: ComplaintReason::MalformedMessage,
                });
                continue;
            }

            let expected_digest = b.share_digests[usize::from(self.party_id) - 1];
            if !bool::from(share_digest(s).ct_eq(&expected_digest)) {
                complaints.push(DkgComplaint {
                    accuser: self.party_id,
                    accused: sender,
                    reason: ComplaintReason::ShareDigestMismatch,
                });
                continue;
            }

            let lhs = mat_vec_plus_ntt(&a_hat, &s.s1_share, &s.s2_share);
            let rhs = eval_poly_vec(
                &b.feldman_commitments,
                u32::from(self.party_id),
                self.params.k,
            );
            if lhs != rhs {
                complaints.push(DkgComplaint {
                    accuser: self.party_id,
                    accused: sender,
                    reason: ComplaintReason::FeldmanEquationMismatch,
                });
            }
        }
        if !complaints.is_empty() {
            return Ok(Round4Aggregate::Aborted(complaints));
        }

        // Aggregate s1_j = sum_i S1_i(j), s2_j = sum_i S2_i(j) and
        // t_hat = sum_i C_{i, 0}.
        let mut s1_agg = vec![[0u32; N]; self.params.l];
        let mut s2_agg = vec![[0u32; N]; self.params.k];
        let mut t_hat = vec![[0u32; N]; self.params.k];
        for (b, s) in sorted_b.iter().zip(sorted_s.iter()) {
            for (dst, poly) in s1_agg.iter_mut().zip(s.s1_share.iter()) {
                *dst = poly_add(dst, poly);
            }
            for (dst, poly) in s2_agg.iter_mut().zip(s.s2_share.iter()) {
                *dst = poly_add(dst, poly);
            }
            for (dst, poly) in t_hat.iter_mut().zip(b.feldman_commitments[0].iter()) {
                *dst = poly_add(dst, poly);
            }
        }

        // Standard FIPS 204 public key: pk = rho || encode_t1(Power2Round(InvNTT(t_hat))).
        let mut t1_vec = Vec::with_capacity(self.params.k);
        for t_h in &t_hat {
            let t_std = ntt_inverse(t_h);
            let (t1, _t0) = power2round(&t_std);
            t1_vec.push(t1);
        }
        let mut pk = Vec::with_capacity(self.params.public_key_bytes);
        pk.extend_from_slice(&rho_final);
        pk.extend_from_slice(&encode_t1(&self.params, &t1_vec));
        debug_assert_eq!(pk.len(), self.params.public_key_bytes);

        // Ensure canonical mod-Q reduction on s1_agg and s2_agg.
        for poly in &mut s1_agg {
            for c in poly.iter_mut() {
                *c = add(*c, 0);
            }
        }
        for poly in &mut s2_agg {
            for c in poly.iter_mut() {
                *c = add(*c, 0);
            }
        }

        Ok(Round4Aggregate::Complete {
            s1: s1_agg,
            s2: s2_agg,
            public_key: pk,
        })
    }
}

/// In-process driver running all 4 rounds of dealer-less ML-DSA DKG across
/// `party_count` honest parties, returning `(public_key, talus_key_shares)`.
///
/// # Errors
///
/// Propagates configuration, randomness, or unexpected verification failures.
pub fn run_dealerless_dkg_inprocess(
    params: Params,
    threshold: u32,
    party_count: u32,
) -> Result<(Vec<u8>, Vec<TalusKeyShare>)> {
    let n = usize::try_from(party_count).expect("roster validated");
    let mut parties: Vec<MlDsaDealerlessDkgParty> = (1..=n)
        .map(|i| MlDsaDealerlessDkgParty::new(params, i as u16, threshold, party_count))
        .collect::<Result<_>>()?;
    let r1: Vec<_> = parties
        .iter()
        .map(MlDsaDealerlessDkgParty::round1_commit)
        .collect();
    let r2: Vec<_> = parties
        .iter_mut()
        .map(|p| p.round2_reveal_rho(&r1))
        .collect::<Result<_>>()?;

    let mut broadcasts = Vec::with_capacity(n);
    let mut all_shares = Vec::with_capacity(n);
    for p in &mut parties {
        match p.round3_deal(&r2)? {
            DkgDealOutcome::Dealt { broadcast, shares } => {
                broadcasts.push(broadcast);
                all_shares.push(shares);
            }
            DkgDealOutcome::Aborted(_) => {
                return Err(Error::MalformedShare("unexpected ML-DSA DKG round 3 abort"));
            }
        }
    }

    let mut out = Vec::with_capacity(n);
    for (recv_idx, p) in parties.iter().enumerate() {
        let incoming: Vec<_> = all_shares.iter().map(|v| v[recv_idx].clone()).collect();
        match p.round4_verify_and_finalize(&broadcasts, &incoming)? {
            DkgFinalizeOutcome::Complete(share) => out.push(*share),
            DkgFinalizeOutcome::Aborted(_) => {
                return Err(Error::MalformedShare("unexpected ML-DSA DKG round 4 abort"));
            }
        }
    }
    let pk = out[0].public_key().to_vec();
    Ok((pk, out))
}

/// In-process driver running all 4 rounds of dealer-less ML-DSA DKG and
/// returning full-MPC key material: `(public_key, mpc_dkg_shares)` where each
/// share holds the party's Shamir shares of the aggregate `(s1, s2)`.
///
/// Convert a qualifying subset with [`crate::mpc::keys_from_dealerless_dkg`]
/// to obtain additive [`crate::mpc::MpcKeyShare`]s (with the MPC-derived
/// `t0` shares) ready for [`crate::mpc::sign_authenticated`].
///
/// # Errors
///
/// Propagates configuration, randomness, or unexpected verification failures.
pub fn run_dealerless_mpc_dkg_inprocess(
    params: Params,
    threshold: u32,
    party_count: u32,
) -> Result<(Vec<u8>, Vec<MpcDkgShare>)> {
    let n = usize::try_from(party_count).expect("roster validated");
    let mut parties: Vec<MlDsaDealerlessDkgParty> = (1..=n)
        .map(|i| MlDsaDealerlessDkgParty::new(params, i as u16, threshold, party_count))
        .collect::<Result<_>>()?;
    let r1: Vec<_> = parties
        .iter()
        .map(MlDsaDealerlessDkgParty::round1_commit)
        .collect();
    let r2: Vec<_> = parties
        .iter_mut()
        .map(|p| p.round2_reveal_rho(&r1))
        .collect::<Result<_>>()?;

    let mut broadcasts = Vec::with_capacity(n);
    let mut all_shares = Vec::with_capacity(n);
    for p in &mut parties {
        match p.round3_deal(&r2)? {
            DkgDealOutcome::Dealt { broadcast, shares } => {
                broadcasts.push(broadcast);
                all_shares.push(shares);
            }
            DkgDealOutcome::Aborted(_) => {
                return Err(Error::MalformedShare("unexpected ML-DSA DKG round 3 abort"));
            }
        }
    }

    let mut out = Vec::with_capacity(n);
    for (recv_idx, p) in parties.iter().enumerate() {
        let incoming: Vec<_> = all_shares.iter().map(|v| v[recv_idx].clone()).collect();
        match p.round4_verify_and_finalize_mpc(&broadcasts, &incoming)? {
            MpcDkgFinalizeOutcome::Complete(share) => out.push(*share),
            MpcDkgFinalizeOutcome::Aborted(_) => {
                return Err(Error::MalformedShare("unexpected ML-DSA DKG round 4 abort"));
            }
        }
    }
    let pk = out[0].public_key().to_vec();
    Ok((pk, out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::talus;
    use ml_dsa::{
        EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, Signature, VerifyingKey,
    };

    fn talus_sign_with_retry<P: ml_dsa::MlDsaParams>(
        public_key: &[u8],
        keys: &mut [talus::TalusKeyShare],
        party_count: u32,
        threshold: u32,
        message: &[u8],
    ) -> Vec<u8> {
        // Online TALUS candidates are subject to standard FIPS 204 rejection
        // sampling, so the protocol restarts with a fresh presignature batch
        // when the budget is exhausted by chance.
        keys.sort_by_key(|k| k.party_index());
        let indexes: Vec<u16> = keys.iter().map(|k| k.party_index()).collect();
        for _ in 0..8 {
            let mut batch = talus::preprocess_batch::<P>(public_key, threshold, party_count, 32)
                .expect("talus preprocess");
            let queues: Vec<Vec<talus::PresignatureShare>> = indexes
                .iter()
                .map(|i| std::mem::take(&mut batch.per_party[*i as usize - 1]))
                .collect();
            match talus::sign_one_round::<P>(keys, queues, public_key, threshold, message, &[]) {
                Ok(sig) => return sig,
                Err(crate::Error::RejectionBudgetExhausted { .. }) => continue,
                Err(other) => panic!("talus sign: {other}"),
            }
        }
        panic!("TALUS online signing exhausted 8 fresh presignature batches");
    }

    fn check_dkg_then_talus_sign<P: ml_dsa::MlDsaParams>() {
        let params = Params::of::<P>();
        // N <= eta keeps the aggregate secret norm small so the online TALUS
        // round stays well inside the FIPS 204 acceptance region; the
        // remaining per-candidate rejection is the standard probabilistic
        // kind handled by `talus_sign_with_retry`.
        let n = usize::min(params.eta as usize, 3);
        let (pk, mut shares) =
            run_dealerless_dkg_inprocess(params, 2, n as u32).expect("dealerless dkg");
        assert_eq!(pk.len(), params.public_key_bytes);
        for s in &shares {
            assert_eq!(s.public_key(), pk.as_slice());
        }

        // Non-prefix subset {1, N} runs offline TALUS preprocessing + ONE-ROUND online sign!
        let last_share = shares.remove(n - 1);
        let first_share = shares.remove(0);

        let msg = b"zero-dealer one-round FIPS 204 ML-DSA signature";
        let sig_bytes =
            talus_sign_with_retry::<P>(&pk, &mut [first_share, last_share], n as u32, 2, msg);

        // Must verify under the unmodified FIPS 204 `ml-dsa` verifier!
        let enc_vk = EncodedVerifyingKey::<P>::try_from(pk.as_slice()).expect("vk len");
        let vk = VerifyingKey::<P>::decode(&enc_vk);
        let enc_sig = EncodedSignature::<P>::try_from(sig_bytes.as_slice()).expect("sig len");
        let sig = Signature::<P>::decode(&enc_sig).expect("sig decode");
        assert!(vk.verify_with_context(msg, &[], &sig));
        assert!(!vk.verify_with_context(b"tampered", &[], &sig));
    }

    #[test]
    fn dealerless_dkg_then_talus_one_round_sign_all_three_sets() {
        check_dkg_then_talus_sign::<MlDsa44>();
        check_dkg_then_talus_sign::<MlDsa65>();
        check_dkg_then_talus_sign::<MlDsa87>();
    }

    #[test]
    fn share_wire_round_trip() {
        let params = Params::of::<MlDsa44>();
        let mut p1 = MlDsaDealerlessDkgParty::new(params, 1, 2, 2).expect("p1");
        let mut p2 = MlDsaDealerlessDkgParty::new(params, 2, 2, 2).expect("p2");
        let r1 = vec![p1.round1_commit(), p2.round1_commit()];
        let r2 = vec![
            p1.round2_reveal_rho(&r1).expect("r2"),
            p2.round2_reveal_rho(&r1).expect("r2"),
        ];
        let DkgDealOutcome::Dealt { shares, .. } = p1.round3_deal(&r2).expect("r3") else {
            panic!("expected dealt");
        };
        let wire = shares[1].to_bytes();
        let decoded = Round3Share::from_bytes(&wire).expect("decode");
        assert_eq!(decoded, shares[1]);
    }

    #[test]
    fn byzantine_rho_digest_and_feldman_faults_abort_with_identification() {
        let params = Params::of::<MlDsa65>();
        let mut parties: Vec<MlDsaDealerlessDkgParty> = (1..=3)
            .map(|i| MlDsaDealerlessDkgParty::new(params, i, 2, 3).expect("p"))
            .collect();
        let r1: Vec<_> = parties
            .iter()
            .map(MlDsaDealerlessDkgParty::round1_commit)
            .collect();
        let r2: Vec<_> = parties
            .iter_mut()
            .map(|p| p.round2_reveal_rho(&r1).expect("r2"))
            .collect();

        // Fault 1: party 2 equivocates on rho reveal.
        let mut bad_r2 = r2.clone();
        bad_r2[1].rho_share[0] ^= 0xff;
        let DkgDealOutcome::Aborted(c1) = parties[0].round3_deal(&bad_r2).expect("r3") else {
            panic!("expected rho abort");
        };
        assert_eq!(
            c1,
            vec![DkgComplaint {
                accuser: 1,
                accused: 2,
                reason: ComplaintReason::RhoCommitMismatch,
            }]
        );

        let mut broadcasts = Vec::new();
        let mut all_shares = Vec::new();
        for p in &mut parties {
            let DkgDealOutcome::Dealt { broadcast, shares } = p.round3_deal(&r2).expect("r3")
            else {
                panic!("expected dealt");
            };
            broadcasts.push(broadcast);
            all_shares.push(shares);
        }

        // Fault 2: party 3 sends tampered s1_share (caught by digest).
        let mut incoming: Vec<Round3Share> = all_shares.iter().map(|v| v[0].clone()).collect();
        incoming[2].s1_share[0][0] = add(incoming[2].s1_share[0][0], 1);
        let DkgFinalizeOutcome::Aborted(c2) = parties[0]
            .round4_verify_and_finalize(&broadcasts, &incoming)
            .expect("r4")
        else {
            panic!("expected digest abort");
        };
        assert_eq!(
            c2,
            vec![DkgComplaint {
                accuser: 1,
                accused: 3,
                reason: ComplaintReason::ShareDigestMismatch,
            }]
        );

        // Fault 3: party 3 updates its digest to match bogus share — STILL caught by Feldman check!
        let mut b_forge = broadcasts.clone();
        b_forge[2].share_digests[0] = share_digest(&incoming[2]);
        let DkgFinalizeOutcome::Aborted(c3) = parties[0]
            .round4_verify_and_finalize(&b_forge, &incoming)
            .expect("r4")
        else {
            panic!("expected Feldman abort");
        };
        assert_eq!(
            c3,
            vec![DkgComplaint {
                accuser: 1,
                accused: 3,
                reason: ComplaintReason::FeldmanEquationMismatch,
            }]
        );
    }

    #[test]
    fn mpc_finalize_path_rejects_feldman_fault_and_pk_carries_rho() {
        let params = Params::of::<MlDsa44>();
        let mut parties: Vec<MlDsaDealerlessDkgParty> = (1..=3)
            .map(|i| MlDsaDealerlessDkgParty::new(params, i, 2, 3).expect("p"))
            .collect();
        let r1: Vec<_> = parties
            .iter()
            .map(MlDsaDealerlessDkgParty::round1_commit)
            .collect();
        let r2: Vec<_> = parties
            .iter_mut()
            .map(|p| p.round2_reveal_rho(&r1).expect("r2"))
            .collect();
        let mut broadcasts = Vec::new();
        let mut all_shares = Vec::new();
        for p in &mut parties {
            let DkgDealOutcome::Dealt { broadcast, shares } = p.round3_deal(&r2).expect("r3")
            else {
                panic!("expected dealt");
            };
            broadcasts.push(broadcast);
            all_shares.push(shares);
        }

        // Honest MPC finalize: the public key embeds the public-coin rho as
        // its first 32 bytes (FIPS 204 pk = rho || t1).
        let incoming: Vec<Round3Share> = all_shares.iter().map(|v| v[0].clone()).collect();
        let MpcDkgFinalizeOutcome::Complete(share) = parties[0]
            .round4_verify_and_finalize_mpc(&broadcasts, &incoming)
            .expect("mpc r4")
        else {
            panic!("expected complete");
        };
        let pk = share.public_key().to_vec();
        assert_eq!(pk.len(), params.public_key_bytes);
        let rho = parties[0].rho_final.expect("rho_final set in round 3");
        assert_eq!(&pk[..32], &rho, "pk must carry the public-coin rho");

        // Faulty MPC path: party 3 forges its digest to hide a tampered
        // share; the MPC finalizer still rejects it through the Feldman
        // equation check, with identifiable attribution.
        let mut incoming_bad: Vec<Round3Share> = all_shares.iter().map(|v| v[0].clone()).collect();
        incoming_bad[2].s1_share[0][0] = add(incoming_bad[2].s1_share[0][0], 1);
        let mut b_forge = broadcasts.clone();
        b_forge[2].share_digests[0] = share_digest(&incoming_bad[2]);
        let MpcDkgFinalizeOutcome::Aborted(c) = parties[0]
            .round4_verify_and_finalize_mpc(&b_forge, &incoming_bad)
            .expect("mpc r4 fault")
        else {
            panic!("expected Feldman abort");
        };
        assert_eq!(
            c,
            vec![DkgComplaint {
                accuser: 1,
                accused: 3,
                reason: ComplaintReason::FeldmanEquationMismatch,
            }]
        );
    }
}
