//! Dealer-less Module-LWE Feldman VSS distributed key generation for
//! ML-KEM (FIPS 203, issue #483).
//!
//! Produces standard FIPS 203 encapsulation keys `ek` and `T`-of-`N`
//! [`MpcFoKeyShare`] shares directly consumable by
//! [`crate::mpc_fo_decaps::mpc_fo_decapsulate`] **with no trusted dealer in
//! the TCB**: no party (and no coalition of `< T` parties) ever holds the
//! joint secret vector `s_hat` or the joint implicit-rejection seed `z`.
//!
//! # Protocol (3 interactive phases over authenticated confidential channels)
//!
//! 1. **Commit (`round1_commit`)**: each party `i ∈ 1..=N` draws a fresh
//!    32-byte seed contribution `rho_i` and broadcasts
//!    `SHA3-256("confium-mlkem-dkg-rho-v1" || i || rho_i)`.
//! 2. **Reveal (`round2_reveal_rho`)**: once all `N` commitments arrive,
//!    each party broadcasts `rho_i`.
//! 3. **Deal (`round3_deal`)**: each party verifies every peer's `rho_j`
//!    against its Round 1 commitment (aborting with an identifiable
//!    [`DkgComplaint`] on mismatch), computes the unbiased joint matrix seed
//!    `rho = SHA3-256("confium-mlkem-dkg-rho-final-v1" || rho_1 || ... || rho_N)`,
//!    derives `A_hat` via FIPS 203 `SampleNTT`, samples its local small
//!    `(s_i, e_i)` (`CBD_{eta1}`) and rejection seed `z_i`, forms degree-`(T-1)`
//!    Shamir polynomials `S_i(X), E_i(X)` over `R_3329^k` and `Z_i(X)` over
//!    `GF(2^8)^32`, and emits:
//!    - a public [`Round3Broadcast`] carrying the Module-LWE Feldman
//!      commitments `C_{i, m} = A_hat * a_{i, m} + b_{i, m}` (`m = 0..T`,
//!      where `C_{i, 0} = t_hat_i`) plus per-recipient share digests
//!      `H_{i, j}`;
//!    - per-recipient confidential [`Round3Share`] payloads (wire-serializable
//!      via [`Round3Share::to_bytes`] / [`Round3Share::from_bytes`] for
//!      delivery over `hybrid://`).
//! 4. **Verify & finalize (`round4_verify_and_finalize`)**: each party `j`
//!    checks every incoming share from peer `i` against BOTH the broadcast
//!    digest `H_{i, j}` AND the algebraic Module-LWE Feldman relation
//!    `A_hat * S_i(j) + E_i(j) == sum_{m=0}^{T-1} j^m * C_{i, m} (mod 3329)`.
//!    Any violation returns an identifiable [`DkgComplaint`]. When all peers
//!    verify, party `j` sums `s_hat_j = sum_i S_i(j)`, `z_j = XOR_i Z_i(j)`,
//!    and `t_hat = sum_i C_{i, 0}` to form standard `ek = ByteEncode_12(t_hat) || rho`
//!    and returns its [`MpcFoKeyShare`].
//!
//! # Noise-width caveat (research prototype)
//!
//! Because `s = sum_{i=1}^N s_i` and `e = sum_{i=1}^N e_i` sum `N`
//! independent `CBD_{eta1}` distributions, key-noise variance scales linearly
//! with `N`. For small threshold quorums (`N <= 5`) on ML-KEM-512/768/1024,
//! standard FIPS 203 encapsulation and MPC-over-FO decapsulation succeed with
//! overwhelming probability; large rosters would instead sample narrower
//! per-party noise or run MPC CBD during keygen.

use sha3::{Digest as _, Sha3_256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::error::{Error, Result};
use crate::mpc_fo::{KemPoly, KpkeSecretShare, ML_KEM_N, ML_KEM_Q, poly_add, poly_scale, q_mul};
use crate::mpc_fo_decaps::{
    Fips203Dims, MpcFoKeyShare, byte_encode_12, mul_ntts, ntt, prf_plain, sample_ntt,
    sample_poly_cbd,
};
use crate::params::ParameterSet;
use crate::shamir;

const RHO_COMMIT_DOMAIN: &[u8] = b"confium-mlkem-dkg-rho-v1";
const RHO_FINAL_DOMAIN: &[u8] = b"confium-mlkem-dkg-rho-final-v1";
const SHARE_DIGEST_DOMAIN: &[u8] = b"confium-mlkem-dkg-share-v1";
const SHARE_WIRE_MAGIC: &[u8; 4] = b"MDKG";
const SHARE_WIRE_VERSION: u8 = 1;

/// Reason a peer was accused during dealer-less DKG verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComplaintReason {
    /// Round 2 `rho_share` did not match Round 1 `rho_commit`.
    RhoCommitMismatch,
    /// Received confidential share did not match the broadcast `H_{i, j}` digest.
    ShareDigestMismatch,
    /// Received `(S_i(j), E_i(j))` violated the Module-LWE Feldman check
    /// `A_hat * S_i(j) + E_i(j) == sum_m j^m * C_{i, m} (mod 3329)`.
    FeldmanEquationMismatch,
    /// Missing or malformed broadcast / share payload for the accused party.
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

/// Outcome of [`DealerlessDkgParty::round3_deal`].
pub enum DkgDealOutcome {
    /// All Round 2 `rho` reveals verified; broadcast and pairwise confidential shares produced.
    Dealt {
        /// Public Module-LWE Feldman commitments and per-recipient share digests.
        broadcast: Round3Broadcast,
        /// Pairwise confidential shares (one per recipient `1..=N`, send over `hybrid://`).
        shares: Vec<Round3Share>,
    },
    /// One or more peers equivocated on `rho` reveal.
    Aborted(Vec<DkgComplaint>),
}

/// Outcome of [`DealerlessDkgParty::round4_verify_and_finalize`].
pub enum DkgFinalizeOutcome {
    /// Ceremony succeeded: party holds its [`MpcFoKeyShare`] ready for
    /// [`crate::mpc_fo_decaps::mpc_fo_decapsulate`].
    Complete(MpcFoKeyShare),
    /// Ceremony aborted with one or more identifiable complaints.
    Aborted(Vec<DkgComplaint>),
}

/// Round 1 broadcast: binding commitment to party `party_id`'s `rho` seed share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Round1Commitment {
    /// 1-based sender party index.
    pub party_id: u16,
    /// `SHA3-256("confium-mlkem-dkg-rho-v1" || party_id || rho_share)`.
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

/// Round 3 public broadcast: Module-LWE Feldman commitments `C_{i, 0..T}` and
/// per-recipient binding share digests `H_{i, 1..=N}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Round3Broadcast {
    /// 1-based sender party index.
    pub party_id: u16,
    /// Feldman commitment polynomial coefficients `C_{i, m} = A_hat * a_{i,m} + b_{i,m}`
    /// (`len == threshold`, each entry `len == k`). `feldman_commitments[0]` is `t_hat_i`.
    pub feldman_commitments: Vec<Vec<KemPoly>>,
    /// Per-recipient share digests indexed by `recipient_index - 1` (`len == party_count`).
    pub share_digests: Vec<[u8; 32]>,
}

/// Round 3 pairwise confidential share sent from `from` to `to` (over `hybrid://`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Round3Share {
    /// 1-based sender party index.
    pub from: u16,
    /// 1-based recipient party index.
    pub to: u16,
    /// Evaluation `S_from(to)` (`k` NTT polynomials in `R_3329`).
    pub s_share: Vec<KemPoly>,
    /// Evaluation `E_from(to)` (`k` NTT polynomials in `R_3329`), needed only to
    /// verify the Module-LWE Feldman equation and zeroized on drop.
    pub e_share: Vec<KemPoly>,
    /// Evaluation `Z_from(to)` (32-byte `GF(2^8)` Shamir share of `z_from`).
    pub z_share: [u8; 32],
}

impl Drop for Round3Share {
    fn drop(&mut self) {
        for poly in &mut self.s_share {
            poly.zeroize();
        }
        for poly in &mut self.e_share {
            poly.zeroize();
        }
        self.z_share.zeroize();
    }
}

impl Round3Share {
    /// Serialize this confidential share for transport over a `hybrid://` link.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let k = self.s_share.len();
        let mut out = Vec::with_capacity(4 + 1 + 2 + 2 + 1 + 2 * k * ML_KEM_N * 2 + 32);
        out.extend_from_slice(SHARE_WIRE_MAGIC);
        out.push(SHARE_WIRE_VERSION);
        out.extend_from_slice(&self.from.to_le_bytes());
        out.extend_from_slice(&self.to.to_le_bytes());
        out.push(k as u8);
        for poly in &self.s_share {
            for &c in poly {
                out.extend_from_slice(&c.to_le_bytes());
            }
        }
        for poly in &self.e_share {
            for &c in poly {
                out.extend_from_slice(&c.to_le_bytes());
            }
        }
        out.extend_from_slice(&self.z_share);
        out
    }

    /// Deserialize a confidential share received from a peer over `hybrid://`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MalformedShare`] on truncated, corrupted, or out-of-range
    /// coefficients.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 10 || &bytes[..4] != SHARE_WIRE_MAGIC || bytes[4] != SHARE_WIRE_VERSION {
            return Err(Error::MalformedShare("invalid MDKG share header"));
        }
        let from = u16::from_le_bytes([bytes[5], bytes[6]]);
        let to = u16::from_le_bytes([bytes[7], bytes[8]]);
        let k = usize::from(bytes[9]);
        if k == 0 || k > 4 {
            return Err(Error::MalformedShare("invalid ML-KEM rank k in MDKG share"));
        }
        let expected_len = 10 + 2 * k * ML_KEM_N * 2 + 32;
        if bytes.len() != expected_len {
            return Err(Error::MalformedShare("MDKG share length mismatch"));
        }
        let mut off = 10usize;
        let read_vec = |off: &mut usize| -> Result<Vec<KemPoly>> {
            let mut vec = Vec::with_capacity(k);
            for _ in 0..k {
                let mut poly = [0u16; ML_KEM_N];
                for slot in &mut poly {
                    let v = u16::from_le_bytes([bytes[*off], bytes[*off + 1]]);
                    *off += 2;
                    if v >= ML_KEM_Q {
                        return Err(Error::MalformedShare("MDKG coefficient >= 3329"));
                    }
                    *slot = v;
                }
                vec.push(poly);
            }
            Ok(vec)
        };
        let s_share = read_vec(&mut off)?;
        let e_share = read_vec(&mut off)?;
        let mut z_share = [0u8; 32];
        z_share.copy_from_slice(&bytes[off..off + 32]);
        Ok(Self {
            from,
            to,
            s_share,
            e_share,
            z_share,
        })
    }
}

fn rho_commit_hash(party_id: u16, rho_share: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    sha3::Digest::update(&mut h, RHO_COMMIT_DOMAIN);
    sha3::Digest::update(&mut h, party_id.to_le_bytes());
    sha3::Digest::update(&mut h, rho_share);
    h.finalize().into()
}

fn share_digest(share: &Round3Share) -> [u8; 32] {
    let mut h = Sha3_256::new();
    sha3::Digest::update(&mut h, SHARE_DIGEST_DOMAIN);
    sha3::Digest::update(&mut h, share.to_bytes());
    h.finalize().into()
}

fn build_a_hat(rho: &[u8; 32], k: usize) -> Vec<Vec<KemPoly>> {
    (0..k)
        .map(|row| {
            (0..k)
                .map(|col| sample_ntt(rho, col as u8, row as u8))
                .collect()
        })
        .collect()
}

fn mat_vec_plus(a_hat: &[Vec<KemPoly>], s: &[KemPoly], e: &[KemPoly]) -> Vec<KemPoly> {
    a_hat
        .iter()
        .zip(e.iter())
        .map(|(row, e_i)| {
            let mut acc = *e_i;
            for (a_ij, s_j) in row.iter().zip(s.iter()) {
                acc = poly_add(&acc, &mul_ntts(a_ij, s_j));
            }
            acc
        })
        .collect()
}

fn random_uniform_poly() -> Result<KemPoly> {
    let mut poly = [0u16; ML_KEM_N];
    let mut buf = [0u8; 2];
    for slot in &mut poly {
        loop {
            getrandom::fill(&mut buf).map_err(|e| Error::Randomness(e.to_string()))?;
            let cand = u16::from_le_bytes(buf) & 0x0fff;
            if cand < ML_KEM_Q {
                *slot = cand;
                break;
            }
        }
    }
    Ok(poly)
}

fn eval_poly_vec(coeffs: &[Vec<KemPoly>], x: u16, k: usize) -> Vec<KemPoly> {
    let mut acc = vec![[0u16; ML_KEM_N]; k];
    let mut x_pow = 1u16;
    for coeff_vec in coeffs {
        for (dst, poly) in acc.iter_mut().zip(coeff_vec.iter()) {
            *dst = poly_add(dst, &poly_scale(poly, x_pow));
        }
        x_pow = q_mul(x_pow, x);
    }
    acc
}

/// One party's state machine for a dealer-less ML-KEM DKG ceremony.
pub struct DealerlessDkgParty {
    params: ParameterSet,
    party_id: u16,
    threshold: usize,
    party_count: usize,
    rho_share: [u8; 32],
    rho_final: Option<[u8; 32]>,
    round1_commits: Vec<Round1Commitment>,
}

impl Drop for DealerlessDkgParty {
    fn drop(&mut self) {
        self.rho_share.zeroize();
    }
}

impl DealerlessDkgParty {
    /// Start a new dealer-less DKG ceremony for party `party_id` (`1..=party_count`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] or [`Error::Randomness`].
    pub fn new(
        params: ParameterSet,
        party_id: u16,
        threshold: usize,
        party_count: usize,
    ) -> Result<Self> {
        if threshold == 0 || party_count == 0 || threshold > party_count || party_count > 255 {
            return Err(Error::RosterConfig(
                "threshold and party_count must satisfy 1 <= T <= N <= 255",
            ));
        }
        if party_id == 0 || usize::from(party_id) > party_count {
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

    /// Round 1: produce this party's binding commitment to its `rho` contribution.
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
    /// Returns [`Error::RosterConfig`] if the commitment set does not cover
    /// every party `1..=N` exactly once.
    pub fn round2_reveal_rho(&mut self, commits: &[Round1Commitment]) -> Result<Round2RhoReveal> {
        if commits.len() != self.party_count {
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

    /// Round 3: verify all Round 2 `rho` reveals, derive the joint matrix
    /// `A_hat`, sample local `(s_i, e_i, z_i)`, and produce the public
    /// Module-LWE Feldman broadcast + pairwise confidential shares.
    ///
    /// Returns [`DkgDealOutcome::Aborted`] if any peer revealed a `rho_share`
    /// that does not match its Round 1 commitment (identifiable abort).
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] or [`Error::Randomness`].
    pub fn round3_deal(&mut self, reveals: &[Round2RhoReveal]) -> Result<DkgDealOutcome> {
        if self.round1_commits.len() != self.party_count {
            return Err(Error::RosterConfig("round2_reveal_rho must run first"));
        }
        if reveals.len() != self.party_count {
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

        let mut h = Sha3_256::new();
        sha3::Digest::update(&mut h, RHO_FINAL_DOMAIN);
        for r in &sorted {
            sha3::Digest::update(&mut h, r.rho_share);
        }
        let rho_final: [u8; 32] = h.finalize().into();
        self.rho_final = Some(rho_final);

        let dims = Fips203Dims::of(self.params);
        let a_hat = build_a_hat(&rho_final, dims.k);

        // Local small secret (s_i, e_i) via FIPS 203 CBD_{eta1}, plus rejection contribution z_i.
        let mut sigma_i = [0u8; 32];
        let mut z_i = [0u8; 32];
        getrandom::fill(&mut sigma_i).map_err(|e| Error::Randomness(e.to_string()))?;
        getrandom::fill(&mut z_i).map_err(|e| Error::Randomness(e.to_string()))?;

        let mut s_hat_i = Vec::with_capacity(dims.k);
        let mut e_hat_i = Vec::with_capacity(dims.k);
        let mut nonce = 0u8;
        for _ in 0..dims.k {
            let mut buf = prf_plain(&sigma_i, nonce, 64 * dims.eta1);
            nonce += 1;
            s_hat_i.push(ntt(&sample_poly_cbd(&buf, dims.eta1)));
            buf.zeroize();
        }
        for _ in 0..dims.k {
            let mut buf = prf_plain(&sigma_i, nonce, 64 * dims.eta1);
            nonce += 1;
            e_hat_i.push(ntt(&sample_poly_cbd(&buf, dims.eta1)));
            buf.zeroize();
        }
        sigma_i.zeroize();

        // Build degree-(T-1) Shamir polynomials S_i(X), E_i(X) over R_3329^k.
        let mut s_coeffs = Vec::with_capacity(self.threshold);
        let mut e_coeffs = Vec::with_capacity(self.threshold);
        s_coeffs.push(s_hat_i);
        e_coeffs.push(e_hat_i);
        for _ in 1..self.threshold {
            let mut a_m = Vec::with_capacity(dims.k);
            let mut b_m = Vec::with_capacity(dims.k);
            for _ in 0..dims.k {
                a_m.push(random_uniform_poly()?);
                b_m.push(random_uniform_poly()?);
            }
            s_coeffs.push(a_m);
            e_coeffs.push(b_m);
        }

        // Public Module-LWE Feldman commitments C_{i, m} = A_hat * a_{i,m} + b_{i,m}.
        let feldman_commitments: Vec<Vec<KemPoly>> = s_coeffs
            .iter()
            .zip(e_coeffs.iter())
            .map(|(a_m, b_m)| mat_vec_plus(&a_hat, a_m, b_m))
            .collect();

        // Shamir-share z_i over GF(2^8) (degree T-1).
        let z_shares = shamir::share(&z_i, self.threshold as u32, self.party_count as u32)?;
        z_i.zeroize();

        let mut shares = Vec::with_capacity(self.party_count);
        let mut share_digests = Vec::with_capacity(self.party_count);
        for (idx, z_sh) in z_shares.into_iter().enumerate() {
            let to = (idx + 1) as u16;
            let s_eval = eval_poly_vec(&s_coeffs, to, dims.k);
            let e_eval = eval_poly_vec(&e_coeffs, to, dims.k);
            let z_arr: [u8; 32] = z_sh
                .try_into()
                .map_err(|_| Error::MalformedShare("z_share len"))?;
            let sh = Round3Share {
                from: self.party_id,
                to,
                s_share: s_eval,
                e_share: e_eval,
                z_share: z_arr,
            };
            share_digests.push(share_digest(&sh));
            shares.push(sh);
        }

        for vec in &mut s_coeffs {
            for p in vec {
                p.zeroize();
            }
        }
        for vec in &mut e_coeffs {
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

    /// Round 4: verify every peer's Round 3 broadcast and pairwise share
    /// (both digest binding and Module-LWE Feldman equation), returning either
    /// this party's ready-to-use [`MpcFoKeyShare`] or identifiable
    /// [`DkgComplaint`] records accusing any Byzantine peers.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] if prior rounds were not completed or
    /// input counts do not equal `party_count`.
    pub fn round4_verify_and_finalize(
        &self,
        broadcasts: &[Round3Broadcast],
        received_shares: &[Round3Share],
    ) -> Result<DkgFinalizeOutcome> {
        let rho_final = self
            .rho_final
            .ok_or(Error::RosterConfig("round3_deal must run before round4"))?;
        if broadcasts.len() != self.party_count || received_shares.len() != self.party_count {
            return Err(Error::RosterConfig(
                "expected N broadcasts and N received shares",
            ));
        }

        let dims = Fips203Dims::of(self.params);
        let a_hat = build_a_hat(&rho_final, dims.k);

        let mut sorted_b = broadcasts.to_vec();
        sorted_b.sort_by_key(|b| b.party_id);
        let mut sorted_s = received_shares.to_vec();
        sorted_s.sort_by_key(|s| s.from);

        let mut complaints = Vec::new();
        for idx in 0..self.party_count {
            let sender = (idx + 1) as u16;
            let b = &sorted_b[idx];
            let s = &sorted_s[idx];

            if b.party_id != sender
                || s.from != sender
                || s.to != self.party_id
                || b.feldman_commitments.len() != self.threshold
                || b.share_digests.len() != self.party_count
                || b.feldman_commitments.iter().any(|v| v.len() != dims.k)
                || s.s_share.len() != dims.k
                || s.e_share.len() != dims.k
            {
                complaints.push(DkgComplaint {
                    accuser: self.party_id,
                    accused: sender,
                    reason: ComplaintReason::MalformedMessage,
                });
                continue;
            }

            // 1. Check binding hash commitment to the pairwise share.
            let expected_digest = b.share_digests[usize::from(self.party_id) - 1];
            if !bool::from(share_digest(s).ct_eq(&expected_digest)) {
                complaints.push(DkgComplaint {
                    accuser: self.party_id,
                    accused: sender,
                    reason: ComplaintReason::ShareDigestMismatch,
                });
                continue;
            }

            // 2. Check Module-LWE Feldman VSS equation:
            //    A_hat * S_sender(j) + E_sender(j) == sum_{m=0}^{T-1} j^m * C_{sender, m}.
            let lhs = mat_vec_plus(&a_hat, &s.s_share, &s.e_share);
            let rhs = eval_poly_vec(&b.feldman_commitments, self.party_id, dims.k);
            if lhs != rhs {
                complaints.push(DkgComplaint {
                    accuser: self.party_id,
                    accused: sender,
                    reason: ComplaintReason::FeldmanEquationMismatch,
                });
            }
        }

        if !complaints.is_empty() {
            return Ok(DkgFinalizeOutcome::Aborted(complaints));
        }

        // Aggregate s_hat_share = sum_i S_i(j), z_share = XOR_i Z_i(j), t_hat = sum_i C_{i,0}.
        let mut s_agg = vec![[0u16; ML_KEM_N]; dims.k];
        let mut z_agg = [0u8; 32];
        let mut t_hat = vec![[0u16; ML_KEM_N]; dims.k];
        for (b, s) in sorted_b.iter().zip(sorted_s.iter()) {
            for (dst, poly) in s_agg.iter_mut().zip(s.s_share.iter()) {
                *dst = poly_add(dst, poly);
            }
            for (dst, &zb) in z_agg.iter_mut().zip(s.z_share.iter()) {
                *dst ^= zb;
            }
            for (dst, poly) in t_hat.iter_mut().zip(b.feldman_commitments[0].iter()) {
                *dst = poly_add(dst, poly);
            }
        }

        let mut ek = Vec::with_capacity(self.params.encapsulation_key_size());
        for poly in &t_hat {
            ek.extend_from_slice(&byte_encode_12(poly));
        }
        ek.extend_from_slice(&rho_final);
        let h_ek: [u8; 32] = Sha3_256::digest(&ek).into();

        Ok(DkgFinalizeOutcome::Complete(MpcFoKeyShare {
            params: self.params,
            party_index: self.party_id,
            threshold: self.threshold,
            party_count: self.party_count,
            encapsulation_key: ek,
            h_ek,
            s_hat_share: KpkeSecretShare {
                party_index: self.party_id,
                threshold: self.threshold,
                k: dims.k,
                s_share: s_agg,
            },
            z_share: z_agg,
        }))
    }
}

/// In-process driver running all 4 rounds of dealer-less ML-KEM DKG across
/// `party_count` honest parties (useful for tests and local ceremonies).
///
/// # Errors
///
/// Returns an error if roster config, randomness, or any verification check fails.
pub fn run_dealerless_dkg_inprocess(
    params: ParameterSet,
    threshold: usize,
    party_count: usize,
) -> Result<(Vec<u8>, Vec<MpcFoKeyShare>)> {
    let mut parties: Vec<DealerlessDkgParty> = (1..=party_count)
        .map(|i| DealerlessDkgParty::new(params, i as u16, threshold, party_count))
        .collect::<Result<_>>()?;

    let r1: Vec<Round1Commitment> = parties
        .iter()
        .map(DealerlessDkgParty::round1_commit)
        .collect();
    let r2: Vec<Round2RhoReveal> = parties
        .iter_mut()
        .map(|p| p.round2_reveal_rho(&r1))
        .collect::<Result<_>>()?;

    let mut broadcasts = Vec::with_capacity(party_count);
    let mut all_shares: Vec<Vec<Round3Share>> = Vec::with_capacity(party_count);
    for p in &mut parties {
        match p.round3_deal(&r2)? {
            DkgDealOutcome::Dealt { broadcast, shares } => {
                broadcasts.push(broadcast);
                all_shares.push(shares);
            }
            DkgDealOutcome::Aborted(_) => {
                return Err(Error::MalformedShare(
                    "unexpected complaint in honest DKG round 3",
                ));
            }
        }
    }

    let mut out = Vec::with_capacity(party_count);
    for (recv_idx, p) in parties.iter().enumerate() {
        let incoming: Vec<Round3Share> = all_shares
            .iter()
            .map(|sender_shares| sender_shares[recv_idx].clone())
            .collect();
        match p.round4_verify_and_finalize(&broadcasts, &incoming)? {
            DkgFinalizeOutcome::Complete(share) => out.push(share),
            DkgFinalizeOutcome::Aborted(_) => {
                return Err(Error::MalformedShare(
                    "unexpected complaint in honest DKG round 4",
                ));
            }
        }
    }
    let ek = out[0].encapsulation_key.clone();
    Ok((ek, out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem;
    use crate::mpc_fo_decaps::mpc_fo_decapsulate;

    #[test]
    fn dealerless_dkg_then_mpc_fo_decapsulate_all_parameter_sets() {
        for (set, t, n, subset) in [
            (ParameterSet::MlKem512, 2, 3, vec![0usize, 2]),
            (ParameterSet::MlKem768, 3, 5, vec![0, 2, 4]),
            (ParameterSet::MlKem1024, 2, 3, vec![1, 2]),
        ] {
            let (ek, shares) = run_dealerless_dkg_inprocess(set, t, n).expect("dkg");
            assert_eq!(ek.len(), set.encapsulation_key_size());
            // Every party derived the exact same public encapsulation key.
            for sh in &shares {
                assert_eq!(sh.encapsulation_key, ek);
            }

            // Standard unmodified `ml-kem` encapsulates to the dealer-less ek!
            let (ct, expected_ss) = kem::encapsulate(set, &ek).expect("std ml-kem encap");
            let chosen: Vec<&MpcFoKeyShare> = subset.iter().map(|&i| &shares[i]).collect();

            // Valid ciphertext: computation-grade MPC-over-FO recovers exact shared secret.
            let got_ss = mpc_fo_decapsulate(&chosen, &ct).expect("mpc fo decaps");
            assert_eq!(
                got_ss.as_slice(),
                expected_ss.as_slice(),
                "{set:?} valid ct mismatch"
            );

            // Tampered ciphertext: implicit rejection produces pseudorandom secret != expected_ss,
            // and TWO distinct T-of-N subsets produce the EXACT SAME implicit-rejection secret!
            let mut tampered = ct.clone();
            tampered[17] ^= 0x01;
            let rej_a = mpc_fo_decapsulate(&chosen, &tampered).expect("mpc fo tampered A");
            assert_ne!(rej_a.as_slice(), expected_ss.as_slice());

            let other_subset: Vec<&MpcFoKeyShare> = shares.iter().take(t).collect();
            let rej_b = mpc_fo_decapsulate(&other_subset, &tampered).expect("mpc fo tampered B");
            assert_eq!(
                rej_a, rej_b,
                "{set:?} implicit rejection must be subset-invariant"
            );
        }
    }

    #[test]
    fn share_wire_round_trip() {
        let mut p1 = DealerlessDkgParty::new(ParameterSet::MlKem768, 1, 2, 2).expect("p1");
        let mut p2 = DealerlessDkgParty::new(ParameterSet::MlKem768, 2, 2, 2).expect("p2");
        let r1 = vec![p1.round1_commit(), p2.round1_commit()];
        let r2 = vec![
            p1.round2_reveal_rho(&r1).expect("r2 p1"),
            p2.round2_reveal_rho(&r1).expect("r2 p2"),
        ];
        let DkgDealOutcome::Dealt { shares, .. } = p1.round3_deal(&r2).expect("r3") else {
            panic!("expected dealt");
        };
        let wire = shares[1].to_bytes();
        let decoded = Round3Share::from_bytes(&wire).expect("decode");
        assert_eq!(decoded, shares[1]);
    }

    #[test]
    fn byzantine_rho_equivocation_aborts_with_identification() {
        let mut p1 = DealerlessDkgParty::new(ParameterSet::MlKem768, 1, 2, 3).expect("p1");
        let mut p2 = DealerlessDkgParty::new(ParameterSet::MlKem768, 2, 2, 3).expect("p2");
        let mut p3 = DealerlessDkgParty::new(ParameterSet::MlKem768, 3, 2, 3).expect("p3");
        let r1 = vec![p1.round1_commit(), p2.round1_commit(), p3.round1_commit()];
        let mut r2 = vec![
            p1.round2_reveal_rho(&r1).expect("r2"),
            p2.round2_reveal_rho(&r1).expect("r2"),
            p3.round2_reveal_rho(&r1).expect("r2"),
        ];
        // Party 2 equivocates on rho reveal.
        r2[1].rho_share[0] ^= 0xff;
        let DkgDealOutcome::Aborted(complaints) = p1.round3_deal(&r2).expect("r3") else {
            panic!("expected abort");
        };
        assert_eq!(
            complaints,
            vec![DkgComplaint {
                accuser: 1,
                accused: 2,
                reason: ComplaintReason::RhoCommitMismatch,
            }]
        );
    }

    #[test]
    fn byzantine_feldman_and_digest_tampering_abort_with_identification() {
        let mut parties: Vec<DealerlessDkgParty> = (1..=3)
            .map(|i| DealerlessDkgParty::new(ParameterSet::MlKem768, i, 2, 3).expect("p"))
            .collect();
        let r1: Vec<_> = parties
            .iter()
            .map(DealerlessDkgParty::round1_commit)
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

        // Case A: Byzantine party 3 tampers with the share sent to party 1 without updating digest.
        let mut incoming_a: Vec<Round3Share> = all_shares.iter().map(|v| v[0].clone()).collect();
        incoming_a[2].s_share[0][0] = (incoming_a[2].s_share[0][0] + 1) % ML_KEM_Q;
        let DkgFinalizeOutcome::Aborted(complaints_a) = parties[0]
            .round4_verify_and_finalize(&broadcasts, &incoming_a)
            .expect("r4")
        else {
            panic!("expected abort on tampered share");
        };
        assert_eq!(
            complaints_a,
            vec![DkgComplaint {
                accuser: 1,
                accused: 3,
                reason: ComplaintReason::ShareDigestMismatch,
            }]
        );

        // Case B: Byzantine party 3 crafts a bogus share AND updates its own broadcast digest to
        // match — the algebraic Module-LWE Feldman check STILL catches party 3!
        let mut broadcasts_b = broadcasts.clone();
        broadcasts_b[2].share_digests[0] = share_digest(&incoming_a[2]);
        let DkgFinalizeOutcome::Aborted(complaints_b) = parties[0]
            .round4_verify_and_finalize(&broadcasts_b, &incoming_a)
            .expect("r4")
        else {
            panic!("expected abort on Feldman equation violation");
        };
        assert_eq!(
            complaints_b,
            vec![DkgComplaint {
                accuser: 1,
                accused: 3,
                reason: ComplaintReason::FeldmanEquationMismatch,
            }]
        );
    }
}
