//! Joint-entropy dealer-less Shamir DKG over `hybrid://` for SLH-DSA
//! (FIPS 205, issue #483).
//!
//! Removes single-dealer entropy bias for `(SK.seed, SK.prf, PK.seed)` by
//! having all `N` parties jointly commit to `PK.seed` contributions and
//! Shamir-share additive `(SK.seed_i, SK.prf_i)` contributions over `GF(2^8)`
//! across authenticated confidential (`hybrid://`) channels, with an
//! identifiable-abort complaint check on any inconsistent peer reveal or share.
//!
//! # Honest security boundary (control-grade public key derivation)
//!
//! While no single party chooses `(SK.seed, SK.prf)` or biases `PK.seed`,
//! deriving FIPS 205 `PK.root` requires evaluating the top XMSS hash tree
//! over `SK.seed`. Computing `PK.root` inside MPC without reconstructing
//! `SK.seed` is future work (Aker/PRAWNS; see `docs/HAYSTACK-ALIGNMENT.md`).
//! Accordingly, [`seal_joint_shares_into_blobs`] performs the control-grade
//! `PK.root` derivation (reconstructing `(SK.seed ‖ SK.prf)` transiently and
//! zeroizing it immediately) to emit standard `CMSLH` share blobs compatible
//! with [`crate::inprocess::threshold_sign`].

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::dealer::{DealerOutput, pack_share_blobs};
use crate::error::{Error, Result};
use crate::hash::shake256_32;
use crate::params::ParameterSet;
use crate::shamir;
use crate::sig::derive_verification_key;

const PK_SEED_COMMIT_DOMAIN: &[u8] = b"confium-slh-dkg-pkseed-v1";
const PK_SEED_FINAL_DOMAIN: &[u8] = b"confium-slh-dkg-pkseed-final-v1";
const SHARE_DIGEST_DOMAIN: &[u8] = b"confium-slh-dkg-share-v1";
const WIRE_MAGIC: &[u8; 4] = b"SDKG";
const WIRE_VERSION: u8 = 1;

/// Reason a peer was accused during SLH-DSA joint-entropy DKG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlhComplaintReason {
    /// Round 2 `pk_seed_share` did not match Round 1 `pk_seed_commit`.
    PkSeedCommitMismatch,
    /// Received confidential share did not match the broadcast digest.
    ShareDigestMismatch,
    /// Missing or malformed peer message.
    MalformedMessage,
}

/// Identifiable abort record accusing a specific Byzantine peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlhDkgComplaint {
    /// 1-based index of the party that detected the fault.
    pub accuser: u16,
    /// 1-based index of the accused peer.
    pub accused: u16,
    /// Specific verification check that failed.
    pub reason: SlhComplaintReason,
}

/// Round 1 broadcast committing to party `party_id`'s `PK.seed` contribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlhRound1Commitment {
    /// 1-based sender party index.
    pub party_id: u16,
    /// Domain-separated SHAKE256 commitment over `pk_seed_share`.
    pub pk_seed_commit: [u8; 32],
}

/// Round 2 public broadcast: revealed `PK.seed` contribution and per-recipient
/// share binding digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlhRound2Broadcast {
    /// 1-based sender party index.
    pub party_id: u16,
    /// `n`-byte `PK.seed` contribution.
    pub pk_seed_share: Vec<u8>,
    /// Per-recipient share digests indexed by `recipient - 1`.
    pub share_digests: Vec<[u8; 32]>,
}

/// Round 2 pairwise confidential Shamir share sent from `from` to `to` over `hybrid://`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlhRound2Share {
    /// 1-based sender party index.
    pub from: u16,
    /// 1-based recipient party index.
    pub to: u16,
    /// `2n`-byte GF(2^8) Shamir evaluation of sender's `(SK.seed_i ‖ SK.prf_i)` at `to`.
    pub share_bytes: Vec<u8>,
}

impl Drop for SlhRound2Share {
    fn drop(&mut self) {
        self.share_bytes.zeroize();
    }
}

impl SlhRound2Share {
    /// Serialize for transport over a `hybrid://` link.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 1 + 2 + 2 + 1 + self.share_bytes.len());
        out.extend_from_slice(WIRE_MAGIC);
        out.push(WIRE_VERSION);
        out.extend_from_slice(&self.from.to_le_bytes());
        out.extend_from_slice(&self.to.to_le_bytes());
        out.push(self.share_bytes.len() as u8);
        out.extend_from_slice(&self.share_bytes);
        out
    }

    /// Deserialize a confidential share received over `hybrid://`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MalformedShare`] on bad header or length mismatch.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 10 || &bytes[..4] != WIRE_MAGIC || bytes[4] != WIRE_VERSION {
            return Err(Error::MalformedShare("invalid SDKG share header"));
        }
        let from = u16::from_le_bytes([bytes[5], bytes[6]]);
        let to = u16::from_le_bytes([bytes[7], bytes[8]]);
        let len = usize::from(bytes[9]);
        if bytes.len() != 10 + len {
            return Err(Error::MalformedShare("SDKG share length mismatch"));
        }
        Ok(Self {
            from,
            to,
            share_bytes: bytes[10..].to_vec(),
        })
    }
}

/// Aggregated per-party share produced by [`SlhDealerlessDkgParty::round3_verify_and_aggregate`].
pub struct JointSlhShare {
    /// FIPS 205 parameter set.
    pub params: ParameterSet,
    /// 1-based party index.
    pub party_id: u16,
    /// Threshold `T`.
    pub threshold: u32,
    /// Total party count `N`.
    pub party_count: u32,
    /// Jointly derived `n`-byte `PK.seed`.
    pub pk_seed: Vec<u8>,
    /// Party's `2n`-byte GF(2^8) Shamir share of the joint `(SK.seed ‖ SK.prf)`.
    pub share_bytes: Vec<u8>,
}

impl Drop for JointSlhShare {
    fn drop(&mut self) {
        self.share_bytes.zeroize();
    }
}

/// Outcome of [`SlhDealerlessDkgParty::round3_verify_and_aggregate`].
pub enum SlhDkgFinalizeOutcome {
    /// Ceremony succeeded: party holds its [`JointSlhShare`].
    Complete(JointSlhShare),
    /// Ceremony aborted with identifiable complaints accusing Byzantine peers.
    Aborted(Vec<SlhDkgComplaint>),
}

fn pk_seed_commit_hash(party_id: u16, pk_seed_share: &[u8]) -> [u8; 32] {
    shake256_32(&[
        PK_SEED_COMMIT_DOMAIN,
        &party_id.to_le_bytes(),
        pk_seed_share,
    ])
}

fn share_digest(share: &SlhRound2Share) -> [u8; 32] {
    let wire = share.to_bytes();
    shake256_32(&[SHARE_DIGEST_DOMAIN, &wire])
}

/// One party's state machine for SLH-DSA joint-entropy DKG.
pub struct SlhDealerlessDkgParty {
    params: ParameterSet,
    party_id: u16,
    threshold: u32,
    party_count: u32,
    pk_seed_share: Vec<u8>,
    sk_contrib: Vec<u8>,
    round1_commits: Vec<SlhRound1Commitment>,
}

impl Drop for SlhDealerlessDkgParty {
    fn drop(&mut self) {
        self.sk_contrib.zeroize();
    }
}

impl SlhDealerlessDkgParty {
    /// Initialize a party (`party_id ∈ 1..=party_count`) with fresh OS entropy.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] or [`Error::Randomness`].
    pub fn new(
        params: ParameterSet,
        party_id: u16,
        threshold: u32,
        party_count: u32,
    ) -> Result<Self> {
        if threshold == 0 || party_count == 0 || threshold > party_count || party_count > 255 {
            return Err(Error::RosterConfig(
                "threshold and party_count must satisfy 1 <= T <= N <= 255",
            ));
        }
        if party_id == 0 || u32::from(party_id) > party_count {
            return Err(Error::RosterConfig("party_id must be in 1..=party_count"));
        }
        let mut pk_seed_share = vec![0u8; params.n()];
        let mut sk_contrib = vec![0u8; params.seed_size()];
        getrandom::fill(&mut pk_seed_share).map_err(|e| Error::Randomness(e.to_string()))?;
        getrandom::fill(&mut sk_contrib).map_err(|e| Error::Randomness(e.to_string()))?;
        Ok(Self {
            params,
            party_id,
            threshold,
            party_count,
            pk_seed_share,
            sk_contrib,
            round1_commits: Vec::new(),
        })
    }

    /// 1-based party identifier.
    #[must_use]
    pub const fn party_id(&self) -> u16 {
        self.party_id
    }

    /// Round 1: broadcast binding commitment to this party's `PK.seed` share.
    #[must_use]
    pub fn round1_commit(&self) -> SlhRound1Commitment {
        SlhRound1Commitment {
            party_id: self.party_id,
            pk_seed_commit: pk_seed_commit_hash(self.party_id, &self.pk_seed_share),
        }
    }

    /// Round 2: record all `N` Round 1 commitments, Shamir-share this party's
    /// `(SK.seed_i ‖ SK.prf_i)`, and emit the broadcast + pairwise shares.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] or [`Error::Randomness`].
    pub fn round2_deal(
        &mut self,
        commits: &[SlhRound1Commitment],
    ) -> Result<(SlhRound2Broadcast, Vec<SlhRound2Share>)> {
        let n_parties = usize::try_from(self.party_count).expect("roster validated");
        if commits.len() != n_parties {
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

        let raw_shares = shamir::share(&self.sk_contrib, self.threshold, self.party_count)?;
        self.sk_contrib.zeroize();

        let mut shares = Vec::with_capacity(n_parties);
        let mut share_digests = Vec::with_capacity(n_parties);
        for (idx, bytes) in raw_shares.into_iter().enumerate() {
            let sh = SlhRound2Share {
                from: self.party_id,
                to: (idx + 1) as u16,
                share_bytes: bytes,
            };
            share_digests.push(share_digest(&sh));
            shares.push(sh);
        }

        Ok((
            SlhRound2Broadcast {
                party_id: self.party_id,
                pk_seed_share: self.pk_seed_share.clone(),
                share_digests,
            },
            shares,
        ))
    }

    /// Round 3: verify every peer's `PK.seed` reveal against Round 1 and every
    /// incoming pairwise share against its broadcast digest; aggregate into
    /// this party's [`JointSlhShare`] or abort identifying Byzantine peers.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] if prior rounds were skipped or input
    /// counts do not equal `party_count`.
    pub fn round3_verify_and_aggregate(
        &self,
        broadcasts: &[SlhRound2Broadcast],
        received_shares: &[SlhRound2Share],
    ) -> Result<SlhDkgFinalizeOutcome> {
        let n_parties = usize::try_from(self.party_count).expect("roster validated");
        if self.round1_commits.len() != n_parties {
            return Err(Error::RosterConfig("round2_deal must run before round3"));
        }
        if broadcasts.len() != n_parties || received_shares.len() != n_parties {
            return Err(Error::RosterConfig(
                "expected N broadcasts and N received shares",
            ));
        }

        let mut sorted_b = broadcasts.to_vec();
        sorted_b.sort_by_key(|b| b.party_id);
        let mut sorted_s = received_shares.to_vec();
        sorted_s.sort_by_key(|s| s.from);

        let mut complaints = Vec::new();
        for idx in 0..n_parties {
            let sender = (idx + 1) as u16;
            let c = &self.round1_commits[idx];
            let b = &sorted_b[idx];
            let s = &sorted_s[idx];

            if b.party_id != sender
                || s.from != sender
                || s.to != self.party_id
                || b.pk_seed_share.len() != self.params.n()
                || b.share_digests.len() != n_parties
                || s.share_bytes.len() != self.params.seed_size()
            {
                complaints.push(SlhDkgComplaint {
                    accuser: self.party_id,
                    accused: sender,
                    reason: SlhComplaintReason::MalformedMessage,
                });
                continue;
            }
            if !bool::from(pk_seed_commit_hash(sender, &b.pk_seed_share).ct_eq(&c.pk_seed_commit)) {
                complaints.push(SlhDkgComplaint {
                    accuser: self.party_id,
                    accused: sender,
                    reason: SlhComplaintReason::PkSeedCommitMismatch,
                });
                continue;
            }
            let expected_digest = b.share_digests[usize::from(self.party_id) - 1];
            if !bool::from(share_digest(s).ct_eq(&expected_digest)) {
                complaints.push(SlhDkgComplaint {
                    accuser: self.party_id,
                    accused: sender,
                    reason: SlhComplaintReason::ShareDigestMismatch,
                });
            }
        }
        if !complaints.is_empty() {
            return Ok(SlhDkgFinalizeOutcome::Aborted(complaints));
        }

        // Joint unbiased PK.seed = SHAKE256(domain || pk_seed_1 || ... || pk_seed_N)[..n].
        let mut parts: Vec<&[u8]> = Vec::with_capacity(n_parties + 1);
        parts.push(PK_SEED_FINAL_DOMAIN);
        for b in &sorted_b {
            parts.push(&b.pk_seed_share);
        }
        let pk_hash = shake256_32(&parts);
        let pk_seed = pk_hash[..self.params.n()].to_vec();

        // GF(2^8) addition is XOR: summing the degree-(T-1) evaluations gives
        // party_id's share of the joint seed `(SK.seed ‖ SK.prf)`.
        let mut agg_share = vec![0u8; self.params.seed_size()];
        for s in &sorted_s {
            for (dst, &byte) in agg_share.iter_mut().zip(&s.share_bytes) {
                *dst ^= byte;
            }
        }

        Ok(SlhDkgFinalizeOutcome::Complete(JointSlhShare {
            params: self.params,
            party_id: self.party_id,
            threshold: self.threshold,
            party_count: self.party_count,
            pk_seed,
            share_bytes: agg_share,
        }))
    }
}

/// Control-grade finalization: derive the FIPS 205 verification key
/// `PK.seed ‖ PK.root` from the jointly-generated shares, zeroize the
/// transient seed immediately, and pack standard `CMSLH` share blobs ready for
/// [`crate::inprocess::threshold_sign`].
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] if `shares` does not contain all `N`
/// consistent party shares `1..=N`.
pub fn seal_joint_shares_into_blobs(shares: &[JointSlhShare]) -> Result<DealerOutput> {
    if shares.is_empty() {
        return Err(Error::RosterConfig("at least one joint share required"));
    }
    let first = &shares[0];
    let n_parties = usize::try_from(first.party_count).expect("roster validated");
    if shares.len() != n_parties {
        return Err(Error::RosterConfig(
            "seal_joint_shares_into_blobs requires all N joint shares",
        ));
    }
    let mut ordered: Vec<&JointSlhShare> = shares.iter().collect();
    ordered.sort_by_key(|s| s.party_id);
    for (idx, s) in ordered.iter().enumerate() {
        if usize::from(s.party_id) != idx + 1
            || s.params != first.params
            || s.threshold != first.threshold
            || s.party_count != first.party_count
            || s.pk_seed != first.pk_seed
        {
            return Err(Error::RosterConfig("inconsistent joint SLH-DSA shares"));
        }
    }

    // Reconstruct transiently from the first T shares to derive PK.root, then zeroize.
    let t = usize::try_from(first.threshold).expect("threshold fits");
    let pairs: Vec<(u8, &[u8])> = ordered
        .iter()
        .take(t)
        .map(|s| (s.party_id as u8, s.share_bytes.as_slice()))
        .collect();
    let mut joint_seed = shamir::reconstruct(&pairs, first.threshold)?;
    let vk = derive_verification_key(first.params, &joint_seed, &first.pk_seed)?;
    joint_seed.zeroize();

    let raw_shares: Vec<Vec<u8>> = ordered.iter().map(|s| s.share_bytes.clone()).collect();
    Ok(pack_share_blobs(
        first.params,
        first.threshold,
        first.party_count,
        &vk,
        &raw_shares,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inprocess as drv;

    #[test]
    fn joint_entropy_dkg_then_threshold_sign_and_verify() {
        for params in [ParameterSet::Shake128f, ParameterSet::Sha2_128f] {
            let mut parties: Vec<SlhDealerlessDkgParty> = (1..=3)
                .map(|i| SlhDealerlessDkgParty::new(params, i, 2, 3).expect("new"))
                .collect();
            let r1: Vec<_> = parties
                .iter()
                .map(SlhDealerlessDkgParty::round1_commit)
                .collect();
            let mut broadcasts = Vec::new();
            let mut all_shares = Vec::new();
            for p in &mut parties {
                let (b, s) = p.round2_deal(&r1).expect("r2");
                broadcasts.push(b);
                all_shares.push(s);
            }
            let mut joint_shares = Vec::new();
            for (recv_idx, p) in parties.iter().enumerate() {
                let incoming: Vec<_> = all_shares.iter().map(|v| v[recv_idx].clone()).collect();
                let SlhDkgFinalizeOutcome::Complete(js) = p
                    .round3_verify_and_aggregate(&broadcasts, &incoming)
                    .expect("r3")
                else {
                    panic!("honest SLH DKG aborted");
                };
                joint_shares.push(js);
            }

            let sealed = seal_joint_shares_into_blobs(&joint_shares).expect("seal");
            let msg = b"joint-entropy slh-dsa over hybrid";
            for subset in [[0usize, 1], [1, 2], [0, 2]] {
                let blobs: Vec<Vec<u8>> =
                    subset.iter().map(|&i| sealed.shares[i].clone()).collect();
                let sig = drv::threshold_sign(&blobs, 2, msg).expect("threshold sign");
                drv::verify(params, &sealed.verification_key, msg, &sig)
                    .expect("standard FIPS 205 verify");
            }
        }
    }

    #[test]
    fn byzantine_pk_seed_and_share_tampering_abort_with_identification() {
        let params = ParameterSet::Shake128f;
        let mut parties: Vec<SlhDealerlessDkgParty> = (1..=3)
            .map(|i| SlhDealerlessDkgParty::new(params, i, 2, 3).expect("new"))
            .collect();
        let r1: Vec<_> = parties
            .iter()
            .map(SlhDealerlessDkgParty::round1_commit)
            .collect();
        let mut broadcasts = Vec::new();
        let mut all_shares = Vec::new();
        for p in &mut parties {
            let (b, s) = p.round2_deal(&r1).expect("r2");
            broadcasts.push(b);
            all_shares.push(s);
        }

        // Case A: party 2 equivocates on pk_seed reveal.
        let mut bad_b = broadcasts.clone();
        bad_b[1].pk_seed_share[0] ^= 0xff;
        let incoming: Vec<_> = all_shares.iter().map(|v| v[0].clone()).collect();
        let SlhDkgFinalizeOutcome::Aborted(c1) = parties[0]
            .round3_verify_and_aggregate(&bad_b, &incoming)
            .expect("r3")
        else {
            panic!("expected abort");
        };
        assert_eq!(
            c1,
            vec![SlhDkgComplaint {
                accuser: 1,
                accused: 2,
                reason: SlhComplaintReason::PkSeedCommitMismatch,
            }]
        );

        // Case B: party 3 tampers with the share sent to party 1.
        let mut bad_in = incoming.clone();
        bad_in[2].share_bytes[0] ^= 0x01;
        let SlhDkgFinalizeOutcome::Aborted(c2) = parties[0]
            .round3_verify_and_aggregate(&broadcasts, &bad_in)
            .expect("r3")
        else {
            panic!("expected abort");
        };
        assert_eq!(
            c2,
            vec![SlhDkgComplaint {
                accuser: 1,
                accused: 3,
                reason: SlhComplaintReason::ShareDigestMismatch,
            }]
        );
    }

    #[test]
    fn share_wire_round_trip() {
        let sh = SlhRound2Share {
            from: 1,
            to: 2,
            share_bytes: vec![0xab; 32],
        };
        let wire = sh.to_bytes();
        let decoded = SlhRound2Share::from_bytes(&wire).expect("decode");
        assert_eq!(decoded, sh);
    }
}
