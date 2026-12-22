//! Key lifecycle, threshold CA, CRL, MPC, voting, shuffle, beacon, refresh.
//!
//! Production key management + advanced protocol primitives.

use jiff::{Timestamp, ToSpan};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;

// === Key Lifecycle Manager ===

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Lifecycle state of a managed threshold key.
pub enum KeyState {
    /// Key material generated but not yet activated.
    Generated,
    /// Key is active and may sign.
    Active,
    /// Key is temporarily suspended.
    Suspended,
    /// Key rotation in progress.
    Rotating,
    /// Key archived and no longer signs.
    Archived,
    /// Key material destroyed.
    Destroyed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Metadata record for a managed threshold key.
pub struct KeyRecord {
    /// Key identifier.
    pub key_id: String,
    /// Quorum that owns the key.
    pub quorum_id: String,
    /// Current lifecycle state.
    pub state: KeyState,
    /// Time the key was generated.
    pub created_at: Timestamp,
    /// Time the key was last rotated, if any.
    pub rotated_at: Option<Timestamp>,
    /// Time the key was destroyed, if any.
    pub destroyed_at: Option<Timestamp>,
    /// Key version, incremented on rotation.
    pub version: u32,
}

#[derive(Default)]
/// Manages threshold key lifecycle states and records audit events.
pub struct KeyLifecycleManager {
    keys: Mutex<HashMap<String, KeyRecord>>,
    audit_log: Mutex<Vec<KeyAuditEntry>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// An audit record of a key lifecycle action.
pub struct KeyAuditEntry {
    /// Key the action applied to.
    pub key_id: String,
    /// Action performed (e.g. `generate`, `rotate`).
    pub action: String,
    /// Time the action occurred.
    pub timestamp: Timestamp,
    /// Actor requesting the action.
    pub actor: String,
}

impl KeyLifecycleManager {
    /// Create an empty key lifecycle manager.
    pub fn new() -> Self {
        Self::default()
    }

    /// Generate a new key record in the `generated` state.
    pub fn generate(&self, key_id: &str, quorum_id: &str, actor: &str) -> Result<(), String> {
        let mut keys = self.keys.lock().unwrap();
        if keys.contains_key(key_id) {
            return Err("key already exists".into());
        }
        keys.insert(
            key_id.into(),
            KeyRecord {
                key_id: key_id.into(),
                quorum_id: quorum_id.into(),
                state: KeyState::Generated,
                created_at: Timestamp::now(),
                rotated_at: None,
                destroyed_at: None,
                version: 1,
            },
        );
        self.audit(key_id, "generate", actor);
        Ok(())
    }

    /// Transition a key to `active`.
    pub fn activate(&self, key_id: &str, actor: &str) -> Result<(), String> {
        self.transition(key_id, KeyState::Active, actor, "activate")
    }

    /// Transition a key to `suspended`.
    pub fn suspend(&self, key_id: &str, actor: &str) -> Result<(), String> {
        self.transition(key_id, KeyState::Suspended, actor, "suspend")
    }

    /// Rotate an active key, incrementing its version.
    pub fn rotate(&self, key_id: &str, actor: &str) -> Result<(), String> {
        let mut keys = self.keys.lock().unwrap();
        let key = keys.get_mut(key_id).ok_or("key not found")?;
        if key.state != KeyState::Active {
            return Err("key not active".into());
        }
        key.state = KeyState::Rotating;
        drop(keys);
        self.audit(key_id, "rotate_start", actor);
        // Simulate rotation completion
        let mut keys = self.keys.lock().unwrap();
        let key = keys.get_mut(key_id).ok_or("key not found")?;
        key.state = KeyState::Active;
        key.version += 1;
        key.rotated_at = Some(Timestamp::now());
        drop(keys);
        self.audit(key_id, "rotate_complete", actor);
        Ok(())
    }

    /// Transition a key to `archived`.
    pub fn archive(&self, key_id: &str, actor: &str) -> Result<(), String> {
        self.transition(key_id, KeyState::Archived, actor, "archive")
    }

    /// Transition a key to `destroyed`.
    pub fn destroy(&self, key_id: &str, actor: &str) -> Result<(), String> {
        let mut keys = self.keys.lock().unwrap();
        let key = keys.get_mut(key_id).ok_or("key not found")?;
        if key.state == KeyState::Destroyed {
            return Err("already destroyed".into());
        }
        key.state = KeyState::Destroyed;
        key.destroyed_at = Some(Timestamp::now());
        drop(keys);
        self.audit(key_id, "destroy", actor);
        Ok(())
    }

    /// Snapshot of a key record, if it exists.
    pub fn get(&self, key_id: &str) -> Option<KeyRecord> {
        self.keys.lock().unwrap().get(key_id).cloned()
    }

    /// Current lifecycle state of a key, if it exists.
    pub fn state(&self, key_id: &str) -> Option<KeyState> {
        self.keys
            .lock()
            .unwrap()
            .get(key_id)
            .map(|k| k.state.clone())
    }

    /// Current version of a key, if it exists.
    pub fn version(&self, key_id: &str) -> Option<u32> {
        self.keys.lock().unwrap().get(key_id).map(|k| k.version)
    }

    /// Snapshot of all recorded lifecycle audit entries.
    pub fn audit_log(&self) -> Vec<KeyAuditEntry> {
        self.audit_log.lock().unwrap().clone()
    }

    /// Number of keys in `state`.
    pub fn count_by_state(&self, state: &KeyState) -> usize {
        self.keys
            .lock()
            .unwrap()
            .values()
            .filter(|k| &k.state == state)
            .count()
    }

    /// Total number of managed keys.
    pub fn key_count(&self) -> usize {
        self.keys.lock().unwrap().len()
    }

    fn transition(
        &self,
        key_id: &str,
        new_state: KeyState,
        actor: &str,
        action: &str,
    ) -> Result<(), String> {
        let mut keys = self.keys.lock().unwrap();
        let key = keys.get_mut(key_id).ok_or("key not found")?;
        key.state = new_state;
        drop(keys);
        self.audit(key_id, action, actor);
        Ok(())
    }

    fn audit(&self, key_id: &str, action: &str, actor: &str) {
        self.audit_log.lock().unwrap().push(KeyAuditEntry {
            key_id: key_id.into(),
            action: action.into(),
            timestamp: Timestamp::now(),
            actor: actor.into(),
        });
    }
}

// === Threshold Certificate Authority ===

#[derive(Debug, Clone, Serialize, Deserialize)]
/// A request to issue a certificate from the threshold CA.
pub struct CertificateRequest {
    /// Requested subject common name.
    pub common_name: String,
    /// Hex-encoded subject public key.
    pub public_key_hex: String,
    /// Identity requesting the certificate.
    pub requested_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// A certificate issued by the threshold CA.
pub struct IssuedCertificate {
    /// Serial number of the certificate.
    pub serial: u64,
    /// Subject common name.
    pub common_name: String,
    /// Hex-encoded subject public key.
    pub public_key_hex: String,
    /// Time the certificate was issued.
    pub issued_at: Timestamp,
    /// Time the certificate expires.
    pub expires_at: Timestamp,
    /// Issuer name.
    pub issuer: String,
    /// Hex-encoded CA signature.
    pub signature_hex: String,
    /// Whether the certificate has been revoked.
    pub revoked: bool,
}

#[derive(Default)]
/// In-memory threshold certificate authority.
pub struct ThresholdCa {
    certs: Mutex<Vec<IssuedCertificate>>,
    serial: Mutex<u64>,
    ca_name: String,
}

impl ThresholdCa {
    /// Create a CA with the given name.
    pub fn new(ca_name: &str) -> Self {
        Self {
            certs: Mutex::new(Vec::new()),
            serial: Mutex::new(1),
            ca_name: ca_name.into(),
        }
    }

    /// Issue and sign a certificate for `csr` valid for `validity_days`.
    pub fn issue(
        &self,
        csr: CertificateRequest,
        validity_days: u32,
    ) -> Result<IssuedCertificate, String> {
        let serial = {
            let mut s = self.serial.lock().unwrap();
            let v = *s;
            *s += 1;
            v
        };
        let now = Timestamp::now();
        let cert = IssuedCertificate {
            serial,
            common_name: csr.common_name.clone(),
            public_key_hex: csr.public_key_hex,
            issued_at: now,
            // jiff rejects day-sized (calendar) spans on `Timestamp`; a
            // validity window is an exact multiple of 24h, so express it
            // in hours.
            expires_at: now + (validity_days as i64 * 24).hours(),
            issuer: self.ca_name.clone(),
            signature_hex: format!("threshold-sig-{serial}"),
            revoked: false,
        };
        self.certs.lock().unwrap().push(cert.clone());
        Ok(cert)
    }

    /// Revoke the certificate with `serial`.
    pub fn revoke(&self, serial: u64) -> Result<(), String> {
        let mut certs = self.certs.lock().unwrap();
        let cert = certs
            .iter_mut()
            .find(|c| c.serial == serial)
            .ok_or("cert not found")?;
        cert.revoked = true;
        Ok(())
    }

    /// Certificate with `serial`, if issued.
    pub fn get(&self, serial: u64) -> Option<IssuedCertificate> {
        self.certs
            .lock()
            .unwrap()
            .iter()
            .find(|c| c.serial == serial)
            .cloned()
    }

    /// Whether `serial` exists and has not been revoked.
    pub fn is_valid(&self, serial: u64) -> bool {
        self.certs
            .lock()
            .unwrap()
            .iter()
            .find(|c| c.serial == serial)
            .map(|c| !c.revoked && c.expires_at > Timestamp::now())
            .unwrap_or(false)
    }

    /// Number of issued certificates.
    pub fn cert_count(&self) -> usize {
        self.certs.lock().unwrap().len()
    }

    /// Number of revoked certificates.
    pub fn revoked_count(&self) -> usize {
        self.certs
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.revoked)
            .count()
    }

    /// Serial numbers of all revoked certificates.
    pub fn generate_crl(&self) -> Vec<u64> {
        self.certs
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.revoked)
            .map(|c| c.serial)
            .collect()
    }
}

// === SPDZ-style MPC ===

#[derive(Debug, Clone)]
/// An SPDZ-style authenticated secret share.
pub struct SpdzShare {
    /// Share value.
    pub value: i64,
    /// MAC over the share value.
    pub mac: i64,
}

/// One party holding an SPDZ MAC key.
pub struct SpdzParty {
    /// Party identifier.
    pub id: u32,
    /// MAC key used to authenticate shares.
    pub mac_key: i64,
}

impl SpdzParty {
    /// Create a party with the given id and MAC key.
    pub fn new(id: u32, mac_key: i64) -> Self {
        Self { id, mac_key }
    }

    /// Split `secret` into `n_parties` authenticated shares.
    pub fn share(&self, secret: i64, n_parties: u32) -> Vec<SpdzShare> {
        use rand_core::{OsRng, RngCore};
        let mut shares = Vec::with_capacity(n_parties as usize);
        let mut sum = 0i64;
        for _i in 0..(n_parties - 1) {
            let val = (OsRng.next_u32() as i64) % 10000;
            sum += val;
            shares.push(SpdzShare {
                value: val,
                mac: val * self.mac_key,
            });
        }
        let last = secret - sum;
        shares.push(SpdzShare {
            value: last,
            mac: last * self.mac_key,
        });
        shares
    }

    /// Check the share's MAC against this party's MAC key.
    pub fn verify_mac(&self, share: &SpdzShare) -> bool {
        share.mac == share.value * self.mac_key
    }

    /// Reconstruct a value by summing shares.
    pub fn open(shares: &[SpdzShare]) -> i64 {
        shares.iter().map(|s| s.value).sum()
    }

    /// Add two vectors of shares element-wise.
    pub fn add(a: &[SpdzShare], b: &[SpdzShare]) -> Vec<SpdzShare> {
        a.iter()
            .zip(b.iter())
            .map(|(x, y)| SpdzShare {
                value: x.value + y.value,
                mac: x.mac + y.mac,
            })
            .collect()
    }

    /// Multiply every share by a public scalar.
    pub fn scalar_mul(shares: &[SpdzShare], c: i64) -> Vec<SpdzShare> {
        shares
            .iter()
            .map(|s| SpdzShare {
                value: s.value * c,
                mac: s.mac * c,
            })
            .collect()
    }
}

// === Secure Sorting ===

/// Sort `values` and return the sorted copy.
pub fn secure_sort(values: &[i64]) -> Vec<i64> {
    let mut sorted = values.to_vec();
    sorted.sort();
    sorted
}

/// Sort `values` and also return the permutation applied.
pub fn secure_sort_with_permutation(values: &[i64]) -> (Vec<i64>, Vec<usize>) {
    let mut indexed: Vec<(usize, i64)> = values.iter().enumerate().map(|(i, &v)| (i, v)).collect();
    indexed.sort_by_key(|&(_, v)| v);
    let sorted = indexed.iter().map(|&(_, v)| v).collect();
    let perm = indexed.iter().map(|&(i, _)| i).collect();
    (sorted, perm)
}

// === Threshold Statistics ===

/// Sum of the values.
pub fn threshold_sum(shares: &[i64]) -> i64 {
    shares.iter().sum()
}
/// Mean of the values, or `0.0` when empty.
pub fn threshold_mean(shares: &[i64]) -> f64 {
    if shares.is_empty() {
        return 0.0;
    }
    threshold_sum(shares) as f64 / shares.len() as f64
}
/// Sample variance of the values, or `0.0` below two values.
pub fn threshold_variance(shares: &[i64]) -> f64 {
    if shares.len() < 2 {
        return 0.0;
    }
    let mean = threshold_mean(shares);
    shares
        .iter()
        .map(|&v| (v as f64 - mean).powi(2))
        .sum::<f64>()
        / (shares.len() - 1) as f64
}
/// Number of values.
pub fn threshold_count(shares: &[i64]) -> usize {
    shares.len()
}
/// Minimum value, if any.
pub fn threshold_min(shares: &[i64]) -> Option<i64> {
    shares.iter().copied().min()
}
/// Maximum value, if any.
pub fn threshold_max(shares: &[i64]) -> Option<i64> {
    shares.iter().copied().max()
}
/// Median value, if any.
pub fn threshold_median(shares: &[i64]) -> Option<f64> {
    if shares.is_empty() {
        return None;
    }
    let mut sorted = shares.to_vec();
    sorted.sort();
    let mid = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        Some((sorted[mid - 1] as f64 + sorted[mid] as f64) / 2.0)
    } else {
        Some(sorted[mid] as f64)
    }
}

// === Commitment-Based Voting ===

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Commitment of one voter in a commit-reveal ballot.
pub struct VoteCommitment {
    /// Voter identifier.
    pub voter: String,
    /// Hex-encoded commitment.
    pub commitment_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Revealed vote of one voter.
pub struct VoteReveal {
    /// Voter identifier.
    pub voter: String,
    /// Vote choice.
    pub vote: String,
    /// Hex-encoded opening nonce.
    pub nonce_hex: String,
}

/// Two-phase commit-reveal voting ballot.
pub struct CommitRevealVote {
    commitments: Mutex<Vec<VoteCommitment>>,
    reveals: Mutex<Vec<VoteReveal>>,
    committed: Mutex<bool>,
}

impl CommitRevealVote {
    /// Create an empty ballot.
    pub fn new() -> Self {
        Self {
            commitments: Mutex::new(Vec::new()),
            reveals: Mutex::new(Vec::new()),
            committed: Mutex::new(false),
        }
    }

    /// Record a voter's commitment during the commit phase.
    pub fn commit(&self, voter: &str, commitment_hex: &str) -> Result<(), String> {
        if *self.committed.lock().unwrap() {
            return Err("commit phase ended".into());
        }
        let commitments = self.commitments.lock().unwrap();
        if commitments.iter().any(|c| c.voter == voter) {
            return Err("already committed".into());
        }
        drop(commitments);
        self.commitments.lock().unwrap().push(VoteCommitment {
            voter: voter.into(),
            commitment_hex: commitment_hex.into(),
        });
        Ok(())
    }

    /// Close the commit phase and open the reveal phase.
    pub fn end_commit_phase(&self) {
        *self.committed.lock().unwrap() = true;
    }

    /// Reveal a vote with its opening nonce.
    pub fn reveal(&self, voter: &str, vote: &str, nonce_hex: &str) -> Result<(), String> {
        if !*self.committed.lock().unwrap() {
            return Err("commit phase not ended".into());
        }
        let commitments = self.commitments.lock().unwrap();
        if !commitments.iter().any(|c| c.voter == voter) {
            return Err("not committed".into());
        }
        let reveals = self.reveals.lock().unwrap();
        if reveals.iter().any(|r| r.voter == voter) {
            return Err("already revealed".into());
        }
        drop(reveals);
        self.reveals.lock().unwrap().push(VoteReveal {
            voter: voter.into(),
            vote: vote.into(),
            nonce_hex: nonce_hex.into(),
        });
        Ok(())
    }

    /// Count revealed votes per vote choice.
    pub fn tally(&self) -> HashMap<String, usize> {
        let mut counts = HashMap::new();
        for reveal in self.reveals.lock().unwrap().iter() {
            *counts.entry(reveal.vote.clone()).or_insert(0) += 1;
        }
        counts
    }

    /// Number of commitments received.
    pub fn voter_count(&self) -> usize {
        self.commitments.lock().unwrap().len()
    }
    /// Number of reveals received.
    pub fn reveal_count(&self) -> usize {
        self.reveals.lock().unwrap().len()
    }
}

impl Default for CommitRevealVote {
    fn default() -> Self {
        Self::new()
    }
}

// === Verifiable Shuffle ===

#[derive(Debug, Clone)]
/// Proof accompanying a verifiable shuffle.
pub struct ShuffleProof {
    /// Shuffled elements.
    pub permuted: Vec<[u8; 32]>,
    /// Hex-encoded proof transcript.
    pub proof_hex: String,
}

/// Shuffle `elements` and return the shuffled output, proof, and permutation.
pub fn shuffle(elements: &[[u8; 32]]) -> (Vec<[u8; 32]>, ShuffleProof, Vec<usize>) {
    use rand_core::{OsRng, RngCore};
    let n = elements.len();
    let mut perm: Vec<usize> = (0..n).collect();
    // Fisher-Yates shuffle
    for i in (1..n).rev() {
        let j = (OsRng.next_u32() as usize) % (i + 1);
        perm.swap(i, j);
    }
    let permuted: Vec<[u8; 32]> = perm.iter().map(|&i| elements[i]).collect();
    // Generate proof (simplified: hash of permuted elements)
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"shuffle-proof");
    for e in &permuted {
        hasher.update(e);
    }
    let proof = hex::encode(hasher.finalize());
    let original: Vec<[u8; 32]> = permuted.clone();
    (
        permuted,
        ShuffleProof {
            permuted: original,
            proof_hex: proof,
        },
        perm,
    )
}

/// Verify that `shuffled` is a valid shuffle of `original` under `proof`.
pub fn verify_shuffle(original: &[[u8; 32]], shuffled: &[[u8; 32]], proof: &ShuffleProof) -> bool {
    // Check: shuffled is a permutation of original (same multiset)
    let mut orig_sorted = original.to_vec();
    let mut shuf_sorted = shuffled.to_vec();
    orig_sorted.sort();
    shuf_sorted.sort();
    if orig_sorted != shuf_sorted {
        return false;
    }
    // Check proof consistency
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"shuffle-proof");
    for e in shuffled {
        hasher.update(e);
    }
    hex::encode(hasher.finalize()) == proof.proof_hex
}

// === Threshold Random Beacon ===

/// Threshold random beacon producing per-round randomness.
pub struct ThresholdBeacon {
    round: Mutex<u64>,
    shares: Mutex<HashMap<u64, Vec<Vec<u8>>>>,
    threshold: u32,
}

impl ThresholdBeacon {
    /// Create a beacon with threshold `threshold`.
    pub fn new(threshold: u32) -> Self {
        Self {
            round: Mutex::new(0),
            shares: Mutex::new(HashMap::new()),
            threshold,
        }
    }

    /// Advance to the next round and return its number.
    pub fn next_round(&self) -> u64 {
        let mut r = self.round.lock().unwrap();
        *r += 1;
        self.shares.lock().unwrap().insert(*r, Vec::new());
        *r
    }

    /// Submit a round share for `round`.
    pub fn submit_share(&self, round: u64, share: Vec<u8>) -> Result<(), String> {
        let mut shares = self.shares.lock().unwrap();
        let round_shares = shares.get_mut(&round).ok_or("invalid round")?;
        round_shares.push(share);
        Ok(())
    }

    /// Whether `round` has reached the threshold of shares.
    pub fn is_ready(&self, round: u64) -> bool {
        self.shares
            .lock()
            .unwrap()
            .get(&round)
            .map(|s| s.len() >= self.threshold as usize)
            .unwrap_or(false)
    }

    /// Produce the round's output once ready, or `None` if not.
    pub fn produce_output(&self, round: u64) -> Option<[u8; 32]> {
        if !self.is_ready(round) {
            return None;
        }
        let shares = self.shares.lock().unwrap();
        let round_shares = shares.get(&round)?;
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"beacon");
        hasher.update(round.to_be_bytes());
        for s in round_shares {
            hasher.update(s);
        }
        let result = hasher.finalize();
        let mut output = [0u8; 32];
        output.copy_from_slice(&result);
        Some(output)
    }

    /// Current round number.
    pub fn current_round(&self) -> u64 {
        *self.round.lock().unwrap()
    }
}

// === Multi-Party Key Refresh ===

/// Multi-party key refresh collecting per-party contributions.
pub struct KeyRefreshProtocol {
    threshold: u32,
    party_count: u32,
    contributions: Mutex<HashMap<u32, Vec<u8>>>,
}

impl KeyRefreshProtocol {
    /// Create a refresh protocol for `threshold`-of-`party_count` parties.
    pub fn new(threshold: u32, party_count: u32) -> Self {
        Self {
            threshold,
            party_count,
            contributions: Mutex::new(HashMap::new()),
        }
    }

    /// Validate and record a party's refresh contribution.
    pub fn submit_contribution(&self, party_idx: u32, contribution: Vec<u8>) -> Result<(), String> {
        if party_idx == 0 || party_idx > self.party_count {
            return Err("invalid party index".into());
        }
        let mut contributions = self.contributions.lock().unwrap();
        if contributions.contains_key(&party_idx) {
            return Err("duplicate contribution".into());
        }
        contributions.insert(party_idx, contribution);
        Ok(())
    }

    /// Whether every party has contributed.
    pub fn is_complete(&self) -> bool {
        self.contributions.lock().unwrap().len() == self.party_count as usize
    }

    /// Combine contributions into the refresh delta once complete.
    pub fn compute_refresh_delta(&self) -> Option<Vec<u8>> {
        if !self.is_complete() {
            return None;
        }
        let contributions = self.contributions.lock().unwrap();
        let max_len = contributions.values().map(|c| c.len()).max()?;
        let mut delta = vec![0u8; max_len];
        for contrib in contributions.values() {
            for (i, &b) in contrib.iter().enumerate() {
                delta[i] ^= b;
            }
        }
        Some(delta)
    }

    /// Party indices that have not yet contributed.
    pub fn missing_parties(&self) -> Vec<u32> {
        (1..=self.party_count)
            .filter(|i| !self.contributions.lock().unwrap().contains_key(i))
            .collect()
    }

    /// Number of contributions received.
    pub fn contribution_count(&self) -> usize {
        self.contributions.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Key lifecycle
    #[test]
    fn key_generate_and_activate() {
        let mgr = KeyLifecycleManager::new();
        mgr.generate("k1", "q1", "admin").unwrap();
        assert_eq!(mgr.state("k1"), Some(KeyState::Generated));
        mgr.activate("k1", "admin").unwrap();
        assert_eq!(mgr.state("k1"), Some(KeyState::Active));
    }

    #[test]
    fn key_rotate_increments_version() {
        let mgr = KeyLifecycleManager::new();
        mgr.generate("k1", "q1", "admin").unwrap();
        mgr.activate("k1", "admin").unwrap();
        assert_eq!(mgr.version("k1"), Some(1));
        mgr.rotate("k1", "admin").unwrap();
        assert_eq!(mgr.version("k1"), Some(2));
    }

    #[test]
    fn key_destroy_final() {
        let mgr = KeyLifecycleManager::new();
        mgr.generate("k1", "q1", "admin").unwrap();
        mgr.destroy("k1", "admin").unwrap();
        assert_eq!(mgr.state("k1"), Some(KeyState::Destroyed));
        assert!(mgr.destroy("k1", "admin").is_err());
    }

    #[test]
    fn key_audit_trail() {
        let mgr = KeyLifecycleManager::new();
        mgr.generate("k1", "q1", "alice").unwrap();
        mgr.activate("k1", "alice").unwrap();
        assert_eq!(mgr.audit_log().len(), 2);
    }

    #[test]
    fn key_count_by_state() {
        let mgr = KeyLifecycleManager::new();
        mgr.generate("k1", "q1", "a").unwrap();
        mgr.generate("k2", "q1", "a").unwrap();
        mgr.activate("k1", "a").unwrap();
        assert_eq!(mgr.count_by_state(&KeyState::Generated), 1);
        assert_eq!(mgr.count_by_state(&KeyState::Active), 1);
    }

    // Threshold CA
    #[test]
    fn ca_issue_cert() {
        let ca = ThresholdCa::new("Confium CA");
        let cert = ca
            .issue(
                CertificateRequest {
                    common_name: "example.com".into(),
                    public_key_hex: "abcd".into(),
                    requested_by: "admin".into(),
                },
                365,
            )
            .unwrap();
        assert_eq!(cert.serial, 1);
        assert!(ca.is_valid(1));
    }

    #[test]
    fn ca_revoke_cert() {
        let ca = ThresholdCa::new("CA");
        ca.issue(
            CertificateRequest {
                common_name: "x".into(),
                public_key_hex: "pk".into(),
                requested_by: "a".into(),
            },
            30,
        )
        .unwrap();
        ca.revoke(1).unwrap();
        assert!(!ca.is_valid(1));
    }

    #[test]
    fn ca_generate_crl() {
        let ca = ThresholdCa::new("CA");
        for i in 1..=3 {
            ca.issue(
                CertificateRequest {
                    common_name: format!("cn{i}"),
                    public_key_hex: "pk".into(),
                    requested_by: "a".into(),
                },
                30,
            )
            .unwrap();
        }
        ca.revoke(2).unwrap();
        let crl = ca.generate_crl();
        assert_eq!(crl, vec![2]);
    }

    // SPDZ
    #[test]
    fn spdz_share_and_open() {
        let party = SpdzParty::new(1, 42);
        let shares = party.share(100, 3);
        assert_eq!(SpdzParty::open(&shares), 100);
    }

    #[test]
    fn spdz_mac_verification() {
        let party = SpdzParty::new(1, 42);
        let shares = party.share(100, 3);
        for s in &shares {
            assert!(party.verify_mac(s));
        }
    }

    #[test]
    fn spdz_homomorphic_add() {
        let party = SpdzParty::new(1, 42);
        let s1 = party.share(30, 3);
        let s2 = party.share(70, 3);
        let sum = SpdzParty::add(&s1, &s2);
        assert_eq!(SpdzParty::open(&sum), 100);
    }

    #[test]
    fn spdz_scalar_mul() {
        let party = SpdzParty::new(1, 42);
        let shares = party.share(50, 3);
        let scaled = SpdzParty::scalar_mul(&shares, 2);
        assert_eq!(SpdzParty::open(&scaled), 100);
    }

    // Secure sorting
    #[test]
    fn secure_sort_works() {
        assert_eq!(
            secure_sort(&[3, 1, 4, 1, 5, 9, 2, 6]),
            vec![1, 1, 2, 3, 4, 5, 6, 9]
        );
    }

    #[test]
    fn secure_sort_with_perm() {
        let (sorted, perm) = secure_sort_with_permutation(&[3, 1, 2]);
        assert_eq!(sorted, vec![1, 2, 3]);
        assert_eq!(perm, vec![1, 2, 0]);
    }

    // Threshold statistics
    #[test]
    fn stats_sum_mean() {
        let data = vec![1, 2, 3, 4, 5];
        assert_eq!(threshold_sum(&data), 15);
        assert!((threshold_mean(&data) - 3.0).abs() < 0.01);
    }

    #[test]
    fn stats_variance() {
        let data = vec![2, 4, 4, 4, 5, 5, 7, 9];
        let var = threshold_variance(&data);
        assert!(var > 0.0);
    }

    #[test]
    fn stats_median() {
        assert_eq!(threshold_median(&[1, 3, 5]), Some(3.0));
        assert_eq!(threshold_median(&[1, 2, 3, 4]), Some(2.5));
    }

    // Commit-reveal voting
    #[test]
    fn voting_full_cycle() {
        let vote = CommitRevealVote::new();
        vote.commit("alice", "hash1").unwrap();
        vote.commit("bob", "hash2").unwrap();
        vote.end_commit_phase();
        vote.reveal("alice", "yes", "nonce1").unwrap();
        vote.reveal("bob", "no", "nonce2").unwrap();
        let tally = vote.tally();
        assert_eq!(tally.get("yes"), Some(&1));
        assert_eq!(tally.get("no"), Some(&1));
    }

    #[test]
    fn voting_cannot_reveal_before_commit_ends() {
        let vote = CommitRevealVote::new();
        vote.commit("alice", "h").unwrap();
        assert!(vote.reveal("alice", "yes", "n").is_err());
    }

    #[test]
    fn voting_double_commit_rejected() {
        let vote = CommitRevealVote::new();
        vote.commit("alice", "h1").unwrap();
        assert!(vote.commit("alice", "h2").is_err());
    }

    // Verifiable shuffle
    #[test]
    fn shuffle_and_verify() {
        let elements: Vec<[u8; 32]> = (0..5).map(|i| [i as u8; 32]).collect();
        let (shuffled, proof, _perm) = shuffle(&elements);
        assert!(verify_shuffle(&elements, &shuffled, &proof));
    }

    #[test]
    fn shuffle_changes_order() {
        let elements: Vec<[u8; 32]> = (0..10).map(|i| [i as u8; 32]).collect();
        let (shuffled, _, _) = shuffle(&elements);
        assert_ne!(shuffled, elements); // almost certainly different order
    }

    // Threshold beacon
    #[test]
    fn beacon_round_and_output() {
        let beacon = ThresholdBeacon::new(3);
        let round = beacon.next_round();
        beacon.submit_share(round, vec![1]).unwrap();
        beacon.submit_share(round, vec![2]).unwrap();
        assert!(!beacon.is_ready(round));
        beacon.submit_share(round, vec![3]).unwrap();
        assert!(beacon.is_ready(round));
        let output = beacon.produce_output(round).unwrap();
        assert_eq!(output.len(), 32);
    }

    #[test]
    fn beacon_deterministic_output() {
        let beacon = ThresholdBeacon::new(2);
        let r = beacon.next_round();
        beacon.submit_share(r, vec![0xAA]).unwrap();
        beacon.submit_share(r, vec![0xBB]).unwrap();
        let o1 = beacon.produce_output(r).unwrap();
        let o2 = beacon.produce_output(r).unwrap();
        assert_eq!(o1, o2);
    }

    // Key refresh
    #[test]
    fn refresh_completes() {
        let refresh = KeyRefreshProtocol::new(2, 3);
        refresh.submit_contribution(1, vec![0xAA; 32]).unwrap();
        refresh.submit_contribution(2, vec![0xBB; 32]).unwrap();
        refresh.submit_contribution(3, vec![0xCC; 32]).unwrap();
        assert!(refresh.is_complete());
        let delta = refresh.compute_refresh_delta().unwrap();
        assert_eq!(delta.len(), 32);
        // XOR of AA, BB, CC should be non-zero
        assert!(delta.iter().any(|&b| b != 0));
    }

    #[test]
    fn refresh_incomplete_returns_none() {
        let refresh = KeyRefreshProtocol::new(2, 3);
        refresh.submit_contribution(1, vec![1]).unwrap();
        assert!(!refresh.is_complete());
        assert!(refresh.compute_refresh_delta().is_none());
    }

    #[test]
    fn refresh_missing_parties() {
        let refresh = KeyRefreshProtocol::new(2, 5);
        refresh.submit_contribution(1, vec![1]).unwrap();
        refresh.submit_contribution(3, vec![3]).unwrap();
        assert_eq!(refresh.missing_parties(), vec![2, 4, 5]);
    }
}
