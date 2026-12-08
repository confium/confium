//! FROST threshold signing over Ed448.
//!
//! Implements the FROST signing protocol (draft-irtf-cfrg-frost §4 + an
//! Ed448 ciphersuite) so that the produced signature `(R, s)` is a
//! standard RFC 8032 Ed448 signature — 114 bytes, `R` (57-byte encoded
//! point) followed by the scalar `s` (57-byte RFC 8032 encoding) —
//! verifiable by any conformant Ed448 verifier (see [`crate::verify`]).
//!
//! ## Protocol
//!
//! Three rounds, each producing the same final signature on every party:
//!
//! - **Round 1** — each party generates a nonce pair `(d_i, e_i)` and
//!   broadcasts its hiding / binding commitments `D_i = d_i·B`,
//!   `E_i = e_i·B`. No incoming messages.
//!
//! - **Round 2** — each party receives all commitments, computes the
//!   per-party binding factor `ρ_i`, the group commitment
//!   `R = Σ_i (D_i + ρ_i·E_i)`, and the RFC 8032 challenge
//!   `c = SHAKE256(dom4 ‖ R ‖ A ‖ M, 114) mod L`. Each party then emits
//!   its share response `z_i = d_i + ρ_i·e_i + λ_i·s_i·c` where `λ_i` is
//!   the Lagrange coefficient over the participating set and `s_i` is
//!   this party's long-term secret share.
//!
//! - **Round 3** — each party receives every other party's `z_i`,
//!   aggregates `z = Σ_i z_i`, and verifies `z·B == R + c·A` before
//!   emitting the signature `(R, z)`.
//!
//! Because every party observes the same commitment set and computes the
//! same `R`, `c`, and `λ_i` weights, the aggregated signature is
//! identical across all parties — exactly what the threshold property
//! demands.
//!
//! ## Deviations
//!
//! - **Three rounds, not two.** FROST is a "two-round" protocol in the
//!   sense that there are two communication rounds (commit, respond). The
//!   framework's round model treats aggregation as a separate local
//!   round, so we expose three rounds here. Parties that only need the
//!   signature from a coordinator could fold round 3 into the
//!   coordinator's logic; this implementation makes every party an
//!   aggregator so the test harness can assert cross-party agreement.
//!
//! - **Nonce generation is not deterministic.** The spec recommends
//!   deriving nonces deterministically from `(secret, nonce_seed, msg)`;
//!   this implementation samples fresh randomness for simplicity. A
//!   future revision should add the deterministic path so signing
//!   sessions are reproducible and side-channel-resistant under repeated
//!   inputs.
//!
//! - **Per-party share-response verification is partial.** The aggregate
//!   signature is always verified; identifying which peer was byzantine
//!   requires distributing per-party public shares during key
//!   generation, which is future work (same as the Ed25519 sibling).

use ed448_goldilocks::Scalar;
use ed448_goldilocks::curve::ExtendedPoint;

use crate::error::{
    CODE_AGG_VERIFY_FAILED, CODE_BELOW_THRESHOLD, CODE_INVALID_COMMITMENT, CODE_INVALID_SHARE_SIG,
    CODE_MALFORMED_MESSAGE, CODE_MALFORMED_SHARE, CODE_MISSING_COMMITMENT, CODE_ROSTER_CONFIG,
    CODE_ROUND_OVERFLOW, CODE_SESSION_NOT_COMPLETE, FrostError, Result,
};
use crate::group;
use crate::polynomial::lagrange_coefficient;
use crate::transcript;

/// Canonical scheme name advertised through the registry.
pub const SCHEME_NAME: &str = "FROST-ed448";

/// Wire tags for the two message types.
const MSG_ROUND1_COMMIT: u8 = 0x11;
const MSG_ROUND2_RESPONSE: u8 = 0x12;

// ---------------------------------------------------------------------------
// Scheme + registration
// ---------------------------------------------------------------------------

/// FROST-ed448 threshold signing scheme.
///
/// Stateless; per-session state lives in the internal `FrostSession`.
pub struct FrostEd448;

impl confium_tc::registry::TcScheme for FrostEd448 {
    fn name(&self) -> &'static str {
        SCHEME_NAME
    }

    fn kind(&self) -> confium_tc::registry::TcSchemeKind {
        confium_tc::registry::TcSchemeKind::Signature
    }

    fn create_session(
        &self,
        params: &confium_tc::SessionParams,
    ) -> confium_tc::error::Result<Box<dyn confium_tc::registry::SessionImpl>> {
        FrostSession::new(params)
            .map(|s| Box::new(s) as Box<dyn confium_tc::registry::SessionImpl>)
            .map_err(FrostError::framework)
    }
}

// Register at link time so `Session::create("FROST-ed448")` resolves.
confium_tc::register_tc_scheme!(FrostEd448);

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

/// One party's nonce pair, generated in round 1.
struct NoncePair {
    /// Hiding nonce `d`.
    d: Scalar,
    /// Binding nonce `e`.
    e: Scalar,
    /// Hiding commitment `D = d·B`.
    d_commit: [u8; group::ELEMENT_BYTES],
    /// Binding commitment `E = e·B`.
    e_commit: [u8; group::ELEMENT_BYTES],
}

impl NoncePair {
    fn generate() -> Self {
        let d = Scalar::random(&mut rand::rngs::OsRng);
        let e = Scalar::random(&mut rand::rngs::OsRng);
        let d_point = group::mul_base(&d);
        let e_point = group::mul_base(&e);
        NoncePair {
            d,
            e,
            d_commit: group::point_to_bytes(&d_point),
            e_commit: group::point_to_bytes(&e_point),
        }
    }
}

/// A received commitment `(party_index, D_i, E_i)`.
#[derive(Clone)]
struct Commitment {
    party_id: String,
    idx: u32,
    d: [u8; group::ELEMENT_BYTES],
    e: [u8; group::ELEMENT_BYTES],
}

/// A received share response `(party_index, z_i)`.
struct ShareResponse {
    party_id: String,
    idx: u32,
    z: Scalar,
}

struct FrostSession {
    party_id: String,
    party_index: u32,
    threshold: u32,
    /// This party's long-term secret share.
    secret_share: Scalar,
    /// The message to sign.
    message: Vec<u8>,
    /// Our nonce pair, generated in round 1. Cleared after round 2.
    nonce: Option<NoncePair>,
    /// Commitments we received in round 1 (including our own).
    commitments: Vec<Commitment>,
    /// The set of participating indices, populated from incoming
    /// round-1 commitments. Used to compute Lagrange weights.
    participants: Vec<u32>,
    /// Group commitment R and aggregate public key A, computed in round 2.
    r_point: Option<ExtendedPoint>,
    r_bytes: Option<[u8; group::ELEMENT_BYTES]>,
    pubkey_bytes: Option<[u8; group::ELEMENT_BYTES]>,
    /// Our share response, computed in round 2.
    our_response: Option<Scalar>,
    /// Final signature `(R || z)`, 114 bytes per RFC 8032.
    signature: Option<[u8; group::SIGNATURE_BYTES]>,
    round_done: u8,
}

impl FrostSession {
    fn new(params: &confium_tc::SessionParams) -> Result<Self> {
        let threshold = params.threshold;
        let roster: Vec<String> = params
            .parties
            .parties()
            .iter()
            .map(|p| p.id.clone())
            .collect();
        let n = roster.len();
        if threshold == 0 {
            return Err(FrostError::RosterConfig {
                reason: "threshold must be >= 1",
                code: CODE_ROSTER_CONFIG,
            });
        }
        if (threshold as usize) > n {
            return Err(FrostError::RosterConfig {
                reason: "threshold exceeds party count",
                code: CODE_ROSTER_CONFIG,
            });
        }
        let this_idx = params.this_party_idx;
        if this_idx >= n {
            return Err(FrostError::RosterConfig {
                reason: "this_party_idx out of range",
                code: CODE_ROSTER_CONFIG,
            });
        }
        let party_id = roster[this_idx].clone();

        // The local share must be present and well-formed for a signing
        // session.
        let share_payload = params
            .local_share
            .as_ref()
            .ok_or(FrostError::MalformedShare {
                reason: "signing session requires a local share",
                code: CODE_MALFORMED_SHARE,
            })?;
        // The share payload may be an indexed blob (dealer shares — the
        // x-coordinate travels with the share), a plain DKG output blob
        // `(pubkey || share)`, or a raw 57-byte scalar. Plain blobs and
        // raw scalars use the roster position + 1 as the x-coordinate.
        let (pubkey_bytes, share_bytes, share_index) =
            crate::dkg::parse_share_blob(share_payload.bytes())?;
        let secret_scalar = group::scalar_from_canonical(&share_bytes)?;
        // The party index used for the polynomial / binding factors is
        // the Shamir x-coordinate of our share.
        let party_index = share_index.unwrap_or((this_idx as u32) + 1);

        let message = params.message.clone().unwrap_or_default();

        Ok(FrostSession {
            party_id,
            party_index,
            threshold,
            secret_share: secret_scalar,
            message,
            nonce: None,
            commitments: Vec::new(),
            participants: Vec::new(),
            r_point: None,
            r_bytes: None,
            pubkey_bytes,
            our_response: None,
            signature: None,
            round_done: 0,
        })
    }

    /// Round 1 — generate the nonce pair and broadcast the commitment.
    fn round1(&mut self) -> confium_tc::error::Result<confium_tc::registry::RoundResult> {
        let nonce = NoncePair::generate();
        let payload = encode_round1_commit(self.party_index, &nonce.d_commit, &nonce.e_commit);
        self.nonce = Some(nonce);
        let msg = confium_tc::Message::broadcast(&self.party_id, 1, payload);
        Ok(confium_tc::registry::RoundResult::new(vec![msg], false))
    }

    /// Round 2 — receive commitments, compute the binding factors, the
    /// group commitment, the challenge, and our share response.
    fn round2(
        &mut self,
        incoming: &[confium_tc::Message],
    ) -> confium_tc::error::Result<confium_tc::registry::RoundResult> {
        // Parse incoming round-1 commitments.
        let mut commits: Vec<Commitment> = Vec::new();
        for m in incoming {
            if m.round != 1 || m.payload.is_empty() {
                continue;
            }
            if m.payload[0] != MSG_ROUND1_COMMIT {
                continue;
            }
            let (idx, d, e) = match decode_round1_commit(&m.payload) {
                Ok(v) => v,
                Err(e) => return Err(e.framework()),
            };
            // Validate the encoded points.
            if group::point_from_slice(&d, &m.from_party_id).is_err() {
                return Err(FrostError::InvalidCommitment {
                    party: m.from_party_id.clone(),
                    reason: "D commitment is not a valid curve point",
                    code: CODE_INVALID_COMMITMENT,
                }
                .framework());
            }
            if group::point_from_slice(&e, &m.from_party_id).is_err() {
                return Err(FrostError::InvalidCommitment {
                    party: m.from_party_id.clone(),
                    reason: "E commitment is not a valid curve point",
                    code: CODE_INVALID_COMMITMENT,
                }
                .framework());
            }
            commits.push(Commitment {
                party_id: m.from_party_id.clone(),
                idx,
                d,
                e,
            });
        }

        // Include our own commitment so every party's commitment set is
        // self-contained.
        let nonce = self.nonce.as_ref().ok_or_else(|| {
            FrostError::RoundOverflow {
                round: self.round_done,
                code: CODE_ROUND_OVERFLOW,
            }
            .framework()
        })?;
        commits.push(Commitment {
            party_id: self.party_id.clone(),
            idx: self.party_index,
            d: nonce.d_commit,
            e: nonce.e_commit,
        });

        // Sort by party index so the rho input and all canonical
        // derivations are identical across parties.
        commits.sort_by_key(|c| c.idx);
        self.commitments = commits.clone();
        self.participants = commits.iter().map(|c| c.idx).collect();

        // Threshold check: enough commitments present.
        if (self.participants.len() as u32) < self.threshold {
            return Err(FrostError::BelowThreshold {
                have: self.participants.len() as u32,
                need: self.threshold,
                code: CODE_BELOW_THRESHOLD,
            }
            .framework());
        }

        // Compute rho input + per-party binding factors.
        let rho_input_bytes: Vec<(u32, [u8; group::ELEMENT_BYTES], [u8; group::ELEMENT_BYTES])> =
            commits.iter().map(|c| (c.idx, c.d, c.e)).collect();
        let rho_input = transcript::rho_input(&self.message, &rho_input_bytes);

        // Compute the group commitment R = Σ_i (D_i + ρ_i · E_i).
        let mut r_point = ExtendedPoint::identity();
        for c in &commits {
            let rho_i = transcript::h1_binding_factor(&rho_input_with_party(&rho_input, c.idx));
            let d = group::point_from_bytes(&c.d).expect("validated above");
            let e = group::point_from_bytes(&c.e).expect("validated above");
            r_point += d + e * rho_i;
        }
        let r_bytes = group::point_to_bytes(&r_point);

        // Aggregate public key A. In a full deployment this is
        // distributed out-of-band; in our test harness the DKG / dealer
        // produced it alongside the share. The framework's SessionParams
        // doesn't have a dedicated pubkey slot, so we accept it via the
        // share blob shape: if `local_share` is a DKG output blob, we
        // parsed the pubkey out of it in `new()`.
        let pubkey_bytes = self
            .derive_pubkey_from_share()
            .map_err(FrostError::framework)?;

        // Challenge c = SHAKE256(dom4 || R || A || M, 114) mod L — the
        // bare RFC 8032 challenge.
        let challenge = transcript::rfc8032_challenge(&r_bytes, &pubkey_bytes, &self.message);

        // Our share response:
        //   z_i = d_i + ρ_i·e_i + λ_i · s_i · c
        let lambda_i = lagrange_coefficient(self.party_index, &self.participants);
        let rho_i =
            transcript::h1_binding_factor(&rho_input_with_party(&rho_input, self.party_index));
        let z_i = (nonce.d + nonce.e * rho_i) + (self.secret_share * lambda_i * challenge);

        self.r_point = Some(r_point);
        self.r_bytes = Some(r_bytes);
        self.pubkey_bytes = Some(pubkey_bytes);
        self.our_response = Some(z_i);

        // Broadcast our response.
        let payload = encode_round2_response(self.party_index, &z_i);
        let msg = confium_tc::Message::broadcast(&self.party_id, 2, payload);
        Ok(confium_tc::registry::RoundResult::new(vec![msg], false))
    }

    /// Round 3 — collect responses, aggregate, verify, and emit the final
    /// signature.
    fn round3(
        &mut self,
        incoming: &[confium_tc::Message],
    ) -> confium_tc::error::Result<confium_tc::registry::RoundResult> {
        // Parse round-2 responses.
        let mut responses: Vec<ShareResponse> = Vec::new();
        for m in incoming {
            if m.round != 2 || m.payload.is_empty() {
                continue;
            }
            if m.payload[0] != MSG_ROUND2_RESPONSE {
                continue;
            }
            let (idx, z) = match decode_round2_response(&m.payload) {
                Ok(v) => v,
                Err(e) => return Err(e.framework()),
            };
            responses.push(ShareResponse {
                party_id: m.from_party_id.clone(),
                idx,
                z,
            });
        }
        // Include our own response.
        let our_z = self.our_response.ok_or_else(|| {
            FrostError::RoundOverflow {
                round: self.round_done,
                code: CODE_ROUND_OVERFLOW,
            }
            .framework()
        })?;
        responses.push(ShareResponse {
            party_id: self.party_id.clone(),
            idx: self.party_index,
            z: our_z,
        });

        // We need a response from every participant in the commitment set
        // — otherwise R cannot be reconstructed correctly. Missing
        // responses are a protocol violation.
        let have: std::collections::HashSet<u32> = responses.iter().map(|r| r.idx).collect();
        let need: std::collections::HashSet<u32> = self.commitments.iter().map(|c| c.idx).collect();
        if !need.is_subset(&have) {
            let missing_idx = *need.difference(&have).next().expect("non-empty diff");
            let party = self
                .commitments
                .iter()
                .find(|c| c.idx == missing_idx)
                .map(|c| c.party_id.clone())
                .unwrap_or_else(|| format!("idx-{missing_idx}"));
            return Err(FrostError::MissingCommitment {
                party,
                code: CODE_MISSING_COMMITMENT,
            }
            .framework());
        }

        // Aggregate the response: z = Σ_i z_i.
        let mut z = Scalar::zero();
        for r in &responses {
            z = z + r.z;
        }

        // Verify: z · B == R + c · A. The aggregate check is the
        // byzantine proof: a tampered partial breaks it without
        // identifying the culprit (per-party attribution requires the
        // per-party public shares, which a future revision will
        // distribute during key generation).
        let zb = group::mul_base(&z);
        let r_point = self.r_point.expect("set in round 2");
        let pubkey_bytes = self.pubkey_bytes.expect("set in round 2");
        let a_point = group::point_from_bytes(&pubkey_bytes).ok_or_else(|| {
            FrostError::InvalidCommitment {
                party: "aggregate-public-key".to_string(),
                reason: "aggregate public key is not a valid curve point",
                code: CODE_INVALID_COMMITMENT,
            }
            .framework()
        })?;
        let challenge = transcript::rfc8032_challenge(
            &self.r_bytes.expect("set in round 2"),
            &pubkey_bytes,
            &self.message,
        );
        let expected = r_point + (a_point * challenge);
        if zb != expected {
            // The aggregate doesn't verify. Surface a zero response as an
            // identified byzantine party; otherwise report the aggregate
            // failure with every contributor suspect.
            for r in &responses {
                if r.z == Scalar::zero() {
                    return Err(FrostError::InvalidShareSignature {
                        party: r.party_id.clone(),
                        code: CODE_INVALID_SHARE_SIG,
                    }
                    .framework());
                }
            }
            return Err(FrostError::AggregateVerificationFailed {
                code: CODE_AGG_VERIFY_FAILED,
            }
            .framework());
        }

        // Pack the signature as (R || z) — 114 bytes, RFC 8032 layout.
        let mut sig = [0u8; group::SIGNATURE_BYTES];
        sig[..57].copy_from_slice(&self.r_bytes.expect("set in round 2"));
        sig[57..].copy_from_slice(&group::scalar_to_bytes(&z));
        self.signature = Some(sig);

        Ok(confium_tc::registry::RoundResult::done())
    }

    /// Recover the aggregate public key from the local share. If the
    /// share payload was a DKG output blob, the pubkey was parsed in
    /// session `new()` and is stored here. Otherwise the caller
    /// must supply the pubkey out of band — this implementation does not
    /// yet support that path, so a raw-scalar share yields an error in
    /// round 2.
    fn derive_pubkey_from_share(&self) -> Result<[u8; group::ELEMENT_BYTES]> {
        self.pubkey_bytes.ok_or(FrostError::MalformedShare {
            reason: "aggregate public key not supplied — pass a DKG output blob as the share",
            code: CODE_MALFORMED_SHARE,
        })
    }
}

impl confium_tc::registry::SessionImpl for FrostSession {
    fn round(
        &mut self,
        incoming: &[confium_tc::Message],
    ) -> confium_tc::error::Result<confium_tc::registry::RoundResult> {
        self.round_done = self.round_done.checked_add(1).ok_or_else(|| {
            FrostError::RoundOverflow {
                round: self.round_done,
                code: CODE_ROUND_OVERFLOW,
            }
            .framework()
        })?;
        match self.round_done {
            1 => self.round1(),
            2 => self.round2(incoming),
            3 => self.round3(incoming),
            other => Err(FrostError::RoundOverflow {
                round: other,
                code: CODE_ROUND_OVERFLOW,
            }
            .framework()),
        }
    }

    fn result(&self) -> confium_tc::error::Result<Vec<u8>> {
        self.signature.map(|s| s.to_vec()).ok_or_else(|| {
            FrostError::SessionNotComplete {
                code: CODE_SESSION_NOT_COMPLETE,
            }
            .framework()
        })
    }

    fn destroy(&mut self) {
        self.secret_share = Scalar::zero();
        self.nonce = None;
        self.our_response = None;
        self.signature = None;
    }
}

/// Append a party index to a rho input and re-hash — used to derive the
/// per-party binding factor `rho_i`. The rho input already canonically
/// lists every party's commitment; this adds the index being weighted.
fn rho_input_with_party(rho_input: &[u8], idx: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(rho_input.len() + 4);
    out.extend_from_slice(rho_input);
    out.extend_from_slice(&idx.to_be_bytes());
    out
}

// ---------------------------------------------------------------------------
// Wire formats
// ---------------------------------------------------------------------------

/// Round-1 commitment: `tag | idx:u32 BE | D[57] | E[57]`.
fn encode_round1_commit(
    idx: u32,
    d: &[u8; group::ELEMENT_BYTES],
    e: &[u8; group::ELEMENT_BYTES],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + 2 * group::ELEMENT_BYTES);
    out.push(MSG_ROUND1_COMMIT);
    out.extend_from_slice(&idx.to_be_bytes());
    out.extend_from_slice(d);
    out.extend_from_slice(e);
    out
}

fn decode_round1_commit(
    p: &[u8],
) -> Result<(u32, [u8; group::ELEMENT_BYTES], [u8; group::ELEMENT_BYTES])> {
    let need = 1 + 4 + 2 * group::ELEMENT_BYTES;
    if p.len() != need || p[0] != MSG_ROUND1_COMMIT {
        return Err(FrostError::MalformedMessage {
            reason: "bad round-1 commitment",
            code: CODE_MALFORMED_MESSAGE,
        });
    }
    let idx = u32::from_be_bytes([p[1], p[2], p[3], p[4]]);
    let mut d = [0u8; group::ELEMENT_BYTES];
    d.copy_from_slice(&p[5..5 + group::ELEMENT_BYTES]);
    let mut e = [0u8; group::ELEMENT_BYTES];
    e.copy_from_slice(&p[5 + group::ELEMENT_BYTES..5 + 2 * group::ELEMENT_BYTES]);
    Ok((idx, d, e))
}

/// Round-2 response: `tag | idx:u32 BE | z[57]`.
fn encode_round2_response(idx: u32, z: &Scalar) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + group::SCALAR_BYTES);
    out.push(MSG_ROUND2_RESPONSE);
    out.extend_from_slice(&idx.to_be_bytes());
    out.extend_from_slice(&group::scalar_to_bytes(z));
    out
}

fn decode_round2_response(p: &[u8]) -> Result<(u32, Scalar)> {
    let need = 1 + 4 + group::SCALAR_BYTES;
    if p.len() != need || p[0] != MSG_ROUND2_RESPONSE {
        return Err(FrostError::MalformedMessage {
            reason: "bad round-2 response",
            code: CODE_MALFORMED_MESSAGE,
        });
    }
    let idx = u32::from_be_bytes([p[1], p[2], p[3], p[4]]);
    let mut s = [0u8; group::SCALAR_BYTES];
    s.copy_from_slice(&p[5..5 + group::SCALAR_BYTES]);
    Ok((idx, group::scalar_from_canonical(&s)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round1_commit_round_trips() {
        let d = [1u8; 57];
        let e = [2u8; 57];
        let enc = encode_round1_commit(5, &d, &e);
        let (idx, d2, e2) = decode_round1_commit(&enc).expect("decode");
        assert_eq!(idx, 5);
        assert_eq!(d2, d);
        assert_eq!(e2, e);
    }

    #[test]
    fn round2_response_round_trips() {
        let z = Scalar::from(99u32);
        let enc = encode_round2_response(3, &z);
        let (idx, z2) = decode_round2_response(&enc).expect("decode");
        assert_eq!(idx, 3);
        assert_eq!(group::scalar_to_bytes(&z2), group::scalar_to_bytes(&z));
    }

    #[test]
    fn decode_rejects_bad_tag() {
        let mut bad = encode_round1_commit(1, &[0u8; 57], &[0u8; 57]);
        bad[0] = 0xFF;
        assert!(decode_round1_commit(&bad).is_err());
    }
}
