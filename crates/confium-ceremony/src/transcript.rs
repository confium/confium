//! The transcript record and its hash chain.
//!
//! The chain head (`Transcript::digest`) is SHA-256 over a
//! domain-separated canonical serialization of every other field, so
//! any edit to the recorded content — roster, threshold, scheme name,
//! share digests, public key, timestamps — breaks verification.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Hash-chain domain separator for transcripts.
const TRANSCRIPT_DOMAIN: &[u8] = b"confium-ceremony/transcript/v1";

/// Transcript format version.
pub const TRANSCRIPT_VERSION: u32 = 1;

/// One party's share delivery as recorded by the dealer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareDelivery {
    /// Party id from the ceremony roster (`p0`, `p1`, …).
    pub party: String,
    /// The party's 1-based Shamir x-coordinate.
    pub party_index: u32,
    /// SHA-256 hex digest of the exact share blob delivered to the
    /// party. The blob itself is never recorded.
    pub share_digest: String,
    /// Per-party public commitment published by the dealer protocol,
    /// hex-encoded; `None` when the scheme's in-process driver does not
    /// surface one (CMP20 broadcasts Feldman commitments inside the
    /// protocol round rather than returning them). Populated for
    /// ML-DSA (SHAKE256 share commitment).
    pub commitment: Option<String>,
}

/// Auditable record of one dealer ceremony.
///
/// The transcript contains no secret material. `digest` is the hash
/// chain head over every other field; [`Ceremony::verify`](crate::Ceremony::verify)
/// re-derives it (see [`Ceremony`](crate::Ceremony)).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transcript {
    /// Transcript format version.
    pub version: u32,
    /// Random ceremony identifier (hex of 16 OS-random bytes).
    pub ceremony_id: String,
    /// Canonical dealer scheme name, e.g.
    /// `"CMP20-ECDSA-P256-Dealer"`.
    pub scheme: String,
    /// Sharing threshold `T` of the T-of-N ceremony.
    pub threshold: u32,
    /// Party roster in ceremony order (`p0` … `p{n-1}`).
    pub parties: Vec<String>,
    /// Joint public key / public parameters that must stay unchanged
    /// by the ceremony, hex-encoded. The byte encoding is
    /// scheme-defined:
    ///
    /// - CMP20: SEC1 compressed point (33 bytes P-256, 49 bytes P-384)
    /// - Shoup RSA: big-endian modulus `n` || big-endian exponent `e`
    /// - ML-DSA: the standard encoded public key (`rho` || t1
    ///   encoding), identical to the original key's
    pub public_key: String,
    /// Transcript-level public commitment material published by the
    /// dealer protocol, hex-encoded; `None` when the scheme exposes
    /// none through its in-process driver.
    ///
    /// - Shoup RSA: the Feldman commitment list, each entry encoded
    ///   `u16 len || big-endian bytes`
    /// - ML-DSA: the dealer's SHAKE256 digest over the commitment list
    pub commitments: Option<String>,
    /// Per-party share deliveries, in roster order.
    pub share_deliveries: Vec<ShareDelivery>,
    /// When the ceremony ran.
    pub created_at: Timestamp,
    /// Digest of the transcript this one was rotated from. `None` for
    /// a first split.
    pub rotated_from: Option<String>,
    /// Hash-chain head over every field above.
    pub digest: String,
}

/// The transcript content the hash chain covers: every field except
/// `digest` itself, in declaration order.
#[derive(Serialize)]
struct TranscriptBody<'a> {
    version: u32,
    ceremony_id: &'a str,
    scheme: &'a str,
    threshold: u32,
    parties: &'a [String],
    public_key: &'a str,
    commitments: &'a Option<String>,
    share_deliveries: &'a [ShareDelivery],
    created_at: &'a Timestamp,
    rotated_from: &'a Option<String>,
}

impl<'a> From<&'a Transcript> for TranscriptBody<'a> {
    fn from(transcript: &'a Transcript) -> Self {
        Self {
            version: transcript.version,
            ceremony_id: &transcript.ceremony_id,
            scheme: &transcript.scheme,
            threshold: transcript.threshold,
            parties: &transcript.parties,
            public_key: &transcript.public_key,
            commitments: &transcript.commitments,
            share_deliveries: &transcript.share_deliveries,
            created_at: &transcript.created_at,
            rotated_from: &transcript.rotated_from,
        }
    }
}

/// Re-derive the transcript's hash-chain head from its content.
pub(crate) fn transcript_digest(transcript: &Transcript) -> String {
    let body = TranscriptBody::from(transcript);
    // Plain-data serialization; cannot fail.
    let encoded = serde_json::to_vec(&body).expect("transcript body serializes");
    let mut input = Vec::with_capacity(TRANSCRIPT_DOMAIN.len() + encoded.len());
    input.extend_from_slice(TRANSCRIPT_DOMAIN);
    input.extend_from_slice(&encoded);
    hex::encode(Sha256::digest(input))
}

/// Whether `value` is a 64-character lowercase hex digest.
pub(crate) fn is_canonical_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
