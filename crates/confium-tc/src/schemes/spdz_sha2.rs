//! Active-secure SPDZ `SHA-256` / `SHA-512` compression session —
//! `"SPDZ-SHA2-MPC"`.
//!
//! A registry-registered `SessionImpl` executing one full TinyOT/SPDZ
//! `GF(2^64)` authenticated SHA-256 or SHA-512 compression (FIPS 180-4
//! §6.2.2 / §6.4.2) across `n >= 2` parties over the framework round engine:
//!
//! - **Gate-batch rounds (online).** The shared
//!   `confium_tc_core::boolean_mpc::sha2` bit-sliced circuit
//!   ([`Sha2Workspace::sha256_compress`] / [`Sha2Workspace::sha512_compress`])
//!   evaluates its Kogge-Stone carry-lookahead, carry-save, `Ch` and `Maj`
//!   AND gates in dependency-level batches. Each batch is one framework
//!   round: every party masks its operand lanes with its triple share and
//!   broadcasts the opened value words `d_p = x_p ⊕ a_p`, `e_p = y_p ⊕ b_p`
//!   (16 bytes per gate: `400`-byte broadcast for a 25-gate batch is the
//!   Keccak analogue; here batches are 1 or 2 gates). Every party
//!   reconstructs the public `d`, `e`, records the opening plus its own MAC
//!   shares in a flat MAC-check transcript, and recombines its output share
//!   with [`AuthLaneBeaverShare::and_share`]. A SHA-256 compression is
//!   [`SHA256_TRIPLES`] (4,200) authenticated lane triples in
//!   [`SHA256_GATE_ROUNDS`] (2,288) gate-batch rounds; a SHA-512 compression
//!   is [`SHA512_TRIPLES`] (6,072) triples in [`SHA512_GATE_ROUNDS`] (3,272)
//!   gate-batch rounds.
//! - **Optional opened digest words.** `SessionParams.message` may carry one
//!   byte `k` (`0..=4` for SHA-256, `0..=8` for SHA-512): each party
//!   broadcasts its value share of the first `k` digest words (8 bytes each,
//!   little-endian, the same packing as
//!   [`confium_tc_core::boolean_mpc::sha2::sha256_hash`]'s byte-lane
//!   output), the opened words and own MAC shares join the batch MAC-check
//!   transcript, and one extra framework round is added. With `message:
//!   None` no digest word is opened and the session completes in
//!   [`Sha2Algorithm::session_rounds`] `(open_words = 0)` rounds.
//! - **Batch MAC check.** After the circuit each party derives the
//!   Fiat-Shamir coefficients of the whole opened transcript (the same
//!   derivation as [`confium_tc_core::boolean_mpc::spdz::SpdzContext::verify_mac_batch`])
//!   and broadcasts its check contribution `σ_p = M_p ⊕ α_p · V`. The
//!   verification round checks that the `n` points `(x_p, σ_p)` (`x_p = p + 1`)
//!   lie on one line through the origin ([`check_sigma_line`]); a corrupted
//!   MAC share is identified for `n >= 3` (`Σ_p = ŝ · x_p` fails for exactly
//!   one party), while a corrupted opened value or a two-party mismatch
//!   aborts without attribution.
//!
//! # Input blob (`local_share`, scheme `"SPDZ-SHA2-MPC"`)
//!
//! Per party, little-endian: one algorithm tag byte (`0` = SHA-256, `1` =
//! SHA-512), the 8 authenticated chaining-state lanes, the 16 authenticated
//! input-block lanes (`val: u64 ‖ macs: [u64; 64]`, 520 bytes each), the
//! instance's [`Sha2Algorithm::triples`] authenticated Beaver triples in
//! consumption order (`a ‖ b ‖ c`, three authenticated lanes each), and the
//! party's `alpha_p: u64` share. [`encode_party_blob`] assembles it; the
//! trusted dealer seam is
//! [`confium_tc_core::boolean_mpc::spdz::trusted_preprocessing`] plus
//! [`confium_tc_core::boolean_mpc::spdz::share_lanes_trusted`] /
//! [`confium_tc_core::boolean_mpc::spdz::share_owned_lane_trusted`].
//!
//! # Result
//!
//! The 8-lane authenticated output chaining-state share
//! ([`STATE_SHARE_BYTES`] bytes), followed by the `k` opened little-endian
//! digest words when opening was requested ([`decode_result`] splits them).
//!
//! # Errors
//!
//! Malformed input, missing/duplicate peer messages or wrong payload sizes
//! surface as [`crate::Error::SchemeInternalError`] with code
//! [`SCHEME_ERROR_BASE`]. A failed batch MAC check surfaces as
//! [`crate::Error::SchemeInternalError`] with code [`mac_abort_code`];
//! [`mac_check_failed_parties`] decodes the identified corrupt party
//! (`vec![]` when unattributable, `vec![p]` for party `p`).
//!
//! # Cost
//!
//! The input blob carries the whole compression's preprocessing: 4,200
//! authenticated triples ≈ 6.5 MB per party for SHA-256 (6,072 ≈ 9.5 MB for
//! SHA-512), and the online transcript is 2 × 4,200 opened words for the
//! batch MAC check. The `SPDZ-KECCAK-MPC` scheme ([`super::spdz_keccak`]) is
//! the Keccak-round analogue (600 triples per permutation).

use std::sync::mpsc::{Receiver, Sender};
use std::thread::JoinHandle;

use confium_tc_core::boolean_mpc::BooleanMpcError;
use confium_tc_core::boolean_mpc::sha2::{Sha2Backend, Sha2Workspace};
use confium_tc_core::boolean_mpc::spdz::{
    AuthLane, AuthLaneBeaverShare, check_sigma_line, mac_check_sigma,
};
use zeroize::Zeroize;

use crate::Result;
use crate::message::Message;
use crate::registry::{RoundResult, SessionImpl, TcScheme, TcSchemeKind};
use crate::session::SessionParams;

/// Canonical scheme name advertised through the registry.
pub const SCHEME_NAME: &str = "SPDZ-SHA2-MPC";

/// Number of 64-bit lanes in a SHA-2 chaining state.
pub const STATE_LANES: usize = 8;
/// Number of 64-bit lanes in a SHA-2 input block.
pub const BLOCK_LANES: usize = 16;

/// Authenticated lane Beaver triples consumed by one SHA-256 compression
/// (4,200 64-lane AND gates).
pub const SHA256_TRIPLES: usize = 4_200;
/// Authenticated lane Beaver triples consumed by one SHA-512 compression
/// (6,072 64-lane AND gates).
pub const SHA512_TRIPLES: usize = 6_072;

/// Gate-batch framework rounds of one SHA-256 compression (circuit
/// dependency levels, each one broadcast of the masked Beaver operands).
pub const SHA256_GATE_ROUNDS: usize = 2_288;
/// Gate-batch framework rounds of one SHA-512 compression.
pub const SHA512_GATE_ROUNDS: usize = 3_272;

/// Framework rounds of one SHA-256 compression session without opened digest
/// words: [`SHA256_GATE_ROUNDS`] gate batches, the batch MAC-check
/// contribution round and the verification round.
pub const SHA256_SESSION_ROUNDS: usize = SHA256_GATE_ROUNDS + 2;
/// Framework rounds of one SHA-512 compression session without opened digest
/// words.
pub const SHA512_SESSION_ROUNDS: usize = SHA512_GATE_ROUNDS + 2;

/// Scheme-error code for malformed inputs and protocol violations.
pub const SCHEME_ERROR_BASE: u32 = 0x5348_0000;

/// Scheme-error code base for batch MAC-check aborts. The low bits carry the
/// identified corrupt party index plus one; the bare base means the abort is
/// unattributable. Decode with [`mac_check_failed_parties`].
pub const MAC_ABORT_CODE_BASE: u32 = 0x5348_0010;

const TAG_BYTES: usize = 1;
const LANE_BYTES: usize = 8 + 64 * 8;
const TRIPLE_BYTES: usize = 3 * LANE_BYTES;
/// Byte length of the per-party 8-lane authenticated chaining-state share.
pub const STATE_SHARE_BYTES: usize = STATE_LANES * LANE_BYTES;
const BLOCK_SHARE_BYTES: usize = BLOCK_LANES * LANE_BYTES;
const SIGMA_BYTES: usize = 8;

/// Hash instance of one [`SpdzSha2Scheme`] compression session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Sha2Algorithm {
    /// SHA-256 (FIPS 180-4 §6.2.2): 32-bit words, 64 rounds.
    Sha256,
    /// SHA-512 (FIPS 180-4 §6.4.2): 64-bit words, 80 rounds.
    Sha512,
}

impl Sha2Algorithm {
    /// Wire tag carried in the first byte of the input blob.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Sha256 => 0,
            Self::Sha512 => 1,
        }
    }

    /// Resolve a wire tag to its hash instance.
    #[must_use]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Sha256),
            1 => Some(Self::Sha512),
            _ => None,
        }
    }

    /// Size in bytes of the digest words (4 for SHA-256, 8 for SHA-512):
    /// the number of big-endian bytes per chaining-state word.
    #[must_use]
    pub const fn word_bytes(self) -> usize {
        match self {
            Self::Sha256 => 4,
            Self::Sha512 => 8,
        }
    }

    /// Digest size in bytes (32 for SHA-256, 64 for SHA-512).
    #[must_use]
    pub const fn digest_bytes(self) -> usize {
        STATE_LANES * self.word_bytes()
    }

    /// Maximum number of 8-byte digest words that may be opened.
    #[must_use]
    pub const fn max_open_words(self) -> usize {
        self.digest_bytes() / 8
    }

    /// Authenticated lane triples consumed by one compression.
    #[must_use]
    pub const fn triples(self) -> usize {
        match self {
            Self::Sha256 => SHA256_TRIPLES,
            Self::Sha512 => SHA512_TRIPLES,
        }
    }

    /// Gate-batch framework rounds of one compression.
    #[must_use]
    pub const fn gate_rounds(self) -> usize {
        match self {
            Self::Sha256 => SHA256_GATE_ROUNDS,
            Self::Sha512 => SHA512_GATE_ROUNDS,
        }
    }

    /// Framework rounds of one compression session with `open_words` opened
    /// digest words (`0` = no opening): gate batches, the optional opening
    /// round, the batch MAC-check contribution round and the verification
    /// round.
    #[must_use]
    pub const fn session_rounds(self, open_words: usize) -> usize {
        self.gate_rounds() + 2 + if open_words == 0 { 0 } else { 1 }
    }

    /// Byte length of one party's input blob.
    const fn blob_bytes(self) -> usize {
        TAG_BYTES + STATE_SHARE_BYTES + BLOCK_SHARE_BYTES + self.triples() * TRIPLE_BYTES + 8
    }
}

fn scheme_err() -> crate::Error {
    crate::error::SchemeInternalSnafu {
        code: SCHEME_ERROR_BASE,
    }
    .build()
}

/// Scheme-error code for a MAC-check abort with the given identified corrupt
/// party (`None` for an unattributable abort).
#[must_use]
pub fn mac_abort_code(offender: Option<usize>) -> u32 {
    match offender {
        Some(party) => MAC_ABORT_CODE_BASE + 1 + u32::try_from(party).unwrap_or(u32::MAX - 1),
        None => MAC_ABORT_CODE_BASE,
    }
}

/// Decode the party list carried by a `SPDZ-SHA2-MPC` MAC-check abort:
/// `Some(vec![])` for an unattributable abort, `Some(vec![p])` when party
/// `p` is identified, `None` for any other error (including scheme-error
/// codes of other schemes).
#[must_use]
pub fn mac_check_failed_parties(err: &crate::Error) -> Option<Vec<usize>> {
    match err {
        crate::Error::SchemeInternalError { code, .. }
            if (MAC_ABORT_CODE_BASE..SCHEME_ERROR_BASE + 0x1_0000).contains(code) =>
        {
            let offset = code - MAC_ABORT_CODE_BASE;
            if offset == 0 {
                Some(Vec::new())
            } else {
                Some(vec![(offset - 1) as usize])
            }
        }
        _ => None,
    }
}

fn lane_to_bytes(lane: &AuthLane) -> [u8; LANE_BYTES] {
    let mut out = [0u8; LANE_BYTES];
    out[..8].copy_from_slice(&lane.val.to_le_bytes());
    for (i, mac) in lane.macs.iter().enumerate() {
        out[8 + i * 8..16 + i * 8].copy_from_slice(&mac.to_le_bytes());
    }
    out
}

fn lane_from_bytes(bytes: &[u8]) -> Result<AuthLane> {
    let bytes: &[u8; LANE_BYTES] = bytes.try_into().map_err(|_| scheme_err())?;
    let val = u64::from_le_bytes(bytes[..8].try_into().expect("8B"));
    let mut macs = [0u64; 64];
    for (i, mac) in macs.iter_mut().enumerate() {
        *mac = u64::from_le_bytes(bytes[8 + i * 8..16 + i * 8].try_into().expect("8B"));
    }
    Ok(AuthLane { val, macs })
}

/// Encode one party's 8-lane authenticated SHA-2 chaining-state share
/// ([`STATE_SHARE_BYTES`] bytes).
#[must_use]
pub fn encode_state_share(state: &[AuthLane; STATE_LANES]) -> Vec<u8> {
    let mut out = Vec::with_capacity(STATE_SHARE_BYTES);
    for lane in state {
        out.extend_from_slice(&lane_to_bytes(lane));
    }
    out
}

/// Decode an 8-lane authenticated SHA-2 chaining-state share (scheme result).
///
/// # Errors
///
/// Returns an error if `bytes` is not [`STATE_SHARE_BYTES`] long.
pub fn decode_state_share(bytes: &[u8]) -> Result<[AuthLane; STATE_LANES]> {
    if bytes.len() != STATE_SHARE_BYTES {
        return Err(scheme_err());
    }
    let mut out = [AuthLane::default(); STATE_LANES];
    for (idx, lane) in out.iter_mut().enumerate() {
        *lane = lane_from_bytes(&bytes[idx * LANE_BYTES..(idx + 1) * LANE_BYTES])?;
    }
    Ok(out)
}

/// Decode a scheme result: the 8-lane authenticated state share followed by
/// the opened digest words (`open_words` little-endian 64-bit words; empty
/// when no opening was requested).
///
/// # Errors
///
/// Returns an error if the state share is malformed or the trailing bytes
/// are not a whole number of 8-byte words.
pub fn decode_result(bytes: &[u8]) -> Result<([AuthLane; STATE_LANES], Vec<u64>)> {
    if bytes.len() < STATE_SHARE_BYTES || !(bytes.len() - STATE_SHARE_BYTES).is_multiple_of(8) {
        return Err(scheme_err());
    }
    let state = decode_state_share(&bytes[..STATE_SHARE_BYTES])?;
    let opened = bytes[STATE_SHARE_BYTES..]
        .as_chunks::<8>()
        .0
        .iter()
        .map(|chunk| u64::from_le_bytes(*chunk))
        .collect();
    Ok((state, opened))
}

/// Encode one party's session input blob for [`SpdzSha2Scheme`]: the
/// algorithm tag, its authenticated chaining-state share, its authenticated
/// input-block share, its [`Sha2Algorithm::triples`] authenticated Beaver
/// triple shares in consumption order, and its `alpha` share.
///
/// # Errors
///
/// Returns an error if `triples.len() != algorithm.triples()`.
pub fn encode_party_blob(
    algorithm: Sha2Algorithm,
    state: &[AuthLane; STATE_LANES],
    block: &[AuthLane; BLOCK_LANES],
    triples: &[AuthLaneBeaverShare],
    alpha_share: u64,
) -> Result<Vec<u8>> {
    if triples.len() != algorithm.triples() {
        return Err(scheme_err());
    }
    let mut out = Vec::with_capacity(algorithm.blob_bytes());
    out.push(algorithm.tag());
    out.extend_from_slice(&encode_state_share(state));
    for lane in block {
        out.extend_from_slice(&lane_to_bytes(lane));
    }
    for t in triples {
        out.extend_from_slice(&lane_to_bytes(&t.a));
        out.extend_from_slice(&lane_to_bytes(&t.b));
        out.extend_from_slice(&lane_to_bytes(&t.c));
    }
    out.extend_from_slice(&alpha_share.to_le_bytes());
    Ok(out)
}

type DecodedBlob = (
    Sha2Algorithm,
    [AuthLane; STATE_LANES],
    [AuthLane; BLOCK_LANES],
    Vec<AuthLaneBeaverShare>,
    u64,
);

fn decode_party_blob(blob: &[u8]) -> Result<DecodedBlob> {
    let tag = *blob.first().ok_or_else(scheme_err)?;
    let algorithm = Sha2Algorithm::from_tag(tag).ok_or_else(scheme_err)?;
    if blob.len() != algorithm.blob_bytes() {
        return Err(scheme_err());
    }
    let state = decode_state_share(&blob[TAG_BYTES..TAG_BYTES + STATE_SHARE_BYTES])?;
    let mut offset = TAG_BYTES + STATE_SHARE_BYTES;
    let mut block = [AuthLane::default(); BLOCK_LANES];
    for lane in &mut block {
        *lane = lane_from_bytes(&blob[offset..offset + LANE_BYTES])?;
        offset += LANE_BYTES;
    }
    let mut triples = Vec::with_capacity(algorithm.triples());
    for _ in 0..algorithm.triples() {
        let a = lane_from_bytes(&blob[offset..offset + LANE_BYTES])?;
        offset += LANE_BYTES;
        let b = lane_from_bytes(&blob[offset..offset + LANE_BYTES])?;
        offset += LANE_BYTES;
        let c = lane_from_bytes(&blob[offset..offset + LANE_BYTES])?;
        offset += LANE_BYTES;
        triples.push(AuthLaneBeaverShare { a, b, c });
    }
    let alpha = u64::from_le_bytes(
        blob[offset..offset + 8]
            .try_into()
            .map_err(|_| scheme_err())?,
    );
    Ok((algorithm, state, block, triples, alpha))
}

/// Party-local share of digest word `word_idx`: 8 consecutive big-endian
/// digest bytes packed as a little-endian 64-bit word (the
/// `boolean_mpc::sha2` byte-lane packing), computed with local linear
/// operations from the output chaining-state share.
fn digest_word_share(
    state: &[AuthLane; STATE_LANES],
    word_bytes: usize,
    word_idx: usize,
) -> AuthLane {
    let mut acc = AuthLane::default();
    for j in 0..8usize {
        let byte_idx = word_idx * 8 + j;
        let word = byte_idx / word_bytes;
        let shift = (8 * (word_bytes - 1 - (byte_idx % word_bytes))) as u32;
        let lane = state[word].shift_right(shift).and_public(0xFF);
        acc = acc.xor(&lane.shift_left((8 * j) as u32));
    }
    acc
}

/// SPDZ-authenticated SHA-2 compression scheme.
pub struct SpdzSha2Scheme;

impl TcScheme for SpdzSha2Scheme {
    fn name(&self) -> &'static str {
        SCHEME_NAME
    }

    fn kind(&self) -> TcSchemeKind {
        TcSchemeKind::Setup
    }

    fn create_session(&self, params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        let n = params.parties.parties().len();
        if n < 2 || params.this_party_idx >= n {
            return Err(scheme_err());
        }
        let roster: Vec<String> = params
            .parties
            .parties()
            .iter()
            .map(|p| p.id.clone())
            .collect();
        let my_id = roster[params.this_party_idx].clone();
        let blob = params
            .local_share
            .as_ref()
            .map(|s| s.bytes())
            .ok_or_else(scheme_err)?;
        let (algorithm, state, block, triples, alpha) = decode_party_blob(blob)?;
        let open_words = match params.message.as_deref() {
            None | Some([]) => 0,
            Some([k]) if usize::from(*k) <= algorithm.max_open_words() => usize::from(*k),
            _ => return Err(scheme_err()),
        };
        let role = params.this_party_idx;
        let (reply_tx, reply_rx) = std::sync::mpsc::channel::<Vec<Vec<u8>>>();
        let (event_tx, event_rx) = std::sync::mpsc::channel::<WorkerEvent>();
        let worker = std::thread::Builder::new()
            .name("spdz-sha2-mpc".to_string())
            .spawn(move || {
                run_compression(
                    algorithm, role, n, alpha, state, block, triples, open_words, event_tx,
                    reply_rx,
                );
            })
            .map_err(|_| scheme_err())?;
        Ok(Box::new(SpdzSha2Session {
            roster,
            role,
            my_id,
            to_worker: Some(reply_tx),
            events: event_rx,
            worker: Some(worker),
            pending_len: None,
            result: None,
            step: 0,
            finished: false,
        }))
    }
}

crate::register_tc_scheme!(SpdzSha2Scheme);

/// Message from the compression worker thread to the session driver.
enum WorkerEvent {
    /// Broadcast this payload and reply with every peer's payload.
    Round(Vec<u8>),
    /// The compression completed; these are the encoded scheme-result bytes.
    Done(Vec<u8>),
    /// The compression aborted with this scheme-error code.
    Failed(u32),
}

/// Per-party session state for [`SpdzSha2Scheme`]: drives the compression
/// worker thread round by round over the framework session API.
struct SpdzSha2Session {
    roster: Vec<String>,
    role: usize,
    my_id: String,
    to_worker: Option<Sender<Vec<Vec<u8>>>>,
    events: Receiver<WorkerEvent>,
    worker: Option<JoinHandle<()>>,
    /// Payload length expected from every peer in the next round, when a
    /// broadcast is in flight.
    pending_len: Option<usize>,
    result: Option<Vec<u8>>,
    /// Wrapping counter for the informational `Message::round` label (a
    /// SHA-2 compression runs thousands of gate-batch rounds).
    step: u32,
    finished: bool,
}

impl SpdzSha2Session {
    fn finish(&mut self) {
        self.to_worker.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.finished = true;
    }

    /// Collect one payload per roster slot (empty for this party), rejecting
    /// unknown senders, duplicates, self-sent messages, messages addressed
    /// elsewhere and wrong lengths.
    fn collect_peer_payloads(
        &self,
        incoming: &[Message],
        expected_len: usize,
    ) -> Result<Vec<Vec<u8>>> {
        let n = self.roster.len();
        let mut slots: Vec<Option<Vec<u8>>> = vec![None; n];
        for msg in incoming {
            let idx = self
                .roster
                .iter()
                .position(|id| *id == msg.from_party_id)
                .ok_or_else(scheme_err)?;
            if idx == self.role
                || slots[idx].is_some()
                || msg.payload.len() != expected_len
                || !msg.is_for(&self.my_id)
            {
                return Err(scheme_err());
            }
            slots[idx] = Some(msg.payload.clone());
        }
        let mut out = Vec::with_capacity(n);
        for (p, slot) in slots.into_iter().enumerate() {
            if p == self.role {
                out.push(Vec::new());
            } else {
                out.push(slot.ok_or_else(scheme_err)?);
            }
        }
        Ok(out)
    }

    fn step(&mut self, incoming: &[Message]) -> Result<RoundResult> {
        if self.finished {
            return Err(scheme_err());
        }
        if let Some(expected) = self.pending_len.take() {
            let slots = self.collect_peer_payloads(incoming, expected)?;
            self.to_worker
                .as_ref()
                .ok_or_else(scheme_err)?
                .send(slots)
                .map_err(|_| scheme_err())?;
        } else if !incoming.is_empty() {
            return Err(scheme_err());
        }
        match self.events.recv().map_err(|_| scheme_err())? {
            WorkerEvent::Round(payload) => {
                self.pending_len = Some(payload.len());
                self.step = self.step.wrapping_add(1);
                let round = u8::try_from(self.step & 0xFF).expect("fits a byte");
                Ok(RoundResult::new(
                    vec![Message::broadcast(&self.my_id, round, payload)],
                    false,
                ))
            }
            WorkerEvent::Done(result) => {
                self.result = Some(result);
                self.finish();
                Ok(RoundResult::done())
            }
            WorkerEvent::Failed(code) => {
                self.finish();
                Err(crate::error::SchemeInternalSnafu { code }.build())
            }
        }
    }
}

impl SessionImpl for SpdzSha2Session {
    fn round(&mut self, incoming: &[Message]) -> Result<RoundResult> {
        self.step(incoming)
    }

    fn result(&self) -> Result<Vec<u8>> {
        self.result
            .clone()
            .ok_or_else(|| crate::error::SessionNotCompleteSnafu {}.build())
    }

    fn destroy(&mut self) {
        self.finish();
        if let Some(mut result) = self.result.take() {
            result.zeroize();
        }
    }
}

impl Drop for SpdzSha2Session {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Broadcast `payload` to the peers and block for the session driver to hand
/// back their payloads (one per roster slot).
fn round_trip(
    events: &Sender<WorkerEvent>,
    replies: &Receiver<Vec<Vec<u8>>>,
    payload: Vec<u8>,
) -> std::result::Result<Vec<Vec<u8>>, u32> {
    events
        .send(WorkerEvent::Round(payload))
        .map_err(|_| SCHEME_ERROR_BASE)?;
    replies.recv().map_err(|_| SCHEME_ERROR_BASE)
}

/// The networked SHA-2 circuit backend: every `and_lanes_into` gate batch
/// broadcasts the party's masked Beaver operands `d_p`, `e_p` and records
/// the opened values plus its own MAC shares in the MAC-check transcript.
struct NetworkSha2Backend<'a> {
    role: usize,
    n: usize,
    alpha: u64,
    triples: &'a [AuthLaneBeaverShare],
    cursor: usize,
    events: &'a Sender<WorkerEvent>,
    replies: &'a Receiver<Vec<Vec<u8>>>,
    transcript_vals: Vec<u64>,
    transcript_macs: Vec<[u64; 64]>,
}

impl Sha2Backend for NetworkSha2Backend<'_> {
    type Lane = AuthLane;

    fn party_count(&self) -> usize {
        self.n
    }

    fn alpha_share(&self, party: usize) -> u64 {
        // The circuit operates on the local party's row only; the other row
        // values are never read (`Sha2Workspace` runs all rows independently
        // and the caller extracts the local row).
        if party == self.role { self.alpha } else { 0 }
    }

    fn and_lanes_into(
        &mut self,
        xs: &[Vec<AuthLane>],
        ys: &[Vec<AuthLane>],
        zs: &mut [Vec<AuthLane>],
    ) -> std::result::Result<(), BooleanMpcError> {
        if xs.len() != self.n
            || ys.len() != self.n
            || zs.len() != self.n
            || xs[self.role].len() != ys[self.role].len()
            || xs[self.role].len() != zs[self.role].len()
        {
            return Err(BooleanMpcError::PartyCountMismatch {
                expected: self.n,
                got: xs.len().max(ys.len()).max(zs.len()),
            });
        }
        let width = xs[self.role].len();
        if width == 0 {
            return Ok(());
        }
        if self.cursor + width > self.triples.len() {
            return Err(BooleanMpcError::Randomness(
                "SPDZ-SHA2-MPC triple pool exhausted".to_string(),
            ));
        }
        let start = self.cursor;
        self.cursor += width;

        let mut payload = Vec::with_capacity(width * 16);
        let mut own_d = Vec::with_capacity(width);
        let mut own_e = Vec::with_capacity(width);
        for i in 0..width {
            let t = &self.triples[start + i];
            let d_p = xs[self.role][i].xor(&t.a);
            let e_p = ys[self.role][i].xor(&t.b);
            payload.extend_from_slice(&d_p.val.to_le_bytes());
            payload.extend_from_slice(&e_p.val.to_le_bytes());
            own_d.push(d_p);
            own_e.push(e_p);
        }
        let peers = round_trip(self.events, self.replies, payload)
            .map_err(|_| BooleanMpcError::Randomness("session channel closed".to_string()))?;

        let mut d: Vec<u64> = own_d.iter().map(|lane| lane.val).collect();
        let mut e: Vec<u64> = own_e.iter().map(|lane| lane.val).collect();
        for (p, slot) in peers.iter().enumerate() {
            if p == self.role {
                continue;
            }
            if slot.len() != width * 16 {
                return Err(BooleanMpcError::PartyCountMismatch {
                    expected: width * 16,
                    got: slot.len(),
                });
            }
            for i in 0..width {
                let base = i * 16;
                d[i] ^= u64::from_le_bytes(slot[base..base + 8].try_into().expect("8B"));
                e[i] ^= u64::from_le_bytes(slot[base + 8..base + 16].try_into().expect("8B"));
            }
        }
        for i in 0..width {
            self.transcript_vals.push(d[i]);
            self.transcript_macs.push(own_d[i].macs);
            self.transcript_vals.push(e[i]);
            self.transcript_macs.push(own_e[i].macs);
            let t = &self.triples[start + i];
            zs[self.role][i] = t.and_share(d[i], e[i], self.role == 0, self.alpha);
        }
        Ok(())
    }
}

/// Worker-thread entry point: run one compression and send the outcome.
#[allow(clippy::too_many_arguments)]
fn run_compression(
    algorithm: Sha2Algorithm,
    role: usize,
    n: usize,
    alpha: u64,
    state: [AuthLane; STATE_LANES],
    block: [AuthLane; BLOCK_LANES],
    mut triples: Vec<AuthLaneBeaverShare>,
    open_words: usize,
    events: Sender<WorkerEvent>,
    replies: Receiver<Vec<Vec<u8>>>,
) {
    let outcome = compression_inner(
        algorithm, role, n, alpha, &state, &block, &triples, open_words, &events, &replies,
    );
    for t in &mut triples {
        t.zeroize();
    }
    let event = match outcome {
        Ok(bytes) => WorkerEvent::Done(bytes),
        Err(code) => WorkerEvent::Failed(code),
    };
    let _ = events.send(event);
}

/// Run the shared `boolean_mpc::sha2` compression circuit on the local
/// party's shares, then the optional MAC-checked digest-word opening and the
/// batch MAC check. Returns the encoded scheme result or a scheme-error code.
#[allow(clippy::too_many_arguments)]
fn compression_inner(
    algorithm: Sha2Algorithm,
    role: usize,
    n: usize,
    alpha: u64,
    state: &[AuthLane; STATE_LANES],
    block: &[AuthLane; BLOCK_LANES],
    triples: &[AuthLaneBeaverShare],
    open_words: usize,
    events: &Sender<WorkerEvent>,
    replies: &Receiver<Vec<Vec<u8>>>,
) -> std::result::Result<Vec<u8>, u32> {
    if triples.len() != algorithm.triples() {
        return Err(SCHEME_ERROR_BASE);
    }
    let mut backend = NetworkSha2Backend {
        role,
        n,
        alpha,
        triples,
        cursor: 0,
        events,
        replies,
        transcript_vals: Vec::with_capacity(algorithm.triples() * 2 + open_words),
        transcript_macs: Vec::with_capacity(algorithm.triples() * 2 + open_words),
    };

    let mut state_rows = vec![vec![AuthLane::default(); STATE_LANES]; n];
    state_rows[role].copy_from_slice(state);
    let mut block_rows = vec![vec![AuthLane::default(); BLOCK_LANES]; n];
    block_rows[role].copy_from_slice(block);
    let mut ws = Sha2Workspace::new();
    let result = match algorithm {
        Sha2Algorithm::Sha256 => ws.sha256_compress(&mut backend, &mut state_rows, &block_rows),
        Sha2Algorithm::Sha512 => ws.sha512_compress(&mut backend, &mut state_rows, &block_rows),
    };
    if result.is_err() || backend.cursor != triples.len() {
        return Err(SCHEME_ERROR_BASE);
    }
    let local_state: [AuthLane; STATE_LANES] = state_rows[role]
        .as_slice()
        .try_into()
        .map_err(|_| SCHEME_ERROR_BASE)?;

    let mut opened: Vec<u64> = Vec::new();
    if open_words > 0 {
        if open_words > algorithm.max_open_words() {
            return Err(SCHEME_ERROR_BASE);
        }
        let lanes: Vec<AuthLane> = (0..open_words)
            .map(|k| digest_word_share(&local_state, algorithm.word_bytes(), k))
            .collect();
        let mut payload = Vec::with_capacity(open_words * 8);
        for lane in &lanes {
            payload.extend_from_slice(&lane.val.to_le_bytes());
        }
        let peers = round_trip(events, replies, payload)?;
        let mut words: Vec<u64> = lanes.iter().map(|lane| lane.val).collect();
        for (p, slot) in peers.iter().enumerate() {
            if p == role {
                continue;
            }
            if slot.len() != open_words * 8 {
                return Err(SCHEME_ERROR_BASE);
            }
            for (k, word) in words.iter_mut().enumerate() {
                *word ^= u64::from_le_bytes(slot[k * 8..k * 8 + 8].try_into().expect("8B"));
            }
        }
        for (k, &word) in words.iter().enumerate() {
            backend.transcript_vals.push(word);
            backend.transcript_macs.push(lanes[k].macs);
        }
        opened = words;
    }

    let sigma = mac_check_sigma(&backend.transcript_vals, &backend.transcript_macs, alpha);
    let peers = round_trip(events, replies, sigma.to_le_bytes().to_vec())?;
    let mut sigmas = vec![0u64; n];
    for (p, slot) in peers.iter().enumerate() {
        if p == role {
            sigmas[p] = sigma;
        } else {
            if slot.len() != SIGMA_BYTES {
                return Err(SCHEME_ERROR_BASE);
            }
            sigmas[p] = u64::from_le_bytes(slot.as_slice().try_into().expect("8B"));
        }
    }
    check_sigma_line(&sigmas).map_err(mac_abort_code)?;

    let mut out = encode_state_share(&local_state);
    for word in &opened {
        out.extend_from_slice(&word.to_le_bytes());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::party::{Party, PartyList};
    use crate::session::Session;
    use crate::share::Share;
    use confium_tc_core::boolean_mpc::spdz::{share_lanes_trusted, trusted_preprocessing};

    fn roster(n: usize) -> PartyList {
        PartyList::from_parties((0..n).map(|i| Party::inproc(format!("p{i}"))).collect())
    }

    /// Build the `n` session input blobs for a plaintext compression input
    /// (`state` as 8 lanes, `block` as 16 lanes) under a fresh trusted dealer
    /// (`alpha` shares + `triples`), returning the blobs and the per-party
    /// alpha shares.
    fn dealer_blobs(
        algorithm: Sha2Algorithm,
        state: &[u64; STATE_LANES],
        block: &[u64; BLOCK_LANES],
        n: usize,
    ) -> (Vec<Vec<u8>>, Vec<u64>) {
        let pre = trusted_preprocessing(n, algorithm.triples()).expect("preprocessing");
        let state_shares = share_lanes_trusted(pre.alpha, n, state).expect("state shares");
        let block_shares = share_lanes_trusted(pre.alpha, n, block).expect("block shares");
        let blobs = (0..n)
            .map(|p| {
                let mut state_share = [AuthLane::default(); STATE_LANES];
                for (idx, lane) in state_share.iter_mut().enumerate() {
                    *lane = state_shares[p][idx];
                }
                let mut block_share = [AuthLane::default(); BLOCK_LANES];
                for (idx, lane) in block_share.iter_mut().enumerate() {
                    *lane = block_shares[p][idx];
                }
                encode_party_blob(
                    algorithm,
                    &state_share,
                    &block_share,
                    &pre.triples[p],
                    pre.alpha_shares[p],
                )
                .expect("blob")
            })
            .collect();
        (blobs, pre.alpha_shares)
    }

    fn create_sessions(blobs: &[Vec<u8>]) -> Vec<Session> {
        create_sessions_with_message(blobs, None)
    }

    fn create_sessions_with_message(blobs: &[Vec<u8>], message: Option<Vec<u8>>) -> Vec<Session> {
        let n = blobs.len();
        let parties = roster(n);
        (0..n)
            .map(|idx| {
                Session::create(&SessionParams {
                    scheme: SCHEME_NAME.to_string(),
                    parties: parties.clone(),
                    threshold: n as u32,
                    this_party_idx: idx,
                    local_share: Some(Share::new(SCHEME_NAME, blobs[idx].clone())),
                    message: message.clone(),
                })
                .expect("create session")
            })
            .collect()
    }

    /// Drive `sessions` for `rounds` framework rounds. Returns the first
    /// error raised by any party, if any.
    fn drive(sessions: &mut [Session], rounds: usize) -> Option<crate::Error> {
        let n = sessions.len();
        let ids: Vec<String> = (0..n).map(|i| format!("p{i}")).collect();
        let mut outgoing: Vec<Vec<Message>> = vec![Vec::new(); n];
        for _ in 0..rounds {
            let mut incoming: Vec<Vec<Message>> = vec![Vec::new(); n];
            for (sender, outs) in outgoing.iter().enumerate() {
                for m in outs {
                    for (recv, inbox) in incoming.iter_mut().enumerate() {
                        if recv != sender && m.is_for(ids[recv].as_str()) {
                            inbox.push(m.clone());
                        }
                    }
                }
            }
            let mut next = vec![Vec::new(); n];
            for (i, sess) in sessions.iter_mut().enumerate() {
                match sess.round_step(&incoming[i]) {
                    Ok(r) => next[i] = r.outgoing,
                    Err(e) => return Some(e),
                }
            }
            outgoing = next;
            if sessions.iter().all(Session::is_complete) {
                break;
            }
        }
        None
    }

    fn sample_words<const N: usize>() -> [u64; N] {
        let mut raw = vec![0u8; N * 8];
        getrandom::fill(&mut raw).expect("rng");
        let mut out = [0u64; N];
        for (idx, slot) in out.iter_mut().enumerate() {
            *slot = u64::from_le_bytes(raw[idx * 8..(idx + 1) * 8].try_into().expect("8B"));
        }
        out
    }

    /// Plain SHA-256 / SHA-512 compression of `state` (as 8 lanes) with the
    /// 64-byte / 128-byte block assembled big-endian from the 16 block lanes.
    fn reference_compression(
        algorithm: Sha2Algorithm,
        state: &[u64; STATE_LANES],
        block: &[u64; BLOCK_LANES],
    ) -> ([u64; STATE_LANES], Vec<u8>) {
        match algorithm {
            Sha2Algorithm::Sha256 => {
                let mut chaining: [u32; 8] = core::array::from_fn(|i| state[i] as u32);
                let mut bytes = [0u8; 64];
                for (j, word) in block.iter().enumerate() {
                    bytes[j * 4..j * 4 + 4].copy_from_slice(&(*word as u32).to_be_bytes());
                }
                sha2::block_api::compress256(&mut chaining, &[bytes]);
                let mut out_state = [0u64; STATE_LANES];
                for (i, word) in chaining.iter().enumerate() {
                    out_state[i] = u64::from(*word);
                }
                let digest: Vec<u8> = chaining.iter().flat_map(|w| w.to_be_bytes()).collect();
                (out_state, digest)
            }
            Sha2Algorithm::Sha512 => {
                let mut chaining: [u64; 8] = *state;
                let mut bytes = [0u8; 128];
                for (j, word) in block.iter().enumerate() {
                    bytes[j * 8..j * 8 + 8].copy_from_slice(&word.to_be_bytes());
                }
                sha2::block_api::compress512(&mut chaining, &[bytes]);
                let digest: Vec<u8> = chaining.iter().flat_map(|w| w.to_be_bytes()).collect();
                (chaining, digest)
            }
        }
    }

    fn sample_state_for(algorithm: Sha2Algorithm) -> [u64; STATE_LANES] {
        let raw = sample_words::<STATE_LANES>();
        match algorithm {
            Sha2Algorithm::Sha256 => raw.map(|w| u64::from(w as u32)),
            Sha2Algorithm::Sha512 => raw,
        }
    }

    /// Random input block for `algorithm`: 16 big-endian block words, with
    /// the SHA-256 words held in the low 32 bits of each lane (the
    /// 32-bit-word convention of the shared SHA-256 circuit).
    fn sample_block_for(algorithm: Sha2Algorithm) -> [u64; BLOCK_LANES] {
        let raw = sample_words::<BLOCK_LANES>();
        match algorithm {
            Sha2Algorithm::Sha256 => raw.map(|w| w & 0xFFFF_FFFF),
            Sha2Algorithm::Sha512 => raw,
        }
    }

    /// Reconstructed plaintext output state from all parties' shares.
    fn opened_state(shares: &[[AuthLane; STATE_LANES]]) -> [u64; STATE_LANES] {
        let mut out = [0u64; STATE_LANES];
        for share in shares {
            for (idx, lane) in share.iter().enumerate() {
                out[idx] ^= lane.val;
            }
        }
        out
    }

    #[test]
    fn scheme_is_registered_as_setup() {
        let scheme = crate::registry::find(SCHEME_NAME).expect("registered");
        assert_eq!(scheme.kind(), TcSchemeKind::Setup);
    }

    #[test]
    fn spdz_sha2_session_matches_plain_compression_two_and_three_parties() {
        for algorithm in [Sha2Algorithm::Sha256, Sha2Algorithm::Sha512] {
            for n in [2usize, 3] {
                let state = sample_state_for(algorithm);
                let block = sample_block_for(algorithm);
                let (want_state, _) = reference_compression(algorithm, &state, &block);
                let (blobs, _) = dealer_blobs(algorithm, &state, &block, n);
                let mut sessions = create_sessions(&blobs);
                let rounds = algorithm.session_rounds(0);
                assert!(
                    drive(&mut sessions, rounds).is_none(),
                    "{algorithm:?} honest run (n={n}) must not fail"
                );
                assert!(sessions.iter().all(Session::is_complete));
                let shares: Vec<[AuthLane; STATE_LANES]> = sessions
                    .iter()
                    .map(|s| decode_state_share(&s.result().expect("result")).expect("lane"))
                    .collect();
                assert_eq!(
                    opened_state(&shares),
                    want_state,
                    "{algorithm:?} output state (n={n})"
                );
            }
        }
    }

    #[test]
    fn session_round_count_matches_the_constants() {
        for algorithm in [Sha2Algorithm::Sha256, Sha2Algorithm::Sha512] {
            let state = sample_state_for(algorithm);
            let block = sample_block_for(algorithm);
            let (blobs, _) = dealer_blobs(algorithm, &state, &block, 2);
            let mut sessions = create_sessions(&blobs);
            let rounds = algorithm.session_rounds(0);
            assert!(drive(&mut sessions, rounds).is_none(), "honest run");
            assert_eq!(sessions[0].round() as usize, rounds);
            assert_eq!(
                rounds,
                match algorithm {
                    Sha2Algorithm::Sha256 => SHA256_SESSION_ROUNDS,
                    Sha2Algorithm::Sha512 => SHA512_SESSION_ROUNDS,
                }
            );
            // The exported constants agree with the enum accessors.
            assert_eq!(
                Sha2Algorithm::Sha256.session_rounds(0),
                SHA256_GATE_ROUNDS + 2
            );
            assert_eq!(
                Sha2Algorithm::Sha512.session_rounds(0),
                SHA512_GATE_ROUNDS + 2
            );
            // Opening digest words adds exactly one framework round.
            assert_eq!(
                algorithm.session_rounds(algorithm.max_open_words()),
                rounds + 1
            );
        }
    }

    #[test]
    fn opened_digest_words_match_plain_compression() {
        for algorithm in [Sha2Algorithm::Sha256, Sha2Algorithm::Sha512] {
            let state = sample_state_for(algorithm);
            let block = sample_block_for(algorithm);
            let (want_state, digest) = reference_compression(algorithm, &state, &block);
            let open_words = algorithm.max_open_words();
            let (blobs, _) = dealer_blobs(algorithm, &state, &block, 2);
            let mut sessions = create_sessions_with_message(&blobs, Some(vec![open_words as u8]));
            let rounds = algorithm.session_rounds(open_words);
            assert!(
                drive(&mut sessions, rounds).is_none(),
                "{algorithm:?} honest opened run"
            );
            assert_eq!(sessions[0].round() as usize, rounds);
            assert!(sessions.iter().all(Session::is_complete));
            let mut reconstructed = [0u64; STATE_LANES];
            for sess in &sessions {
                let (share, opened) =
                    decode_result(&sess.result().expect("result")).expect("decode result");
                assert_eq!(opened.len(), open_words);
                for (k, word) in opened.iter().enumerate() {
                    let want =
                        u64::from_le_bytes(digest[k * 8..(k + 1) * 8].try_into().expect("8B"));
                    assert_eq!(*word, want, "{algorithm:?} opened digest word {k}");
                }
                for (idx, lane) in share.iter().enumerate() {
                    reconstructed[idx] ^= lane.val;
                }
            }
            assert_eq!(reconstructed, want_state, "{algorithm:?} output state");
        }
    }

    #[test]
    fn tampered_open_aborts_without_attribution() {
        let algorithm = Sha2Algorithm::Sha256;
        let state = sample_state_for(algorithm);
        let block = sample_block_for(algorithm);
        let (blobs, _) = dealer_blobs(algorithm, &state, &block, 3);
        let mut sessions = create_sessions(&blobs);
        let ids: Vec<String> = (0..3).map(|i| format!("p{i}")).collect();
        let mut outgoing: Vec<Vec<Message>> = vec![Vec::new(); 3];
        let mut stopped_err = None;
        for round in 1..=algorithm.session_rounds(0) {
            let mut incoming: Vec<Vec<Message>> = vec![Vec::new(); 3];
            for (sender, outs) in outgoing.iter().enumerate() {
                for m in outs {
                    let mut m = m.clone();
                    if round == 2 && sender == 2 {
                        // Party 2 flips a bit of its opened d share.
                        m.payload[0] ^= 1;
                    }
                    for (recv, inbox) in incoming.iter_mut().enumerate() {
                        if recv != sender && m.is_for(ids[recv].as_str()) {
                            inbox.push(m.clone());
                        }
                    }
                }
            }
            let mut next = vec![Vec::new(); 3];
            for (i, sess) in sessions.iter_mut().enumerate() {
                match sess.round_step(&incoming[i]) {
                    Ok(r) => next[i] = r.outgoing,
                    Err(e) => {
                        stopped_err = Some(e);
                        break;
                    }
                }
            }
            if stopped_err.is_some() {
                break;
            }
            outgoing = next;
        }
        let err = stopped_err.expect("tampered open must abort");
        assert_eq!(mac_check_failed_parties(&err), Some(Vec::new()));
    }

    #[test]
    fn corrupted_mac_share_is_identified_for_three_parties() {
        let algorithm = Sha2Algorithm::Sha256;
        for cheater in 0..3usize {
            let state = sample_state_for(algorithm);
            let block = sample_block_for(algorithm);
            let (mut blobs, _) = dealer_blobs(algorithm, &state, &block, 3);
            // Corrupt one MAC share of the cheater's first triple: the value
            // shares stay honest, so only the cheater's sigma is wrong.
            let triple_offset = TAG_BYTES + STATE_SHARE_BYTES + BLOCK_SHARE_BYTES;
            blobs[cheater][triple_offset + 8] ^= 1;
            let mut sessions = create_sessions(&blobs);
            let err =
                drive(&mut sessions, algorithm.session_rounds(0)).expect("cheater must be caught");
            assert_eq!(
                mac_check_failed_parties(&err),
                Some(vec![cheater]),
                "cheater {cheater} identified"
            );
        }
    }

    #[test]
    fn two_party_mac_corruption_aborts_without_attribution() {
        let algorithm = Sha2Algorithm::Sha512;
        let state = sample_state_for(algorithm);
        let block = sample_block_for(algorithm);
        let (mut blobs, _) = dealer_blobs(algorithm, &state, &block, 2);
        let triple_offset = TAG_BYTES + STATE_SHARE_BYTES + BLOCK_SHARE_BYTES;
        blobs[1][triple_offset + 8] ^= 1;
        let mut sessions = create_sessions(&blobs);
        let err = drive(&mut sessions, algorithm.session_rounds(0)).expect("corruption must abort");
        assert_eq!(mac_check_failed_parties(&err), Some(Vec::new()));
    }

    #[test]
    fn malformed_blob_and_configuration_are_rejected() {
        let algorithm = Sha2Algorithm::Sha256;
        let state = sample_state_for(algorithm);
        let block = sample_block_for(algorithm);
        let (blobs, _) = dealer_blobs(algorithm, &state, &block, 2);
        let parties = roster(2);
        let bad = Session::create(&SessionParams {
            scheme: SCHEME_NAME.to_string(),
            parties: parties.clone(),
            threshold: 2,
            this_party_idx: 0,
            local_share: Some(Share::new(SCHEME_NAME, blobs[0][..100].to_vec())),
            message: None,
        });
        assert!(bad.is_err());
        // Unknown algorithm tag.
        let mut bad_tag = blobs[0].clone();
        bad_tag[0] = 2;
        let tag_res = Session::create(&SessionParams {
            scheme: SCHEME_NAME.to_string(),
            parties: parties.clone(),
            threshold: 2,
            this_party_idx: 0,
            local_share: Some(Share::new(SCHEME_NAME, bad_tag)),
            message: None,
        });
        assert!(tag_res.is_err());
        let single = PartyList::from_parties(vec![Party::inproc("p0")]);
        let too_few = Session::create(&SessionParams {
            scheme: SCHEME_NAME.to_string(),
            parties: single,
            threshold: 1,
            this_party_idx: 0,
            local_share: Some(Share::new(SCHEME_NAME, blobs[0].clone())),
            message: None,
        });
        assert!(too_few.is_err());
        // Invalid open-word counts: too many words for SHA-256, multi-byte.
        for bad_msg in [vec![5u8], vec![1u8, 2, 3], vec![255]] {
            let res = Session::create(&SessionParams {
                scheme: SCHEME_NAME.to_string(),
                parties: parties.clone(),
                threshold: 2,
                this_party_idx: 0,
                local_share: Some(Share::new(SCHEME_NAME, blobs[0].clone())),
                message: Some(bad_msg),
            });
            assert!(res.is_err(), "invalid open-word config must be rejected");
        }
        // Missing peer message fails the first completion round.
        let mut sessions = create_sessions(&blobs);
        assert!(sessions[0].round_step(&[]).is_ok());
        assert!(sessions[0].round_step(&[]).is_err());
    }

    #[test]
    fn encode_decode_round_trips_blob_and_result() {
        let algorithm = Sha2Algorithm::Sha512;
        let state = sample_state_for(algorithm);
        let block = sample_block_for(algorithm);
        let (blobs, _) = dealer_blobs(algorithm, &state, &block, 2);
        let (decoded_alg, state_share, block_share, triples, _alpha) =
            decode_party_blob(&blobs[0]).expect("decode blob");
        assert_eq!(decoded_alg, algorithm);
        assert_eq!(triples.len(), SHA512_TRIPLES);
        assert_eq!(encode_state_share(&state_share).len(), STATE_SHARE_BYTES);
        assert_eq!(block_share.len(), BLOCK_LANES);
        let (share, opened) = decode_result(&encode_state_share(&state_share)).expect("result");
        assert_eq!(opened.len(), 0);
        assert_eq!(opened_state(&[share]), opened_state(&[state_share]));
    }
}
