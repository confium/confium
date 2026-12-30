//! Active-secure SPDZ `Keccak-f[1600]` permutation session —
//! `"SPDZ-KECCAK-MPC"`.
//!
//! A registry-registered `SessionImpl` executing one full TinyOT/SPDZ
//! `GF(2^64)` authenticated `Keccak-f[1600]` permutation across `n >= 2`
//! parties over the framework round engine:
//!
//! - **Rounds 1–24 (online).** Each Keccak round's `theta`, `rho`, `pi` and
//!   `iota` steps are local; each party applies
//!   [`spdz_keccak::linear_round`] to its authenticated state share, masks
//!   the 25 `chi` AND operands with its triple share and broadcasts the 50
//!   opened value words `d_p = x_p ⊕ a_p`, `e_p = y_p ⊕ b_p` (400-byte
//!   broadcast per round). Every party reconstructs the public `d`, `e`,
//!   records the opening plus its own MAC shares in a flat MAC-check
//!   transcript, and recombines its output share with
//!   [`AuthLaneBeaverShare::and_share`] (`600` authenticated lane triples per
//!   permutation, one AND-sharing round per Keccak round).
//! - **Round 25 (batch MAC check).** After the last Keccak round each party
//!   derives the Fiat–Shamir coefficients of the whole opened transcript
//!   (the same derivation as [`SpdzContext::verify_mac_batch`]) and
//!   broadcasts its check contribution `σ_p = M_p ⊕ α_p · V`.
//! - **Round 26 (verification).** Both sides check that the `n` points
//!   `(x_p, σ_p)` (`x_p = p + 1`) lie on one line through the origin
//!   (`2 σ_0 = σ_1` for two parties; a line through `n - 1` points for
//!   `n >= 3`). A corrupted MAC share is identified for `n >= 3`
//!   (`Σ_p = ŝ · x_p` fails for exactly one party); a corrupted opened value
//!   or a two-party mismatch aborts without attribution. The session
//!   completes with each party's authenticated 25-lane output state share.
//!
//! # Optional opened output lanes
//!
//! `SessionParams.message` may carry one byte `k` (`0..=25`): the session
//! then opens the first `k` lanes of the output state (e.g. `k = 2` for a
//! 16-byte SHAKE256 squeeze) with the same authenticated-opening discipline
//! as any SPDZ output: each party broadcasts its value share (round 25), the
//! opened words and own MAC shares join the batch MAC-check transcript, the
//! check contribution round follows (round 26) and verification completes at
//! round 27 ([`OPEN_SESSION_ROUNDS`]). The result is the state share
//! followed by the `k` opened little-endian words; [`decode_result`] splits
//! them. With `message: None` no output lane is opened and the session
//! completes in [`SESSION_ROUNDS`] rounds.
//!
//! # Input blob (`local_share`, scheme `"SPDZ-KECCAK-MPC"`)
//!
//! Per party, little-endian: the 25 authenticated state lanes
//! (`val: u64 ‖ macs: [u64; 64]`, 520 bytes each), `KECCAK_TRIPLES` (600)
//! authenticated Beaver triples in consumption order (`a ‖ b ‖ c`, three
//! authenticated lanes each), and the party's `alpha_p: u64` share
//! (949,008 bytes total). [`encode_party_blob`] assembles it; the trusted
//! dealer seam is
//! [`confium_tc_core::boolean_mpc::spdz::trusted_preprocessing`] plus
//! [`confium_tc_core::boolean_mpc::spdz::share_lanes_trusted`] /
//! [`confium_tc_core::boolean_mpc::spdz::share_owned_lane_trusted`].
//!
//! # Errors
//!
//! Malformed input, missing/duplicate peer messages or wrong payload sizes
//! surface as [`crate::Error::SchemeInternalError`] with code
//! [`SCHEME_ERROR_BASE`]. A failed batch MAC check surfaces as
//! [`crate::Error::SchemeInternalError`] with code
//! [`mac_abort_code`]; [`mac_check_failed_parties`] decodes the identified
//! corrupt party (`vec![]` when unattributable, `vec![p]` for party `p`).

use confium_tc_core::boolean_mpc::spdz::{AuthLane, AuthLaneBeaverShare, gf2_64_inv, gf2_64_mul};
use confium_tc_core::boolean_mpc::spdz_keccak::{
    KECCAK_LANES, KECCAK_ROUNDS, KECCAK_TRIPLES, apply_iota, linear_round,
};
use sha3::{Digest as _, Sha3_256};
use shake::digest::{ExtendableOutput as _, Update as _, XofReader as _};
use zeroize::Zeroize;

use crate::Result;
use crate::message::Message;
use crate::registry::{RoundResult, SessionImpl, TcScheme, TcSchemeKind};
use crate::session::SessionParams;

/// Canonical scheme name advertised through the registry.
pub const SCHEME_NAME: &str = "SPDZ-KECCAK-MPC";

/// Framework rounds of one session without opened output lanes: the 24
/// Keccak-round opening rounds, the batch MAC-check share round and the
/// verification round.
pub const SESSION_ROUNDS: usize = KECCAK_ROUNDS + 2;
/// Framework rounds of one session with opened output lanes (one extra
/// output-opening round before the MAC-check share round).
pub const OPEN_SESSION_ROUNDS: usize = KECCAK_ROUNDS + 3;

/// Scheme-error code for malformed inputs and protocol violations.
pub const SCHEME_ERROR_BASE: u32 = 0x4B43_0000;

/// Scheme-error code base for batch MAC-check aborts. The low bits carry the
/// identified corrupt party index plus one; the bare base means the abort is
/// unattributable. Decode with [`mac_check_failed_parties`].
pub const MAC_ABORT_CODE_BASE: u32 = 0x4B43_0010;

const LANE_BYTES: usize = 8 + 64 * 8;
const TRIPLE_BYTES: usize = 3 * LANE_BYTES;
const OPEN_BYTES: usize = KECCAK_LANES * 16;
const SIGMA_BYTES: usize = 8;
const BLOB_BYTES: usize = KECCAK_LANES * LANE_BYTES + KECCAK_TRIPLES * TRIPLE_BYTES + 8;
/// Byte length of the per-party 25-lane authenticated state share result.
pub const STATE_SHARE_BYTES: usize = KECCAK_LANES * LANE_BYTES;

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

fn mac_abort(offender: Option<usize>) -> crate::Error {
    crate::error::SchemeInternalSnafu {
        code: mac_abort_code(offender),
    }
    .build()
}

/// Decode the party list carried by a `SPDZ-KECCAK-MPC` MAC-check abort:
/// `Some(vec![])` for an unattributable abort, `Some(vec![p])` when party
/// `p` is identified, `None` for any other error.
#[must_use]
pub fn mac_check_failed_parties(err: &crate::Error) -> Option<Vec<usize>> {
    match err {
        crate::Error::SchemeInternalError { code, .. } if *code >= MAC_ABORT_CODE_BASE => {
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

/// Encode one party's 25-lane authenticated Keccak state share
/// ([`STATE_SHARE_BYTES`] bytes).
#[must_use]
pub fn encode_state_share(state: &[AuthLane; KECCAK_LANES]) -> Vec<u8> {
    let mut out = Vec::with_capacity(STATE_SHARE_BYTES);
    for lane in state {
        out.extend_from_slice(&lane_to_bytes(lane));
    }
    out
}

/// Decode a 25-lane authenticated Keccak state share (scheme result).
///
/// # Errors
///
/// Returns an error if `bytes` is not [`STATE_SHARE_BYTES`] long.
pub fn decode_state_share(bytes: &[u8]) -> Result<[AuthLane; KECCAK_LANES]> {
    if bytes.len() != STATE_SHARE_BYTES {
        return Err(scheme_err());
    }
    let mut out = [AuthLane::default(); KECCAK_LANES];
    for (idx, lane) in out.iter_mut().enumerate() {
        *lane = lane_from_bytes(&bytes[idx * LANE_BYTES..(idx + 1) * LANE_BYTES])?;
    }
    Ok(out)
}

/// Decode a scheme result: the 25-lane authenticated state share followed by
/// the opened output lanes (`open_lanes` little-endian words; empty when no
/// opening was requested).
///
/// # Errors
///
/// Returns an error if the state share is malformed or the trailing bytes
/// are not a whole number of 8-byte words.
pub fn decode_result(bytes: &[u8]) -> Result<([AuthLane; KECCAK_LANES], Vec<u64>)> {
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

/// Encode one party's session input blob for [`SpdzKeccakScheme`]: its
/// authenticated state share, its `KECCAK_TRIPLES` authenticated Beaver
/// triple shares in consumption order, and its `alpha` share.
///
/// # Errors
///
/// Returns an error if `triples.len() != KECCAK_TRIPLES`.
pub fn encode_party_blob(
    state: &[AuthLane; KECCAK_LANES],
    triples: &[AuthLaneBeaverShare],
    alpha_share: u64,
) -> Result<Vec<u8>> {
    if triples.len() != KECCAK_TRIPLES {
        return Err(scheme_err());
    }
    let mut out = Vec::with_capacity(BLOB_BYTES);
    out.extend_from_slice(&encode_state_share(state));
    for t in triples {
        out.extend_from_slice(&lane_to_bytes(&t.a));
        out.extend_from_slice(&lane_to_bytes(&t.b));
        out.extend_from_slice(&lane_to_bytes(&t.c));
    }
    out.extend_from_slice(&alpha_share.to_le_bytes());
    Ok(out)
}

fn decode_party_blob(
    blob: &[u8],
) -> Result<([AuthLane; KECCAK_LANES], Vec<AuthLaneBeaverShare>, u64)> {
    if blob.len() != BLOB_BYTES {
        return Err(scheme_err());
    }
    let state = decode_state_share(&blob[..STATE_SHARE_BYTES])?;
    let mut triples = Vec::with_capacity(KECCAK_TRIPLES);
    let mut offset = STATE_SHARE_BYTES;
    for _ in 0..KECCAK_TRIPLES {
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
    Ok((state, triples, alpha))
}

fn parse_opens(payload: &[u8]) -> Result<([u64; KECCAK_LANES], [u64; KECCAK_LANES])> {
    if payload.len() != OPEN_BYTES {
        return Err(scheme_err());
    }
    let mut d = [0u64; KECCAK_LANES];
    let mut e = [0u64; KECCAK_LANES];
    for idx in 0..KECCAK_LANES {
        let base = idx * 16;
        d[idx] = u64::from_le_bytes(payload[base..base + 8].try_into().expect("8B"));
        e[idx] = u64::from_le_bytes(payload[base + 8..base + 16].try_into().expect("8B"));
    }
    Ok((d, e))
}

/// Batch MAC-check contribution `σ = M ⊕ α · V` over the flat opened
/// transcript, with the Fiat–Shamir coefficients derived exactly as in
/// [`SpdzContext::verify_mac_batch`].
fn mac_check_sigma(vals: &[u64], own_macs: &[[u64; 64]], alpha: u64) -> u64 {
    let mut h = Sha3_256::new();
    sha3::Digest::update(&mut h, b"confium-spdz-gf2-64-mac-check-v3");
    for v in vals {
        sha3::Digest::update(&mut h, v.to_le_bytes());
    }
    let seed = h.finalize();
    let mut xof = shake::Shake256::default();
    xof.update(&seed);
    let mut reader = xof.finalize_xof();
    let mut coef_bytes = [0u8; 64 * 8];
    let mut coefs = [0u64; 64];
    let mut v_acc = 0u64;
    let mut m_acc = 0u64;
    for (v, macs) in vals.iter().zip(own_macs) {
        reader.read(&mut coef_bytes);
        for (dst, chunk) in coefs.iter_mut().zip(coef_bytes.as_chunks::<8>().0) {
            *dst = u64::from_le_bytes(*chunk);
        }
        for (bit, &mac) in macs.iter().enumerate() {
            let r = coefs[bit];
            v_acc ^= r & 0u64.wrapping_sub((v >> bit) & 1);
            m_acc ^= gf2_64_mul(r, mac);
        }
    }
    m_acc ^ gf2_64_mul(alpha, v_acc)
}

/// Check the `n` revealed MAC-check contributions `σ_p` against the
/// degree-1 line through the origin `σ_p = ŝ · x_p` (honest sharing gives
/// `σ_p = (s + s_α · V) · x_p`, and `alpha_p · V` shifts exactly onto that
/// line). On failure returns the identified corrupt party for `n >= 3`
/// (`n = 2` mismatches and corrupted opened values are unattributable).
fn check_sigma_line(sigmas: &[u64]) -> std::result::Result<(), Option<usize>> {
    let n = sigmas.len();
    if n == 2 {
        if gf2_64_mul(2, sigmas[0]) == sigmas[1] {
            return Ok(());
        }
        return Err(None);
    }
    let point = |p: usize| p as u64 + 1;
    for i in 0..n {
        for j in (i + 1)..n {
            if gf2_64_mul(sigmas[i], point(j)) != gf2_64_mul(sigmas[j], point(i)) {
                continue;
            }
            let slope = gf2_64_mul(sigmas[i], gf2_64_inv(point(i)));
            let offenders: Vec<usize> = (0..n)
                .filter(|&p| sigmas[p] != gf2_64_mul(slope, point(p)))
                .collect();
            if offenders.is_empty() {
                return Ok(());
            }
            if offenders.len() == 1 {
                return Err(Some(offenders[0]));
            }
        }
    }
    Err(None)
}

/// SPDZ-authenticated `Keccak-f[1600]` session scheme.
pub struct SpdzKeccakScheme;

impl TcScheme for SpdzKeccakScheme {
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
        let (state, triples, alpha) = decode_party_blob(blob)?;
        let open_lanes = match params.message.as_deref() {
            None | Some([]) => 0,
            Some([lanes]) if usize::from(*lanes) <= KECCAK_LANES => usize::from(*lanes),
            _ => return Err(scheme_err()),
        };
        Ok(Box::new(SpdzKeccakSession {
            roster,
            role: params.this_party_idx,
            my_id,
            state,
            triples,
            alpha,
            open_lanes,
            phase: 0,
            own_out_vals: Vec::new(),
            out_own_macs: Vec::new(),
            opened_output: Vec::new(),
            b_state: [AuthLane::default(); KECCAK_LANES],
            own_d: [0u64; KECCAK_LANES],
            own_e: [0u64; KECCAK_LANES],
            d_own_macs: [[0u64; 64]; KECCAK_LANES],
            e_own_macs: [[0u64; 64]; KECCAK_LANES],
            transcript_vals: Vec::new(),
            transcript_macs: Vec::new(),
            sigma: 0,
            done: false,
        }))
    }
}

crate::register_tc_scheme!(SpdzKeccakScheme);

/// Per-party session state for [`SpdzKeccakScheme`].
struct SpdzKeccakSession {
    roster: Vec<String>,
    role: usize,
    my_id: String,
    state: [AuthLane; KECCAK_LANES],
    triples: Vec<AuthLaneBeaverShare>,
    alpha: u64,
    /// Number of output lanes to open after the permutation (`0` = none).
    open_lanes: usize,
    /// Own value shares / MAC shares of the output lanes being opened.
    own_out_vals: Vec<u64>,
    out_own_macs: Vec<[u64; 64]>,
    /// Public opened output words (after the MAC check passes).
    opened_output: Vec<u64>,
    phase: u8,
    /// State after `theta`/`rho`/`pi` of the round whose openings are in
    /// flight.
    b_state: [AuthLane; KECCAK_LANES],
    /// Own opened value shares of the in-flight round.
    own_d: [u64; KECCAK_LANES],
    own_e: [u64; KECCAK_LANES],
    /// Own MAC shares of the in-flight `d_p` / `e_p` lanes.
    d_own_macs: [[u64; 64]; KECCAK_LANES],
    e_own_macs: [[u64; 64]; KECCAK_LANES],
    transcript_vals: Vec<u64>,
    transcript_macs: Vec<[u64; 64]>,
    sigma: u64,
    done: bool,
}

impl SpdzKeccakSession {
    fn broadcast(&self, round: u8, payload: Vec<u8>) -> RoundResult {
        let msg = Message::broadcast(self.my_id.clone(), round, payload);
        RoundResult::new(vec![msg], false)
    }

    /// Start Keccak round `round`: apply the local linear layer and mask
    /// the 25 `chi` operands with the round's authenticated triples.
    fn begin_round(&mut self, round: usize) {
        let mut lhs = [AuthLane::default(); KECCAK_LANES];
        let mut rhs = [AuthLane::default(); KECCAK_LANES];
        linear_round(
            &self.state,
            self.role,
            self.alpha,
            &mut self.b_state,
            &mut lhs,
            &mut rhs,
        );
        for idx in 0..KECCAK_LANES {
            let t = &self.triples[round * KECCAK_LANES + idx];
            let d_p = lhs[idx].xor(&t.a);
            let e_p = rhs[idx].xor(&t.b);
            self.own_d[idx] = d_p.val;
            self.own_e[idx] = e_p.val;
            self.d_own_macs[idx] = d_p.macs;
            self.e_own_macs[idx] = e_p.macs;
        }
    }

    fn encode_own_opens(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(OPEN_BYTES);
        for idx in 0..KECCAK_LANES {
            out.extend_from_slice(&self.own_d[idx].to_le_bytes());
            out.extend_from_slice(&self.own_e[idx].to_le_bytes());
        }
        out
    }

    /// Collect one payload per roster slot (empty for this party), rejecting
    /// unknown senders, duplicates, self-sent messages and wrong lengths.
    fn peer_payloads(&self, incoming: &[Message], expected_len: usize) -> Result<Vec<Vec<u8>>> {
        let n = self.roster.len();
        let mut slots: Vec<Option<Vec<u8>>> = vec![None; n];
        for msg in incoming {
            let idx = self
                .roster
                .iter()
                .position(|id| *id == msg.from_party_id)
                .ok_or_else(scheme_err)?;
            if idx == self.role || slots[idx].is_some() || msg.payload.len() != expected_len {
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

    /// Complete Keccak round `round` from the peers' openings: reconstruct
    /// the public `d`, `e`, record the opening and own MAC shares in the
    /// batch MAC-check transcript, and recombine the output state share.
    fn complete_round(&mut self, round: usize, incoming: &[Message]) -> Result<()> {
        let payloads = self.peer_payloads(incoming, OPEN_BYTES)?;
        let mut d = self.own_d;
        let mut e = self.own_e;
        for (q, payload) in payloads.iter().enumerate() {
            if q == self.role {
                continue;
            }
            let (dq, eq) = parse_opens(payload)?;
            for idx in 0..KECCAK_LANES {
                d[idx] ^= dq[idx];
                e[idx] ^= eq[idx];
            }
        }
        for idx in 0..KECCAK_LANES {
            self.transcript_vals.push(d[idx]);
            self.transcript_macs.push(self.d_own_macs[idx]);
            self.transcript_vals.push(e[idx]);
            self.transcript_macs.push(self.e_own_macs[idx]);
        }
        let mut next = [AuthLane::default(); KECCAK_LANES];
        for idx in 0..KECCAK_LANES {
            let t = &self.triples[round * KECCAK_LANES + idx];
            let z = t.and_share(d[idx], e[idx], self.role == 0, self.alpha);
            next[idx] = self.b_state[idx].xor(&z);
        }
        apply_iota(&mut next, self.role, self.alpha, round);
        self.state = next;
        Ok(())
    }

    fn verification_phase(&self) -> usize {
        if self.open_lanes == 0 {
            KECCAK_ROUNDS + 1
        } else {
            KECCAK_ROUNDS + 2
        }
    }

    fn session_rounds(&self) -> usize {
        if self.open_lanes == 0 {
            SESSION_ROUNDS
        } else {
            OPEN_SESSION_ROUNDS
        }
    }

    fn step(&mut self, incoming: &[Message]) -> Result<RoundResult> {
        let phase = usize::from(self.phase);
        if phase == 0 {
            self.begin_round(0);
            Ok(self.broadcast(1, self.encode_own_opens()))
        } else if phase < KECCAK_ROUNDS {
            self.complete_round(phase - 1, incoming)?;
            self.begin_round(phase);
            Ok(self.broadcast(phase as u8 + 1, self.encode_own_opens()))
        } else if phase == KECCAK_ROUNDS {
            self.complete_round(KECCAK_ROUNDS - 1, incoming)?;
            if self.open_lanes == 0 {
                self.sigma =
                    mac_check_sigma(&self.transcript_vals, &self.transcript_macs, self.alpha);
                Ok(self.broadcast((KECCAK_ROUNDS + 1) as u8, self.sigma.to_le_bytes().to_vec()))
            } else {
                // Open the requested output lanes: broadcast own value shares.
                let mut payload = Vec::with_capacity(self.open_lanes * 8);
                self.own_out_vals.clear();
                self.out_own_macs.clear();
                for idx in 0..self.open_lanes {
                    payload.extend_from_slice(&self.state[idx].val.to_le_bytes());
                    self.own_out_vals.push(self.state[idx].val);
                    self.out_own_macs.push(self.state[idx].macs);
                }
                Ok(self.broadcast((KECCAK_ROUNDS + 1) as u8, payload))
            }
        } else if self.open_lanes > 0 && phase == KECCAK_ROUNDS + 1 {
            // Reconstruct the opened output words, extend the MAC-check
            // transcript with them and send the check contribution.
            let payloads = self.peer_payloads(incoming, self.open_lanes * 8)?;
            let mut words = self.own_out_vals.clone();
            for (q, payload) in payloads.iter().enumerate() {
                if q == self.role {
                    continue;
                }
                for (idx, word) in words.iter_mut().enumerate() {
                    let share = u64::from_le_bytes(
                        payload[idx * 8..(idx + 1) * 8]
                            .try_into()
                            .map_err(|_| scheme_err())?,
                    );
                    *word ^= share;
                }
            }
            for idx in 0..self.open_lanes {
                self.transcript_vals.push(words[idx]);
                self.transcript_macs.push(self.out_own_macs[idx]);
            }
            self.opened_output = words;
            self.sigma = mac_check_sigma(&self.transcript_vals, &self.transcript_macs, self.alpha);
            Ok(self.broadcast((KECCAK_ROUNDS + 2) as u8, self.sigma.to_le_bytes().to_vec()))
        } else if phase == self.verification_phase() {
            let payloads = self.peer_payloads(incoming, SIGMA_BYTES)?;
            let mut sigmas = vec![0u64; self.roster.len()];
            for (q, payload) in payloads.iter().enumerate() {
                if q == self.role {
                    sigmas[q] = self.sigma;
                } else {
                    sigmas[q] = u64::from_le_bytes(
                        payload.as_slice().try_into().map_err(|_| scheme_err())?,
                    );
                }
            }
            match check_sigma_line(&sigmas) {
                Ok(()) => {
                    self.done = true;
                    Ok(RoundResult::done())
                }
                Err(offender) => Err(mac_abort(offender)),
            }
        } else {
            Err(scheme_err())
        }
    }
}

impl SessionImpl for SpdzKeccakSession {
    fn round(&mut self, incoming: &[Message]) -> Result<RoundResult> {
        let res = self.step(incoming)?;
        if usize::from(self.phase) < self.session_rounds() {
            self.phase += 1;
        }
        Ok(res)
    }

    fn result(&self) -> Result<Vec<u8>> {
        if !self.done {
            return Err(crate::error::SessionNotCompleteSnafu {}.build());
        }
        let mut out = encode_state_share(&self.state);
        for word in &self.opened_output {
            out.extend_from_slice(&word.to_le_bytes());
        }
        Ok(out)
    }

    fn destroy(&mut self) {
        for lane in &mut self.state {
            lane.zeroize();
        }
        for lane in &mut self.b_state {
            lane.zeroize();
        }
        for t in &mut self.triples {
            t.zeroize();
        }
        self.alpha = 0;
        self.sigma = 0;
        self.own_d = [0u64; KECCAK_LANES];
        self.own_e = [0u64; KECCAK_LANES];
        self.d_own_macs = [[0u64; 64]; KECCAK_LANES];
        self.e_own_macs = [[0u64; 64]; KECCAK_LANES];
        self.own_out_vals.clear();
        self.opened_output.clear();
        for m in &mut self.out_own_macs {
            m.zeroize();
        }
        self.out_own_macs.clear();
        self.transcript_vals.clear();
        for m in &mut self.transcript_macs {
            m.zeroize();
        }
        self.transcript_macs.clear();
    }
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

    /// Build the `n` session input blobs for plaintext `state` under a fresh
    /// trusted dealer (degree-1 alpha + `KECCAK_TRIPLES` triples), returning
    /// the blobs and the per-party alpha shares.
    fn dealer_blobs(state: &[u64; KECCAK_LANES], n: usize) -> (Vec<Vec<u8>>, Vec<u64>) {
        let pre = trusted_preprocessing(n, KECCAK_TRIPLES).expect("preprocessing");
        let lanes = share_lanes_trusted(pre.alpha, n, state).expect("state shares");
        let blobs = (0..n)
            .map(|p| {
                let mut state_share = [AuthLane::default(); KECCAK_LANES];
                for (idx, lane) in state_share.iter_mut().enumerate() {
                    *lane = lanes[p][idx];
                }
                encode_party_blob(&state_share, &pre.triples[p], pre.alpha_shares[p]).expect("blob")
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

    fn sample_state() -> [u64; KECCAK_LANES] {
        let mut raw = [0u8; KECCAK_LANES * 8];
        getrandom::fill(&mut raw).expect("rng");
        let mut state = [0u64; KECCAK_LANES];
        for (idx, lane) in state.iter_mut().enumerate() {
            *lane = u64::from_le_bytes(raw[idx * 8..(idx + 1) * 8].try_into().expect("8B"));
        }
        state
    }

    fn reference_keccak(state: &[u64; KECCAK_LANES]) -> [u64; KECCAK_LANES] {
        let mut out = *state;
        keccak::Keccak::new().with_f1600(|f| f(&mut out));
        out
    }

    #[test]
    fn scheme_is_registered_as_setup() {
        let scheme = crate::registry::find(SCHEME_NAME).expect("registered");
        assert_eq!(scheme.kind(), TcSchemeKind::Setup);
    }

    #[test]
    fn spdz_keccak_session_matches_plain_keccak_for_two_parties() {
        let state = sample_state();
        let expected = reference_keccak(&state);
        let (blobs, _) = dealer_blobs(&state, 2);
        let mut sessions = create_sessions(&blobs);
        assert!(
            drive(&mut sessions, SESSION_ROUNDS).is_none(),
            "honest run must not fail"
        );
        assert!(sessions.iter().all(Session::is_complete));
        let s0 = decode_state_share(&sessions[0].result().expect("s0")).expect("lane");
        let s1 = decode_state_share(&sessions[1].result().expect("s1")).expect("lane");
        for idx in 0..KECCAK_LANES {
            assert_eq!(s0[idx].val ^ s1[idx].val, expected[idx], "lane {idx}");
        }
    }

    #[test]
    fn spdz_keccak_session_runs_three_parties() {
        let state = sample_state();
        let expected = reference_keccak(&state);
        let (blobs, _) = dealer_blobs(&state, 3);
        let mut sessions = create_sessions(&blobs);
        assert!(
            drive(&mut sessions, SESSION_ROUNDS).is_none(),
            "honest run must not fail"
        );
        assert!(sessions.iter().all(Session::is_complete));
        let shares: Vec<[AuthLane; KECCAK_LANES]> = sessions
            .iter()
            .map(|s| decode_state_share(&s.result().expect("result")).expect("lane"))
            .collect();
        for idx in 0..KECCAK_LANES {
            let mut v = 0u64;
            for sh in &shares {
                v ^= sh[idx].val;
            }
            assert_eq!(v, expected[idx], "lane {idx}");
        }
    }

    #[test]
    fn tampered_open_aborts_without_attribution() {
        let state = sample_state();
        let (blobs, _) = dealer_blobs(&state, 3);
        let mut sessions = create_sessions(&blobs);
        // Drive by hand so party 2's first round message can be tampered.
        let ids: Vec<String> = (0..3).map(|i| format!("p{i}")).collect();
        let mut outgoing: Vec<Vec<Message>> = vec![Vec::new(); 3];
        let mut stopped_err = None;
        for round in 1..=SESSION_ROUNDS {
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
        for cheater in 0..3usize {
            let state = sample_state();
            let (mut blobs, _) = dealer_blobs(&state, 3);
            // Corrupt one MAC share in the cheater's blob: the `a` lane MAC
            // of round 23's first triple (the last transcript entry pair).
            // Values are untouched, so only this party's sigma is wrong.
            let triple_offset = STATE_SHARE_BYTES + 23 * KECCAK_LANES * TRIPLE_BYTES;
            let lane_mac_offset = triple_offset + 8;
            blobs[cheater][lane_mac_offset] ^= 1;
            let mut sessions = create_sessions(&blobs);
            let err = drive(&mut sessions, SESSION_ROUNDS).expect("cheater must be caught");
            assert_eq!(
                mac_check_failed_parties(&err),
                Some(vec![cheater]),
                "cheater {cheater} identified"
            );
        }
    }

    #[test]
    fn two_party_mac_corruption_aborts_without_attribution() {
        let state = sample_state();
        let (mut blobs, _) = dealer_blobs(&state, 2);
        let triple_offset = STATE_SHARE_BYTES + 23 * KECCAK_LANES * TRIPLE_BYTES;
        blobs[1][triple_offset + 8] ^= 1;
        let mut sessions = create_sessions(&blobs);
        let err = drive(&mut sessions, SESSION_ROUNDS).expect("corruption must abort");
        assert_eq!(mac_check_failed_parties(&err), Some(Vec::new()));
    }

    #[test]
    fn malformed_blob_and_party_count_are_rejected() {
        let state = sample_state();
        let (blobs, _) = dealer_blobs(&state, 2);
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
        // Missing peer message fails the first completion round.
        let mut sessions = create_sessions(&blobs);
        assert!(sessions[0].round_step(&[]).is_ok());
        assert!(sessions[0].round_step(&[]).is_err());
    }

    #[test]
    fn opened_output_lanes_match_plain_keccak_for_two_and_three_parties() {
        let state = sample_state();
        let expected = reference_keccak(&state);
        for n in [2usize, 3] {
            let (blobs, _) = dealer_blobs(&state, n);
            let mut sessions = create_sessions_with_message(&blobs, Some(vec![2]));
            assert!(
                drive(&mut sessions, OPEN_SESSION_ROUNDS).is_none(),
                "honest opened run (n={n})"
            );
            assert!(sessions.iter().all(Session::is_complete));
            let mut reconstructed = [0u64; KECCAK_LANES];
            for sess in &sessions {
                let (share, opened) =
                    decode_result(&sess.result().expect("result")).expect("decode result");
                assert_eq!(opened.len(), 2);
                assert_eq!(opened[0], expected[0], "opened lane 0 (n={n})");
                assert_eq!(opened[1], expected[1], "opened lane 1 (n={n})");
                for (idx, lane) in share.iter().enumerate() {
                    reconstructed[idx] ^= lane.val;
                }
            }
            assert_eq!(reconstructed, expected, "output state (n={n})");
        }
    }

    #[test]
    fn tampered_output_opening_aborts_without_attribution() {
        let state = sample_state();
        let (blobs, _) = dealer_blobs(&state, 3);
        let mut sessions = create_sessions_with_message(&blobs, Some(vec![2]));
        let ids: Vec<String> = (0..3).map(|i| format!("p{i}")).collect();
        let mut outgoing: Vec<Vec<Message>> = vec![Vec::new(); 3];
        let mut stopped_err = None;
        for round in 1..=OPEN_SESSION_ROUNDS {
            let mut incoming: Vec<Vec<Message>> = vec![Vec::new(); 3];
            for (sender, outs) in outgoing.iter().enumerate() {
                for m in outs {
                    let mut m = m.clone();
                    // Party 2's output-opening broadcast (emitted in phase 24,
                    // 16 bytes for two lanes) is forwarded during round 26.
                    if round == 26 && sender == 2 && m.payload.len() == 16 {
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
        let err = stopped_err.expect("tampered output opening must abort");
        assert_eq!(mac_check_failed_parties(&err), Some(Vec::new()));
    }

    #[test]
    fn invalid_open_lane_config_is_rejected() {
        let state = sample_state();
        let (blobs, _) = dealer_blobs(&state, 2);
        let parties = roster(2);
        for bad in [vec![1u8, 2], vec![26], vec![255]] {
            let res = Session::create(&SessionParams {
                scheme: SCHEME_NAME.to_string(),
                parties: parties.clone(),
                threshold: 2,
                this_party_idx: 0,
                local_share: Some(Share::new(SCHEME_NAME, blobs[0].clone())),
                message: Some(bad),
            });
            assert!(res.is_err(), "invalid open-lane config must be rejected");
        }
        // Zero lanes is accepted and behaves like no opening requested.
        let mut sessions = create_sessions_with_message(&blobs, Some(vec![0]));
        assert!(drive(&mut sessions, SESSION_ROUNDS).is_none());
        assert!(sessions.iter().all(Session::is_complete));
    }
}
