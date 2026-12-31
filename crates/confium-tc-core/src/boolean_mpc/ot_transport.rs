//! Transport-driven two-party OT preprocessing (#766).
//!
//! [`super::ot`] computes both parties' views in one process: the
//! [`super::ot::TwoPartyOtPreprocessor`] and the `from_two_party_ot` consumers
//! evaluate both sides of every IKNP/COT exchange locally. This module exposes
//! the same two-party preprocessing protocol as a per-party state machine
//! whose only communication is a sequence of serializable round messages
//! ([`TwoPartyOtMessage`]) — the IKNP/base-OT rounds ([`IkmpMsg1`] through [`IkmpMsg4`],
//! which carry the Chou–Orlandi base-OT payloads) plus the value-share
//! opening of OT-authenticated inputs — carried over any [`OtRoundChannel`]
//! (e.g. a `confium-net-noise` connection, as exercised by the
//! `confium-it` loopback noise e2e test).
//!
//! The n-party [`super::ot_n::PairwiseOtRound`] bundles all four IKNP
//! messages of one ordered pair as computed in-process; this module instead
//! carries each party's own half of the exchange over [`OtRoundChannel`].
//!
//! # Per-party key shares
//!
//! Each [`TwoPartyOtParty`] holds only its own MAC key shares: `Δ_p` for the
//! Boolean `GF(2^64)` domain (`α = Δ0 ⊕ Δ1`) and `Δ_p` for the `Z_q` domain
//! (`α_q = Δ0 + Δ1`). Neither party ever sees the global `α` / `α_q` or its
//! peer's key share; the degree-1 alpha shares consumed by the SPDZ contexts
//! ([`TwoPartyOtParty::boolean_alpha_share`] /
//! [`TwoPartyOtParty::zq_alpha_share`]) are derived locally from `Δ_p`.
//!
//! # Round schedule
//!
//! Both parties call the same request method in the same order (e.g.
//! [`TwoPartyOtParty::triples`]); the request fixes a deterministic sequence
//! of IKNP instances, each exchanged as the four [`TwoPartyOtMessage`] rounds
//! `Round1` (receiver → sender), `Round2` (sender → receiver), `Round3`
//! (receiver → sender), `Round4` (sender → receiver) in strict lockstep.
//! Requests shorter than [`MIN_IKNP_OTS`] pad their IKNP instances with
//! random OTs exactly like the in-process helpers and truncate the outputs,
//! so both sides agree on the padded instance size without extra messaging.
//!
//! OT-authenticated inputs (owned Boolean lanes and owned `Z_q` values) add
//! one opening exchange after their bidirectional COT: the non-owner sends
//! its mask value share to the owner ([`TwoPartyOtMessage::OpenLaneMask`] /
//! [`TwoPartyOtMessage::OpenZqMask`]) and the owner returns the public
//! one-time-padded difference `e` ([`TwoPartyOtMessage::OpenLaneDifference`] /
//! [`TwoPartyOtMessage::OpenZqDifference`]). Only value shares are opened —
//! never MAC shares or key shares; this matches the in-process construction,
//! where `e = w ⊕ r` is the public difference against the fresh COT
//! authenticated mask bits `[r]`.
//!
//! # Outputs and security
//!
//! Every method returns this party's own share rows in the same layout the
//! in-process helpers produce
//! ([`AuthLaneBeaverShare`], [`AuthDaBitShare`], [`AuthLane`], [`ZqAuth`]),
//! so a party can feed its rows directly into a session input blob or a
//! two-party context once both parties' rows are combined by the consumer
//! (see the e2e tests). The cryptographic equations are identical to
//! [`super::ot`] (`authenticated_bits_two_party_with_key`,
//! `authenticated_and_two_party`, `authenticated_dabits_two_party_with_key`,
//! `authenticate_owned_lanes_two_party_with_key`,
//! `authenticate_owned_zq_two_party_with_key`); the only difference is that
//! each party evaluates its own view from its local shares and the received
//! rounds. Active malicious-receiver detection is the sender-side ALSZ15
//! consistency check inside [`IkmpSender::handle_msg3`].

use serde::{Deserialize, Serialize};

use super::ot::{
    AuthBitShare, AuthDaBitShare, IkmpMsg1, IkmpMsg2, IkmpMsg3, IkmpMsg4, IkmpReceiver, IkmpSender,
    MIN_IKNP_OTS, SEED_BYTES,
};
use super::ot_error::{OtError, Result};
use super::spdz::{AuthLane, AuthLaneBeaverShare, gf2_64_inv, gf2_64_mul};
use super::zq_spdz::{ZqAuth, add_mod as zq_add, mul_mod as zq_mul, sub_mod as zq_sub};

/// One wire message of the transport-driven two-party OT preprocessing
/// protocol (#766).
///
/// The four IKNP rounds carry the base-OT payloads (round 1: κ base-OT
/// commitments, round 2: κ base-OT choice points, round 3: seed ciphertexts,
/// `u` columns and the ALSZ15 consistency check, round 4: the masked message
/// pairs) — the same [`IkmpMsg1`]..[`IkmpMsg4`] structures the in-process
/// stack exposes. The `Open*` variants carry the public value-share opening
/// of OT-authenticated inputs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TwoPartyOtMessage {
    /// IKNP/base-OT round 1 (future OT receiver → future OT sender).
    Round1(IkmpMsg1),
    /// IKNP/base-OT round 2 (future OT sender → future OT receiver).
    Round2(IkmpMsg2),
    /// IKNP/base-OT round 3 (future OT receiver → future OT sender).
    Round3(IkmpMsg3),
    /// IKNP/base-OT round 4 (future OT sender → future OT receiver).
    Round4(IkmpMsg4),
    /// Non-owner's Boolean mask value share, sent to the owner of an
    /// OT-authenticated Boolean input.
    OpenLaneMask(Vec<u64>),
    /// Owner's one-time-padded Boolean difference `e = w ⊕ r`, sent back to
    /// the non-owner.
    OpenLaneDifference(Vec<u64>),
    /// Non-owner's `Z_q` mask value share, sent to the owner of an
    /// OT-authenticated `Z_q` input.
    OpenZqMask(Vec<u32>),
    /// Owner's one-time-padded `Z_q` difference `e = w − r (mod q)`, sent
    /// back to the non-owner.
    OpenZqDifference(Vec<u32>),
}

/// Serialize a [`TwoPartyOtMessage`] into a compact length-prefixed binary
/// encoding for an [`OtRoundChannel`] (one tag byte, then fixed-width
/// integers and length-prefixed byte vectors; no JSON number expansion, so a
/// round-3 message stays well below the 8 MiB `confium-net-noise` frame
/// limit at the streaming batch sizes).
///
/// # Errors
///
/// Returns [`OtError::InvalidMessage`] if serialization fails.
pub fn encode_two_party_ot_round(message: &TwoPartyOtMessage) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let tag = |out: &mut Vec<u8>, t: u8| out.push(t);
    let bytes = |out: &mut Vec<u8>, b: &[u8]| {
        out.extend_from_slice(
            &u32::try_from(b.len())
                .expect("OT round field length fits u32")
                .to_le_bytes(),
        );
        out.extend_from_slice(b);
    };
    let byte_vecs = |out: &mut Vec<u8>, v: &[Vec<u8>]| {
        out.extend_from_slice(
            &u32::try_from(v.len())
                .expect("OT round vector length fits u32")
                .to_le_bytes(),
        );
        for b in v {
            bytes(out, b);
        }
    };
    match message {
        TwoPartyOtMessage::Round1(m) => {
            tag(&mut out, 0);
            byte_vecs(&mut out, &m.a_pubs);
        }
        TwoPartyOtMessage::Round2(m) => {
            tag(&mut out, 1);
            byte_vecs(&mut out, &m.b_pubs);
        }
        TwoPartyOtMessage::Round3(m) => {
            tag(&mut out, 2);
            out.extend_from_slice(
                &u32::try_from(m.seed_cts.len())
                    .expect("OT round vector length fits u32")
                    .to_le_bytes(),
            );
            for (c0, c1) in &m.seed_cts {
                bytes(&mut out, c0);
                bytes(&mut out, c1);
            }
            byte_vecs(&mut out, &m.u_cols);
            bytes(&mut out, &m.consistency);
        }
        TwoPartyOtMessage::Round4(m) => {
            tag(&mut out, 3);
            byte_vecs(&mut out, &m.y0);
            byte_vecs(&mut out, &m.y1);
        }
        TwoPartyOtMessage::OpenLaneMask(v) | TwoPartyOtMessage::OpenLaneDifference(v) => {
            tag(
                &mut out,
                if matches!(message, TwoPartyOtMessage::OpenLaneMask(_)) {
                    4
                } else {
                    5
                },
            );
            out.extend_from_slice(
                &u32::try_from(v.len())
                    .expect("OT round vector length fits u32")
                    .to_le_bytes(),
            );
            for x in v {
                out.extend_from_slice(&x.to_le_bytes());
            }
        }
        TwoPartyOtMessage::OpenZqMask(v) | TwoPartyOtMessage::OpenZqDifference(v) => {
            tag(
                &mut out,
                if matches!(message, TwoPartyOtMessage::OpenZqMask(_)) {
                    6
                } else {
                    7
                },
            );
            out.extend_from_slice(
                &u32::try_from(v.len())
                    .expect("OT round vector length fits u32")
                    .to_le_bytes(),
            );
            for x in v {
                out.extend_from_slice(&x.to_le_bytes());
            }
        }
    }
    Ok(out)
}

/// Deserialize a [`TwoPartyOtMessage`] from the compact binary encoding
/// produced by [`encode_two_party_ot_round`].
///
/// # Errors
///
/// Returns [`OtError::InvalidMessage`] for malformed bytes.
pub fn decode_two_party_ot_round(bytes: &[u8]) -> Result<TwoPartyOtMessage> {
    struct Cursor<'a> {
        buf: &'a [u8],
        pos: usize,
    }
    impl<'a> Cursor<'a> {
        fn take(&mut self, n: usize) -> Result<&'a [u8]> {
            let end = self
                .pos
                .checked_add(n)
                .ok_or(OtError::InvalidMessage("malformed OT round message"))?;
            if end > self.buf.len() {
                return Err(OtError::InvalidMessage("malformed OT round message"));
            }
            let slice = &self.buf[self.pos..end];
            self.pos = end;
            Ok(slice)
        }
        fn u32(&mut self) -> Result<u32> {
            Ok(u32::from_le_bytes(self.take(4)?.try_into().map_err(
                |_| OtError::InvalidMessage("malformed OT round message"),
            )?))
        }
        fn u64(&mut self) -> Result<u64> {
            Ok(u64::from_le_bytes(self.take(8)?.try_into().map_err(
                |_| OtError::InvalidMessage("malformed OT round message"),
            )?))
        }
        fn bytes(&mut self) -> Result<Vec<u8>> {
            let len = self.u32()? as usize;
            Ok(self.take(len)?.to_vec())
        }
        fn byte_vecs(&mut self) -> Result<Vec<Vec<u8>>> {
            let n = self.u32()? as usize;
            let mut out = Vec::new();
            for _ in 0..n {
                out.push(self.bytes()?);
            }
            Ok(out)
        }
    }
    let mut cur = Cursor { buf: bytes, pos: 0 };
    let tag = *cur
        .take(1)?
        .first()
        .ok_or(OtError::InvalidMessage("malformed OT round message"))?;
    let message = match tag {
        0 => TwoPartyOtMessage::Round1(IkmpMsg1 {
            a_pubs: cur.byte_vecs()?,
        }),
        1 => TwoPartyOtMessage::Round2(IkmpMsg2 {
            b_pubs: cur.byte_vecs()?,
        }),
        2 => {
            let n = cur.u32()? as usize;
            let mut seed_cts = Vec::new();
            for _ in 0..n {
                seed_cts.push((cur.bytes()?, cur.bytes()?));
            }
            TwoPartyOtMessage::Round3(IkmpMsg3 {
                seed_cts,
                u_cols: cur.byte_vecs()?,
                consistency: cur.bytes()?,
            })
        }
        3 => TwoPartyOtMessage::Round4(IkmpMsg4 {
            y0: cur.byte_vecs()?,
            y1: cur.byte_vecs()?,
        }),
        4 | 5 => {
            let n = cur.u32()? as usize;
            let mut v = Vec::new();
            for _ in 0..n {
                v.push(cur.u64()?);
            }
            if tag == 4 {
                TwoPartyOtMessage::OpenLaneMask(v)
            } else {
                TwoPartyOtMessage::OpenLaneDifference(v)
            }
        }
        6 | 7 => {
            let n = cur.u32()? as usize;
            let mut v = Vec::new();
            for _ in 0..n {
                v.push(cur.u32()?);
            }
            if tag == 6 {
                TwoPartyOtMessage::OpenZqMask(v)
            } else {
                TwoPartyOtMessage::OpenZqDifference(v)
            }
        }
        _ => return Err(OtError::InvalidMessage("malformed OT round message")),
    };
    if cur.pos != cur.buf.len() {
        return Err(OtError::InvalidMessage(
            "trailing bytes in OT round message",
        ));
    }
    Ok(message)
}

/// Byte-message channel carrying the round messages of one two-party OT
/// preprocessing exchange: each `send`/`recv` carries one JSON-serialized
/// [`TwoPartyOtMessage`] (see [`encode_two_party_ot_round`] /
/// [`decode_two_party_ot_round`]).
///
/// A connected `confium-net-noise` transport, an in-process duplex channel or
/// any reliable ordered message transport can implement this trait. The
/// protocol only ever sends in strict alternation with its peer, one message
/// per call.
pub trait OtRoundChannel {
    /// Send one encoded [`TwoPartyOtMessage`] to the peer.
    ///
    /// # Errors
    ///
    /// Propagates transport failures as [`OtError::Transport`].
    fn send(&mut self, message: &[u8]) -> Result<()>;
    /// Receive the peer's next encoded [`TwoPartyOtMessage`].
    ///
    /// # Errors
    ///
    /// Propagates transport failures as [`OtError::Transport`].
    fn recv(&mut self) -> Result<Vec<u8>>;
}

/// One party's state in the transport-driven two-party OT preprocessing
/// protocol (#766).
///
/// `role` is the party index (`0` or `1`); the state holds only this party's
/// Boolean MAC key share `Δ_p` (`alpha = Δ0 ⊕ Δ1`) and `Z_q` key share `Δ_p`
/// (`alpha_q = Δ0 + Δ1`). The request methods run the same lockstep message
/// exchange on both peers and return this party's output rows.
pub struct TwoPartyOtParty {
    role: usize,
    modulus: u32,
    delta: u64,
    zq_delta: u32,
}

impl TwoPartyOtParty {
    /// Create the party `role` (`0` or `1`) with fresh random local key
    /// shares modulo the odd `modulus`.
    ///
    /// # Errors
    ///
    /// Returns [`OtError::InvalidMessage`] for a role outside `{0, 1}` or a
    /// zero/even modulus, or [`OtError::Randomness`] on RNG failure.
    pub fn new(role: usize, modulus: u32) -> Result<Self> {
        if role >= 2 {
            return Err(OtError::InvalidMessage("two-party OT role must be 0 or 1"));
        }
        if modulus < 3 || modulus.is_multiple_of(2) {
            return Err(OtError::InvalidMessage("daBit modulus must be odd >= 3"));
        }
        let mut buf = [0u8; 12];
        random_bytes(&mut buf)?;
        let delta = u64::from_le_bytes(buf[..8].try_into().expect("8B"));
        let zq_delta = u32::from_le_bytes(buf[8..].try_into().expect("4B")) % modulus;
        Ok(Self {
            role,
            modulus,
            delta,
            zq_delta,
        })
    }

    /// This party's roster index (`0` or `1`).
    #[must_use]
    pub const fn role(&self) -> usize {
        self.role
    }

    /// The `Z_q` modulus this party generates daBits and owned-input shares
    /// modulo.
    #[must_use]
    pub const fn modulus(&self) -> u32 {
        self.modulus
    }

    /// This party's Boolean `GF(2^64)` MAC key share `Δ_p`.
    #[must_use]
    pub const fn delta_share(&self) -> u64 {
        self.delta
    }

    /// This party's `Z_q` MAC key share `Δ_p`.
    #[must_use]
    pub const fn zq_delta_share(&self) -> u32 {
        self.zq_delta
    }

    /// This party's degree-1 Boolean alpha share (`α0 = (3/2)Δ0`,
    /// `α1 = 3Δ1`) for the SPDZ lane layout.
    #[must_use]
    pub fn boolean_alpha_share(&self) -> u64 {
        if self.role == 0 {
            let three_halves = gf2_64_mul(3, gf2_64_inv(2));
            gf2_64_mul(three_halves, self.delta)
        } else {
            gf2_64_mul(3, self.delta)
        }
    }

    /// This party's degree-1 `Z_q` alpha share (`α0 = Δ0/2`,
    /// `α1 = −Δ1`, so `2α0 − α1 = Δ0 + Δ1 = α_q`).
    #[must_use]
    pub fn zq_alpha_share(&self) -> u32 {
        let inv2 = self.modulus.div_ceil(2);
        if self.role == 0 {
            zq_mul(inv2, self.zq_delta, self.modulus)
        } else {
            zq_sub(0, self.zq_delta, self.modulus)
        }
    }

    /// Generate `triple_words` 64-lane authenticated Boolean Beaver triples
    /// from the transport-mediated two-party OT exchange; returns this
    /// party's own triple rows.
    ///
    /// The peer must issue the same request with the same `triple_words` in
    /// lockstep.
    ///
    /// # Errors
    ///
    /// Propagates [`OtError`] from the OT rounds or the channel.
    pub fn triples(
        &mut self,
        triple_words: usize,
        channel: &mut dyn OtRoundChannel,
    ) -> Result<Vec<AuthLaneBeaverShare>> {
        if triple_words == 0 {
            return Ok(Vec::new());
        }
        let lanes = triple_words * 64;
        let bits = authenticated_bits(self.role, self.delta, 2 * lanes, channel)?;
        let (a_bits, b_bits) = bits.split_at(lanes);
        let three_delta = gf2_64_mul(3, self.delta);
        let c_bits = if self.role == 0 {
            // val OTs (P0 sender): (0, b0) with P1 choice a1, (0, a0) with P1
            // choice b1.
            let zero1 = [0u8];
            let mut val_pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(2 * lanes);
            for g in 0..lanes {
                val_pairs.push((zero1.to_vec(), vec![u8::from(b_bits[g].bit)]));
                val_pairs.push((zero1.to_vec(), vec![u8::from(a_bits[g].bit)]));
            }
            iknp_send(1, &val_pairs, channel)?;
            // mac0 OTs (P0 sender): 3Δ0 terms with P1 choices
            // (a1∧b1, b1, a1).
            let zero8 = [0u8; 8];
            let mut mac0_pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(3 * lanes);
            for g in 0..lanes {
                let a0 = a_bits[g].bit;
                let b0 = b_bits[g].bit;
                mac0_pairs.push((zero8.to_vec(), three_delta.to_le_bytes().to_vec()));
                mac0_pairs.push((
                    zero8.to_vec(),
                    if a0 { three_delta } else { 0 }.to_le_bytes().to_vec(),
                ));
                mac0_pairs.push((
                    zero8.to_vec(),
                    if b0 { three_delta } else { 0 }.to_le_bytes().to_vec(),
                ));
            }
            iknp_send(8, &mac0_pairs, channel)?;
            // mac1 OTs (P1 sender): P0 receiver with choices
            // (a0∧b0, a0, b0).
            let mut choices = Vec::with_capacity(3 * lanes);
            for g in 0..lanes {
                choices.push(a_bits[g].bit & b_bits[g].bit);
                choices.push(a_bits[g].bit);
                choices.push(b_bits[g].bit);
            }
            let (_, mac1_msgs) = iknp_receive(8, 3 * lanes, Some(&choices), channel)?;
            let inv2 = gf2_64_inv(2);
            let mut c_bits = Vec::with_capacity(lanes);
            for g in 0..lanes {
                let c0 = a_bits[g].bit & b_bits[g].bit;
                let t_direct = if c0 { three_delta } else { 0 };
                let t6 = u64_from_msg(&mac1_msgs[3 * g])?;
                let t7 = u64_from_msg(&mac1_msgs[3 * g + 1])?;
                let t8 = u64_from_msg(&mac1_msgs[3 * g + 2])?;
                c_bits.push(AuthBitShare {
                    bit: c0,
                    mac: gf2_64_mul(inv2, t_direct ^ t6 ^ t7 ^ t8),
                });
            }
            c_bits
        } else {
            // val OTs (P0 sender): P1 receiver with choices (a1, b1).
            let mut val_choices = Vec::with_capacity(2 * lanes);
            for g in 0..lanes {
                val_choices.push(a_bits[g].bit);
                val_choices.push(b_bits[g].bit);
            }
            let (_, val_msgs) = iknp_receive(1, 2 * lanes, Some(&val_choices), channel)?;
            // mac0 OTs (P0 sender): P1 receiver with choices
            // (a1∧b1, b1, a1).
            let mut mac0_choices = Vec::with_capacity(3 * lanes);
            for g in 0..lanes {
                let a1 = a_bits[g].bit;
                let b1 = b_bits[g].bit;
                mac0_choices.push(a1 & b1);
                mac0_choices.push(b1);
                mac0_choices.push(a1);
            }
            let (_, mac0_msgs) = iknp_receive(8, 3 * lanes, Some(&mac0_choices), channel)?;
            // mac1 OTs (P1 sender): 3Δ1 terms with P0 choices
            // (a0∧b0, a0, b0).
            let zero8 = [0u8; 8];
            let mut mac1_pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(3 * lanes);
            for g in 0..lanes {
                let a1 = a_bits[g].bit;
                let b1 = b_bits[g].bit;
                mac1_pairs.push((zero8.to_vec(), three_delta.to_le_bytes().to_vec()));
                mac1_pairs.push((
                    zero8.to_vec(),
                    if b1 { three_delta } else { 0 }.to_le_bytes().to_vec(),
                ));
                mac1_pairs.push((
                    zero8.to_vec(),
                    if a1 { three_delta } else { 0 }.to_le_bytes().to_vec(),
                ));
            }
            iknp_send(8, &mac1_pairs, channel)?;
            let mut c_bits = Vec::with_capacity(lanes);
            for g in 0..lanes {
                let a1 = a_bits[g].bit;
                let b1 = b_bits[g].bit;
                let c1 = (a1 & b1) ^ msg_bit(&val_msgs[2 * g]) ^ msg_bit(&val_msgs[2 * g + 1]);
                let t_direct = if a1 & b1 { three_delta } else { 0 };
                let t3 = u64_from_msg(&mac0_msgs[3 * g])?;
                let t4 = u64_from_msg(&mac0_msgs[3 * g + 1])?;
                let t5 = u64_from_msg(&mac0_msgs[3 * g + 2])?;
                c_bits.push(AuthBitShare {
                    bit: c1,
                    mac: t_direct ^ t3 ^ t4 ^ t5,
                });
            }
            c_bits
        };
        Ok((0..triple_words)
            .map(|w| {
                let start = w * 64;
                let end = start + 64;
                AuthLaneBeaverShare {
                    a: pack_lane(&a_bits[start..end]),
                    b: pack_lane(&b_bits[start..end]),
                    c: pack_lane(&c_bits[start..end]),
                }
            })
            .collect())
    }

    /// Generate `count` authenticated daBits (Boolean and `Z_q` domains)
    /// through the transport-mediated two-party OT exchange; returns this
    /// party's own daBit shares.
    ///
    /// The peer must issue the same request with the same `count` in
    /// lockstep.
    ///
    /// # Errors
    ///
    /// Propagates [`OtError`] from the OT rounds or the channel.
    pub fn dabits(
        &mut self,
        count: usize,
        channel: &mut dyn OtRoundChannel,
    ) -> Result<Vec<AuthDaBitShare>> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let q = self.modulus;
        let bits = authenticated_bits(self.role, self.delta, count, channel)?;
        let inv2 = q.div_ceil(2);
        let mut out = Vec::with_capacity(count);
        if self.role == 0 {
            // OT 1 (P0 sender, P1 choice x1): delivers
            // a1 = x1·(1 − 2x0) mod q.
            let mut ot1_pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(count);
            for b in &bits {
                let m1 = if b.bit { q - 1 } else { 1 };
                ot1_pairs.push((0u32.to_le_bytes().to_vec(), m1.to_le_bytes().to_vec()));
            }
            iknp_send(4, &ot1_pairs, channel)?;
            // OT 2 (P1 sender, P0 choice x0): delivers Δ1·x0 to P0.
            let choices_x0: Vec<bool> = bits.iter().map(|b| b.bit).collect();
            let (_, cross0_msgs) = iknp_receive(4, count, Some(&choices_x0), channel)?;
            // OT 3 (P0 sender, P1 choice x1): delivers Δ0·a1 to P1.
            let mut ot3_pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(count);
            for b in &bits {
                let val = if b.bit {
                    zq_sub(0, self.zq_delta, q)
                } else {
                    self.zq_delta
                };
                ot3_pairs.push((0u32.to_le_bytes().to_vec(), val.to_le_bytes().to_vec()));
            }
            iknp_send(4, &ot3_pairs, channel)?;
            for (j, b) in bits.iter().enumerate() {
                let a0 = u32::from(b.bit);
                let direct0 = if b.bit { self.zq_delta } else { 0 };
                let cross0 = u32_from_msg(&cross0_msgs[j])?;
                let m0 = zq_mul(inv2, zq_add(direct0, cross0, q), q);
                out.push(AuthDaBitShare {
                    boolean: *b,
                    arith: ZqAuth { val: a0, mac: m0 },
                });
            }
        } else {
            // OT 1 (P0 sender, P1 choice x1).
            let choices_x1: Vec<bool> = bits.iter().map(|b| b.bit).collect();
            let (_, arith_msgs) = iknp_receive(4, count, Some(&choices_x1), channel)?;
            // OT 2 (P1 sender, P0 choice x0): constant pair
            // (0, Δ1).
            let d1_pair = (
                0u32.to_le_bytes().to_vec(),
                self.zq_delta.to_le_bytes().to_vec(),
            );
            let ot2_pairs = vec![d1_pair; count];
            iknp_send(4, &ot2_pairs, channel)?;
            // OT 3 (P0 sender, P1 choice x1).
            let choices_x1_3: Vec<bool> = bits.iter().map(|b| b.bit).collect();
            let (_, cross1_msgs) = iknp_receive(4, count, Some(&choices_x1_3), channel)?;
            for (j, b) in bits.iter().enumerate() {
                let a1 = u32_from_msg(&arith_msgs[j])?;
                let cross1 = u32_from_msg(&cross1_msgs[j])?;
                let m1_inside = zq_add(zq_mul(self.zq_delta, a1, q), cross1, q);
                let m1 = zq_sub(0, m1_inside, q);
                out.push(AuthDaBitShare {
                    boolean: *b,
                    arith: ZqAuth { val: a1, mac: m1 },
                });
            }
        }
        Ok(out)
    }

    /// OT-based authenticated Boolean input sharing of the 64-lane `words`
    /// owned by `owner` through the transport-mediated exchange; returns
    /// this party's own authenticated lane shares.
    ///
    /// The peer must issue the same request with the same `owner` and
    /// `words` in lockstep.
    ///
    /// # Errors
    ///
    /// Returns [`OtError::InvalidMessage`] for an `owner` outside the two
    /// parties, or propagates [`OtError`] from the OT rounds or the channel.
    pub fn authenticate_owned_lanes(
        &mut self,
        owner: usize,
        words: &[u64],
        channel: &mut dyn OtRoundChannel,
    ) -> Result<Vec<AuthLane>> {
        if owner >= 2 {
            return Err(OtError::InvalidMessage("owner out of range"));
        }
        if words.is_empty() {
            return Ok(Vec::new());
        }
        let lanes = words.len() * 64;
        let bits = authenticated_bits(self.role, self.delta, lanes, channel)?;
        let own_vals: Vec<u64> = (0..words.len())
            .map(|k| {
                let mut v = 0u64;
                for (lane, b) in bits[k * 64..(k + 1) * 64].iter().enumerate() {
                    if b.bit {
                        v |= 1u64 << lane;
                    }
                }
                v
            })
            .collect();
        let e_vals: Vec<u64> = if self.role == owner {
            let peer_vals = match recv_message(channel)? {
                TwoPartyOtMessage::OpenLaneMask(v) if v.len() == words.len() => v,
                _ => return Err(OtError::InvalidMessage("unexpected OT round message")),
            };
            let e: Vec<u64> = (0..words.len())
                .map(|k| words[k] ^ own_vals[k] ^ peer_vals[k])
                .collect();
            send_message(channel, &TwoPartyOtMessage::OpenLaneDifference(e.clone()))?;
            e
        } else {
            send_message(channel, &TwoPartyOtMessage::OpenLaneMask(own_vals.clone()))?;
            match recv_message(channel)? {
                TwoPartyOtMessage::OpenLaneDifference(v) if v.len() == words.len() => v,
                _ => return Err(OtError::InvalidMessage("unexpected OT round message")),
            }
        };
        let alpha_share = self.boolean_alpha_share();
        let mut out = Vec::with_capacity(words.len());
        for (k, &e) in e_vals.iter().enumerate() {
            let base = k * 64;
            let mut macs = [0u64; 64];
            for (lane, dst) in macs.iter_mut().enumerate() {
                let mut mac = bits[base + lane].mac;
                if (e >> lane) & 1 == 1 {
                    mac ^= alpha_share;
                }
                *dst = mac;
            }
            out.push(AuthLane {
                val: if self.role == 0 {
                    own_vals[k] ^ e
                } else {
                    own_vals[k]
                },
                macs,
            });
        }
        Ok(out)
    }

    /// OT-based authenticated `Z_q` input sharing of the `values` owned by
    /// `owner` modulo the party's odd `modulus` through the
    /// transport-mediated exchange; returns this party's own `Z_q`
    /// authenticated shares.
    ///
    /// The peer must issue the same request with the same `owner` and
    /// `values` in lockstep.
    ///
    /// # Errors
    ///
    /// Returns [`OtError::InvalidMessage`] for an `owner` outside the two
    /// parties, or propagates [`OtError`] from the OT rounds or the channel.
    pub fn authenticate_owned_zq(
        &mut self,
        owner: usize,
        values: &[u32],
        channel: &mut dyn OtRoundChannel,
    ) -> Result<Vec<ZqAuth>> {
        if owner >= 2 {
            return Err(OtError::InvalidMessage("owner out of range"));
        }
        if values.is_empty() {
            return Ok(Vec::new());
        }
        let q = self.modulus;
        let bits_per_value = (32 - q.leading_zeros()) as usize;
        let dabits = self.dabits(values.len() * bits_per_value, channel)?;
        let mut acc: Vec<ZqAuth> = Vec::with_capacity(values.len());
        for k in 0..values.len() {
            let mut a = ZqAuth::default();
            let mut weight: u64 = 1;
            for plane in 0..bits_per_value {
                let d = dabits[k * bits_per_value + plane];
                let w = weight as u32;
                a.val = zq_add(a.val, zq_mul(w, d.arith.val, q), q);
                a.mac = zq_add(a.mac, zq_mul(w, d.arith.mac, q), q);
                weight = (weight * 2) % u64::from(q);
            }
            acc.push(a);
        }
        let own_vals: Vec<u32> = acc.iter().map(|a| a.val).collect();
        let e_vals: Vec<u32> = if self.role == owner {
            let peer_vals = match recv_message(channel)? {
                TwoPartyOtMessage::OpenZqMask(v) if v.len() == values.len() => v,
                _ => return Err(OtError::InvalidMessage("unexpected OT round message")),
            };
            let e: Vec<u32> = (0..values.len())
                .map(|k| zq_sub(values[k] % q, zq_add(own_vals[k], peer_vals[k], q), q))
                .collect();
            send_message(channel, &TwoPartyOtMessage::OpenZqDifference(e.clone()))?;
            e
        } else {
            send_message(channel, &TwoPartyOtMessage::OpenZqMask(own_vals.clone()))?;
            match recv_message(channel)? {
                TwoPartyOtMessage::OpenZqDifference(v) if v.len() == values.len() => v,
                _ => return Err(OtError::InvalidMessage("unexpected OT round message")),
            }
        };
        let alpha_q = self.zq_alpha_share();
        let mut out = Vec::with_capacity(values.len());
        for (k, &e) in e_vals.iter().enumerate() {
            let mac = zq_add(acc[k].mac, zq_mul(alpha_q, e, q), q);
            let val = if self.role == 0 {
                zq_add(acc[k].val, e, q)
            } else {
                acc[k].val
            };
            out.push(ZqAuth { val, mac });
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// IKNP / COT round helpers
// ---------------------------------------------------------------------------

fn random_bytes(out: &mut [u8]) -> Result<()> {
    getrandom::fill(out).map_err(|e| OtError::Randomness(e.to_string()))
}

fn random_bits(count: usize) -> Result<Vec<bool>> {
    let mut packed = vec![0u8; count.div_ceil(8)];
    random_bytes(&mut packed)?;
    Ok((0..count)
        .map(|i| (packed[i / 8] >> (i % 8)) & 1 == 1)
        .collect())
}

fn delta_bytes(delta: u64) -> [u8; SEED_BYTES] {
    let mut out = [0u8; SEED_BYTES];
    out[..8].copy_from_slice(&delta.to_le_bytes());
    out
}

fn u64_from_msg(msg: &[u8]) -> Result<u64> {
    Ok(u64::from_le_bytes(msg.try_into().map_err(|_| {
        OtError::InvalidMessage("bad 64-bit OT payload")
    })?))
}

fn u32_from_msg(msg: &[u8]) -> Result<u32> {
    Ok(u32::from_le_bytes(msg.try_into().map_err(|_| {
        OtError::InvalidMessage("bad 32-bit OT payload")
    })?))
}

fn msg_bit(msg: &[u8]) -> bool {
    msg.first().copied().unwrap_or(0) & 1 == 1
}

fn pack_lane(bits: &[AuthBitShare]) -> AuthLane {
    let mut val = 0u64;
    let mut macs = [0u64; 64];
    for (lane, share) in bits.iter().enumerate() {
        if share.bit {
            val |= 1u64 << lane;
        }
        macs[lane] = share.mac;
    }
    AuthLane { val, macs }
}

fn send_message(channel: &mut dyn OtRoundChannel, message: &TwoPartyOtMessage) -> Result<()> {
    let bytes = encode_two_party_ot_round(message)?;
    channel.send(&bytes)
}

fn recv_message(channel: &mut dyn OtRoundChannel) -> Result<TwoPartyOtMessage> {
    let bytes = channel.recv()?;
    decode_two_party_ot_round(&bytes)
}

/// Run the sender side of one IKNP exchange (`n_ots = pairs.len()`) over the
/// channel: receives rounds 1 and 3, sends rounds 2 and 4. The sender's
/// pairs (and receiver choices) are padded to at least [`MIN_IKNP_OTS`]
/// with random OTs exactly like the in-process helpers.
fn iknp_send(
    l_bytes: usize,
    pairs: &[(Vec<u8>, Vec<u8>)],
    channel: &mut dyn OtRoundChannel,
) -> Result<()> {
    let n_ots = pairs.len();
    let total = n_ots.max(MIN_IKNP_OTS);
    let msg1 = match recv_message(channel)? {
        TwoPartyOtMessage::Round1(m) => m,
        _ => return Err(OtError::InvalidMessage("unexpected OT round message")),
    };
    let (mut sender, msg2) = IkmpSender::start(total, l_bytes, &msg1)?;
    send_message(channel, &TwoPartyOtMessage::Round2(msg2))?;
    let msg3 = match recv_message(channel)? {
        TwoPartyOtMessage::Round3(m) => m,
        _ => return Err(OtError::InvalidMessage("unexpected OT round message")),
    };
    sender.handle_msg3(&msg3)?;
    if total == n_ots {
        let msg4 = sender.mask(pairs)?;
        send_message(channel, &TwoPartyOtMessage::Round4(msg4))?;
    } else {
        let mut padded = Vec::with_capacity(total);
        padded.extend_from_slice(pairs);
        for _ in n_ots..total {
            let mut m0 = vec![0u8; l_bytes];
            let mut m1 = vec![0u8; l_bytes];
            random_bytes(&mut m0)?;
            random_bytes(&mut m1)?;
            padded.push((m0, m1));
        }
        let msg4 = sender.mask(&padded)?;
        send_message(channel, &TwoPartyOtMessage::Round4(msg4))?;
    }
    Ok(())
}

/// Run the receiver side of one IKNP exchange over the channel: sends rounds
/// 1 and 3, receives rounds 2 and 4. `choices` (when `Some`) must have
/// length `n_ots`; shorter instances are padded to [`MIN_IKNP_OTS`] with
/// random choices and the returned outputs are truncated to `n_ots`.
fn iknp_receive(
    l_bytes: usize,
    n_ots: usize,
    choices: Option<&[bool]>,
    channel: &mut dyn OtRoundChannel,
) -> Result<(Vec<bool>, Vec<Vec<u8>>)> {
    let total = n_ots.max(MIN_IKNP_OTS);
    let mut padded_choices = match choices {
        Some(c) => {
            if c.len() != n_ots {
                return Err(OtError::InvalidMessage("choice vector length mismatch"));
            }
            c.to_vec()
        }
        None => Vec::new(),
    };
    if padded_choices.len() < total {
        let extra = random_bits(total - padded_choices.len())?;
        padded_choices.extend(extra);
    }
    let (mut receiver, msg1) = IkmpReceiver::start_with_choices(total, l_bytes, padded_choices)?;
    send_message(channel, &TwoPartyOtMessage::Round1(msg1))?;
    let msg2 = match recv_message(channel)? {
        TwoPartyOtMessage::Round2(m) => m,
        _ => return Err(OtError::InvalidMessage("unexpected OT round message")),
    };
    let msg3 = receiver.handle_msg2(&msg2)?;
    send_message(channel, &TwoPartyOtMessage::Round3(msg3))?;
    let msg4 = match recv_message(channel)? {
        TwoPartyOtMessage::Round4(m) => m,
        _ => return Err(OtError::InvalidMessage("unexpected OT round message")),
    };
    let mut messages = receiver.decrypt(&msg4)?;
    messages.truncate(n_ots);
    let mut out_choices = receiver.choices().to_vec();
    out_choices.truncate(n_ots);
    Ok((out_choices, messages))
}

/// Sender side of one correlated OT (`m` 128-bit OTs) with correlation
/// `delta`: samples the random messages `a_j` and sends the pairs
/// `(a_j, a_j ⊕ delta)` through [`iknp_send`].
fn cot_send(
    delta: [u8; SEED_BYTES],
    m: usize,
    channel: &mut dyn OtRoundChannel,
) -> Result<Vec<[u8; SEED_BYTES]>> {
    let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(m);
    let mut messages: Vec<[u8; SEED_BYTES]> = Vec::with_capacity(m);
    for _ in 0..m {
        let mut a = [0u8; SEED_BYTES];
        random_bytes(&mut a)?;
        let b: Vec<u8> = a.iter().zip(&delta).map(|(x, d)| x ^ d).collect();
        messages.push(a);
        pairs.push((a.to_vec(), b));
    }
    iknp_send(SEED_BYTES, &pairs, channel)?;
    Ok(messages)
}

/// Receiver side of one correlated OT (`m` 128-bit OTs): samples the random
/// choice bits `r_j` and receives `a_j ⊕ r_j·delta` through
/// [`iknp_receive`].
fn cot_receive(
    m: usize,
    channel: &mut dyn OtRoundChannel,
) -> Result<(Vec<bool>, Vec<[u8; SEED_BYTES]>)> {
    let (choices, raw) = iknp_receive(SEED_BYTES, m, None, channel)?;
    let messages: Vec<[u8; SEED_BYTES]> = raw
        .iter()
        .map(|msg| {
            <[u8; SEED_BYTES]>::try_from(msg.as_slice())
                .map_err(|_| OtError::InvalidMessage("bad COT message length"))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((choices, messages))
}

/// One party's view of the bidirectional COT authenticated-bit generation
/// (`m` bits) under its own Boolean key share `delta`: party 0 is the
/// `Δ0`-COT sender and `Δ1`-COT receiver; party 1 is the `Δ1`-COT sender and
/// `Δ0`-COT receiver.
fn authenticated_bits(
    role: usize,
    delta: u64,
    m: usize,
    channel: &mut dyn OtRoundChannel,
) -> Result<Vec<AuthBitShare>> {
    let three_halves = gf2_64_mul(3, gf2_64_inv(2));
    let d = delta_bytes(delta);
    let mut out = Vec::with_capacity(m);
    if role == 0 {
        // COT1: P0 is sender (Δ0); COT2: P0 is receiver (Δ1).
        let a_msgs = cot_send(d, m, channel)?;
        let (choices, d_msgs) = cot_receive(m, channel)?;
        for (j, &x0) in choices.iter().enumerate() {
            let a = u64::from_le_bytes(a_msgs[j][..8].try_into().expect("8B"));
            let d = u64::from_le_bytes(d_msgs[j][..8].try_into().expect("8B"));
            let t0 = (if x0 { delta } else { 0 }) ^ a ^ d;
            out.push(AuthBitShare {
                bit: x0,
                mac: gf2_64_mul(three_halves, t0),
            });
        }
    } else {
        // COT1: P1 is receiver (Δ0); COT2: P1 is sender (Δ1).
        let (choices, c_msgs) = cot_receive(m, channel)?;
        let b_msgs = cot_send(d, m, channel)?;
        for (j, &x1) in choices.iter().enumerate() {
            let c = u64::from_le_bytes(c_msgs[j][..8].try_into().expect("8B"));
            let b = u64::from_le_bytes(b_msgs[j][..8].try_into().expect("8B"));
            let t1 = (if x1 { delta } else { 0 }) ^ c ^ b;
            out.push(AuthBitShare {
                bit: x1,
                mac: gf2_64_mul(3, t1),
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::thread;

    const TEST_MODULUS: u32 = 8_380_417;

    /// In-process duplex [`OtRoundChannel`] used to drive both parties'
    /// state machines in lockstep without a network transport.
    struct MemChannel {
        tx: Sender<Vec<u8>>,
        rx: Receiver<Vec<u8>>,
    }

    impl OtRoundChannel for MemChannel {
        fn send(&mut self, message: &[u8]) -> Result<()> {
            self.tx
                .send(message.to_vec())
                .map_err(|_| OtError::Transport("in-process channel closed".to_string()))
        }

        fn recv(&mut self) -> Result<Vec<u8>> {
            self.rx
                .recv()
                .map_err(|_| OtError::Transport("in-process channel closed".to_string()))
        }
    }

    fn boolean_alpha_from_shares(shares: [u64; 2]) -> u64 {
        let inv3 = gf2_64_inv(3);
        gf2_64_mul(gf2_64_mul(2, inv3), shares[0]) ^ gf2_64_mul(inv3, shares[1])
    }

    fn zq_alpha_from_shares(shares: [u32; 2], q: u32) -> u32 {
        zq_sub(zq_add(shares[0], shares[0], q), shares[1], q)
    }

    #[test]
    fn transport_triples_and_dabits_validate_across_mac_domains() {
        use crate::boolean_mpc::spdz::SpdzContext;
        use crate::boolean_mpc::zq_spdz::ZqContext;

        let q = TEST_MODULUS;
        let (tx0, rx1) = channel::<Vec<u8>>();
        let (tx1, rx0) = channel::<Vec<u8>>();
        let mut p0 = TwoPartyOtParty::new(0, q).expect("party 0");
        let mut p1 = TwoPartyOtParty::new(1, q).expect("party 1");
        let alpha_b_shares = [p0.boolean_alpha_share(), p1.boolean_alpha_share()];
        let alpha_q_shares = [p0.zq_alpha_share(), p1.zq_alpha_share()];
        let (t0, d0, t1, d1) = thread::scope(|scope| {
            let h0 = scope.spawn(|| {
                let mut ch = MemChannel { tx: tx0, rx: rx0 };
                let t = p0.triples(2, &mut ch).expect("p0 triples");
                let d = p0.dabits(24, &mut ch).expect("p0 dabits");
                (t, d)
            });
            let h1 = scope.spawn(|| {
                let mut ch = MemChannel { tx: tx1, rx: rx1 };
                let t = p1.triples(2, &mut ch).expect("p1 triples");
                let d = p1.dabits(24, &mut ch).expect("p1 dabits");
                (t, d)
            });
            let (t0, d0) = h0.join().expect("p0 thread");
            let (t1, d1) = h1.join().expect("p1 thread");
            (t0, d0, t1, d1)
        });

        // The per-party degree-1 shares reconstruct the combined global keys
        // α = Δ0 ⊕ Δ1 and α_q = Δ0 + Δ1.
        let alpha_b = boolean_alpha_from_shares(alpha_b_shares);
        let alpha_q = zq_alpha_from_shares(alpha_q_shares, q);

        for (w, (a, b)) in t0.iter().zip(t1.iter()).enumerate() {
            let (a, b) = (*a, *b);
            let av = a.a.val ^ b.a.val;
            let bv = a.b.val ^ b.b.val;
            let cv = a.c.val ^ b.c.val;
            assert_eq!(cv, av & bv, "triple {w} value shares");
            for bit in 0..64 {
                for (val, m0, m1) in [
                    (av, a.a.macs[bit], b.a.macs[bit]),
                    (bv, a.b.macs[bit], b.b.macs[bit]),
                    (cv, a.c.macs[bit], b.c.macs[bit]),
                ] {
                    let rhs = if (val >> bit) & 1 == 1 {
                        gf2_64_mul(3, alpha_b)
                    } else {
                        0
                    };
                    assert_eq!(gf2_64_mul(2, m0) ^ m1, rhs, "triple {w} MAC bit {bit}");
                }
            }
        }

        // The transported triples feed the SPDZ context and pass its online
        // batch MAC check.
        let mut ctx =
            SpdzContext::from_preprocessed_two_party(alpha_b_shares, [t0, t1]).expect("spdz ctx");
        let xs = [0x0123_4567_89ab_cdefu64, 0x1111_2222_3333_4444u64];
        let ys = [0xf0f0_f0f0_f0f0_f0f0u64, 0x0f0f_0f0f_0f0f_0f0fu64];
        for round in 0..2 {
            let xa = ctx.authenticate_lanes(&xs).expect("auth x");
            let ya = ctx.authenticate_lanes(&ys).expect("auth y");
            let za = ctx.and_auth_lanes(&xa, &ya).expect("and");
            let lane: Vec<AuthLane> = (0..2).map(|p| za[p][round]).collect();
            let opened = ctx.open_and_record(&lane);
            assert_eq!(opened, xs[round] & ys[round]);
        }
        ctx.verify_mac_batch()
            .expect("transported triple MAC check");

        for (j, (p0, p1)) in d0.iter().zip(d1.iter()).enumerate() {
            let (p0, p1) = (*p0, *p1);
            let d_bool = p0.boolean.bit ^ p1.boolean.bit;
            let d_arith = zq_add(p0.arith.val, p1.arith.val, q);
            assert_eq!(d_arith, u32::from(d_bool), "daBit {j} domain mismatch");
            let two_m0 = zq_add(p0.arith.mac, p0.arith.mac, q);
            assert_eq!(
                zq_sub(two_m0, p1.arith.mac, q),
                if d_bool { alpha_q } else { 0 },
                "Z_q MAC invariant {j}"
            );
            let lhs_b = gf2_64_mul(2, p0.boolean.mac) ^ p1.boolean.mac;
            assert_eq!(
                lhs_b,
                if d_bool { gf2_64_mul(3, alpha_b) } else { 0 },
                "Boolean MAC invariant {j}"
            );
        }
        let mut zq = ZqContext::from_preprocessed_two_party(alpha_q_shares, q).expect("zq context");
        for (p0, p1) in d0.iter().zip(d1.iter()) {
            assert_eq!(
                zq.open_and_record(&[p0.arith, p1.arith]),
                u32::from(p0.boolean.bit ^ p1.boolean.bit)
            );
        }
        zq.verify_mac_batch().expect("transported daBit MAC check");
    }

    #[test]
    fn transport_owned_inputs_are_authenticated_without_dealer() {
        use crate::boolean_mpc::zq_spdz::ZqContext;

        let q = TEST_MODULUS;
        let words = [0x0123_4567_89ab_cdefu64, 0xfedc_ba98_7654_3210u64, 0];
        let zq_values = [0u32, 1, 7_654_321, q - 1];
        for owner in 0..2usize {
            let (tx0, rx1) = channel::<Vec<u8>>();
            let (tx1, rx0) = channel::<Vec<u8>>();
            let mut p0 = TwoPartyOtParty::new(0, q).expect("party 0");
            let mut p1 = TwoPartyOtParty::new(1, q).expect("party 1");
            let alpha_b_shares = [p0.boolean_alpha_share(), p1.boolean_alpha_share()];
            let (l0, l1) = thread::scope(|scope| {
                let h0 = scope.spawn(|| {
                    let mut ch = MemChannel { tx: tx0, rx: rx0 };
                    p0.authenticate_owned_lanes(owner, &words, &mut ch)
                });
                let h1 = scope.spawn(|| {
                    let mut ch = MemChannel { tx: tx1, rx: rx1 };
                    p1.authenticate_owned_lanes(owner, &words, &mut ch)
                });
                (
                    h0.join().expect("p0 thread").expect("p0 lanes"),
                    h1.join().expect("p1 thread").expect("p1 lanes"),
                )
            });
            let alpha_b = boolean_alpha_from_shares(alpha_b_shares);
            for (k, &word) in words.iter().enumerate() {
                let v = l0[k].val ^ l1[k].val;
                assert_eq!(v, word, "owned lane {k} value for owner {owner}");
                for bit in 0..64 {
                    let rhs = if (word >> bit) & 1 == 1 {
                        gf2_64_mul(3, alpha_b)
                    } else {
                        0
                    };
                    let lhs = gf2_64_mul(2, l0[k].macs[bit]) ^ l1[k].macs[bit];
                    assert_eq!(lhs, rhs, "owned lane {k} bit {bit} MAC invariant");
                }
            }

            let (tx0, rx1) = channel::<Vec<u8>>();
            let (tx1, rx0) = channel::<Vec<u8>>();
            let mut p0 = TwoPartyOtParty::new(0, q).expect("party 0");
            let mut p1 = TwoPartyOtParty::new(1, q).expect("party 1");
            let alpha_q_shares = [p0.zq_alpha_share(), p1.zq_alpha_share()];
            let (z0, z1) = thread::scope(|scope| {
                let h0 = scope.spawn(|| {
                    let mut ch = MemChannel { tx: tx0, rx: rx0 };
                    p0.authenticate_owned_zq(owner, &zq_values, &mut ch)
                });
                let h1 = scope.spawn(|| {
                    let mut ch = MemChannel { tx: tx1, rx: rx1 };
                    p1.authenticate_owned_zq(owner, &zq_values, &mut ch)
                });
                (
                    h0.join().expect("p0 thread").expect("p0 zq"),
                    h1.join().expect("p1 thread").expect("p1 zq"),
                )
            });
            let alpha_q = zq_alpha_from_shares(alpha_q_shares, q);
            let mut zq =
                ZqContext::from_preprocessed_two_party(alpha_q_shares, q).expect("zq context");
            for (k, &value) in zq_values.iter().enumerate() {
                let v = zq_add(z0[k].val, z1[k].val, q);
                assert_eq!(v, value, "owned Z_q value {k} for owner {owner}");
                let two_m0 = zq_add(z0[k].mac, z0[k].mac, q);
                let lhs = zq_sub(two_m0, z1[k].mac, q);
                assert_eq!(lhs, zq_mul(alpha_q, value, q), "owned Z_q MAC {k}");
                assert_eq!(
                    zq.open_and_record(&[z0[k], z1[k]]),
                    value,
                    "owned Z_q opening {k}"
                );
            }
            zq.verify_mac_batch().expect("owned Z_q MAC check");
        }
    }

    #[test]
    fn transport_zero_requests_use_no_messages_and_reject_bad_config() {
        struct FailChannel;
        impl OtRoundChannel for FailChannel {
            fn send(&mut self, _message: &[u8]) -> Result<()> {
                Err(OtError::InvalidMessage("unexpected message"))
            }
            fn recv(&mut self) -> Result<Vec<u8>> {
                Err(OtError::InvalidMessage("unexpected message"))
            }
        }
        let mut p = TwoPartyOtParty::new(0, TEST_MODULUS).expect("party");
        let mut ch = FailChannel;
        assert!(p.triples(0, &mut ch).expect("empty triples").is_empty());
        assert!(p.dabits(0, &mut ch).expect("empty dabits").is_empty());
        assert!(
            p.authenticate_owned_lanes(0, &[], &mut ch)
                .expect("empty lanes")
                .is_empty()
        );
        assert!(
            p.authenticate_owned_zq(0, &[], &mut ch)
                .expect("empty zq")
                .is_empty()
        );

        assert!(TwoPartyOtParty::new(2, TEST_MODULUS).is_err());
        assert!(TwoPartyOtParty::new(0, 0).is_err());
        assert!(TwoPartyOtParty::new(0, 4).is_err());
        assert!(p.authenticate_owned_lanes(2, &[1], &mut ch).is_err());
        assert!(p.authenticate_owned_zq(2, &[1], &mut ch).is_err());
    }

    #[test]
    fn transport_messages_are_the_iknp_rounds_and_serialize() {
        // Capture both parties' outgoing messages for one triple word: the
        // exchange is the five IKNP instances (2 COT + val + mac0 + mac1),
        // each sending the four [IkmpMsg1]..[IkmpMsg4] rounds (the base-OT
        // payloads are embedded in rounds 1..3).
        struct CaptureChannel {
            tx: Sender<Vec<u8>>,
            rx: Receiver<Vec<u8>>,
            sent: Arc<Mutex<Vec<TwoPartyOtMessage>>>,
        }
        impl OtRoundChannel for CaptureChannel {
            fn send(&mut self, message: &[u8]) -> Result<()> {
                let decoded = decode_two_party_ot_round(message)?;
                self.sent.lock().expect("lock").push(decoded);
                self.tx
                    .send(message.to_vec())
                    .map_err(|_| OtError::Transport("closed".to_string()))
            }
            fn recv(&mut self) -> Result<Vec<u8>> {
                self.rx
                    .recv()
                    .map_err(|_| OtError::Transport("closed".to_string()))
            }
        }
        let (tx0, rx1) = channel::<Vec<u8>>();
        let (tx1, rx0) = channel::<Vec<u8>>();
        let sent0 = Arc::new(Mutex::new(Vec::new()));
        let sent1 = Arc::new(Mutex::new(Vec::new()));
        let mut p0 = TwoPartyOtParty::new(0, TEST_MODULUS).expect("party 0");
        let mut p1 = TwoPartyOtParty::new(1, TEST_MODULUS).expect("party 1");
        let s0 = Arc::clone(&sent0);
        let s1 = Arc::clone(&sent1);
        thread::scope(|scope| {
            let h0 = scope.spawn(|| {
                let mut ch = CaptureChannel {
                    tx: tx0,
                    rx: rx0,
                    sent: s0,
                };
                p0.triples(1, &mut ch).expect("p0 triples")
            });
            let h1 = scope.spawn(|| {
                let mut ch = CaptureChannel {
                    tx: tx1,
                    rx: rx1,
                    sent: s1,
                };
                p1.triples(1, &mut ch).expect("p1 triples")
            });
            h0.join().expect("p0 thread");
            h1.join().expect("p1 thread");
        });
        let msgs0 = sent0.lock().expect("lock").clone();
        let msgs1 = sent1.lock().expect("lock").clone();
        // Each IKNP instance sends rounds 1..4 once (split across the two
        // parties as (1,3) for the receiver and (2,4) for the sender).
        assert_eq!(msgs0.len(), 10);
        assert_eq!(msgs1.len(), 10);
        for msgs in [&msgs0, &msgs1] {
            let mut n_round1 = 0usize;
            let mut n_round2 = 0usize;
            let mut n_round3 = 0usize;
            let mut n_round4 = 0usize;
            for msg in msgs {
                match msg {
                    TwoPartyOtMessage::Round1(m) => {
                        n_round1 += 1;
                        assert_eq!(m.a_pubs.len(), 128, "KAPPA base-OT commitments");
                    }
                    TwoPartyOtMessage::Round2(m) => {
                        n_round2 += 1;
                        assert_eq!(m.b_pubs.len(), 128, "KAPPA base-OT answers");
                    }
                    TwoPartyOtMessage::Round3(m) => {
                        n_round3 += 1;
                        assert_eq!(m.u_cols.len(), 128);
                        assert_eq!(m.seed_cts.len(), 128);
                    }
                    TwoPartyOtMessage::Round4(m) => {
                        n_round4 += 1;
                        assert!(!m.y0.is_empty() && m.y0.len() == m.y1.len());
                    }
                    _ => panic!("unexpected non-IKNP message in triple exchange"),
                }
            }
            // Each IKNP instance is the receiver's two rounds (1, 3) or the
            // sender's two rounds (2, 4); the five instances split 2/3.
            assert_eq!(n_round1, n_round3);
            assert_eq!(n_round2, n_round4);
            assert_eq!(n_round1 + n_round2, 5);
            assert_eq!(n_round1 + n_round2 + n_round3 + n_round4, 10);
        }
        // Every wire message round-trips through its JSON encoding.
        for msg in msgs0.iter().chain(msgs1.iter()) {
            let encoded = encode_two_party_ot_round(msg).expect("encode");
            assert_eq!(&decode_two_party_ot_round(&encoded).expect("decode"), msg);
        }
        let open = TwoPartyOtMessage::OpenLaneMask(vec![1, 2, 3]);
        let encoded = encode_two_party_ot_round(&open).expect("encode");
        assert_eq!(decode_two_party_ot_round(&encoded).expect("decode"), open);
    }
}
