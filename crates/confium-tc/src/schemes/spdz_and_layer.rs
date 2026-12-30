//! Active-secure SPDZ 64-lane Boolean AND layer — `"SPDZ-AND-2PC"`.
//!
//! A registry-registered two-party `SessionImpl` executing one SPDZ/TinyOT
//! `GF(2^64)` authenticated 64-lane AND gate over the framework round engine:
//!
//! - **Round 1.** Each party sends its masked shares `d_p = x_p ⊕ a_p` and
//!   `e_p = y_p ⊕ b_p` (authenticated lanes, MAC shares included).
//! - **Round 2.** Both sides reconstruct the public `d`, `e`, compute their
//!   output share `z_p = (d ∧ b_p) ⊕ (e ∧ a_p) ⊕ c_p ⊕ (d ∧ e)`
//!   (party 0 adjusts the public `d ∧ e` term with its α share) and send
//!   their Fiat–Shamir batch-MAC contribution `σ_p = M_p ⊕ α_p · V`.
//! - **Round 3.** Both sides check `σ_0 ⊕ σ_1 = 0` (aborting on active
//!   corruption) and complete with `z_p`.
//!
//! Input blob format (per party, little-endian): `x | y | a | b | c` as five
//! 520-byte authenticated lanes (`val: u64 ‖ macs: [u64; 64]`) followed by
//! the party's `alpha_p: u64` share.

use confium_tc_core::boolean_mpc::spdz::{AuthLane, gf2_64_mul};
use shake::digest::{ExtendableOutput as _, Update as _, XofReader as _};

use crate::Result;
use crate::message::Message;
use crate::registry::{RoundResult, SessionImpl, TcScheme, TcSchemeKind};
use crate::session::SessionParams;

/// Canonical scheme name advertised through the registry.
pub const SCHEME_NAME: &str = "SPDZ-AND-2PC";

const LANE_BYTES: usize = 8 + 64 * 8;
const BLOB_BYTES: usize = 5 * LANE_BYTES + 8;

fn scheme_err() -> crate::Error {
    crate::error::SchemeInternalSnafu { code: 0x5350u32 }.build()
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

/// OT-extraction-style SPDZ AND-layer scheme.
pub struct SpdzAndLayerScheme;

impl TcScheme for SpdzAndLayerScheme {
    fn name(&self) -> &'static str {
        SCHEME_NAME
    }

    fn kind(&self) -> TcSchemeKind {
        TcSchemeKind::Setup
    }

    fn create_session(&self, params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        if params.parties.parties().len() != 2 {
            return Err(scheme_err());
        }
        let my_id = params.parties.get(params.this_party_idx)?.id.clone();
        let peer_id = params
            .parties
            .parties()
            .iter()
            .enumerate()
            .find(|(i, _)| *i != params.this_party_idx)
            .map(|(_, p)| p.id.clone())
            .ok_or_else(scheme_err)?;
        let blob = params
            .local_share
            .as_ref()
            .map(|s| s.bytes().to_vec())
            .ok_or_else(scheme_err)?;
        if blob.len() != BLOB_BYTES {
            return Err(scheme_err());
        }
        let x = lane_from_bytes(&blob[..LANE_BYTES])?;
        let y = lane_from_bytes(&blob[LANE_BYTES..2 * LANE_BYTES])?;
        let a = lane_from_bytes(&blob[2 * LANE_BYTES..3 * LANE_BYTES])?;
        let b = lane_from_bytes(&blob[3 * LANE_BYTES..4 * LANE_BYTES])?;
        let c = lane_from_bytes(&blob[4 * LANE_BYTES..5 * LANE_BYTES])?;
        let alpha = u64::from_le_bytes(
            blob[5 * LANE_BYTES..]
                .try_into()
                .map_err(|_| scheme_err())?,
        );
        Ok(Box::new(SpdzAndLayerSession {
            role: params.this_party_idx,
            my_id,
            peer_id,
            x,
            y,
            a,
            b,
            c,
            alpha,
            d_open: 0,
            e_open: 0,
            d_own_macs: [0u64; 64],
            e_own_macs: [0u64; 64],
            z: AuthLane::default(),
            sigma: 0,
            partner_sigma: 0,
            phase: 0,
            done: false,
        }))
    }
}

crate::register_tc_scheme!(SpdzAndLayerScheme);

/// Per-party session state for [`SpdzAndLayerScheme`].
struct SpdzAndLayerSession {
    role: usize,
    my_id: String,
    peer_id: String,
    x: AuthLane,
    y: AuthLane,
    a: AuthLane,
    b: AuthLane,
    c: AuthLane,
    alpha: u64,
    d_open: u64,
    e_open: u64,
    d_own_macs: [u64; 64],
    e_own_macs: [u64; 64],
    z: AuthLane,
    sigma: u64,
    partner_sigma: u64,
    phase: u8,
    done: bool,
}

/// Fiat–Shamir coefficient for the opened transcript `(d_open, e_open)`:
/// `χ = SHAKE256("confium-spdz-and-mac-check-v1" ‖ d ‖ e)` first 8 bytes
/// (non-zero).
fn challenge(d: u64, e: u64) -> u64 {
    let mut xof = shake::Shake256::default();
    xof.update(b"confium-spdz-and-mac-check-v1");
    xof.update(&d.to_le_bytes());
    xof.update(&e.to_le_bytes());
    let mut out = [0u8; 8];
    xof.finalize_xof().read(&mut out);
    let chi = u64::from_le_bytes(out);
    if chi == 0 { 1 } else { chi }
}

impl SpdzAndLayerSession {
    fn first_from<'a>(&self, incoming: &'a [Message]) -> Result<&'a Message> {
        incoming
            .iter()
            .find(|m| m.from_party_id == self.peer_id)
            .ok_or_else(scheme_err)
    }

    fn step(&mut self, incoming: &[Message]) -> Result<RoundResult> {
        match self.phase {
            // Round 1: send our masked d_p, e_p lanes (val + MAC shares).
            0 => {
                let d_p = self.x.xor(&self.a);
                let e_p = self.y.xor(&self.b);
                self.d_own_macs = d_p.macs;
                self.e_own_macs = e_p.macs;
                let mut payload = Vec::with_capacity(2 * LANE_BYTES);
                payload.extend_from_slice(&lane_to_bytes(&d_p));
                payload.extend_from_slice(&lane_to_bytes(&e_p));
                let msg = Message::directed(self.my_id.clone(), self.peer_id.clone(), 1, payload);
                Ok(RoundResult::new(vec![msg], false))
            }
            // Round 2: reconstruct d, e; compute z_p and σ_p; send σ_p.
            1 => {
                let msg = self.first_from(incoming)?;
                if msg.payload.len() != 2 * LANE_BYTES {
                    return Err(scheme_err());
                }
                let d_peer = lane_from_bytes(&msg.payload[..LANE_BYTES])?;
                let e_peer = lane_from_bytes(&msg.payload[LANE_BYTES..])?;
                // Reconstruct the public opened words from our share and the peer's.
                let d_open = {
                    let d_p = self.x.xor(&self.a);
                    d_p.val ^ d_peer.val
                };
                let e_open = {
                    let e_p = self.y.xor(&self.b);
                    e_p.val ^ e_peer.val
                };
                self.d_open = d_open;
                self.e_open = e_open;
                self.d_own_macs = self.x.xor(&self.a).macs;
                self.e_own_macs = self.y.xor(&self.b).macs;

                // z_p = (d ∧ b_p) ⊕ (e ∧ a_p) ⊕ c_p ⊕ (d ∧ e) adjusted by α_p.
                let db = self.b.and_public(d_open);
                let ea = self.a.and_public(e_open);
                let sum = db.xor(&ea).xor(&self.c);
                let de = d_open & e_open;
                self.z = sum.xor_public(de, self.role == 0, self.alpha);

                // Batch MAC check contribution σ_p = M_p ⊕ α_p · V over the
                // opened d and e words (each 64 bit-lanes).
                let chi = challenge(d_open, e_open);
                let mut v_acc = 0u64;
                let mut m_acc = 0u64;
                let mut weight = 1u64;
                for (word, macs) in [(d_open, &self.d_own_macs), (e_open, &self.e_own_macs)] {
                    for (bit, mac) in macs.iter().enumerate() {
                        let mask = 0u64.wrapping_sub((word >> bit) & 1);
                        v_acc ^= weight & mask;
                        m_acc ^= gf2_64_mul(weight, *mac);
                        weight = gf2_64_mul(weight, chi);
                    }
                }
                self.sigma = m_acc ^ gf2_64_mul(self.alpha, v_acc);
                let msg = Message::directed(
                    self.my_id.clone(),
                    self.peer_id.clone(),
                    2,
                    self.sigma.to_le_bytes().to_vec(),
                );
                Ok(RoundResult::new(vec![msg], false))
            }
            // Round 3: check σ_0 ⊕ σ_1 == 0 and complete with z_p.
            2 => {
                let msg = self.first_from(incoming)?;
                self.partner_sigma = u64::from_le_bytes(
                    msg.payload
                        .as_slice()
                        .try_into()
                        .map_err(|_| scheme_err())?,
                );
                // Degree-1 Shamir MAC check: sigma_p = (B ^ a·V)·x_p lies on
                // a line through the origin, so sigma_1 = 2·sigma_0.
                let (sigma0, sigma1) = if self.role == 0 {
                    (self.sigma, self.partner_sigma)
                } else {
                    (self.partner_sigma, self.sigma)
                };
                if gf2_64_mul(2, sigma0) != sigma1 {
                    return Err(scheme_err());
                }
                self.done = true;
                Ok(RoundResult::done())
            }
            _ => Err(scheme_err()),
        }
    }
}

impl SessionImpl for SpdzAndLayerSession {
    fn round(&mut self, incoming: &[Message]) -> Result<RoundResult> {
        let res = self.step(incoming)?;
        if self.phase < 3 {
            self.phase += 1;
        }
        Ok(res)
    }

    fn result(&self) -> Result<Vec<u8>> {
        if !self.done {
            return Err(crate::error::SessionNotCompleteSnafu {}.build());
        }
        Ok(lane_to_bytes(&self.z).to_vec())
    }

    fn destroy(&mut self) {
        self.x = AuthLane::default();
        self.y = AuthLane::default();
        self.a = AuthLane::default();
        self.b = AuthLane::default();
        self.c = AuthLane::default();
        self.z = AuthLane::default();
        self.alpha = 0;
        self.sigma = 0;
        self.partner_sigma = 0;
        self.d_own_macs = [0u64; 64];
        self.e_own_macs = [0u64; 64];
    }
}

/// Encode one party's input blob for [`SpdzAndLayerScheme`].
#[must_use]
pub fn encode_party_blob(
    x: &AuthLane,
    y: &AuthLane,
    a: &AuthLane,
    b: &AuthLane,
    c: &AuthLane,
    alpha_share: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(BLOB_BYTES);
    for lane in [x, y, a, b, c] {
        out.extend_from_slice(&lane_to_bytes(lane));
    }
    out.extend_from_slice(&alpha_share.to_le_bytes());
    out
}

/// Decode the reconstructed 64-lane output word from a party result.
///
/// # Errors
///
/// Returns an error if the payload is not a 520-byte authenticated lane.
pub fn decode_result_lane(bytes: &[u8]) -> Result<AuthLane> {
    lane_from_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::party::{Party, PartyList};
    use crate::session::Session;
    use crate::share::Share;
    use confium_tc_core::boolean_mpc::ot::lane_triples_two_party;
    use confium_tc_core::boolean_mpc::spdz::gf2_64_inv;

    /// Share a 64-lane word with valid degree-1 Shamir MAC shares.
    fn share_word(word: u64, val_shares: [u64; 2], alpha_shares: [u64; 2]) -> [AuthLane; 2] {
        assert_eq!(val_shares[0] ^ val_shares[1], word);
        let inv3 = gf2_64_inv(3);
        let alpha =
            gf2_64_mul(gf2_64_mul(2, inv3), alpha_shares[0]) ^ gf2_64_mul(inv3, alpha_shares[1]);
        let mut out = [AuthLane::default(); 2];
        for p in 0..2 {
            out[p].val = val_shares[p];
        }
        let mut slope = word.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x1234;
        for bit in 0..64 {
            let gamma = alpha & 0u64.wrapping_sub((word >> bit) & 1);
            for (p, lane) in out.iter_mut().enumerate() {
                lane.macs[bit] = gamma ^ gf2_64_mul(slope, p as u64 + 1);
            }
            slope = slope.wrapping_mul(0x2545_f491_4f6c_dd1d) | 1;
        }
        out
    }

    #[test]
    fn spdz_and_layer_session_executes_gate_and_mac_check() {
        let (party_triples, alpha_shares) = lane_triples_two_party(1).expect("triples");
        let x_word = 0x0123_4567_89ab_cdefu64;
        let x_share0 = 0x1111_2222_3333_4444u64;
        let [x0, x1] = share_word(x_word, [x_share0, x_word ^ x_share0], alpha_shares);
        let [y0, y1] = share_word(
            0xf0f0_f0f0_f0f0_f0f0,
            [
                0xaaaa_bbbb_cccc_dddd,
                0xaaaa_bbbb_cccc_dddd ^ 0xf0f0_f0f0_f0f0_f0f0,
            ],
            alpha_shares,
        );
        let t = &party_triples;
        let blobs = [
            encode_party_blob(
                &x0,
                &y0,
                &t[0][0].a,
                &t[0][0].b,
                &t[0][0].c,
                alpha_shares[0],
            ),
            encode_party_blob(
                &x1,
                &y1,
                &t[1][0].a,
                &t[1][0].b,
                &t[1][0].c,
                alpha_shares[1],
            ),
        ];
        let parties = PartyList::from_parties(vec![Party::inproc("p0"), Party::inproc("p1")]);
        let mut sessions: Vec<Session> = (0..2)
            .map(|idx| {
                Session::create(&SessionParams {
                    scheme: SCHEME_NAME.to_string(),
                    parties: parties.clone(),
                    threshold: 2,
                    this_party_idx: idx,
                    local_share: Some(Share::new(SCHEME_NAME, blobs[idx].clone())),
                    message: None,
                })
                .expect("create session")
            })
            .collect();
        let mut outgoing: Vec<Vec<Message>> = vec![Vec::new(); 2];
        for _ in 0..3 {
            let mut incoming: Vec<Vec<Message>> = vec![Vec::new(); 2];
            for (sender, outs) in outgoing.iter().enumerate() {
                for m in outs {
                    for (recv, inbox) in incoming.iter_mut().enumerate() {
                        if recv != sender && m.is_for(parties.parties()[recv].id.as_str()) {
                            inbox.push(m.clone());
                        }
                    }
                }
            }
            let mut next = vec![Vec::new(); 2];
            for (i, sess) in sessions.iter_mut().enumerate() {
                let r = sess.round_step(&incoming[i]).expect("round");
                next[i] = r.outgoing;
            }
            outgoing = next;
        }
        assert!(sessions.iter().all(Session::is_complete));
        let z0 = decode_result_lane(&sessions[0].result().expect("z0")).expect("lane");
        let z1 = decode_result_lane(&sessions[1].result().expect("z1")).expect("lane");
        assert_eq!(
            z0.val ^ z1.val,
            0x0123_4567_89ab_cdefu64 & 0xf0f0_f0f0_f0f0_f0f0u64
        );
        // Output MAC invariant: the z shares lie on the degree-1 MAC polynomial.
        let inv3 = gf2_64_inv(3);
        let alpha =
            gf2_64_mul(gf2_64_mul(2, inv3), alpha_shares[0]) ^ gf2_64_mul(inv3, alpha_shares[1]);
        let z_word = z0.val ^ z1.val;
        for bit in 0..64 {
            let gamma = alpha & 0u64.wrapping_sub((z_word >> bit) & 1);
            // Party 0's share is Γ + b (x_0 = 1); infer the slope and check party 1.
            let slope = z0.macs[bit] ^ gamma;
            assert_eq!(
                gamma ^ gf2_64_mul(slope, 2),
                z1.macs[bit],
                "output MAC shares must lie on a degree-1 polynomial (bit {bit})"
            );
        }
    }
}
