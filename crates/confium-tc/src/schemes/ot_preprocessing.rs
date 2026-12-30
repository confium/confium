//! OT-extraction preprocessing scheme — `"OT-Preprocessing-2PC"`.
//!
//! Drives the shared IKNP OT-extension stack
//! ([`confium_tc_core::boolean_mpc::ot`]) as a registry-registered
//! threshold scheme over the framework's round/message session machinery:
//!
//! - **Party 0** (the OT-extension receiver; base-OT sender) picks the `m`
//!   choice bits and sends IKNP rounds 1 and 3.
//! - **Party 1** (the OT-extension sender; base-OT receiver) sends rounds 2
//!   and 4 with `m` random message pairs.
//!
//! Five framework rounds complete the protocol; every payload is the serde
//! JSON encoding of the corresponding `IkmpMsg*` structure, so a networked
//! driver (coordinator / `confium-net-noise`) can carry it unchanged.
//!
//! Results:
//! - party 1 (sender): `Δ (16 B) ‖ x_j^0 ‖ x_j^1` for each of the `m` OTs;
//! - party 0 (receiver): packed choice bits `⌈m/8⌉ B ‖ x_j^{r_j}` per OT.
//!
//! Session `message` bytes optionally carry `n_ots: u32 LE ‖ l_bytes: u8`
//! (defaults: 128 OTs of 8-byte messages — the IKNP consistency check
//! requires at least `KAPPA` extended OTs, see `MIN_IKNP_OTS`).

use crate::Result;
use crate::boolean_mpc::ot::{IkmpMsg1, IkmpMsg2, IkmpMsg3, IkmpMsg4, IkmpReceiver, IkmpSender};
use crate::message::Message;
use crate::registry::{RoundResult, SessionImpl, TcScheme, TcSchemeKind};
use crate::session::SessionParams;

/// Canonical scheme name advertised through the registry.
pub const SCHEME_NAME: &str = "OT-Preprocessing-2PC";

const DEFAULT_N_OTS: usize = 128;
const DEFAULT_L_BYTES: usize = 8;
/// Framework rounds used by the protocol (IKNP rounds 1–4 plus result round).
const ROUNDS: u8 = 5;

fn scheme_err() -> crate::Error {
    crate::error::SchemeInternalSnafu { code: 0x4F54u32 }.build()
}

/// OT-extraction preprocessing scheme.
pub struct OtPreprocessing2pcScheme;

impl TcScheme for OtPreprocessing2pcScheme {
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
        let (n_ots, l_bytes) = match params.message.as_deref() {
            Some(m) if m.len() >= 5 => {
                let n = u32::from_le_bytes(m[..4].try_into().expect("4B")) as usize;
                (n, usize::from(m[4]))
            }
            _ => (DEFAULT_N_OTS, DEFAULT_L_BYTES),
        };
        if n_ots == 0 || l_bytes == 0 {
            return Err(scheme_err());
        }
        Ok(Box::new(OtPreprocessing2pcSession {
            role: params.this_party_idx,
            my_id,
            peer_id,
            n_ots,
            l_bytes,
            phase: 0,
            receiver: None,
            sender: None,
            receiver_result: Vec::new(),
            sender_pairs: Vec::new(),
            sender_delta: Vec::new(),
        }))
    }
}

crate::register_tc_scheme!(OtPreprocessing2pcScheme);

/// Per-party session state for [`OtPreprocessing2pcScheme`].
struct OtPreprocessing2pcSession {
    /// 0 = OT receiver (choice holder), 1 = OT sender (message pairs).
    role: usize,
    my_id: String,
    peer_id: String,
    n_ots: usize,
    l_bytes: usize,
    phase: u8,
    receiver: Option<IkmpReceiver>,
    sender: Option<IkmpSender>,
    receiver_result: Vec<u8>,
    sender_pairs: Vec<(Vec<u8>, Vec<u8>)>,
    sender_delta: Vec<u8>,
}

impl OtPreprocessing2pcSession {
    fn directed(&self, round: u8, payload: Vec<u8>) -> RoundResult {
        let msg = Message::directed(self.my_id.clone(), self.peer_id.clone(), round, payload);
        RoundResult::new(vec![msg], false)
    }

    fn first_from<'a>(&self, incoming: &'a [Message]) -> Result<&'a Message> {
        incoming
            .iter()
            .find(|m| m.from_party_id == self.peer_id)
            .ok_or_else(scheme_err)
    }

    fn step(&mut self, incoming: &[Message]) -> Result<RoundResult> {
        match (self.phase, self.role) {
            // IKNP round 1: receiver sends IkmpMsg1.
            (0, 0) => {
                let (recv, msg1) =
                    IkmpReceiver::start(self.n_ots, self.l_bytes).map_err(|_| scheme_err())?;
                self.receiver = Some(recv);
                let payload = serde_json::to_vec(&msg1).map_err(|_| scheme_err())?;
                Ok(self.directed(1, payload))
            }
            // IKNP round 1: sender waits.
            (0, 1) => Ok(RoundResult::new(Vec::new(), false)),
            // IKNP round 2: sender consumes IkmpMsg1, sends IkmpMsg2.
            (1, 1) => {
                let msg1: IkmpMsg1 = serde_json::from_slice(&self.first_from(incoming)?.payload)
                    .map_err(|_| scheme_err())?;
                let (sender, msg2) =
                    IkmpSender::start(self.n_ots, self.l_bytes, &msg1).map_err(|_| scheme_err())?;
                self.sender = Some(sender);
                let payload = serde_json::to_vec(&msg2).map_err(|_| scheme_err())?;
                Ok(self.directed(2, payload))
            }
            // IKNP round 2: receiver waits.
            (1, 0) => Ok(RoundResult::new(Vec::new(), false)),
            // IKNP round 3: receiver consumes IkmpMsg2, sends IkmpMsg3.
            (2, 0) => {
                let msg2: IkmpMsg2 = serde_json::from_slice(&self.first_from(incoming)?.payload)
                    .map_err(|_| scheme_err())?;
                let recv = self.receiver.as_mut().ok_or_else(scheme_err)?;
                let msg3 = recv.handle_msg2(&msg2).map_err(|_| scheme_err())?;
                let payload = serde_json::to_vec(&msg3).map_err(|_| scheme_err())?;
                Ok(self.directed(3, payload))
            }
            // IKNP round 3: sender waits.
            (2, 1) => Ok(RoundResult::new(Vec::new(), false)),
            // IKNP round 4: sender consumes IkmpMsg3, masks random pairs, sends IkmpMsg4.
            (3, 1) => {
                let msg3: IkmpMsg3 = serde_json::from_slice(&self.first_from(incoming)?.payload)
                    .map_err(|_| scheme_err())?;
                let sender = self.sender.as_mut().ok_or_else(scheme_err)?;
                sender.handle_msg3(&msg3).map_err(|_| scheme_err())?;
                self.sender_delta = sender.correlation().to_vec();
                self.sender_pairs = (0..self.n_ots)
                    .map(|_| {
                        let mut x0 = vec![0u8; self.l_bytes];
                        let mut x1 = vec![0u8; self.l_bytes];
                        getrandom::fill(&mut x0).map_err(|_| scheme_err())?;
                        getrandom::fill(&mut x1).map_err(|_| scheme_err())?;
                        Ok((x0, x1))
                    })
                    .collect::<Result<Vec<_>>>()?;
                let msg4 = sender.mask(&self.sender_pairs).map_err(|_| scheme_err())?;
                let payload = serde_json::to_vec(&msg4).map_err(|_| scheme_err())?;
                Ok(self.directed(4, payload))
            }
            // IKNP round 4: receiver waits.
            (3, 0) => Ok(RoundResult::new(Vec::new(), false)),
            // Result round: both sides finalize and complete together.
            (4, 0) => {
                let msg4: IkmpMsg4 = serde_json::from_slice(&self.first_from(incoming)?.payload)
                    .map_err(|_| scheme_err())?;
                let recv = self.receiver.as_ref().ok_or_else(scheme_err)?;
                let messages = recv.decrypt(&msg4).map_err(|_| scheme_err())?;
                let mut out = vec![0u8; self.n_ots.div_ceil(8) + self.n_ots * self.l_bytes];
                for (j, choice) in recv.choices().iter().enumerate() {
                    if *choice {
                        out[j / 8] |= 1 << (j % 8);
                    }
                }
                let base = self.n_ots.div_ceil(8);
                for (j, m) in messages.iter().enumerate() {
                    out[base + j * self.l_bytes..base + (j + 1) * self.l_bytes].copy_from_slice(m);
                }
                self.receiver_result = out;
                self.phase = ROUNDS;
                Ok(RoundResult::done())
            }
            (4, 1) => {
                self.phase = ROUNDS;
                Ok(RoundResult::done())
            }
            _ => Err(scheme_err()),
        }
    }
}

impl SessionImpl for OtPreprocessing2pcSession {
    fn round(&mut self, incoming: &[Message]) -> Result<RoundResult> {
        let res = self.step(incoming)?;
        if self.phase < ROUNDS {
            self.phase += 1;
        }
        Ok(res)
    }

    fn result(&self) -> Result<Vec<u8>> {
        if self.phase < ROUNDS {
            return Err(crate::error::SessionNotCompleteSnafu {}.build());
        }
        if self.role == 0 {
            Ok(self.receiver_result.clone())
        } else {
            let mut out = self.sender_delta.clone();
            for (x0, x1) in &self.sender_pairs {
                out.extend_from_slice(x0);
                out.extend_from_slice(x1);
            }
            Ok(out)
        }
    }

    fn destroy(&mut self) {
        self.receiver_result.fill(0);
        self.sender_delta.fill(0);
        for (x0, x1) in &mut self.sender_pairs {
            x0.fill(0);
            x1.fill(0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::party::{Party, PartyList};
    use crate::session::Session;

    #[test]
    fn ot_preprocessing_session_completes_and_matches() {
        let n_ots = 128usize;
        let l_bytes = 8usize;
        let parties = PartyList::from_parties(vec![Party::inproc("p0"), Party::inproc("p1")]);
        let mut cfg = Vec::new();
        cfg.extend_from_slice(&(n_ots as u32).to_le_bytes());
        cfg.push(l_bytes as u8);
        let mut sessions: Vec<Session> = (0..2)
            .map(|idx| {
                Session::create(&SessionParams {
                    scheme: SCHEME_NAME.to_string(),
                    parties: parties.clone(),
                    threshold: 2,
                    this_party_idx: idx,
                    local_share: None,
                    message: Some(cfg.clone()),
                })
                .expect("create session")
            })
            .collect();

        let mut outgoing: Vec<Vec<Message>> = vec![Vec::new(); 2];
        for _ in 0..ROUNDS {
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

        // Sender result: Δ ‖ pairs; receiver result: choices ‖ received msgs.
        let sender_result = sessions[1].result().expect("sender result");
        let receiver_result = sessions[0].result().expect("receiver result");
        let delta_len = 16usize;
        assert_eq!(sender_result.len(), delta_len + n_ots * 2 * l_bytes);
        assert_eq!(receiver_result.len(), n_ots.div_ceil(8) + n_ots * l_bytes);
        let choices = &receiver_result[..n_ots.div_ceil(8)];
        let msgs = &receiver_result[n_ots.div_ceil(8)..];
        for j in 0..n_ots {
            let choice = (choices[j / 8] >> (j % 8)) & 1 == 1;
            let pair =
                &sender_result[delta_len + j * 2 * l_bytes..delta_len + (j + 1) * 2 * l_bytes];
            let want = if choice {
                &pair[l_bytes..]
            } else {
                &pair[..l_bytes]
            };
            assert_eq!(&msgs[j * l_bytes..(j + 1) * l_bytes], want, "OT {j}");
        }
    }
}
