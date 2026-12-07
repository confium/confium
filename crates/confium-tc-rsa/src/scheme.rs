//! Scheme registration and the dealer ceremony session.
//!
//! | Name                   | Kind        | Produces                         |
//! |------------------------|-------------|----------------------------------|
//! | `Shoup-RSA2048`        | `Signature` | 256-byte standard RSA signature  |
//! | `Shoup-RSA3072`        | `Signature` | 384-byte standard RSA signature  |
//! | `Shoup-RSA4096`        | `Signature` | 512-byte standard RSA signature  |
//! | `Shoup-RSA2048-Dealer` | `Dkg`       | shares of an existing 2048 key   |
//! | `Shoup-RSA3072-Dealer` | `Dkg`       | shares of an existing 3072 key   |
//! | `Shoup-RSA4096-Dealer` | `Dkg`       | shares of an existing 4096 key   |

use num_bigint::BigUint;

use confium_tc::Result as TcResult;
use confium_tc::message::Message;
use confium_tc::registry::{RoundResult, SessionImpl, TcScheme, TcSchemeKind};
use confium_tc::session::SessionParams;

use crate::dealer::{RsaKeyMaterial, RsaShare, dealer_share};
use crate::error::{Result, RsaError};
use crate::sign::SignSession;

const TAG_PARAMS: u8 = 0xD6;
const TAG_EVAL: u8 = 0xD7;

/// Dealer session for sharing an existing RSA key.
pub struct DealerSession {
    party_id: String,
    party_index: u32,
    party_ids: Vec<String>,
    threshold: u32,
    party_count: u32,
    material: Option<RsaKeyMaterial>,
    own_share: Option<Vec<u8>>,
    round_done: u8,
}

impl DealerSession {
    fn build(params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        let party_id = params.parties.get(params.this_party_idx)?.id.clone();
        let party_count = u32::try_from(params.parties.len())
            .map_err(|_| RsaError::InvalidKeyMaterial("roster too large"))?;
        let party_ids: Vec<String> = params
            .parties
            .parties()
            .iter()
            .map(|p| p.id.clone())
            .collect();
        let material = if params.this_party_idx == 0 {
            let bytes = params
                .message
                .as_ref()
                .ok_or(RsaError::InvalidKeyMaterial("dealer requires key material"))?;
            Some(RsaKeyMaterial::from_bytes(bytes)?)
        } else {
            if params.message.is_some() {
                return Err(RsaError::InvalidKeyMaterial(
                    "only the dealer may carry key material",
                ));
            }
            None
        };
        Ok(Box::new(Self {
            party_id,
            party_index: (params.this_party_idx + 1) as u32,
            party_ids,
            threshold: params.threshold,
            party_count,
            material,
            own_share: None,
            round_done: 0,
        }))
    }

    fn round1(&mut self, incoming: &[Message]) -> Result<RoundResult> {
        let mut outgoing = Vec::new();
        // round1 is the handler for both rounds; sharing must happen
        // exactly once or the dealer's own share would come from a
        // different polynomial than the ones sent to recipients.
        if self.own_share.is_none() {
            if let Some(material) = &self.material {
                let shares = dealer_share(material, self.threshold, self.party_count)?;
                let n_bytes = material.n.to_bytes_be();
                let e_bytes = material.e.to_bytes_be();
                let parsed0 = RsaShare::from_bytes(&shares[0])?;
                let commitments = parsed0.commitments.clone();
                let mut payload = Vec::new();
                payload.push(TAG_PARAMS);
                payload.push(self.threshold as u8);
                payload.push(self.party_count as u8);
                payload.extend_from_slice(
                    &u16::try_from(n_bytes.len())
                        .unwrap_or(u16::MAX)
                        .to_be_bytes(),
                );
                payload.extend_from_slice(&n_bytes);
                payload.extend_from_slice(
                    &u16::try_from(e_bytes.len())
                        .unwrap_or(u16::MAX)
                        .to_be_bytes(),
                );
                payload.extend_from_slice(&e_bytes);
                payload.push(commitments.len() as u8);
                for c in &commitments {
                    let cb = c.to_bytes_be();
                    payload.extend_from_slice(
                        &u16::try_from(cb.len()).unwrap_or(u16::MAX).to_be_bytes(),
                    );
                    payload.extend_from_slice(&cb);
                }
                outgoing.push(Message::broadcast(&self.party_id, 1, payload));
                for (pos, peer) in self.party_ids.iter().enumerate() {
                    if peer == &self.party_id {
                        continue;
                    }
                    let share = &shares[pos];
                    let d_i = RsaShare::from_bytes(share)?.d_i.clone();
                    let db = d_i.to_bytes_be();
                    let mut eval = Vec::with_capacity(5 + db.len());
                    eval.push(TAG_EVAL);
                    eval.push((pos + 1) as u8);
                    eval.extend_from_slice(
                        &u32::try_from(db.len()).unwrap_or(u32::MAX).to_be_bytes(),
                    );
                    eval.extend_from_slice(&db);
                    outgoing.push(Message::directed(&self.party_id, peer, 1, eval));
                }
                self.own_share = Some(shares[0].clone());
            }
        }

        if incoming.is_empty() {
            if self.material.is_some() && self.round_done >= 2 {
                return Ok(RoundResult::done());
            }
            return Ok(RoundResult::new(outgoing, false));
        }

        let mut params_msg: Option<&[u8]> = None;
        let mut eval: Option<Vec<u8>> = None;
        for msg in incoming {
            if msg.round != 1 || msg.payload.is_empty() {
                continue;
            }
            match msg.payload[0] {
                TAG_PARAMS => params_msg = Some(&msg.payload),
                TAG_EVAL => {
                    if !msg.is_for(&self.party_id) {
                        continue;
                    }
                    if msg.payload.len() < 6 {
                        return Err(RsaError::BadRoundMessage("eval header too short"));
                    }
                    let len = usize::try_from(u32::from_be_bytes([
                        msg.payload[2],
                        msg.payload[3],
                        msg.payload[4],
                        msg.payload[5],
                    ]))
                    .map_err(|_| RsaError::BadRoundMessage("eval length overflow"))?;
                    if msg.payload.len() != 6 + len {
                        return Err(RsaError::BadRoundMessage("eval length mismatch"));
                    }
                    eval = Some(msg.payload[6..].to_vec());
                }
                _ => continue,
            }
        }
        if let Some(p) = params_msg {
            if self.own_share.is_none() {
                let (n, e, commitments, threshold, party_count) = parse_params(p)?;
                let d_i = BigUint::from_bytes_be(
                    &eval.ok_or(RsaError::BadRoundMessage("missing own evaluation"))?,
                );
                if threshold != self.threshold || party_count != self.party_count {
                    return Err(RsaError::BadRoundMessage("roster mismatch"));
                }
                let share = RsaShare {
                    n,
                    e,
                    d_i,
                    threshold,
                    party_count,
                    party_index: self.party_index,
                    commitments,
                };
                share.verify()?;
                self.own_share = Some(share.to_bytes());
            }
        } else if self.own_share.is_none() {
            return Err(RsaError::BadRoundMessage("missing dealer parameters"));
        }
        Ok(RoundResult::done())
    }
}

fn parse_params(p: &[u8]) -> Result<(BigUint, BigUint, Vec<BigUint>, u32, u32)> {
    if p.len() < 3 {
        return Err(RsaError::BadRoundMessage("params header too short"));
    }
    let threshold = u32::from(p[1]);
    let party_count = u32::from(p[2]);
    let mut pos = 3;
    let read_u16 = |pos: &mut usize| -> Result<usize> {
        if p.len() < *pos + 2 {
            return Err(RsaError::BadRoundMessage("truncated length"));
        }
        let v = usize::from(u16::from_be_bytes([p[*pos], p[*pos + 1]]));
        *pos += 2;
        Ok(v)
    };
    let n_len = read_u16(&mut pos)?;
    if p.len() < pos + n_len {
        return Err(RsaError::BadRoundMessage("truncated modulus"));
    }
    let n = BigUint::from_bytes_be(&p[pos..pos + n_len]);
    pos += n_len;
    let e_len = read_u16(&mut pos)?;
    if p.len() < pos + e_len {
        return Err(RsaError::BadRoundMessage("truncated exponent"));
    }
    let e = BigUint::from_bytes_be(&p[pos..pos + e_len]);
    pos += e_len;
    if p.len() < pos + 1 {
        return Err(RsaError::BadRoundMessage("truncated commitment count"));
    }
    let comm_len = usize::from(p[pos]);
    pos += 1;
    let mut commitments = Vec::with_capacity(comm_len);
    for _ in 0..comm_len {
        let c_len = read_u16(&mut pos)?;
        if p.len() < pos + c_len {
            return Err(RsaError::BadRoundMessage("truncated commitment"));
        }
        commitments.push(BigUint::from_bytes_be(&p[pos..pos + c_len]));
        pos += c_len;
    }
    Ok((n, e, commitments, threshold, party_count))
}

impl SessionImpl for DealerSession {
    fn round(&mut self, incoming: &[Message]) -> TcResult<RoundResult> {
        self.round_done = self.round_done.checked_add(1).ok_or_else(|| {
            confium_tc::error::RoundOverflowSnafu {
                round: self.round_done,
            }
            .build()
        })?;
        let result = match self.round_done {
            1 | 2 => self.round1(incoming),
            other => return Err(confium_tc::error::RoundOverflowSnafu { round: other }.build()),
        };
        result.map_err(RsaError::framework)
    }

    fn result(&self) -> TcResult<Vec<u8>> {
        self.own_share
            .clone()
            .ok_or_else(|| RsaError::SessionNotComplete.framework())
    }

    fn destroy(&mut self) {
        self.own_share = None;
        self.material = None;
    }
}

macro_rules! register_size {
    ($sig:ident, $dealer:ident, $bits:literal) => {
        #[doc = concat!("Shoup threshold RSA over ", stringify!($bits), "-bit moduli.")]
        pub struct $sig;

        impl TcScheme for $sig {
            fn name(&self) -> &'static str {
                concat!("Shoup-RSA", stringify!($bits))
            }
            fn kind(&self) -> TcSchemeKind {
                TcSchemeKind::Signature
            }
            fn create_session(&self, params: &SessionParams) -> TcResult<Box<dyn SessionImpl>> {
                let expected = $bits;
                let session = SignSession::build(params).map_err(RsaError::framework)?;
                let share_bytes = params
                    .local_share
                    .as_ref()
                    .map(|s| s.bytes().to_vec())
                    .unwrap_or_default();
                let share = RsaShare::from_bytes(&share_bytes).map_err(RsaError::framework)?;
                if share.n.bits() != expected {
                    return Err(RsaError::BadShare(concat!(
                        "modulus size does not match ",
                        stringify!($bits)
                    ))
                    .framework());
                }
                Ok(session)
            }
        }

        #[doc = concat!("Dealer sharing of an existing ", stringify!($bits), "-bit RSA key.")]
        pub struct $dealer;

        impl TcScheme for $dealer {
            fn name(&self) -> &'static str {
                concat!("Shoup-RSA", stringify!($bits), "-Dealer")
            }
            fn kind(&self) -> TcSchemeKind {
                TcSchemeKind::Dkg
            }
            fn create_session(&self, params: &SessionParams) -> TcResult<Box<dyn SessionImpl>> {
                DealerSession::build(params).map_err(RsaError::framework)
            }
        }

        confium_tc::register_tc_scheme!($sig);
        confium_tc::register_tc_scheme!($dealer);
    };
}

register_size!(ShoupRsa2048, ShoupRsa2048Dealer, 2048);
register_size!(ShoupRsa3072, ShoupRsa3072Dealer, 3072);
register_size!(ShoupRsa4096, ShoupRsa4096Dealer, 4096);
