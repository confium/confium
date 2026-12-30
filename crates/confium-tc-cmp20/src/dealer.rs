//! Dealer-based sharing of an existing scalar (issue #362, item 4).
//!
//! A public key that verifiers already trust cannot become
//! threshold-signed unless its private scalar keeps its public key.
//! The dealer mode takes a scalar `d` the dealer already holds,
//! distributes Shamir shares of it with Feldman VSS (so every party
//! verifies against the existing public key `Q = d·G`), and requires
//! the dealer to destroy `d` afterwards. The resulting public key is
//! byte-for-byte the original one; the scheme produces standard
//! ECDSA signatures with the CMP20 signing path.
//!
//! ## Trust model
//!
//! The dealer sees the scalar at setup time — this is the documented
//! assumption (issue #368 provides the auditable ceremony tooling that
//! makes the assumption explicit: air-gapped split, signed transcript,
//! destruction attestation). Keep the interactive DKG for fresh keys.

use elliptic_curve::CurveGroup;
use elliptic_curve::Field;
use elliptic_curve::Group;
use elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};

use confium_tc::Result;
use confium_tc::message::Message;
use confium_tc::registry::{RoundResult, SessionImpl};
use confium_tc::session::SessionParams;

use crate::curve::{
    AffineOf, Cmp20Curve, ProjectiveOf, ScalarOf, compressed_point_bytes, scalar_bytes,
    scalar_from_index, scalar_from_repr,
};
use crate::error::{Cmp20ErrorCode, scheme_error};
use crate::share::Cmp20Share;
use crate::vss::FeldmanVss;

/// Dealer DKG scheme over P-256. Registered as `CMP20-ECDSA-P256-Dealer`.
pub type DealerDkgP256 = DealerDkg<p256::NistP256>;

/// Dealer DKG scheme over P-384. Registered as `CMP20-ECDSA-P384-Dealer`.
pub type DealerDkgP384 = DealerDkg<p384::NistP384>;

/// Dealer DKG scheme over P-521. Registered as `CMP20-ECDSA-P521-Dealer`.
pub type DealerDkgP521 = DealerDkg<p521::NistP521>;

/// Dealer DKG scheme over brainpoolP512r1. Registered as
/// `CMP20-ECDSA-BP512-Dealer`.
pub type DealerDkgBp512 = DealerDkg<confium_bp512::BrainpoolP512r1>;

/// Dealer-DKG over secp256k1 (registered as
/// `CMP20-ECDSA-SECP256K1-Dealer`).
pub type DealerDkgSecp256k1 = DealerDkg<k256::Secp256k1>;

/// Dealer-based DKG scheme over curve `C`.
pub struct DealerDkg<C: Cmp20Curve = p256::NistP256> {
    _curve: std::marker::PhantomData<C>,
}

impl<C: Cmp20Curve> Default for DealerDkg<C> {
    fn default() -> Self {
        Self {
            _curve: std::marker::PhantomData,
        }
    }
}

impl<C: Cmp20Curve + 'static> DealerDkg<C>
where
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: ToSec1Point<C> + FromSec1Point<C>,
{
    /// Build a session. The scalar travels in `params.message` as
    /// big-endian field bytes, supplied only to the dealer party
    /// (`this_party_idx == 0`); every other party builds with
    /// `message == None`. The dealer must be party index 0 so the
    /// recipient roles are unambiguous.
    pub fn build_session(params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        let party_id = params.parties.get(params.this_party_idx)?.id.clone();
        let n = params.parties.len();
        let t = params.threshold as usize;
        let party_idx_1based = (params.this_party_idx + 1) as u32;
        let party_ids: Vec<String> = params
            .parties
            .parties()
            .iter()
            .map(|p| p.id.clone())
            .collect();

        let is_dealer = params.this_party_idx == 0;
        let secret = if is_dealer {
            let bytes = params
                .message
                .as_ref()
                .ok_or_else(|| scheme_error(Cmp20ErrorCode::BAD_SHARE))?;
            scalar_from_repr::<C>(bytes).ok_or_else(|| scheme_error(Cmp20ErrorCode::BAD_SHARE))?
        } else {
            if params.message.is_some() {
                return Err(scheme_error(Cmp20ErrorCode::BAD_SHARE));
            }
            ScalarOf::<C>::ZERO
        };
        let secret_len = scalar_bytes::<C>();
        if is_dealer
            && params
                .message
                .as_ref()
                .map(|m| m.len() != secret_len)
                .unwrap_or(true)
        {
            return Err(scheme_error(Cmp20ErrorCode::BAD_SHARE));
        }

        let vss = is_dealer.then(|| {
            let mut coeffs = Vec::with_capacity(t);
            coeffs.push(secret);
            for _ in 1..t {
                coeffs.push(ScalarOf::<C>::random(&mut {
                    use elliptic_curve::rand_core::UnwrapErr;
                    use getrandom::SysRng;
                    UnwrapErr(SysRng)
                }));
            }
            let g = ProjectiveOf::<C>::generator();
            let commitments: Vec<AffineOf<C>> =
                coeffs.iter().map(|a| (g * a).to_affine()).collect();
            let shares: Vec<ScalarOf<C>> = (1..=n as u64)
                .map(|i| {
                    let x = scalar_from_index::<C>(i);
                    let mut acc = ScalarOf::<C>::ZERO;
                    for &a in coeffs.iter().rev() {
                        acc = acc * x + a;
                    }
                    acc
                })
                .collect();
            FeldmanVss::<C> {
                commitments,
                shares,
                secret,
            }
        });

        Ok(Box::new(DealerDkgSession::<C> {
            party_id,
            party_idx_1based,
            party_ids,
            t,
            our_vss: vss,
            received_share: None,
            joint_public_key: None,
            round_done: 0,
        }))
    }
}

pub struct DealerDkgSession<C: Cmp20Curve = p256::NistP256>
where
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: ToSec1Point<C>,
{
    party_id: String,
    party_idx_1based: u32,
    party_ids: Vec<String>,
    t: usize,
    our_vss: Option<FeldmanVss<C>>,
    received_share: Option<ScalarOf<C>>,
    joint_public_key: Option<AffineOf<C>>,
    round_done: u8,
}

const TAG_COMMITMENTS: u8 = 0xCD;
const TAG_SHARE: u8 = 0xCF;

impl<C: Cmp20Curve> DealerDkgSession<C>
where
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: ToSec1Point<C> + FromSec1Point<C>,
{
    fn round1_deal_and_assemble(&mut self, incoming: &[Message]) -> Result<RoundResult> {
        let point_len = compressed_point_bytes::<C>();
        let scalar_len = scalar_bytes::<C>();
        let mut outgoing = Vec::new();

        if let Some(vss) = &self.our_vss {
            // Dealer: broadcast commitments, direct every peer its share.
            let commitments_bytes = FeldmanVss::<C>::encode_commitments(&vss.commitments);
            let mut bc_payload = Vec::with_capacity(3 + commitments_bytes.len());
            bc_payload.push(TAG_COMMITMENTS);
            bc_payload.push(self.party_idx_1based as u8);
            bc_payload.push(vss.commitments.len() as u8);
            bc_payload.extend_from_slice(&commitments_bytes);
            outgoing.push(Message::broadcast(&self.party_id, 1, bc_payload));

            for (peer_pos, peer_id) in self.party_ids.iter().enumerate() {
                if peer_id == &self.party_id {
                    continue;
                }
                let eval = vss.shares[peer_pos];
                let mut payload = Vec::with_capacity(2 + scalar_len);
                payload.push(TAG_SHARE);
                payload.push(self.party_idx_1based as u8);
                payload.extend_from_slice(&crate::curve::scalar_to_repr::<C>(&eval));
                outgoing.push(Message::directed(&self.party_id, peer_id, 1, payload));
            }
        }

        if incoming.is_empty() {
            if let Some(vss) = &self.our_vss {
                // The dealer is the only sender. Emit the deal on the
                // first framework call; finalize on the second (same
                // send-then-receive cadence as the interactive DKG).
                if self.round_done < 2 {
                    return Ok(RoundResult::new(outgoing, false));
                }
                let own = vss.shares[self.party_idx_1based as usize - 1];
                if !FeldmanVss::<C>::verify_share(
                    &vss.commitments,
                    self.party_idx_1based as u64,
                    own,
                ) {
                    return Err(scheme_error(Cmp20ErrorCode::VSS_VERIFY_FAILED));
                }
                self.joint_public_key = Some(vss.public_key());
                self.received_share = Some(own);
                return Ok(RoundResult::done());
            }
            return Ok(RoundResult::new(outgoing, false));
        }

        let mut commitments: Option<Vec<AffineOf<C>>> = None;
        let mut our_share: Option<ScalarOf<C>> = None;

        for msg in incoming {
            if msg.round != 1 || msg.payload.is_empty() {
                continue;
            }
            match msg.payload[0] {
                TAG_COMMITMENTS => {
                    if msg.payload.len() < 3 {
                        return Err(scheme_error(Cmp20ErrorCode::BAD_ROUND_MESSAGE));
                    }
                    let _dealer_idx = msg.payload[1] as u64;
                    let num_c = msg.payload[2] as usize;
                    let expected = 3 + num_c * point_len;
                    if msg.payload.len() != expected {
                        return Err(scheme_error(Cmp20ErrorCode::BAD_ROUND_MESSAGE));
                    }
                    let cs = FeldmanVss::<C>::decode_commitments(&msg.payload[3..expected])
                        .ok_or_else(|| scheme_error(Cmp20ErrorCode::BAD_ROUND_MESSAGE))?;
                    if cs.len() != num_c || cs.len() < self.t {
                        return Err(scheme_error(Cmp20ErrorCode::VSS_VERIFY_FAILED));
                    }
                    commitments = Some(cs);
                }
                TAG_SHARE => {
                    if msg.payload.len() != 2 + scalar_len {
                        return Err(scheme_error(Cmp20ErrorCode::BAD_ROUND_MESSAGE));
                    }
                    if !msg.is_for(&self.party_id) {
                        continue;
                    }
                    let eval = scalar_from_repr::<C>(&msg.payload[2..2 + scalar_len])
                        .ok_or_else(|| scheme_error(Cmp20ErrorCode::BAD_ROUND_MESSAGE))?;
                    our_share = Some(eval);
                }
                _ => continue,
            }
        }

        let (joint_public_key, share) = if let Some(vss) = &self.our_vss {
            // Dealer: verify its own evaluation against its own
            // commitments, then publish the joint key C_0 = g^d.
            let own = vss.shares[self.party_idx_1based as usize - 1];
            if !FeldmanVss::<C>::verify_share(&vss.commitments, self.party_idx_1based as u64, own) {
                return Err(scheme_error(Cmp20ErrorCode::VSS_VERIFY_FAILED));
            }
            (vss.public_key(), Some(own))
        } else {
            // Recipient: verify the share against the dealer's
            // commitments before accepting it.
            let cs = commitments
                .as_ref()
                .ok_or_else(|| scheme_error(Cmp20ErrorCode::VSS_VERIFY_FAILED))?;
            let share = our_share.ok_or_else(|| scheme_error(Cmp20ErrorCode::BAD_ROUND_MESSAGE))?;
            if !FeldmanVss::<C>::verify_share(cs, self.party_idx_1based as u64, share) {
                return Err(scheme_error(Cmp20ErrorCode::VSS_VERIFY_FAILED));
            }
            (cs[0], Some(share))
        };

        self.joint_public_key = Some(joint_public_key);
        self.received_share = share;

        Ok(RoundResult::done())
    }
}

impl<C: Cmp20Curve> SessionImpl for DealerDkgSession<C>
where
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: ToSec1Point<C> + FromSec1Point<C>,
{
    fn round(&mut self, incoming: &[Message]) -> Result<RoundResult> {
        self.round_done = self.round_done.checked_add(1).ok_or_else(|| {
            confium_tc::error::RoundOverflowSnafu {
                round: u32::from(self.round_done),
            }
            .build()
        })?;
        match self.round_done {
            1 | 2 => self.round1_deal_and_assemble(incoming),
            other => Err(confium_tc::error::RoundOverflowSnafu {
                round: u32::from(other),
            }
            .build()),
        }
    }

    fn result(&self) -> Result<Vec<u8>> {
        if self.round_done < 1 || self.received_share.is_none() {
            return Err(confium_tc::error::SessionNotCompleteSnafu {}.build());
        }
        let combined = self
            .received_share
            .ok_or_else(|| scheme_error(Cmp20ErrorCode::INTERNAL))?;
        let pk = self
            .joint_public_key
            .ok_or_else(|| scheme_error(Cmp20ErrorCode::INTERNAL))?;
        let x_i = Option::<crate::curve::NonZeroScalarOf<C>>::from(
            crate::curve::NonZeroScalarOf::<C>::new(combined),
        )
        .ok_or_else(|| scheme_error(Cmp20ErrorCode::INTERNAL))?;
        let share = Cmp20Share::<C>::from_parts(x_i, pk, self.party_idx_1based);
        Ok(share.to_bytes())
    }

    fn destroy(&mut self) {
        if let Some(vss) = &mut self.our_vss {
            vss.secret = ScalarOf::<C>::ZERO;
            vss.shares.fill(ScalarOf::<C>::ZERO);
        }
        self.our_vss = None;
        self.received_share = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::curve::scalar_to_repr;
    use confium_tc::party::{Party, PartyList};

    type C = p256::NistP256;

    fn params_for_dealer(
        secret: &[u8],
        n: usize,
        t: u32,
        idx: usize,
        scheme: &str,
    ) -> SessionParams {
        let roster: Vec<Party> = (0..n).map(|i| Party::inproc(format!("p{}", i))).collect();
        SessionParams {
            scheme: scheme.to_string(),
            parties: PartyList::from_parties(roster),
            threshold: t,
            this_party_idx: idx,
            local_share: None,
            message: if idx == 0 {
                Some(secret.to_vec())
            } else {
                None
            },
        }
    }

    fn run_dealer<C: Cmp20Curve>(secret: &[u8], n: usize, t: u32, scheme: &str) -> Vec<Vec<u8>>
    where
        C::FieldBytesSize: ModulusSize,
        AffineOf<C>: ToSec1Point<C> + FromSec1Point<C>,
    {
        let party_ids: Vec<String> = (0..n).map(|i| format!("p{}", i)).collect();
        let mut sessions: Vec<Box<dyn SessionImpl>> = (0..n)
            .map(|i| {
                let p = params_for_dealer(secret, n, t, i, scheme);
                DealerDkg::<C>::build_session(&p).expect("session")
            })
            .collect();

        let mut outgoing_r1: Vec<Vec<Message>> = Vec::new();
        for sess in sessions.iter_mut() {
            let r = sess.round(&[]).expect("round 1 deal");
            assert!(!r.complete);
            outgoing_r1.push(r.outgoing);
        }

        let mut incoming: Vec<Vec<Message>> = vec![Vec::new(); n];
        for (sender_pos, outs) in outgoing_r1.iter().enumerate() {
            for m in outs {
                for (recv_pos, pid) in party_ids.iter().enumerate() {
                    if recv_pos == sender_pos {
                        continue;
                    }
                    if m.is_for(pid) {
                        incoming[recv_pos].push(m.clone());
                    }
                }
            }
        }

        for (i, sess) in sessions.iter_mut().enumerate() {
            let r = sess.round(&incoming[i]).expect("round 1 assemble");
            assert!(r.complete, "dealer DKG must complete in one round");
        }

        sessions
            .iter()
            .map(|s| s.result().expect("result"))
            .collect()
    }

    #[test]
    fn dealer_share_reproduces_public_key_p256() {
        let d = crate::curve::scalar_from_index::<C>(1234567);
        let g = ProjectiveOf::<C>::generator();
        let original_pk = (g * d).to_affine().to_sec1_point(true).as_bytes().to_vec();

        let blobs = run_dealer::<C>(&scalar_to_repr::<C>(&d), 3, 2, crate::DEALER_SCHEME_NAME);
        assert_eq!(blobs.len(), 3);
        for b in &blobs {
            let s = Cmp20Share::<C>::from_bytes(b).expect("share");
            assert_eq!(
                s.public_key.to_sec1_point(true).as_bytes(),
                &original_pk[..],
                "dealer sharing must preserve the public key"
            );
        }
    }

    #[test]
    fn dealer_share_reproduces_public_key_p384() {
        type C = p384::NistP384;
        let d = crate::curve::hash_to_scalar::<C>(b"existing release key");
        let g = ProjectiveOf::<C>::generator();
        let original_pk = (g * d).to_affine().to_sec1_point(true).as_bytes().to_vec();

        let blobs = run_dealer::<C>(
            &scalar_to_repr::<C>(&d),
            3,
            2,
            crate::P384_DEALER_SCHEME_NAME,
        );
        for b in &blobs {
            let s = Cmp20Share::<C>::from_bytes(b).expect("share");
            assert_eq!(
                s.public_key.to_sec1_point(true).as_bytes(),
                &original_pk[..]
            );
        }
    }

    #[test]
    fn dealer_share_reproduces_public_key_p521() {
        type C = p521::NistP521;
        let d = crate::curve::hash_to_scalar::<C>(b"existing p521 release key");
        let g = ProjectiveOf::<C>::generator();
        let original_pk = (g * d).to_affine().to_sec1_point(true).as_bytes().to_vec();

        let blobs = run_dealer::<C>(
            &scalar_to_repr::<C>(&d),
            3,
            2,
            crate::P521_DEALER_SCHEME_NAME,
        );
        assert_eq!(blobs.len(), 3);
        for b in &blobs {
            let s = Cmp20Share::<C>::from_bytes(b).expect("share");
            assert_eq!(
                s.public_key.to_sec1_point(true).as_bytes(),
                &original_pk[..],
                "dealer sharing must preserve the public key"
            );
        }
    }

    #[test]
    fn dealer_rejects_secret_of_wrong_length() {
        let p = params_for_dealer(&[1u8; 16], 3, 2, 0, crate::DEALER_SCHEME_NAME);
        assert!(DealerDkg::<C>::build_session(&p).is_err());
        // One byte short of P-521's 66-byte scalar.
        let p = params_for_dealer(&[1u8; 65], 3, 2, 0, crate::P521_DEALER_SCHEME_NAME);
        assert!(DealerDkg::<p521::NistP521>::build_session(&p).is_err());
    }

    #[test]
    fn non_dealer_with_secret_rejected() {
        let secret = [0u8; 32];
        let mut p = params_for_dealer(&secret, 3, 2, 1, crate::DEALER_SCHEME_NAME);
        // A recipient session must never carry the dealer's secret.
        p.message = Some(secret.to_vec());
        assert!(DealerDkg::<C>::build_session(&p).is_err());

        let mut p = params_for_dealer(&secret, 3, 2, 1, crate::P521_DEALER_SCHEME_NAME);
        p.message = Some(secret.to_vec());
        assert!(DealerDkg::<p521::NistP521>::build_session(&p).is_err());
    }
}
