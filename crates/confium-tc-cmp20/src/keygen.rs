//! CMP20 non-interactive distributed key generation, generic over the curve.
//!
//! CMP20's headline DKG improvement over GG18 is that key generation is
//! **non-interactive**: a single broadcast round suffices. Each party
//! deals a Feldman VSS and bundles, into one outgoing message, both its
//! commitment list (broadcast) and every peer's polynomial evaluation
//! (directed). Recipients verify everything locally in the same round
//! and assemble their combined share + the joint public key without any
//! further interaction.
//!
//! After the round every party holds a combined share
//! `x_i = sum_d f_d(i)` and the joint public key
//! `X = prod_d g^{secret_d} = g^{sum secret_d}`. The combined secret is
//! never reconstructed.
//!
//! ## Rounds
//!
//! - **Round 1 — deal and assemble.** Broadcast Feldman commitments plus
//!   a directed share for every peer, all tagged for round 1. On
//!   receipt, verify each dealer's commitments against the bundled
//!   evaluation addressed to us, sum the verified shares into `x_i`,
//!   and compute the joint public key. Complete.

use elliptic_curve::CurveGroup;
use elliptic_curve::Field;
use elliptic_curve::Group;
use elliptic_curve::rand_core::UnwrapErr;
use elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};
use getrandom::SysRng;

use confium_tc::Result;
use confium_tc::message::Message;
use confium_tc::registry::{RoundResult, SessionImpl};
use confium_tc::session::SessionParams;

use crate::curve::{
    AffineOf, Cmp20Curve, ProjectiveOf, ScalarOf, compressed_point_bytes, scalar_bytes,
    scalar_from_repr,
};
use crate::error::{Cmp20ErrorCode, scheme_error};
use crate::share::{Cmp20Share, SHARE_BYTES};
use crate::vss::FeldmanVss;

/// CMP20 DKG scheme over P-256. Registered as `CMP20-ECDSA-P256`.
pub type Cmp20DkgP256 = Cmp20Dkg<p256::NistP256>;

/// CMP20 DKG scheme over P-384. Registered as `CMP20-ECDSA-P384`.
pub type Cmp20DkgP384 = Cmp20Dkg<p384::NistP384>;

/// CMP20 DKG scheme over P-521. Registered as `CMP20-ECDSA-P521`.
pub type Cmp20DkgP521 = Cmp20Dkg<p521::NistP521>;

/// CMP20 DKG scheme over brainpoolP512r1. Registered as
/// `CMP20-ECDSA-BP512`.
pub type Cmp20DkgBp512 = Cmp20Dkg<confium_bp512::BrainpoolP512r1>;

/// CMP20 non-interactive DKG over secp256k1 (registered as
/// `CMP20-ECDSA-SECP256K1`).
pub type Cmp20DkgSecp256k1 = Cmp20Dkg<k256::Secp256k1>;

/// CMP20 non-interactive DKG scheme over curve `C`.
pub struct Cmp20Dkg<C: Cmp20Curve = p256::NistP256> {
    _curve: std::marker::PhantomData<C>,
}

impl<C: Cmp20Curve> Default for Cmp20Dkg<C> {
    fn default() -> Self {
        Self {
            _curve: std::marker::PhantomData,
        }
    }
}

impl<C: Cmp20Curve + 'static> Cmp20Dkg<C> {
    pub fn build_session(params: &SessionParams) -> Result<Box<dyn SessionImpl>>
    where
        C::FieldBytesSize: ModulusSize,
        AffineOf<C>: ToSec1Point<C> + FromSec1Point<C>,
    {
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

        let vss = FeldmanVss::<C>::deal(&mut UnwrapErr(SysRng), n, t);

        Ok(Box::new(Cmp20DkgSession::<C> {
            party_id,
            party_idx_1based,
            party_ids,
            n,
            t,
            our_vss: vss,
            received_shares: Vec::new(),
            joint_public_key: None,
            our_combined_share: None,
            round_done: 0,
        }))
    }
}

pub struct Cmp20DkgSession<C: Cmp20Curve = p256::NistP256> {
    party_id: String,
    party_idx_1based: u32,
    party_ids: Vec<String>,
    n: usize,
    t: usize,
    our_vss: FeldmanVss<C>,
    received_shares: Vec<(u64, ScalarOf<C>)>,
    joint_public_key: Option<AffineOf<C>>,
    our_combined_share: Option<ScalarOf<C>>,
    round_done: u8,
}

const TAG_COMMITMENTS: u8 = 0xCC;
const TAG_SHARE: u8 = 0xCE;

impl<C: Cmp20Curve> Cmp20DkgSession<C>
where
    C::FieldBytesSize: ModulusSize,
    AffineOf<C>: ToSec1Point<C> + FromSec1Point<C>,
{
    /// Single non-interactive round: broadcast commitments and direct-send
    /// every peer its evaluation in one batch. All messages are tagged
    /// for round 1 — the framework delivers them all back in the same
    /// `round` call, where verification and assembly happen.
    fn round1_deal_and_assemble(&mut self, incoming: &[Message]) -> Result<RoundResult> {
        let point_len = compressed_point_bytes::<C>();
        let mut outgoing = Vec::with_capacity(1 + self.n);

        // Broadcast our commitment list.
        let commitments_bytes = FeldmanVss::<C>::encode_commitments(&self.our_vss.commitments);
        let mut bc_payload = Vec::with_capacity(3 + commitments_bytes.len());
        bc_payload.push(TAG_COMMITMENTS);
        bc_payload.push(self.party_idx_1based as u8);
        bc_payload.push(self.our_vss.commitments.len() as u8);
        bc_payload.extend_from_slice(&commitments_bytes);
        outgoing.push(Message::broadcast(&self.party_id, 1, bc_payload));

        // Directed-send each peer its polynomial evaluation in the same
        // round. CMP20's non-interactive property comes from bundling
        // these with the broadcast above.
        let scalar_len = scalar_bytes::<C>();
        for (peer_pos, peer_id) in self.party_ids.iter().enumerate() {
            if peer_id == &self.party_id {
                continue;
            }
            let eval = self.our_vss.shares[peer_pos];
            let mut payload = Vec::with_capacity(2 + scalar_len);
            payload.push(TAG_SHARE);
            payload.push(self.party_idx_1based as u8);
            payload.extend_from_slice(&crate::curve::scalar_to_repr::<C>(&eval));
            outgoing.push(Message::directed(&self.party_id, peer_id, 1, payload));
        }

        // Process incoming messages in the same round. On the first call
        // `incoming` is empty (no peer has broadcast yet) — we emit our
        // deal and stay incomplete so the framework re-enters with the
        // peer messages. When peer messages are present we verify and
        // assemble. A 1-of-1 roster has no peers, so no incoming message
        // ever arrives: the self-evaluation + self-commitment fold below
        // is the whole ceremony, so we assemble immediately.
        if incoming.is_empty() && self.n > 1 {
            return Ok(RoundResult::new(outgoing, false));
        }

        let mut commitments_by_dealer: Vec<(u64, Vec<AffineOf<C>>)> = Vec::new();
        let mut own_evaluations: Vec<(u64, ScalarOf<C>)> = Vec::new();

        for msg in incoming {
            if msg.round != 1 || msg.payload.is_empty() {
                continue;
            }
            let tag = msg.payload[0];
            match tag {
                TAG_COMMITMENTS => {
                    if msg.payload.len() < 3 {
                        return Err(scheme_error(Cmp20ErrorCode::BAD_ROUND_MESSAGE));
                    }
                    let dealer_idx = msg.payload[1] as u64;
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
                    commitments_by_dealer.push((dealer_idx, cs));
                }
                TAG_SHARE => {
                    if msg.payload.len() != 2 + scalar_len {
                        return Err(scheme_error(Cmp20ErrorCode::BAD_ROUND_MESSAGE));
                    }
                    if !msg.is_for(&self.party_id) {
                        continue;
                    }
                    let dealer_idx = msg.payload[1] as u64;
                    let eval = scalar_from_repr::<C>(&msg.payload[2..2 + scalar_len])
                        .ok_or_else(|| scheme_error(Cmp20ErrorCode::BAD_ROUND_MESSAGE))?;
                    own_evaluations.push((dealer_idx, eval));
                }
                _ => continue,
            }
        }

        // Fold in our own self-evaluation + self-commitments so the
        // verification loop below covers our own deal uniformly.
        own_evaluations.push((
            self.party_idx_1based as u64,
            self.our_vss.shares[self.party_idx_1based as usize - 1],
        ));
        let self_idx = self.party_idx_1based as u64;
        if !commitments_by_dealer.iter().any(|(d, _)| *d == self_idx) {
            commitments_by_dealer.push((self_idx, self.our_vss.commitments.clone()));
        }

        let mut verified_shares: Vec<(u64, ScalarOf<C>)> = Vec::new();
        for (dealer_idx, eval) in &own_evaluations {
            let commitments = commitments_by_dealer
                .iter()
                .find(|(d, _)| d == dealer_idx)
                .map(|(_, c)| c.as_slice())
                .ok_or_else(|| scheme_error(Cmp20ErrorCode::VSS_VERIFY_FAILED))?;
            if !FeldmanVss::<C>::verify_share(commitments, self.party_idx_1based as u64, *eval) {
                return Err(scheme_error(Cmp20ErrorCode::VSS_VERIFY_FAILED));
            }
            verified_shares.push((*dealer_idx, *eval));
        }

        let distinct_dealers: std::collections::HashSet<u64> =
            verified_shares.iter().map(|(d, _)| *d).collect();
        if distinct_dealers.len() < self.t {
            return Err(scheme_error(Cmp20ErrorCode::BELOW_THRESHOLD));
        }

        let combined: ScalarOf<C> = verified_shares
            .iter()
            .fold(ScalarOf::<C>::ZERO, |acc, &(_, ev)| acc + ev);
        self.received_shares = verified_shares;
        self.our_combined_share = Some(combined);

        // Joint public key X = product over all dealers of C_0^{(d)}.
        let mut joint = ProjectiveOf::<C>::identity();
        for (_, cs) in &commitments_by_dealer {
            joint += ProjectiveOf::<C>::from(cs[0]);
        }
        self.joint_public_key = Some(joint.to_affine());

        Ok(RoundResult::done())
    }
}

impl<C: Cmp20Curve> SessionImpl for Cmp20DkgSession<C>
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
            // CMP20 DKG is logically one round, but the framework drives
            // it as two `round` calls: the first emits our deal with no
            // incoming, the second receives peer deals and assembles.
            // Both calls dispatch to the same handler, which branches on
            // whether `incoming` is populated.
            1 | 2 => self.round1_deal_and_assemble(incoming),
            other => Err(confium_tc::error::RoundOverflowSnafu {
                round: u32::from(other),
            }
            .build()),
        }
    }

    fn result(&self) -> Result<Vec<u8>> {
        if self.round_done < 1 || self.our_combined_share.is_none() {
            return Err(confium_tc::error::SessionNotCompleteSnafu {}.build());
        }
        let combined = self
            .our_combined_share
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
        if let Some(s) = self.our_combined_share.take() {
            let _ = s;
        }
        for (_, s) in self.received_shares.drain(..) {
            let _ = s;
        }
        self.our_vss.shares.fill(ScalarOf::<C>::ZERO);
    }
}

/// Parse a DKG-produced share blob.
pub fn parse_share(bytes: &[u8]) -> Result<Cmp20Share> {
    if bytes.len() != SHARE_BYTES {
        return Err(scheme_error(Cmp20ErrorCode::BAD_SHARE));
    }
    Cmp20Share::from_bytes(bytes)
}

#[cfg(test)]
pub(crate) fn reconstruct_secret_for_test(shares: &[Cmp20Share]) -> ScalarOf<p256::NistP256> {
    use crate::lagrange;
    let pairs: Vec<_> = shares
        .iter()
        .map(|s| (ScalarOf::<p256::NistP256>::from(s.party_idx), s.scalar()))
        .collect();
    lagrange::lagrange_weighted_sum::<p256::NistP256>(&pairs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::curve::scalar_from_index;
    use confium_tc::party::{Party, PartyList};
    use confium_tc::share::Share;
    use elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};

    fn params(n: usize, t: u32, idx: usize) -> SessionParams {
        let roster: Vec<Party> = (0..n).map(|i| Party::inproc(format!("p{}", i))).collect();
        SessionParams {
            scheme: crate::DKG_SCHEME_NAME.to_string(),
            parties: PartyList::from_parties(roster),
            threshold: t,
            this_party_idx: idx,
            local_share: None,
            message: None,
        }
    }

    fn params_for(scheme: &str, n: usize, t: u32, idx: usize) -> SessionParams {
        let mut p = params(n, t, idx);
        p.scheme = scheme.to_string();
        p
    }

    /// Drive the non-interactive DKG to completion. The first `round`
    /// call emits each party's deal; the second receives peer deals and
    /// assembles. From the protocol's perspective this is still a single
    /// broadcast round — the two calls reflect the framework's
    /// send-then-receive cadence, not an extra protocol round.
    fn run_dkg_generic<C: Cmp20Curve>(n: usize, t: u32, scheme: &str) -> Vec<Cmp20Share<C>>
    where
        C::FieldBytesSize: ModulusSize,
        AffineOf<C>: ToSec1Point<C> + FromSec1Point<C>,
    {
        let party_ids: Vec<String> = (0..n).map(|i| format!("p{}", i)).collect();
        let mut sessions: Vec<Box<dyn SessionImpl>> = (0..n)
            .map(|i| {
                let p = params_for(scheme, n, t, i);
                Cmp20Dkg::<C>::build_session(&p).expect("session")
            })
            .collect();

        // First pass: every party emits its deal (no incoming yet).
        let mut outgoing_r1: Vec<Vec<Message>> = Vec::new();
        for sess in sessions.iter_mut() {
            let r = sess.round(&[]).expect("round 1 deal");
            assert!(!r.complete, "round 1 must not complete without peer input");
            outgoing_r1.push(r.outgoing);
        }

        // Route each peer's messages to its recipients.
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

        // Second pass: each party verifies and assembles. This is still
        // the same protocol round — no new messages are emitted.
        for (i, sess) in sessions.iter_mut().enumerate() {
            let r = sess.round(&incoming[i]).expect("round 1 assemble");
            assert!(
                r.complete,
                "DKG must complete after the single broadcast round"
            );
        }

        sessions
            .iter()
            .map(|s| {
                let bytes = s.result().expect("result");
                Cmp20Share::<C>::from_bytes(&bytes).expect("share decodes")
            })
            .collect()
    }

    fn run_dkg(n: usize, t: u32) -> Vec<Cmp20Share> {
        run_dkg_generic::<p256::NistP256>(n, t, crate::DKG_SCHEME_NAME)
    }

    fn run_dkg_p384(n: usize, t: u32) -> Vec<Cmp20Share<p384::NistP384>> {
        run_dkg_generic::<p384::NistP384>(n, t, crate::P384_DKG_SCHEME_NAME)
    }

    fn run_dkg_p521(n: usize, t: u32) -> Vec<Cmp20Share<p521::NistP521>> {
        run_dkg_generic::<p521::NistP521>(n, t, crate::P521_DKG_SCHEME_NAME)
    }

    #[test]
    fn dkg_two_of_three_produces_consistent_shares() {
        let shares = run_dkg(3, 2);
        assert_eq!(shares.len(), 3);
        let pk0 = shares[0].public_key;
        for s in &shares[1..] {
            let a = pk0.to_sec1_point(true);
            let b = s.public_key.to_sec1_point(true);
            assert_eq!(a.as_bytes(), b.as_bytes(), "joint public key must match");
        }
        let secret_01 = reconstruct_secret_for_test(&shares[0..2]);
        let secret_02 = reconstruct_secret_for_test(&[shares[0].clone(), shares[2].clone()]);
        let secret_12 = reconstruct_secret_for_test(&shares[1..3]);
        assert_eq!(secret_01, secret_02);
        assert_eq!(secret_02, secret_12);
        let g = ProjectiveOf::<p256::NistP256>::generator();
        let expected_pk = (g * secret_01).to_affine();
        let got_pk = shares[0].public_key.to_sec1_point(true);
        let want_pk = expected_pk.to_sec1_point(true);
        assert_eq!(got_pk.as_bytes(), want_pk.as_bytes());
    }

    #[test]
    fn dkg_three_of_three_produces_consistent_shares() {
        let shares = run_dkg(3, 3);
        let secret = reconstruct_secret_for_test(&shares);
        let g = ProjectiveOf::<p256::NistP256>::generator();
        let pk = (g * secret).to_affine().to_sec1_point(true);
        assert_eq!(
            pk.as_bytes(),
            shares[0].public_key.to_sec1_point(true).as_bytes()
        );
    }

    #[test]
    fn dkg_p384_two_of_three_produces_consistent_shares() {
        let shares = run_dkg_p384(3, 2);
        assert_eq!(shares.len(), 3);
        let pk0 = shares[0].public_key.to_sec1_point(true);
        for s in &shares[1..] {
            let b = s.public_key.to_sec1_point(true);
            assert_eq!(
                pk0.as_bytes(),
                b.as_bytes(),
                "joint P-384 public key must match"
            );
        }
        let g = ProjectiveOf::<p384::NistP384>::generator();
        let pairs: Vec<_> = shares
            .iter()
            .map(|s| {
                (
                    scalar_from_index::<p384::NistP384>(s.party_idx as u64),
                    s.scalar(),
                )
            })
            .collect();
        let secret = crate::lagrange::lagrange_weighted_sum::<p384::NistP384>(&pairs[..2]);
        let expected_pk = (g * secret).to_affine().to_sec1_point(true);
        assert_eq!(
            shares[0].public_key.to_sec1_point(true).as_bytes(),
            expected_pk.as_bytes()
        );
    }

    #[test]
    fn dkg_p384_three_of_five_subset_recovers() {
        let shares = run_dkg_p384(5, 3);
        assert_eq!(shares.len(), 5);
        let g = ProjectiveOf::<p384::NistP384>::generator();
        let to_pairs = |slice: &[Cmp20Share<p384::NistP384>]| {
            slice
                .iter()
                .map(|s| {
                    (
                        scalar_from_index::<p384::NistP384>(s.party_idx as u64),
                        s.scalar(),
                    )
                })
                .collect::<Vec<_>>()
        };
        let s012 =
            crate::lagrange::lagrange_weighted_sum::<p384::NistP384>(&to_pairs(&shares[0..3]));
        let s123 =
            crate::lagrange::lagrange_weighted_sum::<p384::NistP384>(&to_pairs(&shares[1..4]));
        assert_eq!(s012, s123, "any 3-of-5 subset must recover the secret");
        let pk = (g * s012).to_affine().to_sec1_point(true);
        assert_eq!(
            pk.as_bytes(),
            shares[0].public_key.to_sec1_point(true).as_bytes()
        );
    }

    #[test]
    fn dkg_p521_two_of_three_produces_consistent_shares() {
        let shares = run_dkg_p521(3, 2);
        assert_eq!(shares.len(), 3);
        let pk0 = shares[0].public_key.to_sec1_point(true);
        for s in &shares[1..] {
            let b = s.public_key.to_sec1_point(true);
            assert_eq!(
                pk0.as_bytes(),
                b.as_bytes(),
                "joint P-521 public key must match"
            );
        }
        let g = ProjectiveOf::<p521::NistP521>::generator();
        let pairs: Vec<_> = shares
            .iter()
            .map(|s| {
                (
                    scalar_from_index::<p521::NistP521>(s.party_idx as u64),
                    s.scalar(),
                )
            })
            .collect();
        let secret = crate::lagrange::lagrange_weighted_sum::<p521::NistP521>(&pairs[..2]);
        let expected_pk = (g * secret).to_affine().to_sec1_point(true);
        assert_eq!(
            shares[0].public_key.to_sec1_point(true).as_bytes(),
            expected_pk.as_bytes()
        );
    }

    #[test]
    fn dkg_p521_three_of_five_subset_recovers() {
        let shares = run_dkg_p521(5, 3);
        assert_eq!(shares.len(), 5);
        let g = ProjectiveOf::<p521::NistP521>::generator();
        let to_pairs = |slice: &[Cmp20Share<p521::NistP521>]| {
            slice
                .iter()
                .map(|s| {
                    (
                        scalar_from_index::<p521::NistP521>(s.party_idx as u64),
                        s.scalar(),
                    )
                })
                .collect::<Vec<_>>()
        };
        // Prefix subset vs non-prefix subset must recover the secret.
        let s012 =
            crate::lagrange::lagrange_weighted_sum::<p521::NistP521>(&to_pairs(&shares[0..3]));
        let s234 =
            crate::lagrange::lagrange_weighted_sum::<p521::NistP521>(&to_pairs(&shares[2..5]));
        let scattered = [shares[0].clone(), shares[1].clone(), shares[4].clone()];
        let s014 =
            crate::lagrange::lagrange_weighted_sum::<p521::NistP521>(&to_pairs(&scattered[..]));
        assert_eq!(s012, s234, "any 3-of-5 subset must recover the secret");
        assert_eq!(s012, s014, "scattered 3-of-5 subset must recover too");
        let pk = (g * s012).to_affine().to_sec1_point(true);
        assert_eq!(
            pk.as_bytes(),
            shares[0].public_key.to_sec1_point(true).as_bytes()
        );
    }

    #[test]
    fn dkg_share_is_loadable_as_framework_share() {
        let shares = run_dkg(3, 2);
        let bytes = shares[0].to_bytes();
        let fw = Share::new(crate::DKG_SCHEME_NAME, bytes);
        assert_eq!(fw.scheme(), crate::DKG_SCHEME_NAME);
        let rt = Share::from_bytes(&fw.to_bytes()).expect("framework decode");
        assert_eq!(rt.scheme(), crate::DKG_SCHEME_NAME);
        let inner = Cmp20Share::<p256::NistP256>::from_bytes(rt.bytes()).expect("inner decode");
        assert_eq!(inner.party_idx, shares[0].party_idx);
    }
}
