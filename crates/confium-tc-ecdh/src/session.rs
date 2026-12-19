//! Threshold agreement session for the framework registry.
//!
//! Each participating party holds one validated share blob; the peer's
//! public key rides in `SessionParams.message`. Round 1 broadcasts the
//! family's contribution — the Montgomery curves broadcast the share
//! blob (their combiner reconstructs the scalar), the P-curves
//! broadcast only the partial point `[xᵢ]·Y` (their combiner works in
//! the group and the scalar share never leaves the party). Round 2
//! combines and every participant computes the same standard shared
//! secret — the all-to-all model the sibling schemes use.

use zeroize::Zeroize;

use crate::curve::Curve;
use crate::dealer::{self, ParsedShare};
use crate::error::{Error, Result};
#[cfg(any(feature = "x25519", feature = "x448"))]
use crate::mont::MontFamily as _;

/// Threshold agreement session. Every roster slot is a peer with equal
/// authority; the peer's public key is the session message.
pub(crate) struct AgreementSession {
    curve: Curve,
    party_id: String,
    threshold: u32,
    round: u8,
    /// This party's share blob (broadcast in round 1 for the Montgomery
    /// curves; re-parsed for the P-curves' own partial).
    blob: Vec<u8>,
    /// The peer's public key (session message).
    peer: Vec<u8>,
    /// P-curve partial computed in round 1.
    own_partial: Option<Vec<u8>>,
    /// The shared secret, set in the final round.
    result: Option<Vec<u8>>,
}

impl Drop for AgreementSession {
    fn drop(&mut self) {
        self.blob.zeroize();
    }
}

impl AgreementSession {
    /// Build an agreement session from the framework parameters: the
    /// local share blob rides in `local_share`, the peer's public key
    /// in `message`.
    pub(crate) fn new(params: &confium_tc::SessionParams) -> Result<Box<Self>> {
        let local_share = params.local_share.as_ref().ok_or(Error::MalformedShare(
            "agreement session requires a local share",
        ))?;
        let scheme_curve = Curve::from_scheme_name(&params.scheme).ok_or(
            Error::MalformedMessage("scheme name does not name a supported curve"),
        )?;
        let share = dealer::parse_share(local_share.bytes())?;
        if share.curve() != scheme_curve {
            return Err(Error::ShareCurveMismatch {
                found: share.curve().tag(),
                expected: scheme_curve.tag(),
            });
        }
        if share.threshold() != params.threshold {
            return Err(Error::ShareThresholdMismatch {
                share_threshold: share.threshold(),
                session_threshold: params.threshold,
            });
        }
        let peer = params.message.clone().ok_or(Error::MalformedMessage(
            "agreement session requires the peer public key in SessionParams.message",
        ))?;
        check_peer_for(scheme_curve, &peer)?;
        let party_id = params
            .parties
            .get(params.this_party_idx)
            .map_err(|_| Error::RosterConfig("this_party_idx out of range"))?
            .id
            .clone();
        Ok(Box::new(Self {
            curve: scheme_curve,
            party_id,
            threshold: params.threshold,
            round: 0,
            blob: local_share.bytes().to_vec(),
            peer,
            own_partial: None,
            result: None,
        }))
    }

    fn round1(&mut self) -> Result<confium_tc::RoundResult> {
        match self.curve {
            // Montgomery: the scalar-combining combiner needs every
            // party's share blob.
            #[cfg(feature = "x25519")]
            Curve::X25519 => self.round1_broadcast(),
            #[cfg(feature = "x448")]
            Curve::X448 => self.round1_broadcast(),
            // P-curves: publish only the partial point [xᵢ]·Y.
            #[cfg(feature = "p256")]
            Curve::P256 => self.round1_weier_for::<p256::NistP256>(),
            #[cfg(feature = "p384")]
            Curve::P384 => self.round1_weier_for::<p384::NistP384>(),
            #[cfg(feature = "p521")]
            Curve::P521 => self.round1_weier_for::<p521::NistP521>(),
            #[cfg(feature = "bp512")]
            Curve::Bp512 => self.round1_weier_for::<confium_bp512::BrainpoolP512r1>(),
        }
    }

    /// Montgomery round 1: broadcast the share blob (the scalar-
    /// combining combiner needs every party's blob).
    #[cfg(any(feature = "x25519", feature = "x448"))]
    fn round1_broadcast(&mut self) -> Result<confium_tc::RoundResult> {
        let outgoing = vec![confium_tc::Message::broadcast(
            &self.party_id,
            1,
            self.blob.clone(),
        )];
        Ok(confium_tc::RoundResult::new(outgoing, false))
    }

    #[cfg(any(
        feature = "p256",
        feature = "p384",
        feature = "bp512",
        feature = "p521"
    ))]
    fn round1_weier_for<C>(&mut self) -> Result<confium_tc::RoundResult>
    where
        C: elliptic_curve::Curve + elliptic_curve::CurveArithmetic,
        <C as elliptic_curve::Curve>::FieldBytesSize: elliptic_curve::sec1::ModulusSize,
        <C as elliptic_curve::CurveArithmetic>::AffinePoint:
            elliptic_curve::sec1::FromSec1Point<C> + elliptic_curve::sec1::ToSec1Point<C>,
        <C as elliptic_curve::CurveArithmetic>::Scalar: crate::field::FieldScalar,
    {
        let share = dealer::parse_share(&self.blob)?;
        let partial = crate::weier::weier_partial_for::<C>(&share.share_bytes, &self.peer)?;
        let mut payload = Vec::with_capacity(2 + partial.len());
        payload.extend_from_slice(&share.party_index().to_be_bytes());
        payload.extend_from_slice(&partial);
        self.own_partial = Some(partial);
        let outgoing = vec![confium_tc::Message::broadcast(&self.party_id, 1, payload)];
        Ok(confium_tc::RoundResult::new(outgoing, false))
    }

    fn round2(&mut self, incoming: &[confium_tc::Message]) -> Result<confium_tc::RoundResult> {
        match self.curve {
            #[cfg(feature = "x25519")]
            Curve::X25519 => self.round2_mont(incoming),
            #[cfg(feature = "x448")]
            Curve::X448 => self.round2_mont(incoming),
            #[cfg(feature = "p256")]
            Curve::P256 => self.round2_weier_for::<p256::NistP256>(incoming),
            #[cfg(feature = "p384")]
            Curve::P384 => self.round2_weier_for::<p384::NistP384>(incoming),
            #[cfg(feature = "p521")]
            Curve::P521 => self.round2_weier_for::<p521::NistP521>(incoming),
            #[cfg(feature = "bp512")]
            Curve::Bp512 => self.round2_weier_for::<confium_bp512::BrainpoolP512r1>(incoming),
        }
    }

    /// Montgomery combination: parse every blob, check cross-blob
    /// consistency, Lagrange-combine the scalars, one unclamped ladder.
    #[cfg(any(feature = "x25519", feature = "x448"))]
    fn round2_mont(&mut self, incoming: &[confium_tc::Message]) -> Result<confium_tc::RoundResult> {
        let own = dealer::parse_share(&self.blob)?;
        let mut parsed: Vec<ParsedShare> = vec![own];
        for message in incoming {
            let share = dealer::parse_share(&message.payload)?;
            check_consistent(&parsed[0], &share)?;
            parsed.push(share);
        }
        let threshold = usize::try_from(self.threshold).expect("threshold fits");
        if parsed.len() < threshold {
            return Err(Error::BelowThreshold {
                have: parsed.len(),
                need: self.threshold,
            });
        }

        // Distinct participating indices (duplicate blobs are a
        // protocol error, not extra weight).
        let mut indices: Vec<u32> = Vec::with_capacity(parsed.len());
        let mut share_bytes: Vec<Vec<u8>> = Vec::with_capacity(parsed.len());
        for share in &parsed {
            let index = u32::from(share.party_index());
            if indices.contains(&index) {
                return Err(Error::DuplicatePartyIndex(share.party_index()));
            }
            indices.push(index);
            share_bytes.push(share.share_bytes().to_vec());
        }

        let secret = match self.curve {
            #[cfg(feature = "x25519")]
            Curve::X25519 => crate::mont::mont_combine::<crate::mont::X25519Family>(
                &indices,
                &share_bytes,
                &self.peer,
            ),
            #[cfg(feature = "x448")]
            Curve::X448 => crate::mont::mont_combine::<crate::mont::X448Family>(
                &indices,
                &share_bytes,
                &self.peer,
            ),
            _ => unreachable!("round2_mont only runs for Montgomery curves"),
        }?;
        for bytes in &mut share_bytes {
            bytes.zeroize();
        }
        self.result = Some(secret);
        Ok(confium_tc::RoundResult::done())
    }

    /// P-curve combination: collect partials, Lagrange-combine in the
    /// group, take the x-coordinate.
    #[cfg(any(
        feature = "p256",
        feature = "p384",
        feature = "bp512",
        feature = "p521"
    ))]
    fn round2_weier_for<C>(
        &mut self,
        incoming: &[confium_tc::Message],
    ) -> Result<confium_tc::RoundResult>
    where
        C: elliptic_curve::Curve + elliptic_curve::CurveArithmetic,
        <C as elliptic_curve::Curve>::FieldBytesSize: elliptic_curve::sec1::ModulusSize,
        <C as elliptic_curve::CurveArithmetic>::AffinePoint: elliptic_curve::sec1::FromSec1Point<C>,
        <C as elliptic_curve::CurveArithmetic>::Scalar: crate::field::FieldScalar,
    {
        let own = dealer::parse_share(&self.blob)?;
        let own_index = u32::from(own.party_index());
        let own_partial = self
            .own_partial
            .clone()
            .ok_or(Error::Internal("own partial missing"))?;

        let mut indices = vec![own_index];
        let mut partials = vec![own_partial];
        for message in incoming {
            if message.payload.len() < 2 {
                return Err(Error::MalformedMessage("partial payload too short"));
            }
            let index = u16::from_be_bytes([message.payload[0], message.payload[1]]);
            let point_bytes = message.payload[2..].to_vec();
            if indices.contains(&u32::from(index)) {
                return Err(Error::DuplicatePartyIndex(index));
            }
            // Validate the partial's shape (wrong length / off-curve
            // points are rejected here).
            let _ = crate::weier::decode_compressed::<C>(&point_bytes)?;
            indices.push(u32::from(index));
            partials.push(point_bytes);
        }
        let threshold = usize::try_from(self.threshold).expect("threshold fits");
        if indices.len() < threshold {
            return Err(Error::BelowThreshold {
                have: indices.len(),
                need: self.threshold,
            });
        }
        let secret = crate::weier::weier_combine_for::<C>(&indices, &partials)?;
        self.result = Some(secret);
        Ok(confium_tc::RoundResult::done())
    }
}

/// Cross-blob consistency checks between the first parsed share and a
/// peer's share.
fn check_consistent(own: &ParsedShare, other: &ParsedShare) -> Result<()> {
    if own.curve() != other.curve() {
        return Err(Error::ShareCurveMismatch {
            found: other.curve().tag(),
            expected: own.curve().tag(),
        });
    }
    if own.threshold() != other.threshold() {
        return Err(Error::ShareThresholdMismatch {
            share_threshold: other.threshold(),
            session_threshold: own.threshold(),
        });
    }
    if own.party_count() != other.party_count() {
        return Err(Error::SharePartyCountMismatch {
            share_party_count: other.party_count(),
            session_party_count: own.party_count(),
        });
    }
    if own.public_key() != other.public_key() {
        return Err(Error::ShareListMismatch("public key differs across shares"));
    }
    if own.commitment_digest() != other.commitment_digest() {
        return Err(Error::ShareListMismatch(
            "commitment digest differs across shares",
        ));
    }
    Ok(())
}

/// Validate a peer public key per curve (length + degenerate-point
/// rejection).
pub(crate) fn check_peer_for(curve: Curve, peer: &[u8]) -> Result<()> {
    match curve {
        #[cfg(feature = "x25519")]
        Curve::X25519 => crate::mont::X25519Family::check_peer(peer),
        #[cfg(feature = "x448")]
        Curve::X448 => crate::mont::X448Family::check_peer(peer),
        #[cfg(feature = "p256")]
        Curve::P256 => {
            let _ = crate::weier::peer_affine::<p256::NistP256>(peer)?;
            Ok(())
        }
        #[cfg(feature = "p384")]
        Curve::P384 => {
            let _ = crate::weier::peer_affine::<p384::NistP384>(peer)?;
            Ok(())
        }
        #[cfg(feature = "p521")]
        Curve::P521 => {
            let _ = crate::weier::peer_affine::<p521::NistP521>(peer)?;
            Ok(())
        }
        #[cfg(feature = "bp512")]
        Curve::Bp512 => {
            let _ = crate::weier::peer_affine::<confium_bp512::BrainpoolP512r1>(peer)?;
            Ok(())
        }
    }
}

impl confium_tc::registry::SessionImpl for AgreementSession {
    fn round(
        &mut self,
        incoming: &[confium_tc::Message],
    ) -> confium_tc::Result<confium_tc::RoundResult> {
        self.round += 1;
        let result = match self.round {
            1 => self.round1(),
            2 => self.round2(incoming),
            n => Err(Error::RoundOverflow { round: n }),
        };
        result.map_err(Error::framework)
    }

    fn result(&self) -> confium_tc::Result<Vec<u8>> {
        self.result
            .clone()
            .ok_or_else(|| Error::SessionNotComplete.framework())
    }

    fn destroy(&mut self) {
        self.blob.zeroize();
        self.result = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agreement_session_requires_share_and_peer() {
        use confium_tc::{Party, PartyList, SessionParams};

        let Some(curve) = Curve::all().into_iter().next() else {
            return;
        };
        let parties = PartyList::from_parties(vec![Party::inproc("p0")]);
        // No local share → rejected.
        let params = SessionParams {
            scheme: curve.scheme_name().to_string(),
            parties,
            threshold: 1,
            this_party_idx: 0,
            local_share: None,
            message: Some(vec![0u8; curve.public_len()]),
        };
        let result = AgreementSession::new(&params);
        let err = result.err().expect("session creation must fail");
        assert!(matches!(err, crate::Error::MalformedShare(_)), "got {err}");
    }
}
