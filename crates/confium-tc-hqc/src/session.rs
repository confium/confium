//! Threshold decapsulation session for the framework registry.
//!
//! Each participating party holds one validated share blob. Round 1
//! broadcasts every participant's blob; round 2 reconstructs the
//! key-generation seed with Lagrange interpolation over GF(2^8),
//! derives the decapsulation key and decapsulates the ciphertext with
//! the `confium-hqc` crate, and zeroizes the reconstructed seed. Every
//! participant computes the same 32-byte shared secret — the all-to-all
//! model the sibling schemes use.
//!
//! # What this session is — and is not
//!
//! It gives **T-of-N control**: no coalition below the threshold can
//! obtain the shared secret, and the seed never persists beyond the
//! session. It is **not** MPC: every participant of a ceremony (and any
//! combiner it hands its shares to) transiently holds the full seed in
//! memory. See [`crate::SECURITY`].

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::dealer::{self, PartyShare};
use crate::error::{Error, Result};
use crate::params::ParameterSet;

/// Threshold decapsulation session. Every roster slot is a peer with
/// equal authority; the ciphertext is the session message.
pub(crate) struct DecapSession {
    party_id: String,
    threshold: u32,
    round: u8,
    /// This party's raw share blob (broadcast in round 1; re-parsed and
    /// verified in round 2).
    blob: Vec<u8>,
    /// The encapsulated key to decapsulate (session message).
    ciphertext: Vec<u8>,
    /// The shared secret, set in the final round.
    result: Option<Vec<u8>>,
}

impl Drop for DecapSession {
    fn drop(&mut self) {
        self.blob.zeroize();
    }
}

impl DecapSession {
    /// Build a decapsulation session from the framework parameters: the
    /// local share blob rides in `local_share`, the ciphertext in
    /// `message`.
    pub(crate) fn new(params: &confium_tc::SessionParams) -> Result<Box<Self>> {
        let local_share = params.local_share.as_ref().ok_or(Error::MalformedShare(
            "decapsulation session requires a local share",
        ))?;
        let share = dealer::parse_share(local_share.bytes())?;
        if share.threshold() != params.threshold {
            return Err(Error::ShareThresholdMismatch {
                share_threshold: share.threshold(),
                session_threshold: params.threshold,
            });
        }
        // The registered scheme names the parameter set; the share must
        // have been produced for exactly that set.
        let expected_params = scheme_params(&params.scheme)?;
        if share.params() != expected_params {
            return Err(Error::ShareParameterMismatch {
                found: share.params().tag(),
                expected: expected_params.tag(),
            });
        }
        let ciphertext = params.message.clone().ok_or(Error::MalformedMessage(
            "decapsulation session requires the ciphertext in SessionParams.message",
        ))?;
        if ciphertext.len() != share.params().ciphertext_size() {
            return Err(Error::InvalidCiphertextLength {
                expected: share.params().ciphertext_size(),
                found: ciphertext.len(),
            });
        }
        let party_id = params
            .parties
            .get(params.this_party_idx)
            .map_err(|_| Error::RosterConfig("this_party_idx out of range"))?
            .id
            .clone();
        Ok(Box::new(Self {
            party_id,
            threshold: params.threshold,
            round: 0,
            blob: local_share.bytes().to_vec(),
            ciphertext,
            result: None,
        }))
    }

    fn round1(&mut self) -> Result<confium_tc::RoundResult> {
        let outgoing = vec![confium_tc::Message::broadcast(
            &self.party_id,
            1,
            self.blob.clone(),
        )];
        Ok(confium_tc::RoundResult::new(outgoing, false))
    }

    fn round2(&mut self, incoming: &[confium_tc::Message]) -> Result<confium_tc::RoundResult> {
        // Parse every blob (own + peers); each parse re-verifies the
        // self-commitment, so tampered shares are rejected here.
        let mut parsed: Vec<PartyShare> = Vec::with_capacity(incoming.len() + 1);
        parsed.push(dealer::parse_share(&self.blob)?);
        for message in incoming {
            let share = dealer::parse_share(&message.payload)?;
            let own = parsed[0].params();
            if share.params() != own {
                return Err(Error::ShareParameterMismatch {
                    found: share.params().tag(),
                    expected: own.tag(),
                });
            }
            if share.threshold() != self.threshold {
                return Err(Error::ShareThresholdMismatch {
                    share_threshold: share.threshold(),
                    session_threshold: self.threshold,
                });
            }
            if share.party_count() != parsed[0].party_count() {
                return Err(Error::SharePartyCountMismatch {
                    share_party_count: share.party_count(),
                    session_party_count: parsed[0].party_count(),
                });
            }
            if share.encapsulation_key() != parsed[0].encapsulation_key() {
                return Err(Error::ShareListMismatch(
                    "encapsulation key differs across shares",
                ));
            }
            if !bool::from(
                share
                    .commitment_digest()
                    .ct_eq(parsed[0].commitment_digest()),
            ) {
                return Err(Error::ShareListMismatch(
                    "commitment digest differs across shares",
                ));
            }
            parsed.push(share);
        }
        if parsed.len() < usize::try_from(self.threshold).expect("threshold fits") {
            return Err(Error::BelowThreshold {
                have: parsed.len(),
                need: self.threshold,
            });
        }

        // Reconstruct the seed in memory, decapsulate, zeroize.
        let params = parsed[0].params();
        let mut pairs: Vec<(u8, &[u8])> = Vec::with_capacity(parsed.len());
        for share in &parsed {
            let x = u8::try_from(share.party_index())
                .map_err(|_| Error::RosterConfig("party index exceeds 255"))?;
            pairs.push((x, share.share_bytes()));
        }
        let mut seed = crate::shamir::reconstruct(&pairs, self.threshold)?;
        let shared = crate::kem::decapsulate(params, &seed, &self.ciphertext);
        seed.zeroize();
        self.result = Some(shared?);
        Ok(confium_tc::RoundResult::done())
    }
}

impl confium_tc::registry::SessionImpl for DecapSession {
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

/// Resolve the parameter set a registered scheme name belongs to.
pub(crate) fn scheme_params(scheme: &str) -> Result<ParameterSet> {
    ParameterSet::from_scheme_name(scheme).ok_or(Error::MalformedMessage(
        "scheme name does not name a supported parameter set",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::SEED_SIZE;

    #[test]
    fn scheme_params_resolves_all_names() {
        for set in ParameterSet::ALL {
            assert_eq!(scheme_params(set.scheme_name()).expect("scheme"), set);
            assert_eq!(
                scheme_params(set.dealer_scheme_name()).expect("dealer scheme"),
                set
            );
        }
        assert!(scheme_params("no-such-scheme").is_err());
    }

    /// A share produced for one parameter set must not pass through a
    /// session registered for another.
    #[test]
    fn wrong_parameter_set_share_rejected_by_scheme_name() {
        use confium_tc::Party;
        use confium_tc::PartyList;
        use confium_tc::Session;
        use confium_tc::SessionParams;
        use confium_tc::Share;

        let set = ParameterSet::Hqc192;
        let seed = [0x5Au8; SEED_SIZE];
        let out = crate::dealer::dealer_share(&seed, set, 2, 2).expect("dealer ceremony");
        let parties = PartyList::from_parties(vec![Party::inproc("p0"), Party::inproc("p1")]);
        // The share blob is a 192 blob, but the session claims 256 —
        // the framework only checks the scheme *strings* agree, so the
        // session itself must catch the tag mismatch.
        let session_params = SessionParams {
            scheme: ParameterSet::Hqc256.scheme_name().to_string(),
            parties,
            threshold: 2,
            this_party_idx: 0,
            local_share: Some(Share::new(
                ParameterSet::Hqc256.scheme_name(),
                out.shares[0].clone(),
            )),
            message: Some(vec![0u8; ParameterSet::Hqc256.ciphertext_size()]),
        };
        match Session::create(&session_params) {
            Err(confium_tc::Error::SchemeInternalError { code, .. }) => {
                assert_eq!(
                    code,
                    crate::error::HQC_ERROR_BASE | crate::error::code::SHARE_PARAMETER_MISMATCH
                );
            }
            other => panic!("expected SchemeInternalError, got {other:?}"),
        }
    }

    /// A dealer session must refuse roster slots other than 0 carrying
    /// key material.
    #[test]
    fn recipient_cannot_supply_key_material() {
        use confium_tc::Party;
        use confium_tc::PartyList;
        use confium_tc::Session;
        use confium_tc::SessionParams;

        let set = ParameterSet::Hqc128;
        let parties = PartyList::from_parties(vec![Party::inproc("p0"), Party::inproc("p1")]);
        let session_params = SessionParams {
            scheme: set.dealer_scheme_name().to_string(),
            parties,
            threshold: 2,
            this_party_idx: 1,
            local_share: None,
            message: Some(vec![0u8; SEED_SIZE]),
        };
        match Session::create(&session_params) {
            Err(confium_tc::Error::SchemeInternalError { code, .. }) => {
                assert_eq!(
                    code,
                    crate::error::HQC_ERROR_BASE | crate::error::code::ROSTER_CONFIG
                );
            }
            other => panic!("expected SchemeInternalError, got {other:?}"),
        }
    }
}
