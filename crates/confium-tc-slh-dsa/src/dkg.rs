//! Dealer ceremony session for the framework registry.
//!
//! The dealer (roster slot 0) is handed the 32-byte signing seed through
//! [`confium_tc::SessionParams::message`]; it runs
//! [`crate::dealer::dealer_share`] in round 1, sends every party its
//! share blob as a directed message, and then zeroizes its copy of the
//! seed. Other parties receive their blob in round 2, validate the
//! self-commitment, and complete.
//!
//! This models the air-gapped dealer ceremony: the dealer is the only
//! holder of the seed and distributes shares out of band in a real
//! deployment. Treating the dealer as roster slot 0 keeps the
//! in-process driver usable for tests and demos.

use zeroize::Zeroize;

use crate::dealer::{dealer_share, parse_share};
use crate::error::{Error, Result};
use crate::params::ParameterSet;

/// Dealer ceremony session. Slot 0 is the dealer; slots 1..N are
/// recipients.
pub(crate) struct DealerSession {
    params: ParameterSet,
    party_id: String,
    roster: Vec<String>,
    this_index: usize,
    threshold: u32,
    round: u8,
    /// The signing seed, held by the dealer until round 1 completes.
    key_material: Option<Vec<u8>>,
    /// This party's own share blob (the dealer's result).
    share: Option<Vec<u8>>,
}

impl Drop for DealerSession {
    fn drop(&mut self) {
        if let Some(key) = self.key_material.as_mut() {
            key.zeroize();
        }
        if let Some(blob) = self.share.as_mut() {
            blob.zeroize();
        }
    }
}

impl DealerSession {
    /// Build a dealer session. Only roster slot 0 may carry key
    /// material.
    pub(crate) fn new(params: &confium_tc::SessionParams) -> Result<Box<Self>> {
        let roster: Vec<String> = params
            .parties
            .parties()
            .iter()
            .map(|p| p.id.clone())
            .collect();
        let this_index = params.this_party_idx;
        if this_index >= roster.len() {
            return Err(Error::RosterConfig("this_party_idx out of range"));
        }
        let scheme_params = crate::session::scheme_params(&params.scheme)?;
        let is_dealer = this_index == 0;
        let key_material = if is_dealer {
            let Some(key) = params.message.clone() else {
                return Err(Error::MissingKeyMaterial);
            };
            if key.len() != crate::params::SEED_SIZE {
                return Err(Error::InvalidSeedLength {
                    expected: crate::params::SEED_SIZE,
                    found: key.len(),
                });
            }
            Some(key)
        } else {
            if params.message.is_some() {
                return Err(Error::RosterConfig(
                    "only the dealer (roster slot 0) may supply key material",
                ));
            }
            None
        };

        Ok(Box::new(Self {
            params: scheme_params,
            party_id: roster[this_index].clone(),
            roster,
            this_index,
            threshold: params.threshold,
            round: 0,
            key_material,
            share: None,
        }))
    }

    fn round1(&mut self) -> Result<confium_tc::RoundResult> {
        let Some(key) = self.key_material.clone() else {
            // A recipient sends nothing in round 1.
            return Ok(confium_tc::RoundResult::default());
        };
        let party_count = u32::try_from(self.roster.len())
            .map_err(|_| Error::RosterConfig("party count overflow"))?;
        // The framework ceremony input carries only the seed — there is
        // no slot for the public key — so the dealer derives a fresh
        // PK.seed here and embeds the resulting verification key in
        // every blob. Sharing an *existing* key with its real key uses
        // `crate::dealer::dealer_share` directly (see
        // `crate::inprocess::dealer_keygen`).
        let output = dealer_share_with_derived_key(&key, self.params, self.threshold, party_count);
        let mut key = key;
        key.zeroize();
        let output = output?;

        let mut outgoing = Vec::with_capacity(output.shares.len().saturating_sub(1));
        for (party, blob) in output.shares.iter().enumerate() {
            if party == self.this_index {
                self.share = Some(blob.clone());
                continue;
            }
            let to = self
                .roster
                .get(party)
                .ok_or(Error::RosterConfig("share recipient missing from roster"))?;
            outgoing.push(confium_tc::Message::directed(
                &self.party_id,
                to,
                1,
                blob.clone(),
            ));
        }
        Ok(confium_tc::RoundResult::new(outgoing, false))
    }

    fn round2(&mut self, incoming: &[confium_tc::Message]) -> Result<confium_tc::RoundResult> {
        if self.this_index == 0 {
            // The dealer keeps its own blob from round 1.
            if self.share.is_none() {
                return Err(Error::MalformedShare("dealer produced no share"));
            }
            return Ok(confium_tc::RoundResult::done());
        }
        let mut received: Option<Vec<u8>> = None;
        for m in incoming {
            if m.round != 1 || m.from_party_id != self.roster[0] {
                continue;
            }
            if received.is_some() {
                return Err(Error::MalformedMessage("duplicate share delivery"));
            }
            received = Some(m.payload.clone());
        }
        let Some(blob) = received else {
            return Err(Error::MissingCommitment {
                party: u16::try_from(self.this_index + 1).unwrap_or(0),
            });
        };

        let share = parse_share(&blob)?;
        let expected_index = u16::try_from(self.this_index + 1)
            .map_err(|_| Error::RosterConfig("party index overflow"))?;
        if share.party_index() != expected_index {
            return Err(Error::SharePartyIndexMismatch {
                share_index: share.party_index(),
                session_index: expected_index,
            });
        }
        if share.threshold() != self.threshold {
            return Err(Error::ShareThresholdMismatch {
                share_threshold: share.threshold(),
                session_threshold: self.threshold,
            });
        }
        if share.party_count() as usize != self.roster.len() {
            return Err(Error::SharePartyCountMismatch {
                share_party_count: share.party_count(),
                session_party_count: self.roster.len() as u32,
            });
        }
        // The parsed secret material is dropped (and zeroized) here; the
        // blob is the canonical representation the framework returns.
        drop(share);
        self.share = Some(blob);
        Ok(confium_tc::RoundResult::done())
    }
}

impl confium_tc::registry::SessionImpl for DealerSession {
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
        self.share
            .clone()
            .ok_or_else(|| Error::SessionNotComplete.framework())
    }

    fn destroy(&mut self) {
        if let Some(key) = self.key_material.as_mut() {
            key.zeroize();
        }
        self.key_material = None;
    }
}

/// Dealer-share a seed whose verification key is derived on the spot.
///
/// The framework's dealer ceremony carries only the secret seed in
/// `SessionParams.message` — there is no slot for the public key. The
/// PK.seed is drawn here (OS randomness) and the PK.root recomputed, so
/// the derived key is exactly the key `slh_keygen_internal` would have
/// produced for a fresh key with this seed. Callers that already hold
/// the real verification key should use [`crate::dealer::dealer_share`]
/// directly instead: sharing an *existing* key must embed *its* key,
/// not a derived one.
fn dealer_share_with_derived_key(
    seed: &[u8],
    params: ParameterSet,
    threshold: u32,
    party_count: u32,
) -> Result<crate::dealer::DealerOutput> {
    use rand_core::RngCore as _;
    let mut pk_seed = [0u8; crate::params::N_SIZE];
    rand_core::OsRng.fill_bytes(&mut pk_seed);
    let verification_key = derive_verification_key(seed, &pk_seed, params)?;
    pk_seed.zeroize();
    dealer_share(seed, &verification_key, params, threshold, party_count)
}

/// Compute the standard verification key for a seed and PK.seed.
fn derive_verification_key(
    seed: &[u8],
    pk_seed: &[u8; crate::params::N_SIZE],
    params: ParameterSet,
) -> Result<Vec<u8>> {
    use slh_dsa::signature::Keypair as _;
    let (sk_seed, sk_prf) = seed.split_at(crate::params::N_SIZE);
    let vk = match params {
        ParameterSet::Shake128s => {
            slh_dsa::SigningKey::<slh_dsa::Shake128s>::slh_keygen_internal(sk_seed, sk_prf, pk_seed)
                .verifying_key()
                .to_vec()
        }
        ParameterSet::Shake128f => {
            slh_dsa::SigningKey::<slh_dsa::Shake128f>::slh_keygen_internal(sk_seed, sk_prf, pk_seed)
                .verifying_key()
                .to_vec()
        }
    };
    Ok(vk)
}
