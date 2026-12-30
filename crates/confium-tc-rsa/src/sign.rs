//! Shoup threshold RSA signing: one-round partial signatures and the
//! corrected Lagrange combination.
//!
//! With shares `d_i` satisfying `Σ λ_i d_i = Δ·d` (`Δ = n!`), each
//! signer posts `σ_i = m^{2 d_i} mod N`. The coordinator forms
//! `w = Π σ_i^{2λ_i} = m^{4Δd}` and uses Bezout coefficients
//! `a·e + b·4Δ² = 1` to recover
//! `s = m^a · w^{bΔ} = m^d mod N` — a standard RSA signature.
//!
//! Invalid partials are identified by elimination: the coordinator
//! recomputes the combination without each partial in turn; the party
//! whose removal restores validity is reported. (A non-interactive
//! proof-of-correctness layer is future work; see README.)

use num_bigint::{BigInt, BigUint};
use num_traits::{One, Zero};

use confium_tc::Result as TcResult;
use confium_tc::message::Message;
use confium_tc::registry::{RoundResult, SessionImpl};
use confium_tc::session::SessionParams;

use crate::dealer::{RsaShare, extended_gcd, lagrange_scaled, signed_pow};
use crate::error::{Result, RsaError};
use crate::padding::SignRequest;

const TAG_PARTIAL: u8 = 0xD4;

/// Threshold RSA signing session.
pub struct SignSession {
    party_id: String,
    share: RsaShare,
    m: BigUint,
    partials: Vec<(u64, BigUint)>,
    own_partial: Option<BigUint>,
    round_done: u8,
    signature: Option<Vec<u8>>,
}

impl SignSession {
    /// Build a signing session from framework parameters.
    ///
    /// # Errors
    ///
    /// [`RsaError::BadShare`] for a missing/malformed share and
    /// [`RsaError::UnsupportedPadding`] for a bad request encoding.
    pub fn build(params: &SessionParams) -> Result<Box<dyn SessionImpl>> {
        let party_id = params.parties.get(params.this_party_idx)?.id.clone();
        let share_bytes = params
            .local_share
            .as_ref()
            .map(|s| s.bytes().to_vec())
            .ok_or(RsaError::BadShare("signing session requires a share"))?;
        let share = RsaShare::from_bytes(&share_bytes)?;
        let request = SignRequest::from_bytes(
            params
                .message
                .as_ref()
                .ok_or(RsaError::UnsupportedPadding("missing signing request"))?,
        )?;
        let m = request.encode(share.n.bits())?;
        if m.is_zero() || m >= share.n {
            return Err(RsaError::UnsupportedPadding("encoded message out of range"));
        }
        check_coprime(&m, &share.n)?;
        Ok(Box::new(Self {
            party_id,
            share,
            m,
            partials: Vec::new(),
            own_partial: None,
            round_done: 0,
            signature: None,
        }))
    }

    fn round1(&mut self) -> Result<RoundResult> {
        // σ_i = m^{2 d_i} mod N.
        let exponent = &self.share.d_i * 2u32;
        let partial = self.m.modpow(&exponent, &self.share.n);
        let bytes = partial.to_bytes_be();
        let mut payload = Vec::with_capacity(4 + bytes.len());
        payload.push(TAG_PARTIAL);
        payload.push(self.share.party_index as u8);
        payload.extend_from_slice(&u16::try_from(bytes.len()).unwrap_or(u16::MAX).to_be_bytes());
        payload.extend_from_slice(&bytes);
        self.own_partial = Some(partial);
        Ok(RoundResult::new(
            vec![Message::broadcast(&self.party_id, 1, payload)],
            false,
        ))
    }

    fn round2(&mut self, incoming: &[Message]) -> Result<RoundResult> {
        for msg in incoming {
            if msg.round != 1 || msg.payload.first() != Some(&TAG_PARTIAL) {
                continue;
            }
            if msg.payload.len() < 4 {
                return Err(RsaError::BadRoundMessage("partial header too short"));
            }
            let idx = u64::from(msg.payload[1]);
            let len = usize::from(u16::from_be_bytes([msg.payload[2], msg.payload[3]]));
            if msg.payload.len() != 4 + len {
                return Err(RsaError::BadRoundMessage("partial length mismatch"));
            }
            let value = BigUint::from_bytes_be(&msg.payload[4..]);
            if value.is_zero() || value >= self.share.n {
                return Err(RsaError::BadRoundMessage("partial out of range"));
            }
            self.partials.push((idx, value));
        }
        let own = self
            .own_partial
            .take()
            .ok_or(RsaError::Internal("own partial missing"))?;
        self.partials.push((self.share.x(), own));
        self.partials.sort_by_key(|(idx, _)| *idx);
        if self.partials.len() < self.share.threshold as usize {
            return Err(RsaError::BelowThreshold {
                have: self.partials.len(),
                need: self.share.threshold,
            });
        }

        match self.combine(&self.partials) {
            Ok(signature) => {
                self.signature = Some(signature);
                Ok(RoundResult::done())
            }
            Err(RsaError::BadSignature) => {
                // Identifiable abort: drop each partial in turn.
                for skip in 0..self.partials.len() {
                    let subset: Vec<(u64, BigUint)> = self
                        .partials
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| *i != skip)
                        .map(|(_, p)| p.clone())
                        .collect();
                    if subset.len() >= self.share.threshold as usize
                        && self.combine(&subset).is_ok()
                    {
                        return Err(RsaError::IdentifiedByzantine {
                            party: self.partials[skip].0,
                        });
                    }
                }
                Err(RsaError::BadSignature)
            }
            Err(other) => Err(other),
        }
    }

    /// Combine partial signatures into `m^d mod N`.
    fn combine(&self, partials: &[(u64, BigUint)]) -> Result<Vec<u8>> {
        let n = &self.share.n;
        let xs: Vec<u64> = partials.iter().map(|(idx, _)| *idx).collect();
        let (delta, lambdas) = lagrange_scaled(&xs, self.share.party_count)?;
        // w = Π σ_i^{2 λ_i}.
        let mut w = BigUint::one();
        for ((_, sigma), lambda) in partials.iter().zip(&lambdas) {
            let exponent = lambda * 2;
            let factor = signed_pow(sigma, &exponent, n)?;
            w = (w * factor) % n;
        }
        // Bezout: a·e + b·4Δ² = 1.
        let four_delta_sq = BigInt::from(&delta * &delta * 4u32);
        let e = BigInt::from(self.share.e.clone());
        let (g, a, b) = extended_gcd(&e, &four_delta_sq);
        if !g.is_one() {
            return Err(RsaError::UnsupportedExponent(
                "gcd(e, 4*(party_count!)^2) != 1",
            ));
        }
        // s = m^a · w^{bΔ}.
        let m_a = signed_pow(&self.m, &a, n)?;
        let exponent = b * BigInt::from(delta.clone());
        let w_b = signed_pow(&w, &exponent, n)?;
        let s = (m_a * w_b) % n;
        if s.is_zero() || s.modpow(&self.share.e, n) != self.m {
            return Err(RsaError::BadSignature);
        }
        let k = usize::try_from(n.bits().div_ceil(8))
            .map_err(|_| RsaError::Internal("modulus size overflow"))?;
        let mut out = vec![0u8; k];
        let bytes = s.to_bytes_be();
        if bytes.len() > k {
            return Err(RsaError::Internal("signature wider than modulus"));
        }
        out[k - bytes.len()..].copy_from_slice(&bytes);
        Ok(out)
    }
}

impl SessionImpl for SignSession {
    fn round(&mut self, incoming: &[Message]) -> TcResult<RoundResult> {
        self.round_done = self.round_done.checked_add(1).ok_or_else(|| {
            confium_tc::error::RoundOverflowSnafu {
                round: u32::from(self.round_done),
            }
            .build()
        })?;
        let result = match self.round_done {
            1 => self.round1(),
            2 => self.round2(incoming),
            other => {
                return Err(confium_tc::error::RoundOverflowSnafu {
                    round: u32::from(other),
                }
                .build());
            }
        };
        result.map_err(RsaError::framework)
    }

    fn result(&self) -> TcResult<Vec<u8>> {
        if self.round_done < 2 {
            return Err(RsaError::SessionNotComplete.framework());
        }
        self.signature
            .clone()
            .ok_or_else(|| RsaError::SessionNotComplete.framework())
    }

    fn destroy(&mut self) {
        self.partials.clear();
        self.own_partial = None;
        self.signature = None;
    }
}

/// Ensure the encoded message is coprime to the modulus (needed for
/// negative Bezout exponents).
///
/// # Errors
///
/// [`RsaError::UnsupportedPadding`] when a factor is shared.
pub fn check_coprime(m: &BigUint, n: &BigUint) -> Result<()> {
    let g = num_integer::Integer::gcd(m, n);
    if g.is_one() {
        Ok(())
    } else {
        Err(RsaError::UnsupportedPadding(
            "encoded message is not coprime to the modulus",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dealer::{factorial, mod_inverse};

    #[test]
    fn factorial_and_lagrange() {
        assert_eq!(factorial(4), BigUint::from(24u32));
        let (delta, lambdas) = lagrange_scaled(&[1, 2], 3).unwrap();
        assert_eq!(delta, BigUint::from(6u32));
        // L_1(0) = 2, L_2(0) = -1.
        assert_eq!(lambdas[0], BigInt::from(12));
        assert_eq!(lambdas[1], BigInt::from(-6));
    }

    #[test]
    fn mod_inverse_and_signed_pow() {
        let n = BigUint::from(97u32);
        let inv = mod_inverse(&5u32.into(), &n).unwrap();
        assert_eq!((&inv * 5u32) % &n, BigUint::one());
        let v = signed_pow(&BigUint::from(5u32), &BigInt::from(-1), &n).unwrap();
        assert_eq!(v, inv);
    }
}
