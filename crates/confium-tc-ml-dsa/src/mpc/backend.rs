//! Share-type abstraction for the bit-sliced Boolean-MPC circuits.
//!
//! The same [`crate::mpc::circuit`] / [`crate::mpc::decompose`] circuits run
//! on two backends:
//!
//! - [`LaneBeaverPool`] with `u64` lane shares — the semi-honest XOR-sharing
//!   simulator (fast reference implementation, [`crate::mpc::sign`]);
//! - [`SpdzContext`] with [`AuthLane`] shares — SPDZ/TinyOT `GF(2^64)`
//!   authenticated lanes with abort on active corruption
//!   ([`crate::mpc::sign_authenticated`]).
//!
//! Linear operations (`xor`, public-constant XOR, lane shifts and masks) are
//! implemented per share type so the MAC invariant is maintained with zero
//! interaction; AND gates and openings go through the backend.

use confium_tc::boolean_mpc::LaneBeaverPool;
use confium_tc::boolean_mpc::spdz::{AuthLane, SpdzContext};
use confium_tc::boolean_mpc::zq_spdz::{ZqAuth, ZqContext};

use crate::error::Result;

/// One party's share of a single 64-lane Boolean value.
pub(crate) trait BoolShare: Clone + Default {
    /// XOR of two shares (linear, 0 rounds).
    fn share_xor(&self, rhs: &Self) -> Self;
    /// XOR a public 64-bit constant into party `party`'s share (linear,
    /// 0 rounds). `alpha_share` is that party's MAC-key share (unused by the
    /// semi-honest backend).
    fn share_xor_public(&self, party: usize, alpha_share: u64, c: u64) -> Self;
    /// Shift the 64 bit-lanes right by `r` (public lane permutation).
    fn share_shr(&self, r: u32) -> Self;
    /// Multiply every lane by a public bit mask.
    fn share_and_public(&self, mask: u64) -> Self;
}

impl BoolShare for u64 {
    fn share_xor(&self, rhs: &Self) -> Self {
        self ^ rhs
    }

    fn share_xor_public(&self, party: usize, _alpha_share: u64, c: u64) -> Self {
        if party == 0 { self ^ c } else { *self }
    }

    fn share_shr(&self, r: u32) -> Self {
        self >> r
    }

    fn share_and_public(&self, mask: u64) -> Self {
        self & mask
    }
}

impl BoolShare for AuthLane {
    fn share_xor(&self, rhs: &Self) -> Self {
        AuthLane::xor(self, rhs)
    }

    fn share_xor_public(&self, party: usize, alpha_share: u64, c: u64) -> Self {
        AuthLane::xor_public(self, c, party == 0, alpha_share)
    }

    fn share_shr(&self, r: u32) -> Self {
        AuthLane::shift_right(self, r)
    }

    fn share_and_public(&self, mask: u64) -> Self {
        AuthLane::and_public(self, mask)
    }
}

/// Gate and preprocessing backend the bit-sliced circuits run on.
pub(crate) trait BooleanBackend {
    /// Per-party 64-lane share word.
    type Word: BoolShare;

    /// Fresh backend for `party_count` parties with empty preprocessing
    /// (triples are refilled on demand).
    fn fresh(party_count: usize) -> Result<Self>
    where
        Self: Sized;

    /// Number of parties.
    fn party_count(&self) -> usize;

    /// Party `party`'s share of the MAC key (`0` for semi-honest XOR sharing).
    fn alpha_share(&self, party: usize) -> u64;

    /// Share held by `party` of the public constant `c`.
    fn public_lane(&self, party: usize, c: u64) -> Self::Word;

    /// Per-party shares of a 64-lane word owned by party `owner`.
    ///
    /// # Errors
    ///
    /// Propagates preprocessing randomness failures.
    fn owner_share(&self, owner: usize, word: u64) -> Result<Vec<Self::Word>>;

    /// `width` parallel 64-lane AND gates (`x[p][i] & y[p][i]`).
    ///
    /// # Errors
    ///
    /// Propagates preprocessing failures.
    fn and_lanes(
        &mut self,
        x: &[Vec<Self::Word>],
        y: &[Vec<Self::Word>],
    ) -> Result<Vec<Vec<Self::Word>>>;

    /// One 64-lane AND gate on per-party shares.
    ///
    /// # Errors
    ///
    /// Propagates preprocessing failures.
    fn and_one(&mut self, x: &[Self::Word], y: &[Self::Word]) -> Result<Vec<Self::Word>>;

    /// Authenticate public random 64-lane mask words into per-party shares
    /// (the Boolean half of a daBit batch in `fresh_auth_dabits`). The
    /// in-process backends share the supplied words; a networked backend
    /// returns its preprocessed shares of the matching daBit batch.
    ///
    /// # Errors
    ///
    /// Propagates preprocessing failures.
    fn authenticate_lanes(&self, plain_lanes: &[u64]) -> Result<Vec<Vec<Self::Word>>>;

    /// Open one shared 64-lane word (XOR of the shares; recorded for the
    /// batch MAC check on the authenticated backend).
    fn open_lane(&mut self, shares: &[Self::Word]) -> u64;

    /// Open several shared 64-lane words in one batch (the default opens
    /// them one at a time; networked backends override this to use one
    /// exchange for the whole batch).
    fn open_batch(&mut self, lanes: &[Vec<Self::Word>]) -> Vec<u64> {
        lanes.iter().map(|l| self.open_lane(l)).collect()
    }

    /// Verify every opening recorded since the last check; aborts on tamper
    /// on the authenticated backend, a no-op on the semi-honest backend.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::MacCheckFailed`] on an authenticated backend
    /// when the batch MAC check fails.
    fn verify_opens(&mut self) -> Result<()>;

    /// Number of 64-lane triples consumed so far.
    fn consumed(&self) -> usize;
}

impl BooleanBackend for LaneBeaverPool {
    type Word = u64;

    fn fresh(party_count: usize) -> Result<Self> {
        Ok(LaneBeaverPool::generate(party_count, 0)?)
    }

    fn party_count(&self) -> usize {
        LaneBeaverPool::party_count(self)
    }

    fn alpha_share(&self, _party: usize) -> u64 {
        0
    }

    fn public_lane(&self, party: usize, c: u64) -> u64 {
        if party == 0 { c } else { 0 }
    }

    fn owner_share(&self, owner: usize, word: u64) -> Result<Vec<u64>> {
        let mut out = vec![0u64; LaneBeaverPool::party_count(self)];
        out[owner] = word;
        Ok(out)
    }

    fn and_lanes(&mut self, x: &[Vec<u64>], y: &[Vec<u64>]) -> Result<Vec<Vec<u64>>> {
        Ok(LaneBeaverPool::and_lanes(self, x, y)?)
    }

    fn and_one(&mut self, x: &[u64], y: &[u64]) -> Result<Vec<u64>> {
        Ok(LaneBeaverPool::and_one(self, x, y)?)
    }

    fn authenticate_lanes(&self, plain_lanes: &[u64]) -> Result<Vec<Vec<u64>>> {
        let n = self.party_count();
        Ok((0..n)
            .map(|p| {
                plain_lanes
                    .iter()
                    .map(|&v| if p == 0 { v } else { 0 })
                    .collect()
            })
            .collect())
    }

    fn open_lane(&mut self, shares: &[u64]) -> u64 {
        shares.iter().fold(0u64, |acc, &v| acc ^ v)
    }

    fn verify_opens(&mut self) -> Result<()> {
        Ok(())
    }

    fn consumed(&self) -> usize {
        LaneBeaverPool::consumed(self)
    }
}

impl BooleanBackend for SpdzContext {
    type Word = AuthLane;

    fn fresh(party_count: usize) -> Result<Self> {
        Ok(SpdzContext::generate(party_count, 0)?)
    }

    fn party_count(&self) -> usize {
        SpdzContext::party_count(self)
    }

    fn alpha_share(&self, party: usize) -> u64 {
        SpdzContext::alpha_share(self, party)
    }

    fn public_lane(&self, party: usize, c: u64) -> AuthLane {
        SpdzContext::public_lane(self, party, c)
    }

    fn owner_share(&self, owner: usize, word: u64) -> Result<Vec<AuthLane>> {
        Ok(self.authenticate_owned_lane(owner, word)?)
    }

    fn and_lanes(
        &mut self,
        x: &[Vec<AuthLane>],
        y: &[Vec<AuthLane>],
    ) -> Result<Vec<Vec<AuthLane>>> {
        Ok(self.and_auth_lanes(x, y)?)
    }

    fn and_one(&mut self, x: &[AuthLane], y: &[AuthLane]) -> Result<Vec<AuthLane>> {
        let xs: Vec<Vec<AuthLane>> = x.iter().map(|w| vec![*w]).collect();
        let ys: Vec<Vec<AuthLane>> = y.iter().map(|w| vec![*w]).collect();
        let z = self.and_auth_lanes(&xs, &ys)?;
        Ok(z.into_iter().map(|v| v[0]).collect())
    }

    fn authenticate_lanes(&self, plain_lanes: &[u64]) -> Result<Vec<Vec<AuthLane>>> {
        Ok(SpdzContext::authenticate_lanes(self, plain_lanes)?)
    }

    fn open_lane(&mut self, shares: &[AuthLane]) -> u64 {
        self.open_and_record(shares)
    }

    fn verify_opens(&mut self) -> Result<()> {
        Ok(self.verify_mac_batch()?)
    }

    fn consumed(&self) -> usize {
        self.triples_consumed()
    }
}

/// Gate and preprocessing backend for the `Z_q` authenticated additive-share
/// layer (`arith.rs`).
///
/// - [`ZqContext`] — the in-process simulator (operations and openings on
///   every party's shares at once; MAC checks via the shared `alpha_q`).
/// - The networked per-party backend (`network`) — holds one party's shares
///   and preprocessed material; openings and batch MAC checks exchange one
///   message per phase over the framework session round engine.
pub(crate) trait ArithBackend {
    /// Number of parties.
    fn party_count(&self) -> usize;
    /// Party `party`'s share of the global `Z_q` MAC key.
    fn alpha_share(&self, party: usize) -> u32;
    /// Authenticated input sharing of values owned by `owner`
    /// (`out[party][i]`): the in-process backend generates them from the OS
    /// RNG; a networked backend returns its preprocessed rows.
    ///
    /// # Errors
    ///
    /// Propagates preprocessing failures.
    fn authenticate_owned_many(&mut self, owner: usize, values: &[u32])
    -> Result<Vec<Vec<ZqAuth>>>;
    /// Fresh random authenticated additive shares of `values`
    /// (`out[party][i]`): the in-process backend generates them from the OS
    /// RNG; a networked backend returns its preprocessed (daBit) rows.
    ///
    /// # Errors
    ///
    /// Propagates preprocessing failures.
    fn authenticate_random_many(&mut self, values: &[u32]) -> Result<Vec<Vec<ZqAuth>>>;
    /// Open one authenticated value and record the opening + this party's
    /// MAC share for the next batch check.
    fn open_and_record(&mut self, shares: &[ZqAuth]) -> u32;
    /// Open several authenticated values in one batch (the default opens
    /// them one at a time; networked backends override this to use one
    /// exchange for the whole batch).
    fn open_batch(&mut self, openings: &[Vec<ZqAuth>]) -> Vec<u32> {
        openings.iter().map(|s| self.open_and_record(s)).collect()
    }
    /// Run the batch MAC check over every recorded opening.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::MacCheckFailed`] on detected corruption.
    fn verify_mac_batch(&mut self) -> Result<()>;
    /// Linear addition of two authenticated values.
    fn add(&self, a: &[ZqAuth], b: &[ZqAuth]) -> Vec<ZqAuth>;
    /// Linear multiplication by a public scalar.
    fn scale(&self, a: &[ZqAuth], c: u32) -> Vec<ZqAuth>;
    /// Linear addition of a public constant (party 0's value share grows by
    /// `c`; every party's MAC share by `alpha_p * c`).
    fn add_const(&self, a: &[ZqAuth], c: u32) -> Vec<ZqAuth>;
}

impl ArithBackend for ZqContext {
    fn party_count(&self) -> usize {
        ZqContext::party_count(self)
    }

    fn alpha_share(&self, party: usize) -> u32 {
        ZqContext::alpha_share(self, party)
    }

    fn authenticate_owned_many(
        &mut self,
        owner: usize,
        values: &[u32],
    ) -> Result<Vec<Vec<ZqAuth>>> {
        Ok(ZqContext::authenticate_owned_many(self, owner, values)?)
    }

    fn authenticate_random_many(&mut self, values: &[u32]) -> Result<Vec<Vec<ZqAuth>>> {
        Ok(ZqContext::authenticate_random_many(self, values)?)
    }

    fn open_and_record(&mut self, shares: &[ZqAuth]) -> u32 {
        ZqContext::open_and_record(self, shares)
    }

    fn verify_mac_batch(&mut self) -> Result<()> {
        Ok(ZqContext::verify_mac_batch(self)?)
    }

    fn add(&self, a: &[ZqAuth], b: &[ZqAuth]) -> Vec<ZqAuth> {
        ZqContext::add(self, a, b)
    }

    fn scale(&self, a: &[ZqAuth], c: u32) -> Vec<ZqAuth> {
        ZqContext::scale(self, a, c)
    }

    fn add_const(&self, a: &[ZqAuth], c: u32) -> Vec<ZqAuth> {
        ZqContext::add_const(self, a, c)
    }
}

/// XOR a public 64-bit constant `c` into every party's share of a shared lane.
pub(crate) fn xor_public<B: BooleanBackend>(shares: &[B::Word], c: u64, be: &B) -> Vec<B::Word> {
    shares
        .iter()
        .enumerate()
        .map(|(p, w)| w.share_xor_public(p, be.alpha_share(p), c))
        .collect()
}
