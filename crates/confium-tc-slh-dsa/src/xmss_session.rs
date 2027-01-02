//! Networked top-XMSS-tree signing over the framework session layer (#664,
//! #767).
//!
//! This module evaluates the top SLH-DSA hypertree layer (the last XMSS
//! layer, whose root is `PK.root`) as a sequence of SPDZ-authenticated
//! framework sessions driven through the framework's [`Session`] round
//! engine (`round_step`). Every hash of the layer — each
//! `PRF(PK.seed, [SK.seed], ADRS)` and each `F` chain step — runs as one
//! complete SPDZ session:
//!
//! - **SHAKE sets (`SPDZ-KECCAK-MPC`).** Each `Keccak-f[1600]` permutation
//!   is one complete 26/27-round session ([`SessionSponge::new`]). The
//!   session's input blob carries the authenticated 25-lane state share,
//!   the 600 authenticated Beaver triples for the permutation and the
//!   party's `alpha` share (`scheme::spdz_keccak::encode_party_blob`).
//! - **SHA2 sets (`SPDZ-SHA2-MPC`, #767).** FIPS 205 §11.2.1 defines
//!   `PRF` and `F` for all six `SLH-DSA-SHA2-*` sets as
//!   `Trunc_n(SHA-256(PK.seed ‖ 0^(64−n) ‖ ADRS^c ‖ secret))`: the public
//!   `PK.seed` block is absorbed into a public midstate and the remaining
//!   data is exactly one SHA-256 compression block, so each hash is one
//!   `SPDZ-SHA2-MPC` session
//!   ([`SessionSponge::new_for_suite`]) running the shared
//!   `boolean_mpc::sha2` Kogge-Stone / carry-save circuit over 2,288
//!   gate-batch rounds with 4,200 authenticated triples per party (see
//!   `scheme::spdz_sha2`). The SHAKE `SPDZ-KECCAK-MPC` path is unchanged.
//! - After the circuit each session runs the batch MAC-check sigma round
//!   and the verification round; a tampered transcript aborts with
//!   [`Error::MacCheckFailed`] and, for `n >= 3`, the identified corrupt
//!   party indices (decoded from the framework's `SchemeInternalError`
//!   sub-code of either scheme).
//! - Public WOTS+ signature elements and chain endpoints are opened via
//!   the schemes' MAC-checked output-lane / digest-word opening
//!   (`SessionParams.message = Some(vec![out_words])`), adding the 27th
//!   Keccak round ([`OPEN_SESSION_ROUNDS`]) / one extra SHA-2 round;
//!   intermediate chain values stay authenticated and never open.
//! - All sessions of a signing run share one global MAC key `alpha`: the
//!   output state share of one session feeds directly (with fresh triples
//!   under the same `alpha`) into the next session. This is the standard
//!   SPDZ global-MAC-key chaining; the sponge driver
//!   ([`SessionSponge`]) holds `alpha` and its degree-1 shares from the
//!   trusted preprocessor, exactly like the in-process
//!   [`crate::mpc_spdz_prf`] layer.
//!
//! Trust boundary: identical to [`crate::mpc_spdz_prf`] — the driver runs
//! all `n` framework [`Session`]s in-process (true network transports plug
//! in behind the same `round_step` interface, as demonstrated by the
//! `SPDZ-KECCAK-MPC` Noise e2e test). [`SessionSponge::new`] /
//! [`SessionSponge::new_for_suite`] take their MAC key, triples and
//! `SK.seed` input sharing from the trusted preprocessor;
//! [`SessionSponge::new_two_party_ot`] /
//! [`SessionSponge::new_two_party_ot_for_suite`] (#739, #767) is the
//! two-party path with no trusted preprocessor for all twelve FIPS 205
//! parameter sets: key shares are a fresh OT key pair, each permutation's
//! 600 triples (4,200 per SHA-256 compression for the SHA2 sets) are
//! generated lazily from the two-party OT stack in bounded batches, and
//! owned `SK.seed` inputs are authenticated through COT authenticated bits.
//! The lower hypertree layers
//! and FORS of the full signing entry point remain on the semi-honest
//! in-process simulator; the signature is byte-identical to deterministic
//! FIPS 205 signing and verifies with the unmodified `slh-dsa` verifier.
//!
//! See `docs/DISTRIBUTED-FEASIBILITY.md` and `SECURITY.md`.

use confium_tc::boolean_mpc::ot::{
    AuthKey, authenticate_owned_lanes_two_party_with_key, lane_triples_two_party_parallel_with_key,
    lane_triples_two_party_with_key,
};
use confium_tc::boolean_mpc::sha2::sha256_midstate;
use confium_tc::boolean_mpc::spdz::{
    AuthLane, AuthLaneBeaverShare, share_owned_lane_trusted, trusted_preprocessing, trusted_triples,
};
use confium_tc::boolean_mpc::spdz_keccak::{KECCAK_LANES, KECCAK_TRIPLES};
use confium_tc::message::Message;
use confium_tc::party::{Party, PartyList};
use confium_tc::schemes::spdz_keccak::{
    OPEN_SESSION_ROUNDS, SCHEME_NAME, SESSION_ROUNDS, decode_result, encode_party_blob,
    mac_check_failed_parties,
};
use confium_tc::schemes::spdz_sha2;
use confium_tc::session::{Session, SessionParams};
use confium_tc::share::Share;
use zeroize::Zeroize;

use crate::dealer::PartyShare;
use crate::error::{Error, Result};
use crate::mpc_prf::{
    MpcTreeCtx, SlhDims, adrs_compressed, adrs_hash_tree, adrs_wots_hash, adrs_wots_pk,
    adrs_wots_prf, pub_f_chain, pub_h, sha256_pk_seed_block, shamir_to_xor_seed_shares,
    wots_digits,
};
use crate::mpc_spdz_prf::{
    AuthBytes, SpdzSignOutput, SpdzXmssLayerOutput, spdz_auth_bytes_from_lanes,
};
use crate::params::HashSuite;

/// SHAKE256 rate in bytes (capacity 32 bytes).
const SHAKE256_RATE: usize = 136;

/// SHAKE256 rate in 64-bit state lanes.
const RATE_WORDS: usize = SHAKE256_RATE / 8;

/// Map a framework error raised by a `SPDZ-KECCAK-MPC` / `SPDZ-SHA2-MPC`
/// session to this crate's error type: MAC-check aborts decode to
/// [`Error::MacCheckFailed`] with the identified corrupt parties (empty
/// when unattributable, e.g. `n = 2`); any other error keeps its numeric
/// code in [`Error::Framework`] (the raw scheme sub-code for
/// `SchemeInternalError`).
fn framework_error(err: confium_tc::Error) -> Error {
    let parties =
        mac_check_failed_parties(&err).or_else(|| spdz_sha2::mac_check_failed_parties(&err));
    match parties {
        Some(parties) => Error::MacCheckFailed { parties },
        None => match err {
            confium_tc::Error::SchemeInternalError { code, .. } => Error::Framework { code },
            other => Error::Framework { code: other.code() },
        },
    }
}

/// Party roster for an `n`-party in-process session set.
fn roster(n: usize) -> PartyList {
    PartyList::from_parties((0..n).map(|i| Party::inproc(format!("p{i}"))).collect())
}

/// Drive `sessions` for up to `rounds` framework rounds, delivering every
/// broadcast to all other parties.
fn drive(sessions: &mut [Session], rounds: usize) -> Result<()> {
    let n = sessions.len();
    let ids: Vec<String> = (0..n).map(|i| format!("p{i}")).collect();
    let mut outgoing: Vec<Vec<Message>> = vec![Vec::new(); n];
    for _ in 0..rounds {
        let mut incoming: Vec<Vec<Message>> = vec![Vec::new(); n];
        for (sender, outs) in outgoing.iter().enumerate() {
            for m in outs {
                for (recv, inbox) in incoming.iter_mut().enumerate() {
                    if recv != sender && m.is_for(ids[recv].as_str()) {
                        inbox.push(m.clone());
                    }
                }
            }
        }
        let mut next = vec![Vec::new(); n];
        for (i, sess) in sessions.iter_mut().enumerate() {
            let res = sess.round_step(&incoming[i]).map_err(framework_error)?;
            next[i] = res.outgoing;
        }
        outgoing = next;
        if sessions.iter().all(Session::is_complete) {
            return Ok(());
        }
    }
    if sessions.iter().all(Session::is_complete) {
        Ok(())
    } else {
        Err(Error::Internal(
            "SPDZ session did not complete within its round budget",
        ))
    }
}

/// Secret middle segment absorbed after a public prefix.
enum Middle<'a> {
    /// Per-party XOR-additive secret share bytes (the `SK.seed` shares from
    /// the Lagrange conversion).
    Owned(&'a [Vec<u8>]),
    /// Already-authenticated shared bytes (a chaining value produced by the
    /// previous session).
    Shared(&'a AuthBytes),
}

impl Middle<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Owned(shares) => shares.first().map_or(0, Vec::len),
            Self::Shared(bytes) => bytes.len(),
        }
    }
}

/// Output of one authenticated SHAKE256 evaluation on [`SessionSponge`]:
/// the authenticated shared result bytes and, when opening was requested,
/// the MAC-checked opened plaintext (identical at every party).
pub struct SpongeOutput {
    /// Authenticated share of the squeezed bytes (`n` bytes for `PRF`/`F`).
    pub shared: AuthBytes,
    /// Opened plaintext bytes when opening was requested (`None` otherwise).
    pub opened: Option<Vec<u8>>,
}

/// Refill batch size (in 64-lane triples) of the streaming two-party OT
/// triple pool: one bounded IKNP exchange per refill, so only a few
/// permutations' worth of triples are held at a time.
const OT_PERMUTATION_TRIPLE_BATCH: usize = 2048;

/// Map an OT-layer failure to this crate's error type.
fn ot_error(err: confium_tc::boolean_mpc::ot_error::OtError) -> Error {
    match err {
        confium_tc::boolean_mpc::ot_error::OtError::Randomness(msg) => Error::Randomness(msg),
        confium_tc::boolean_mpc::ot_error::OtError::InvalidMessage(msg) => {
            Error::MalformedShare(msg)
        }
        confium_tc::boolean_mpc::ot_error::OtError::Transport(_) => {
            Error::MalformedMessage("OT round transport failed")
        }
    }
}

/// Maximum number of worker chunks for one parallel streaming OT triple
/// refill of the session sponge.
const OT_REFILL_MAX_WORKERS: usize = 8;

/// Minimum triples per worker chunk: the refill is split into at most
/// `words / OT_REFILL_MIN_CHUNK_WORDS` chunks so the per-chunk fixed
/// base-OT cost stays amortised.
const OT_REFILL_MIN_CHUNK_WORDS: usize = 256;

/// Generate `words` 64-lane authenticated triples under `key` for the session
/// sponge's streaming pool: refills of at least two 256-word chunks are split
/// into independent chunks generated concurrently
/// (`lane_triples_two_party_parallel_with_key`); smaller ones use one
/// sequential IKNP exchange.
fn ot_triple_batch(words: usize, key: &AuthKey) -> Result<[Vec<AuthLaneBeaverShare>; 2]> {
    let workers = if words >= 2 * OT_REFILL_MIN_CHUNK_WORDS {
        std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1)
            .min(OT_REFILL_MAX_WORKERS)
            .min(words / OT_REFILL_MIN_CHUNK_WORDS)
    } else {
        1
    };
    let generated = if workers > 1 {
        lane_triples_two_party_parallel_with_key(words, words.div_ceil(workers), workers, key)
    } else {
        lane_triples_two_party_with_key(words, key)
    };
    generated.map_err(ot_error)
}

/// Streaming two-party OT triple pool for a [`SessionSponge`]: triples are
/// generated lazily from the OT stack
/// ([`lane_triples_two_party_with_key`]) under this pool's Boolean
/// [`AuthKey`] in bounded batches, and consumed triples are reclaimed.
struct OtTriplePool {
    key: AuthKey,
    triples: [Vec<AuthLaneBeaverShare>; 2],
    cursor: usize,
}

impl OtTriplePool {
    fn new(key: AuthKey) -> Self {
        Self {
            key,
            triples: [Vec::new(), Vec::new()],
            cursor: 0,
        }
    }

    /// Take the next `count` triple rows (one per party), refilling from the
    /// OT stack in bounded batches when the pool runs low.
    fn take_triples(&mut self, count: usize) -> Result<Vec<Vec<AuthLaneBeaverShare>>> {
        if self.triples[0].len() - self.cursor < count {
            if self.cursor > 0 {
                for party in &mut self.triples {
                    party.drain(..self.cursor);
                }
                self.cursor = 0;
            }
            let want = count.max(OT_PERMUTATION_TRIPLE_BATCH);
            let more = ot_triple_batch(want, &self.key)?;
            for (party, batch) in self.triples.iter_mut().zip(more) {
                party.extend(batch);
            }
        }
        let start = self.cursor;
        self.cursor += count;
        Ok(self
            .triples
            .iter()
            .map(|party| party[start..start + count].to_vec())
            .collect())
    }
}

/// Networked SPDZ hash sponge over the framework session scheme: chains
/// single-block hash evaluations under a single global MAC key `alpha`.
///
/// The sponge's hash suite selects the session scheme and the hash shape:
///
/// - [`HashSuite::Shake`] (`SPDZ-KECCAK-MPC`): single-block
///   `SHAKE256(public_prefix ‖ secret_middle)` evaluations, one framework
///   session per `Keccak-f[1600]` permutation, chaining the 25-lane output
///   state share.
/// - [`HashSuite::Sha2L1`] / [`HashSuite::Sha2L35`] (`SPDZ-SHA2-MPC`, #767):
///   single-compression FIPS 205 SHA2 `PRF`/`F`
///   `Trunc_n(SHA-256(PK.seed ‖ 0^(64−n) ‖ ADRS^c ‖ secret))` evaluations,
///   one framework session per SHA-256 compression over the public `PK.seed`
///   prefix midstate, chaining the 8-lane output state share. Both SHA-2
///   suites share the SHA-256 `PRF`/`F` instance (FIPS 205 §11.2.1); the
///   category-3/5 SHA-512 `H`/`T_l`/`H_msg` hashes run on public data
///   outside the sponge.
///
/// [`SessionSponge::new`] (SHAKE) / [`SessionSponge::new_for_suite`] model
/// the trusted dealer holding `alpha` and its degree-1 shares; every hash
/// preprocesses fresh authenticated triples under the same `alpha`
/// ([`trusted_triples`]). The two-party OT path
/// ([`SessionSponge::new_two_party_ot`] /
/// [`SessionSponge::new_two_party_ot_for_suite`], #739, #767, all twelve
/// FIPS 205 sets) instead takes its key shares from the OT stack
/// (`α = Δ0 ⊕ Δ1`), generates every hash's triples lazily from OT under
/// that key (600 per permutation for SHAKE, 4,200 per SHA-256 compression
/// for SHA2), and authenticates owned inputs (`SK.seed` shares) through
/// COT authenticated bits — no trusted preprocessor and no global `alpha`
/// in one place.
pub struct SessionSponge {
    party_count: usize,
    /// Plaintext global MAC key of the trusted-preprocessor path (unused —
    /// `0` — on the OT path, which only ever holds the two key shares).
    alpha: u64,
    alpha_shares: Vec<u64>,
    ot: Option<OtTriplePool>,
    /// Hash suite of the sponge (session scheme + hash shape).
    suite: HashSuite,
    /// Hash primitives evaluated so far: `Keccak-f[1600]` permutations in
    /// SHAKE mode, SHA-256 compressions in SHA2 mode.
    hashes: usize,
    /// Authenticated 64-lane triples consumed so far (`600` per permutation,
    /// `4,200` per SHA-256 compression).
    triples: usize,
}

impl SessionSponge {
    /// Create a SHAKE256 sponge for `party_count >= 2` parties with a fresh
    /// degree-1 `alpha` sharing from the trusted preprocessor.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] for fewer than two parties, or
    /// [`Error::Randomness`] if the OS RNG fails.
    pub fn new(party_count: usize) -> Result<Self> {
        Self::new_for_suite(party_count, HashSuite::Shake)
    }

    /// Create a sponge for `party_count >= 2` parties and hash `suite` with
    /// a fresh degree-1 `alpha` sharing from the trusted preprocessor: the
    /// SHAKE sets run over `SPDZ-KECCAK-MPC` sessions, the SHA2 sets over
    /// `SPDZ-SHA2-MPC` sessions (#767).
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] for fewer than two parties, or
    /// [`Error::Randomness`] if the OS RNG fails.
    pub fn new_for_suite(party_count: usize, suite: HashSuite) -> Result<Self> {
        if party_count < 2 {
            return Err(Error::RosterConfig(
                "SPDZ session sponge requires at least two parties",
            ));
        }
        let pre = trusted_preprocessing(party_count, 0)?;
        Ok(Self {
            party_count,
            alpha: pre.alpha,
            alpha_shares: pre.alpha_shares,
            ot: None,
            suite,
            hashes: 0,
            triples: 0,
        })
    }

    /// Create a **two-party OT-backed** SHAKE sponge (#739): the Boolean MAC
    /// key shares are a fresh two-party OT key pair (`α = Δ0 ⊕ Δ1`), every
    /// permutation's 600 authenticated triples are generated lazily from the
    /// two-party OT stack in bounded batches, and owned `SK.seed` inputs are
    /// authenticated through COT authenticated bits plus the owner's
    /// one-time-padded difference. No trusted preprocessor is involved.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Randomness`] or [`Error::MalformedShare`] if the OT
    /// stack fails.
    pub fn new_two_party_ot() -> Result<Self> {
        Self::new_two_party_ot_for_suite(HashSuite::Shake)
    }

    /// Create a **two-party OT-backed** sponge for hash `suite` (#739,
    /// #767, all twelve FIPS 205 sets): the Boolean MAC key shares are a
    /// fresh two-party OT key pair (`α = Δ0 ⊕ Δ1`), the SHAKE sets generate
    /// every Keccak permutation's 600 authenticated triples lazily from the
    /// two-party OT stack in bounded batches and the SHA2 sets do the same
    /// for every SHA-256 compression's 4,200 triples; owned `SK.seed` inputs
    /// are authenticated through COT authenticated bits plus the owner's
    /// one-time-padded difference. No trusted preprocessor is involved.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Randomness`] or [`Error::MalformedShare`] if the OT
    /// stack fails.
    pub fn new_two_party_ot_for_suite(suite: HashSuite) -> Result<Self> {
        let key = AuthKey::random().map_err(ot_error)?;
        Ok(Self {
            party_count: 2,
            alpha: 0,
            alpha_shares: key.alpha_shares().to_vec(),
            ot: Some(OtTriplePool::new(key)),
            suite,
            hashes: 0,
            triples: 0,
        })
    }

    /// Number of parties.
    #[must_use]
    pub const fn party_count(&self) -> usize {
        self.party_count
    }

    /// Hash suite of this sponge (selects the session scheme and hash shape).
    #[must_use]
    pub const fn suite(&self) -> HashSuite {
        self.suite
    }

    /// Number of primitive hash evaluations completed so far:
    /// `Keccak-f[1600]` permutations in SHAKE mode, SHA-256 compressions in
    /// SHA2 mode.
    #[must_use]
    pub const fn hash_count(&self) -> usize {
        self.hashes
    }

    /// Number of `Keccak-f[1600]` permutations evaluated so far (`0` for a
    /// SHA2 sponge, which counts SHA-256 compressions in
    /// [`Self::hash_count`]).
    #[must_use]
    pub const fn permutations(&self) -> usize {
        match self.suite {
            HashSuite::Shake => self.hashes,
            HashSuite::Sha2L1 | HashSuite::Sha2L35 => 0,
        }
    }

    /// Number of SHA-256 compressions evaluated so far (`0` for a SHAKE
    /// sponge, which counts `Keccak-f[1600]` permutations in
    /// [`Self::hash_count`]).
    #[must_use]
    pub const fn compressions(&self) -> usize {
        match self.suite {
            HashSuite::Shake => 0,
            HashSuite::Sha2L1 | HashSuite::Sha2L35 => self.hashes,
        }
    }

    /// Authenticated 64-lane triples consumed so far (`600` per Keccak
    /// permutation, `4,200` per SHA-256 compression).
    #[must_use]
    pub const fn triples_consumed(&self) -> usize {
        self.triples
    }

    /// Party `party`'s authenticated share of the public 64-bit word `word`,
    /// matching `SpdzContext::public_lane` under the same `alpha`.
    fn public_lane_share(&self, party: usize, word: u64) -> AuthLane {
        let alpha_share = self.alpha_shares[party];
        let mut macs = [0u64; 64];
        for (bit, mac) in macs.iter_mut().enumerate() {
            if (word >> bit) & 1 == 1 {
                *mac = alpha_share;
            }
        }
        AuthLane {
            val: if party == 0 { word } else { 0 },
            macs,
        }
    }

    /// Run one `Keccak-f[1600]` permutation across `n` `SPDZ-KECCAK-MPC`
    /// sessions with fresh triples under `alpha` (trusted path) or fresh
    /// OT-generated triples (two-party OT path); returns each party's
    /// decoded output state share and opened output lanes.
    fn run_permutation(
        &mut self,
        states: &[[AuthLane; KECCAK_LANES]],
        open_lanes: usize,
    ) -> Result<Vec<([AuthLane; KECCAK_LANES], Vec<u64>)>> {
        let triples = match &mut self.ot {
            Some(pool) => pool.take_triples(KECCAK_TRIPLES)?,
            None => trusted_triples(self.alpha, self.party_count, KECCAK_TRIPLES)?,
        };
        self.run_permutation_with(states, open_lanes, &triples)
    }

    /// Same as [`Self::run_permutation`], with the per-party triple rows
    /// supplied by the caller (the trusted preprocessor in production,
    /// possibly corrupted rows in active-security tests).
    fn run_permutation_with(
        &mut self,
        states: &[[AuthLane; KECCAK_LANES]],
        open_lanes: usize,
        triples: &[Vec<AuthLaneBeaverShare>],
    ) -> Result<Vec<([AuthLane; KECCAK_LANES], Vec<u64>)>> {
        let n = self.party_count;
        if states.len() != n {
            return Err(Error::RosterConfig("party count mismatch"));
        }
        if triples.len() != n {
            return Err(Error::RosterConfig("party count mismatch"));
        }
        if open_lanes > KECCAK_LANES {
            return Err(Error::RosterConfig("open lanes exceed the state width"));
        }
        let message = if open_lanes == 0 {
            None
        } else {
            Some(vec![u8::try_from(open_lanes).expect("open lanes fit u8")])
        };
        let rounds = if open_lanes == 0 {
            SESSION_ROUNDS
        } else {
            OPEN_SESSION_ROUNDS
        };
        let parties = roster(n);
        let mut sessions: Vec<Session> = Vec::with_capacity(n);
        for idx in 0..n {
            let blob = encode_party_blob(&states[idx], &triples[idx], self.alpha_shares[idx])
                .map_err(framework_error)?;
            let sess = Session::create(&SessionParams {
                scheme: SCHEME_NAME.to_string(),
                parties: parties.clone(),
                threshold: n as u32,
                this_party_idx: idx,
                local_share: Some(Share::new(SCHEME_NAME, blob)),
                message: message.clone(),
            })
            .map_err(framework_error)?;
            sessions.push(sess);
        }
        self.hashes += 1;
        self.triples += KECCAK_TRIPLES;
        drive(&mut sessions, rounds)?;
        let mut results = Vec::with_capacity(n);
        for sess in &sessions {
            let bytes = sess.result().map_err(framework_error)?;
            results.push(decode_result(&bytes).map_err(framework_error)?);
        }
        for r in &results[1..] {
            if r.1 != results[0].1 {
                return Err(Error::Internal(
                    "opened output lanes disagree across parties",
                ));
            }
        }
        Ok(results)
    }

    /// Run one SHA-256 compression across `n` `SPDZ-SHA2-MPC` sessions with
    /// fresh triples under `alpha` (trusted path) or fresh OT-generated
    /// triples (two-party OT path); returns each party's decoded output
    /// chaining-state share and opened digest words.
    fn run_compression(
        &mut self,
        states: &[[AuthLane; spdz_sha2::STATE_LANES]],
        blocks: &[[AuthLane; spdz_sha2::BLOCK_LANES]],
        open_words: usize,
    ) -> Result<Vec<([AuthLane; spdz_sha2::STATE_LANES], Vec<u64>)>> {
        let triples = match &mut self.ot {
            Some(pool) => pool.take_triples(spdz_sha2::SHA256_TRIPLES)?,
            None => trusted_triples(self.alpha, self.party_count, spdz_sha2::SHA256_TRIPLES)?,
        };
        self.run_compression_with(states, blocks, open_words, &triples)
    }

    /// Same as [`Self::run_compression`], with the per-party triple rows
    /// supplied by the caller (the trusted preprocessor in production,
    /// possibly corrupted rows in active-security tests).
    fn run_compression_with(
        &mut self,
        states: &[[AuthLane; spdz_sha2::STATE_LANES]],
        blocks: &[[AuthLane; spdz_sha2::BLOCK_LANES]],
        open_words: usize,
        triples: &[Vec<AuthLaneBeaverShare>],
    ) -> Result<Vec<([AuthLane; spdz_sha2::STATE_LANES], Vec<u64>)>> {
        let n = self.party_count;
        if states.len() != n || blocks.len() != n || triples.len() != n {
            return Err(Error::RosterConfig("party count mismatch"));
        }
        let algorithm = spdz_sha2::Sha2Algorithm::Sha256;
        if open_words > algorithm.max_open_words() {
            return Err(Error::RosterConfig(
                "open words exceed the SHA-256 digest width",
            ));
        }
        let message = if open_words == 0 {
            None
        } else {
            Some(vec![u8::try_from(open_words).expect("open words fit u8")])
        };
        let rounds = algorithm.session_rounds(open_words);
        let parties = roster(n);
        let mut sessions: Vec<Session> = Vec::with_capacity(n);
        for idx in 0..n {
            let blob = spdz_sha2::encode_party_blob(
                algorithm,
                &states[idx],
                &blocks[idx],
                &triples[idx],
                self.alpha_shares[idx],
            )
            .map_err(framework_error)?;
            let sess = Session::create(&SessionParams {
                scheme: spdz_sha2::SCHEME_NAME.to_string(),
                parties: parties.clone(),
                threshold: n as u32,
                this_party_idx: idx,
                local_share: Some(Share::new(spdz_sha2::SCHEME_NAME, blob)),
                message: message.clone(),
            })
            .map_err(framework_error)?;
            sessions.push(sess);
        }
        self.hashes += 1;
        self.triples += spdz_sha2::SHA256_TRIPLES;
        drive(&mut sessions, rounds)?;
        let mut results = Vec::with_capacity(n);
        for sess in &sessions {
            let bytes = sess.result().map_err(framework_error)?;
            results.push(spdz_sha2::decode_result(&bytes).map_err(framework_error)?);
        }
        for r in &results[1..] {
            if r.1 != results[0].1 {
                return Err(Error::Internal(
                    "opened digest words disagree across parties",
                ));
            }
        }
        Ok(results)
    }

    /// Evaluate `SHAKE256(public_prefix ‖ secret_middle, out_len)` in one
    /// absorb block (the `F` / `PRF` input shape: prefix + secret is at
    /// most 96 bytes for every SHAKE parameter set) and one
    /// `Keccak-f[1600]` permutation. When `open_output` is true the first
    /// `out_len / 8` state lanes are opened through the scheme's
    /// MAC-checked output-lane path.
    fn shake256_block(
        &mut self,
        public_prefix: &[u8],
        middle: Middle<'_>,
        out_len: usize,
        open_output: bool,
    ) -> Result<SpongeOutput> {
        let n = self.party_count;
        let middle_len = middle.len();
        if !public_prefix.len().is_multiple_of(8)
            || !middle_len.is_multiple_of(8)
            || !out_len.is_multiple_of(8)
        {
            return Err(Error::RosterConfig(
                "session SHAKE256 segments must be 8-byte aligned",
            ));
        }
        if out_len > SHAKE256_RATE {
            return Err(Error::RosterConfig(
                "session SHAKE256 output exceeds the rate",
            ));
        }
        let data_len = public_prefix.len() + middle_len;
        if data_len >= SHAKE256_RATE {
            return Err(Error::RosterConfig(
                "session SHAKE256 input must fit one absorb block with padding",
            ));
        }

        // Build the single padded absorb block (public words; Pad10*1 with
        // the SHAKE domain separator 0x1f and the 0x80 final bit).
        let mut pub_words = [0u64; RATE_WORDS];
        for (j, slot) in pub_words.iter_mut().enumerate() {
            let pos = j * 8;
            let mut bytes = [0u8; 8];
            for (k, b) in bytes.iter_mut().enumerate() {
                let abs = pos + k;
                if abs < public_prefix.len() {
                    *b = public_prefix[abs];
                }
            }
            let mut word = u64::from_le_bytes(bytes);
            if data_len >= pos && data_len < pos + 8 {
                word ^= 0x1fu64 << ((data_len - pos) * 8);
            }
            let last = SHAKE256_RATE - 1;
            if last >= pos && last < pos + 8 {
                word ^= 0x80u64 << ((last - pos) * 8);
            }
            *slot = word;
        }

        let mut states = vec![[AuthLane::default(); KECCAK_LANES]; n];
        for (p, st) in states.iter_mut().enumerate() {
            for (j, &word) in pub_words.iter().enumerate() {
                if word != 0 {
                    st[j] = st[j].xor(&self.public_lane_share(p, word));
                }
            }
        }
        let base_word = public_prefix.len() / 8;
        match middle {
            Middle::Owned(shares) => {
                if shares.len() != n {
                    return Err(Error::RosterConfig("party count mismatch"));
                }
                if shares.iter().any(|s| s.len() != middle_len) {
                    return Err(Error::MalformedShare("secret share length mismatch"));
                }
                for (owner, share) in shares.iter().enumerate() {
                    for (k, chunk) in share.as_chunks::<8>().0.iter().enumerate() {
                        let word = u64::from_le_bytes(*chunk);
                        let owned = match &self.ot {
                            Some(pool) => {
                                let rows = authenticate_owned_lanes_two_party_with_key(
                                    owner,
                                    &[word],
                                    &pool.key,
                                )
                                .map_err(ot_error)?;
                                vec![rows[0][0], rows[1][0]]
                            }
                            None => share_owned_lane_trusted(self.alpha, n, owner, word)?,
                        };
                        let idx = base_word + k;
                        for (p, st) in states.iter_mut().enumerate() {
                            st[idx] = st[idx].xor(&owned[p]);
                        }
                    }
                }
            }
            Middle::Shared(bytes) => {
                if bytes.len() != middle_len {
                    return Err(Error::MalformedShare("secret share length mismatch"));
                }
                for (k, ws) in bytes.word_shares().iter().enumerate() {
                    if ws.len() != n {
                        return Err(Error::RosterConfig("party count mismatch"));
                    }
                    for (p, w) in ws.iter().enumerate() {
                        states[p][base_word + k] = states[p][base_word + k].xor(w);
                    }
                }
            }
        }

        let open_lanes = if open_output { out_len / 8 } else { 0 };
        let results = self.run_permutation(&states, open_lanes)?;
        for st in &mut states {
            for lane in st.iter_mut() {
                lane.zeroize();
            }
        }
        let words: Vec<Vec<AuthLane>> = (0..out_len / 8)
            .map(|k| (0..n).map(|p| results[p].0[k]).collect())
            .collect();
        let opened = if open_output {
            let mut out = Vec::with_capacity(out_len);
            for w in &results[0].1 {
                out.extend_from_slice(&w.to_le_bytes());
            }
            out.truncate(out_len);
            Some(out)
        } else {
            None
        };
        Ok(SpongeOutput {
            shared: AuthBytes::from_words(out_len, words),
            opened,
        })
    }

    /// Evaluate FIPS 205 SHA2 `Trunc_n(SHA-256(PK.seed ‖ 0^(64−n) ‖ ADRS^c ‖
    /// secret))` in one SHA-256 compression over the public `PK.seed` prefix
    /// midstate (#767). The secret middle is `n` bytes (`n` = `PK.seed`
    /// length); the public 22-byte `ADRS^c` and the SHA-256 padding enter as
    /// public lane shares. When `open_output` is true the first `out_len / 8`
    /// digest words are opened through the scheme's MAC-checked digest-word
    /// path.
    fn sha2_block(
        &mut self,
        pk_seed: &[u8],
        adrs: &[u8; 32],
        middle: Middle<'_>,
        open_output: bool,
    ) -> Result<SpongeOutput> {
        let n = self.party_count;
        let out_len = pk_seed.len();
        let middle_len = middle.len();
        if middle_len != out_len || !out_len.is_multiple_of(8) {
            return Err(Error::MalformedShare("secret share length mismatch"));
        }
        let adrs_c = adrs_compressed(adrs);
        let data_len = adrs_c.len() + middle_len;
        if data_len + 9 > 64 {
            return Err(Error::RosterConfig(
                "session SHA2 input must fit one compression block with padding",
            ));
        }

        let mid = sha256_midstate(&sha256_pk_seed_block(pk_seed));
        let mut states = vec![[AuthLane::default(); spdz_sha2::STATE_LANES]; n];
        for (p, st) in states.iter_mut().enumerate() {
            for (i, &word) in mid.iter().enumerate() {
                st[i] = self.public_lane_share(p, u64::from(word));
            }
        }

        // Per-party byte-lane shares of the 64-byte compression block:
        // ADRS^c (public) ‖ secret ‖ 0x80 ‖ zeros ‖ 64-bit bit length.
        let mut bytes = vec![vec![AuthLane::default(); 64]; n];
        for (i, &b) in adrs_c.iter().enumerate() {
            for (p, row) in bytes.iter_mut().enumerate() {
                row[i] = self.public_lane_share(p, u64::from(b));
            }
        }
        match middle {
            Middle::Owned(shares) => {
                if shares.len() != n {
                    return Err(Error::RosterConfig("party count mismatch"));
                }
                if shares.iter().any(|s| s.len() != middle_len) {
                    return Err(Error::MalformedShare("secret share length mismatch"));
                }
                for (owner, share) in shares.iter().enumerate() {
                    for (k, &b) in share.iter().enumerate() {
                        if b == 0 {
                            continue;
                        }
                        let owned = match &self.ot {
                            Some(pool) => {
                                let rows = authenticate_owned_lanes_two_party_with_key(
                                    owner,
                                    &[u64::from(b)],
                                    &pool.key,
                                )
                                .map_err(ot_error)?;
                                vec![rows[0][0], rows[1][0]]
                            }
                            None => share_owned_lane_trusted(self.alpha, n, owner, u64::from(b))?,
                        };
                        for (p, row) in bytes.iter_mut().enumerate() {
                            row[adrs_c.len() + k] = row[adrs_c.len() + k].xor(&owned[p]);
                        }
                    }
                }
            }
            Middle::Shared(val) => {
                if val.len() != middle_len {
                    return Err(Error::MalformedShare("secret share length mismatch"));
                }
                let words = val.word_shares();
                if words.len() * 8 != middle_len {
                    return Err(Error::MalformedShare(
                        "SHA2 shared secret must be 8-byte aligned",
                    ));
                }
                for (k, ws) in words.iter().enumerate() {
                    if ws.len() != n {
                        return Err(Error::RosterConfig("party count mismatch"));
                    }
                    for (p, lane) in ws.iter().enumerate() {
                        for (i, slot) in bytes[p][adrs_c.len() + k * 8..adrs_c.len() + k * 8 + 8]
                            .iter_mut()
                            .enumerate()
                        {
                            *slot = lane.shift_right((8 * i) as u32).and_public(0xFF);
                        }
                    }
                }
            }
        }
        let mut padding = [0u8; 64];
        padding[data_len] = 0x80;
        let bit_len = ((64 + data_len) as u64) * 8;
        padding[56..64].copy_from_slice(&bit_len.to_be_bytes());
        for (i, &b) in padding.iter().enumerate() {
            if b == 0 {
                continue;
            }
            for (p, row) in bytes.iter_mut().enumerate() {
                row[i] = row[i].xor(&self.public_lane_share(p, u64::from(b)));
            }
        }

        // Pack the byte lanes into the 16 big-endian 32-bit block words.
        let mut blocks = vec![[AuthLane::default(); spdz_sha2::BLOCK_LANES]; n];
        for (p, block) in blocks.iter_mut().enumerate() {
            for (j, word) in block.iter_mut().enumerate() {
                let mut acc = AuthLane::default();
                for (k, byte) in bytes[p][j * 4..j * 4 + 4].iter().enumerate() {
                    acc = acc.xor(&byte.shift_left((8 * (3 - k)) as u32));
                }
                *word = acc;
            }
        }

        let open_words = if open_output { out_len / 8 } else { 0 };
        let results = self.run_compression(&states, &blocks, open_words)?;
        for st in &mut states {
            for lane in st.iter_mut() {
                lane.zeroize();
            }
        }
        let out_lanes: Vec<Vec<AuthLane>> = results
            .iter()
            .map(|(state, _)| digest_bytes_from_state(state, out_len))
            .collect();
        let shared = spdz_auth_bytes_from_lanes(&out_lanes, out_len)?;
        let opened = if open_output {
            let mut out = Vec::with_capacity(out_len);
            for w in &results[0].1 {
                out.extend_from_slice(&w.to_le_bytes());
            }
            out.truncate(out_len);
            Some(out)
        } else {
            None
        };
        Ok(SpongeOutput { shared, opened })
    }

    /// Evaluate FIPS 205 `PRF(PK.seed, [SK.seed], ADRS)` over the session
    /// layer: `SHAKE256(PK.seed ‖ ADRS ‖ [SK.seed], n)` for the SHAKE sets,
    /// `Trunc_n(SHA-256(PK.seed ‖ 0^(64−n) ‖ ADRS^c ‖ [SK.seed]))` for the
    /// SHA2 sets, with every party's XOR share of `SK.seed` entering as
    /// owner-authenticated bytes. When `open` is true the `n`-byte output is
    /// opened (MAC-checked) — used only when `PRF` output is itself a public
    /// WOTS+ signature element (`d = 0`).
    ///
    /// # Errors
    ///
    /// Propagates the authenticated session errors (`MacCheckFailed` on
    /// active corruption) and share-length errors.
    pub fn prf_sk(
        &mut self,
        pk_seed: &[u8],
        adrs: &[u8; 32],
        sk_seed_shares: &[Vec<u8>],
        open: bool,
    ) -> Result<SpongeOutput> {
        if sk_seed_shares.len() != self.party_count {
            return Err(Error::RosterConfig("party count mismatch"));
        }
        match self.suite {
            HashSuite::Shake => {
                let mut prefix = Vec::with_capacity(pk_seed.len() + 32);
                prefix.extend_from_slice(pk_seed);
                prefix.extend_from_slice(adrs);
                self.shake256_block(&prefix, Middle::Owned(sk_seed_shares), pk_seed.len(), open)
            }
            HashSuite::Sha2L1 | HashSuite::Sha2L35 => {
                self.sha2_block(pk_seed, adrs, Middle::Owned(sk_seed_shares), open)
            }
        }
    }

    /// Evaluate `steps` consecutive applications of FIPS 205
    /// `F(PK.seed, ADRS, x)` over the session layer without opening any
    /// intermediate chain value (`ADRS.hash_adrs` runs from `start` to
    /// `start + steps - 1`). When `open_endpoint` is true the final chain
    /// value is opened (MAC-checked); with `steps == 0` the input is
    /// returned unchanged and nothing opens.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MalformedShare`] on a wrong chaining-value length,
    /// or propagates the authenticated session errors.
    pub fn f_chain(
        &mut self,
        pk_seed: &[u8],
        adrs_template: &[u8; 32],
        start: u32,
        steps: u32,
        mut val: AuthBytes,
        open_endpoint: bool,
    ) -> Result<SpongeOutput> {
        if val.len() != pk_seed.len() {
            return Err(Error::MalformedShare("F chain value length mismatch"));
        }
        if steps == 0 {
            return Ok(SpongeOutput {
                shared: val,
                opened: None,
            });
        }
        let mut adrs = *adrs_template;
        let mut prefix = vec![0u8; pk_seed.len() + 32];
        prefix[..pk_seed.len()].copy_from_slice(pk_seed);
        let mut opened = None;
        for j in start..(start + steps) {
            adrs[28..32].copy_from_slice(&j.to_be_bytes());
            let is_last = j + 1 == start + steps;
            let out = match self.suite {
                HashSuite::Shake => {
                    prefix[pk_seed.len()..].copy_from_slice(&adrs);
                    self.shake256_block(
                        &prefix,
                        Middle::Shared(&val),
                        pk_seed.len(),
                        open_endpoint && is_last,
                    )?
                }
                HashSuite::Sha2L1 | HashSuite::Sha2L35 => self.sha2_block(
                    pk_seed,
                    &adrs,
                    Middle::Shared(&val),
                    open_endpoint && is_last,
                )?,
            };
            val = out.shared;
            if is_last {
                opened = out.opened;
            }
        }
        Ok(SpongeOutput {
            shared: val,
            opened,
        })
    }
}

/// Per-party byte-lane shares of a SHA-256 output state's first `out_len`
/// digest bytes (`[byte]`, big-endian word order, byte in the low 8 bits),
/// computed with local linear operations from the chaining-state share.
fn digest_bytes_from_state(
    state: &[AuthLane; spdz_sha2::STATE_LANES],
    out_len: usize,
) -> Vec<AuthLane> {
    (0..out_len)
        .map(|i| {
            let word = i / 4;
            let shift = (8 * (3 - (i % 4))) as u32;
            state[word].shift_right(shift).and_public(0xFF)
        })
        .collect()
}

/// Evaluate one XMSS layer (`2^{h'}` WOTS+ leaves) with every hash
/// executed as an SPDZ-authenticated framework session driven through the
/// round engine: one `SPDZ-KECCAK-MPC` session per `Keccak-f[1600]`
/// permutation for the SHAKE sets, one `SPDZ-SHA2-MPC` session per SHA-256
/// compression for the SHA2 sets.
///
/// Mirrors [`crate::mpc_spdz_prf::spdz_xmss_layer_with_ctx`]: the selected
/// leaf's `WOTS+` signature elements are opened after their MAC checks,
/// sibling `WOTS+` chains are opened only at their public endpoints, and
/// the tree hashing above the opened public keys runs in the clear.
///
/// # Errors
///
/// Propagates the authenticated session errors and
/// [`Error::MacCheckFailed`] on detected active corruption; returns
/// [`Error::RosterConfig`] if the sponge's hash suite does not match the
/// parameter set.
pub(crate) fn session_xmss_layer(
    tree: &MpcTreeCtx<'_>,
    layer: u32,
    idx_tree: u64,
    idx_leaf: u32,
    msg_n: &[u8],
    sponge: &mut SessionSponge,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let dims = tree.dims;
    if sponge.suite() != dims.suite {
        return Err(Error::RosterConfig(
            "the session sponge hash suite does not match the parameter set",
        ));
    }
    let pk_seed = tree.pk_seed;
    let leaf_count = 1u32 << dims.h_prime;
    let digits = wots_digits(msg_n);
    let mut level: Vec<Vec<u8>> = Vec::with_capacity(leaf_count as usize);
    let mut wots_sig = Vec::with_capacity(dims.wots_len * dims.n);

    for leaf in 0..leaf_count {
        let mut pk_inputs = Vec::with_capacity(dims.wots_len * dims.n);
        if leaf == idx_leaf {
            for (c, &d) in digits.iter().enumerate() {
                let prf_adrs = adrs_wots_prf(layer, idx_tree, leaf, c as u32);
                // With d = 0 the signature element is sk itself, so open the
                // PRF output; otherwise open only the F^d(sk) chain endpoint.
                let sk = sponge.prf_sk(pk_seed, &prf_adrs, tree.sk_seed_shares, d == 0)?;
                let hash_adrs = adrs_wots_hash(layer, idx_tree, leaf, c as u32, 0);
                let sig_elem = if d == 0 {
                    sk.opened.ok_or(Error::Internal("PRF opening missing"))?
                } else {
                    let chain = sponge.f_chain(pk_seed, &hash_adrs, 0, d, sk.shared, true)?;
                    chain
                        .opened
                        .ok_or(Error::Internal("F-chain endpoint opening missing"))?
                };
                let pk_elem = pub_f_chain(dims.suite, pk_seed, &hash_adrs, d, 15 - d, &sig_elem);
                wots_sig.extend_from_slice(&sig_elem);
                pk_inputs.extend_from_slice(&pk_elem);
            }
        } else {
            // Sibling leaf: iterate all 15 F steps inside sessions — only the
            // public WOTS+ public-key element opens.
            for c in 0..dims.wots_len {
                let prf_adrs = adrs_wots_prf(layer, idx_tree, leaf, c as u32);
                let sk = sponge.prf_sk(pk_seed, &prf_adrs, tree.sk_seed_shares, false)?;
                let hash_adrs = adrs_wots_hash(layer, idx_tree, leaf, c as u32, 0);
                let chain = sponge.f_chain(pk_seed, &hash_adrs, 0, 15, sk.shared, true)?;
                let pk_elem = chain
                    .opened
                    .ok_or(Error::Internal("F-chain endpoint opening missing"))?;
                pk_inputs.extend_from_slice(&pk_elem);
            }
        }
        let pk_adrs = adrs_wots_pk(layer, idx_tree, leaf);
        level.push(pub_h(dims.suite, pk_seed, &pk_adrs, &[&pk_inputs]));
    }

    let mut sig_out = wots_sig;
    let mut cur = idx_leaf as usize;
    for height in 0..dims.h_prime {
        sig_out.extend_from_slice(&level[cur ^ 1]);
        let mut next = Vec::with_capacity(level.len() / 2);
        let h_u32 = (height + 1) as u32;
        for (pair_idx, pair) in level.as_chunks::<2>().0.iter().enumerate() {
            let adrs = adrs_hash_tree(layer, idx_tree, h_u32, pair_idx as u32);
            next.push(pub_h(dims.suite, pk_seed, &adrs, &[&pair[0], &pair[1]]));
        }
        level = next;
        cur >>= 1;
    }
    Ok((sig_out, level.pop().expect("XMSS root")))
}

/// Evaluate one XMSS layer (`2^{h'}` WOTS+ leaves) of any of the twelve
/// FIPS 205 parameter sets with every hash executed as an `n`-party SPDZ
/// session over the framework round engine: `SPDZ-KECCAK-MPC` per
/// `Keccak-f[1600]` permutation for the six `SLH-DSA-SHAKE-*` sets (#664)
/// and `SPDZ-SHA2-MPC` per SHA-256 compression for the six
/// `SLH-DSA-SHA2-*` sets (#767).
///
/// Byte-for-byte identical to the semi-honest
/// `mpc_prf::mpc_xmss_layer` and the in-process SPDZ
/// [`crate::mpc_spdz_prf::spdz_xmss_layer`] for the same key shares and
/// inputs.
///
/// # Errors
///
/// Propagates share-list conversion errors, authenticated session errors,
/// and [`Error::MacCheckFailed`] on detected active corruption (with the
/// identified corrupt party indices for `n >= 3`).
pub fn mpc_xmss_layer_session_spdz(
    shares: &[&PartyShare],
    layer: u32,
    idx_tree: u64,
    idx_leaf: u32,
    msg_n: &[u8],
) -> Result<SpdzXmssLayerOutput> {
    let xor_shares = shamir_to_xor_seed_shares(shares)?;
    let dims = SlhDims::of(xor_shares.params)?;
    if msg_n.len() != dims.n {
        return Err(Error::RosterConfig("msg_n must be n bytes"));
    }
    let pk_seed = &xor_shares.verification_key[..dims.n];
    let tree = MpcTreeCtx {
        dims,
        pk_seed,
        sk_seed_shares: &xor_shares.sk_seed,
    };
    let mut sponge = SessionSponge::new_for_suite(xor_shares.sk_seed.len(), dims.suite)?;
    let (sig_and_auth, root) =
        session_xmss_layer(&tree, layer, idx_tree, idx_leaf, msg_n, &mut sponge)?;
    Ok(SpdzXmssLayerOutput {
        sig_and_auth,
        root,
        triples: sponge.triples_consumed(),
    })
}

/// Two-party OT-preprocessed form of [`mpc_xmss_layer_session_spdz`]
/// (#739, #767): the same per-hash session layer, but driven by
/// [`SessionSponge::new_two_party_ot_for_suite`] — key shares, per-hash
/// triples and the `SK.seed` input authentication all come from the
/// two-party OT stack in bounded batches on demand (no trusted
/// preprocessor).
///
/// Covers all twelve FIPS 205 parameter sets: the six `SLH-DSA-SHAKE-*`
/// sets run `SPDZ-KECCAK-MPC` sessions (600 triples per permutation), the
/// six `SLH-DSA-SHA2-*` sets run `SPDZ-SHA2-MPC` sessions (4,200 triples
/// per SHA-256 compression, so the OT preprocessing cost is ≈ 7× the SHAKE
/// path per hash). Requires exactly two participants; n > 2 stays on the
/// trusted-preprocessor path until multi-party OT preprocessing lands
/// (#738).
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] unless two participants are active, and
/// propagates share-list conversion, authenticated session and OT errors.
pub fn mpc_xmss_layer_session_spdz_ot_two_party(
    shares: &[&PartyShare],
    layer: u32,
    idx_tree: u64,
    idx_leaf: u32,
    msg_n: &[u8],
) -> Result<SpdzXmssLayerOutput> {
    let xor_shares = shamir_to_xor_seed_shares(shares)?;
    if xor_shares.sk_seed.len() != 2 {
        return Err(Error::RosterConfig(
            "two-party OT preprocessing requires exactly two parties",
        ));
    }
    let dims = SlhDims::of(xor_shares.params)?;
    if msg_n.len() != dims.n {
        return Err(Error::RosterConfig("msg_n must be n bytes"));
    }
    let pk_seed = &xor_shares.verification_key[..dims.n];
    let tree = MpcTreeCtx {
        dims,
        pk_seed,
        sk_seed_shares: &xor_shares.sk_seed,
    };
    let mut sponge = SessionSponge::new_two_party_ot_for_suite(dims.suite)?;
    let (sig_and_auth, root) =
        session_xmss_layer(&tree, layer, idx_tree, idx_leaf, msg_n, &mut sponge)?;
    Ok(SpdzXmssLayerOutput {
        sig_and_auth,
        root,
        triples: sponge.triples_consumed(),
    })
}

/// Full computation-grade SLH-DSA-SHAKE-* signing with the top XMSS tree
/// evaluated permutation-by-permutation as `SPDZ-KECCAK-MPC` sessions over
/// the framework round engine (#664).
///
/// The lower hypertree layers and FORS run on the semi-honest in-process
/// simulator; the last (top) XMSS layer whose root is `PK.root` runs on
/// `n`-party SPDZ sessions with a batch MAC check per Keccak permutation
/// and aborts with [`Error::MacCheckFailed`] on active tampering
/// (identifying the corrupt party for `n >= 3`). The signature is
/// byte-identical to deterministic FIPS 205 signing and verifies with the
/// unmodified `slh-dsa` verifier. `SpdzSignOutput::triples` and
/// `permutations()` report the session-evaluated top layer.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] if `ctx.len() > 255`, propagates the
/// signing and session errors, plus [`Error::MacCheckFailed`] on detected
/// active corruption.
pub fn mpc_sign_shake_top_layer_session_spdz(
    shares: &[&PartyShare],
    msg: &[u8],
    ctx: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<SpdzSignOutput> {
    mpc_sign_shake_top_layer_session_spdz_framed(shares, msg, ctx, opt_rand, false)
}

/// Two-party OT-preprocessed form of
/// [`mpc_sign_shake_top_layer_session_spdz`] (#739): the top XMSS tree is
/// evaluated permutation-by-permutation as `SPDZ-KECCAK-MPC` sessions over
/// the framework round engine with every session's preprocessing drawn lazily
/// from the two-party OT stack ([`SessionSponge::new_two_party_ot`], no
/// trusted preprocessor). The lower hypertree layers and FORS stay on the
/// semi-honest in-process simulator, and the signature is byte-identical to
/// deterministic FIPS 205 signing.
///
/// Note the OT preprocessing cost: the top tree is ≈ 4.2k permutations × 600
/// 64-lane triples = ≈ 2.5M triples (~1.6B IKNP OTs), so a full run is
/// offline-heavy (see `SECURITY.md` and `docs/DISTRIBUTED-FEASIBILITY.md`).
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] if `ctx.len() > 255` or the active roster
/// is not exactly two parties, and propagates signing, session and OT errors.
pub fn mpc_sign_shake_top_layer_session_spdz_ot_two_party(
    shares: &[&PartyShare],
    msg: &[u8],
    ctx: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<SpdzSignOutput> {
    mpc_sign_shake_top_layer_session_spdz_framed(shares, msg, ctx, opt_rand, true)
}

fn mpc_sign_shake_top_layer_session_spdz_framed(
    shares: &[&PartyShare],
    msg: &[u8],
    ctx: &[u8],
    opt_rand: Option<&[u8]>,
    ot_two_party: bool,
) -> Result<SpdzSignOutput> {
    let framed = frame_fips205_ctx(ctx, msg)?;
    let (signature, triples) = if ot_two_party {
        crate::mpc_prf::mpc_sign_shake_internal_top_session_spdz_ot_two_party(
            shares, &framed, opt_rand,
        )?
    } else {
        crate::mpc_prf::mpc_sign_shake_internal_top_session_spdz(shares, &framed, opt_rand)?
    };
    Ok(SpdzSignOutput { signature, triples })
}

/// Full computation-grade SLH-DSA-SHA2-* signing with the top XMSS tree
/// evaluated compression-by-compression as `SPDZ-SHA2-MPC` sessions over the
/// framework round engine (#767).
///
/// The lower hypertree layers and FORS run on the semi-honest in-process
/// simulator; the last (top) XMSS layer whose root is `PK.root` runs on
/// `n`-party SPDZ-authenticated SHA-256 compression sessions with a batch
/// MAC check per compression and aborts with [`Error::MacCheckFailed`] on
/// active tampering (identifying the corrupt party for `n >= 3`). The
/// signature is byte-identical to deterministic FIPS 205 signing and
/// verifies with the unmodified `slh-dsa` verifier. `SpdzSignOutput::triples`
/// reports the session-evaluated top layer's authenticated triples
/// (`4,200` per SHA-256 compression).
///
/// Note the cost: a `SLH-DSA-SHA2-128f` top tree is ≈ 4.5k compressions ×
/// 4,200 triples ≈ 18.8M triples (a ≈ 6.5 MB input blob per party per
/// compression), so a full run is offline-heavy (see `SECURITY.md` and
/// `docs/DISTRIBUTED-FEASIBILITY.md`).
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] if `ctx.len() > 255`, propagates the
/// signing and session errors, plus [`Error::MacCheckFailed`] on detected
/// active corruption.
pub fn mpc_sign_sha2_top_layer_session_spdz(
    shares: &[&PartyShare],
    msg: &[u8],
    ctx: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<SpdzSignOutput> {
    let framed = frame_fips205_ctx(ctx, msg)?;
    let (signature, triples) =
        crate::mpc_prf::mpc_sign_sha2_internal_top_session_spdz(shares, &framed, opt_rand)?;
    Ok(SpdzSignOutput { signature, triples })
}

/// Two-party OT-preprocessed form of
/// [`mpc_sign_sha2_top_layer_session_spdz`] (#767): the top XMSS tree is
/// evaluated compression-by-compression as `SPDZ-SHA2-MPC` sessions over
/// the framework round engine with every session's preprocessing drawn
/// lazily from the two-party OT stack
/// ([`SessionSponge::new_two_party_ot_for_suite`], no trusted
/// preprocessor). The lower hypertree layers and FORS stay on the
/// semi-honest in-process simulator, and the signature is byte-identical to
/// deterministic FIPS 205 signing.
///
/// Note the OT preprocessing cost: the top tree is ≈ 4.5k SHA-256
/// compressions × 4,200 64-lane triples = ≈ 18.8M triples (≈ 14.5B IKNP
/// OTs) — ≈ 7× the SHAKE top tree's ≈ 2.5M triples — so a full run is
/// offline-heavy (see `SECURITY.md` and `docs/DISTRIBUTED-FEASIBILITY.md`).
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] if `ctx.len() > 255` or the active roster
/// is not exactly two parties, and propagates signing, session and OT errors.
pub fn mpc_sign_sha2_top_layer_session_spdz_ot_two_party(
    shares: &[&PartyShare],
    msg: &[u8],
    ctx: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<SpdzSignOutput> {
    let framed = frame_fips205_ctx(ctx, msg)?;
    let (signature, triples) =
        crate::mpc_prf::mpc_sign_sha2_internal_top_session_spdz_ot_two_party(
            shares, &framed, opt_rand,
        )?;
    Ok(SpdzSignOutput { signature, triples })
}

/// FIPS 205 §10.2 external-signature framing: `[0x00, ctx.len(), ctx, msg]`.
fn frame_fips205_ctx(ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let ctx_len = u8::try_from(ctx.len())
        .map_err(|_| Error::RosterConfig("FIPS 205 context must be <= 255 bytes"))?;
    let mut framed = Vec::with_capacity(2 + ctx.len() + msg.len());
    framed.push(0x00);
    framed.push(ctx_len);
    framed.extend_from_slice(ctx);
    framed.extend_from_slice(msg);
    Ok(framed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dealer::{dealer_share, parse_share};
    use crate::mpc_prf::pub_f;
    use crate::params::ParameterSet;
    use crate::sig;
    use confium_tc::boolean_mpc::spdz::share_lanes_trusted;

    fn test_shares(
        params: ParameterSet,
        threshold: u32,
        party_count: u32,
    ) -> (Vec<u8>, Vec<PartyShare>, Vec<u8>) {
        let kp = sig::keygen(params).expect("keygen");
        let dealt = dealer_share(
            &kp.seed,
            &kp.verification_key,
            params,
            threshold,
            party_count,
        )
        .expect("deal");
        let parsed: Vec<_> = dealt
            .shares
            .iter()
            .map(|b| parse_share(b).expect("parse"))
            .collect();
        (kp.seed, parsed, kp.verification_key)
    }

    #[test]
    fn session_prf_and_f_chain_match_plaintext_two_and_three_parties() {
        for (threshold, party_count) in [(2u32, 3u32), (3, 3)] {
            let params = ParameterSet::Shake128f;
            let (seed, parsed, _) = test_shares(params, threshold, party_count);
            let n_parties = threshold as usize;
            let subset: Vec<&PartyShare> = parsed.iter().take(n_parties).collect();
            let xor = shamir_to_xor_seed_shares(&subset).expect("xor shares");
            let dims = SlhDims::of(xor.params).expect("dims");
            let n = dims.n;
            let pk_seed = &xor.verification_key[..n];
            let plain_sk_seed = &seed[..n];
            let adrs = adrs_wots_prf(2, 5, 1, 7);
            let hash_adrs = adrs_wots_hash(2, 5, 1, 7, 0);
            let plain_sk = pub_f(HashSuite::Shake, pk_seed, &adrs, plain_sk_seed);

            let mut sponge = SessionSponge::new(n_parties).expect("sponge");
            assert_eq!(sponge.party_count(), n_parties);

            // PRF output opened: this is the public signature element for d = 0.
            let opened_sk = sponge
                .prf_sk(pk_seed, &adrs, &xor.sk_seed, true)
                .expect("session prf_sk open");
            assert_eq!(
                opened_sk.opened.as_deref(),
                Some(plain_sk.as_slice()),
                "opened PRF output matches plaintext (parties={n_parties})"
            );

            // PRF kept secret, then a 4-step F chain opened only at its endpoint.
            let sk = sponge
                .prf_sk(pk_seed, &adrs, &xor.sk_seed, false)
                .expect("session prf_sk");
            assert!(sk.opened.is_none());
            let chain = sponge
                .f_chain(pk_seed, &hash_adrs, 0, 4, sk.shared, true)
                .expect("session f_chain");
            let expected = pub_f_chain(HashSuite::Shake, pk_seed, &hash_adrs, 0, 4, &plain_sk);
            assert_eq!(
                chain.opened.as_deref(),
                Some(expected.as_slice()),
                "F^4 endpoint matches plaintext (parties={n_parties})"
            );

            // 1 (opened PRF) + 1 (hidden PRF) + 4 (F chain) permutations.
            assert_eq!(sponge.permutations(), 6);
            assert_eq!(sponge.triples_consumed(), 6 * KECCAK_TRIPLES);
        }
    }

    #[test]
    fn session_mac_abort_maps_to_identifiable_mac_check_failed() {
        use confium_tc::error;
        use confium_tc::schemes::spdz_keccak::mac_abort_code;

        for cheater in 0..3usize {
            let err = error::SchemeInternalSnafu {
                code: mac_abort_code(Some(cheater)),
            }
            .build();
            match framework_error(err) {
                Error::MacCheckFailed { parties } => assert_eq!(parties, vec![cheater]),
                other => panic!("expected MacCheckFailed, got {other:?}"),
            }
        }
        let unattributed = error::SchemeInternalSnafu {
            code: mac_abort_code(None),
        }
        .build();
        assert!(matches!(
            framework_error(unattributed),
            Error::MacCheckFailed { parties } if parties.is_empty()
        ));
        let other = error::SchemeInternalSnafu { code: 0x1234u32 }.build();
        assert!(matches!(
            framework_error(other),
            Error::Framework { code: 0x1234 }
        ));
        // `SPDZ-SHA2-MPC` MAC-check aborts decode the same way (#767).
        use confium_tc::schemes::spdz_sha2::mac_abort_code as sha2_mac_abort_code;
        for cheater in 0..3usize {
            let err = error::SchemeInternalSnafu {
                code: sha2_mac_abort_code(Some(cheater)),
            }
            .build();
            match framework_error(err) {
                Error::MacCheckFailed { parties } => assert_eq!(parties, vec![cheater]),
                other => panic!("expected MacCheckFailed, got {other:?}"),
            }
        }
        let sha2_unattributed = error::SchemeInternalSnafu {
            code: sha2_mac_abort_code(None),
        }
        .build();
        assert!(matches!(
            framework_error(sha2_unattributed),
            Error::MacCheckFailed { parties } if parties.is_empty()
        ));
    }

    #[test]
    fn corrupted_triple_in_one_session_aborts_and_identifies_cheater() {
        let plain: Vec<u64> = (0..KECCAK_LANES as u64)
            .map(|i| 0x0102_0304_0506_0708u64.wrapping_mul(i + 1))
            .collect();

        // Three parties: the cheater is identified from its sigma line deviation.
        for cheater in 0..3usize {
            let mut sponge = SessionSponge::new(3).expect("sponge");
            let shares = share_lanes_trusted(sponge.alpha, 3, &plain).expect("state shares");
            let states: Vec<[AuthLane; KECCAK_LANES]> = (0..3)
                .map(|p| {
                    let mut st = [AuthLane::default(); KECCAK_LANES];
                    for (idx, lane) in st.iter_mut().enumerate() {
                        *lane = shares[p][idx];
                    }
                    st
                })
                .collect();
            let mut triples = trusted_triples(sponge.alpha, 3, KECCAK_TRIPLES).expect("triples");
            // Corrupt one MAC share in the cheater's triple rows: values stay
            // honest, so only the cheater's sigma contribution is wrong.
            triples[cheater][0].a.macs[0] ^= 1;
            let err = sponge
                .run_permutation_with(&states, 0, &triples)
                .expect_err("tampered triple must abort");
            match err {
                Error::MacCheckFailed { parties } => {
                    assert_eq!(parties, vec![cheater], "cheater {cheater} identified");
                }
                other => panic!("expected MacCheckFailed, got {other:?}"),
            }
        }

        // Two parties: tampering aborts, but cannot be attributed.
        let mut sponge = SessionSponge::new(2).expect("sponge");
        let shares = share_lanes_trusted(sponge.alpha, 2, &plain).expect("state shares");
        let states: Vec<[AuthLane; KECCAK_LANES]> = (0..2)
            .map(|p| {
                let mut st = [AuthLane::default(); KECCAK_LANES];
                for (idx, lane) in st.iter_mut().enumerate() {
                    *lane = shares[p][idx];
                }
                st
            })
            .collect();
        let mut triples = trusted_triples(sponge.alpha, 2, KECCAK_TRIPLES).expect("triples");
        triples[1][0].a.macs[0] ^= 1;
        let err = sponge
            .run_permutation_with(&states, 0, &triples)
            .expect_err("tampered triple must abort");
        assert!(matches!(err, Error::MacCheckFailed { parties } if parties.is_empty()));
    }

    #[test]
    fn session_sponge_rejects_bad_configuration() {
        assert!(matches!(SessionSponge::new(1), Err(Error::RosterConfig(_))));
        assert!(matches!(
            SessionSponge::new_for_suite(1, HashSuite::Sha2L1),
            Err(Error::RosterConfig(_))
        ));
        let mut sponge = SessionSponge::new(2).expect("sponge");
        assert_eq!(sponge.suite(), HashSuite::Shake);
        let dummy = AuthBytes::from_words(16, vec![vec![AuthLane::default(); 2]; 2]);
        // Wrong party count for the owned SK.seed shares.
        assert!(matches!(
            sponge.prf_sk(&[0u8; 16], &[0u8; 32], &[vec![0u8; 16]], false),
            Err(Error::RosterConfig(_))
        ));
        // Wrong chaining-value length for the parameter set's n = 24.
        assert!(matches!(
            sponge.f_chain(&[0u8; 24], &[0u8; 32], 0, 15, dummy, false),
            Err(Error::MalformedShare(_))
        ));
        assert_eq!(sponge.permutations(), 0);
        // A SHA2 sponge reports its own suite and compression counter.
        let sha2_sponge = SessionSponge::new_for_suite(2, HashSuite::Sha2L1).expect("sha2 sponge");
        assert_eq!(sha2_sponge.suite(), HashSuite::Sha2L1);
        assert_eq!(sha2_sponge.permutations(), 0);
        assert_eq!(sha2_sponge.compressions(), 0);
        // Two-party OT sponges are always two-party and report the configured
        // suite and hash counters before any OT preprocessing is generated.
        for suite in [HashSuite::Shake, HashSuite::Sha2L1, HashSuite::Sha2L35] {
            let ot = SessionSponge::new_two_party_ot_for_suite(suite).expect("ot sponge");
            assert_eq!(ot.suite(), suite);
            assert_eq!(ot.party_count(), 2);
            assert_eq!(ot.hash_count(), 0);
            assert_eq!(ot.triples_consumed(), 0);
        }
        let ot_shake = SessionSponge::new_two_party_ot().expect("ot shake sponge");
        assert_eq!(ot_shake.suite(), HashSuite::Shake);
        assert_eq!(ot_shake.permutations(), 0);
        let ot_sha2 =
            SessionSponge::new_two_party_ot_for_suite(HashSuite::Sha2L1).expect("ot sha2 sponge");
        assert_eq!(ot_sha2.compressions(), 0);
        assert_eq!(ot_sha2.permutations(), 0);
    }

    /// SHA2 session sponge (#767): `PRF` opened (one SHA-256 compression) and
    /// a hidden `PRF` followed by a 4-step `F` chain whose endpoint opens
    /// (five compressions) match plaintext FIPS 205 SHA2 hashing for two and
    /// three parties over `SPDZ-SHA2-MPC` sessions.
    #[test]
    fn session_prf_and_f_chain_sha2_match_plaintext_two_and_three_parties() {
        for (threshold, party_count) in [(2u32, 3u32), (3, 3)] {
            let params = ParameterSet::Sha2_128f;
            let suite = params.hash_suite();
            let (seed, parsed, _) = test_shares(params, threshold, party_count);
            let n_parties = threshold as usize;
            let subset: Vec<&PartyShare> = parsed.iter().take(n_parties).collect();
            let xor = shamir_to_xor_seed_shares(&subset).expect("xor shares");
            let dims = SlhDims::of(xor.params).expect("dims");
            let n = dims.n;
            let pk_seed = &xor.verification_key[..n];
            let plain_sk_seed = &seed[..n];
            let adrs = adrs_wots_prf(2, 5, 1, 7);
            let hash_adrs = adrs_wots_hash(2, 5, 1, 7, 0);
            let plain_sk = pub_f(suite, pk_seed, &adrs, plain_sk_seed);

            let mut sponge = SessionSponge::new_for_suite(n_parties, suite).expect("sponge");
            assert_eq!(sponge.suite(), suite);
            assert_eq!(sponge.party_count(), n_parties);

            // PRF output opened: the public signature element for d = 0.
            let opened_sk = sponge
                .prf_sk(pk_seed, &adrs, &xor.sk_seed, true)
                .expect("session sha2 prf_sk open");
            assert_eq!(
                opened_sk.opened.as_deref(),
                Some(plain_sk.as_slice()),
                "opened SHA2 PRF output matches plaintext (parties={n_parties})"
            );

            // PRF kept secret, then a 4-step F chain opened only at its endpoint.
            let sk = sponge
                .prf_sk(pk_seed, &adrs, &xor.sk_seed, false)
                .expect("session sha2 prf_sk");
            assert!(sk.opened.is_none());
            let chain = sponge
                .f_chain(pk_seed, &hash_adrs, 0, 4, sk.shared, true)
                .expect("session sha2 f_chain");
            let expected = pub_f_chain(suite, pk_seed, &hash_adrs, 0, 4, &plain_sk);
            assert_eq!(
                chain.opened.as_deref(),
                Some(expected.as_slice()),
                "SHA2 F^4 endpoint matches plaintext (parties={n_parties})"
            );

            // 1 (opened PRF) + 1 (hidden PRF) + 4 (F chain) compressions.
            assert_eq!(sponge.compressions(), 6);
            assert_eq!(sponge.permutations(), 0);
            assert_eq!(sponge.triples_consumed(), 6 * spdz_sha2::SHA256_TRIPLES);
        }
    }

    /// SHA2 session sponge over all three `n` sizes (#767): `PRF` opened and
    /// one `F` step opened match plaintext FIPS 205 SHA-256 `PRF`/`F` for
    /// `Sha2_128f` (n = 16), `Sha2_192f` (n = 24) and `Sha2_256f` (n = 32).
    #[test]
    fn session_sha2_prf_and_f_step_match_plaintext_all_n_sizes() {
        for params in [
            ParameterSet::Sha2_128f,
            ParameterSet::Sha2_192f,
            ParameterSet::Sha2_256f,
        ] {
            let suite = params.hash_suite();
            let (seed, parsed, _) = test_shares(params, 2, 3);
            let subset = [&parsed[0], &parsed[2]];
            let xor = shamir_to_xor_seed_shares(&subset).expect("xor shares");
            let dims = SlhDims::of(xor.params).expect("dims");
            let n = dims.n;
            let pk_seed = &xor.verification_key[..n];
            let plain_sk_seed = &seed[..n];
            let adrs = adrs_wots_prf(1, 9, 2, 3);
            let hash_adrs = adrs_wots_hash(1, 9, 2, 3, 0);
            let plain_sk = pub_f(suite, pk_seed, &adrs, plain_sk_seed);

            let mut sponge = SessionSponge::new_for_suite(2, suite).expect("sponge");
            let opened_sk = sponge
                .prf_sk(pk_seed, &adrs, &xor.sk_seed, true)
                .expect("session sha2 prf_sk");
            assert_eq!(
                opened_sk.opened.as_deref(),
                Some(plain_sk.as_slice()),
                "{params:?} opened SHA2 PRF output"
            );
            let chain = sponge
                .f_chain(pk_seed, &hash_adrs, 0, 1, opened_sk.shared, true)
                .expect("session sha2 f_chain");
            let expected = pub_f_chain(suite, pk_seed, &hash_adrs, 0, 1, &plain_sk);
            assert_eq!(
                chain.opened.as_deref(),
                Some(expected.as_slice()),
                "{params:?} SHA2 F endpoint"
            );
            assert_eq!(sponge.compressions(), 2, "{params:?}");
        }
    }

    #[test]
    fn mpc_xmss_layer_session_spdz_rejects_bad_inputs() {
        let params = ParameterSet::Shake128f;
        let (_, parsed, _) = test_shares(params, 2, 3);
        let subset = [&parsed[0], &parsed[2]];
        // msg_n must be n bytes.
        assert!(matches!(
            mpc_xmss_layer_session_spdz(&subset, 0, 0, 0, &[0u8; 8]),
            Err(Error::RosterConfig(_))
        ));
        // Below-threshold share list.
        assert!(matches!(
            mpc_xmss_layer_session_spdz(&subset[..1], 0, 0, 0, &[0u8; 16]),
            Err(Error::BelowThreshold { .. })
        ));
        // The OT path is two-party only.
        let three_share = test_shares(params, 3, 3).1;
        let three: Vec<&PartyShare> = three_share.iter().collect();
        assert!(matches!(
            mpc_xmss_layer_session_spdz_ot_two_party(&three, 0, 0, 0, &[0u8; 16]),
            Err(Error::RosterConfig(_))
        ));
        assert!(matches!(
            mpc_xmss_layer_session_spdz_ot_two_party(&subset, 0, 0, 0, &[0u8; 8]),
            Err(Error::RosterConfig(_))
        ));
        // SHA2 sets validate the same way on both paths; the OT path now
        // accepts all twelve FIPS 205 sets (bad msg_n / 3-party rosters are
        // still rejected before any OT preprocessing is generated).
        let sha2_params = ParameterSet::Sha2_128f;
        let (_, sha2_parsed, _) = test_shares(sha2_params, 2, 3);
        let sha2_subset = [&sha2_parsed[0], &sha2_parsed[2]];
        assert!(matches!(
            mpc_xmss_layer_session_spdz(&sha2_subset, 0, 0, 0, &[0u8; 8]),
            Err(Error::RosterConfig(_))
        ));
        assert!(matches!(
            mpc_xmss_layer_session_spdz_ot_two_party(&sha2_subset, 0, 0, 0, &[0u8; 8]),
            Err(Error::RosterConfig(_))
        ));
        let sha2_three_share = test_shares(sha2_params, 3, 3).1;
        let sha2_three: Vec<&PartyShare> = sha2_three_share.iter().collect();
        assert!(matches!(
            mpc_xmss_layer_session_spdz_ot_two_party(&sha2_three, 0, 0, 0, &[0u8; 16]),
            Err(Error::RosterConfig(_))
        ));
    }

    /// Two-party OT-backed session sponge (#739): `PRF` opened (one
    /// permutation) followed by a one-step `F` chain (one permutation), both
    /// with their `SPDZ-KECCAK-MPC` session preprocessing (600 triples per
    /// permutation + owned `SK.seed` lane authentication) generated from the
    /// two-party OT stack in bounded batches instead of the OS-RNG trusted
    /// preprocessor. The opened outputs must match plaintext SHAKE256.
    #[test]
    #[ignore = "heavy: three OT-preprocessed SPDZ-KECCAK-MPC permutation sessions (~1.4M IKNP OTs); run with -- --ignored"]
    fn session_sponge_two_party_ot_prf_and_f_chain_match_plaintext() {
        let started = std::time::Instant::now();
        let params = ParameterSet::Shake128f;
        let (seed, parsed, _) = test_shares(params, 2, 3);
        let subset = [&parsed[0], &parsed[2]];
        let xor = shamir_to_xor_seed_shares(&subset).expect("xor shares");
        let dims = SlhDims::of(xor.params).expect("dims");
        let n = dims.n;
        let pk_seed = &xor.verification_key[..n];
        let plain_sk_seed = &seed[..n];
        let adrs = adrs_wots_prf(2, 5, 1, 7);
        let hash_adrs = adrs_wots_hash(2, 5, 1, 7, 0);
        let plain_sk = pub_f(HashSuite::Shake, pk_seed, &adrs, plain_sk_seed);

        let mut sponge = SessionSponge::new_two_party_ot().expect("ot sponge");
        assert_eq!(sponge.party_count(), 2);
        let opened_sk = sponge
            .prf_sk(pk_seed, &adrs, &xor.sk_seed, true)
            .expect("ot session prf_sk");
        assert_eq!(
            opened_sk.opened.as_deref(),
            Some(plain_sk.as_slice()),
            "opened PRF output matches plaintext"
        );
        let sk = sponge
            .prf_sk(pk_seed, &adrs, &xor.sk_seed, false)
            .expect("ot session prf_sk hidden");
        assert!(sk.opened.is_none());
        let chain = sponge
            .f_chain(pk_seed, &hash_adrs, 0, 1, sk.shared, true)
            .expect("ot session f_chain");
        let expected = pub_f_chain(HashSuite::Shake, pk_seed, &hash_adrs, 0, 1, &plain_sk);
        assert_eq!(
            chain.opened.as_deref(),
            Some(expected.as_slice()),
            "OT-session F chain endpoint matches plaintext"
        );
        // 1 (opened PRF) + 1 (hidden PRF) + 1 (F chain) permutations.
        assert_eq!(sponge.permutations(), 3);
        assert_eq!(sponge.triples_consumed(), 3 * KECCAK_TRIPLES);
        eprintln!(
            "session_sponge_two_party_ot_prf_and_f_chain: 3 OT-preprocessed permutations \
             (1800 consumed triples, 2048 generated) in {:.2} s",
            started.elapsed().as_secs_f64()
        );
    }

    /// Two-party OT-backed SHA2 session sponge (#767): one opened `PRF`
    /// (exactly one SHA-256 compression, 4,200 OT-generated 64-lane triples)
    /// through
    /// [`SessionSponge::new_two_party_ot_for_suite`] matches plaintext
    /// FIPS 205 SHA2 `PRF`.
    #[test]
    #[ignore = "heavy: one OT-preprocessed SPDZ-SHA2-MPC compression session (4,200 OT triples ≈ 3.2M IKNP OTs); run with -- --ignored"]
    fn session_sponge_two_party_ot_sha2_prf_matches_plaintext() {
        let started = std::time::Instant::now();
        let params = ParameterSet::Sha2_128f;
        let suite = params.hash_suite();
        let (seed, parsed, _) = test_shares(params, 2, 3);
        let subset = [&parsed[0], &parsed[2]];
        let xor = shamir_to_xor_seed_shares(&subset).expect("xor shares");
        let dims = SlhDims::of(xor.params).expect("dims");
        let n = dims.n;
        let pk_seed = &xor.verification_key[..n];
        let plain_sk_seed = &seed[..n];
        let adrs = adrs_wots_prf(2, 5, 1, 7);
        let plain_sk = pub_f(suite, pk_seed, &adrs, plain_sk_seed);

        let mut sponge = SessionSponge::new_two_party_ot_for_suite(suite).expect("ot sha2 sponge");
        assert_eq!(sponge.party_count(), 2);
        assert_eq!(sponge.suite(), suite);
        let opened_sk = sponge
            .prf_sk(pk_seed, &adrs, &xor.sk_seed, true)
            .expect("ot sha2 session prf_sk");
        assert_eq!(
            opened_sk.opened.as_deref(),
            Some(plain_sk.as_slice()),
            "opened SHA2 PRF output matches plaintext"
        );
        // One SHA-256 compression, 4,200 consumed triples.
        assert_eq!(sponge.compressions(), 1);
        assert_eq!(sponge.permutations(), 0);
        assert_eq!(sponge.triples_consumed(), spdz_sha2::SHA256_TRIPLES);
        eprintln!(
            "session_sponge_two_party_ot_sha2_prf: 1 OT-preprocessed SHA-256 compression \
             (4200 consumed triples, 4200 generated) in {:.2} s",
            started.elapsed().as_secs_f64()
        );
    }

    /// SHA2 session layer (#767): the top XMSS layer of `SLH-DSA-SHA2-128f`
    /// evaluated compression-by-compression as `SPDZ-SHA2-MPC` sessions
    /// (~4.5k SHA-256 compressions, ~18.8M triples) matches the semi-honest
    /// `mpc_xmss_layer` byte for byte. Run with `cargo test -p
    /// confium-tc-slh-dsa --release -- --ignored
    /// mpc_xmss_layer_session_spdz_sha2`.
    #[test]
    #[ignore = "heavy: SHA2-128f top XMSS layer over ~4.5k SPDZ-SHA2-MPC sessions; run with --release --ignored"]
    fn mpc_xmss_layer_session_spdz_sha2_matches_semi_honest_layer() {
        let params = ParameterSet::Sha2_128f;
        let (_, parsed, _) = test_shares(params, 2, 3);
        let subset = [&parsed[0], &parsed[2]];
        let xor = shamir_to_xor_seed_shares(&subset).expect("xor shares");
        let dims = SlhDims::of(xor.params).expect("dims");
        let pk_seed = &xor.verification_key[..dims.n];
        let msg = [0x42u8; 16];
        let (layer, idx_tree, idx_leaf) = (0u32, 7u64, 3u32);

        // Semi-honest reference layer.
        let tree_ctx = MpcTreeCtx {
            dims,
            pk_seed,
            sk_seed_shares: &xor.sk_seed,
        };
        let mut beaver = crate::mpc_prf::StreamingBeaverSource::new(2).expect("beaver");
        let (semi_sig, semi_root) =
            crate::mpc_prf::mpc_xmss_layer(&tree_ctx, layer, idx_tree, idx_leaf, &msg, &mut beaver)
                .expect("semi-honest layer");

        // SPDZ-SHA2-MPC session layer.
        let out = mpc_xmss_layer_session_spdz(&subset, layer, idx_tree, idx_leaf, &msg)
            .expect("sha2 session layer");
        assert_eq!(out.sig_and_auth, semi_sig, "sig+auth bytes must match");
        assert_eq!(out.root, semi_root, "XMSS root must match");
        assert_eq!(out.triples % spdz_sha2::SHA256_TRIPLES, 0);
        assert!(
            out.triples > 10_000_000,
            "top tree ~4.5k compressions, got {} triples",
            out.triples
        );
    }

    /// Full FIPS 205 signature with the top XMSS tree of `SLH-DSA-SHA2-128f`
    /// evaluated as `SPDZ-SHA2-MPC` sessions over the framework round engine
    /// (#767): byte-identical to deterministic FIPS 205 signing and accepted
    /// by the unmodified `slh-dsa` verifier. Run with `cargo test -p
    /// confium-tc-slh-dsa --release -- --ignored
    /// mpc_sign_sha2_top_layer_session_spdz`.
    #[test]
    #[ignore = "heavy: full SHA2-128f signing + ~4.5k SPDZ-SHA2-MPC sessions for the top tree; run with --release --ignored"]
    fn mpc_sign_sha2_top_layer_session_spdz_verifies_and_matches_single_holder() {
        let params = ParameterSet::Sha2_128f;
        let (seed, parsed, vk) = test_shares(params, 2, 3);
        let subset = [&parsed[0], &parsed[2]];
        let msg = b"SPDZ-SHA2-MPC session top-XMSS-tree FIPS 205 signing";
        let out = mpc_sign_sha2_top_layer_session_spdz(&subset, msg, &[], None)
            .expect("sha2 session sign");
        assert_eq!(out.signature.len(), params.signature_size());
        crate::inprocess::verify(params, &vk, msg, &out.signature)
            .expect("standard FIPS 205 verify");
        let plain = sig::sign(params, &seed, &vk, msg).expect("single-holder sign");
        assert_eq!(
            out.signature, plain,
            "SHA2 session top-layer signature must be bit-identical to deterministic FIPS 205 signing"
        );
        assert!(out.triples > 10_000_000, "got {} triples", out.triples);
    }

    /// Full FIPS 205 signature with the top XMSS tree evaluated as
    /// `SPDZ-KECCAK-MPC` sessions over the framework round engine (~4.2k
    /// sessions): run with `cargo test -p confium-tc-slh-dsa --release
    /// -- --ignored`.
    #[test]
    #[ignore = "heavy: full signing + ~4.2k SPDZ sessions for the top tree; run with --release --ignored"]
    fn mpc_sign_shake_top_layer_session_spdz_verifies_and_matches_single_holder() {
        let params = ParameterSet::Shake128f;
        let (seed, parsed, vk) = test_shares(params, 2, 3);
        let subset = [&parsed[0], &parsed[2]];
        let msg = b"SPDZ session top-XMSS-tree FIPS 205 signing";
        let out = mpc_sign_shake_top_layer_session_spdz(&subset, msg, &[], None).expect("sign");
        assert_eq!(out.signature.len(), params.signature_size());
        crate::inprocess::verify(params, &vk, msg, &out.signature)
            .expect("standard FIPS 205 verify");
        let plain = sig::sign(params, &seed, &vk, msg).expect("single-holder sign");
        assert_eq!(
            out.signature, plain,
            "session top-layer signature must be bit-identical to deterministic FIPS 205 signing"
        );
        assert!(out.permutations() > 4000, "got {}", out.permutations());
    }

    /// Full FIPS 205 signature with the top XMSS tree evaluated as
    /// `SPDZ-KECCAK-MPC` sessions whose preprocessing is drawn from the
    /// streaming two-party OT stack (#739, no trusted preprocessor).
    ///
    /// Offline-heavy: the top tree is ≈ 4.2k permutations × 600 64-lane
    /// triples = ≈ 2.5M triples (≈ 1.6B IKNP OTs); see `SECURITY.md` and
    /// `docs/DISTRIBUTED-FEASIBILITY.md` for measured OT throughput and the
    /// extrapolated cost. The OT wiring itself is covered at bounded scale
    /// by `session_sponge_two_party_ot_prf_and_f_chain_match_plaintext`.
    #[test]
    #[ignore = "heavy: top XMSS tree (≈2.5M triples) via two-party OT sessions; run with --release --ignored"]
    fn mpc_sign_shake_top_layer_session_spdz_ot_two_party_verifies() {
        let params = ParameterSet::Shake128f;
        let (seed, parsed, vk) = test_shares(params, 2, 3);
        let subset = [&parsed[0], &parsed[2]];
        let msg = b"OT SPDZ session top-XMSS-tree FIPS 205 signing";
        let out = mpc_sign_shake_top_layer_session_spdz_ot_two_party(&subset, msg, &[], None)
            .expect("ot session sign");
        assert_eq!(out.signature.len(), params.signature_size());
        crate::inprocess::verify(params, &vk, msg, &out.signature)
            .expect("standard FIPS 205 verify");
        let plain = sig::sign(params, &seed, &vk, msg).expect("single-holder sign");
        assert_eq!(
            out.signature, plain,
            "OT session top-layer signature must be bit-identical to deterministic FIPS 205 signing"
        );
        assert!(out.permutations() > 4000, "got {}", out.permutations());
    }

    /// Full FIPS 205 SHA2-128f signature with the top XMSS tree evaluated as
    /// `SPDZ-SHA2-MPC` sessions whose preprocessing is drawn from the
    /// streaming two-party OT stack (#767, no trusted preprocessor).
    ///
    /// Offline-heavy: the top tree is ≈ 4.5k SHA-256 compressions × 4,200
    /// 64-lane triples = ≈ 18.8M triples (≈ 14.5B IKNP OTs) — ≈ 7× the SHAKE
    /// top tree. The OT wiring for the SHA2 session sponge itself is covered
    /// at bounded scale by
    /// `session_sponge_two_party_ot_sha2_prf_matches_plaintext`; see
    /// `SECURITY.md` and `docs/DISTRIBUTED-FEASIBILITY.md`.
    #[test]
    #[ignore = "heavy: SHA2-128f top XMSS tree (≈18.8M triples, ≈14.5B IKNP OTs) via two-party OT sessions; run with --release --ignored"]
    fn mpc_sign_sha2_top_layer_session_spdz_ot_two_party_verifies() {
        let params = ParameterSet::Sha2_128f;
        let (seed, parsed, vk) = test_shares(params, 2, 3);
        let subset = [&parsed[0], &parsed[2]];
        let msg = b"OT SPDZ session top-XMSS-tree FIPS 205 SHA2 signing";
        let out = mpc_sign_sha2_top_layer_session_spdz_ot_two_party(&subset, msg, &[], None)
            .expect("ot session sha2 sign");
        assert_eq!(out.signature.len(), params.signature_size());
        crate::inprocess::verify(params, &vk, msg, &out.signature)
            .expect("standard FIPS 205 verify");
        let plain = sig::sign(params, &seed, &vk, msg).expect("single-holder sign");
        assert_eq!(
            out.signature, plain,
            "OT session SHA2 top-layer signature must be bit-identical to deterministic FIPS 205 signing"
        );
        assert!(out.triples > 10_000_000, "got {} triples", out.triples);
    }
}
