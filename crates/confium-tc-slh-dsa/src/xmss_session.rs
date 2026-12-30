//! Networked top-XMSS-tree signing over the framework session layer (#664).
//!
//! This module evaluates the top SLH-DSA hypertree layer (the last XMSS
//! layer, whose root is `PK.root`) as a sequence of `SPDZ-KECCAK-MPC`
//! sessions driven through the framework's [`Session`]
//! round engine (`round_step`). Every `Keccak-f[1600]` permutation of the
//! layer — each `PRF(PK.seed, [SK.seed], ADRS)` and each `F` chain step —
//! runs as one complete 26/27-round SPDZ session:
//!
//! - The session's input blob carries the authenticated 25-lane state
//!   share, the 600 authenticated Beaver triples for the permutation and
//!   the party's `alpha` share ([`encode_party_blob`]).
//! - After 24 opening rounds the scheme runs the batch MAC-check sigma
//!   round and the verification round; a tampered transcript aborts with
//!   [`Error::MacCheckFailed`] and, for `n >= 3`, the identified corrupt
//!   party indices (decoded from the framework's `SchemeInternalError`
//!   sub-code).
//! - Public WOTS+ signature elements and chain endpoints are opened via
//!   the scheme's MAC-checked output-lane opening
//!   (`SessionParams.message = Some(vec![out_words])`), adding the 27th
//!   round ([`OPEN_SESSION_ROUNDS`]); intermediate chain values stay
//!   authenticated and never open.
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
//! `SPDZ-KECCAK-MPC` Noise e2e test) and preprocessing (MAC key, triples,
//! input sharing of `SK.seed`) comes from the trusted preprocessor. The
//! lower hypertree layers and FORS of the full signing entry point remain
//! on the semi-honest in-process simulator; the signature is byte-identical
//! to deterministic FIPS 205 signing and verifies with the unmodified
//! `slh-dsa` verifier.
//!
//! See `docs/DISTRIBUTED-FEASIBILITY.md` and `SECURITY.md`.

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
use confium_tc::session::{Session, SessionParams};
use confium_tc::share::Share;
use zeroize::Zeroize;

use crate::dealer::PartyShare;
use crate::error::{Error, Result};
use crate::mpc_prf::{
    MpcTreeCtx, ShakeDims, adrs_hash_tree, adrs_wots_hash, adrs_wots_pk, adrs_wots_prf,
    pub_f_chain, shake256_pub, shamir_to_xor_seed_shares, wots_digits,
};
use crate::mpc_spdz_prf::{AuthBytes, SpdzSignOutput, SpdzXmssLayerOutput};

/// SHAKE256 rate in bytes (capacity 32 bytes).
const SHAKE256_RATE: usize = 136;

/// SHAKE256 rate in 64-bit state lanes.
const RATE_WORDS: usize = SHAKE256_RATE / 8;

/// Map a framework error raised by a `SPDZ-KECCAK-MPC` session to this
/// crate's error type: MAC-check aborts decode to
/// [`Error::MacCheckFailed`] with the identified corrupt parties (empty
/// when unattributable, e.g. `n = 2`); any other error keeps its numeric
/// code in [`Error::Framework`] (the raw scheme sub-code for
/// `SchemeInternalError`).
fn framework_error(err: confium_tc::Error) -> Error {
    match mac_check_failed_parties(&err) {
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
            "SPDZ-KECCAK-MPC session did not complete within its round budget",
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

/// Networked SPDZ SHAKE256 sponge over the `SPDZ-KECCAK-MPC` session
/// scheme: chains single-block `SHAKE256(public_prefix ‖ secret_middle)`
/// evaluations, one framework session per `Keccak-f[1600]` permutation,
/// under a single global MAC key `alpha`.
///
/// The sponge models the trusted dealer holding `alpha` and its degree-1
/// shares; every permutation preprocesses fresh authenticated triples under
/// the same `alpha` ([`trusted_triples`]), feeds the authenticated state
/// shares through an `n`-party [`Session`] round loop, and returns the
/// output state shares (and MAC-checked opened lanes when requested).
pub struct SessionSponge {
    party_count: usize,
    alpha: u64,
    alpha_shares: Vec<u64>,
    permutations: usize,
}

impl SessionSponge {
    /// Create a sponge for `party_count >= 2` parties with a fresh degree-1
    /// `alpha` sharing from the trusted preprocessor.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RosterConfig`] for fewer than two parties, or
    /// [`Error::Randomness`] if the OS RNG fails.
    pub fn new(party_count: usize) -> Result<Self> {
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
            permutations: 0,
        })
    }

    /// Number of parties.
    #[must_use]
    pub const fn party_count(&self) -> usize {
        self.party_count
    }

    /// Number of `Keccak-f[1600]` permutations evaluated so far.
    #[must_use]
    pub const fn permutations(&self) -> usize {
        self.permutations
    }

    /// Authenticated 64-lane triples consumed so far (`600` per permutation).
    #[must_use]
    pub const fn triples_consumed(&self) -> usize {
        self.permutations * KECCAK_TRIPLES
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
    /// sessions with fresh triples under `alpha`; returns each party's
    /// decoded output state share and opened output lanes.
    fn run_permutation(
        &mut self,
        states: &[[AuthLane; KECCAK_LANES]],
        open_lanes: usize,
    ) -> Result<Vec<([AuthLane; KECCAK_LANES], Vec<u64>)>> {
        let triples = trusted_triples(self.alpha, self.party_count, KECCAK_TRIPLES)?;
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
        self.permutations += 1;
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
                        let owned = share_owned_lane_trusted(self.alpha, n, owner, word)?;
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

    /// Evaluate FIPS 205 `PRF(PK.seed, [SK.seed], ADRS)` over the session
    /// layer: `SHAKE256(PK.seed ‖ ADRS ‖ [SK.seed], n)` with every party's
    /// XOR share of `SK.seed` entering as owner-authenticated lanes. When
    /// `open` is true the `n`-byte output is opened (MAC-checked) —
    /// used only when `PRF` output is itself a public WOTS+ signature
    /// element (`d = 0`).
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
        let mut prefix = Vec::with_capacity(pk_seed.len() + 32);
        prefix.extend_from_slice(pk_seed);
        prefix.extend_from_slice(adrs);
        self.shake256_block(&prefix, Middle::Owned(sk_seed_shares), pk_seed.len(), open)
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
            prefix[pk_seed.len()..].copy_from_slice(&adrs);
            let is_last = j + 1 == start + steps;
            let SpongeOutput {
                shared,
                opened: step_opened,
            } = self.shake256_block(
                &prefix,
                Middle::Shared(&val),
                pk_seed.len(),
                open_endpoint && is_last,
            )?;
            val = shared;
            if is_last {
                opened = step_opened;
            }
        }
        Ok(SpongeOutput {
            shared: val,
            opened,
        })
    }
}

/// Evaluate one XMSS layer (`2^{h'}` WOTS+ leaves) with every
/// `Keccak-f[1600]` permutation executed as a `SPDZ-KECCAK-MPC` session
/// driven through the framework round engine.
///
/// Mirrors [`crate::mpc_spdz_prf::spdz_xmss_layer_with_ctx`]: the selected
/// leaf's `WOTS+` signature elements are opened after their MAC checks,
/// sibling `WOTS+` chains are opened only at their public endpoints, and
/// the tree hashing above the opened public keys runs in the clear.
///
/// # Errors
///
/// Propagates the authenticated session errors and
/// [`Error::MacCheckFailed`] on detected active corruption.
pub(crate) fn session_xmss_layer(
    tree: &MpcTreeCtx<'_>,
    layer: u32,
    idx_tree: u64,
    idx_leaf: u32,
    msg_n: &[u8],
    sponge: &mut SessionSponge,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let dims = tree.dims;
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
                let pk_elem = pub_f_chain(pk_seed, &hash_adrs, d, 15 - d, &sig_elem);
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
        level.push(shake256_pub(&[pk_seed, &pk_adrs, &pk_inputs], dims.n));
    }

    let mut sig_out = wots_sig;
    let mut cur = idx_leaf as usize;
    for height in 0..dims.h_prime {
        sig_out.extend_from_slice(&level[cur ^ 1]);
        let mut next = Vec::with_capacity(level.len() / 2);
        let h_u32 = (height + 1) as u32;
        for (pair_idx, pair) in level.as_chunks::<2>().0.iter().enumerate() {
            let adrs = adrs_hash_tree(layer, idx_tree, h_u32, pair_idx as u32);
            next.push(shake256_pub(&[pk_seed, &adrs, &pair[0], &pair[1]], dims.n));
        }
        level = next;
        cur >>= 1;
    }
    Ok((sig_out, level.pop().expect("XMSS root")))
}

/// Evaluate one XMSS layer (`2^{h'}` WOTS+ leaves) of a SHAKE SLH-DSA
/// parameter set with every `Keccak-f[1600]` permutation executed as an
/// `n`-party `SPDZ-KECCAK-MPC` session over the framework round engine
/// (#664).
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
    let dims = ShakeDims::of(xor_shares.params)?;
    if msg_n.len() != dims.n {
        return Err(Error::RosterConfig("msg_n must be n bytes"));
    }
    let pk_seed = &xor_shares.verification_key[..dims.n];
    let tree = MpcTreeCtx {
        dims,
        pk_seed,
        sk_seed_shares: &xor_shares.sk_seed,
    };
    let mut sponge = SessionSponge::new(xor_shares.sk_seed.len())?;
    let before = sponge.permutations();
    let (sig_and_auth, root) =
        session_xmss_layer(&tree, layer, idx_tree, idx_leaf, msg_n, &mut sponge)?;
    let permutations = sponge.permutations() - before;
    Ok(SpdzXmssLayerOutput {
        sig_and_auth,
        root,
        triples: permutations * KECCAK_TRIPLES,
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
    let ctx_len = u8::try_from(ctx.len())
        .map_err(|_| Error::RosterConfig("FIPS 205 context must be <= 255 bytes"))?;
    let mut framed = Vec::with_capacity(2 + ctx.len() + msg.len());
    framed.push(0x00);
    framed.push(ctx_len);
    framed.extend_from_slice(ctx);
    framed.extend_from_slice(msg);
    let (signature, triples) =
        crate::mpc_prf::mpc_sign_shake_internal_top_session_spdz(shares, &framed, opt_rand)?;
    Ok(SpdzSignOutput { signature, triples })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dealer::{dealer_share, parse_share};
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
            let dims = ShakeDims::of(xor.params).expect("dims");
            let n = dims.n;
            let pk_seed = &xor.verification_key[..n];
            let plain_sk_seed = &seed[..n];
            let adrs = adrs_wots_prf(2, 5, 1, 7);
            let hash_adrs = adrs_wots_hash(2, 5, 1, 7, 0);
            let plain_sk = shake256_pub(&[pk_seed, &adrs, plain_sk_seed], n);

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
            let expected = pub_f_chain(pk_seed, &hash_adrs, 0, 4, &plain_sk);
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
        let mut sponge = SessionSponge::new(2).expect("sponge");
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
}
