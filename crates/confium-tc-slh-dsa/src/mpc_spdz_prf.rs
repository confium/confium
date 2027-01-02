//! Actively-secure SPDZ/TinyOT Boolean-MPC layer for SLH-DSA (#664, #740).
//!
//! The semi-honest [`crate::mpc_prf`] prototype evaluates FIPS 205 hash
//! primitives in Boolean MPC over XOR-additive shares. This module is the
//! **first distributed layer** from
//! `docs/DISTRIBUTED-FEASIBILITY.md`: one XMSS tree (the top hypertree layer
//! whose root is `PK.root`) evaluated on the shared SPDZ `GF(2^64)`
//! authenticated-lane layer (`confium_tc::boolean_mpc::spdz`), using the
//! shared authenticated `Keccak-f[1600]` permutation
//! (`confium_tc::boolean_mpc::spdz_keccak`) for the six `SLH-DSA-SHAKE-*`
//! parameter sets and the shared authenticated SHA-256 / SHA-512 circuits
//! (`confium_tc::boolean_mpc::sha2`) for the six `SLH-DSA-SHA2-*` sets.
//!
//! - **Authenticated sponge / hash.** Secret bytes are shared as
//!   authenticated lanes (`AuthLane`); public bytes enter as public lane
//!   shares; every `Keccak-f[1600]` permutation and every SHA-256 / SHA-512
//!   compression ends with a Fiat-Shamir batch MAC check and aborts with
//!   [`Error::MacCheckFailed`] on active tampering (`2^-64` soundness).
//! - **Chaining without opening.** `PRF(PK.seed, [SK.seed], ADRS)` produces
//!   authenticated shares of the WOTS+ secret; the `F` chain iterates
//!   directly on those authenticated shares and only the public chain
//!   endpoint (WOTS+ signature element / sibling public-key element) is
//!   opened, after its MAC check.
//! - **Public tree work.** The tree hashing above the opened WOTS+ public-key
//!   elements (`TREE` nodes) is a deterministic function of public data and
//!   runs in the clear, exactly as in the semi-honest prototype.
//!
//! Trust boundary: still an in-process simulator. By default preprocessing
//! (MAC key, authenticated triples) comes from the OS RNG (trusted
//! preprocessor); the `SK.seed` input sharing is taken as given from the
//! `GF(2^8)` Lagrange conversion over the Dealer shares; there is no network
//! round engine yet. The two-party OT paths (#739, #767:
//! [`spdz_xmss_layer_ot_two_party`], [`spdz_sign_shake_ot_two_party`],
//! [`spdz_sign_sha2_ot_two_party`], [`spdz_pk_root_ot_two_party`], built on
//! `SpdzContext::from_two_party_ot`) replace the trusted preprocessor for a
//! two-party roster with streaming OT-generated triples, alpha shares and
//! OT-authenticated owned inputs — for all twelve FIPS 205 parameter sets
//! (SHAKE and SHA2); multi-party OT preprocessing is #738. See
//! `SECURITY.md` and `docs/DISTRIBUTED-FEASIBILITY.md`.

use confium_tc::boolean_mpc::BooleanMpcError;
use confium_tc::boolean_mpc::sha2::{
    SHA256_IV, SHA512_IV, Sha2Segment, Sha2Workspace, sha256_hash, sha256_midstate, sha512_hash,
};
use confium_tc::boolean_mpc::spdz::{AuthLane, SpdzContext};
use confium_tc::boolean_mpc::spdz_keccak;
use zeroize::Zeroize;

use crate::dealer::PartyShare;
use crate::error::{Error, Result};
use crate::mpc_prf::{
    FamilyFilter, MpcTreeCtx, SlhDims, adrs_compressed, adrs_fors_prf, adrs_fors_roots,
    adrs_fors_tree, adrs_hash_tree, adrs_wots_hash, adrs_wots_pk, adrs_wots_prf, base_2b,
    check_family, frame_fips205, h_msg_indices, hmac_pad_shares, pub_f, pub_f_chain, pub_h,
    pub_h_msg, sha256_pk_seed_block, shamir_to_xor_seed_shares, wots_digits,
};
use crate::params::HashSuite;

/// SHAKE256 rate in bytes (capacity 32 bytes).
const SHAKE256_RATE: usize = 136;

/// Number of authenticated lane triples one `Keccak-f[1600]` permutation costs.
const TRIPLES_PER_PERMUTATION: usize = 600;

impl From<BooleanMpcError> for Error {
    fn from(e: BooleanMpcError) -> Self {
        match e {
            BooleanMpcError::PartyCountZero => Error::RosterConfig("party count must be positive"),
            BooleanMpcError::PartyCountMismatch { .. } => {
                Error::RosterConfig("party count mismatch")
            }
            BooleanMpcError::TooFewParties { .. } => {
                Error::RosterConfig("at least two parties are required")
            }
            BooleanMpcError::Randomness(msg) => Error::Randomness(msg),
            BooleanMpcError::MacCheckFailed { parties }
            | BooleanMpcError::ZqMacCheckFailed { parties } => Error::MacCheckFailed { parties },
            BooleanMpcError::Ot(_) => Error::MalformedShare("OT preprocessing failed"),
        }
    }
}

/// Authenticated shared byte string: `words[k][party]` is party `party`'s
/// [`AuthLane`] share of the `k`-th little-endian 64-bit word of a secret
/// `len`-byte value.
#[derive(Clone)]
pub struct AuthBytes {
    len: usize,
    words: Vec<Vec<AuthLane>>,
}

impl std::fmt::Debug for AuthBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthBytes")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl Drop for AuthBytes {
    fn drop(&mut self) {
        for ws in &mut self.words {
            for lane in ws.iter_mut() {
                lane.zeroize();
            }
        }
    }
}

impl AuthBytes {
    /// Length of the shared byte string.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when the byte string is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Build authenticated bytes from per-word per-party lane shares
    /// (`words[k][party]`), as returned by the networked session layer.
    pub(crate) fn from_words(len: usize, words: Vec<Vec<AuthLane>>) -> Self {
        Self { len, words }
    }

    /// Per-word per-party lane shares (`words[k][party]`).
    pub(crate) fn word_shares(&self) -> &[Vec<AuthLane>] {
        &self.words
    }
}

/// Secret middle segment absorbed between public SHAKE256 segments.
enum Middle<'a> {
    /// Per-party XOR-additive secret share bytes (each party owns its share;
    /// e.g. the `SK.seed` shares from the Lagrange conversion).
    Owned(&'a [Vec<u8>]),
    /// Already-authenticated shared bytes (a chaining value produced by a
    /// previous authenticated permutation).
    Shared(&'a AuthBytes),
}

impl Middle<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Owned(shares) => shares.first().map_or(0, Vec::len),
            Self::Shared(bytes) => bytes.len,
        }
    }
}

/// Evaluate `SHAKE256(public_prefix ‖ secret_middle ‖ public_suffix, out_len)`
/// on SPDZ-authenticated lanes and MAC-check every permutation.
///
/// The secret middle sits in the first absorb block (`prefix + middle ≤ 136`
/// bytes, 8-byte-aligned segments); the public suffix may span any number of
/// blocks. `out_len` is a multiple of 8 and at most the rate (one squeeze
/// block).
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] for unsupported segment layouts,
/// [`Error::MalformedShare`] on party-count/length mismatches, or propagates
/// [`SpdzContext`] gate errors and [`Error::MacCheckFailed`].
fn spdz_shake256(
    public_prefix: &[u8],
    middle: Middle<'_>,
    public_suffix: &[u8],
    out_len: usize,
    ctx: &mut SpdzContext,
) -> Result<AuthBytes> {
    let n = ctx.party_count();
    let middle_len = middle.len();
    if !public_prefix.len().is_multiple_of(8)
        || !middle_len.is_multiple_of(8)
        || !out_len.is_multiple_of(8)
    {
        return Err(Error::RosterConfig(
            "SPDZ SHAKE256 segments must be 8-byte aligned",
        ));
    }
    if out_len > SHAKE256_RATE {
        return Err(Error::RosterConfig("SPDZ SHAKE256 output exceeds the rate"));
    }
    let head = public_prefix.len() + middle_len;
    if head > SHAKE256_RATE {
        return Err(Error::RosterConfig(
            "SPDZ SHAKE256 prefix+secret must fit the first absorb block",
        ));
    }
    let data_len = head + public_suffix.len();
    // Pad10*1: the 0x1f domain-separator byte lands at `data_len`, so a
    // message that exactly fills whole blocks needs a trailing pad block.
    let nblocks = data_len / SHAKE256_RATE + 1;
    let total_len = nblocks * SHAKE256_RATE;

    let mut states = vec![[AuthLane::default(); 25]; n];
    for block in 0..nblocks {
        let block_start = block * SHAKE256_RATE;
        let mut pub_words = [0u64; SHAKE256_RATE / 8];
        for (j, word) in pub_words.iter_mut().enumerate() {
            let pos = block_start + j * 8;
            let mut bytes = [0u8; 8];
            for (k, b) in bytes.iter_mut().enumerate() {
                let abs = pos + k;
                if abs < public_prefix.len() {
                    *b = public_prefix[abs];
                } else if abs >= head && abs < data_len {
                    *b = public_suffix[abs - head];
                }
            }
            let mut w = u64::from_le_bytes(bytes);
            if data_len >= pos && data_len < pos + 8 {
                w ^= 0x1fu64 << ((data_len - pos) * 8);
            }
            let last = total_len - 1;
            if last >= pos && last < pos + 8 {
                w ^= 0x80u64 << ((last - pos) * 8);
            }
            *word = w;
        }
        for (q, st) in states.iter_mut().enumerate() {
            for (j, &word) in pub_words.iter().enumerate() {
                if word != 0 {
                    let pub_share = ctx.public_lane(q, word);
                    st[j] = st[j].xor(&pub_share);
                }
            }
        }
        if block == 0 {
            let base_word = public_prefix.len() / 8;
            match &middle {
                Middle::Owned(shares) => {
                    if shares.len() != n {
                        return Err(Error::RosterConfig("party count mismatch"));
                    }
                    if shares.iter().any(|s| s.len() != middle_len) {
                        return Err(Error::MalformedShare("secret share length mismatch"));
                    }
                    for (p, share) in shares.iter().enumerate() {
                        for (k, chunk) in share.as_chunks::<8>().0.iter().enumerate() {
                            let word = u64::from_le_bytes(*chunk);
                            let owned = ctx.authenticate_owned_lane(p, word)?;
                            let idx = base_word + k;
                            for (q, st) in states.iter_mut().enumerate() {
                                st[idx] = st[idx].xor(&owned[q]);
                            }
                        }
                    }
                }
                Middle::Shared(bytes) => {
                    if bytes.words.len() * 8 != middle_len {
                        return Err(Error::MalformedShare("secret share length mismatch"));
                    }
                    for (k, ws) in bytes.words.iter().enumerate() {
                        for (q, wq) in ws.iter().enumerate() {
                            states[q][base_word + k] = states[q][base_word + k].xor(wq);
                        }
                    }
                }
            }
        }
        spdz_keccak::keccak_f1600(&mut states, ctx)?;
        // Batch MAC check per permutation: any tampered opened Beaver value in
        // this permutation aborts here.
        ctx.verify_mac_batch()?;
    }

    let out_words: Vec<Vec<AuthLane>> = (0..out_len / 8)
        .map(|k| (0..n).map(|q| states[q][k]).collect())
        .collect();
    for st in &mut states {
        for lane in st.iter_mut() {
            lane.zeroize();
        }
    }
    Ok(AuthBytes {
        len: out_len,
        words: out_words,
    })
}

// ---------------------------------------------------------------------------
// SPDZ-authenticated SHA-2 hashing (FIPS 205 SLH-DSA-SHA2-*, #740)
// ---------------------------------------------------------------------------

/// Secret segment for the SPDZ SHA-2 segment hasher.
enum SpdzSeg<'a> {
    /// Public message bytes.
    Public(&'a [u8]),
    /// Per-party XOR byte shares owned by the parties (e.g. the Lagrange
    /// conversion of the Dealer shares of `SK.seed` / `SK.prf`).
    Owned(&'a [Vec<u8>]),
    /// Already-authenticated shared bytes (a chaining value or digest
    /// produced by a previous authenticated SHA-2 hash).
    Shared(&'a AuthBytes),
}

impl SpdzSeg<'_> {
    fn len(&self) -> usize {
        match self {
            SpdzSeg::Public(bytes) => bytes.len(),
            SpdzSeg::Owned(shares) => shares.first().map_or(0, Vec::len),
            SpdzSeg::Shared(bytes) => bytes.len(),
        }
    }
}

/// Build SPDZ byte-lane shares (`[party][byte]`, byte value in the low 8
/// bits of each lane) for a sequence of SHA-2 message segments.
fn spdz_segment_lanes(ctx: &SpdzContext, segs: &[SpdzSeg<'_>]) -> Result<Vec<Vec<AuthLane>>> {
    let n = ctx.party_count();
    let total: usize = segs.iter().map(SpdzSeg::len).sum();
    let mut lanes: Vec<Vec<AuthLane>> = vec![vec![AuthLane::default(); total]; n];
    let mut off = 0usize;
    for seg in segs {
        match seg {
            SpdzSeg::Public(bytes) => {
                for (i, &b) in bytes.iter().enumerate() {
                    for (p, row) in lanes.iter_mut().enumerate() {
                        row[off + i] = ctx.public_lane(p, u64::from(b));
                    }
                }
                off += bytes.len();
            }
            SpdzSeg::Owned(shares) => {
                if shares.len() != n {
                    return Err(Error::RosterConfig("party count mismatch"));
                }
                let len = shares.first().map_or(0, Vec::len);
                if shares.iter().any(|s| s.len() != len) {
                    return Err(Error::MalformedShare("secret share length mismatch"));
                }
                for (owner, share) in shares.iter().enumerate() {
                    for (i, &b) in share.iter().enumerate() {
                        if b == 0 {
                            continue;
                        }
                        let owned = ctx.authenticate_owned_lane(owner, u64::from(b))?;
                        for (p, row) in lanes.iter_mut().enumerate() {
                            row[off + i] = row[off + i].xor(&owned[p]);
                        }
                    }
                }
                off += len;
            }
            SpdzSeg::Shared(bytes) => {
                let words = bytes.word_shares();
                if words.len() * 8 != bytes.len() {
                    return Err(Error::MalformedShare(
                        "SPDZ SHA-2 shared segment must be 8-byte aligned",
                    ));
                }
                for (k, ws) in words.iter().enumerate() {
                    if ws.len() != n {
                        return Err(Error::RosterConfig("party count mismatch"));
                    }
                    for (p, lane) in ws.iter().enumerate() {
                        for (i, slot) in lanes[p][off + k * 8..off + k * 8 + 8]
                            .iter_mut()
                            .enumerate()
                        {
                            *slot = lane.shift_right((8 * i) as u32).and_public(0xFF);
                        }
                    }
                }
                off += bytes.len();
            }
        }
    }
    Ok(lanes)
}

/// Pack per-party digest byte-lane shares (`[party][byte]`) into an
/// [`AuthBytes`] value (little-endian 64-bit words; `out_len` must be a
/// multiple of 8).
pub(crate) fn spdz_auth_bytes_from_lanes(
    out: &[Vec<AuthLane>],
    out_len: usize,
) -> Result<AuthBytes> {
    if !out_len.is_multiple_of(8) {
        return Err(Error::MalformedShare(
            "SPDZ SHA-2 output length must be 8-byte aligned",
        ));
    }
    let n = out.len();
    let words: Vec<Vec<AuthLane>> = (0..out_len / 8)
        .map(|k| {
            (0..n)
                .map(|p| {
                    let mut w = AuthLane::default();
                    for (j, lane) in out[p][k * 8..k * 8 + 8].iter().enumerate() {
                        w = w.xor(&lane.shift_left((8 * j) as u32));
                    }
                    w
                })
                .collect()
        })
        .collect();
    Ok(AuthBytes::from_words(out_len, words))
}

/// Evaluate `SHA-256(prefix_block ‖ segments)` on SPDZ-authenticated lanes
/// and MAC-check every compression.
///
/// # Errors
///
/// Propagates segment errors, backend gate errors and
/// [`Error::MacCheckFailed`] on detected active corruption.
fn spdz_sha256_segments(
    ctx: &mut SpdzContext,
    ws: &mut Sha2Workspace<AuthLane>,
    initial_state: [u32; 8],
    prefix_len: usize,
    segs: &[SpdzSeg<'_>],
    out_len: usize,
) -> Result<AuthBytes> {
    let lanes = spdz_segment_lanes(ctx, segs)?;
    let tc_segs = [Sha2Segment::Shared(&lanes)];
    let out = sha256_hash(ws, ctx, initial_state, prefix_len, &tc_segs, out_len)?;
    ctx.verify_mac_batch()?;
    spdz_auth_bytes_from_lanes(&out, out_len)
}

/// Evaluate `SHA-512(prefix_block ‖ segments)` on SPDZ-authenticated lanes
/// and MAC-check every compression.
///
/// # Errors
///
/// Propagates segment errors, backend gate errors and
/// [`Error::MacCheckFailed`] on detected active corruption.
fn spdz_sha512_segments(
    ctx: &mut SpdzContext,
    ws: &mut Sha2Workspace<AuthLane>,
    initial_state: [u64; 8],
    prefix_len: usize,
    segs: &[SpdzSeg<'_>],
    out_len: usize,
) -> Result<AuthBytes> {
    let lanes = spdz_segment_lanes(ctx, segs)?;
    let tc_segs = [Sha2Segment::Shared(&lanes)];
    let out = sha512_hash(ws, ctx, initial_state, prefix_len, &tc_segs, out_len)?;
    ctx.verify_mac_batch()?;
    spdz_auth_bytes_from_lanes(&out, out_len)
}

/// FIPS 205 SHA2 `PRF` / `F` on SPDZ-authenticated lanes:
/// `Trunc_n(SHA-256(PK.seed ‖ 0^(64−n) ‖ ADRS^c ‖ secret))` over the
/// FIPS 205 `PK.seed` prefix midstate.
///
/// # Errors
///
/// Propagates segment, gate and MAC-check errors.
fn spdz_sha2_prefixed(
    pk_seed: &[u8],
    adrs: &[u8; 32],
    secret: SpdzSeg<'_>,
    ctx: &mut SpdzContext,
    ws: &mut Sha2Workspace<AuthLane>,
) -> Result<AuthBytes> {
    let mid = sha256_midstate(&sha256_pk_seed_block(pk_seed));
    let adrs_c = adrs_compressed(adrs);
    spdz_sha256_segments(
        ctx,
        ws,
        mid,
        64,
        &[SpdzSeg::Public(&adrs_c), secret],
        pk_seed.len(),
    )
}

/// FIPS 205 SHA2 `PRF_msg`: HMAC-SHA-256 (`Sha2L1`) or HMAC-SHA-512
/// (`Sha2L35`) over public `data_parts` keyed by XOR-shared `SK.prf`, on
/// SPDZ-authenticated lanes, truncated to `key.len()` bytes.
///
/// # Errors
///
/// Propagates segment, gate and MAC-check errors.
fn spdz_sha2_hmac(
    suite: HashSuite,
    key_shares: &[Vec<u8>],
    data_parts: &[&[u8]],
    ctx: &mut SpdzContext,
    ws: &mut Sha2Workspace<AuthLane>,
) -> Result<AuthBytes> {
    let key_len = key_shares.first().map_or(0, Vec::len);
    if key_shares.iter().any(|k| k.len() != key_len) {
        return Err(Error::MalformedShare("HMAC key share length mismatch"));
    }
    let (block_size, use_512) = match suite {
        HashSuite::Sha2L1 => (64usize, false),
        HashSuite::Sha2L35 => (128usize, true),
        HashSuite::Shake => {
            return Err(Error::RosterConfig("HMAC requires a SHA-2 hash suite"));
        }
    };
    if key_len > block_size {
        return Err(Error::RosterConfig("HMAC key exceeds the hash block size"));
    }
    let ipad = hmac_pad_shares(key_shares, 0x36, block_size);
    let opad = hmac_pad_shares(key_shares, 0x5c, block_size);
    let mut inner_segs: Vec<SpdzSeg<'_>> = Vec::with_capacity(1 + data_parts.len());
    inner_segs.push(SpdzSeg::Owned(&ipad));
    for p in data_parts {
        inner_segs.push(SpdzSeg::Public(p));
    }
    let inner = if use_512 {
        spdz_sha512_segments(ctx, ws, SHA512_IV, 0, &inner_segs, 64)?
    } else {
        spdz_sha256_segments(ctx, ws, SHA256_IV, 0, &inner_segs, 32)?
    };
    let outer_segs = [SpdzSeg::Owned(&opad), SpdzSeg::Shared(&inner)];
    if use_512 {
        spdz_sha512_segments(ctx, ws, SHA512_IV, 0, &outer_segs, key_len)
    } else {
        spdz_sha256_segments(ctx, ws, SHA256_IV, 0, &outer_segs, key_len)
    }
}

/// FIPS 205 `PRF(PK.seed, [SK.seed], ADRS)` over SPDZ-authenticated lanes:
/// returns authenticated shares of the `n`-byte `sk` value; nothing is opened.
///
/// `suite` selects SHAKE256 or the FIPS 205 SHA2 SHA-256 prefix hash.
///
/// # Errors
///
/// Propagates the authenticated sponge / SHA-2 circuit and preprocessing
/// errors.
pub fn spdz_prf_sk(
    suite: HashSuite,
    pk_seed: &[u8],
    adrs: &[u8; 32],
    sk_seed_shares: &[Vec<u8>],
    ctx: &mut SpdzContext,
) -> Result<AuthBytes> {
    let mut ws = Sha2Workspace::new();
    spdz_prf_sk_with(suite, pk_seed, adrs, sk_seed_shares, ctx, &mut ws)
}

fn spdz_prf_sk_with(
    suite: HashSuite,
    pk_seed: &[u8],
    adrs: &[u8; 32],
    sk_seed_shares: &[Vec<u8>],
    ctx: &mut SpdzContext,
    ws: &mut Sha2Workspace<AuthLane>,
) -> Result<AuthBytes> {
    match suite {
        HashSuite::Shake => {
            let mut prefix = Vec::with_capacity(pk_seed.len() + 32);
            prefix.extend_from_slice(pk_seed);
            prefix.extend_from_slice(adrs);
            spdz_shake256(
                &prefix,
                Middle::Owned(sk_seed_shares),
                &[],
                pk_seed.len(),
                ctx,
            )
        }
        HashSuite::Sha2L1 | HashSuite::Sha2L35 => {
            spdz_sha2_prefixed(pk_seed, adrs, SpdzSeg::Owned(sk_seed_shares), ctx, ws)
        }
    }
}

/// Evaluate `steps` consecutive applications of FIPS 205
/// `F(PK.seed, ADRS, [val])` on authenticated shares without opening any
/// intermediate chain value (`ADRS.hash_adrs` runs from `start` to
/// `start + steps - 1`).
///
/// # Errors
///
/// Returns [`Error::MalformedShare`] on a wrong chaining-value length or
/// propagates the authenticated sponge / SHA-2 circuit errors.
pub fn spdz_f_chain(
    suite: HashSuite,
    pk_seed: &[u8],
    adrs_template: &[u8; 32],
    start: u32,
    steps: u32,
    val: AuthBytes,
    ctx: &mut SpdzContext,
) -> Result<AuthBytes> {
    let mut ws = Sha2Workspace::new();
    spdz_f_chain_with(
        suite,
        pk_seed,
        adrs_template,
        start,
        steps,
        val,
        ctx,
        &mut ws,
    )
}

#[allow(clippy::too_many_arguments)]
fn spdz_f_chain_with(
    suite: HashSuite,
    pk_seed: &[u8],
    adrs_template: &[u8; 32],
    start: u32,
    steps: u32,
    mut val: AuthBytes,
    ctx: &mut SpdzContext,
    ws: &mut Sha2Workspace<AuthLane>,
) -> Result<AuthBytes> {
    if val.len() != pk_seed.len() {
        return Err(Error::MalformedShare("F chain value length mismatch"));
    }
    let mut adrs = *adrs_template;
    for j in start..(start + steps) {
        adrs[28..32].copy_from_slice(&j.to_be_bytes());
        val = match suite {
            HashSuite::Shake => {
                let mut prefix = vec![0u8; pk_seed.len() + 32];
                prefix[..pk_seed.len()].copy_from_slice(pk_seed);
                prefix[pk_seed.len()..].copy_from_slice(&adrs);
                spdz_shake256(&prefix, Middle::Shared(&val), &[], pk_seed.len(), ctx)?
            }
            HashSuite::Sha2L1 | HashSuite::Sha2L35 => {
                spdz_sha2_prefixed(pk_seed, &adrs, SpdzSeg::Shared(&val), ctx, ws)?
            }
        };
    }
    Ok(val)
}

/// Open authenticated shared bytes: record every word's opening in the
/// transcript, run the batch MAC check, and return the bytes only if the
/// check passes.
///
/// # Errors
///
/// Returns [`Error::MacCheckFailed`] if active tampering is detected.
pub fn spdz_open(bytes: &AuthBytes, ctx: &mut SpdzContext) -> Result<Vec<u8>> {
    let mut out = vec![0u8; bytes.len];
    for (k, ws) in bytes.words.iter().enumerate() {
        let word = ctx.open_and_record(ws);
        let le = word.to_le_bytes();
        let take = (bytes.len - k * 8).min(8);
        out[k * 8..k * 8 + take].copy_from_slice(&le[..take]);
    }
    ctx.verify_mac_batch()?;
    Ok(out)
}

/// Output of one authenticated XMSS layer evaluation.
#[derive(Debug, Clone)]
pub struct SpdzXmssLayerOutput {
    /// WOTS+ signature elements of the selected leaf followed by the tree
    /// authentication path (`sig_and_auth`).
    pub sig_and_auth: Vec<u8>,
    /// XMSS root of the layer.
    pub root: Vec<u8>,
    /// Authenticated 64-lane triples consumed (`600` per Keccak permutation,
    /// ~4.1k per SHA-256 compression).
    pub triples: usize,
}

impl SpdzXmssLayerOutput {
    /// Number of `Keccak-f[1600]` permutations evaluated under SPDZ.
    #[must_use]
    pub fn permutations(&self) -> usize {
        self.triples / TRIPLES_PER_PERMUTATION
    }
}

/// Evaluate one XMSS layer (`2^{h'}` WOTS+ leaves) of a SHAKE or SHA2
/// SLH-DSA parameter set under SPDZ-authenticated Boolean MPC (#664, #740).
///
/// Byte-for-byte identical to the semi-honest `mpc_prf::mpc_xmss_layer` for
/// the same key shares and inputs: the selected leaf's `WOTS+` signature
/// elements are opened after their MAC checks, sibling `WOTS+` chains are
/// open only at their public endpoints, and the tree hashing above the
/// opened public keys runs in the clear.
///
/// # Errors
///
/// Propagates share-list conversion errors, authenticated hash errors, and
/// [`Error::MacCheckFailed`] on detected active corruption.
pub fn spdz_xmss_layer(
    shares: &[&PartyShare],
    layer: u32,
    idx_tree: u64,
    idx_leaf: u32,
    msg_n: &[u8],
) -> Result<SpdzXmssLayerOutput> {
    let xor_shares = shamir_to_xor_seed_shares(shares)?;
    let mut ctx = SpdzContext::generate(xor_shares.sk_seed.len(), 0)?;
    let mut ws = Sha2Workspace::new();
    spdz_xmss_layer_with_new_ctx(
        &xor_shares,
        layer,
        idx_tree,
        idx_leaf,
        msg_n,
        &mut ctx,
        &mut ws,
        FamilyFilter::Any,
    )
}

/// Two-party OT-preprocessed form of [`spdz_xmss_layer`] (#739, #767): the
/// same authenticated XMSS layer circuit, but the [`SpdzContext`] is the
/// streaming two-party OT-backed context
/// ([`SpdzContext::from_two_party_ot`]) — triples, alpha shares and the
/// `SK.seed` input authentication all come from the OT stack, with triples
/// replenished lazily in bounded batches, and no trusted preprocessor.
///
/// Covers all twelve FIPS 205 parameter sets: the six `SLH-DSA-SHAKE-*`
/// sets run the authenticated Keccak permutation (600 triples per hash) and
/// the six `SLH-DSA-SHA2-*` sets the authenticated SHA-256 compression
/// (4,200 triples per hash, so the OT preprocessing cost is ≈ 7× the SHAKE
/// path per hash). Requires exactly two participants; n > 2 stays on the
/// trusted-preprocessor path until multi-party OT preprocessing is wired.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] unless `shares` holds exactly two
/// participants, and propagates share-list conversion, authenticated sponge
/// and OT errors.
pub fn spdz_xmss_layer_ot_two_party(
    shares: &[&PartyShare],
    layer: u32,
    idx_tree: u64,
    idx_leaf: u32,
    msg_n: &[u8],
) -> Result<SpdzXmssLayerOutput> {
    let xor_shares = shamir_to_xor_seed_shares(shares)?;
    let mut ctx = two_party_ot_context(xor_shares.sk_seed.len())?;
    let mut ws = Sha2Workspace::new();
    spdz_xmss_layer_with_new_ctx(
        &xor_shares,
        layer,
        idx_tree,
        idx_leaf,
        msg_n,
        &mut ctx,
        &mut ws,
        FamilyFilter::Any,
    )
}

#[allow(clippy::too_many_arguments)]
fn spdz_xmss_layer_with_new_ctx(
    xor_shares: &crate::mpc_prf::XorSeedShares,
    layer: u32,
    idx_tree: u64,
    idx_leaf: u32,
    msg_n: &[u8],
    ctx: &mut SpdzContext,
    ws: &mut Sha2Workspace<AuthLane>,
    family: FamilyFilter,
) -> Result<SpdzXmssLayerOutput> {
    let dims = SlhDims::of(xor_shares.params)?;
    check_family(&dims, family)?;
    if msg_n.len() != dims.n {
        return Err(Error::RosterConfig("msg_n must be n bytes"));
    }
    let pk_seed = &xor_shares.verification_key[..dims.n];
    let tree = MpcTreeCtx {
        dims,
        pk_seed,
        sk_seed_shares: &xor_shares.sk_seed,
    };
    let (sig_and_auth, root) =
        spdz_xmss_layer_with_ctx(&tree, layer, idx_tree, idx_leaf, msg_n, ctx, ws)?;
    Ok(SpdzXmssLayerOutput {
        sig_and_auth,
        root,
        triples: ctx.triples_consumed(),
    })
}

/// Run one authenticated XMSS layer against an existing [`SpdzContext`]
/// (shared by [`spdz_xmss_layer`], the top-layer signing hook in
/// [`crate::mpc_prf`] and the dealer-less DKG root derivation).
///
/// # Errors
///
/// Propagates authenticated hash errors and [`Error::MacCheckFailed`].
pub(crate) fn spdz_xmss_layer_with_ctx(
    tree: &MpcTreeCtx<'_>,
    layer: u32,
    idx_tree: u64,
    idx_leaf: u32,
    msg_n: &[u8],
    ctx: &mut SpdzContext,
    ws: &mut Sha2Workspace<AuthLane>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let dims = tree.dims;
    let suite = dims.suite;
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
                let sk = spdz_prf_sk_with(suite, pk_seed, &prf_adrs, tree.sk_seed_shares, ctx, ws)?;
                let hash_adrs = adrs_wots_hash(layer, idx_tree, leaf, c as u32, 0);
                // Open ONLY the public WOTS+ signature element F^d(sk).
                let sig_chain = spdz_f_chain_with(suite, pk_seed, &hash_adrs, 0, d, sk, ctx, ws)?;
                let sig_elem = spdz_open(&sig_chain, ctx)?;
                let pk_elem = pub_f_chain(suite, pk_seed, &hash_adrs, d, 15 - d, &sig_elem);
                wots_sig.extend_from_slice(&sig_elem);
                pk_inputs.extend_from_slice(&pk_elem);
            }
        } else {
            // Sibling leaf: iterate all 15 F steps inside MPC — open only the
            // public WOTS+ public-key element.
            for c in 0..dims.wots_len {
                let prf_adrs = adrs_wots_prf(layer, idx_tree, leaf, c as u32);
                let sk = spdz_prf_sk_with(suite, pk_seed, &prf_adrs, tree.sk_seed_shares, ctx, ws)?;
                let hash_adrs = adrs_wots_hash(layer, idx_tree, leaf, c as u32, 0);
                let pk_chain = spdz_f_chain_with(suite, pk_seed, &hash_adrs, 0, 15, sk, ctx, ws)?;
                let pk_elem = spdz_open(&pk_chain, ctx)?;
                pk_inputs.extend_from_slice(&pk_elem);
            }
        }
        let pk_adrs = adrs_wots_pk(layer, idx_tree, leaf);
        level.push(pub_h(suite, pk_seed, &pk_adrs, &[&pk_inputs]));
    }

    let mut sig_out = wots_sig;
    let mut cur = idx_leaf as usize;
    for height in 0..dims.h_prime {
        sig_out.extend_from_slice(&level[cur ^ 1]);
        let mut next = Vec::with_capacity(level.len() / 2);
        let h_u32 = (height + 1) as u32;
        for (pair_idx, pair) in level.as_chunks::<2>().0.iter().enumerate() {
            let adrs = adrs_hash_tree(layer, idx_tree, h_u32, pair_idx as u32);
            next.push(pub_h(suite, pk_seed, &adrs, &[&pair[0], &pair[1]]));
        }
        level = next;
        cur >>= 1;
    }
    Ok((sig_out, level.pop().expect("XMSS root")))
}

/// FIPS 205 `PRF_msg([SK.prf], opt_rand, M)` over SPDZ-authenticated lanes:
/// `SHAKE256([SK.prf] ‖ opt_rand ‖ M, n)` for the SHAKE sets and HMAC-SHA-256
/// / HMAC-SHA-512 over `opt_rand ‖ M` for the SHA2 sets (the public suffix
/// may span any number of absorb blocks); opens ONLY the message randomizer
/// `R` after its MAC check.
///
/// # Errors
///
/// Propagates the authenticated hash errors and [`Error::MacCheckFailed`].
pub fn spdz_prf_msg(
    suite: HashSuite,
    sk_prf_shares: &[Vec<u8>],
    opt_rand: &[u8],
    msg: &[u8],
    ctx: &mut SpdzContext,
) -> Result<Vec<u8>> {
    let n = opt_rand.len();
    if sk_prf_shares.iter().any(|s| s.len() != n) {
        return Err(Error::MalformedShare("SK.prf share length mismatch"));
    }
    match suite {
        HashSuite::Shake => {
            let mut suffix = Vec::with_capacity(n + msg.len());
            suffix.extend_from_slice(opt_rand);
            suffix.extend_from_slice(msg);
            let r = spdz_shake256(&[], Middle::Owned(sk_prf_shares), &suffix, n, ctx)?;
            spdz_open(&r, ctx)
        }
        HashSuite::Sha2L1 | HashSuite::Sha2L35 => {
            let mut ws = Sha2Workspace::new();
            let r = spdz_sha2_hmac(suite, sk_prf_shares, &[opt_rand, msg], ctx, &mut ws)?;
            spdz_open(&r, ctx)
        }
    }
}

/// Build the digest `H_msg(R, PK.seed, PK.root, M)` from the opened message
/// randomizer (public data); the caller decodes `(idx_tree, idx_leaf)` via
/// [`crate::mpc_prf::h_msg_indices`] and `md` from the first `dims.md` bytes.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] for a wrong `opt_rand` length.
fn spdz_h_msg_digest(
    pk_seed: &[u8],
    pk_root: &[u8],
    randomizer: &[u8],
    msg: &[u8],
    dims: SlhDims,
) -> Result<Vec<u8>> {
    if randomizer.len() != dims.n {
        return Err(Error::RosterConfig("opt_rand must be n bytes"));
    }
    Ok(pub_h_msg(
        dims.suite, randomizer, pk_seed, pk_root, msg, dims.m,
    ))
}

/// Evaluate one FORS sibling leaf `F(PK.seed, ADRS_ForsTree(0, idx), [PRF(...)])`
/// on SPDZ-authenticated lanes and open ONLY the public leaf digest.
///
/// # Errors
///
/// Propagates the authenticated hash errors and [`Error::MacCheckFailed`].
#[allow(clippy::too_many_arguments)]
fn spdz_fors_leaf_and_open(
    suite: HashSuite,
    pk_seed: &[u8],
    idx_tree: u64,
    idx_leaf: u32,
    tree_index: u32,
    sk_seed_shares: &[Vec<u8>],
    ctx: &mut SpdzContext,
    ws: &mut Sha2Workspace<AuthLane>,
) -> Result<Vec<u8>> {
    let prf_adrs = adrs_fors_prf(idx_tree, idx_leaf, tree_index);
    let sk = spdz_prf_sk_with(suite, pk_seed, &prf_adrs, sk_seed_shares, ctx, ws)?;
    let leaf_adrs = adrs_fors_tree(idx_tree, idx_leaf, 0, tree_index);
    let leaf = match suite {
        HashSuite::Shake => {
            let mut prefix = Vec::with_capacity(pk_seed.len() + 32);
            prefix.extend_from_slice(pk_seed);
            prefix.extend_from_slice(&leaf_adrs);
            spdz_shake256(&prefix, Middle::Shared(&sk), &[], pk_seed.len(), ctx)?
        }
        HashSuite::Sha2L1 | HashSuite::Sha2L35 => {
            spdz_sha2_prefixed(pk_seed, &leaf_adrs, SpdzSeg::Shared(&sk), ctx, ws)?
        }
    };
    spdz_open(&leaf, ctx)
}

/// Result of one SPDZ-authenticated FORS tree.
struct SpdzForsTreeResult {
    selected_sk: Vec<u8>,
    auth: Vec<Vec<u8>>,
    root: Vec<u8>,
}

/// Build a full FORS binary tree under SPDZ (every leaf evaluated once,
/// sibling secret leaves never opened) and extract
/// `(selected_sk, auth_path, tree_root)` for tree `tree_idx`.
///
/// # Errors
///
/// Propagates the authenticated hash errors and [`Error::MacCheckFailed`].
fn spdz_fors_tree(
    tree: &MpcTreeCtx<'_>,
    idx_tree: u64,
    idx_leaf: u32,
    tree_idx: u32,
    selected_local: u32,
    ctx: &mut SpdzContext,
    ws: &mut Sha2Workspace<AuthLane>,
) -> Result<SpdzForsTreeResult> {
    let dims = tree.dims;
    let suite = dims.suite;
    let pk_seed = tree.pk_seed;
    let leaf_count = 1u32 << dims.a;
    let base_idx = tree_idx << dims.a;
    let mut level: Vec<Vec<u8>> = Vec::with_capacity(leaf_count as usize);
    let mut selected_sk = Vec::new();

    for local in 0..leaf_count {
        let global_idx = base_idx + local;
        if local == selected_local {
            // Selected FORS secret leaf is public signature material.
            let prf_adrs = adrs_fors_prf(idx_tree, idx_leaf, global_idx);
            let sk_shared =
                spdz_prf_sk_with(suite, pk_seed, &prf_adrs, tree.sk_seed_shares, ctx, ws)?;
            let sk = spdz_open(&sk_shared, ctx)?;
            let leaf_adrs = adrs_fors_tree(idx_tree, idx_leaf, 0, global_idx);
            let leaf_hash = pub_f(suite, pk_seed, &leaf_adrs, &sk);
            selected_sk = sk;
            level.push(leaf_hash);
        } else {
            let leaf_hash = spdz_fors_leaf_and_open(
                suite,
                pk_seed,
                idx_tree,
                idx_leaf,
                global_idx,
                tree.sk_seed_shares,
                ctx,
                ws,
            )?;
            level.push(leaf_hash);
        }
    }

    // Auth path + tree hashing above the opened leaves (public data).
    let mut auth = Vec::with_capacity(dims.a);
    let mut cur_local = selected_local as usize;
    for height in 0..dims.a {
        auth.push(level[cur_local ^ 1].clone());
        let mut next = Vec::with_capacity(level.len() / 2);
        let h_u32 = (height + 1) as u32;
        for (pair_idx, pair) in level.as_chunks::<2>().0.iter().enumerate() {
            let global_node = (tree_idx << (dims.a - height - 1)) + pair_idx as u32;
            let adrs = adrs_fors_tree(idx_tree, idx_leaf, h_u32, global_node);
            next.push(pub_h(suite, pk_seed, &adrs, &[&pair[0], &pair[1]]));
        }
        level = next;
        cur_local >>= 1;
    }

    Ok(SpdzForsTreeResult {
        selected_sk,
        auth,
        root: level.pop().expect("FORS root"),
    })
}

/// Output of a full SPDZ-authenticated SLH-DSA signing run.
#[derive(Debug, Clone)]
pub struct SpdzSignOutput {
    /// Standard FIPS 205 signature bytes.
    pub signature: Vec<u8>,
    /// Authenticated 64-lane triples consumed (`600` per Keccak permutation,
    /// ~4.1k per SHA-256 compression).
    pub triples: usize,
}

impl SpdzSignOutput {
    /// Number of `Keccak-f[1600]` permutations evaluated under SPDZ.
    #[must_use]
    pub fn permutations(&self) -> usize {
        self.triples / TRIPLES_PER_PERMUTATION
    }
}

/// Full SPDZ-authenticated FIPS 205 `slh_sign_internal` for the six
/// `SLH-DSA-SHAKE-*` parameter sets: `PRF_msg`, the FORS trees and every
/// XMSS hypertree layer run on authenticated SPDZ lanes with a batch MAC
/// check after each Keccak permutation. Output is byte-identical to the
/// semi-honest [`crate::mpc_prf::mpc_sign_shake_internal`].
///
/// # Errors
///
/// Propagates share conversion, authenticated sponge errors, and
/// [`Error::MacCheckFailed`] on detected active corruption.
pub fn spdz_sign_shake_internal(
    shares: &[&PartyShare],
    msg: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<SpdzSignOutput> {
    spdz_sign_internal_impl(shares, msg, opt_rand, FamilyFilter::Shake)
}

/// Full SPDZ-authenticated FIPS 205 `slh_sign_internal` for the six
/// `SLH-DSA-SHA2-*` parameter sets (#740): `PRF_msg` (HMAC-SHA-256/512),
/// `PRF` / `F` (SHA-256), the FORS trees and every XMSS hypertree layer run
/// on authenticated SPDZ lanes with a batch MAC check after each SHA-2
/// compression. Output is byte-identical to the semi-honest
/// [`crate::mpc_prf::mpc_sign_sha2_internal`].
///
/// # Errors
///
/// Propagates share conversion, authenticated hash errors, and
/// [`Error::MacCheckFailed`] on detected active corruption.
pub fn spdz_sign_sha2_internal(
    shares: &[&PartyShare],
    msg: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<SpdzSignOutput> {
    spdz_sign_internal_impl(shares, msg, opt_rand, FamilyFilter::Sha2)
}

fn spdz_sign_internal_impl(
    shares: &[&PartyShare],
    msg: &[u8],
    opt_rand: Option<&[u8]>,
    family: FamilyFilter,
) -> Result<SpdzSignOutput> {
    let xor_shares = shamir_to_xor_seed_shares(shares)?;
    let mut ctx = SpdzContext::generate(xor_shares.sk_seed.len(), 0)?;
    let mut ws = Sha2Workspace::new();
    spdz_sign_with_ctx(&xor_shares, msg, opt_rand, family, &mut ctx, &mut ws)
}

/// Two-party OT-preprocessed form of [`spdz_sign_shake_internal`] (#739):
/// the identical SPDZ SLH-DSA signing circuit, driven by the streaming
/// two-party OT-backed [`SpdzContext`] ([`SpdzContext::from_two_party_ot`])
/// instead of the OS-RNG trusted preprocessor — triples are generated from
/// the OT stack in bounded batches on demand, alpha shares are the two
/// parties' OT key shares, and owned `SK.seed`/`SK.prf` inputs are
/// authenticated through COT authenticated bits. No trusted preprocessor is
/// used.
///
/// Covers the six `SLH-DSA-SHAKE-*` parameter sets (the SHA2 sets use
/// [`spdz_sign_sha2_internal_ot_two_party`]). Requires exactly two
/// participants; n > 2 stays on the trusted-preprocessor path until
/// multi-party OT preprocessing is wired. Note the OT preprocessing cost
/// scales with the number of 64-lane triples consumed (≈ 55M for a full
/// `SLH-DSA-SHAKE-128f` signature), so full-scale OT runs are offline-heavy
/// (see `SECURITY.md` and `docs/DISTRIBUTED-FEASIBILITY.md`).
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] unless `shares` holds exactly two
/// participants, and propagates share conversion, authenticated sponge,
/// [`Error::MacCheckFailed`] and OT errors.
pub fn spdz_sign_shake_internal_ot_two_party(
    shares: &[&PartyShare],
    msg: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<SpdzSignOutput> {
    let xor_shares = shamir_to_xor_seed_shares(shares)?;
    let mut ctx = two_party_ot_context(xor_shares.sk_seed.len())?;
    let mut ws = Sha2Workspace::new();
    spdz_sign_with_ctx(
        &xor_shares,
        msg,
        opt_rand,
        FamilyFilter::Shake,
        &mut ctx,
        &mut ws,
    )
}

/// Two-party OT-preprocessed form of [`spdz_sign_sha2_internal`] (#767):
/// the identical SPDZ SLH-DSA SHA2 signing circuit, driven by the streaming
/// two-party OT-backed [`SpdzContext`] ([`SpdzContext::from_two_party_ot`])
/// instead of the OS-RNG trusted preprocessor — every SHA-256 compression's
/// 4,200 triples are generated from the OT stack in bounded batches on
/// demand, alpha shares are the two parties' OT key shares, and owned
/// `SK.seed`/`SK.prf` inputs are authenticated through COT authenticated
/// bits. No trusted preprocessor is used.
///
/// Covers the six `SLH-DSA-SHA2-*` parameter sets (the SHAKE sets use
/// [`spdz_sign_shake_internal_ot_two_party`]). Requires exactly two
/// participants; n > 2 stays on the trusted-preprocessor path until
/// multi-party OT preprocessing is wired. Note the OT preprocessing cost: a
/// full `SLH-DSA-SHA2-128f` signature consumes ≈ 92k SHA-256 compressions
/// ≈ 380M 64-lane triples (≈ 292B IKNP OTs), so full-scale OT runs are
/// offline-heavy (see `SECURITY.md` and `docs/DISTRIBUTED-FEASIBILITY.md`).
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] unless `shares` holds exactly two
/// participants, and propagates share conversion, authenticated sponge,
/// [`Error::MacCheckFailed`] and OT errors.
pub fn spdz_sign_sha2_internal_ot_two_party(
    shares: &[&PartyShare],
    msg: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<SpdzSignOutput> {
    let xor_shares = shamir_to_xor_seed_shares(shares)?;
    let mut ctx = two_party_ot_context(xor_shares.sk_seed.len())?;
    let mut ws = Sha2Workspace::new();
    spdz_sign_with_ctx(
        &xor_shares,
        msg,
        opt_rand,
        FamilyFilter::Sha2,
        &mut ctx,
        &mut ws,
    )
}

#[allow(clippy::too_many_arguments)]
fn spdz_sign_with_ctx(
    xor_shares: &crate::mpc_prf::XorSeedShares,
    msg: &[u8],
    opt_rand: Option<&[u8]>,
    family: FamilyFilter,
    ctx: &mut SpdzContext,
    ws: &mut Sha2Workspace<AuthLane>,
) -> Result<SpdzSignOutput> {
    let params = xor_shares.params;
    let dims = SlhDims::of(params)?;
    check_family(&dims, family)?;
    let pk_seed = &xor_shares.verification_key[..dims.n];
    let pk_root = &xor_shares.verification_key[dims.n..2 * dims.n];
    let opt = opt_rand.unwrap_or(pk_seed);
    if opt.len() != dims.n {
        return Err(Error::RosterConfig("opt_rand must be n bytes"));
    }

    // Step 1: R = PRF_msg([SK.prf], opt_rand, msg) under SPDZ.
    let randomizer = spdz_prf_msg(dims.suite, &xor_shares.sk_prf, opt, msg, ctx)?;

    // Step 2: Public digest H_msg(R, PK.seed, PK.root, msg).
    let digest = spdz_h_msg_digest(pk_seed, pk_root, &randomizer, msg, dims)?;
    let md = &digest[..dims.md];
    let (mut idx_tree, mut idx_leaf) = h_msg_indices(dims, &digest);

    let tree = MpcTreeCtx {
        dims,
        pk_seed,
        sk_seed_shares: &xor_shares.sk_seed,
    };

    // Step 3: FORS signing under SPDZ.
    let mut sig = Vec::with_capacity(params.signature_size());
    sig.extend_from_slice(&randomizer);
    let fors_indices = base_2b(md, dims.a, dims.k);
    let mut fors_roots = Vec::with_capacity(dims.k * dims.n);
    for (i, &sel) in fors_indices.iter().enumerate() {
        let res = spdz_fors_tree(&tree, idx_tree, idx_leaf, i as u32, u32::from(sel), ctx, ws)?;
        sig.extend_from_slice(&res.selected_sk);
        for node in res.auth {
            sig.extend_from_slice(&node);
        }
        fors_roots.extend_from_slice(&res.root);
    }
    let fors_pk_adrs = adrs_fors_roots(idx_tree, idx_leaf);
    let mut cur_msg = pub_h(dims.suite, pk_seed, &fors_pk_adrs, &[&fors_roots]);

    // Step 4: Hypertree signing under SPDZ (all d layers).
    let leaf_mask = (1u64 << dims.h_prime) - 1;
    for layer in 0..dims.d {
        let (layer_sig, root) =
            spdz_xmss_layer_with_ctx(&tree, layer as u32, idx_tree, idx_leaf, &cur_msg, ctx, ws)?;
        sig.extend_from_slice(&layer_sig);
        cur_msg = root;
        idx_leaf = (idx_tree & leaf_mask) as u32;
        idx_tree >>= dims.h_prime;
    }

    debug_assert_eq!(sig.len(), params.signature_size());
    Ok(SpdzSignOutput {
        signature: sig,
        triples: ctx.triples_consumed(),
    })
}

/// Pure external FIPS 205 `SLH-DSA.Sign(M, ctx)` with the whole signing
/// computation under SPDZ-authenticated Boolean MPC (#664) for any
/// `SLH-DSA-SHAKE-*` parameter set. Prepends `[0x00, ctx.len(), ctx]` per
/// FIPS 205 §10.2.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] if `ctx.len() > 255` or propagates
/// [`spdz_sign_shake_internal`] errors.
pub fn spdz_sign_shake(
    shares: &[&PartyShare],
    msg: &[u8],
    ctx: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<SpdzSignOutput> {
    spdz_sign_shake_internal(shares, &frame_fips205(ctx, msg)?, opt_rand)
}

/// Pure external FIPS 205 `SLH-DSA.Sign(M, ctx)` with the whole signing
/// computation under SPDZ-authenticated Boolean MPC on the two-party OT
/// preprocessing path (#739, see [`spdz_sign_shake_internal_ot_two_party`]).
/// Prepends `[0x00, ctx.len(), ctx]` per FIPS 205 §10.2.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] if `ctx.len() > 255` or the roster is not
/// exactly two parties, or propagates [`spdz_sign_shake_internal_ot_two_party`]
/// errors.
pub fn spdz_sign_shake_ot_two_party(
    shares: &[&PartyShare],
    msg: &[u8],
    ctx: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<SpdzSignOutput> {
    spdz_sign_shake_internal_ot_two_party(shares, &frame_fips205(ctx, msg)?, opt_rand)
}

/// Pure external FIPS 205 `SLH-DSA.Sign(M, ctx)` with the whole signing
/// computation under SPDZ-authenticated Boolean MPC (#740) for any
/// `SLH-DSA-SHA2-*` parameter set. Prepends `[0x00, ctx.len(), ctx]` per
/// FIPS 205 §10.2.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] if `ctx.len() > 255` or propagates
/// [`spdz_sign_sha2_internal`] errors.
pub fn spdz_sign_sha2(
    shares: &[&PartyShare],
    msg: &[u8],
    ctx: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<SpdzSignOutput> {
    spdz_sign_sha2_internal(shares, &frame_fips205(ctx, msg)?, opt_rand)
}

/// Pure external FIPS 205 `SLH-DSA.Sign(M, ctx)` with the whole signing
/// computation under SPDZ-authenticated Boolean MPC on the two-party OT
/// preprocessing path (#767, see [`spdz_sign_sha2_internal_ot_two_party`])
/// for any `SLH-DSA-SHA2-*` parameter set. Prepends `[0x00, ctx.len(), ctx]`
/// per FIPS 205 §10.2.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] if `ctx.len() > 255` or the roster is not
/// exactly two parties, or propagates [`spdz_sign_sha2_internal_ot_two_party`]
/// errors.
pub fn spdz_sign_sha2_ot_two_party(
    shares: &[&PartyShare],
    msg: &[u8],
    ctx: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<SpdzSignOutput> {
    spdz_sign_sha2_internal_ot_two_party(shares, &frame_fips205(ctx, msg)?, opt_rand)
}

/// Derive the public key root `PK.root` from the signing-seed shares inside
/// the SPDZ-authenticated MPC layer (#664, #740): evaluate the top XMSS tree
/// (layer `d − 1`, tree 0) over the shared `SK.seed` via
/// `spdz_xmss_layer_with_ctx` and return its root (`n` bytes). The root is
/// a deterministic function of the WOTS+ public keys, so any leaf/message
/// choice yields the same root; sibling WOTS+ secrets never open.
///
/// Covers all twelve FIPS 205 parameter sets (SHAKE and SHA2).
///
/// # Errors
///
/// Propagates share conversion, authenticated hash errors, and
/// [`Error::MacCheckFailed`] on detected active corruption.
pub fn spdz_pk_root(shares: &[&PartyShare]) -> Result<Vec<u8>> {
    let xor_shares = shamir_to_xor_seed_shares(shares)?;
    let mut ctx = SpdzContext::generate(xor_shares.sk_seed.len(), 0)?;
    let mut ws = Sha2Workspace::new();
    spdz_pk_root_with_ctx(&xor_shares, &mut ctx, &mut ws)
}

/// Two-party OT-preprocessed form of [`spdz_pk_root`] (#739, #767): the
/// same SPDZ top-XMSS-tree derivation over the streaming two-party
/// OT-backed [`SpdzContext`] (no trusted preprocessor). Covers all twelve
/// FIPS 205 parameter sets (SHAKE and SHA2).
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] unless `shares` holds exactly two
/// participants, and propagates share conversion, authenticated sponge and
/// OT errors.
pub fn spdz_pk_root_ot_two_party(shares: &[&PartyShare]) -> Result<Vec<u8>> {
    let xor_shares = shamir_to_xor_seed_shares(shares)?;
    let mut ctx = two_party_ot_context(xor_shares.sk_seed.len())?;
    let mut ws = Sha2Workspace::new();
    spdz_pk_root_with_ctx(&xor_shares, &mut ctx, &mut ws)
}

fn spdz_pk_root_with_ctx(
    xor_shares: &crate::mpc_prf::XorSeedShares,
    ctx: &mut SpdzContext,
    ws: &mut Sha2Workspace<AuthLane>,
) -> Result<Vec<u8>> {
    let dims = SlhDims::of(xor_shares.params)?;
    let pk_seed = &xor_shares.verification_key[..dims.n];
    let tree = MpcTreeCtx {
        dims,
        pk_seed,
        sk_seed_shares: &xor_shares.sk_seed,
    };
    let top_layer = u32::try_from(dims.d - 1).expect("layer index fits u32");
    let msg = vec![0u8; dims.n];
    let (_sig, root) = spdz_xmss_layer_with_ctx(&tree, top_layer, 0, 0, &msg, ctx, ws)?;
    Ok(root)
}

/// Refill batch size (in 64-lane triples) of the streaming two-party
/// OT-backed [`SpdzContext`] used by the SLH-DSA SPDZ layers (#739).
const OT_CONTEXT_REFILL_TRIPLES: usize = 1024;

/// Streaming two-party OT-backed SPDZ context for a two-party roster; any
/// other party count is rejected (n > 2 OT preprocessing is #738).
fn two_party_ot_context(party_count: usize) -> Result<SpdzContext> {
    if party_count != 2 {
        return Err(Error::RosterConfig(
            "two-party OT preprocessing requires exactly two parties",
        ));
    }
    Ok(SpdzContext::from_two_party_ot(OT_CONTEXT_REFILL_TRIPLES)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dealer::{dealer_share, parse_share};
    use crate::mpc_prf::{
        StreamingBeaverSource, mpc_f_chain_and_open, mpc_prf_sk, mpc_xmss_layer, pub_prf_msg,
        xor_open,
    };
    use crate::params::ParameterSet;
    use crate::sig;

    fn test_shares(params: ParameterSet) -> (Vec<u8>, Vec<crate::dealer::PartyShare>, Vec<u8>) {
        let kp = sig::keygen(params).expect("keygen");
        let dealt = dealer_share(&kp.seed, &kp.verification_key, params, 2, 3).expect("deal");
        let parsed: Vec<_> = dealt
            .shares
            .iter()
            .map(|b| parse_share(b).expect("parse"))
            .collect();
        (kp.seed, parsed, kp.verification_key)
    }

    #[test]
    fn spdz_prf_sk_and_f_chain_match_semi_honest_and_tamper_aborts() {
        let (_, parsed, _) = test_shares(ParameterSet::Shake128f);
        let subset = [&parsed[0], &parsed[2]];
        let xor = shamir_to_xor_seed_shares(&subset).expect("xor shares");
        let dims = SlhDims::of(xor.params).expect("dims");
        let pk_seed = &xor.verification_key[..dims.n];
        let suite = HashSuite::Shake;
        let adrs = adrs_wots_prf(3, 42, 7, 11);
        let hash_adrs = adrs_wots_hash(3, 42, 7, 11, 0);

        // SPDZ path: PRF(PK.seed, [SK.seed], ADRS) then a 5-step F chain,
        // opening only the endpoint.
        let mut ctx = SpdzContext::generate(2, 0).expect("spdz ctx");
        let sk = spdz_prf_sk(suite, pk_seed, &adrs, &xor.sk_seed, &mut ctx).expect("spdz prf_sk");
        let chain =
            spdz_f_chain(suite, pk_seed, &hash_adrs, 0, 5, sk, &mut ctx).expect("spdz f chain");
        let spdz_out = spdz_open(&chain, &mut ctx).expect("open");
        assert_eq!(ctx.triples_consumed(), 6 * TRIPLES_PER_PERMUTATION);

        // Semi-honest reference for the same inputs.
        let mut beaver = StreamingBeaverSource::new(2).expect("beaver");
        let sk_sh = mpc_prf_sk(suite, pk_seed, &adrs, &xor.sk_seed, &mut beaver).expect("prf_sk");
        let semi_out = mpc_f_chain_and_open(suite, pk_seed, &hash_adrs, 0, 5, sk_sh, &mut beaver)
            .expect("chain");
        assert_eq!(
            spdz_out, semi_out,
            "SPDZ chain endpoint must match semi-honest"
        );

        // Active tampering in the second permutation aborts with MacCheckFailed.
        let mut ctx = SpdzContext::generate(2, 0).expect("spdz ctx");
        ctx.set_fault_injection(confium_tc::boolean_mpc::spdz::ActiveFaultInjection {
            target_gate: Some(TRIPLES_PER_PERMUTATION),
            flip_mask: 1 << 13,
            corrupt_party_mac: None,
        });
        let sk =
            spdz_prf_sk(suite, pk_seed, &adrs, &xor.sk_seed, &mut ctx).expect("first perm honest");
        let err = spdz_f_chain(suite, pk_seed, &hash_adrs, 0, 1, sk, &mut ctx)
            .expect_err("tampered permutation must abort");
        assert!(
            matches!(err, Error::MacCheckFailed { .. }),
            "expected MacCheckFailed, got {err:?}"
        );
    }

    /// OT two-party path: the same `spdz_prf_sk` + `spdz_f_chain` SPDZ
    /// circuit on a streaming two-party OT-backed [`SpdzContext`] (#739).
    /// Two permutations (1200 64-lane triples) are generated from the OT
    /// stack in refill batches of `OT_CONTEXT_REFILL_TRIPLES`; the opened
    /// chain endpoint must match the plaintext F chain and the MAC checks
    /// must pass. This is the exact per-permutation circuit the full
    /// `spdz_sign_shake_ot_two_party` signing composes 92k times.
    #[test]
    #[ignore = "heavy: two OT-preprocessed Keccak permutations (~920k IKNP OTs); run with -- --ignored"]
    fn spdz_prf_sk_and_f_chain_ot_two_party_match_plaintext() {
        let started = std::time::Instant::now();
        let (seed, parsed, _) = test_shares(ParameterSet::Shake128f);
        let subset = [&parsed[0], &parsed[2]];
        let xor = shamir_to_xor_seed_shares(&subset).expect("xor shares");
        let dims = SlhDims::of(xor.params).expect("dims");
        let pk_seed = &xor.verification_key[..dims.n];
        let adrs = adrs_wots_prf(3, 42, 7, 11);
        let hash_adrs = adrs_wots_hash(3, 42, 7, 11, 0);
        let plain_sk = pub_f(HashSuite::Shake, pk_seed, &adrs, &seed[..dims.n]);

        // OT two-party SPDZ context: fresh flow without a preprocessor object.
        let mut ctx = two_party_ot_context(2).expect("ot two-party ctx");
        let sk = spdz_prf_sk(HashSuite::Shake, pk_seed, &adrs, &xor.sk_seed, &mut ctx)
            .expect("ot prf_sk");
        let chain = spdz_f_chain(HashSuite::Shake, pk_seed, &hash_adrs, 0, 1, sk, &mut ctx)
            .expect("ot f chain");
        let out = spdz_open(&chain, &mut ctx).expect("ot open");
        let expected =
            crate::mpc_prf::pub_f_chain(HashSuite::Shake, pk_seed, &hash_adrs, 0, 1, &plain_sk);
        assert_eq!(out, expected, "OT-preprocessed chain endpoint");
        assert_eq!(ctx.triples_consumed(), 2 * TRIPLES_PER_PERMUTATION);
        eprintln!(
            "spdz_prf_sk_and_f_chain_ot_two_party: 2 OT-preprocessed permutations \
             (1200 consumed triples, 2048 generated) in {:.2} s",
            started.elapsed().as_secs_f64()
        );

        // Only two-party rosters are accepted on the OT path.
        let params = ParameterSet::Shake128f;
        let kp = sig::keygen(params).expect("keygen");
        let dealt = dealer_share(&kp.seed, &kp.verification_key, params, 3, 3).expect("deal");
        let parsed3: Vec<_> = dealt
            .shares
            .iter()
            .map(|b| parse_share(b).expect("parse"))
            .collect();
        let three: Vec<&PartyShare> = parsed3.iter().collect();
        assert!(matches!(
            spdz_xmss_layer_ot_two_party(&three, 0, 0, 0, &[0u8; 16]),
            Err(Error::RosterConfig(_))
        ));
        assert!(matches!(
            spdz_pk_root_ot_two_party(&three),
            Err(Error::RosterConfig(_))
        ));
    }

    #[test]
    fn spdz_xmss_layer_matches_semi_honest_layer() {
        let (_, parsed, _) = test_shares(ParameterSet::Shake128f);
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
        let mut beaver = StreamingBeaverSource::new(2).expect("beaver");
        let (semi_sig, semi_root) =
            mpc_xmss_layer(&tree_ctx, layer, idx_tree, idx_leaf, &msg, &mut beaver)
                .expect("semi-honest layer");

        // SPDZ-authenticated layer.
        let out = spdz_xmss_layer(&subset, layer, idx_tree, idx_leaf, &msg).expect("spdz layer");
        assert_eq!(out.sig_and_auth, semi_sig, "sig+auth bytes must match");
        assert_eq!(out.root, semi_root, "XMSS root must match");
        assert_eq!(out.triples % TRIPLES_PER_PERMUTATION, 0);
        assert!(out.permutations() > 4000, "top tree ~4.2k permutations");
    }

    /// Full FIPS 205 signature with the top XMSS tree under SPDZ.
    /// Heavy (~8 min debug for the semi-honest lower layers): run with
    /// `cargo test -p confium-tc-slh-dsa --release -- --ignored`.
    #[test]
    #[ignore = "heavy: full signing + SPDZ top tree; run with --release --ignored"]
    fn mpc_sign_shake_top_layer_spdz_verifies_and_matches_single_holder() {
        let params = ParameterSet::Shake128f;
        let (seed, parsed, vk) = test_shares(params);
        let subset = [&parsed[0], &parsed[2]];
        let msg = b"SPDZ top-XMSS-tree FIPS 205 signing";
        let sig_bytes =
            crate::mpc_prf::mpc_sign_shake_top_layer_spdz(&subset, msg, &[], None).expect("sign");
        assert_eq!(sig_bytes.len(), params.signature_size());
        crate::inprocess::verify(params, &vk, msg, &sig_bytes).expect("standard FIPS 205 verify");
        let plain = sig::sign(params, &seed, &vk, msg).expect("single-holder sign");
        assert_eq!(
            sig_bytes, plain,
            "SPDZ top-layer signature must be bit-identical to deterministic FIPS 205 signing"
        );
    }

    #[test]
    fn spdz_prf_msg_matches_semi_honest_across_block_boundaries() {
        let (_, parsed, _) = test_shares(ParameterSet::Shake128f);
        let subset = [&parsed[0], &parsed[2]];
        let xor = shamir_to_xor_seed_shares(&subset).expect("xor shares");
        let dims = SlhDims::of(xor.params).expect("dims");
        let pk_seed = &xor.verification_key[..dims.n];

        // Empty, short (1 block), exact block boundary, and multi-block
        // messages: 16 + 16 + msg_len crosses the 136-byte rate for
        // msg_len = 104 (fills block 0 exactly) and 250 (two blocks).
        let messages: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"short message".to_vec(),
            vec![0x5a; 104],
            (0..250u16).map(|i| (i % 251) as u8).collect(),
        ];
        for msg in &messages {
            let mut ctx = SpdzContext::generate(2, 0).expect("ctx");
            let spdz_r = spdz_prf_msg(HashSuite::Shake, &xor.sk_prf, pk_seed, msg, &mut ctx)
                .expect("spdz prf_msg");
            let mut beaver = StreamingBeaverSource::new(2).expect("beaver");
            let semi_r = crate::mpc_prf::mpc_prf_msg(
                HashSuite::Shake,
                &xor.sk_prf,
                pk_seed,
                msg,
                &mut beaver,
            )
            .expect("semi prf_msg");
            assert_eq!(spdz_r, semi_r, "PRF_msg mismatch for msg len {}", msg.len());
            let blocks = ((2 * dims.n + msg.len()) / SHAKE256_RATE + 1) as usize;
            assert_eq!(ctx.triples_consumed(), blocks * TRIPLES_PER_PERMUTATION);
        }

        // Tampering inside the second block aborts with MacCheckFailed.
        let mut ctx = SpdzContext::generate(2, 0).expect("ctx");
        ctx.set_fault_injection(confium_tc::boolean_mpc::spdz::ActiveFaultInjection {
            target_gate: Some(TRIPLES_PER_PERMUTATION + 5),
            flip_mask: 1 << 3,
            corrupt_party_mac: None,
        });
        let long_msg = vec![0x42u8; 250];
        let err = spdz_prf_msg(HashSuite::Shake, &xor.sk_prf, pk_seed, &long_msg, &mut ctx)
            .expect_err("tampered second block must abort");
        assert!(matches!(err, Error::MacCheckFailed { .. }), "got {err:?}");
    }

    #[test]
    fn spdz_fors_tree_matches_semi_honest_tree() {
        let (_, parsed, _) = test_shares(ParameterSet::Shake128f);
        let subset = [&parsed[0], &parsed[2]];
        let xor = shamir_to_xor_seed_shares(&subset).expect("xor shares");
        let dims = SlhDims::of(xor.params).expect("dims");
        let pk_seed = &xor.verification_key[..dims.n];
        let tree_ctx = MpcTreeCtx {
            dims,
            pk_seed,
            sk_seed_shares: &xor.sk_seed,
        };
        let (idx_tree, idx_leaf) = (7u64, 3u32);
        let (tree_idx, selected_local) = (5u32, 17u32);

        let mut beaver = StreamingBeaverSource::new(2).expect("beaver");
        let semi = crate::mpc_prf::mpc_fors_tree(
            &tree_ctx,
            idx_tree,
            idx_leaf,
            tree_idx,
            selected_local,
            &mut beaver,
        )
        .expect("semi FORS tree");

        let mut ctx = SpdzContext::generate(2, 0).expect("ctx");
        let mut ws = Sha2Workspace::new();
        let spdz = spdz_fors_tree(
            &tree_ctx,
            idx_tree,
            idx_leaf,
            tree_idx,
            selected_local,
            &mut ctx,
            &mut ws,
        )
        .expect("spdz FORS tree");
        assert_eq!(
            spdz.selected_sk, semi.selected_sk,
            "selected FORS sk mismatch"
        );
        assert_eq!(spdz.auth, semi.auth, "FORS auth path mismatch");
        assert_eq!(spdz.root, semi.root, "FORS root mismatch");
        // One 128f FORS tree: 1 permutation for the selected leaf's PRF and
        // 2 per sibling leaf (PRF + leaf hash), 63 siblings.
        assert_eq!(ctx.triples_consumed(), 127 * TRIPLES_PER_PERMUTATION);

        // A tampered permutation inside the FORS tree aborts.
        let mut ctx = SpdzContext::generate(2, 0).expect("ctx");
        ctx.set_fault_injection(confium_tc::boolean_mpc::spdz::ActiveFaultInjection {
            target_gate: Some(3 * TRIPLES_PER_PERMUTATION + 7),
            flip_mask: 1,
            corrupt_party_mac: None,
        });
        let mut ws = Sha2Workspace::new();
        let res = spdz_fors_tree(
            &tree_ctx,
            idx_tree,
            idx_leaf,
            tree_idx,
            selected_local,
            &mut ctx,
            &mut ws,
        );
        assert!(
            matches!(res, Err(Error::MacCheckFailed { .. })),
            "tampered FORS tree must abort with MacCheckFailed"
        );
    }

    /// Full FIPS 205 signature with every SPDZ-authenticated layer (FORS +
    /// all hypertree layers + PRF_msg). Heavy (~92k Keccak permutations,
    /// ~55M triples): run with `cargo test -p confium-tc-slh-dsa --release
    /// -- --ignored`.
    #[test]
    #[ignore = "heavy: full SPDZ SLH-DSA signing (~92k permutations); run with --release --ignored"]
    fn spdz_sign_shake_full_matches_single_holder() {
        let params = ParameterSet::Shake128f;
        let (seed, parsed, vk) = test_shares(params);
        let subset = [&parsed[0], &parsed[2]];
        let msg = b"full SPDZ SLH-DSA-SHAKE-128f";
        let out = spdz_sign_shake(&subset, msg, &[], None).expect("spdz sign");
        assert_eq!(out.signature.len(), params.signature_size());
        crate::inprocess::verify(params, &vk, msg, &out.signature)
            .expect("standard FIPS 205 verify");
        let plain = sig::sign(params, &seed, &vk, msg).expect("single-holder sign");
        assert_eq!(out.signature, plain, "SPDZ signature must be bit-identical");
        // 128f: FORS 33*127 + 22 layers (~4,060 each) + PRF_msg (1 perm).
        assert!(out.permutations() > 90_000, "got {}", out.permutations());
    }

    /// Full FIPS 205 signature with every SPDZ layer driven from the
    /// streaming two-party OT stack (#739, no trusted preprocessor).
    ///
    /// Offline-heavy: a full `SLH-DSA-SHAKE-128f` signing consumes ≈ 55M
    /// 64-lane triples (≈ 35B IKNP OTs) — see `SECURITY.md` and
    /// `docs/DISTRIBUTED-FEASIBILITY.md` for the measured OT throughput and
    /// the extrapolated cost; the OT wiring itself is covered at bounded
    /// scale by `spdz_prf_sk_and_f_chain_ot_two_party_match_plaintext`.
    #[test]
    #[ignore = "heavy: full SPDZ SLH-DSA signing (≈55M triples via two-party OT); run with --release --ignored"]
    fn spdz_sign_shake_full_ot_two_party_matches_single_holder() {
        let params = ParameterSet::Shake128f;
        let (seed, parsed, vk) = test_shares(params);
        let subset = [&parsed[0], &parsed[2]];
        let msg = b"full OT two-party SPDZ SLH-DSA-SHAKE-128f";
        let out = spdz_sign_shake_ot_two_party(&subset, msg, &[], None).expect("spdz ot sign");
        assert_eq!(out.signature.len(), params.signature_size());
        crate::inprocess::verify(params, &vk, msg, &out.signature)
            .expect("standard FIPS 205 verify");
        let plain = sig::sign(params, &seed, &vk, msg).expect("single-holder sign");
        assert_eq!(
            out.signature, plain,
            "SPDZ OT signature must be bit-identical"
        );
        assert!(out.permutations() > 90_000, "got {}", out.permutations());
    }

    /// Full FIPS 205 SHA2-128f signature with every SPDZ layer driven from
    /// the streaming two-party OT stack (#767, no trusted preprocessor).
    ///
    /// Offline-heavy: a full `SLH-DSA-SHA2-128f` signing consumes ≈ 92k
    /// SHA-256 compressions ≈ 380M 64-lane triples (≈ 292B IKNP OTs) — far
    /// beyond a practical wall-time budget; the SHA2 OT wiring is covered at
    /// bounded scale by `spdz_sha2_prf_sk_ot_two_party_matches_plaintext`
    /// (see `SECURITY.md` and `docs/DISTRIBUTED-FEASIBILITY.md`).
    #[test]
    #[ignore = "heavy: full SPDZ SLH-DSA-SHA2 signing (≈380M triples, ≈292B IKNP OTs via two-party OT); run with --release --ignored"]
    fn spdz_sign_sha2_full_ot_two_party_matches_single_holder() {
        let params = ParameterSet::Sha2_128f;
        let (seed, parsed, vk) = test_shares(params);
        let subset = [&parsed[0], &parsed[2]];
        let msg = b"full OT two-party SPDZ SLH-DSA-SHA2-128f";
        let out = spdz_sign_sha2_ot_two_party(&subset, msg, &[], None).expect("spdz ot sign");
        assert_eq!(out.signature.len(), params.signature_size());
        crate::inprocess::verify(params, &vk, msg, &out.signature)
            .expect("standard FIPS 205 verify");
        let plain = sig::sign(params, &seed, &vk, msg).expect("single-holder sign");
        assert_eq!(
            out.signature, plain,
            "SPDZ OT SHA2 signature must be bit-identical"
        );
        assert!(out.triples > 300_000_000, "got {} triples", out.triples);
    }

    #[test]
    fn spdz_prf_sk_opens_to_the_semi_honest_value() {
        // spdz_open on an honest single-permutation transcript returns the
        // same bytes as the semi-honest xor_open for a fresh PRF_sk.
        let (_, parsed, _) = test_shares(ParameterSet::Shake128f);
        let subset = [&parsed[0], &parsed[2]];
        let xor = shamir_to_xor_seed_shares(&subset).expect("xor shares");
        let dims = SlhDims::of(xor.params).expect("dims");
        let pk_seed = &xor.verification_key[..dims.n];
        let adrs = adrs_wots_prf(0, 0, 0, 0);
        let mut ctx = SpdzContext::generate(2, 0).expect("ctx");
        let bytes = spdz_prf_sk(HashSuite::Shake, pk_seed, &adrs, &xor.sk_seed, &mut ctx)
            .expect("spdz prf_sk");
        assert_eq!(bytes.len(), dims.n);
        assert!(!bytes.is_empty());
        let opened = spdz_open(&bytes, &mut ctx).expect("open");
        let mut beaver = StreamingBeaverSource::new(2).expect("beaver");
        let semi = mpc_prf_sk(HashSuite::Shake, pk_seed, &adrs, &xor.sk_seed, &mut beaver)
            .expect("semi prf_sk");
        assert_eq!(opened, xor_open(&semi));
    }

    #[test]
    fn spdz_pk_root_matches_the_verification_key_root() {
        let (_, parsed, vk) = test_shares(ParameterSet::Shake128f);
        let subset = [&parsed[0], &parsed[2]];
        let dims = SlhDims::of(ParameterSet::Shake128f).expect("dims");
        let root = spdz_pk_root(&subset).expect("spdz pk root");
        assert_eq!(root.len(), dims.n);
        assert_eq!(
            root.as_slice(),
            &vk[dims.n..2 * dims.n],
            "top-tree root must equal PK.root"
        );
    }

    /// SHA2 SPDZ PRF / F-chain / PRF_msg match the semi-honest MPC layer and
    /// the clear-text FIPS 205 SHA2 hashes for both SHA-2 instances
    /// (HMAC-SHA-256 at category 1, HMAC-SHA-512 + SHA-512 H/T at categories
    /// 3/5), and active tampering in a SHA-2 compression aborts with
    /// `MacCheckFailed`.
    #[test]
    fn spdz_sha2_prf_f_chain_prf_msg_match_semi_honest_and_tamper_aborts() {
        for params in [ParameterSet::Sha2_128f, ParameterSet::Sha2_192f] {
            let suite = params.hash_suite();
            let (seed, parsed, _) = test_shares(params);
            let subset = [&parsed[0], &parsed[2]];
            let xor = shamir_to_xor_seed_shares(&subset).expect("xor shares");
            let n = params.n();
            let pk_seed = &xor.verification_key[..n];
            let sk_seed = &seed[..n];
            let sk_prf = &seed[n..2 * n];
            let adrs = adrs_wots_prf(3, 42, 7, 11);
            let hash_adrs = adrs_wots_hash(3, 42, 7, 11, 0);

            // PRF(PK.seed, [SK.seed], ADRS) then a 5-step F chain.
            let mut ctx = SpdzContext::generate(2, 0).expect("spdz ctx");
            let sk = spdz_prf_sk(suite, pk_seed, &adrs, &xor.sk_seed, &mut ctx)
                .expect("spdz sha2 prf_sk");
            let chain = spdz_f_chain(suite, pk_seed, &hash_adrs, 0, 5, sk, &mut ctx)
                .expect("spdz sha2 f chain");
            let spdz_out = spdz_open(&chain, &mut ctx).expect("open");

            let mut beaver = StreamingBeaverSource::new(2).expect("beaver");
            let sk_sh = mpc_prf_sk(suite, pk_seed, &adrs, &xor.sk_seed, &mut beaver)
                .expect("semi sha2 prf_sk");
            assert_eq!(xor_open(&sk_sh), pub_f(suite, pk_seed, &adrs, sk_seed));
            let semi_out =
                mpc_f_chain_and_open(suite, pk_seed, &hash_adrs, 0, 5, sk_sh, &mut beaver)
                    .expect("semi chain");
            assert_eq!(
                spdz_out, semi_out,
                "{params:?} SPDZ SHA2 chain must match semi-honest"
            );
            let plain = pub_f_chain(
                suite,
                pk_seed,
                &hash_adrs,
                0,
                5,
                &pub_f(suite, pk_seed, &adrs, sk_seed),
            );
            assert_eq!(
                spdz_out, plain,
                "{params:?} SPDZ SHA2 chain must match FIPS 205"
            );

            // PRF_msg([SK.prf], PK.seed, msg).
            let msg = b"spdz sha2 prf_msg vector";
            let mut ctx = SpdzContext::generate(2, 0).expect("spdz ctx");
            let r = spdz_prf_msg(suite, &xor.sk_prf, pk_seed, msg, &mut ctx)
                .expect("spdz sha2 prf_msg");
            let mut beaver = StreamingBeaverSource::new(2).expect("beaver");
            let semi_r = crate::mpc_prf::mpc_prf_msg(suite, &xor.sk_prf, pk_seed, msg, &mut beaver)
                .expect("semi sha2 prf_msg");
            assert_eq!(r, semi_r, "{params:?} SPDZ PRF_msg must match semi-honest");
            assert_eq!(r, pub_prf_msg(suite, sk_prf, pk_seed, msg));

            // Active tampering in a SHA-2 compression aborts with MacCheckFailed.
            let mut ctx = SpdzContext::generate(2, 0).expect("spdz ctx");
            ctx.set_fault_injection(confium_tc::boolean_mpc::spdz::ActiveFaultInjection {
                target_gate: Some(5),
                flip_mask: 1 << 13,
                corrupt_party_mac: None,
            });
            let err = spdz_prf_sk(suite, pk_seed, &adrs, &xor.sk_seed, &mut ctx)
                .expect_err("tampered SHA-2 compression must abort");
            assert!(
                matches!(err, Error::MacCheckFailed { .. }),
                "{params:?} expected MacCheckFailed, got {err:?}"
            );
        }
    }

    /// One SHA2-128f FORS tree under SPDZ (127 SHA-256 compressions, ~520k
    /// authenticated triples) matches the semi-honest tree — selected leaf,
    /// authentication path and root — and a tampered compression aborts with
    /// `MacCheckFailed`. Run with `cargo test -p confium-tc-slh-dsa --release
    /// -- --ignored spdz_sha2_fors_tree`.
    #[test]
    #[ignore = "heavy: SHA2-128f FORS tree under SPDZ (~0.5M triples); run with --release --ignored"]
    fn spdz_sha2_fors_tree_matches_semi_honest_tree() {
        let params = ParameterSet::Sha2_128f;
        let (_, parsed, _) = test_shares(params);
        let subset = [&parsed[0], &parsed[2]];
        let xor = shamir_to_xor_seed_shares(&subset).expect("xor shares");
        let dims = SlhDims::of(xor.params).expect("dims");
        let pk_seed = &xor.verification_key[..dims.n];
        let tree_ctx = MpcTreeCtx {
            dims,
            pk_seed,
            sk_seed_shares: &xor.sk_seed,
        };
        let (idx_tree, idx_leaf) = (7u64, 3u32);
        let (tree_idx, selected_local) = (5u32, 17u32);

        let mut beaver = StreamingBeaverSource::new(2).expect("beaver");
        let semi = crate::mpc_prf::mpc_fors_tree(
            &tree_ctx,
            idx_tree,
            idx_leaf,
            tree_idx,
            selected_local,
            &mut beaver,
        )
        .expect("semi FORS tree");

        let mut ctx = SpdzContext::generate(2, 0).expect("ctx");
        let mut ws = Sha2Workspace::new();
        let spdz = spdz_fors_tree(
            &tree_ctx,
            idx_tree,
            idx_leaf,
            tree_idx,
            selected_local,
            &mut ctx,
            &mut ws,
        )
        .expect("spdz FORS tree");
        assert_eq!(spdz.selected_sk, semi.selected_sk);
        assert_eq!(spdz.auth, semi.auth);
        assert_eq!(spdz.root, semi.root);
        // 128f FORS tree: 1 permutation per selected leaf PRF and 2 SHA-256
        // compressions per sibling leaf (PRF + leaf F), 63 siblings.
        assert_eq!(ctx.triples_consumed(), 127 * 4_200);

        let mut ctx = SpdzContext::generate(2, 0).expect("ctx");
        ctx.set_fault_injection(confium_tc::boolean_mpc::spdz::ActiveFaultInjection {
            target_gate: Some(3 * 4_200 + 7),
            flip_mask: 1,
            corrupt_party_mac: None,
        });
        let mut ws = Sha2Workspace::new();
        let res = spdz_fors_tree(
            &tree_ctx,
            idx_tree,
            idx_leaf,
            tree_idx,
            selected_local,
            &mut ctx,
            &mut ws,
        );
        assert!(
            matches!(res, Err(Error::MacCheckFailed { .. })),
            "tampered FORS tree must abort with MacCheckFailed"
        );
    }

    /// One SHA2-128f XMSS layer under SPDZ (~4.2k SHA-256 compressions,
    /// ~17M authenticated triples): run with `cargo test -p
    /// confium-tc-slh-dsa --release -- --ignored spdz_sha2_xmss_layer`.
    #[test]
    #[ignore = "heavy: SHA2-128f XMSS layer under SPDZ (~17M triples); run with --release --ignored"]
    fn spdz_sha2_xmss_layer_matches_semi_honest_layer() {
        let params = ParameterSet::Sha2_128f;
        let (_, parsed, _) = test_shares(params);
        let subset = [&parsed[0], &parsed[2]];
        let xor = shamir_to_xor_seed_shares(&subset).expect("xor shares");
        let dims = SlhDims::of(xor.params).expect("dims");
        let pk_seed = &xor.verification_key[..dims.n];
        let msg = [0x42u8; 16];
        let (layer, idx_tree, idx_leaf) = (0u32, 7u64, 3u32);

        let tree_ctx = MpcTreeCtx {
            dims,
            pk_seed,
            sk_seed_shares: &xor.sk_seed,
        };
        let mut beaver = StreamingBeaverSource::new(2).expect("beaver");
        let (semi_sig, semi_root) =
            mpc_xmss_layer(&tree_ctx, layer, idx_tree, idx_leaf, &msg, &mut beaver)
                .expect("semi-honest layer");

        let out = spdz_xmss_layer(&subset, layer, idx_tree, idx_leaf, &msg).expect("spdz layer");
        assert_eq!(out.sig_and_auth, semi_sig, "sig+auth bytes must match");
        assert_eq!(out.root, semi_root, "XMSS root must match");
        assert!(out.triples > 10_000_000, "got {} triples", out.triples);
    }

    /// Full FIPS 205 SHA2-128f signature with every SPDZ-authenticated layer
    /// (~92k SHA-256 compressions, ~380M triples): run with `cargo test -p
    /// confium-tc-slh-dsa --release -- --ignored spdz_sign_sha2_full`.
    #[test]
    #[ignore = "heavy: full SPDZ SHA2-128f signing (~380M triples); run with --release --ignored"]
    fn spdz_sign_sha2_full_matches_single_holder() {
        let params = ParameterSet::Sha2_128f;
        let (seed, parsed, vk) = test_shares(params);
        let subset = [&parsed[0], &parsed[2]];
        let msg = b"full SPDZ SLH-DSA-SHA2-128f";
        let out = spdz_sign_sha2(&subset, msg, &[], None).expect("spdz sign");
        assert_eq!(out.signature.len(), params.signature_size());
        crate::inprocess::verify(params, &vk, msg, &out.signature)
            .expect("standard FIPS 205 verify");
        let plain = sig::sign(params, &seed, &vk, msg).expect("single-holder sign");
        assert_eq!(out.signature, plain, "SPDZ signature must be bit-identical");
    }

    /// The SPDZ PK.root derivation covers SHA2 parameter sets (#740).
    #[test]
    #[ignore = "heavy: SHA2-128f top XMSS tree under SPDZ (~17M triples); run with --release --ignored"]
    fn spdz_pk_root_sha2_matches_the_verification_key_root() {
        let params = ParameterSet::Sha2_128f;
        let (_, parsed, vk) = test_shares(params);
        let subset = [&parsed[0], &parsed[2]];
        let dims = SlhDims::of(params).expect("dims");
        let root = spdz_pk_root(&subset).expect("spdz pk root");
        assert_eq!(root.len(), dims.n);
        assert_eq!(root.as_slice(), &vk[dims.n..2 * dims.n]);
    }

    /// Two-party OT equivalents for the SHA2 sets (#767): fast input
    /// validation that rejects bad rosters / inputs before generating any OT
    /// preprocessing.
    #[test]
    fn spdz_sha2_ot_two_party_rejects_bad_inputs() {
        let params = ParameterSet::Sha2_128f;
        let (_, parsed, _) = test_shares(params);
        let subset = [&parsed[0], &parsed[2]];
        // Wrong opt_rand length is rejected before any MPC work.
        assert!(matches!(
            spdz_sign_sha2_internal_ot_two_party(&subset, b"msg", Some(&[0u8; 8])),
            Err(Error::RosterConfig(_))
        ));
        // Over-long FIPS 205 context is rejected at framing.
        assert!(matches!(
            spdz_sign_sha2_ot_two_party(&subset, b"msg", &[0u8; 256], None),
            Err(Error::RosterConfig(_))
        ));
        // A SHAKE roster is rejected by the SHA2 OT entry point (family check).
        let (_, shake_parsed, _) = test_shares(ParameterSet::Shake128f);
        let shake_subset = [&shake_parsed[0], &shake_parsed[2]];
        assert!(matches!(
            spdz_sign_sha2_internal_ot_two_party(&shake_subset, b"msg", None),
            Err(Error::RosterConfig(_))
        ));
        // Three-party rosters are rejected on every SHA2 OT entry point.
        let kp = sig::keygen(params).expect("keygen");
        let dealt = dealer_share(&kp.seed, &kp.verification_key, params, 3, 3).expect("deal");
        let parsed3: Vec<_> = dealt
            .shares
            .iter()
            .map(|b| parse_share(b).expect("parse"))
            .collect();
        let three: Vec<&PartyShare> = parsed3.iter().collect();
        assert!(matches!(
            spdz_sign_sha2_internal_ot_two_party(&three, b"msg", None),
            Err(Error::RosterConfig(_))
        ));
        assert!(matches!(
            spdz_sign_sha2_ot_two_party(&three, b"msg", &[], None),
            Err(Error::RosterConfig(_))
        ));
        assert!(matches!(
            spdz_xmss_layer_ot_two_party(&three, 0, 0, 0, &[0u8; 16]),
            Err(Error::RosterConfig(_))
        ));
        assert!(matches!(
            spdz_pk_root_ot_two_party(&three),
            Err(Error::RosterConfig(_))
        ));
    }

    /// OT two-party path for SHA2 (#767): one `spdz_prf_sk` (one SHA-256
    /// compression, 4,200 OT-generated 64-lane triples from
    /// `two_party_ot_context`) opened and compared against plaintext FIPS 205
    /// SHA2 `PRF`.
    #[test]
    #[ignore = "heavy: one OT-preprocessed SHA-256 compression (4,200 triples ≈ 3.2M IKNP OTs); run with -- --ignored"]
    fn spdz_sha2_prf_sk_ot_two_party_matches_plaintext() {
        let started = std::time::Instant::now();
        let params = ParameterSet::Sha2_128f;
        let suite = params.hash_suite();
        let (seed, parsed, _) = test_shares(params);
        let subset = [&parsed[0], &parsed[2]];
        let xor = shamir_to_xor_seed_shares(&subset).expect("xor shares");
        let dims = SlhDims::of(xor.params).expect("dims");
        let pk_seed = &xor.verification_key[..dims.n];
        let adrs = adrs_wots_prf(3, 42, 7, 11);
        let expected = pub_f(suite, pk_seed, &adrs, &seed[..dims.n]);

        let mut ctx = two_party_ot_context(2).expect("ot two-party ctx");
        let sk =
            spdz_prf_sk(suite, pk_seed, &adrs, &xor.sk_seed, &mut ctx).expect("ot sha2 prf_sk");
        let out = spdz_open(&sk, &mut ctx).expect("ot sha2 open");
        assert_eq!(out, expected, "OT-preprocessed SHA2 PRF output");
        assert_eq!(ctx.triples_consumed(), 4_200);
        eprintln!(
            "spdz_sha2_prf_sk_ot_two_party: 1 OT-preprocessed SHA-256 compression \
             (4200 consumed triples, 5120 generated) in {:.2} s",
            started.elapsed().as_secs_f64()
        );
    }
}
