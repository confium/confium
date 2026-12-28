//! Actively-secure SPDZ/TinyOT Boolean-MPC layer for SLH-DSA-SHAKE-* (#664).
//!
//! The semi-honest [`crate::mpc_prf`] prototype evaluates FIPS 205 SHAKE
//! primitives in Boolean MPC over XOR-additive shares. This module is the
//! **first distributed layer** from
//! `docs/DISTRIBUTED-FEASIBILITY.md`: one XMSS tree (the top hypertree layer
//! whose root is `PK.root`) evaluated on the shared SPDZ `GF(2^64)`
//! authenticated-lane layer (`confium_tc::boolean_mpc::spdz`) and the shared
//! authenticated `Keccak-f[1600]` permutation
//! (`confium_tc::boolean_mpc::spdz_keccak`).
//!
//! - **Authenticated SHAKE256.** Secret bytes are shared as authenticated
//!   lanes (`AuthLane`); public bytes enter as public lane shares; every
//!   `Keccak-f[1600]` permutation ends with a Fiat-Shamir batch MAC check and
//!   aborts with [`Error::MacCheckFailed`] on active tampering (`2^-64`
//!   soundness).
//! - **Chaining without opening.** `PRF(PK.seed, [SK.seed], ADRS)` produces
//!   authenticated shares of the WOTS+ secret; the `F` chain iterates
//!   directly on those authenticated shares and only the public chain
//!   endpoint (WOTS+ signature element / sibling public-key element) is
//!   opened, after its MAC check.
//! - **Public tree work.** The tree hashing above the opened WOTS+ public-key
//!   elements (`TREE` nodes) is a deterministic function of public data and
//!   runs in the clear, exactly as in the semi-honest prototype.
//!
//! Trust boundary: still an in-process simulator. Preprocessing (MAC key,
//! authenticated triples) comes from the OS RNG (trusted preprocessor); the
//! `SK.seed` input sharing is taken as given from the `GF(2^8)` Lagrange
//! conversion over the Dealer shares; there is no network round engine yet.
//! See `SECURITY.md` and `docs/DISTRIBUTED-FEASIBILITY.md`.

use confium_tc::boolean_mpc::BooleanMpcError;
use confium_tc::boolean_mpc::spdz::{AuthLane, SpdzContext};
use confium_tc::boolean_mpc::spdz_keccak;
use zeroize::Zeroize;

use crate::dealer::PartyShare;
use crate::error::{Error, Result};
use crate::mpc_prf::{
    MpcTreeCtx, ShakeDims, adrs_hash_tree, adrs_wots_hash, adrs_wots_pk, adrs_wots_prf,
    pub_f_chain, shake256_pub, shamir_to_xor_seed_shares, wots_digits,
};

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
            BooleanMpcError::MacCheckFailed => Error::MacCheckFailed,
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

/// Evaluate `SHAKE256(public_prefix || secret_middle || public_suffix, out_len)`
/// on SPDZ-authenticated lanes (single absorb block, word-aligned segments,
/// `out_len` a multiple of 8) and MAC-check the permutation.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] for unsupported segment layouts,
/// [`Error::MalformedShare`] on party-count mismatches, or propagates
/// [`SpdzContext`] gate errors and [`Error::MacCheckFailed`].
fn spdz_shake256_block(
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
        return Err(Error::RosterConfig(
            "SPDZ SHAKE256 single-block output exceeds the rate",
        ));
    }
    let data_len = public_prefix.len() + middle_len + public_suffix.len();
    if data_len + 1 > SHAKE256_RATE {
        return Err(Error::RosterConfig(
            "SPDZ SHAKE256 segments exceed one absorb block",
        ));
    }

    // Public contribution: prefix + suffix + pad10*1 (domain sep 0x1f).
    let mut pub_words = [0u64; SHAKE256_RATE / 8];
    for (i, &b) in public_prefix.iter().enumerate() {
        pub_words[i / 8] ^= u64::from(b) << ((i % 8) * 8);
    }
    let suffix_off = public_prefix.len() + middle_len;
    for (i, &b) in public_suffix.iter().enumerate() {
        let pos = suffix_off + i;
        pub_words[pos / 8] ^= u64::from(b) << ((pos % 8) * 8);
    }
    pub_words[data_len / 8] ^= 0x1fu64 << ((data_len % 8) * 8);
    pub_words[SHAKE256_RATE / 8 - 1] ^= 0x80u64 << 56;

    let mut states = vec![[AuthLane::default(); 25]; n];
    for (p, st) in states.iter_mut().enumerate() {
        for (j, &word) in pub_words.iter().enumerate() {
            st[j] = ctx.public_lane(p, word);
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
            for (p, share) in shares.iter().enumerate() {
                for (k, chunk) in share.as_chunks::<8>().0.iter().enumerate() {
                    let word = u64::from_le_bytes(*chunk);
                    let owned = ctx.authenticate_owned_lane(p, word)?;
                    let idx = base_word + k;
                    for (q, own_q) in owned.iter().enumerate() {
                        states[q][idx] = states[q][idx].xor(own_q);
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

    spdz_keccak::keccak_f1600(&mut states, ctx)?;
    // Batch MAC check per permutation: any tampered opened Beaver value in
    // this permutation aborts here.
    ctx.verify_mac_batch()?;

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

/// FIPS 205 `PRF(PK.seed, [SK.seed], ADRS)` over SPDZ-authenticated lanes:
/// returns authenticated shares of the `n`-byte `sk` value; nothing is opened.
///
/// # Errors
///
/// Propagates the authenticated sponge and preprocessing errors.
pub fn spdz_prf_sk(
    pk_seed: &[u8],
    adrs: &[u8; 32],
    sk_seed_shares: &[Vec<u8>],
    ctx: &mut SpdzContext,
) -> Result<AuthBytes> {
    let mut prefix = Vec::with_capacity(pk_seed.len() + 32);
    prefix.extend_from_slice(pk_seed);
    prefix.extend_from_slice(adrs);
    spdz_shake256_block(
        &prefix,
        Middle::Owned(sk_seed_shares),
        &[],
        pk_seed.len(),
        ctx,
    )
}

/// Evaluate `steps` consecutive applications of FIPS 205
/// `F(PK.seed, ADRS, [val])` on authenticated shares without opening any
/// intermediate chain value (`ADRS.hash_adrs` runs from `start` to
/// `start + steps - 1`).
///
/// # Errors
///
/// Returns [`Error::MalformedShare`] on a wrong chaining-value length or
/// propagates the authenticated sponge errors.
pub fn spdz_f_chain(
    pk_seed: &[u8],
    adrs_template: &[u8; 32],
    start: u32,
    steps: u32,
    mut val: AuthBytes,
    ctx: &mut SpdzContext,
) -> Result<AuthBytes> {
    if val.len() != pk_seed.len() {
        return Err(Error::MalformedShare("F chain value length mismatch"));
    }
    let mut adrs = *adrs_template;
    let mut prefix = vec![0u8; pk_seed.len() + 32];
    prefix[..pk_seed.len()].copy_from_slice(pk_seed);
    for j in start..(start + steps) {
        adrs[28..32].copy_from_slice(&j.to_be_bytes());
        prefix[pk_seed.len()..].copy_from_slice(&adrs);
        val = spdz_shake256_block(&prefix, Middle::Shared(&val), &[], pk_seed.len(), ctx)?;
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
    /// Authenticated 64-lane triples consumed (`600` per Keccak permutation).
    pub triples: usize,
}

impl SpdzXmssLayerOutput {
    /// Number of `Keccak-f[1600]` permutations evaluated under SPDZ.
    #[must_use]
    pub fn permutations(&self) -> usize {
        self.triples / TRIPLES_PER_PERMUTATION
    }
}

/// Evaluate one XMSS layer (`2^{h'}` WOTS+ leaves) of a SHAKE SLH-DSA
/// parameter set under SPDZ-authenticated Boolean MPC (#664).
///
/// Byte-for-byte identical to the semi-honest `mpc_prf::mpc_xmss_layer` for
/// the same key shares and inputs: the selected leaf's `WOTS+` signature
/// elements are opened after their MAC checks, sibling `WOTS+` chains are
/// open only at their public endpoints, and the tree hashing above the
/// opened public keys runs in the clear.
///
/// # Errors
///
/// Propagates share-list conversion errors, authenticated sponge errors, and
/// [`Error::MacCheckFailed`] on detected active corruption.
pub fn spdz_xmss_layer(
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
    let mut ctx = SpdzContext::generate(xor_shares.sk_seed.len(), 0)?;
    let (sig_and_auth, root) =
        spdz_xmss_layer_with_ctx(&tree, layer, idx_tree, idx_leaf, msg_n, &mut ctx)?;
    Ok(SpdzXmssLayerOutput {
        sig_and_auth,
        root,
        triples: ctx.triples_consumed(),
    })
}

/// Run one authenticated XMSS layer against an existing [`SpdzContext`]
/// (shared by [`spdz_xmss_layer`] and the top-layer signing hook in
/// [`crate::mpc_prf`]).
///
/// # Errors
///
/// Propagates authenticated sponge errors and [`Error::MacCheckFailed`].
pub(crate) fn spdz_xmss_layer_with_ctx(
    tree: &MpcTreeCtx<'_>,
    layer: u32,
    idx_tree: u64,
    idx_leaf: u32,
    msg_n: &[u8],
    ctx: &mut SpdzContext,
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
                let sk = spdz_prf_sk(pk_seed, &prf_adrs, tree.sk_seed_shares, ctx)?;
                let hash_adrs = adrs_wots_hash(layer, idx_tree, leaf, c as u32, 0);
                // Open ONLY the public WOTS+ signature element F^d(sk).
                let sig_chain = spdz_f_chain(pk_seed, &hash_adrs, 0, d, sk, ctx)?;
                let sig_elem = spdz_open(&sig_chain, ctx)?;
                let pk_elem = pub_f_chain(pk_seed, &hash_adrs, d, 15 - d, &sig_elem);
                wots_sig.extend_from_slice(&sig_elem);
                pk_inputs.extend_from_slice(&pk_elem);
            }
        } else {
            // Sibling leaf: iterate all 15 F steps inside MPC — open only the
            // public WOTS+ public-key element.
            for c in 0..dims.wots_len {
                let prf_adrs = adrs_wots_prf(layer, idx_tree, leaf, c as u32);
                let sk = spdz_prf_sk(pk_seed, &prf_adrs, tree.sk_seed_shares, ctx)?;
                let hash_adrs = adrs_wots_hash(layer, idx_tree, leaf, c as u32, 0);
                let pk_chain = spdz_f_chain(pk_seed, &hash_adrs, 0, 15, sk, ctx)?;
                let pk_elem = spdz_open(&pk_chain, ctx)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dealer::{dealer_share, parse_share};
    use crate::mpc_prf::{
        StreamingBeaverSource, mpc_f_chain_and_open, mpc_prf_sk, mpc_xmss_layer, xor_open,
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
        let dims = ShakeDims::of(xor.params).expect("dims");
        let pk_seed = &xor.verification_key[..dims.n];
        let adrs = adrs_wots_prf(3, 42, 7, 11);
        let hash_adrs = adrs_wots_hash(3, 42, 7, 11, 0);

        // SPDZ path: PRF(PK.seed, [SK.seed], ADRS) then a 5-step F chain,
        // opening only the endpoint.
        let mut ctx = SpdzContext::generate(2, 0).expect("spdz ctx");
        let sk = spdz_prf_sk(pk_seed, &adrs, &xor.sk_seed, &mut ctx).expect("spdz prf_sk");
        let chain = spdz_f_chain(pk_seed, &hash_adrs, 0, 5, sk, &mut ctx).expect("spdz f chain");
        let spdz_out = spdz_open(&chain, &mut ctx).expect("open");
        assert_eq!(ctx.triples_consumed(), 6 * TRIPLES_PER_PERMUTATION);

        // Semi-honest reference for the same inputs.
        let mut beaver = StreamingBeaverSource::new(2).expect("beaver");
        let sk_sh = mpc_prf_sk(pk_seed, &adrs, &xor.sk_seed, &mut beaver).expect("prf_sk");
        let semi_out =
            mpc_f_chain_and_open(pk_seed, &hash_adrs, 0, 5, sk_sh, &mut beaver).expect("chain");
        assert_eq!(
            spdz_out, semi_out,
            "SPDZ chain endpoint must match semi-honest"
        );

        // Active tampering in the second permutation aborts with MacCheckFailed.
        let mut ctx = SpdzContext::generate(2, 0).expect("spdz ctx");
        ctx.set_fault_injection(confium_tc::boolean_mpc::spdz::ActiveFaultInjection {
            target_gate: Some(TRIPLES_PER_PERMUTATION),
            flip_mask: 1 << 13,
        });
        let sk = spdz_prf_sk(pk_seed, &adrs, &xor.sk_seed, &mut ctx).expect("first perm honest");
        let err = spdz_f_chain(pk_seed, &hash_adrs, 0, 1, sk, &mut ctx)
            .expect_err("tampered permutation must abort");
        assert!(
            matches!(err, Error::MacCheckFailed),
            "expected MacCheckFailed, got {err:?}"
        );
    }

    #[test]
    fn spdz_xmss_layer_matches_semi_honest_layer() {
        let (_, parsed, _) = test_shares(ParameterSet::Shake128f);
        let subset = [&parsed[0], &parsed[2]];
        let xor = shamir_to_xor_seed_shares(&subset).expect("xor shares");
        let dims = ShakeDims::of(xor.params).expect("dims");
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
    fn spdz_prf_sk_opens_to_the_semi_honest_value() {
        // spdz_open on an honest single-permutation transcript returns the
        // same bytes as the semi-honest xor_open for a fresh PRF_sk.
        let (_, parsed, _) = test_shares(ParameterSet::Shake128f);
        let subset = [&parsed[0], &parsed[2]];
        let xor = shamir_to_xor_seed_shares(&subset).expect("xor shares");
        let dims = ShakeDims::of(xor.params).expect("dims");
        let pk_seed = &xor.verification_key[..dims.n];
        let adrs = adrs_wots_prf(0, 0, 0, 0);
        let mut ctx = SpdzContext::generate(2, 0).expect("ctx");
        let bytes = spdz_prf_sk(pk_seed, &adrs, &xor.sk_seed, &mut ctx).expect("spdz prf_sk");
        assert_eq!(bytes.len(), dims.n);
        assert!(!bytes.is_empty());
        let opened = spdz_open(&bytes, &mut ctx).expect("open");
        let mut beaver = StreamingBeaverSource::new(2).expect("beaver");
        let semi = mpc_prf_sk(pk_seed, &adrs, &xor.sk_seed, &mut beaver).expect("semi prf_sk");
        assert_eq!(opened, xor_open(&semi));
    }
}
