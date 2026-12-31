//! n-party (`n >= 3`) authenticated OT preprocessing: Beaver triples and
//! daBits generated from the pairwise OT stack (#738).
//!
//! [`super::ot`] removes the trusted preprocessor for **two** parties only:
//! its [`SpdzContext::from_preprocessed_two_party`] and
//! [`ZqContext::from_preprocessed_two_party`] constructors accept `n = 2`
//! material, so for `n >= 3` the SPDZ contexts still took triples and daBits
//! from the OS-RNG trusted preprocessor. This module closes that gap with an
//! n-party (MASCOT/TinyOT-style) authenticated preprocessing protocol whose
//! only cryptographic building blocks are the pairwise primitives of
//! [`super::ot`]: Chou–Orlandi base OT over P-256, IKNP OT extension with
//! the ALSZ15 malicious-receiver consistency check, and correlated/random OT.
//!
//! # What is generated
//!
//! One [`NPartyPreprocessing`] bundle for `n >= 3` parties holds, under one
//! degree-1 Shamir Boolean MAC key (`GF(2^64)`, evaluation points
//! `X_p = p + 1`) and one degree-1 Shamir `Z_q` MAC key:
//!
//! - per-party 64-lane Boolean Beaver triples in the
//!   [`super::spdz::AuthLaneBeaverShare`] layout ([`NPartyPreprocessing::party_triples`]);
//! - per-party authenticated daBits valid in both MAC domains
//!   ([`NPartyPreprocessing::party_dabits`]: a Boolean
//!   [`super::ot::AuthBitShare`] plus a `Z_q` [`super::zq_spdz::ZqAuth`]);
//! - the per-party degree-1 alpha shares
//!   ([`NPartyPreprocessing::boolean_alpha_shares`] /
//!   [`NPartyPreprocessing::zq_alpha_shares`]).
//!
//! [`NPartyPreprocessing::spdz_context`] and
//! [`NPartyPreprocessing::zq_context`] build the n-party
//! [`super::spdz::SpdzContext`] / [`super::zq_spdz::ZqContext`] from the
//! bundle ([`SpdzContext::from_preprocessed`] /
//! [`ZqContext::from_preprocessed`]), the n-party analogues of
//! `from_preprocessed_two_party`.
//!
//! # Protocol layers
//!
//! The protocol is driven in-process (as in the two-party helpers); every
//! cross-party step is one of the serializable message types below, and the
//! per-party outputs depend only on that party's secrets and the OT/resharing
//! messages it receives.
//!
//! 1. **Pairwise extended OT.** Every ordered pair `(sender, receiver)` runs
//!    one IKNP instance over `κ` base OTs with explicit sender message pairs
//!    and receiver choice bits ([`pairwise_ot_exchange`], serialized as
//!    [`PairwiseOtRound`] carrying the same [`IkmpMsg1`]..[`IkmpMsg4`] rounds
//!    as the two-party stack). The ALSZ15 consistency check rejects a
//!    malicious IKNP receiver; the sender attributes the rejection to that
//!    receiver (`NPartyOtError::Abort { parties: [receiver] }`). Internally
//!    the simulator runs long pairwise exchanges in independent IKNP chunks
//!    across worker threads, so transient OT buffers stay bounded; the
//!    serializable round messages are unchanged.
//! 2. **n-party authenticated bits (TinyOT-style, additive MAC).** Party `p`
//!    holds an additive key share `Δ_p` (global `α = XOR_p Δ_p`) and a
//!    random value share bit `x_p` per bit. For each ordered pair
//!    `sender → receiver` the sender runs a COT with correlation `Δ_sender`
//!    and messages `(a, a ⊕ Δ_sender)`, and the receiver chooses its own
//!    bit `x_receiver`; the sender adds its masks `a`, the receiver adds the
//!    masked values, and the diagonal term `x_p·Δ_p` is local. The resulting
//!    additive MAC shares satisfy `XOR_p m_p = α·x`.
//! 3. **n-party Boolean AND.** GMW bit shares `c_p = a_p b_p ⊕ Σ_{i≠p} a_p b_i`
//!    (each cross term `a_p b_i` delivered by a 1-out-of-2 OT from `i` with
//!    the receiver's choice `a_p`), and MAC shares of `c` obtained by
//!    multiplying `[αa]`'s additive shares with `b` through the same
//!    pairwise OT: `XOR_p m_p^c = (XOR_p m_p^a)(XOR_p b_p) = α·a b`.
//! 4. **n-party daBits.** The Boolean half is an authenticated bit from
//!    layer 2. The arithmetic value shares over `Z_q` and the additive
//!    `Z_q` MAC shares are produced by a prefix-XOR bit-to-arithmetic
//!    conversion: `E^{(p+1)} = E^{(p)} ⊕ d_{p+1} = E^{(p)} + d_{p+1} −
//!    2·E^{(p)}·d_{p+1}`, with each product `E^{(p)}·d_{p+1}` (value and
//!    `Z_q` MAC) delivered by pairwise 1-out-of-2 COTs to party `p + 1` who
//!    holds the bit `d_{p+1}`. At the end `Σ_p a_p = d (mod q)` and
//!    `Σ_p M_p = α_q·d (mod q)` for the additive `Z_q` key shares `Δq_p`.
//! 5. **Resharing to the degree-1 layouts.** The SPDZ contexts authenticate
//!    MAC shares as degree-1 Shamir evaluations at `X_p = p + 1`. Every
//!    additive key/MAC share vector is reshared by each party `q` sampling
//!    random affine polynomials `f_{q,k}(X) = y_{q,k} ⊕ s_{q,k}·X` (Z_q:
//!    `+`), broadcasting a SHAKE256 commitment to its evaluation matrix and
//!    sending each party `p` the evaluations `f_{q,k}(X_p)` over a private
//!    channel. The receiver sums the evaluations, obtaining a degree-1
//!    evaluation of `Σ_q y_{q,k}` with slope `Σ_q s_{q,k}`. The
//!    serializable resharing messages are [`ReshareCommitMsg`],
//!    [`ReshareEvalMsg`] and [`ReshareOpenMsg`]; [`resolve_reshare_dispute`]
//!    identifies a party whose committed resharing vector is not affine in
//!    `X_p`, fails to match its commitment, or differs from what a recipient
//!    received.
//!
//! # Active-security behaviour
//!
//! - A malicious IKNP receiver is rejected by the sender's ALSZ15 check and
//!   identified ([`NPartyFaultInjection::tamper_iknp_receiver`] exercises
//!   this path).
//! - **Pre-reshare additive consistency check.** Before any resharing, the
//!   generated additive shares are checked in both MAC domains: every
//!   authenticated bit and daBit must satisfy the additive MAC relation under
//!   the XOR/`Z_q`-sum of the parties' key shares, the Boolean AND value
//!   relation `c = a ∧ b` must hold, and the Boolean and `Z_q` daBit halves
//!   must agree. A party that deviates in the additive/OT phase — e.g. uses
//!   OT choices other than its declared value shares
//!   ([`NPartyFaultInjection::deviating_choices`]) — makes the check fail
//!   and is named in [`NPartyOtError::Abort`] through the additive dispute
//!   evidence: the simulator resolves the dispute by comparing each
//!   receiver's opened OT choice bits with its declared value shares (the
//!   pairwise transcript opening a deployed protocol obtains from the sender
//!   masks and receiver messages). The abort is therefore attributable
//!   before any material is reshared or consumed; when the evidence does not
//!   single out a party the abort carries an empty party list.
//! - A single corrupted final MAC share makes the subsequent
//!   [`super::spdz::SpdzContext::verify_mac_batch`] /
//!   [`super::zq_spdz::ZqContext::verify_mac_batch`] abort with
//!   `MacCheckFailed { parties }` / `ZqMacCheckFailed { parties }`,
//!   identifying the corrupt share for `n >= 3` through the degree-1
//!   Reed-Solomon MAC check.
//! - Cheating in the resharing sub-protocol is exposed by
//!   [`resolve_reshare_dispute`] using the parties' commitments and
//!   openings (the opening is only needed after an abort); the generator
//!   runs that check over the resharing transcript before exporting a
//!   bundle, so a dishonest resharer is named in [`NPartyOtError::Abort`],
//!   and [`NPartyPreprocessing::dispute_resharing`] re-checks a bundle's
//!   transcript.
//!
//! # Caveats and remaining scope
//!
//! - Like the two-party helpers this is an **in-process simulator**: one
//!   process holds every party's view, the pairwise channels are modelled as
//!   direct delivery, and the resharing eval messages must be carried over
//!   authenticated private channels in a deployment. Only the IKNP round
//!   messages and the resharing messages are exposed as serializable wire
//!   objects; the two-party protocol has a per-party transport driver in
//!   [`super::ot_transport`]. The additive-phase dispute is resolved directly
//!   from the simulator's views, whereas a deployment carries the pairwise
//!   transcript opening (sender masks, receiver received messages, and
//!   commitments to the declared value shares) over its dispute channel. A
//!   networked session driver (e.g. for the ML-DSA session scheme) can route
//!   the OT and resharing messages, but is not wired here yet.
//! - The degree-1 Shamir MAC layout is inherited from `spdz`/`zq_spdz`: it
//!   gives single-corrupt-share identification for `n >= 3`, but the global
//!   key is recoverable from any two shares, so — as for the trusted
//!   preprocessor — secrecy holds against a single corrupt party, not
//!   colluding pairs.
//! - The pre-reshare check catches additive-phase deviations before the
//!   material leaves preprocessing. If a corrupted bundle is nevertheless
//!   consumed (e.g. a party hands out a blob whose reshared MAC shares lie on
//!   a line with the wrong constant term), the online batch MAC check still
//!   aborts but is unattributable (`parties: []`): every reshared share lies
//!   on the same wrong line, and attributing it needs the additive-phase
//!   transcript opening carried through a dispute round. Soundness on the
//!   honest path still rests on the online batch MAC check when the material
//!   is consumed (there is no separate "sacrifice" check over the generated
//!   triples beyond the linear MAC consistency check).
//! - Scope: Boolean `GF(2^64)` 64-lane triples and Boolean + `Z_q` daBits
//!   for any `n >= 3`; the daBit modulus must be odd, at least 3, and
//!   greater than `n` (distinct evaluation points; a prime `q` is required
//!   for `Z_q` cheater identification).

use serde::{Deserialize, Serialize};
use shake::digest::{ExtendableOutput as _, Update as _, XofReader as _};
use zeroize::Zeroize;

use super::ot::{
    AuthBitShare, AuthDaBitShare, IkmpMsg1, IkmpMsg2, IkmpMsg3, IkmpMsg4, IkmpReceiver, IkmpSender,
    MIN_IKNP_OTS,
};
use super::ot_error::OtError;
use super::spdz::{AuthLane, AuthLaneBeaverShare, SpdzContext, gf2_64_inv, gf2_64_mul};
use super::zq_spdz::{ZqAuth, ZqContext, add_mod as zq_add, mul_mod as zq_mul, sub_mod as zq_sub};

/// Minimum number of parties for n-party authenticated OT preprocessing.
pub const MIN_N_PARTIES: usize = 3;

/// Byte length of a `GF(2^64)` field element in the pairwise exchanges.
const BOOL_ELEM_BYTES: usize = 8;
/// Byte length of a `Z_q` field element in the pairwise exchanges.
const ZQ_ELEM_BYTES: usize = 4;
/// Number of lanes packed into one [`AuthLane`] word.
const LANES: usize = 64;
/// Size in bytes of a resharing commitment digest.
pub const RESHARE_COMMIT_BYTES: usize = 32;

/// Per-party bit-share matrix (`[party][bit]`).
type PartyBits = Vec<Vec<bool>>;
/// Per-party `GF(2^64)` MAC-share matrix (`[party][element]`).
type PartyBoolMacs = Vec<Vec<u64>>;
/// Per-party `Z_q` share matrix (`[party][element]`).
type PartyZqShares = Vec<Vec<u32>>;

/// Errors returned by the n-party authenticated OT preprocessing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NPartyOtError {
    /// Fewer than [`MIN_N_PARTIES`] parties were requested.
    #[error("n-party OT preprocessing requires at least {min} parties, got {got}")]
    TooFewParties {
        /// Minimum party count.
        min: usize,
        /// Party count supplied.
        got: usize,
    },
    /// A parameter or message shape was invalid.
    #[error("invalid n-party preprocessing input: {0}")]
    InvalidInput(&'static str),
    /// The OS randomness source failed.
    #[error("n-party preprocessing randomness unavailable: {0}")]
    Randomness(String),
    /// The underlying two-party OT layer failed.
    #[error("pairwise OT layer error: {0}")]
    Ot(OtError),
    /// Active corruption was detected; `parties` lists the identified
    /// offenders (empty when the fault cannot be attributed to a party).
    #[error("n-party OT preprocessing aborted: active corruption detected (parties {parties:?})")]
    Abort {
        /// Offending party indices, ascending.
        parties: Vec<usize>,
    },
}

impl From<OtError> for NPartyOtError {
    fn from(error: OtError) -> Self {
        Self::Ot(error)
    }
}

/// Result alias for the n-party OT preprocessing primitives.
pub type NpResult<T> = std::result::Result<T, NPartyOtError>;

/// Fault-injection hooks for active-security tests of the n-party protocol,
/// in the style of [`super::spdz::ActiveFaultInjection`] and
/// [`super::zq_spdz::ZqFaultInjection`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NPartyFaultInjection {
    /// Ordered pair `(sender, receiver)` whose IKNP round-3 message is
    /// corrupted by the receiver before the sender runs the ALSZ15 check
    /// (models a malicious IKNP receiver).
    pub tamper_iknp_receiver: Option<(usize, usize)>,
    /// Party whose pairwise-OT choice vector is replaced by a random vector
    /// in the authenticated-bit and AND exchanges (models an OT receiver
    /// that does not use its declared value shares).
    pub deviating_choices: Option<usize>,
    /// `(sender, recipient)` pair whose resharing evaluation message is
    /// altered after the sender committed to it (models a resharer that
    /// sends a non-committed evaluation).
    pub tamper_reshare_eval: Option<(usize, usize)>,
}

fn fill_random(out: &mut [u8]) -> NpResult<()> {
    getrandom::fill(out).map_err(|e| NPartyOtError::Randomness(e.to_string()))
}

fn random_u32() -> NpResult<u32> {
    let mut buf = [0u8; 4];
    fill_random(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

/// `count` uniform 64-bit values from a single OS-RNG read.
fn random_u64s(count: usize) -> NpResult<Vec<u64>> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let mut raw = vec![0u8; count * 8];
    fill_random(&mut raw)?;
    let out: Vec<u64> = raw
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| u64::from_le_bytes(*c))
        .collect();
    raw.zeroize();
    Ok(out)
}

/// Uniform element of `Z_q` by rejection sampling (no modulo bias).
fn random_mod(q: u32) -> NpResult<u32> {
    debug_assert!(q > 0);
    let zone = (u32::MAX / q) * q;
    loop {
        let v = random_u32()?;
        if v < zone {
            return Ok(v % q);
        }
    }
}

/// `count` uniform elements of `Z_q` by rejection sampling (no modulo bias),
/// drawn from batched OS-RNG reads.
fn random_mods(count: usize, q: u32) -> NpResult<Vec<u32>> {
    debug_assert!(q > 0);
    let zone = (u32::MAX / q) * q;
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        let want = count - out.len();
        let mut raw = vec![0u8; want * 4];
        fill_random(&mut raw)?;
        for chunk in raw.as_chunks::<4>().0 {
            let v = u32::from_le_bytes(*chunk);
            if v < zone {
                out.push(v % q);
                if out.len() == count {
                    break;
                }
            }
        }
        raw.zeroize();
    }
    Ok(out)
}

fn random_bits(count: usize) -> NpResult<Vec<bool>> {
    let mut packed = vec![0u8; count.div_ceil(8)];
    fill_random(&mut packed)?;
    Ok((0..count)
        .map(|i| (packed[i / 8] >> (i % 8)) & 1 == 1)
        .collect())
}

fn read_u64(msg: &[u8]) -> NpResult<u64> {
    msg.try_into()
        .map(u64::from_le_bytes)
        .map_err(|_| NPartyOtError::InvalidInput("bad 64-bit pairwise-OT payload"))
}

fn read_u32(msg: &[u8]) -> NpResult<u32> {
    msg.try_into()
        .map(u32::from_le_bytes)
        .map_err(|_| NPartyOtError::InvalidInput("bad 32-bit pairwise-OT payload"))
}

fn party_point(p: usize) -> u64 {
    p as u64 + 1
}

fn pack_bits(bits: &[bool]) -> u64 {
    let mut word = 0u64;
    for (lane, &bit) in bits.iter().enumerate() {
        if bit {
            word |= 1u64 << lane;
        }
    }
    word
}

/// Serializable IKNP round messages of one ordered pairwise extended-OT
/// instance: `sender` is the future OT sender (IKNP sender, base-OT receiver)
/// and `receiver` the future OT receiver (IKNP receiver, base-OT sender).
///
/// In a networked driver `msg1` and `msg3` travel receiver → sender and
/// `msg2` and `msg4` sender → receiver; the four payloads are the same
/// [`IkmpMsg1`]..[`IkmpMsg4`] structures the two-party API exposes.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairwiseOtRound {
    /// Future OT sender (IKNP sender) party index.
    pub sender: usize,
    /// Future OT receiver (IKNP receiver) party index.
    pub receiver: usize,
    /// IKNP round 1: receiver → sender.
    pub msg1: IkmpMsg1,
    /// IKNP round 2: sender → receiver.
    pub msg2: IkmpMsg2,
    /// IKNP round 3: receiver → sender.
    pub msg3: IkmpMsg3,
    /// IKNP round 4: sender → receiver.
    pub msg4: IkmpMsg4,
}

/// Run one ordered pairwise extended 1-out-of-2 OT instance (`l_bytes`-byte
/// messages, sender-supplied `pairs`, receiver-supplied secret `choices`),
/// returning the serializable IKNP round messages and the receiver's chosen
/// messages. Identical in behaviour to [`super::ot::extend_ot_with_choices`]
/// with explicit choice bits; requests shorter than [`MIN_IKNP_OTS`] are
/// padded with random OTs and the padding is truncated from the output.
///
/// # Errors
///
/// Returns [`NPartyOtError::InvalidInput`] for a choice-length mismatch,
/// [`NPartyOtError::Ot`] on a malformed OT payload, or
/// [`NPartyOtError::Abort`] with `[receiver]` when the sender's ALSZ15
/// consistency check rejects the receiver's round-3 message.
pub fn pairwise_ot_exchange(
    sender: usize,
    receiver: usize,
    l_bytes: usize,
    pairs: &[(Vec<u8>, Vec<u8>)],
    choices: &[bool],
) -> NpResult<(PairwiseOtRound, Vec<Vec<u8>>)> {
    run_pairwise_ot(
        sender,
        receiver,
        l_bytes,
        pairs,
        choices,
        &NPartyFaultInjection::default(),
    )
}

fn run_pairwise_ot(
    sender: usize,
    receiver: usize,
    l_bytes: usize,
    pairs: &[(Vec<u8>, Vec<u8>)],
    choices: &[bool],
    faults: &NPartyFaultInjection,
) -> NpResult<(PairwiseOtRound, Vec<Vec<u8>>)> {
    let n_ots = pairs.len();
    if choices.len() != n_ots {
        return Err(NPartyOtError::InvalidInput(
            "pairwise OT choice vector length mismatch",
        ));
    }
    let total = n_ots.max(MIN_IKNP_OTS);
    let mut padded_pairs = pairs.to_vec();
    let mut padded_choices = choices.to_vec();
    for _ in n_ots..total {
        let mut m0 = vec![0u8; l_bytes];
        let mut m1 = vec![0u8; l_bytes];
        fill_random(&mut m0)?;
        fill_random(&mut m1)?;
        padded_pairs.push((m0, m1));
        let mut bit = [0u8; 1];
        fill_random(&mut bit)?;
        padded_choices.push(bit[0] & 1 == 1);
    }
    let (mut receiver_state, msg1) =
        IkmpReceiver::start_with_choices(total, l_bytes, padded_choices)?;
    let (mut sender_state, msg2) = IkmpSender::start(total, l_bytes, &msg1)?;
    let mut msg3 = receiver_state.handle_msg2(&msg2)?;
    if faults.tamper_iknp_receiver == Some((sender, receiver)) {
        // Malicious IKNP receiver: corrupt a bit of the first `u` column
        // (an inconsistent implicit choice vector), which the sender's
        // ALSZ15 consistency check rejects for every choice of `s`.
        if let Some(byte) = msg3.u_cols.first_mut().and_then(|col| col.first_mut()) {
            *byte ^= 1;
        } else {
            return Err(NPartyOtError::InvalidInput("empty IKNP u column"));
        }
    }
    // A round-3 message that fails the ALSZ15 consistency check (or any
    // other validation) was produced by the receiver; attribute the abort to
    // it.
    sender_state
        .handle_msg3(&msg3)
        .map_err(|_| NPartyOtError::Abort {
            parties: vec![receiver],
        })?;
    let msg4 = sender_state.mask(&padded_pairs)?;
    let mut messages = receiver_state.decrypt(&msg4)?;
    messages.truncate(n_ots);
    Ok((
        PairwiseOtRound {
            sender,
            receiver,
            msg1,
            msg2,
            msg3,
            msg4,
        },
        messages,
    ))
}

/// Number of extended OTs per independent IKNP chunk in the internal
/// additive-phase pairwise exchanges (`1024` 64-lane words, the scale of the
/// two-party triple batches). Chunks run concurrently so transient IKNP
/// buffers stay bounded and long exchanges use every core.
const OT_CHUNK_OTS: usize = 1 << 18;
/// Maximum worker threads for one chunked pairwise exchange.
const OT_MAX_THREADS: usize = 8;

/// One IKNP instance over `pairs` (`>= MIN_IKNP_OTS` OTs), without cloning
/// the sender's message pairs, returning the receiver's chosen messages.
/// `tamper` corrupts round 3 like
/// [`NPartyFaultInjection::tamper_iknp_receiver`].
fn run_pairwise_ot_iknp(
    receiver: usize,
    l_bytes: usize,
    pairs: &[(Vec<u8>, Vec<u8>)],
    choices: &[bool],
    tamper: bool,
) -> NpResult<Vec<Vec<u8>>> {
    let n_ots = pairs.len();
    if choices.len() != n_ots {
        return Err(NPartyOtError::InvalidInput(
            "pairwise OT choice vector length mismatch",
        ));
    }
    let (mut receiver_state, msg1) =
        IkmpReceiver::start_with_choices(n_ots, l_bytes, choices.to_vec())?;
    let (mut sender_state, msg2) = IkmpSender::start(n_ots, l_bytes, &msg1)?;
    let mut msg3 = receiver_state.handle_msg2(&msg2)?;
    if tamper {
        if let Some(byte) = msg3.u_cols.first_mut().and_then(|col| col.first_mut()) {
            *byte ^= 1;
        } else {
            return Err(NPartyOtError::InvalidInput("empty IKNP u column"));
        }
    }
    sender_state
        .handle_msg3(&msg3)
        .map_err(|_| NPartyOtError::Abort {
            parties: vec![receiver],
        })?;
    let msg4 = sender_state.mask(pairs)?;
    Ok(receiver_state.decrypt(&msg4)?)
}

/// Run one ordered pairwise OT exchange over a slice shorter than
/// [`MIN_IKNP_OTS`] by padding with random OTs (truncated from the output),
/// matching [`run_pairwise_ot`]'s behaviour without building a
/// [`PairwiseOtRound`].
fn run_pairwise_ot_short(
    receiver: usize,
    l_bytes: usize,
    pairs: &[(Vec<u8>, Vec<u8>)],
    choices: &[bool],
    tamper: bool,
) -> NpResult<Vec<Vec<u8>>> {
    let n_ots = pairs.len();
    if choices.len() != n_ots {
        return Err(NPartyOtError::InvalidInput(
            "pairwise OT choice vector length mismatch",
        ));
    }
    let total = n_ots.max(MIN_IKNP_OTS);
    let mut padded_pairs = pairs.to_vec();
    let mut padded_choices = choices.to_vec();
    for _ in n_ots..total {
        let mut m0 = vec![0u8; l_bytes];
        let mut m1 = vec![0u8; l_bytes];
        fill_random(&mut m0)?;
        fill_random(&mut m1)?;
        padded_pairs.push((m0, m1));
        let mut bit = [0u8; 1];
        fill_random(&mut bit)?;
        padded_choices.push(bit[0] & 1 == 1);
    }
    let mut messages =
        run_pairwise_ot_iknp(receiver, l_bytes, &padded_pairs, &padded_choices, tamper)?;
    messages.truncate(n_ots);
    Ok(messages)
}

/// Worker result slots of [`run_pairwise_ot_chunked`].
type PairwiseOtChunkResults = std::sync::Mutex<Vec<Option<NpResult<Vec<Vec<u8>>>>>>;

/// Chunked, parallel form of [`run_pairwise_ot`] used by the internal
/// additive-phase exchanges: splits the request into independent IKNP chunks
/// of at most [`OT_CHUNK_OTS`] OTs and concatenates the receiver's chosen
/// messages in order. The first chunk carries the `tamper_iknp_receiver`
/// fault when it targets this ordered pair.
fn run_pairwise_ot_chunked(
    sender: usize,
    receiver: usize,
    l_bytes: usize,
    pairs: &[(Vec<u8>, Vec<u8>)],
    choices: &[bool],
    faults: &NPartyFaultInjection,
) -> NpResult<Vec<Vec<u8>>> {
    run_pairwise_ot_chunked_sized(
        sender,
        receiver,
        l_bytes,
        pairs,
        choices,
        faults,
        OT_CHUNK_OTS,
    )
}

/// [`run_pairwise_ot_chunked`] with an explicit chunk size (the tests use a
/// small chunk to exercise the concurrent path at bounded scale).
fn run_pairwise_ot_chunked_sized(
    sender: usize,
    receiver: usize,
    l_bytes: usize,
    pairs: &[(Vec<u8>, Vec<u8>)],
    choices: &[bool],
    faults: &NPartyFaultInjection,
    chunk_ots: usize,
) -> NpResult<Vec<Vec<u8>>> {
    let n_ots = pairs.len();
    if choices.len() != n_ots {
        return Err(NPartyOtError::InvalidInput(
            "pairwise OT choice vector length mismatch",
        ));
    }
    let chunk_ots = chunk_ots.max(MIN_IKNP_OTS);
    let tamper = faults.tamper_iknp_receiver == Some((sender, receiver));
    if n_ots <= chunk_ots {
        if n_ots >= MIN_IKNP_OTS {
            return run_pairwise_ot_iknp(receiver, l_bytes, pairs, choices, tamper);
        }
        return run_pairwise_ot_short(receiver, l_bytes, pairs, choices, tamper);
    }
    let n_chunks = n_ots.div_ceil(chunk_ots);
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(OT_MAX_THREADS)
        .min(n_chunks);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results: PairwiseOtChunkResults =
        std::sync::Mutex::new((0..n_chunks).map(|_| None).collect());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    let idx = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if idx >= n_chunks {
                        break;
                    }
                    let start = idx * chunk_ots;
                    let end = (start + chunk_ots).min(n_ots);
                    let chunk_pairs = &pairs[start..end];
                    let chunk_choices = &choices[start..end];
                    let res = if chunk_pairs.len() >= MIN_IKNP_OTS {
                        run_pairwise_ot_iknp(
                            receiver,
                            l_bytes,
                            chunk_pairs,
                            chunk_choices,
                            tamper && idx == 0,
                        )
                    } else {
                        run_pairwise_ot_short(
                            receiver,
                            l_bytes,
                            chunk_pairs,
                            chunk_choices,
                            tamper && idx == 0,
                        )
                    };
                    let mut guard = results.lock().expect("OT result lock poisoned");
                    if let Some(slot) = guard.get_mut(idx) {
                        *slot = Some(res);
                    }
                }
            });
        }
    });
    let mut out = Vec::with_capacity(n_ots);
    for slot in results.into_inner().expect("OT result lock poisoned") {
        let mut messages =
            slot.ok_or(NPartyOtError::InvalidInput("OT worker produced no result"))??;
        out.append(&mut messages);
    }
    Ok(out)
}

/// n-party additive-MAC authenticated random bits (Boolean `GF(2^64)`).
///
/// `key` holds the additive key shares `Δ_p` (`α = XOR_p Δ_p`) and `value`
/// the per-party value-share bits `[party][bit]`. Returns the additive MAC
/// shares `m_p` with `XOR_p m_p = α · (XOR_p x_p)`.
///
/// `deviating_receivers` collects the receivers whose pairwise OT choice
/// bits differ from their declared value shares (the additive-phase dispute
/// evidence used by [`preprocess_n_party_with_faults`]).
fn additive_authenticated_bits(
    key: &[u64],
    value: &[Vec<bool>],
    faults: &NPartyFaultInjection,
    deviating_receivers: &mut Vec<usize>,
) -> NpResult<PartyBoolMacs> {
    let n = key.len();
    if value.len() != n {
        return Err(NPartyOtError::InvalidInput(
            "n-party bit value share count mismatch",
        ));
    }
    let m = value.first().map_or(0, Vec::len);
    if value.iter().any(|row| row.len() != m) {
        return Err(NPartyOtError::InvalidInput(
            "n-party bit value share lengths differ",
        ));
    }
    if m == 0 {
        return Ok(vec![Vec::new(); n]);
    }
    let mut macs: Vec<Vec<u64>> = (0..n)
        .map(|p| {
            (0..m)
                .map(|k| if value[p][k] { key[p] } else { 0 })
                .collect()
        })
        .collect();
    for i in 0..n {
        for j in 0..n {
            if i == j {
                continue;
            }
            let masks = random_u64s(m)?;
            let pairs: Vec<(Vec<u8>, Vec<u8>)> = masks
                .iter()
                .map(|&a| {
                    (
                        a.to_le_bytes().to_vec(),
                        (a ^ key[i]).to_le_bytes().to_vec(),
                    )
                })
                .collect();
            let choices: Vec<bool> = if faults.deviating_choices == Some(j) {
                random_bits(m)?
            } else {
                value[j].clone()
            };
            if choices.as_slice() != value[j].as_slice() {
                deviating_receivers.push(j);
            }
            let received =
                run_pairwise_ot_chunked(i, j, BOOL_ELEM_BYTES, &pairs, &choices, faults)?;
            for k in 0..m {
                macs[i][k] ^= masks[k];
                macs[j][k] ^= read_u64(&received[k])?;
            }
        }
    }
    Ok(macs)
}

/// n-party Boolean AND of two additive-MAC authenticated bit batches.
///
/// Value shares follow the GMW cross-term construction and MAC shares are the
/// additive sharing of `(αa)·b` obtained by multiplying the additive MAC
/// shares of `a` with the bit shares of `b` through pairwise 1-out-of-2 OTs.
///
/// `deviating_receivers` collects the receivers whose pairwise OT choice
/// bits differ from their declared value shares (the additive-phase dispute
/// evidence used by [`preprocess_n_party_with_faults`]).
fn additive_authenticated_and(
    a_bits: &[Vec<bool>],
    a_macs: &[Vec<u64>],
    b_bits: &[Vec<bool>],
    b_macs: &[Vec<u64>],
    faults: &NPartyFaultInjection,
    deviating_receivers: &mut Vec<usize>,
) -> NpResult<(PartyBits, PartyBoolMacs)> {
    let n = a_bits.len();
    let m = a_bits.first().map_or(0, Vec::len);
    if b_bits.len() != n
        || a_macs.len() != n
        || b_macs.len() != n
        || a_bits.iter().any(|row| row.len() != m)
        || b_bits.iter().any(|row| row.len() != m)
        || a_macs.iter().any(|row| row.len() != m)
        || b_macs.iter().any(|row| row.len() != m)
    {
        return Err(NPartyOtError::InvalidInput(
            "n-party AND batch shape mismatch",
        ));
    }
    if m == 0 {
        return Ok((vec![Vec::new(); n], vec![Vec::new(); n]));
    }
    let mut c_bits: Vec<Vec<bool>> = (0..n)
        .map(|p| (0..m).map(|k| a_bits[p][k] & b_bits[p][k]).collect())
        .collect();
    let mut c_macs: Vec<Vec<u64>> = (0..n)
        .map(|p| {
            (0..m)
                .map(|k| if b_bits[p][k] { a_macs[p][k] } else { 0 })
                .collect()
        })
        .collect();
    for i in 0..n {
        for j in 0..n {
            if i == j {
                continue;
            }
            let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(2 * m);
            // Value cross terms: receiver j chooses a_j and receives a_j & b_i.
            for &bit in &b_bits[i] {
                pairs.push((
                    0u64.to_le_bytes().to_vec(),
                    u64::from(bit).to_le_bytes().to_vec(),
                ));
            }
            // MAC cross terms: receiver j chooses b_j and receives
            // r ⊕ b_j · m_i^a; sender i keeps r.
            let masks = random_u64s(m)?;
            for (&r, &mac) in masks.iter().zip(&a_macs[i]) {
                pairs.push((r.to_le_bytes().to_vec(), (r ^ mac).to_le_bytes().to_vec()));
            }
            let mut declared = Vec::with_capacity(2 * m);
            declared.extend_from_slice(&a_bits[j]);
            declared.extend_from_slice(&b_bits[j]);
            let choices: Vec<bool> = if faults.deviating_choices == Some(j) {
                random_bits(2 * m)?
            } else {
                declared.clone()
            };
            if choices.as_slice() != declared.as_slice() {
                deviating_receivers.push(j);
            }
            let received =
                run_pairwise_ot_chunked(i, j, BOOL_ELEM_BYTES, &pairs, &choices, faults)?;
            for k in 0..m {
                c_bits[j][k] ^= read_u64(&received[k])? & 1 == 1;
                c_macs[i][k] ^= masks[k];
                c_macs[j][k] ^= read_u64(&received[m + k])?;
            }
        }
    }
    Ok((c_bits, c_macs))
}

/// n-party prefix-XOR bit-to-arithmetic conversion for authenticated daBits.
///
/// Given the Boolean value shares `d_bits[party][daBit]` and the additive
/// `Z_q` key shares `zq_key`, returns the additive value shares `a_p` with
/// `Σ_p a_p = XOR_p d_p (mod q)` and the additive `Z_q` MAC shares `M_p` with
/// `Σ_p M_p = α_q · (XOR_p d_p) (mod q)`.
fn additive_dabits_arithmetic(
    zq_key: &[u32],
    d_bits: &[Vec<bool>],
    modulus: u32,
) -> NpResult<(PartyZqShares, PartyZqShares)> {
    let n = zq_key.len();
    let count = d_bits.first().map_or(0, Vec::len);
    let q = modulus;
    let mut e: Vec<Vec<u32>> = vec![vec![0u32; count]; n];
    let mut mu: Vec<Vec<u32>> = vec![vec![0u32; count]; n];
    if count == 0 {
        return Ok((e, mu));
    }
    let faults = NPartyFaultInjection::default();
    for owner in 0..n {
        let bit = &d_bits[owner];
        // At owner 0 the running prefix E is zero, so the value/MAC product
        // terms are zero and only the key-times-bit COTs are needed.
        let with_products = owner > 0;
        let mut prod_val: Vec<Vec<u32>> = vec![vec![0u32; count]; n];
        let mut prod_mac: Vec<Vec<u32>> = vec![vec![0u32; count]; n];
        let mut keybit: Vec<Vec<u32>> = vec![vec![0u32; count]; n];
        for k in 0..count {
            if bit[k] {
                prod_val[owner][k] = e[owner][k];
                prod_mac[owner][k] = mu[owner][k];
                keybit[owner][k] = zq_key[owner];
            }
        }
        for sender in 0..n {
            if sender == owner {
                continue;
            }
            let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            let mut choices: Vec<bool> = Vec::new();
            let mut r_val = vec![0u32; count];
            let mut r_mac = vec![0u32; count];
            let mut r_key = vec![0u32; count];
            if with_products {
                for k in 0..count {
                    let r = random_mod(q)?;
                    r_val[k] = r;
                    pairs.push((
                        r.to_le_bytes().to_vec(),
                        zq_add(r, e[sender][k], q).to_le_bytes().to_vec(),
                    ));
                    choices.push(bit[k]);
                }
                for k in 0..count {
                    let r = random_mod(q)?;
                    r_mac[k] = r;
                    pairs.push((
                        r.to_le_bytes().to_vec(),
                        zq_add(r, mu[sender][k], q).to_le_bytes().to_vec(),
                    ));
                    choices.push(bit[k]);
                }
            }
            for k in 0..count {
                let r = random_mod(q)?;
                r_key[k] = r;
                pairs.push((
                    r.to_le_bytes().to_vec(),
                    zq_add(r, zq_key[sender], q).to_le_bytes().to_vec(),
                ));
                choices.push(bit[k]);
            }
            let received =
                run_pairwise_ot_chunked(sender, owner, ZQ_ELEM_BYTES, &pairs, &choices, &faults)?;
            let mut offset = 0usize;
            if with_products {
                for k in 0..count {
                    let v = read_u32(&received[offset + k])?;
                    prod_val[sender][k] = zq_sub(0, r_val[k], q);
                    prod_val[owner][k] = zq_add(prod_val[owner][k], v, q);
                }
                offset += count;
                for k in 0..count {
                    let v = read_u32(&received[offset + k])?;
                    prod_mac[sender][k] = zq_sub(0, r_mac[k], q);
                    prod_mac[owner][k] = zq_add(prod_mac[owner][k], v, q);
                }
                offset += count;
            }
            for k in 0..count {
                let v = read_u32(&received[offset + k])?;
                keybit[sender][k] = zq_sub(0, r_key[k], q);
                keybit[owner][k] = zq_add(keybit[owner][k], v, q);
            }
        }
        // E <- E + d - 2·(E·d)  and  MAC <- MAC + α_q·d - 2·(α_q·E)·d.
        for p in 0..n {
            for k in 0..count {
                let d_share = u32::from(p == owner && bit[k]);
                let two_prod_val = zq_add(prod_val[p][k], prod_val[p][k], q);
                e[p][k] = zq_sub(zq_add(e[p][k], d_share, q), two_prod_val, q);
                let two_prod_mac = zq_add(prod_mac[p][k], prod_mac[p][k], q);
                let next = zq_add(mu[p][k], keybit[p][k], q);
                mu[p][k] = zq_sub(next, two_prod_mac, q);
            }
        }
    }
    Ok((e, mu))
}

/// Inputs of the pre-reshare consistency check (see
/// [`additive_consistency_holds`]).
struct AdditiveConsistency<'a> {
    boolean_key: &'a [u64],
    zq_key: &'a [u32],
    value_bits: &'a [Vec<bool>],
    bool_macs: &'a [Vec<u64>],
    c_bits: &'a [Vec<bool>],
    c_macs: &'a [Vec<u64>],
    d_arith_shares: &'a [Vec<u32>],
    d_zq_macs: &'a [Vec<u32>],
    lanes: usize,
    dabit_count: usize,
    q: u32,
}

/// Pre-reshare consistency check over the generated additive shares.
///
/// In the in-process simulator every party's additive shares are available,
/// so the check is exact: for each Boolean authenticated bit the XOR of the
/// additive MAC shares must equal `α_b · bit` (`α_b` the XOR of the
/// additive key shares), the Boolean AND value shares must reconstruct
/// `c = a ∧ b`, each Boolean daBit must satisfy the same MAC relation, and
/// each `Z_q` daBit must satisfy `Σ val = bit (mod q)` and
/// `Σ mac = α_q · bit (mod q)`. Any deviation returns `false`; the caller
/// then attributes it from the additive-phase dispute evidence. A deployed
/// protocol runs the same relations as a Fiat-Shamir random linear
/// combination with the opened transcript.
fn additive_consistency_holds(m: &AdditiveConsistency<'_>) -> bool {
    let AdditiveConsistency {
        boolean_key,
        zq_key,
        value_bits,
        bool_macs,
        c_bits,
        c_macs,
        d_arith_shares,
        d_zq_macs,
        lanes,
        dabit_count,
        q,
    } = *m;
    let alpha_b = boolean_key.iter().fold(0u64, |acc, &k| acc ^ k);
    let alpha_q = zq_key.iter().fold(0u32, |acc, &k| zq_add(acc, k, q));
    for k in 0..lanes {
        let a_val = value_bits.iter().fold(false, |acc, row| acc ^ row[k]);
        let b_val = value_bits
            .iter()
            .fold(false, |acc, row| acc ^ row[lanes + k]);
        let a_mac = bool_macs.iter().fold(0u64, |acc, row| acc ^ row[k]);
        let b_mac = bool_macs.iter().fold(0u64, |acc, row| acc ^ row[lanes + k]);
        if a_mac != if a_val { alpha_b } else { 0 } || b_mac != if b_val { alpha_b } else { 0 } {
            return false;
        }
        let c_val = c_bits.iter().fold(false, |acc, row| acc ^ row[k]);
        if c_val != (a_val & b_val) {
            return false;
        }
        let c_mac = c_macs.iter().fold(0u64, |acc, row| acc ^ row[k]);
        if c_mac != if c_val { alpha_b } else { 0 } {
            return false;
        }
    }
    for j in 0..dabit_count {
        let idx = 2 * lanes + j;
        let d_val = value_bits.iter().fold(false, |acc, row| acc ^ row[idx]);
        let d_mac = bool_macs.iter().fold(0u64, |acc, row| acc ^ row[idx]);
        if d_mac != if d_val { alpha_b } else { 0 } {
            return false;
        }
        let arith_sum = d_arith_shares
            .iter()
            .fold(0u32, |acc, row| zq_add(acc, row[j], q));
        if arith_sum != u32::from(d_val) {
            return false;
        }
        let zq_mac = d_zq_macs
            .iter()
            .fold(0u32, |acc, row| zq_add(acc, row[j], q));
        if zq_mac != zq_mul(alpha_q, arith_sum, q) {
            return false;
        }
    }
    true
}

/// MAC domain of a resharing vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReshareDomain {
    /// Boolean `GF(2^64)` degree-1 Shamir MAC shares.
    Boolean64,
    /// `Z_q` degree-1 Shamir MAC shares.
    Zq,
}

fn domain_tag(domain: ReshareDomain) -> &'static [u8] {
    match domain {
        ReshareDomain::Boolean64 => b"bool64",
        ReshareDomain::Zq => b"zq",
    }
}

/// Broadcast commitment of a sender to its affine resharing evaluation
/// matrix (SHAKE256, [`RESHARE_COMMIT_BYTES`] bytes).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReshareCommitMsg {
    /// Committing party.
    pub sender: usize,
    /// MAC domain of the committed vector.
    pub domain: ReshareDomain,
    /// Commitment hash.
    pub commitment: Vec<u8>,
}

/// Private resharing evaluation vector sent by `sender` to `recipient`:
/// element `k` is `y_{sender,k} ⊕ s_{sender,k}·X_recipient` (Boolean) or
/// `y_{sender,k} + s_{sender,k}·X_recipient mod q` (`Z_q`; values are stored
/// as `u64` for a uniform message shape).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReshareEvalMsg {
    /// Sending party.
    pub sender: usize,
    /// Receiving party.
    pub recipient: usize,
    /// MAC domain of the evaluation vector.
    pub domain: ReshareDomain,
    /// Evaluation vector (one element per reshared scalar).
    pub evals: Vec<u64>,
}

/// Dispute opening of a sender's committed resharing evaluation matrix
/// (`evals[recipient][k]`); broadcast only when a MAC check failed.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReshareOpenMsg {
    /// Opening party.
    pub sender: usize,
    /// MAC domain of the opened matrix.
    pub domain: ReshareDomain,
    /// Committed evaluation matrix, one row per recipient.
    pub evals: Vec<Vec<u64>>,
}

fn reshare_commitment(
    domain: ReshareDomain,
    n_parties: usize,
    sender: usize,
    evals: &[Vec<u64>],
) -> Vec<u8> {
    // Stream rows in 4096-element byte chunks so the hash absorbs the same
    // little-endian element stream with a bounded buffer instead of one
    // SHAKE update per element (large Boolean resharing matrices).
    const CHUNK: usize = 4096;
    let mut xof = shake::Shake256::default();
    xof.update(b"confium-otn-reshare-commit-v1");
    xof.update(domain_tag(domain));
    xof.update(&(n_parties as u64).to_le_bytes());
    xof.update(&(sender as u64).to_le_bytes());
    xof.update(&(evals.len() as u64).to_le_bytes());
    let mut buf = Vec::with_capacity(CHUNK * 8);
    for row in evals {
        xof.update(&(row.len() as u64).to_le_bytes());
        for chunk in row.chunks(CHUNK) {
            buf.clear();
            for value in chunk {
                buf.extend_from_slice(&value.to_le_bytes());
            }
            xof.update(&buf);
        }
    }
    let mut out = vec![0u8; RESHARE_COMMIT_BYTES];
    xof.finalize_xof().read(&mut out);
    out
}

fn domain_add(domain: ReshareDomain, a: u64, b: u64, modulus: u32) -> u64 {
    match domain {
        ReshareDomain::Boolean64 => a ^ b,
        ReshareDomain::Zq => u64::from(zq_add(a as u32, b as u32, modulus)),
    }
}

fn eval_affine(domain: ReshareDomain, point: u64, base: u64, slope: u64, modulus: u32) -> u64 {
    match domain {
        ReshareDomain::Boolean64 => base ^ gf2_64_mul(slope, point),
        ReshareDomain::Zq => u64::from(zq_add(
            base as u32,
            zq_mul(slope as u32, point as u32, modulus),
            modulus,
        )),
    }
}

fn sample_slopes(domain: ReshareDomain, modulus: u32, len: usize) -> NpResult<Vec<u64>> {
    match domain {
        ReshareDomain::Boolean64 => random_u64s(len),
        ReshareDomain::Zq => Ok(random_mods(len, modulus)?
            .into_iter()
            .map(u64::from)
            .collect()),
    }
}

/// Output of the distributed additive-to-degree-1 Shamir resharing for one
/// MAC domain.
struct ReshareOutput {
    /// Per-recipient degree-1 shares `[recipient][element]`.
    shares: Vec<Vec<u64>>,
    commitments: Vec<ReshareCommitMsg>,
    evals: Vec<ReshareEvalMsg>,
    openings: Vec<ReshareOpenMsg>,
}

/// Convert per-party additive shares into degree-1 Shamir evaluations at
/// `X_p = p + 1`: each party `q` samples random affine polynomials
/// `f_{q,k}(X) = y_{q,k} ⊕ s_{q,k}·X` (Z_q: `+`), commits to its evaluation
/// matrix, and delivers one evaluation vector to each recipient `p`. The
/// recipient sums the evaluations it receives, so the returned
/// `shares[p][k] = ⊕_q f_{q,k}(X_p) = (⊕_q y_{q,k}) ⊕ (⊕_q s_{q,k})·X_p`.
fn reshare_additive_to_degree1(
    domain: ReshareDomain,
    additive: &[Vec<u64>],
    modulus: u32,
    faults: &NPartyFaultInjection,
) -> NpResult<ReshareOutput> {
    let n = additive.len();
    let len = additive.first().map_or(0, Vec::len);
    if additive.iter().any(|row| row.len() != len) {
        return Err(NPartyOtError::InvalidInput(
            "resharing vector lengths differ",
        ));
    }
    let mut shares = vec![vec![0u64; len]; n];
    let mut commitments = Vec::with_capacity(n);
    let mut evals = Vec::with_capacity(n * n);
    let mut openings = Vec::with_capacity(n);
    for (q, row) in additive.iter().enumerate() {
        let slopes = sample_slopes(domain, modulus, len)?;
        let mut matrix: Vec<Vec<u64>> = vec![vec![0u64; len]; n];
        for (p, eval_row) in matrix.iter_mut().enumerate() {
            let point = party_point(p);
            for ((slot, &base), &slope) in eval_row.iter_mut().zip(row).zip(&slopes) {
                *slot = eval_affine(domain, point, base, slope, modulus);
            }
        }
        commitments.push(ReshareCommitMsg {
            sender: q,
            domain,
            commitment: reshare_commitment(domain, n, q, &matrix),
        });
        openings.push(ReshareOpenMsg {
            sender: q,
            domain,
            evals: matrix.clone(),
        });
        for p in 0..n {
            let mut delivered = matrix[p].clone();
            if faults.tamper_reshare_eval == Some((q, p)) && !delivered.is_empty() {
                let idx = usize::from(delivered.len() > 1);
                let altered = domain_add(domain, delivered[idx], 1, modulus);
                delivered[idx] = altered;
            }
            evals.push(ReshareEvalMsg {
                sender: q,
                recipient: p,
                domain,
                evals: delivered.clone(),
            });
            for k in 0..len {
                shares[p][k] = domain_add(domain, shares[p][k], delivered[k], modulus);
            }
        }
    }
    Ok(ReshareOutput {
        shares,
        commitments,
        evals,
        openings,
    })
}

fn check_affine_row(
    domain: ReshareDomain,
    n_parties: usize,
    modulus: u32,
    matrix: &[Vec<u64>],
) -> bool {
    if matrix.len() != n_parties || n_parties < 2 {
        return false;
    }
    let len = matrix[0].len();
    if matrix.iter().any(|row| row.len() != len) {
        return false;
    }
    if domain == ReshareDomain::Zq
        && matrix
            .iter()
            .any(|row| row.iter().any(|&v| v >= u64::from(modulus)))
    {
        return false;
    }
    // Every element's evaluations must lie on the line through the first two
    // party points (X_0 = 1, X_1 = 2). Check element by element without
    // materialising a column vector per element (large resharing matrices).
    let inv3 = gf2_64_inv(3);
    for (k, _) in matrix[0].iter().enumerate() {
        let v0 = matrix[0][k];
        let v1 = matrix[1][k];
        match domain {
            ReshareDomain::Boolean64 => {
                let slope = gf2_64_mul(v1 ^ v0, inv3);
                for (p, row) in matrix.iter().enumerate().skip(2) {
                    if row[k] != v0 ^ gf2_64_mul(slope, party_point(p) ^ party_point(0)) {
                        return false;
                    }
                }
            }
            ReshareDomain::Zq => {
                // Slope `(v_1 - v_0) / (X_1 - X_0)` with `X_1 - X_0 = 1`.
                let slope = zq_sub(v1 as u32, v0 as u32, modulus);
                for (p, row) in matrix.iter().enumerate().skip(2) {
                    let expect = zq_add(v0 as u32, zq_mul(slope, p as u32, modulus), modulus);
                    if row[k] as u32 != expect {
                        return false;
                    }
                }
            }
        }
    }
    true
}

/// Resolve a failed preprocessing MAC check using the resharing commitments
/// and the parties' dispute openings ([`ReshareOpenMsg`]): a party `q` is
/// reported when its commitment is missing, its opening does not match the
/// commitment or is not affine in `X_p`, or a recipient's received evaluation
/// from `q` differs from `q`'s committed opening.
///
/// `received` is the set of private evaluation messages the recipients claim
/// to have received for this `domain`; `openings` are the parties' committed
/// evaluation matrices revealed during the dispute. An empty result means
/// the resharing transcript is consistent, so the abort originates in the
/// additive OT stage (or in the online MAC check) rather than in resharing.
#[must_use]
pub fn resolve_reshare_dispute(
    domain: ReshareDomain,
    n_parties: usize,
    modulus: u32,
    commitments: &[ReshareCommitMsg],
    received: &[ReshareEvalMsg],
    openings: &[ReshareOpenMsg],
) -> Vec<usize> {
    let mut offenders = Vec::new();
    for q in 0..n_parties {
        let commitment = commitments
            .iter()
            .find(|c| c.sender == q && c.domain == domain);
        let opening = openings
            .iter()
            .find(|o| o.sender == q && o.domain == domain);
        let (Some(commitment), Some(opening)) = (commitment, opening) else {
            offenders.push(q);
            continue;
        };
        if reshare_commitment(domain, n_parties, q, &opening.evals) != commitment.commitment {
            offenders.push(q);
            continue;
        }
        if !check_affine_row(domain, n_parties, modulus, &opening.evals) {
            offenders.push(q);
            continue;
        }
        let mismatch = received
            .iter()
            .filter(|msg| msg.sender == q && msg.domain == domain)
            .any(|msg| {
                msg.recipient >= n_parties
                    || opening.evals.get(msg.recipient).map(Vec::as_slice)
                        != Some(msg.evals.as_slice())
            });
        if mismatch {
            offenders.push(q);
        }
    }
    offenders.sort_unstable();
    offenders.dedup();
    offenders
}

/// Complete n-party OT-preprocessing bundle under one shared Boolean
/// `GF(2^64)` MAC key and one shared `Z_q` MAC key.
///
/// In-process simulator: the bundle holds every party's share row (like
/// [`super::ot::TwoPartyPreprocessing`]) plus the resharing transcript that
/// each party holds in a deployment (public commitments; private evaluation
/// messages per recipient; openings only revealed on dispute).
pub struct NPartyPreprocessing {
    /// Number of parties.
    pub n_parties: usize,
    /// Odd `Z_q` daBit modulus (prime for cheater identification).
    pub modulus: u32,
    /// Per-party degree-1 `GF(2^64)` alpha shares at `X_p = p + 1`.
    pub boolean_alpha_shares: Vec<u64>,
    /// Per-party degree-1 `Z_q` alpha shares at `X_p = p + 1`.
    pub zq_alpha_shares: Vec<u32>,
    /// Per-party 64-lane authenticated Boolean Beaver triples
    /// (`party_triples[party][word]`).
    pub party_triples: Vec<Vec<AuthLaneBeaverShare>>,
    /// Per-party authenticated daBits (`party_dabits[party][daBit]`).
    pub party_dabits: Vec<Vec<AuthDaBitShare>>,
    /// Broadcast resharing commitments (one per party and domain).
    pub reshare_commitments: Vec<ReshareCommitMsg>,
    /// Delivered resharing evaluation messages.
    pub reshare_evals: Vec<ReshareEvalMsg>,
    /// Committed resharing opening matrices (revealed only on dispute).
    pub reshare_openings: Vec<ReshareOpenMsg>,
}

impl Drop for NPartyPreprocessing {
    fn drop(&mut self) {
        self.boolean_alpha_shares.zeroize();
        self.zq_alpha_shares.zeroize();
        for party in &mut self.party_triples {
            for triple in party.iter_mut() {
                triple.zeroize();
            }
        }
        for party in &mut self.party_dabits {
            for dabit in party.iter_mut() {
                dabit.boolean.mac.zeroize();
                dabit.boolean.bit = false;
                dabit.arith.zeroize();
            }
        }
        for eval in &mut self.reshare_evals {
            eval.evals.zeroize();
        }
        for opening in &mut self.reshare_openings {
            for row in &mut opening.evals {
                row.zeroize();
            }
        }
    }
}

impl NPartyPreprocessing {
    /// Per-party Boolean degree-1 alpha shares at `X_p = p + 1`.
    #[must_use]
    pub fn spdz_alpha_shares(&self) -> &[u64] {
        &self.boolean_alpha_shares
    }

    /// Per-party `Z_q` degree-1 alpha shares at `X_p = p + 1`.
    #[must_use]
    pub fn zq_alpha_shares(&self) -> &[u32] {
        &self.zq_alpha_shares
    }

    /// Build the n-party [`SpdzContext`] from this bundle's triples and
    /// Boolean alpha shares.
    ///
    /// # Errors
    ///
    /// Propagates [`super::BooleanMpcError`] from
    /// [`SpdzContext::from_preprocessed`].
    pub fn spdz_context(&self) -> std::result::Result<SpdzContext, super::BooleanMpcError> {
        SpdzContext::from_preprocessed(
            self.boolean_alpha_shares.clone(),
            self.party_triples.clone(),
        )
    }

    /// Build the n-party [`ZqContext`] from this bundle's `Z_q` alpha shares.
    ///
    /// # Errors
    ///
    /// Propagates [`super::BooleanMpcError`] from
    /// [`ZqContext::from_preprocessed`].
    pub fn zq_context(&self) -> std::result::Result<ZqContext, super::BooleanMpcError> {
        ZqContext::from_preprocessed(self.zq_alpha_shares.clone(), self.modulus)
    }

    /// Reconstruct the global Boolean MAC key `α = (2/3)·α_0 ⊕ (1/3)·α_1`
    /// from parties 0 and 1 (verification/tests only: the key is secret in
    /// the protocol).
    #[must_use]
    pub fn reconstructed_boolean_alpha(&self) -> u64 {
        let inv3 = gf2_64_inv(3);
        gf2_64_mul(gf2_64_mul(2, inv3), self.boolean_alpha_shares[0])
            ^ gf2_64_mul(inv3, self.boolean_alpha_shares[1])
    }

    /// Reconstruct the global `Z_q` MAC key `α_q = 2·α_0 − α_1 mod q` from
    /// parties 0 and 1 (verification/tests only).
    #[must_use]
    pub fn reconstructed_zq_alpha(&self) -> u32 {
        let q = self.modulus;
        zq_sub(
            zq_add(self.zq_alpha_shares[0], self.zq_alpha_shares[0], q),
            self.zq_alpha_shares[1],
            q,
        )
    }

    /// Resolve a resharing dispute for `domain` from this bundle's stored
    /// resharing commitments, delivered evaluation messages and committed
    /// openings (the openings are only revealed on dispute).
    #[must_use]
    pub fn dispute_resharing(&self, domain: ReshareDomain) -> Vec<usize> {
        resolve_reshare_dispute(
            domain,
            self.n_parties,
            self.modulus,
            &self.reshare_commitments,
            &self.reshare_evals,
            &self.reshare_openings,
        )
    }
}

/// Generate a complete n-party [`NPartyPreprocessing`] bundle from the
/// pairwise OT stack: `triple_words` 64-lane authenticated Boolean Beaver
/// triples and `dabit_count` authenticated daBits modulo the odd `modulus`,
/// under one shared Boolean `GF(2^64)` MAC key and one shared `Z_q` key.
///
/// Equivalent to [`preprocess_n_party_with_faults`] with no fault injection.
///
/// # Errors
///
/// Returns [`NPartyOtError::TooFewParties`] for `n_parties < 3`,
/// [`NPartyOtError::InvalidInput`] for an even/zero modulus or a modulus
/// not exceeding the party count, and propagates OT/abort errors.
pub fn preprocess_n_party(
    n_parties: usize,
    triple_words: usize,
    dabit_count: usize,
    modulus: u32,
) -> NpResult<NPartyPreprocessing> {
    preprocess_n_party_with_faults(
        n_parties,
        triple_words,
        dabit_count,
        modulus,
        &NPartyFaultInjection::default(),
    )
}

/// [`preprocess_n_party`] with an [`NPartyFaultInjection`] hook for
/// active-security tests.
///
/// # Errors
///
/// Same as [`preprocess_n_party`]; a detected active cheat returns
/// [`NPartyOtError::Abort`] with the identified party.
pub fn preprocess_n_party_with_faults(
    n_parties: usize,
    triple_words: usize,
    dabit_count: usize,
    modulus: u32,
    faults: &NPartyFaultInjection,
) -> NpResult<NPartyPreprocessing> {
    let n = n_parties;
    if n < MIN_N_PARTIES {
        return Err(NPartyOtError::TooFewParties {
            min: MIN_N_PARTIES,
            got: n,
        });
    }
    if modulus < 3 || modulus.is_multiple_of(2) {
        return Err(NPartyOtError::InvalidInput(
            "daBit modulus must be odd >= 3",
        ));
    }
    if u64::from(modulus) <= n as u64 {
        return Err(NPartyOtError::InvalidInput(
            "modulus must exceed the party count",
        ));
    }
    let q = modulus;
    let lanes = triple_words * LANES;

    // ---- Boolean additive key shares and the authenticated bits for the
    // triples' a/b shares and the daBits' Boolean shares (one batch).
    let boolean_key: Vec<u64> = random_u64s(n)?;
    let total_bits = 2 * lanes + dabit_count;
    let value_bits: Vec<Vec<bool>> = (0..n)
        .map(|_| random_bits(total_bits))
        .collect::<NpResult<_>>()?;
    let mut deviating_receivers = Vec::new();
    let all_macs =
        additive_authenticated_bits(&boolean_key, &value_bits, faults, &mut deviating_receivers)?;
    let a_bits: Vec<Vec<bool>> = value_bits.iter().map(|v| v[..lanes].to_vec()).collect();
    let b_bits: Vec<Vec<bool>> = value_bits
        .iter()
        .map(|v| v[lanes..2 * lanes].to_vec())
        .collect();
    let d_bits: Vec<Vec<bool>> = value_bits.iter().map(|v| v[2 * lanes..].to_vec()).collect();
    let a_add_macs: Vec<Vec<u64>> = all_macs.iter().map(|m| m[..lanes].to_vec()).collect();
    let b_add_macs: Vec<Vec<u64>> = all_macs
        .iter()
        .map(|m| m[lanes..2 * lanes].to_vec())
        .collect();
    let d_bool_add_macs: Vec<Vec<u64>> = all_macs.iter().map(|m| m[2 * lanes..].to_vec()).collect();
    let (c_bits, c_add_macs) = additive_authenticated_and(
        &a_bits,
        &a_add_macs,
        &b_bits,
        &b_add_macs,
        faults,
        &mut deviating_receivers,
    )?;

    // ---- Z_q additive key shares and the daBits' arithmetic shares.
    let zq_key: Vec<u32> = random_mods(n, q)?;
    let (d_arith_shares, d_zq_add_macs) = additive_dabits_arithmetic(&zq_key, &d_bits, q)?;

    // ---- Pre-reshare consistency check: the additive MAC relations and
    // the AND value relation must hold before the shares are reshared. A
    // deviating additive-phase party is attributed from the dispute
    // evidence gathered in the pairwise exchanges.
    if !additive_consistency_holds(&AdditiveConsistency {
        boolean_key: &boolean_key,
        zq_key: &zq_key,
        value_bits: &value_bits,
        bool_macs: &all_macs,
        c_bits: &c_bits,
        c_macs: &c_add_macs,
        d_arith_shares: &d_arith_shares,
        d_zq_macs: &d_zq_add_macs,
        lanes,
        dabit_count,
        q,
    }) {
        deviating_receivers.sort_unstable();
        deviating_receivers.dedup();
        return Err(NPartyOtError::Abort {
            parties: deviating_receivers,
        });
    }

    // ---- Resharing of the additive key/MAC shares into degree-1 Shamir
    // evaluations at X_p = p + 1.
    let bool_len = 1 + 3 * lanes + dabit_count;
    let mut bool_additive: Vec<Vec<u64>> = vec![vec![0u64; bool_len]; n];
    for p in 0..n {
        let row = &mut bool_additive[p];
        row[0] = boolean_key[p];
        row[1..1 + lanes].copy_from_slice(&a_add_macs[p]);
        row[1 + lanes..1 + 2 * lanes].copy_from_slice(&b_add_macs[p]);
        row[1 + 2 * lanes..1 + 3 * lanes].copy_from_slice(&c_add_macs[p]);
        row[1 + 3 * lanes..].copy_from_slice(&d_bool_add_macs[p]);
    }
    let bool_reshare =
        reshare_additive_to_degree1(ReshareDomain::Boolean64, &bool_additive, q, faults)?;

    let zq_len = 1 + dabit_count;
    let mut zq_additive: Vec<Vec<u64>> = vec![vec![0u64; zq_len]; n];
    for p in 0..n {
        zq_additive[p][0] = u64::from(zq_key[p]);
        for j in 0..dabit_count {
            zq_additive[p][1 + j] = u64::from(d_zq_add_macs[p][j]);
        }
    }
    let zq_reshare = reshare_additive_to_degree1(ReshareDomain::Zq, &zq_additive, q, faults)?;

    // ---- Resharing transcript consistency: every delivered evaluation
    // vector must match its sender's committed affine matrix and the matrix
    // must be affine in X_p. A dishonest resharer is named before any
    // material leaves preprocessing.
    let mut reshare_offenders = resolve_reshare_dispute(
        ReshareDomain::Boolean64,
        n,
        q,
        &bool_reshare.commitments,
        &bool_reshare.evals,
        &bool_reshare.openings,
    );
    reshare_offenders.extend(resolve_reshare_dispute(
        ReshareDomain::Zq,
        n,
        q,
        &zq_reshare.commitments,
        &zq_reshare.evals,
        &zq_reshare.openings,
    ));
    if !reshare_offenders.is_empty() {
        reshare_offenders.sort_unstable();
        reshare_offenders.dedup();
        return Err(NPartyOtError::Abort {
            parties: reshare_offenders,
        });
    }

    // ---- Unpack the degree-1 shares into the SpdzContext / ZqContext
    // layouts.
    let mut boolean_alpha_shares = vec![0u64; n];
    let mut zq_alpha_shares = vec![0u32; n];
    let mut party_triples: Vec<Vec<AuthLaneBeaverShare>> =
        vec![Vec::with_capacity(triple_words); n];
    let mut party_dabits: Vec<Vec<AuthDaBitShare>> = vec![Vec::with_capacity(dabit_count); n];
    for p in 0..n {
        let brow = &bool_reshare.shares[p];
        let zrow = &zq_reshare.shares[p];
        boolean_alpha_shares[p] = brow[0];
        zq_alpha_shares[p] = zrow[0] as u32;
        for w in 0..triple_words {
            let base = w * LANES;
            let pack_lane = |bits: &[bool], macs: &[u64]| AuthLane {
                val: pack_bits(bits),
                macs: macs.try_into().expect("64-lane word"),
            };
            let a_macs = &brow[1 + base..1 + base + LANES];
            let b_macs = &brow[1 + lanes + base..1 + lanes + base + LANES];
            let c_macs = &brow[1 + 2 * lanes + base..1 + 2 * lanes + base + LANES];
            party_triples[p].push(AuthLaneBeaverShare {
                a: pack_lane(&a_bits[p][base..base + LANES], a_macs),
                b: pack_lane(&b_bits[p][base..base + LANES], b_macs),
                c: pack_lane(&c_bits[p][base..base + LANES], c_macs),
            });
        }
        let dbase = 1 + 3 * lanes;
        for j in 0..dabit_count {
            party_dabits[p].push(AuthDaBitShare {
                boolean: AuthBitShare {
                    bit: d_bits[p][j],
                    mac: brow[dbase + j],
                },
                arith: ZqAuth {
                    val: d_arith_shares[p][j],
                    mac: zrow[1 + j] as u32,
                },
            });
        }
    }

    let mut reshare_commitments = bool_reshare.commitments;
    reshare_commitments.extend(zq_reshare.commitments);
    let mut reshare_evals = bool_reshare.evals;
    reshare_evals.extend(zq_reshare.evals);
    let mut reshare_openings = bool_reshare.openings;
    reshare_openings.extend(zq_reshare.openings);
    Ok(NPartyPreprocessing {
        n_parties: n,
        modulus,
        boolean_alpha_shares,
        zq_alpha_shares,
        party_triples,
        party_dabits,
        reshare_commitments,
        reshare_evals,
        reshare_openings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boolean_mpc::BooleanMpcError;
    use crate::boolean_mpc::spdz::gf2_64_mul;
    use crate::boolean_mpc::zq_spdz::{ZqContext, add_mod, sub_mod};
    use std::sync::OnceLock;

    /// Modulus used across the tests: the ML-DSA prime `q`.
    const Q: u32 = 8_380_417;

    /// One shared three-party bundle (two triple words, 64 daBits) reused by
    /// the invariant and corruption tests, so the expensive OT preprocessing
    /// runs once for the whole test suite; tests clone the rows they mutate.
    fn shared_bundle() -> &'static NPartyPreprocessing {
        static SHARED: OnceLock<NPartyPreprocessing> = OnceLock::new();
        SHARED.get_or_init(|| {
            preprocess_n_party(3, 2, 64, Q).expect("shared three-party preprocessing")
        })
    }

    fn check_degree1_bool(shares: &[u64], alpha: u64, secret_bit: u64, label: &str) {
        let slope = shares[0] ^ gf2_64_mul(alpha, secret_bit);
        for (p, &m) in shares.iter().enumerate() {
            let expect = gf2_64_mul(alpha, secret_bit) ^ gf2_64_mul(slope, party_point(p));
            assert_eq!(
                m, expect,
                "{label}: party {p} MAC share off the degree-1 line"
            );
        }
    }

    fn check_degree1_zq(shares: &[u32], alpha: u32, secret: u32, q: u32, label: &str) {
        let target = zq_mul(alpha, secret, q);
        let slope = zq_sub(shares[0], target, q);
        for (p, &m) in shares.iter().enumerate() {
            let expect = zq_add(target, zq_mul(slope, p as u32 + 1, q), q);
            assert_eq!(
                m, expect,
                "{label}: party {p} Z_q MAC share off the degree-1 line"
            );
        }
    }

    #[test]
    fn pairwise_ot_round_messages_are_serializable_and_select_the_choice() {
        let l = 8usize;
        let m = MIN_IKNP_OTS;
        let mut pairs = Vec::with_capacity(m);
        for j in 0..m {
            pairs.push((
                (j as u64).to_le_bytes().to_vec(),
                ((j as u64) ^ 0xdead_beef).to_le_bytes().to_vec(),
            ));
        }
        let choices: Vec<bool> = (0..m).map(|j| j % 3 == 0).collect();
        let (round, received) = pairwise_ot_exchange(0, 1, l, &pairs, &choices).expect("exchange");
        assert_eq!(round.sender, 0);
        assert_eq!(round.receiver, 1);
        assert_eq!(round.msg1.a_pubs.len(), super::super::ot::KAPPA);
        assert_eq!(round.msg2.b_pubs.len(), super::super::ot::KAPPA);
        assert_eq!(round.msg4.y0.len(), m);
        for j in 0..m {
            let want = if choices[j] { &pairs[j].1 } else { &pairs[j].0 };
            assert_eq!(&received[j], want, "OT {j}");
        }
        // The round object is a serde payload a network driver can carry.
        let json = serde_json::to_string(&round).expect("serialize round");
        let back: PairwiseOtRound = serde_json::from_str(&json).expect("deserialize round");
        assert_eq!(round, back);
    }

    #[test]
    fn chunked_pairwise_ot_matches_the_single_exchange() {
        let l = 8usize;
        // Two chunks: one full IKNP chunk plus a shorter padded tail.
        let m = MIN_IKNP_OTS + 72;
        let pairs: Vec<(Vec<u8>, Vec<u8>)> = (0..m)
            .map(|j| {
                (
                    (j as u64).to_le_bytes().to_vec(),
                    ((j as u64) ^ 0xdead_beef).to_le_bytes().to_vec(),
                )
            })
            .collect();
        let choices: Vec<bool> = (0..m).map(|j| j % 5 == 0).collect();
        let faults = NPartyFaultInjection::default();
        let got = run_pairwise_ot_chunked_sized(0, 1, l, &pairs, &choices, &faults, MIN_IKNP_OTS)
            .expect("chunked OT");
        assert_eq!(got.len(), m);
        for (j, (got_j, pair)) in got.iter().zip(&pairs).enumerate() {
            let want = if choices[j] { &pair.1 } else { &pair.0 };
            assert_eq!(got_j, want, "chunked OT {j}");
        }
        let tamper = NPartyFaultInjection {
            tamper_iknp_receiver: Some((0, 1)),
            ..NPartyFaultInjection::default()
        };
        match run_pairwise_ot_chunked_sized(0, 1, l, &pairs, &choices, &tamper, MIN_IKNP_OTS) {
            Err(NPartyOtError::Abort { parties }) => assert_eq!(parties, vec![1]),
            other => panic!("expected identified Abort, got {other:?}"),
        }
    }

    #[test]
    fn reshare_messages_round_trip_through_serde() {
        let commit = ReshareCommitMsg {
            sender: 1,
            domain: ReshareDomain::Boolean64,
            commitment: vec![7u8; RESHARE_COMMIT_BYTES],
        };
        let eval = ReshareEvalMsg {
            sender: 1,
            recipient: 2,
            domain: ReshareDomain::Zq,
            evals: vec![1, 2, 3],
        };
        let open = ReshareOpenMsg {
            sender: 0,
            domain: ReshareDomain::Boolean64,
            evals: vec![vec![1, 2], vec![3, 4], vec![5, 6]],
        };
        assert_eq!(
            serde_json::from_str::<ReshareCommitMsg>(&serde_json::to_string(&commit).unwrap())
                .unwrap(),
            commit
        );
        assert_eq!(
            serde_json::from_str::<ReshareEvalMsg>(&serde_json::to_string(&eval).unwrap()).unwrap(),
            eval
        );
        assert_eq!(
            serde_json::from_str::<ReshareOpenMsg>(&serde_json::to_string(&open).unwrap()).unwrap(),
            open
        );
    }

    #[test]
    fn preprocess_n_party_honest_path_satisfies_both_mac_domains() {
        let n = 3usize;
        let pp = shared_bundle();
        let triple_words = pp.party_triples[0].len();
        let dabit_count = pp.party_dabits[0].len();
        assert_eq!(triple_words, 2);
        assert_eq!(dabit_count, 64);
        assert_eq!(pp.n_parties, n);
        assert_eq!(pp.party_triples.len(), n);
        assert_eq!(pp.party_dabits.len(), n);
        assert_eq!(pp.boolean_alpha_shares.len(), n);
        assert_eq!(pp.zq_alpha_shares.len(), n);

        // Boolean alpha shares lie on a degree-1 line with constant term alpha.
        let alpha_b = pp.reconstructed_boolean_alpha();
        let slope_b = pp.boolean_alpha_shares[0] ^ alpha_b;
        for (p, &a) in pp.boolean_alpha_shares.iter().enumerate() {
            assert_eq!(
                a,
                alpha_b ^ gf2_64_mul(slope_b, party_point(p)),
                "Boolean alpha share {p}"
            );
        }
        let alpha_q = pp.reconstructed_zq_alpha();
        let slope_q = zq_sub(pp.zq_alpha_shares[0], alpha_q, Q);
        for (p, &a) in pp.zq_alpha_shares.iter().enumerate() {
            assert_eq!(
                a,
                zq_add(alpha_q, zq_mul(slope_q, p as u32 + 1, Q), Q),
                "Z_q alpha share {p}"
            );
        }

        // Triples: value shares XOR to a, b, c = a & b; every MAC share lies
        // on the degree-1 line with constant term alpha * bit.
        for (w, _) in pp.party_triples[0].iter().take(triple_words).enumerate() {
            let triples: Vec<&AuthLaneBeaverShare> =
                (0..n).map(|p| &pp.party_triples[p][w]).collect();
            let a_val = triples.iter().fold(0u64, |acc, t| acc ^ t.a.val);
            let b_val = triples.iter().fold(0u64, |acc, t| acc ^ t.b.val);
            let c_val = triples.iter().fold(0u64, |acc, t| acc ^ t.c.val);
            assert_eq!(c_val, a_val & b_val, "triple {w} value relation");
            assert_ne!(a_val, 0, "triple a share random");
            assert_ne!(b_val, 0, "triple b share random");
            for (name, val) in [("a", a_val), ("b", b_val), ("c", c_val)] {
                for bit in 0..LANES {
                    let shares: Vec<u64> = triples
                        .iter()
                        .map(|t| match name {
                            "a" => t.a.macs[bit],
                            "b" => t.b.macs[bit],
                            _ => t.c.macs[bit],
                        })
                        .collect();
                    check_degree1_bool(
                        &shares,
                        alpha_b,
                        (val >> bit) & 1,
                        &format!("triple {w} {name} bit {bit}"),
                    );
                }
            }
        }

        // daBits: Boolean bit shares XOR to a bit d; arithmetic shares sum to
        // the same bit mod q; both MAC domains authenticate d under the same
        // keys as the triples.
        let mut saw_zero = false;
        let mut saw_one = false;
        for (j, _) in pp.party_dabits[0].iter().take(dabit_count).enumerate() {
            let dabits: Vec<&AuthDaBitShare> = (0..n).map(|p| &pp.party_dabits[p][j]).collect();
            let bit = dabits.iter().fold(false, |acc, d| acc ^ d.boolean.bit);
            if bit {
                saw_one = true;
            } else {
                saw_zero = true;
            }
            let arith_sum = dabits
                .iter()
                .fold(0u32, |acc, d| zq_add(acc, d.arith.val, Q));
            assert_eq!(arith_sum, u32::from(bit), "daBit {j} domain agreement");
            let bool_macs: Vec<u64> = dabits.iter().map(|d| d.boolean.mac).collect();
            check_degree1_bool(
                &bool_macs,
                alpha_b,
                u64::from(bit),
                &format!("daBit {j} Boolean MAC"),
            );
            let zq_macs: Vec<u32> = dabits.iter().map(|d| d.arith.mac).collect();
            check_degree1_zq(
                &zq_macs,
                alpha_q,
                u32::from(bit),
                Q,
                &format!("daBit {j} Z_q MAC"),
            );
        }
        assert!(saw_zero && saw_one, "daBits are random bits");
        // The honest resharing transcript is consistent in both domains.
        assert!(pp.dispute_resharing(ReshareDomain::Boolean64).is_empty());
        assert!(pp.dispute_resharing(ReshareDomain::Zq).is_empty());
    }

    #[test]
    fn preprocess_n_party_four_parties_also_satisfies_invariants() {
        let n = 4usize;
        let pp = preprocess_n_party(n, 1, 0, Q).expect("4-party preprocess");
        assert_eq!(pp.party_triples.len(), n);
        let alpha_b = pp.reconstructed_boolean_alpha();
        let slope_b = pp.boolean_alpha_shares[0] ^ alpha_b;
        for (p, &a) in pp.boolean_alpha_shares.iter().enumerate() {
            assert_eq!(
                a,
                alpha_b ^ gf2_64_mul(slope_b, party_point(p)),
                "4-party Boolean alpha share {p}"
            );
        }
        let a_val = (0..n).fold(0u64, |acc, q| acc ^ pp.party_triples[q][0].a.val);
        let b_val = (0..n).fold(0u64, |acc, q| acc ^ pp.party_triples[q][0].b.val);
        let c_val = (0..n).fold(0u64, |acc, q| acc ^ pp.party_triples[q][0].c.val);
        assert_eq!(c_val, a_val & b_val);
        for bit in [0usize, 5, 63] {
            let shares: Vec<u64> = (0..n).map(|q| pp.party_triples[q][0].a.macs[bit]).collect();
            check_degree1_bool(&shares, alpha_b, (a_val >> bit) & 1, "4-party a MAC");
            let shares: Vec<u64> = (0..n).map(|q| pp.party_triples[q][0].b.macs[bit]).collect();
            check_degree1_bool(&shares, alpha_b, (b_val >> bit) & 1, "4-party b MAC");
            let shares: Vec<u64> = (0..n).map(|q| pp.party_triples[q][0].c.macs[bit]).collect();
            check_degree1_bool(&shares, alpha_b, (c_val >> bit) & 1, "4-party c MAC");
        }
        // The Z_q alpha shares are degree-1 evaluations for four parties too
        // (validated without a daBit batch to keep the OT cost bounded).
        let alpha_q = pp.reconstructed_zq_alpha();
        let slope_q = zq_sub(pp.zq_alpha_shares[0], alpha_q, Q);
        for (p, &a) in pp.zq_alpha_shares.iter().enumerate() {
            assert_eq!(
                a,
                zq_add(alpha_q, zq_mul(slope_q, p as u32 + 1, Q), Q),
                "4-party Z_q alpha share {p}"
            );
        }
    }

    #[test]
    fn n_party_triples_drive_a_three_party_spdz_session() {
        let n = 3usize;
        let pp = shared_bundle();
        let mut ctx = pp.spdz_context().expect("spdz context");
        assert_eq!(ctx.party_count(), n);

        // Two sequential authenticated 64-lane AND gates, each using one
        // triple word from the OT-generated preprocessing.
        let xs = [0x0123_4567_89ab_cdefu64, 0xf0f0_f0f0_0f0f_0f0fu64];
        let ys = [0x00ff_00ff_ff00_ff00u64, 0x1234_5678_9abc_def0u64];
        let xa = ctx.authenticate_lanes(&xs).expect("authenticate x");
        let ya = ctx.authenticate_lanes(&ys).expect("authenticate y");
        let za = ctx.and_auth_lanes(&xa, &ya).expect("AND gates");
        for g in 0..2 {
            let shares: Vec<AuthLane> = (0..n).map(|p| za[p][g]).collect();
            let opened = ctx.open_and_record(&shares);
            assert_eq!(opened, xs[g] & ys[g], "gate {g} output");
        }
        ctx.verify_mac_batch().expect("honest 3-party MAC check");
    }

    #[test]
    fn corrupted_preprocessing_triple_mac_share_is_identified() {
        let n = 3usize;
        let pp = shared_bundle();
        // Choose inputs so that d = a and e = b differ in at least one lane.
        let a_val = (0..n).fold(0u64, |acc, p| acc ^ pp.party_triples[p][0].a.val);
        let b_val = (0..n).fold(0u64, |acc, p| acc ^ pp.party_triples[p][0].b.val);
        let x = 0u64;
        let y = if a_val == b_val { 1u64 } else { 0u64 };
        for cheater in 0..n {
            let mut triples = pp.party_triples.clone();
            for bit in 0..LANES {
                triples[cheater][0].a.macs[bit] ^= 1;
                triples[cheater][0].b.macs[bit] ^= 1;
            }
            let mut ctx = SpdzContext::from_preprocessed(pp.boolean_alpha_shares.clone(), triples)
                .expect("context");
            let xa = ctx.authenticate_lanes(&[x]).expect("x");
            let ya = ctx.authenticate_lanes(&[y]).expect("y");
            let za = ctx.and_auth_lanes(&xa, &ya).expect("and");
            let shares: Vec<AuthLane> = (0..n).map(|p| za[p][0]).collect();
            assert_eq!(ctx.open_and_record(&shares), x & y);
            match ctx.verify_mac_batch() {
                Err(BooleanMpcError::MacCheckFailed { parties }) => {
                    assert_eq!(parties, vec![cheater], "cheater {cheater}");
                }
                other => panic!("expected MacCheckFailed, got {other:?}"),
            }
        }
    }

    #[test]
    fn corrupted_preprocessing_dabit_mac_share_is_identified_in_both_domains() {
        let n = 3usize;
        let pp = shared_bundle();
        let dabit_count = pp.party_dabits[0].len();
        assert_eq!(dabit_count, 64);
        for cheater in 0..n {
            // Z_q domain: corrupt party `cheater`'s MAC share of every daBit.
            let mut dabits = pp.party_dabits.clone();
            for d in dabits[cheater].iter_mut() {
                d.arith.mac = zq_add(d.arith.mac, 1, Q);
            }
            let zq_shares = pp.zq_alpha_shares.clone();
            let mut zq = ZqContext::from_preprocessed(zq_shares, Q).expect("zq ctx");
            let per_dabit: Vec<Vec<ZqAuth>> = (0..dabit_count)
                .map(|j| (0..n).map(|p| dabits[p][j].arith).collect())
                .collect();
            let want_bits: Vec<bool> = (0..dabit_count)
                .map(|j| (0..n).fold(false, |acc, p| acc ^ pp.party_dabits[p][j].boolean.bit))
                .collect();
            let mut expected_values = Vec::with_capacity(dabit_count);
            for (j, shares) in per_dabit.iter().enumerate() {
                let opened = zq.open_and_record(shares);
                assert_eq!(opened, u32::from(want_bits[j]), "daBit {j} arithmetic open");
                expected_values.push(opened);
            }
            match zq.verify_mac_batch() {
                Err(BooleanMpcError::ZqMacCheckFailed { parties }) => {
                    assert_eq!(parties, vec![cheater], "Z_q cheater {cheater}");
                }
                other => panic!("expected ZqMacCheckFailed, got {other:?}"),
            }

            // Boolean domain: corrupt the same party's Boolean MAC share and
            // open the first 64-lane word of daBits.
            let mut dabits = pp.party_dabits.clone();
            for d in dabits[cheater].iter_mut() {
                d.boolean.mac ^= 1;
            }
            let mut spdz = SpdzContext::from_preprocessed(
                pp.boolean_alpha_shares.clone(),
                vec![Vec::new(); n],
            )
            .expect("spdz ctx");
            let pack = |party: &[AuthDaBitShare]| -> AuthLane {
                let mut val = 0u64;
                let mut macs = [0u64; LANES];
                for (lane, d) in party.iter().enumerate() {
                    if d.boolean.bit {
                        val |= 1u64 << lane;
                    }
                    macs[lane] = d.boolean.mac;
                }
                AuthLane { val, macs }
            };
            let shares: Vec<AuthLane> = (0..n).map(|p| pack(&dabits[p])).collect();
            let mut expect_word = 0u64;
            for (lane, value) in expected_values.iter().enumerate() {
                if *value == 1 {
                    expect_word |= 1u64 << lane;
                }
            }
            assert_eq!(spdz.open_and_record(&shares), expect_word);
            match spdz.verify_mac_batch() {
                Err(BooleanMpcError::MacCheckFailed { parties }) => {
                    assert_eq!(parties, vec![cheater], "Boolean cheater {cheater}");
                }
                other => panic!("expected MacCheckFailed, got {other:?}"),
            }
        }
    }

    #[test]
    fn dabits_from_n_party_ot_validate_in_zq_and_boolean_contexts() {
        let n = 3usize;
        let pp = shared_bundle();
        let dabit_count = pp.party_dabits[0].len();
        assert_eq!(dabit_count, 64);
        let mut zq = pp.zq_context().expect("zq ctx");
        let mut values = Vec::with_capacity(dabit_count);
        for j in 0..dabit_count {
            let shares: Vec<ZqAuth> = (0..n).map(|p| pp.party_dabits[p][j].arith).collect();
            let opened = zq.open_and_record(&shares);
            let bit = (0..n).fold(false, |acc, p| acc ^ pp.party_dabits[p][j].boolean.bit);
            assert_eq!(opened, u32::from(bit), "daBit {j}");
            values.push(opened);
        }
        zq.verify_mac_batch().expect("Z_q MAC check of daBits");

        let mut spdz = pp.spdz_context().expect("spdz ctx");
        let pack = |party: &[AuthDaBitShare]| -> AuthLane {
            let mut val = 0u64;
            let mut macs = [0u64; LANES];
            for (lane, d) in party.iter().enumerate() {
                if d.boolean.bit {
                    val |= 1u64 << lane;
                }
                macs[lane] = d.boolean.mac;
            }
            AuthLane { val, macs }
        };
        let shares: Vec<AuthLane> = (0..n).map(|p| pack(&pp.party_dabits[p])).collect();
        let opened_word = spdz.open_and_record(&shares);
        spdz.verify_mac_batch()
            .expect("Boolean MAC check of daBits");
        let want_word = values
            .iter()
            .enumerate()
            .fold(0u64, |acc, (lane, &v)| acc | (u64::from(v) << lane));
        assert_eq!(opened_word, want_word);
    }

    #[test]
    fn n_party_preprocessing_rejects_bad_parameters() {
        assert!(matches!(
            preprocess_n_party(2, 1, 0, Q),
            Err(NPartyOtError::TooFewParties { min: 3, got: 2 })
        ));
        assert!(matches!(
            preprocess_n_party(3, 1, 0, 8_380_416),
            Err(NPartyOtError::InvalidInput(_))
        ));
        assert!(matches!(
            preprocess_n_party(3, 1, 0, 1),
            Err(NPartyOtError::InvalidInput(_))
        ));
        assert!(matches!(
            preprocess_n_party(4, 1, 0, 3),
            Err(NPartyOtError::InvalidInput(_))
        ));
    }

    #[test]
    fn iknp_receiver_cheat_is_rejected_and_identified() {
        let faults = NPartyFaultInjection {
            tamper_iknp_receiver: Some((0, 1)),
            ..NPartyFaultInjection::default()
        };
        match preprocess_n_party_with_faults(3, 0, 8, Q, &faults) {
            Err(NPartyOtError::Abort { parties }) => assert_eq!(parties, vec![1]),
            Err(other) => panic!("expected identified Abort, got {other:?}"),
            Ok(_) => panic!("expected identified Abort, preprocessing succeeded"),
        }
    }

    #[test]
    fn deviating_ot_choices_are_attributed_before_resharing() {
        // A deviation in the triple authenticated-bit / AND batches is
        // attributed to the deviating receiver before resharing.
        let faults = NPartyFaultInjection {
            deviating_choices: Some(1),
            ..NPartyFaultInjection::default()
        };
        match preprocess_n_party_with_faults(3, 1, 0, Q, &faults) {
            Err(NPartyOtError::Abort { parties }) => assert_eq!(parties, vec![1]),
            Err(other) => panic!("expected identified Abort, got {other:?}"),
            Ok(_) => panic!("expected identified Abort, got a bundle"),
        }
        // A deviation confined to the daBit authenticated-bit batch is
        // attributed the same way.
        let faults = NPartyFaultInjection {
            deviating_choices: Some(2),
            ..NPartyFaultInjection::default()
        };
        match preprocess_n_party_with_faults(3, 0, 8, Q, &faults) {
            Err(NPartyOtError::Abort { parties }) => assert_eq!(parties, vec![2]),
            Err(other) => panic!("expected identified Abort, got {other:?}"),
            Ok(_) => panic!("expected identified Abort, got a bundle"),
        }
    }

    #[test]
    fn resharing_fault_is_attributed_before_bundle_export() {
        let faults = NPartyFaultInjection {
            tamper_reshare_eval: Some((2, 0)),
            ..NPartyFaultInjection::default()
        };
        match preprocess_n_party_with_faults(3, 1, 0, Q, &faults) {
            Err(NPartyOtError::Abort { parties }) => assert_eq!(parties, vec![2]),
            Err(other) => panic!("expected identified Abort, got {other:?}"),
            Ok(_) => panic!("expected identified Abort, got a bundle"),
        }
    }

    #[test]
    fn reshare_cheat_is_resolved_from_commitments_and_openings() {
        let n = 3usize;
        let len = 3usize;
        let additive_bool: Vec<Vec<u64>> = vec![
            vec![0x1111_2222_3333_4444, 0xaaaa_bbbb_cccc_dddd, 7],
            vec![0x5555_6666_7777_8888, 0x1234_5678_9abc_def0, 9],
            vec![0x9999_aaaa_bbbb_cccc, 0x0fed_cba9_8765_4321, 11],
        ];
        let honest = reshare_additive_to_degree1(
            ReshareDomain::Boolean64,
            &additive_bool,
            Q,
            &NPartyFaultInjection::default(),
        )
        .expect("reshare");
        // The recipient's summed evaluations are degree-1 evaluations of the
        // XOR of the additive shares.
        for k in 0..len {
            let secret = additive_bool.iter().fold(0u64, |acc, row| acc ^ row[k]);
            let slope = honest.shares[0][k] ^ secret;
            for (p, row) in honest.shares.iter().enumerate() {
                assert_eq!(
                    row[k],
                    secret ^ gf2_64_mul(slope, party_point(p)),
                    "element {k} party {p}"
                );
            }
        }
        let offenders = resolve_reshare_dispute(
            ReshareDomain::Boolean64,
            n,
            Q,
            &honest.commitments,
            &honest.evals,
            &honest.openings,
        );
        assert!(offenders.is_empty(), "honest resharing is consistent");

        // A resharer that sends a recipient an evaluation different from its
        // commitment is identified.
        let faults = NPartyFaultInjection {
            tamper_reshare_eval: Some((2, 0)),
            ..NPartyFaultInjection::default()
        };
        let tampered =
            reshare_additive_to_degree1(ReshareDomain::Boolean64, &additive_bool, Q, &faults)
                .expect("tampered reshare");
        let offenders = resolve_reshare_dispute(
            ReshareDomain::Boolean64,
            n,
            Q,
            &tampered.commitments,
            &tampered.evals,
            &tampered.openings,
        );
        assert_eq!(offenders, vec![2]);

        // The same checks hold in the Z_q domain (linear shares mod q).
        let additive_zq: Vec<Vec<u64>> = vec![vec![5, 10, 20], vec![7, 11, 30], vec![9, 13, 40]];
        let honest_zq = reshare_additive_to_degree1(
            ReshareDomain::Zq,
            &additive_zq,
            Q,
            &NPartyFaultInjection::default(),
        )
        .expect("zq reshare");
        for k in 0..len {
            let secret = additive_zq
                .iter()
                .fold(0u32, |acc, row| add_mod(acc, row[k] as u32, Q));
            let slope = sub_mod(honest_zq.shares[0][k] as u32, secret, Q);
            for (p, row) in honest_zq.shares.iter().enumerate() {
                assert_eq!(
                    row[k] as u32,
                    add_mod(secret, zq_mul(slope, p as u32 + 1, Q), Q),
                    "zq element {k} party {p}"
                );
            }
        }
        assert!(
            resolve_reshare_dispute(
                ReshareDomain::Zq,
                n,
                Q,
                &honest_zq.commitments,
                &honest_zq.evals,
                &honest_zq.openings,
            )
            .is_empty()
        );
        let tampered_zq = reshare_additive_to_degree1(ReshareDomain::Zq, &additive_zq, Q, &faults)
            .expect("tampered zq reshare");
        assert_eq!(
            resolve_reshare_dispute(
                ReshareDomain::Zq,
                n,
                Q,
                &tampered_zq.commitments,
                &tampered_zq.evals,
                &tampered_zq.openings,
            ),
            vec![2]
        );

        // A resharer whose opening is not affine in X_p (or does not match
        // its commitment) is identified even without a received-eval mismatch.
        let mut openings = honest.openings.clone();
        let victim = openings
            .iter_mut()
            .find(|o| o.sender == 1)
            .expect("opening");
        victim.evals[0][0] ^= 1;
        let offenders = resolve_reshare_dispute(
            ReshareDomain::Boolean64,
            n,
            Q,
            &honest.commitments,
            &honest.evals,
            &openings,
        );
        assert_eq!(offenders, vec![1]);
    }

    #[test]
    fn additive_dabits_recursion_matches_three_party_xor() {
        // Directly exercise the prefix-XOR B2A over Z_q for all three-party
        // bit patterns in one batch (column k holds pattern k).
        let n = 3usize;
        let key = [11u32, 22, 33];
        let alpha_q = add_mod(add_mod(key[0], key[1], Q), key[2], Q);
        let bits: Vec<Vec<bool>> = (0..n)
            .map(|p| (0u8..8).map(|k| (k >> p) & 1 == 1).collect())
            .collect();
        let (arith, macs) = additive_dabits_arithmetic(&key, &bits, Q).expect("dabits");
        for k in 0u8..8 {
            let xor = (k & 1 == 1) ^ ((k >> 1) & 1 == 1) ^ ((k >> 2) & 1 == 1);
            let sum = arith
                .iter()
                .fold(0u32, |acc, row| add_mod(acc, row[k as usize], Q));
            assert_eq!(sum, u32::from(xor), "pattern {k:#b}");
            let mac_sum = macs
                .iter()
                .fold(0u32, |acc, row| add_mod(acc, row[k as usize], Q));
            assert_eq!(mac_sum, if xor { alpha_q } else { 0 }, "pattern {k:#b}");
        }
    }

    #[test]
    fn from_preprocessed_validates_party_and_triple_shapes() {
        assert!(SpdzContext::from_preprocessed(vec![1, 2, 3], vec![Vec::new(); 3]).is_ok());
        assert!(matches!(
            SpdzContext::from_preprocessed(vec![1, 2], vec![Vec::new()]),
            Err(BooleanMpcError::PartyCountMismatch { .. })
        ));
        assert!(matches!(
            SpdzContext::from_preprocessed(vec![1], vec![Vec::new()]),
            Err(BooleanMpcError::TooFewParties { .. })
        ));
        let mut triples: Vec<Vec<AuthLaneBeaverShare>> = vec![Vec::new(); 3];
        triples[0].push(AuthLaneBeaverShare::default());
        assert!(matches!(
            SpdzContext::from_preprocessed(vec![1, 2, 3], triples),
            Err(BooleanMpcError::PartyCountMismatch { .. })
        ));
        assert!(ZqContext::from_preprocessed(vec![1, 2, 3], Q).is_ok());
        assert!(matches!(
            ZqContext::from_preprocessed(vec![1], Q),
            Err(BooleanMpcError::TooFewParties { .. })
        ));
        assert!(matches!(
            ZqContext::from_preprocessed(vec![1, 2], 0),
            Err(BooleanMpcError::PartyCountZero)
        ));
    }
}
