//! Networked full-MPC ML-DSA signing over the framework session layer
//! (#663).
//!
//! [`crate::mpc::signer::sign_authenticated`] evaluates the full-MPC
//! circuits in-process with every party's shares in one place. This module
//! runs the **same circuits** as a round-by-round protocol: each party holds
//! only its own share of every wire, and every AND-gate batch, opening and
//! batch MAC check is an exchange of broadcast messages through the
//! framework's [`confium_tc::session::Session`] round engine (`round_step`).
//!
//! # Scheme
//!
//! `Full-MPC-ML-DSA-44` / `-65` / `-87` are registry-registered `Signature`
//! schemes. One session is **one FIPS 204 signing attempt**:
//!
//! - Every AND-gate batch broadcasts each party's masked Beaver operands
//!   (`d = x ⊕ a`, `e = y ⊕ b`); every opening batch broadcasts the
//!   party's value shares. One framework round per gate batch or opening
//!   batch.
//! - Every batch MAC check (Boolean `GF(2^64)` and `Z_q`) broadcasts one
//!   Fiat–Shamir contribution `σ_p` and checks the degree-1 line through
//!   the origin; a single corrupt MAC share is identified for `n >= 3`
//!   (scheme error code [`crate::error::mac_abort_code`]; decode with
//!   [`crate::error::mac_check_failed_parties`] /
//!   [`crate::error::mac_check_failed_parties_of`]).
//! - The session result is `0x01 ‖ signature` when the attempt is accepted
//!   and `0x00` after a MAC-checked rejection; the caller starts a fresh
//!   session with fresh preprocessing for the next attempt.
//!   [`sign_networked`] drives that rejection loop over the framework
//!   session engine and returns the standard signature.
//!
//! # Preprocessing (trusted dealer and OT)
//!
//! [`preprocess_attempt`] produces one input blob per party for one
//! attempt from a trusted dealer: this party's additive key share, its
//! `alpha` shares, its authenticated Beaver triples, the authenticated rows
//! of every owner's key-share input and its daBit batches (Boolean and `Z_q`
//! halves). The preprocessing material — not OS randomness at signing time —
//! fixes the attempt's randomness, exactly like the in-process
//! authenticated layer. It is the explicit trusted-dealer seam (used by
//! tests and by callers that deliberately run a dealer); [`sign_networked`]
//! never selects it.
//!
//! [`preprocess_attempt_ot`] generates the same blob format from the OT
//! stack for **every** roster size, so the networked full-MPC ML-DSA path
//! has no OS-RNG trusted preprocessor for any party count:
//!
//! - [`preprocess_attempt_ot_two_party`] (#739): for a two-party roster,
//!   the two-party OT stack (`boolean_mpc::ot::TwoPartyOtPreprocessor`) —
//!   the Boolean and `Z_q` MAC key shares, the per-attempt 64-lane
//!   authenticated Beaver triples (in bounded OT batches), the both-domain
//!   daBits and the owners' `Z_q` key-share input rows all come from base
//!   OT + IKNP extension + COT under one OT key pair.
//! - [`preprocess_attempt_ot_n_party`] (#765): for three or more parties,
//!   the n-party OT stack (`boolean_mpc::ot_n::preprocess_n_party`) —
//!   TinyOT-style pairwise-COT authenticated bits, GMW/OT-based Boolean AND,
//!   a prefix-XOR OT bit-to-arithmetic conversion for the daBits and a
//!   committed additive-to-degree-1 Shamir resharing, under one degree-1
//!   shared Boolean and `Z_q` key. The blob carries the reshared triples,
//!   the daBit batches repacked into the plane/arithmetic layout, the alpha
//!   shares from the bundle, and the owners' key-share rows authenticated
//!   under the OT `Z_q` key (`ZqContext::from_preprocessed` +
//!   `authenticate_owned_many`).
//!
//! [`sign_networked`] selects [`preprocess_attempt_ot`] for every roster of
//! at least two parties; the additive/OT phase is checked by
//! `ot_n::preprocess_n_party` before resharing (identifiable abort on a
//! deviating party).
//!
//! # Cost
//!
//! One ML-DSA-44 attempt is ≈ 28k 64-lane AND gates and ≈ 109k daBits:
//! ≈ one framework round per gate/opening batch (tens of thousands of
//! `u32` rounds per attempt) and a ≈ 45 MB preprocessing blob per party.
//! The OT-preprocessed two-party attempt draws ≈ 28k 64-lane triples
//! (≈ 21.5M IKNP OTs), ≈ 109k daBits (≈ 0.5M OTs) and ≈ 6k `Z_q`
//! key-share coefficients (≈ 0.7M OTs) from the OT stack, so its
//! preprocessing is offline-heavy relative to the online rounds. A
//! three-party ML-DSA-44 attempt draws ≈ 33k triples and the same daBit
//! volume through the pairwise IKNP exchanges of all ordered party pairs
//! (≈ 50M IKNP OTs).

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;

use confium_tc::boolean_mpc::ot::{AuthDaBitShare, TwoPartyOtPreprocessor};
use confium_tc::boolean_mpc::ot_n::{NPartyOtError, NPartyPreprocessing, preprocess_n_party};
use confium_tc::boolean_mpc::spdz::{
    AuthLane, AuthLaneBeaverShare, check_sigma_line, mac_check_sigma, share_lanes_trusted,
    trusted_preprocessing, trusted_triples,
};
use confium_tc::boolean_mpc::zq_spdz::{
    ZqAuth, ZqContext, add_mod, check_zq_sigma_line, mul_mod, zq_mac_check_sigma,
};
use confium_tc::message::Message;
use confium_tc::party::{Party, PartyList};
use confium_tc::registry::{RoundResult, SessionImpl, TcScheme, TcSchemeKind};
use confium_tc::session::{Session, SessionParams};
use confium_tc::share::Share;
use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use zeroize::Zeroize;

use crate::error::{Error, Result};
use crate::hash::shake256_64;
use crate::mpc::arith::AuthDaBitSource;
use crate::mpc::backend::{ArithBackend, BooleanBackend};
use crate::mpc::signer::{
    MAX_SIGN_ATTEMPTS, MpcKeyShare, MpcSignature, sign_authenticated_attempt, signing_context,
};
use crate::params::Params;
use crate::poly::{N, Poly, Q};

/// Preprocessing blob magic (`"CFMPCN01"`) and format version.
const BLOB_MAGIC: &[u8; 8] = b"CFMPCN01";
const BLOB_VERSION: u8 = 1;

/// Result status byte: the attempt was rejected by FIPS 204 rejection
/// sampling (start a fresh session with fresh preprocessing).
pub const STATUS_REJECTED: u8 = 0x00;

/// Result status byte: the attempt was accepted; the remaining result bytes
/// are the standard FIPS 204 signature.
pub const STATUS_ACCEPTED: u8 = 0x01;

/// Registered scheme name for networked full-MPC ML-DSA-44 signing.
pub const SCHEME_NAME_44: &str = "Full-MPC-ML-DSA-44";
/// Registered scheme name for networked full-MPC ML-DSA-65 signing.
pub const SCHEME_NAME_65: &str = "Full-MPC-ML-DSA-65";
/// Registered scheme name for networked full-MPC ML-DSA-87 signing.
pub const SCHEME_NAME_87: &str = "Full-MPC-ML-DSA-87";

/// Upper bound on framework rounds one attempt may take; guards the driver
/// against a stuck session.
const MAX_ATTEMPT_ROUNDS: usize = 4_000_000;

fn bad(msg: &'static str) -> Error {
    Error::MalformedShare(msg)
}

/// Errors surfaced by a session over the framework boundary keep the raw
/// scheme sub-code so MAC-abort codes stay decodable.
fn framework_error(err: confium_tc::Error) -> Error {
    match err {
        confium_tc::Error::SchemeInternalError { code, .. } => Error::Framework { code },
        other => Error::Framework { code: other.code() },
    }
}

/// Registered scheme name of the networked full-MPC signer for a parameter
/// set.
#[must_use]
pub fn scheme_name(params: &Params) -> Option<&'static str> {
    match params.tag {
        t if t == Params::of::<MlDsa44>().tag => Some(SCHEME_NAME_44),
        t if t == Params::of::<MlDsa65>().tag => Some(SCHEME_NAME_65),
        t if t == Params::of::<MlDsa87>().tag => Some(SCHEME_NAME_87),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Preprocessing blob
// ---------------------------------------------------------------------------

/// One preprocessed daBit batch: `planes` are this party's authenticated
/// Boolean shares of the batch's 64-lane mask planes and `arith` its
/// `Z_q`-authenticated shares of the 64 lane integers.
struct DabitBatch {
    planes: Vec<AuthLane>,
    arith: Vec<ZqAuth>,
}

/// Everything one party needs to run one signing attempt.
struct PartyPreprocessing {
    role: usize,
    n_parties: usize,
    alpha_share: u64,
    zq_alpha_share: u32,
    public_key: Vec<u8>,
    s1: Vec<Poly>,
    s2: Vec<Poly>,
    t0: Vec<Poly>,
    triples: Vec<AuthLaneBeaverShare>,
    key_rows: Vec<Vec<ZqAuth>>,
    dabits: Vec<DabitBatch>,
}

/// Gate, daBit and key-authentication counts of one signing attempt.
#[derive(Clone)]
struct AttemptShape {
    triples: usize,
    dabits: usize,
    dabit_widths: Vec<usize>,
    key_auth_lens: Vec<usize>,
}

/// Per-party authenticated share of the public 64-lane word `word`.
fn public_auth_lane(word: u64, is_party_zero: bool, alpha_share: u64) -> AuthLane {
    let mut macs = [0u64; 64];
    for (bit, mac) in macs.iter_mut().enumerate() {
        if (word >> bit) & 1 == 1 {
            *mac = alpha_share;
        }
    }
    AuthLane {
        val: if is_party_zero { word } else { 0 },
        macs,
    }
}

/// Lane integers of a daBit batch: lane `l` holds `Σ_j 2^j · bit_l(word_j)`.
fn dabit_lane_values(words: &[u64]) -> [u32; 64] {
    let mut lane_values = [0u32; 64];
    for (lane, slot) in lane_values.iter_mut().enumerate() {
        let mut v = 0u32;
        for (j, &word) in words.iter().enumerate() {
            if (word >> lane) & 1 == 1 {
                v += 1u32 << j;
            }
        }
        *slot = v % Q;
    }
    lane_values
}

fn random_words(count: usize) -> Result<Vec<u64>> {
    let mut raw = vec![0u8; count * 8];
    getrandom::fill(&mut raw).map_err(|e| Error::Randomness(e.to_string()))?;
    let out = raw
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| u64::from_le_bytes(*c))
        .collect();
    raw.zeroize();
    Ok(out)
}

fn polyvec_u32(polys: &[Poly]) -> impl Iterator<Item = u32> + '_ {
    polys.iter().flat_map(|p| p.iter().copied())
}

fn put_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn put_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn put_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn put_lane(buf: &mut Vec<u8>, lane: &AuthLane) {
    put_u64(buf, lane.val);
    for &mac in &lane.macs {
        put_u64(buf, mac);
    }
}

fn put_zq(buf: &mut Vec<u8>, z: &ZqAuth) {
    put_u32(buf, z.val);
    put_u32(buf, z.mac);
}

/// Little-endian reader over a byte slice.
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(bad("preprocessing blob length overflow"))?;
        let out = self
            .buf
            .get(self.pos..end)
            .ok_or(bad("truncated preprocessing blob"))?;
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().expect("2B")))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4B")))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8B")))
    }

    fn lane(&mut self) -> Result<AuthLane> {
        let val = self.u64()?;
        let mut macs = [0u64; 64];
        for mac in &mut macs {
            *mac = self.u64()?;
        }
        Ok(AuthLane { val, macs })
    }

    fn zq(&mut self) -> Result<ZqAuth> {
        Ok(ZqAuth {
            val: self.u32()?,
            mac: self.u32()?,
        })
    }

    fn polys(&mut self, count: usize) -> Result<Vec<Poly>> {
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let mut poly = [0u32; N];
            for c in &mut poly {
                *c = self.u32()?;
            }
            out.push(poly);
        }
        Ok(out)
    }
}

/// The per-party material encoded into one preprocessing blob.
struct PartyBlob<'a> {
    role: usize,
    n_parties: usize,
    alpha_share: u64,
    zq_alpha_share: u32,
    key: &'a MpcKeyShare,
    triples: &'a [AuthLaneBeaverShare],
    key_rows: &'a [Vec<ZqAuth>],
    dabits: &'a [DabitBatch],
}

/// Encode one party's preprocessing blob for one signing attempt.
fn encode_party_blob(params: &Params, blob: &PartyBlob<'_>) -> Vec<u8> {
    let PartyBlob {
        role,
        n_parties,
        alpha_share,
        zq_alpha_share,
        key,
        triples,
        key_rows,
        dabits,
    } = *blob;
    let mut buf = Vec::with_capacity(
        64 + key.public_key().len()
            + (params.l + 2 * params.k) * N * 4
            + triples.len() * 3 * 520
            + dabits.len() * 64 * 8,
    );
    buf.extend_from_slice(BLOB_MAGIC);
    buf.push(BLOB_VERSION);
    buf.push(params.tag);
    buf.push(u8::try_from(role).expect("party index fits a byte"));
    put_u16(
        &mut buf,
        u16::try_from(n_parties).expect("party count fits u16"),
    );
    put_u64(&mut buf, alpha_share);
    put_u32(&mut buf, zq_alpha_share);
    put_u32(
        &mut buf,
        u32::try_from(key.public_key().len()).expect("public key length fits u32"),
    );
    buf.extend_from_slice(key.public_key());
    put_u16(&mut buf, u16::try_from(params.l).expect("l fits u16"));
    for v in polyvec_u32(key.s1_additive()) {
        put_u32(&mut buf, v);
    }
    put_u16(&mut buf, u16::try_from(params.k).expect("k fits u16"));
    for v in polyvec_u32(key.s2_additive()) {
        put_u32(&mut buf, v);
    }
    put_u16(&mut buf, u16::try_from(params.k).expect("k fits u16"));
    for v in polyvec_u32(key.t0_additive()) {
        put_u32(&mut buf, v);
    }
    put_u32(
        &mut buf,
        u32::try_from(triples.len()).expect("triple count fits u32"),
    );
    for t in triples {
        put_lane(&mut buf, &t.a);
        put_lane(&mut buf, &t.b);
        put_lane(&mut buf, &t.c);
    }
    put_u16(
        &mut buf,
        u16::try_from(key_rows.len()).expect("key row count fits u16"),
    );
    for row in key_rows {
        put_u32(
            &mut buf,
            u32::try_from(row.len()).expect("row length fits u32"),
        );
        for z in row {
            put_zq(&mut buf, z);
        }
    }
    put_u16(
        &mut buf,
        u16::try_from(dabits.len()).expect("daBit batch count fits u16"),
    );
    for batch in dabits {
        put_u16(
            &mut buf,
            u16::try_from(batch.planes.len()).expect("daBit width fits u16"),
        );
        for lane in &batch.planes {
            put_lane(&mut buf, lane);
        }
        for z in &batch.arith {
            put_zq(&mut buf, z);
        }
    }
    buf
}

/// Decode and validate one party's preprocessing blob.
fn decode_party_blob(
    blob: &[u8],
    params: &Params,
    role: usize,
    n_parties: usize,
) -> Result<PartyPreprocessing> {
    let mut c = Cursor { buf: blob, pos: 0 };
    if c.take(8)? != BLOB_MAGIC {
        return Err(bad("bad preprocessing blob magic"));
    }
    if c.u8()? != BLOB_VERSION {
        return Err(bad("unsupported preprocessing blob version"));
    }
    let tag = c.u8()?;
    if tag != params.tag {
        return Err(Error::ShareParameterMismatch {
            found: tag,
            expected: params.tag,
        });
    }
    if usize::from(c.u8()?) != role {
        return Err(bad("preprocessing blob is for another party slot"));
    }
    let blob_parties = usize::from(c.u16()?);
    if blob_parties != n_parties {
        return Err(Error::SharePartyCountMismatch {
            share_party_count: u32::try_from(blob_parties).unwrap_or(u32::MAX),
            session_party_count: u32::try_from(n_parties).unwrap_or(u32::MAX),
        });
    }
    let alpha_share = c.u64()?;
    let zq_alpha_share = c.u32()?;
    let pk_len = usize::try_from(c.u32()?).map_err(|_| bad("public key length"))?;
    let public_key = c.take(pk_len)?.to_vec();
    if usize::from(c.u16()?) != params.l {
        return Err(bad("preprocessing blob s1 length mismatch"));
    }
    let s1 = c.polys(params.l)?;
    if usize::from(c.u16()?) != params.k {
        return Err(bad("preprocessing blob s2 length mismatch"));
    }
    let s2 = c.polys(params.k)?;
    if usize::from(c.u16()?) != params.k {
        return Err(bad("preprocessing blob t0 length mismatch"));
    }
    let t0 = c.polys(params.k)?;
    let triple_count = usize::try_from(c.u32()?).map_err(|_| bad("triple count"))?;
    let mut triples = Vec::with_capacity(triple_count);
    for _ in 0..triple_count {
        triples.push(AuthLaneBeaverShare {
            a: c.lane()?,
            b: c.lane()?,
            c: c.lane()?,
        });
    }
    let row_count = usize::from(c.u16()?);
    let mut key_rows = Vec::with_capacity(row_count);
    for _ in 0..row_count {
        let len = usize::try_from(c.u32()?).map_err(|_| bad("key row length"))?;
        let mut row = Vec::with_capacity(len);
        for _ in 0..len {
            row.push(c.zq()?);
        }
        key_rows.push(row);
    }
    let batch_count = usize::from(c.u16()?);
    let mut dabits = Vec::with_capacity(batch_count);
    for _ in 0..batch_count {
        let width = usize::from(c.u16()?);
        let mut planes = Vec::with_capacity(width);
        for _ in 0..width {
            planes.push(c.lane()?);
        }
        let mut arith = Vec::with_capacity(64);
        for _ in 0..64 {
            arith.push(c.zq()?);
        }
        dabits.push(DabitBatch { planes, arith });
    }
    if c.pos != blob.len() {
        return Err(bad("trailing bytes in preprocessing blob"));
    }
    Ok(PartyPreprocessing {
        role,
        n_parties,
        alpha_share,
        zq_alpha_share,
        public_key,
        s1,
        s2,
        t0,
        triples,
        key_rows,
        dabits,
    })
}

// ---------------------------------------------------------------------------
// Attempt shape (dry run over the circuits)
// ---------------------------------------------------------------------------

/// A backend that evaluates no cryptography: it records the shape of the
/// circuit (every AND-gate batch, daBit batch and key-authentication call)
/// and always rejects at the acceptance bit.
struct DryBool {
    n: usize,
    consumed: usize,
    widths: RefCell<Vec<usize>>,
}

impl BooleanBackend for DryBool {
    type Word = AuthLane;

    fn fresh(_party_count: usize) -> Result<Self> {
        Err(Error::RosterConfig(
            "dry-run backend cannot be preprocessed",
        ))
    }

    fn party_count(&self) -> usize {
        self.n
    }

    fn alpha_share(&self, _party: usize) -> u64 {
        0
    }

    fn public_lane(&self, _party: usize, _c: u64) -> AuthLane {
        AuthLane::default()
    }

    fn owner_share(&self, _owner: usize, _word: u64) -> Result<Vec<AuthLane>> {
        Err(Error::RosterConfig("dry-run backend has no input sharing"))
    }

    fn authenticate_lanes(&self, plain_lanes: &[u64]) -> Result<Vec<Vec<AuthLane>>> {
        self.widths.borrow_mut().push(plain_lanes.len());
        Ok(vec![vec![AuthLane::default(); plain_lanes.len()]; self.n])
    }

    fn and_lanes(
        &mut self,
        x: &[Vec<AuthLane>],
        _y: &[Vec<AuthLane>],
    ) -> Result<Vec<Vec<AuthLane>>> {
        let width = x.first().map_or(0, Vec::len);
        self.consumed += width;
        Ok(vec![vec![AuthLane::default(); width]; self.n])
    }

    fn and_one(&mut self, _x: &[AuthLane], _y: &[AuthLane]) -> Result<Vec<AuthLane>> {
        self.consumed += 1;
        Ok(vec![AuthLane::default(); self.n])
    }

    fn open_lane(&mut self, _shares: &[AuthLane]) -> u64 {
        0
    }

    fn open_batch(&mut self, lanes: &[Vec<AuthLane>]) -> Vec<u64> {
        vec![0; lanes.len()]
    }

    fn verify_opens(&mut self) -> Result<()> {
        Ok(())
    }

    fn consumed(&self) -> usize {
        self.consumed
    }
}

/// Arithmetic-layer dry-run backend (see [`DryBool`]).
struct DryZq {
    n: usize,
    key_auth_lens: Vec<usize>,
}

impl ArithBackend for DryZq {
    fn party_count(&self) -> usize {
        self.n
    }

    fn alpha_share(&self, _party: usize) -> u32 {
        0
    }

    fn authenticate_owned_many(
        &mut self,
        _owner: usize,
        values: &[u32],
    ) -> Result<Vec<Vec<ZqAuth>>> {
        self.key_auth_lens.push(values.len());
        Ok(vec![vec![ZqAuth::default(); values.len()]; self.n])
    }

    fn authenticate_random_many(&mut self, values: &[u32]) -> Result<Vec<Vec<ZqAuth>>> {
        Ok(vec![vec![ZqAuth::default(); values.len()]; self.n])
    }

    fn open_and_record(&mut self, _shares: &[ZqAuth]) -> u32 {
        0
    }

    fn open_batch(&mut self, openings: &[Vec<ZqAuth>]) -> Vec<u32> {
        vec![0; openings.len()]
    }

    fn verify_mac_batch(&mut self) -> Result<()> {
        Ok(())
    }

    fn add(&self, a: &[ZqAuth], _b: &[ZqAuth]) -> Vec<ZqAuth> {
        vec![ZqAuth::default(); a.len()]
    }

    fn scale(&self, a: &[ZqAuth], _c: u32) -> Vec<ZqAuth> {
        vec![ZqAuth::default(); a.len()]
    }

    fn add_const(&self, a: &[ZqAuth], _c: u32) -> Vec<ZqAuth> {
        vec![ZqAuth::default(); a.len()]
    }
}

fn compute_attempt_shape<P: MlDsaParams>(n: usize) -> Result<AttemptShape> {
    let params = Params::of::<P>();
    let public_key = vec![0u8; params.public_key_bytes];
    let tr = shake256_64(&[&public_key]);
    let keys: Vec<MpcKeyShare> = (0..n)
        .map(|p| {
            MpcKeyShare::from_additive_parts(
                params,
                1,
                u16::try_from(p + 1).expect("party index fits u16"),
                public_key.clone(),
                tr,
                vec![[0u32; N]; params.l],
                vec![[0u32; N]; params.k],
                vec![[0u32; N]; params.k],
            )
        })
        .collect();
    let sc = signing_context::<P>(&keys, &[], &[])?;
    let mut pool = DryBool {
        n,
        consumed: 0,
        widths: RefCell::new(Vec::new()),
    };
    let mut zq = DryZq {
        n,
        key_auth_lens: Vec::new(),
    };
    let mut dabits = 0usize;
    let mut triples = 0usize;
    let mut source = AuthDaBitSource::Trusted;
    let outcome = sign_authenticated_attempt::<P, DryBool, DryZq>(
        &sc,
        &keys,
        &mut pool,
        &mut zq,
        &mut dabits,
        &mut triples,
        &mut source,
    )?;
    if outcome.is_some() {
        return Err(Error::Internal(
            "dry-run signing attempt unexpectedly accepted",
        ));
    }
    Ok(AttemptShape {
        triples: pool.consumed,
        dabits,
        dabit_widths: pool.widths.borrow().clone(),
        key_auth_lens: zq.key_auth_lens,
    })
}

fn attempt_shape<P: MlDsaParams>(n: usize) -> Result<Arc<AttemptShape>> {
    type ShapeCache = Mutex<HashMap<(u8, usize), Arc<AttemptShape>>>;
    static CACHE: OnceLock<ShapeCache> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (Params::of::<P>().tag, n);
    if let Some(shape) = cache.lock().expect("shape cache lock").get(&key) {
        return Ok(Arc::clone(shape));
    }
    let shape = Arc::new(compute_attempt_shape::<P>(n)?);
    cache
        .lock()
        .expect("shape cache lock")
        .insert(key, Arc::clone(&shape));
    Ok(shape)
}

/// Number of single-bit daBits consumed by one attempt: the sum of the
/// batch widths times the 64 lanes per plane.
fn total_dabit_count(shape: &AttemptShape) -> Result<usize> {
    shape
        .dabit_widths
        .iter()
        .try_fold(0usize, |acc, &w| {
            w.checked_mul(64).and_then(|x| acc.checked_add(x))
        })
        .ok_or(Error::Internal("daBit count overflow"))
}

/// Repack per-party single-bit OT daBits into the blob's batch layout: for
/// each `width`-plane batch, plane `j`'s lane `lane` bit and MAC come from
/// the corresponding single-bit daBit, and the 64 `Z_q` lane values are the
/// weighted sums `Σ_j 2^j · bit_j mod Q` over the same daBits.
fn repack_dabit_batches(
    shape: &AttemptShape,
    dabits: &[Vec<AuthDaBitShare>],
) -> Result<Vec<Vec<DabitBatch>>> {
    let n = dabits.len();
    let total_dabits = total_dabit_count(shape)?;
    if dabits.iter().any(|row| row.len() != total_dabits) {
        return Err(Error::Internal("daBit count mismatch"));
    }
    let mut batches: Vec<Vec<DabitBatch>> = (0..n).map(|_| Vec::new()).collect();
    let mut cursor = 0usize;
    for &width in &shape.dabit_widths {
        if width > 32 {
            return Err(Error::Internal("daBit batch width exceeds 32 planes"));
        }
        let mut planes: Vec<Vec<AuthLane>> = (0..n).map(|_| Vec::with_capacity(width)).collect();
        let mut arith: Vec<Vec<ZqAuth>> = vec![vec![ZqAuth::default(); 64]; n];
        for plane in 0..width {
            let weight = ((1u64 << plane) % u64::from(Q)) as u32;
            let mut lanes = vec![AuthLane::default(); n];
            for (party, lane_arith) in arith.iter_mut().enumerate() {
                for (lane, slot) in lane_arith.iter_mut().enumerate() {
                    let d = dabits[party][cursor + plane * 64 + lane];
                    if d.boolean.bit {
                        lanes[party].val |= 1u64 << lane;
                    }
                    lanes[party].macs[lane] = d.boolean.mac;
                    slot.val = add_mod(slot.val, mul_mod(weight, d.arith.val, Q), Q);
                    slot.mac = add_mod(slot.mac, mul_mod(weight, d.arith.mac, Q), Q);
                }
            }
            for (party_planes, lane) in planes.iter_mut().zip(lanes) {
                party_planes.push(lane);
            }
        }
        cursor += width * 64;
        for (party_batches, (party_planes, party_arith)) in
            batches.iter_mut().zip(planes.into_iter().zip(arith))
        {
            party_batches.push(DabitBatch {
                planes: party_planes,
                arith: party_arith,
            });
        }
    }
    if cursor != total_dabits {
        return Err(Error::Internal("daBit consumption mismatch"));
    }
    Ok(batches)
}

/// Per-party key-authentication rows (`key_rows[party][call][coefficient]`).
type KeyRows = Vec<Vec<Vec<ZqAuth>>>;

/// Per-party `Z_q` rows returned by an owner-input authentication callback.
type OwnedAuthRows = Vec<Vec<ZqAuth>>;

/// Callback authenticating one owner's flat key-share values: returns
/// `out[party][coefficient]`.
type OwnedAuthFn<'a> = dyn FnMut(usize, &[u32]) -> Result<OwnedAuthRows> + 'a;

/// Authenticate every owner's key-share polyvectors (`s1`, `s2`, `t0`) via
/// `auth(owner, flat_values)` and group the per-party `Z_q` rows in the
/// order the networked circuit consumes them (`key_rows[party]`).
fn collect_key_rows(
    keys: &[MpcKeyShare],
    shape: &AttemptShape,
    auth: &mut OwnedAuthFn<'_>,
) -> Result<KeyRows> {
    let n = keys.len();
    let mut key_rows: KeyRows = vec![Vec::new(); n];
    let s1: Vec<&[Poly]> = keys.iter().map(|k| k.s1_additive()).collect();
    let s2: Vec<&[Poly]> = keys.iter().map(|k| k.s2_additive()).collect();
    let t0: Vec<&[Poly]> = keys.iter().map(|k| k.t0_additive()).collect();
    let mut expected_lens = shape.key_auth_lens.iter();
    for polyvec in [s1.as_slice(), s2.as_slice(), t0.as_slice()] {
        for (owner, values) in polyvec.iter().enumerate() {
            let values: &[Poly] = values;
            let flat: Vec<u32> = polyvec_u32(values).collect();
            if expected_lens.next().copied() != Some(flat.len()) {
                return Err(Error::Internal(
                    "preprocessing shape does not match the circuit",
                ));
            }
            let shares = auth(owner, &flat)?;
            if shares.len() != n {
                return Err(Error::Internal("key authentication party count mismatch"));
            }
            for (p, row) in shares.into_iter().enumerate() {
                key_rows[p].push(row);
            }
        }
    }
    if expected_lens.next().is_some() {
        return Err(Error::Internal(
            "preprocessing shape does not match the circuit",
        ));
    }
    Ok(key_rows)
}

/// Trusted-dealer preprocessing for **one signing attempt**: returns one
/// input blob per participant (in `keys` order) for the registered
/// networked scheme of `P`.
///
/// `keys` are all participants' additive key shares (the same key-share
/// vector [`crate::mpc::sign_authenticated`] takes). Each blob carries
/// this party's key share, `alpha` shares, authenticated Beaver triples,
/// authenticated rows of every owner's key-share input and its daBit
/// batches. A rejected attempt consumes the whole blob; call again for the
/// next attempt.
///
/// This is the explicit **trusted-dealer test seam**: [`sign_networked`]
/// never selects it for any party count (it uses [`preprocess_attempt_ot`]);
/// tests and callers that deliberately model a dealer use it directly.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] for fewer than two participants or
/// [`Error::BelowThreshold`] / [`Error::ShareParameterMismatch`] from key
/// validation, and [`Error::Randomness`] on OS RNG failure.
pub fn preprocess_attempt<P: MlDsaParams>(keys: &[MpcKeyShare]) -> Result<Vec<Vec<u8>>> {
    let params = Params::of::<P>();
    let n = keys.len();
    if n < 2 {
        return Err(Error::RosterConfig(
            "at least two participants are required",
        ));
    }
    signing_context::<P>(keys, &[], &[])?;
    let shape = attempt_shape::<P>(n)?;

    let pre = trusted_preprocessing(n, 0)?;
    let triples = trusted_triples(pre.alpha, n, shape.triples)?;
    let zq = ZqContext::generate(n, Q)?;
    let zq_alpha_shares: Vec<u32> = (0..n).map(|p| zq.alpha_share(p)).collect();

    let key_rows = collect_key_rows(keys, &shape, &mut |owner, flat| {
        Ok(zq.authenticate_owned_many(owner, flat)?)
    })?;

    let mut batches: Vec<Vec<DabitBatch>> = (0..n).map(|_| Vec::new()).collect();
    for &width in &shape.dabit_widths {
        let words = random_words(width)?;
        let planes = share_lanes_trusted(pre.alpha, n, &words)?;
        let lane_values = dabit_lane_values(&words);
        let arith = zq.authenticate_random_many(&lane_values)?;
        for p in 0..n {
            batches[p].push(DabitBatch {
                planes: planes[p].clone(),
                arith: arith[p].clone(),
            });
        }
    }

    let mut blobs = Vec::with_capacity(n);
    for p in 0..n {
        blobs.push(encode_party_blob(
            &params,
            &PartyBlob {
                role: p,
                n_parties: n,
                alpha_share: pre.alpha_shares[p],
                zq_alpha_share: zq_alpha_shares[p],
                key: &keys[p],
                triples: &triples[p],
                key_rows: &key_rows[p],
                dabits: &batches[p],
            },
        ));
    }
    Ok(blobs)
}

/// Batch size (in 64-lane triples) for the two-party OT triple generation of
/// one attempt: each batch is one bounded IKNP exchange, so transient OT
/// buffers stay small and the triple pool is replenished lazily.
const OT_TRIPLE_BATCH: usize = 1024;

/// Two-party OT-based preprocessing for **one signing attempt** (#739).
///
/// Same per-party blob format as the trusted-dealer [`preprocess_attempt`],
/// but for exactly two participants every piece of preprocessing material is
/// generated by the two-party OT stack (`boolean_mpc::ot`) under one
/// OT-derived Boolean `GF(2^64)` MAC key (`α = Δ0 ⊕ Δ1`) and one `Z_q` MAC
/// key (`α_q = Δ0 + Δ1`) — no trusted preprocessor and no plaintext global
/// `alpha`:
///
/// - authenticated 64-lane Beaver triples from
///   [`TwoPartyOtPreprocessor::triples`], drawn in bounded batches
///   (`OT_TRIPLE_BATCH` words) and concatenated;
/// - authenticated daBit batches (both MAC domains) from
///   [`TwoPartyOtPreprocessor::dabits`], repacked into the blob's per-batch
///   plane/arithmetic layout;
/// - the owners' key-share input rows from
///   [`TwoPartyOtPreprocessor::authenticate_owned_zq`] (fresh OT daBits +
///   public one-time-padded difference) under the same `Z_q` key;
/// - the per-party `alpha` shares are the two parties' own OT key shares.
///
/// For three or more participants [`preprocess_attempt_ot_n_party`] builds
/// the same blob format from the n-party OT stack (#765), and
/// [`sign_networked`] selects the OT preprocessor for every roster size.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] unless exactly two key shares are given,
/// propagates key-validation errors, and maps any OT failure to
/// [`Error::Internal`].
pub fn preprocess_attempt_ot_two_party<P: MlDsaParams>(
    keys: &[MpcKeyShare],
) -> Result<Vec<Vec<u8>>> {
    const OT_FAILED: &str = "two-party OT preprocessing failed";
    let params = Params::of::<P>();
    let n = keys.len();
    if n != 2 {
        return Err(Error::RosterConfig(
            "two-party OT preprocessing requires exactly two participants",
        ));
    }
    signing_context::<P>(keys, &[], &[])?;
    let shape = attempt_shape::<P>(n)?;
    let ot = TwoPartyOtPreprocessor::new(Q).map_err(|_| Error::Internal(OT_FAILED))?;

    // Authenticated 64-lane Beaver triples in bounded OT batches, spread
    // across worker threads (each chunk is an independent IKNP exchange
    // under the same key shares).
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(8);
    let triples = ot
        .triples_parallel(shape.triples, OT_TRIPLE_BATCH, threads)
        .map_err(|_| Error::Internal(OT_FAILED))?;

    // Authenticated daBits (Boolean + Z_q domains) for every daBit batch.
    let total_dabits = total_dabit_count(&shape)?;
    let dabits = ot
        .dabits(total_dabits)
        .map_err(|_| Error::Internal(OT_FAILED))?;

    let alpha_shares = ot.boolean_alpha_shares();
    let zq_alpha = ot
        .zq_alpha_shares()
        .map_err(|_| Error::Internal(OT_FAILED))?;

    // Owners' key-share input rows, authenticated from OT under the same
    // Z_q MAC key (each party's additive key share is the owner's input).
    let key_rows = collect_key_rows(keys, &shape, &mut |owner, flat| {
        let shares = ot
            .authenticate_owned_zq(owner, flat)
            .map_err(|_| Error::Internal(OT_FAILED))?;
        Ok(shares.into_iter().collect())
    })?;

    // Repack the OT single-bit daBits into the blob's batch layout.
    let batches = repack_dabit_batches(&shape, &dabits)?;

    let mut blobs = Vec::with_capacity(n);
    for p in 0..n {
        blobs.push(encode_party_blob(
            &params,
            &PartyBlob {
                role: p,
                n_parties: n,
                alpha_share: alpha_shares[p],
                zq_alpha_share: zq_alpha[p],
                key: &keys[p],
                triples: &triples[p],
                key_rows: &key_rows[p],
                dabits: &batches[p],
            },
        ));
    }
    Ok(blobs)
}

/// Map an n-party OT preprocessing error to the crate error type; a
/// detected active cheat keeps its identified party list through
/// [`Error::MacCheckFailed`].
fn n_party_ot_error(err: NPartyOtError) -> Error {
    match err {
        NPartyOtError::Abort { parties } => Error::MacCheckFailed { parties },
        NPartyOtError::Randomness(msg) => Error::Randomness(msg),
        _ => Error::Internal("n-party OT preprocessing failed"),
    }
}

/// Pack an [`NPartyPreprocessing`] bundle into the networked attempt blob
/// format for the `shape` and `keys` of one attempt (the pure layout step of
/// [`preprocess_attempt_ot_n_party`], reusable at bounded test scale).
fn pack_ot_n_party_blobs(
    params: &Params,
    keys: &[MpcKeyShare],
    shape: &AttemptShape,
    pp: &NPartyPreprocessing,
) -> Result<Vec<Vec<u8>>> {
    let n = keys.len();
    if pp.n_parties != n
        || pp.modulus != Q
        || pp.party_triples.len() != n
        || pp.party_dabits.len() != n
        || pp.boolean_alpha_shares.len() != n
        || pp.zq_alpha_shares.len() != n
    {
        return Err(Error::Internal(
            "n-party preprocessing bundle does not match the roster",
        ));
    }
    if pp
        .party_triples
        .iter()
        .any(|row| row.len() != shape.triples)
    {
        return Err(Error::Internal(
            "preprocessing shape does not match the circuit",
        ));
    }
    // Owners' key-share input rows authenticated under the n-party OT `Z_q`
    // key (the alpha shares come from the bundle, so the rows, daBits and
    // triples all share one MAC key).
    let zq = ZqContext::from_preprocessed(pp.zq_alpha_shares.clone(), Q)?;
    let key_rows = collect_key_rows(keys, shape, &mut |owner, flat| {
        Ok(zq.authenticate_owned_many(owner, flat)?)
    })?;
    let batches = repack_dabit_batches(shape, &pp.party_dabits)?;
    let mut blobs = Vec::with_capacity(n);
    for p in 0..n {
        blobs.push(encode_party_blob(
            params,
            &PartyBlob {
                role: p,
                n_parties: n,
                alpha_share: pp.boolean_alpha_shares[p],
                zq_alpha_share: pp.zq_alpha_shares[p],
                key: &keys[p],
                triples: &pp.party_triples[p],
                key_rows: &key_rows[p],
                dabits: &batches[p],
            },
        ));
    }
    Ok(blobs)
}

/// n-party OT-based preprocessing for **one signing attempt** (#765).
///
/// Same per-party blob format as the trusted-dealer [`preprocess_attempt`]
/// and the two-party [`preprocess_attempt_ot_two_party`], but for three or
/// more participants the whole bundle is generated by
/// `boolean_mpc::ot_n::preprocess_n_party` under one degree-1 Shamir shared
/// Boolean `GF(2^64)` MAC key and one degree-1 Shamir shared `Z_q` MAC key —
/// no trusted preprocessor:
///
/// - the per-attempt 64-lane authenticated Boolean Beaver triples are the
///   bundle's per-party `AuthLaneBeaverShare` rows;
/// - the bundle's single-bit authenticated daBits (Boolean `AuthBitShare` +
///   `Z_q` `ZqAuth`) are repacked into the blob's plane/arithmetic batch
///   layout;
/// - the owners' key-share input rows are authenticated under the same OT
///   `Z_q` key via `ZqContext::from_preprocessed` +
///   `ZqContext::authenticate_owned_many`;
/// - the per-party `alpha` shares are the bundle's degree-1 Shamir shares at
///   `X_p = p + 1`.
///
/// `preprocess_n_party` verifies the additive phase before resharing and
/// returns an identified abort ([`Error::MacCheckFailed`]) when a party
/// deviates there.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] for fewer than three participants, key
/// validation errors, [`Error::MacCheckFailed`] on an identified additive
/// or OT abort, and maps other OT failures to [`Error::Internal`].
pub fn preprocess_attempt_ot_n_party<P: MlDsaParams>(keys: &[MpcKeyShare]) -> Result<Vec<Vec<u8>>> {
    let params = Params::of::<P>();
    let n = keys.len();
    if n < 3 {
        return Err(Error::RosterConfig(
            "n-party OT preprocessing requires at least three participants",
        ));
    }
    if n > usize::from(u8::MAX) {
        return Err(Error::RosterConfig(
            "too many parties for the preprocessing blob role byte",
        ));
    }
    signing_context::<P>(keys, &[], &[])?;
    let shape = attempt_shape::<P>(n)?;
    let total_dabits = total_dabit_count(&shape)?;
    let pp = preprocess_n_party(n, shape.triples, total_dabits, Q).map_err(n_party_ot_error)?;
    pack_ot_n_party_blobs(&params, keys, &shape, &pp)
}

/// OT-based preprocessing for **one signing attempt** for any roster of at
/// least two participants: [`preprocess_attempt_ot_two_party`] for `n == 2`
/// and [`preprocess_attempt_ot_n_party`] for `n >= 3`. This is the
/// preprocessing [`sign_networked`] selects, so the networked full-MPC
/// ML-DSA path has no OS-RNG trusted preprocessor for any party count.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] for fewer than two participants (or a
/// malformed OT preprocessing error), propagates key-validation errors and
/// [`Error::MacCheckFailed`] on an identified additive/OT abort.
pub fn preprocess_attempt_ot<P: MlDsaParams>(keys: &[MpcKeyShare]) -> Result<Vec<Vec<u8>>> {
    match keys.len() {
        2 => preprocess_attempt_ot_two_party::<P>(keys),
        n if n >= 3 => preprocess_attempt_ot_n_party::<P>(keys),
        _ => Err(Error::RosterConfig(
            "at least two participants are required",
        )),
    }
}

// ---------------------------------------------------------------------------
// Networked per-party backends
// ---------------------------------------------------------------------------

/// Message from the worker thread to the session object.
enum WorkerEvent {
    /// Broadcast `payload` and wait for the peers' payloads.
    Request(Vec<u8>),
    /// Session finished with the encoded result (`STATUS_*` ‖ signature).
    Done(Vec<u8>),
    /// The protocol aborted (`MacCheckFailed` on active corruption).
    Failed(Error),
}

/// The peers' payloads for the outstanding request, from the session.
struct SessionReply {
    peers: Vec<(usize, Vec<u8>)>,
}

/// Shared worker-side state: channels, preprocessing queues and the MAC
/// check transcripts.
struct NetCore {
    role: usize,
    n: usize,
    alpha_share: u64,
    zq_alpha_share: u32,
    to_session: Sender<WorkerEvent>,
    from_session: Receiver<SessionReply>,
    triples: RefCell<VecDeque<AuthLaneBeaverShare>>,
    key_rows: RefCell<VecDeque<Vec<ZqAuth>>>,
    batches: RefCell<VecDeque<DabitBatch>>,
    pending_dabit_arith: RefCell<Option<Vec<ZqAuth>>>,
    bool_vals: RefCell<Vec<u64>>,
    bool_macs: RefCell<Vec<[u64; 64]>>,
    zq_vals: RefCell<Vec<u32>>,
    zq_macs: RefCell<Vec<u32>>,
    triples_consumed: Cell<usize>,
    fatal: RefCell<Option<Error>>,
}

impl NetCore {
    /// Broadcast `payload` and return every party's payload (own at
    /// `role`, peers' from the session), all length-checked.
    fn exchange(&self, payload: Vec<u8>) -> Result<Vec<Vec<u8>>> {
        let len = payload.len();
        self.to_session
            .send(WorkerEvent::Request(payload.clone()))
            .map_err(|_| Error::Internal("networked signing session closed"))?;
        let reply = self
            .from_session
            .recv()
            .map_err(|_| Error::Internal("networked signing session closed"))?;
        let mut all = vec![Vec::new(); self.n];
        all[self.role] = payload;
        for (party, bytes) in reply.peers {
            if party >= self.n || party == self.role {
                return Err(Error::MalformedMessage("unexpected peer party index"));
            }
            if bytes.len() != len {
                return Err(Error::MalformedMessage("peer payload length mismatch"));
            }
            all[party] = bytes;
        }
        if all.iter().any(|b| b.len() != len) {
            return Err(Error::MalformedMessage("missing peer payload"));
        }
        Ok(all)
    }

    fn exchange_or_fatal(&self, payload: Vec<u8>) -> Option<Vec<Vec<u8>>> {
        match self.exchange(payload) {
            Ok(all) => Some(all),
            Err(err) => {
                self.set_fatal(err);
                None
            }
        }
    }

    fn set_fatal(&self, err: Error) {
        let mut slot = self.fatal.borrow_mut();
        if slot.is_none() {
            *slot = Some(err);
        }
    }

    fn check_fatal(&self) -> Result<()> {
        match self.fatal.borrow_mut().take() {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn next_dabit_planes(&self, width: usize) -> Result<Vec<AuthLane>> {
        let batch = self
            .batches
            .borrow_mut()
            .pop_front()
            .ok_or(bad("networked preprocessing exhausted: daBits"))?;
        if batch.planes.len() != width {
            return Err(bad("networked daBit batch width mismatch"));
        }
        if self.pending_dabit_arith.borrow().is_some() {
            return Err(Error::Internal("daBit batches consumed out of order"));
        }
        *self.pending_dabit_arith.borrow_mut() = Some(batch.arith);
        Ok(batch.planes)
    }

    fn take_dabit_arith(&self) -> Result<Vec<ZqAuth>> {
        self.pending_dabit_arith
            .borrow_mut()
            .take()
            .ok_or(bad("networked daBit arithmetic batch missing"))
    }

    fn take_bool_transcript(&self) -> (Vec<u64>, Vec<[u64; 64]>) {
        (
            std::mem::take(&mut *self.bool_vals.borrow_mut()),
            std::mem::take(&mut *self.bool_macs.borrow_mut()),
        )
    }

    fn take_zq_transcript(&self) -> (Vec<u32>, Vec<u32>) {
        (
            std::mem::take(&mut *self.zq_vals.borrow_mut()),
            std::mem::take(&mut *self.zq_macs.borrow_mut()),
        )
    }
}

fn le_u32_at(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(bytes[off..off + 4].try_into().expect("4B"))
}

fn le_u64_at(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(bytes[off..off + 8].try_into().expect("8B"))
}

/// Per-party Boolean authenticated backend over the framework sessions:
/// holds this party's share of every wire; the other slots of the
/// per-party share vectors are inert (the circuits operate slot-wise).
struct NetBool {
    core: Rc<NetCore>,
}

impl BooleanBackend for NetBool {
    type Word = AuthLane;

    fn fresh(_party_count: usize) -> Result<Self> {
        Err(Error::RosterConfig(
            "the networked backend is built from a preprocessing blob",
        ))
    }

    fn party_count(&self) -> usize {
        self.core.n
    }

    fn alpha_share(&self, party: usize) -> u64 {
        if party == self.core.role {
            self.core.alpha_share
        } else {
            0
        }
    }

    fn public_lane(&self, party: usize, c: u64) -> AuthLane {
        if party != self.core.role {
            return AuthLane::default();
        }
        public_auth_lane(c, self.core.role == 0, self.core.alpha_share)
    }

    fn owner_share(&self, _owner: usize, _word: u64) -> Result<Vec<AuthLane>> {
        Err(Error::RosterConfig(
            "owned input sharing is not available in the networked backend",
        ))
    }

    fn authenticate_lanes(&self, plain_lanes: &[u64]) -> Result<Vec<Vec<AuthLane>>> {
        let planes = self.core.next_dabit_planes(plain_lanes.len())?;
        let mut out = vec![vec![AuthLane::default(); plain_lanes.len()]; self.core.n];
        out[self.core.role] = planes;
        Ok(out)
    }

    fn and_lanes(
        &mut self,
        x: &[Vec<AuthLane>],
        y: &[Vec<AuthLane>],
    ) -> Result<Vec<Vec<AuthLane>>> {
        let n = self.core.n;
        let role = self.core.role;
        if x.len() != n || y.len() != n {
            return Err(bad("AND-gate party count mismatch"));
        }
        let width = x.first().map_or(0, Vec::len);
        if x.iter().any(|v| v.len() != width) || y.iter().any(|v| v.len() != width) {
            return Err(bad("AND-gate batch width mismatch"));
        }
        let mut local = Vec::with_capacity(width);
        let mut payload = Vec::with_capacity(width * 16);
        {
            let mut tq = self.core.triples.borrow_mut();
            for i in 0..width {
                let t = tq
                    .pop_front()
                    .ok_or(bad("networked preprocessing exhausted: triples"))?;
                let d = x[role][i].xor(&t.a);
                let e = y[role][i].xor(&t.b);
                payload.extend_from_slice(&d.val.to_le_bytes());
                payload.extend_from_slice(&e.val.to_le_bytes());
                local.push((d.macs, e.macs, t));
            }
        }
        self.core
            .triples_consumed
            .set(self.core.triples_consumed.get() + width);
        let all = self.core.exchange(payload)?;
        let mut out = vec![vec![AuthLane::default(); width]; n];
        let mut vals = self.core.bool_vals.borrow_mut();
        let mut macs = self.core.bool_macs.borrow_mut();
        for (i, (d_macs, e_macs, t)) in local.into_iter().enumerate() {
            let off = i * 16;
            let mut d_open = 0u64;
            let mut e_open = 0u64;
            for bytes in &all {
                d_open ^= le_u64_at(bytes, off);
                e_open ^= le_u64_at(bytes, off + 8);
            }
            vals.push(d_open);
            vals.push(e_open);
            macs.push(d_macs);
            macs.push(e_macs);
            out[role][i] = t.and_share(d_open, e_open, role == 0, self.core.alpha_share);
        }
        Ok(out)
    }

    fn and_one(&mut self, x: &[AuthLane], y: &[AuthLane]) -> Result<Vec<AuthLane>> {
        let xs: Vec<Vec<AuthLane>> = x.iter().map(|w| vec![*w]).collect();
        let ys: Vec<Vec<AuthLane>> = y.iter().map(|w| vec![*w]).collect();
        let z = self.and_lanes(&xs, &ys)?;
        Ok(z.into_iter().map(|v| v[0]).collect())
    }

    fn open_lane(&mut self, shares: &[AuthLane]) -> u64 {
        let one = vec![shares.to_vec()];
        self.open_batch(&one).into_iter().next().unwrap_or(0)
    }

    fn open_batch(&mut self, lanes: &[Vec<AuthLane>]) -> Vec<u64> {
        let n = self.core.n;
        let role = self.core.role;
        let width = lanes.len();
        if lanes.iter().any(|l| l.len() != n) {
            self.core.set_fatal(bad("open batch party count mismatch"));
            return vec![0; width];
        }
        let mut payload = Vec::with_capacity(width * 8);
        for lane in lanes {
            payload.extend_from_slice(&lane[role].val.to_le_bytes());
        }
        let Some(all) = self.core.exchange_or_fatal(payload) else {
            return vec![0; width];
        };
        let mut out = Vec::with_capacity(width);
        let mut vals = self.core.bool_vals.borrow_mut();
        let mut macs = self.core.bool_macs.borrow_mut();
        for (i, lane) in lanes.iter().enumerate() {
            let mut opened = 0u64;
            for bytes in &all {
                opened ^= le_u64_at(bytes, i * 8);
            }
            vals.push(opened);
            macs.push(lane[role].macs);
            out.push(opened);
        }
        out
    }

    fn verify_opens(&mut self) -> Result<()> {
        self.core.check_fatal()?;
        let (vals, macs) = self.core.take_bool_transcript();
        if vals.is_empty() {
            return Ok(());
        }
        let sigma = mac_check_sigma(&vals, &macs, self.core.alpha_share);
        let all = self.core.exchange(sigma.to_le_bytes().to_vec())?;
        let sigmas: Vec<u64> = all.iter().map(|b| le_u64_at(b, 0)).collect();
        match check_sigma_line(&sigmas) {
            Ok(()) => Ok(()),
            Err(offender) => Err(Error::MacCheckFailed {
                parties: offender.into_iter().collect(),
            }),
        }
    }

    fn consumed(&self) -> usize {
        self.core.triples_consumed.get()
    }
}

/// Per-party `Z_q` authenticated arithmetic backend over the framework
/// sessions.
struct NetZq {
    core: Rc<NetCore>,
}

impl ArithBackend for NetZq {
    fn party_count(&self) -> usize {
        self.core.n
    }

    fn alpha_share(&self, party: usize) -> u32 {
        if party == self.core.role {
            self.core.zq_alpha_share
        } else {
            0
        }
    }

    fn authenticate_owned_many(
        &mut self,
        owner: usize,
        values: &[u32],
    ) -> Result<Vec<Vec<ZqAuth>>> {
        if owner >= self.core.n {
            return Err(bad("key-input owner out of range"));
        }
        let row = self.core.key_rows.borrow_mut().pop_front().ok_or(bad(
            "networked preprocessing exhausted: key authentication rows",
        ))?;
        if row.len() != values.len() {
            return Err(bad("key authentication row length mismatch"));
        }
        let mut out = vec![vec![ZqAuth::default(); values.len()]; self.core.n];
        out[self.core.role] = row;
        Ok(out)
    }

    fn authenticate_random_many(&mut self, values: &[u32]) -> Result<Vec<Vec<ZqAuth>>> {
        if values.len() != 64 {
            return Err(bad("networked daBit arithmetic batch must hold 64 lanes"));
        }
        let arith = self.core.take_dabit_arith()?;
        if arith.len() != 64 {
            return Err(bad("networked daBit arithmetic batch length mismatch"));
        }
        let mut out = vec![vec![ZqAuth::default(); 64]; self.core.n];
        out[self.core.role] = arith;
        Ok(out)
    }

    fn open_and_record(&mut self, shares: &[ZqAuth]) -> u32 {
        let one = vec![shares.to_vec()];
        self.open_batch(&one).into_iter().next().unwrap_or(0)
    }

    fn open_batch(&mut self, openings: &[Vec<ZqAuth>]) -> Vec<u32> {
        let n = self.core.n;
        let role = self.core.role;
        let count = openings.len();
        if openings.iter().any(|o| o.len() != n) {
            self.core.set_fatal(bad("open batch party count mismatch"));
            return vec![0; count];
        }
        let mut payload = Vec::with_capacity(count * 4);
        for opening in openings {
            put_u32(&mut payload, opening[role].val);
        }
        let Some(all) = self.core.exchange_or_fatal(payload) else {
            return vec![0; count];
        };
        let mut out = Vec::with_capacity(count);
        let mut vals = self.core.zq_vals.borrow_mut();
        let mut macs = self.core.zq_macs.borrow_mut();
        for (i, opening) in openings.iter().enumerate() {
            let mut sum = 0u32;
            for bytes in &all {
                sum = add_mod(sum, le_u32_at(bytes, i * 4), Q);
            }
            vals.push(sum);
            macs.push(opening[role].mac);
            out.push(sum);
        }
        out
    }

    fn verify_mac_batch(&mut self) -> Result<()> {
        self.core.check_fatal()?;
        let (vals, macs) = self.core.take_zq_transcript();
        if vals.is_empty() {
            return Ok(());
        }
        let sigma = zq_mac_check_sigma(&vals, &macs, self.core.zq_alpha_share, Q);
        let mut payload = Vec::with_capacity(4);
        put_u32(&mut payload, sigma);
        let all = self.core.exchange(payload)?;
        let sigmas: Vec<u32> = all.iter().map(|b| le_u32_at(b, 0)).collect();
        match check_zq_sigma_line(&sigmas, Q) {
            Ok(()) => Ok(()),
            Err(offender) => Err(Error::MacCheckFailed {
                parties: offender.into_iter().collect(),
            }),
        }
    }

    fn add(&self, a: &[ZqAuth], b: &[ZqAuth]) -> Vec<ZqAuth> {
        a.iter()
            .zip(b)
            .map(|(x, y)| ZqAuth {
                val: add_mod(x.val, y.val, Q),
                mac: add_mod(x.mac, y.mac, Q),
            })
            .collect()
    }

    fn scale(&self, a: &[ZqAuth], c: u32) -> Vec<ZqAuth> {
        let c = c % Q;
        a.iter()
            .map(|x| ZqAuth {
                val: mul_mod(x.val, c, Q),
                mac: mul_mod(x.mac, c, Q),
            })
            .collect()
    }

    fn add_const(&self, a: &[ZqAuth], c: u32) -> Vec<ZqAuth> {
        let c = c % Q;
        a.iter()
            .enumerate()
            .map(|(p, x)| ZqAuth {
                val: if p == 0 { add_mod(x.val, c, Q) } else { x.val },
                mac: add_mod(x.mac, mul_mod(self.alpha_share(p), c, Q), Q),
            })
            .collect()
    }
}

/// Assemble the per-slot key-share vector for party `role`: its own
/// additive share at slot `role`, inert zero shares (same shapes) at the
/// other slots — the circuits read slot `p` only.
fn build_keys<P: MlDsaParams>(
    input: &PartyPreprocessing,
    threshold: u32,
) -> Result<Vec<MpcKeyShare>> {
    let params = Params::of::<P>();
    let tr = shake256_64(&[&input.public_key]);
    let mut keys = Vec::with_capacity(input.n_parties);
    for p in 0..input.n_parties {
        let (s1, s2, t0) = if p == input.role {
            (input.s1.clone(), input.s2.clone(), input.t0.clone())
        } else {
            (
                vec![[0u32; N]; params.l],
                vec![[0u32; N]; params.k],
                vec![[0u32; N]; params.k],
            )
        };
        keys.push(MpcKeyShare::from_additive_parts(
            params,
            threshold,
            u16::try_from(p + 1).map_err(|_| Error::RosterConfig("too many parties"))?,
            input.public_key.clone(),
            tr,
            s1,
            s2,
            t0,
        ));
    }
    Ok(keys)
}

/// Run one networked signing attempt on the worker backends.
fn run_networked_attempt<P: MlDsaParams>(
    input: PartyPreprocessing,
    threshold: u32,
    message: &[u8],
    to_session: Sender<WorkerEvent>,
    from_session: Receiver<SessionReply>,
) -> Result<Option<Vec<u8>>> {
    let role = input.role;
    let n = input.n_parties;
    let alpha_share = input.alpha_share;
    let zq_alpha_share = input.zq_alpha_share;
    let keys = build_keys::<P>(&input, threshold)?;
    let sc = signing_context::<P>(&keys, message, &[])?;
    let core = Rc::new(NetCore {
        role,
        n,
        alpha_share,
        zq_alpha_share,
        to_session,
        from_session,
        triples: RefCell::new(input.triples.into_iter().collect()),
        key_rows: RefCell::new(input.key_rows.into_iter().collect()),
        batches: RefCell::new(input.dabits.into_iter().collect()),
        pending_dabit_arith: RefCell::new(None),
        bool_vals: RefCell::new(Vec::new()),
        bool_macs: RefCell::new(Vec::new()),
        zq_vals: RefCell::new(Vec::new()),
        zq_macs: RefCell::new(Vec::new()),
        triples_consumed: Cell::new(0),
        fatal: RefCell::new(None),
    });
    let mut pool = NetBool {
        core: Rc::clone(&core),
    };
    let mut zq = NetZq {
        core: Rc::clone(&core),
    };
    let mut dabits = 0usize;
    let mut triples = 0usize;
    let mut source = AuthDaBitSource::Trusted;
    sign_authenticated_attempt::<P, NetBool, NetZq>(
        &sc,
        &keys,
        &mut pool,
        &mut zq,
        &mut dabits,
        &mut triples,
        &mut source,
    )
}

// ---------------------------------------------------------------------------
// Session scheme
// ---------------------------------------------------------------------------

/// One party's networked full-MPC ML-DSA signing session: drives the
/// circuit worker thread round by round over the framework session API.
pub struct FullMpcSignSession {
    role: usize,
    n: usize,
    my_id: String,
    roster: Vec<String>,
    to_worker: Option<Sender<SessionReply>>,
    events: Receiver<WorkerEvent>,
    worker: Option<JoinHandle<()>>,
    pending_len: Option<usize>,
    result: Option<Vec<u8>>,
    step: u32,
    finished: bool,
}

impl FullMpcSignSession {
    fn new<P: MlDsaParams>(params: &SessionParams) -> Result<Self> {
        let n = params.parties.len();
        if n < 2 {
            return Err(Error::RosterConfig(
                "full-MPC signing requires at least two parties",
            ));
        }
        let role = params.this_party_idx;
        if role >= n {
            return Err(Error::RosterConfig("party index out of range"));
        }
        let share = params
            .local_share
            .as_ref()
            .ok_or(Error::MissingKeyMaterial)?;
        let param_set = Params::of::<P>();
        let decoded = decode_party_blob(share.bytes(), &param_set, role, n)?;
        let roster: Vec<String> = params
            .parties
            .parties()
            .iter()
            .map(|p| p.id.clone())
            .collect();
        let my_id = roster[role].clone();
        let message = params.message.clone().unwrap_or_default();
        let threshold = params.threshold;
        let (reply_tx, reply_rx) = std::sync::mpsc::channel::<SessionReply>();
        let (event_tx, event_rx) = std::sync::mpsc::channel::<WorkerEvent>();
        let notify = event_tx.clone();
        let worker = std::thread::Builder::new()
            .name("full-mpc-ml-dsa".to_string())
            .spawn(move || {
                let outcome =
                    run_networked_attempt::<P>(decoded, threshold, &message, event_tx, reply_rx);
                let event = match outcome {
                    Ok(Some(signature)) => {
                        let mut res = Vec::with_capacity(signature.len() + 1);
                        res.push(STATUS_ACCEPTED);
                        res.extend_from_slice(&signature);
                        WorkerEvent::Done(res)
                    }
                    Ok(None) => WorkerEvent::Done(vec![STATUS_REJECTED]),
                    Err(err) => WorkerEvent::Failed(err),
                };
                let _ = notify.send(event);
            })
            .map_err(|_| Error::Internal("cannot spawn the full-MPC signing worker"))?;
        Ok(Self {
            role,
            n,
            my_id,
            roster,
            to_worker: Some(reply_tx),
            events: event_rx,
            worker: Some(worker),
            pending_len: None,
            result: None,
            step: 0,
            finished: false,
        })
    }

    fn finish(&mut self) {
        self.to_worker.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.finished = true;
    }

    fn next_event(&mut self) -> confium_tc::Result<WorkerEvent> {
        self.events
            .recv()
            .map_err(|_| Error::Internal("full-MPC signing worker exited").framework())
    }
}

impl SessionImpl for FullMpcSignSession {
    fn round(&mut self, incoming: &[Message]) -> confium_tc::Result<RoundResult> {
        if self.finished {
            return Err(Error::Internal("session already finished").framework());
        }
        if let Some(expected) = self.pending_len {
            let mut seen = vec![false; self.n];
            seen[self.role] = true;
            let mut peers = Vec::with_capacity(self.n - 1);
            for m in incoming {
                let sender = self
                    .roster
                    .iter()
                    .position(|id| *id == m.from_party_id)
                    .ok_or_else(|| {
                        Error::MalformedMessage("message from an unknown party").framework()
                    })?;
                if sender == self.role || seen[sender] || !m.is_for(&self.my_id) {
                    return Err(Error::MalformedMessage("unexpected peer message").framework());
                }
                if m.payload.len() != expected {
                    return Err(Error::MalformedMessage("peer payload length mismatch").framework());
                }
                seen[sender] = true;
                peers.push((sender, m.payload.clone()));
            }
            if peers.len() != self.n - 1 {
                return Err(Error::MalformedMessage("missing peer message").framework());
            }
            self.to_worker
                .as_ref()
                .ok_or_else(|| Error::Internal("worker channel closed").framework())?
                .send(SessionReply { peers })
                .map_err(|_| Error::Internal("worker exited").framework())?;
            self.pending_len = None;
        }
        self.step = self.step.wrapping_add(1);
        match self.next_event()? {
            WorkerEvent::Request(payload) => {
                let round = u8::try_from(self.step & 0xFF).expect("fits a byte");
                self.pending_len = Some(payload.len());
                Ok(RoundResult::new(
                    vec![Message::broadcast(&self.my_id, round, payload)],
                    false,
                ))
            }
            WorkerEvent::Done(result) => {
                self.result = Some(result);
                self.finish();
                Ok(RoundResult::done())
            }
            WorkerEvent::Failed(err) => {
                self.finish();
                Err(err.framework())
            }
        }
    }

    fn result(&self) -> confium_tc::Result<Vec<u8>> {
        self.result
            .clone()
            .ok_or_else(|| confium_tc::error::SessionNotCompleteSnafu {}.build())
    }

    fn destroy(&mut self) {
        self.finish();
    }
}

impl Drop for FullMpcSignSession {
    fn drop(&mut self) {
        self.finish();
    }
}

macro_rules! register_full_mpc_scheme {
    ($scheme:ident, $set:ty, $name:literal) => {
        /// Networked full-MPC ML-DSA signing scheme (registered under its
        /// canonical `Full-MPC-ML-DSA-*` name).
        pub struct $scheme;

        impl TcScheme for $scheme {
            fn name(&self) -> &'static str {
                $name
            }

            fn kind(&self) -> TcSchemeKind {
                TcSchemeKind::Signature
            }

            fn create_session(
                &self,
                params: &SessionParams,
            ) -> confium_tc::Result<Box<dyn SessionImpl>> {
                FullMpcSignSession::new::<$set>(params)
                    .map(|s| Box::new(s) as Box<dyn SessionImpl>)
                    .map_err(Error::framework)
            }
        }

        confium_tc::register_tc_scheme!($scheme);
    };
}

register_full_mpc_scheme!(FullMpcMlDsa44, MlDsa44, "Full-MPC-ML-DSA-44");
register_full_mpc_scheme!(FullMpcMlDsa65, MlDsa65, "Full-MPC-ML-DSA-65");
register_full_mpc_scheme!(FullMpcMlDsa87, MlDsa87, "Full-MPC-ML-DSA-87");

// ---------------------------------------------------------------------------
// In-process framework driver
// ---------------------------------------------------------------------------

/// Round-robin message bus over `n` framework [`Session`]s, one driver
/// thread per party: feeds every broadcast message to the other parties'
/// sessions and collects the final per-party results.
fn drive_sessions_parallel(sessions: Vec<Session>, roster: &[String]) -> Result<Vec<Vec<u8>>> {
    let n = sessions.len();
    if n != roster.len() {
        return Err(Error::RosterConfig("roster length mismatch"));
    }
    type PartyOutcome = std::result::Result<(Vec<Message>, bool), confium_tc::Error>;
    let (bus_tx, bus_rx) = std::sync::mpsc::channel::<(usize, PartyOutcome)>();
    let mut senders: Vec<Sender<Vec<Message>>> = Vec::with_capacity(n);
    let mut receivers: Vec<Option<Receiver<Vec<Message>>>> = Vec::with_capacity(n);
    for _ in 0..n {
        let (tx, rx) = std::sync::mpsc::channel::<Vec<Message>>();
        senders.push(tx);
        receivers.push(Some(rx));
    }
    let mut handles: Vec<JoinHandle<Option<Session>>> = Vec::with_capacity(n);
    for (idx, mut session) in sessions.into_iter().enumerate() {
        let tx = bus_tx.clone();
        let rx = receivers[idx].take().expect("inbox receiver");
        let handle = std::thread::Builder::new()
            .name(format!("full-mpc-driver-{idx}"))
            .spawn(move || {
                let Ok(start) = rx.recv() else {
                    return None;
                };
                let mut incoming = start;
                loop {
                    let res = session.round_step(&incoming);
                    let stop = match &res {
                        Ok(r) => r.complete,
                        Err(_) => true,
                    };
                    let outgoing = match res {
                        Ok(r) => Ok((r.outgoing, r.complete)),
                        Err(e) => Err(e),
                    };
                    if tx.send((idx, outgoing)).is_err() {
                        return None;
                    }
                    if stop {
                        return Some(session);
                    }
                    match rx.recv() {
                        Ok(next) => incoming = next,
                        Err(_) => return None,
                    }
                }
            })
            .map_err(|_| Error::Internal("cannot spawn the session driver thread"))?;
        handles.push(handle);
    }
    drop(bus_tx);
    // Kick off round 1 with empty inboxes.
    for tx in &senders {
        let _ = tx.send(Vec::new());
    }
    let mut alive = vec![true; n];
    let mut first_error: Option<confium_tc::Error> = None;
    let mut rounds = 0usize;
    loop {
        rounds += 1;
        if rounds > MAX_ATTEMPT_ROUNDS {
            first_error = Some(confium_tc::error::RoundOverflowSnafu { round: u32::MAX }.build());
            break;
        }
        let expected = alive.iter().filter(|a| **a).count();
        let mut outgoing: Vec<Vec<Message>> = vec![Vec::new(); n];
        let mut all_complete = true;
        for _ in 0..expected {
            match bus_rx.recv() {
                Ok((idx, Ok((msgs, complete)))) => {
                    outgoing[idx] = msgs;
                    if complete {
                        alive[idx] = false;
                    } else {
                        all_complete = false;
                    }
                }
                Ok((idx, Err(err))) => {
                    alive[idx] = false;
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
                Err(_) => break,
            }
        }
        if first_error.is_some() || all_complete {
            break;
        }
        for (recv, tx) in senders.iter().enumerate() {
            if !alive[recv] {
                continue;
            }
            let mut inbox = Vec::new();
            for (sender, outs) in outgoing.iter().enumerate() {
                if sender == recv || !alive[sender] {
                    continue;
                }
                for m in outs {
                    if m.is_for(&roster[recv]) {
                        inbox.push(m.clone());
                    }
                }
            }
            if tx.send(inbox).is_err() {
                alive[recv] = false;
            }
        }
    }
    drop(senders);
    let finished: Vec<Option<Session>> = handles
        .into_iter()
        .map(|h| h.join().ok().flatten())
        .collect();
    if let Some(err) = first_error {
        return Err(framework_error(err));
    }
    let mut results = Vec::with_capacity(n);
    for opt in finished {
        let session = opt.ok_or(Error::Internal(
            "session driver thread exited without a result",
        ))?;
        results.push(session.result().map_err(framework_error)?);
    }
    Ok(results)
}

/// Full-MPC threshold ML-DSA signing over the framework session engine
/// (#663): runs the registered networked scheme (`Full-MPC-ML-DSA-44/65/87`)
/// with the participants' additive key shares, one session per FIPS 204
/// attempt with fresh preprocessing per attempt — from the OT stack
/// ([`preprocess_attempt_ot`]) for **every** roster size: two-party OT
/// ([`preprocess_attempt_ot_two_party`], #739) for `n == 2` and n-party OT
/// ([`preprocess_attempt_ot_n_party`], #765) for `n >= 3` — until an attempt
/// is accepted. No OS-RNG trusted preprocessor is used for any party count
/// (the trusted-dealer [`preprocess_attempt`] is an explicit test seam).
///
/// Returns a standard FIPS 204 signature (self-verified by every
/// participant with the unmodified `ml_dsa` verifier); `triples` and
/// `dabits` report the preprocessing consumed across all attempts. The
/// FIPS 204 context must be empty (the registered scheme signs the raw
/// message, matching the `Threshold-ML-DSA-*` schemes).
///
/// # Errors
///
/// Returns [`Error::MalformedMessage`] for a non-empty context or
/// disagreeing parties, [`Error::MacCheckFailed`] on detected active
/// corruption (with the identified corrupt party for `n >= 3`), and
/// [`Error::RejectionBudgetExhausted`] if every attempt is rejected.
pub fn sign_networked<P: MlDsaParams>(
    keys: &[MpcKeyShare],
    message: &[u8],
    ctx: &[u8],
) -> Result<MpcSignature> {
    if !ctx.is_empty() {
        return Err(Error::MalformedMessage(
            "the networked full-MPC scheme signs the raw message (empty context)",
        ));
    }
    drive_networked_signing::<P>(keys, message, preprocess_attempt_ot::<P>)
}

/// Drive the reveal/attempt loop of [`sign_networked`] with a caller-chosen
/// preprocessing source (the tests use this to exercise the explicit
/// trusted-dealer [`preprocess_attempt`] seam without the OT cost).
fn drive_networked_signing<P: MlDsaParams>(
    keys: &[MpcKeyShare],
    message: &[u8],
    mut preprocess: impl FnMut(&[MpcKeyShare]) -> Result<Vec<Vec<u8>>>,
) -> Result<MpcSignature> {
    let params = Params::of::<P>();
    let scheme = scheme_name(&params).ok_or(Error::UnsupportedParameterSet(params.tag))?;
    let n = keys.len();
    if n < 2 {
        return Err(Error::RosterConfig(
            "at least two participants are required",
        ));
    }
    signing_context::<P>(keys, message, &[])?;
    let shape = attempt_shape::<P>(n)?;
    let roster: Vec<String> = (0..n).map(|i| format!("p{i}")).collect();
    let mut attempts = 0u32;
    loop {
        attempts += 1;
        if attempts > MAX_SIGN_ATTEMPTS {
            return Err(Error::RejectionBudgetExhausted {
                attempts: MAX_SIGN_ATTEMPTS,
            });
        }
        let blobs = preprocess(keys)?;
        let parties =
            PartyList::from_parties((0..n).map(|i| Party::inproc(format!("p{i}"))).collect());
        let mut sessions = Vec::with_capacity(n);
        for (idx, blob) in blobs.into_iter().enumerate() {
            let session = Session::create(&SessionParams {
                scheme: scheme.to_string(),
                parties: parties.clone(),
                threshold: u32::try_from(n).expect("party count fits u32"),
                this_party_idx: idx,
                local_share: Some(Share::new(scheme, blob)),
                message: Some(message.to_vec()),
            })
            .map_err(framework_error)?;
            sessions.push(session);
        }
        let results = drive_sessions_parallel(sessions, &roster)?;
        for r in &results {
            if r.is_empty() {
                return Err(Error::MalformedMessage("empty session result"));
            }
            if r != &results[0] {
                return Err(Error::MalformedMessage(
                    "parties disagree on the signing outcome",
                ));
            }
        }
        match results[0].first().copied() {
            Some(STATUS_ACCEPTED) => {
                let signature = results[0][1..].to_vec();
                let attempts_usize = usize::try_from(attempts).expect("attempts fits usize");
                return Ok(MpcSignature {
                    signature,
                    attempts,
                    parties: n,
                    triples: shape.triples * attempts_usize,
                    dabits: shape.dabits * attempts_usize,
                });
            }
            Some(STATUS_REJECTED) => continue,
            _ => return Err(Error::MalformedMessage("unexpected session result status")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::mac_check_failed_parties_of;
    use crate::inprocess;
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature, VerifyingKey};

    fn expanded(seed: u8) -> Vec<u8> {
        let ssk = ml_dsa::SigningKey::<MlDsa44>::from_seed(&[seed; 32].into());
        #[allow(deprecated)]
        ssk.expanded_key().to_expanded().to_vec()
    }

    fn test_keys(n: usize) -> (Vec<u8>, Vec<MpcKeyShare>) {
        let out = inprocess::dealer_keygen::<MlDsa44>(&expanded(7), 2, 3).expect("dealer");
        let subset: Vec<&[u8]> = out.shares.iter().take(n).map(Vec::as_slice).collect();
        let keys = MpcKeyShare::from_share_blobs::<MlDsa44>(&subset).expect("keys");
        (out.public_key, keys)
    }

    fn verify_standard(vk_bytes: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let Ok(vk_enc) = EncodedVerifyingKey::<MlDsa44>::try_from(vk_bytes) else {
            return false;
        };
        let Ok(sig_enc) = EncodedSignature::<MlDsa44>::try_from(signature) else {
            return false;
        };
        let vk = VerifyingKey::<MlDsa44>::decode(&vk_enc);
        let Some(sig) = Signature::<MlDsa44>::decode(&sig_enc) else {
            return false;
        };
        vk.verify_with_context(message, &[], &sig)
    }

    fn make_sessions(
        scheme: &'static str,
        blobs: Vec<Vec<u8>>,
        message: &[u8],
        n: usize,
    ) -> Vec<Session> {
        let parties =
            PartyList::from_parties((0..n).map(|i| Party::inproc(format!("p{i}"))).collect());
        blobs
            .into_iter()
            .enumerate()
            .map(|(idx, blob)| {
                Session::create(&SessionParams {
                    scheme: scheme.to_string(),
                    parties: parties.clone(),
                    threshold: u32::try_from(n).expect("n fits u32"),
                    this_party_idx: idx,
                    local_share: Some(Share::new(scheme, blob)),
                    message: Some(message.to_vec()),
                })
                .expect("create session")
            })
            .collect()
    }

    fn tampered_blobs(
        keys: &[MpcKeyShare],
        cheater: usize,
        tamper: impl FnOnce(&mut PartyPreprocessing),
    ) -> Vec<Vec<u8>> {
        let params = Params::of::<MlDsa44>();
        let n = keys.len();
        let mut blobs = preprocess_attempt::<MlDsa44>(keys).expect("preprocess");
        let mut decoded =
            decode_party_blob(&blobs[cheater], &params, cheater, n).expect("decode blob");
        tamper(&mut decoded);
        blobs[cheater] = encode_party_blob(
            &params,
            &PartyBlob {
                role: cheater,
                n_parties: n,
                alpha_share: decoded.alpha_share,
                zq_alpha_share: decoded.zq_alpha_share,
                key: &keys[cheater],
                triples: &decoded.triples,
                key_rows: &decoded.key_rows,
                dabits: &decoded.dabits,
            },
        );
        blobs
    }

    #[test]
    fn networked_signing_matches_standard_verifier_three_parties() {
        // Trusted-dealer seam (#765): `sign_networked` itself selects n-party
        // OT preprocessing for three parties (heavy ignored test below); this
        // fast test drives the same networked circuit and session schedule
        // through `drive_networked_signing` with trusted-dealer blobs.
        let (vk, keys) = test_keys(3);
        let message = b"networked full-MPC ML-DSA-44";
        let out = drive_networked_signing::<MlDsa44>(&keys, message, preprocess_attempt::<MlDsa44>)
            .expect("networked sign");
        assert_eq!(out.signature.len(), Params::of::<MlDsa44>().signature_bytes);
        assert!(
            verify_standard(&vk, message, &out.signature),
            "the unmodified FIPS 204 verifier accepts the signature"
        );
        assert!(out.attempts >= 1);
        assert_eq!(out.parties, 3);
    }

    #[test]
    fn networked_signing_identifies_the_corrupt_party() {
        let (_, keys) = test_keys(3);
        let message = b"identifiable abort";
        let roster: Vec<String> = (0..3).map(|i| format!("p{i}")).collect();
        for cheater in 0..3usize {
            // Corrupt one MAC share of the cheater's first Boolean triple:
            // values stay honest, only the cheater's sigma contribution is
            // wrong, so the batch MAC check identifies it at the first
            // Boolean MAC check.
            let blobs = tampered_blobs(&keys, cheater, |p| p.triples[0].a.macs[0] ^= 1);
            let sessions = make_sessions(SCHEME_NAME_44, blobs, message, 3);
            let err = drive_sessions_parallel(sessions, &roster)
                .expect_err("tampered MAC share must abort");
            assert_eq!(
                mac_check_failed_parties_of(&err),
                Some(vec![cheater]),
                "cheater {cheater} identified"
            );
        }
    }

    #[test]
    fn networked_signing_identifies_the_corrupt_zq_party() {
        let (_, keys) = test_keys(3);
        let roster: Vec<String> = (0..3).map(|i| format!("p{i}")).collect();
        for cheater in 0..3usize {
            // Corrupt one Z_q MAC share of the cheater's first daBit batch:
            // the first arithmetic opening batch identifies the party.
            let blobs = tampered_blobs(&keys, cheater, |p| {
                p.dabits[0].arith[0].mac = add_mod(p.dabits[0].arith[0].mac, 1, Q);
            });
            let sessions = make_sessions(SCHEME_NAME_44, blobs, b"zq tamper", 3);
            let err = drive_sessions_parallel(sessions, &roster)
                .expect_err("tampered Z_q MAC share must abort");
            assert_eq!(
                mac_check_failed_parties_of(&err),
                Some(vec![cheater]),
                "Z_q cheater {cheater} identified"
            );
        }
    }

    #[test]
    fn networked_tampered_value_aborts_without_attribution() {
        let (_, keys) = test_keys(3);
        let roster: Vec<String> = (0..3).map(|i| format!("p{i}")).collect();
        let blobs = tampered_blobs(&keys, 2, |p| p.triples[0].a.val ^= 1);
        let sessions = make_sessions(SCHEME_NAME_44, blobs, b"tampered value", 3);
        let err =
            drive_sessions_parallel(sessions, &roster).expect_err("tampered opening must abort");
        assert_eq!(mac_check_failed_parties_of(&err), Some(Vec::new()));
    }

    #[test]
    fn networked_two_party_signing_and_unattributed_abort() {
        // Two-party tampering aborts without attribution (the fault-injection
        // fixture builds the blob with the trusted-dealer helper; the
        // production two-party signing path uses OT preprocessing, covered by
        // `networked_two_party_signing_from_ot_preprocessing`).
        let (_, keys) = test_keys(2);
        let roster = vec!["p0".to_string(), "p1".to_string()];
        let blobs = tampered_blobs(&keys, 1, |p| p.triples[0].a.macs[0] ^= 1);
        let sessions = make_sessions(SCHEME_NAME_44, blobs, b"tamper", 2);
        let err = drive_sessions_parallel(sessions, &roster)
            .expect_err("tamper must abort with two parties");
        assert_eq!(mac_check_failed_parties_of(&err), Some(Vec::new()));
    }

    /// End-to-end two-party networked full-MPC ML-DSA-44 signing whose
    /// per-attempt preprocessing is generated entirely from the two-party OT
    /// stack (#739, no trusted preprocessor): `sign_networked` selects
    /// [`preprocess_attempt_ot_two_party`] whenever the roster has exactly
    /// two participants. Every attempt consumes ≈ 28k 64-lane triples and
    /// ≈ 109k daBits from OT, so the run is offline-heavy (see `SECURITY.md`
    /// and `docs/FULL-MPC-RESEARCH.md` §7 for the measured cost).
    #[test]
    #[ignore = "heavy: two-party OT preprocessing (~28k triples + 109k daBits via IKNP) per ML-DSA-44 attempt; run with --release --ignored"]
    fn networked_two_party_signing_from_ot_preprocessing() {
        let (vk, keys) = test_keys(2);
        let message = b"two-party networked from OT preprocessing";
        let out = sign_networked::<MlDsa44>(&keys, message, &[]).expect("2-party OT sign");
        assert_eq!(out.signature.len(), Params::of::<MlDsa44>().signature_bytes);
        assert!(
            verify_standard(&vk, message, &out.signature),
            "the unmodified FIPS 204 verifier accepts the OT-preprocessed signature"
        );
        assert!(out.attempts >= 1);
        assert_eq!(out.parties, 2);
        let shape = attempt_shape::<MlDsa44>(2).expect("shape");
        assert_eq!(
            out.triples,
            shape.triples * usize::try_from(out.attempts).expect("attempts fit usize")
        );
    }

    #[test]
    fn preprocess_attempt_ot_two_party_rejects_non_two_party_rosters() {
        let (_, three) = test_keys(3);
        assert!(matches!(
            preprocess_attempt_ot_two_party::<MlDsa44>(&three),
            Err(Error::RosterConfig(_))
        ));
        let (_, two) = test_keys(2);
        assert!(preprocess_attempt_ot_two_party::<MlDsa44>(&two[..1]).is_err());
    }

    /// End-to-end three-party networked full-MPC ML-DSA-44 signing whose
    /// per-attempt preprocessing is generated entirely from the n-party OT
    /// stack (#765, no trusted preprocessor): `sign_networked` selects
    /// [`preprocess_attempt_ot_n_party`] for rosters of three or more
    /// participants. Every attempt consumes ≈33k 64-lane triples and ≈109k
    /// daBits drawn through the pairwise IKNP exchanges of all ordered party
    /// pairs (≈50M IKNP OTs), so the run is offline-heavy (see `SECURITY.md`
    /// and `docs/FULL-MPC-RESEARCH.md` §7 for the measured cost).
    #[test]
    #[ignore = "heavy: three-party OT preprocessing (~50M IKNP OTs) per ML-DSA-44 attempt; run with --release --ignored"]
    fn networked_three_party_signing_from_ot_preprocessing() {
        let (vk, keys) = test_keys(3);
        let message = b"three-party networked from OT preprocessing";
        let out = sign_networked::<MlDsa44>(&keys, message, &[]).expect("3-party OT sign");
        assert_eq!(out.signature.len(), Params::of::<MlDsa44>().signature_bytes);
        assert!(
            verify_standard(&vk, message, &out.signature),
            "the unmodified FIPS 204 verifier accepts the n-party OT-preprocessed signature"
        );
        assert!(out.attempts >= 1);
        assert_eq!(out.parties, 3);
        let shape = attempt_shape::<MlDsa44>(3).expect("shape");
        assert_eq!(
            out.triples,
            shape.triples * usize::try_from(out.attempts).expect("attempts fit usize")
        );
    }

    #[test]
    fn preprocess_attempt_ot_n_party_rejects_small_rosters() {
        let (_, two) = test_keys(2);
        assert!(matches!(
            preprocess_attempt_ot_n_party::<MlDsa44>(&two),
            Err(Error::RosterConfig(_))
        ));
        assert!(matches!(
            preprocess_attempt_ot_n_party::<MlDsa44>(&two[..1]),
            Err(Error::RosterConfig(_))
        ));
        assert!(matches!(
            preprocess_attempt_ot::<MlDsa44>(&two[..1]),
            Err(Error::RosterConfig(_))
        ));
    }

    /// Bounded-scale test of the n-party OT blob layout (#765): a small
    /// three-party `ot_n` bundle is packed with [`pack_ot_n_party_blobs`]
    /// using a synthetic attempt shape, decoded per party, and checked in
    /// both MAC domains — triples drive a three-party SPDZ AND + batch MAC
    /// check, daBit planes/arithmetic match the bundle rows, and the key
    /// rows carry the owner's values with degree-1 MAC shares under the
    /// bundle's `Z_q` key.
    #[test]
    fn n_party_ot_preprocessing_packs_into_blobs() {
        use confium_tc::boolean_mpc::spdz::SpdzContext;
        use confium_tc::boolean_mpc::zq_spdz::sub_mod;

        let (_, keys) = test_keys(3);
        let params = Params::of::<MlDsa44>();
        let dabit_widths = vec![2usize, 1usize];
        let dabits_count: usize = dabit_widths.iter().map(|&w| w * 64).sum();
        let s1: Vec<&[Poly]> = keys.iter().map(|k| k.s1_additive()).collect();
        let s2: Vec<&[Poly]> = keys.iter().map(|k| k.s2_additive()).collect();
        let t0: Vec<&[Poly]> = keys.iter().map(|k| k.t0_additive()).collect();
        let mut key_auth_lens = Vec::new();
        for polyvec in [s1.as_slice(), s2.as_slice(), t0.as_slice()] {
            for values in polyvec {
                key_auth_lens.push(polyvec_u32(values).count());
            }
        }
        let shape = AttemptShape {
            triples: 2,
            dabits: dabits_count,
            dabit_widths,
            key_auth_lens,
        };
        let pp = preprocess_n_party(3, shape.triples, dabits_count, Q)
            .expect("bounded n-party OT preprocessing");
        let blobs = pack_ot_n_party_blobs(&params, &keys, &shape, &pp).expect("pack blobs");
        assert_eq!(blobs.len(), 3);
        let decoded: Vec<PartyPreprocessing> = blobs
            .iter()
            .enumerate()
            .map(|(p, blob)| decode_party_blob(blob, &params, p, 3).expect("decode blob"))
            .collect();
        for (p, d) in decoded.iter().enumerate() {
            assert_eq!(d.alpha_share, pp.boolean_alpha_shares[p]);
            assert_eq!(d.zq_alpha_share, pp.zq_alpha_shares[p]);
            assert_eq!(d.triples.len(), shape.triples);
            assert_eq!(d.key_rows.len(), shape.key_auth_lens.len());
            assert_eq!(d.dabits.len(), 2);
            assert_eq!(d.dabits[0].planes.len(), 2);
            assert_eq!(d.dabits[1].planes.len(), 1);
        }

        // Triples drive an honest three-party SPDZ AND + batch MAC check.
        let triples: Vec<Vec<AuthLaneBeaverShare>> =
            decoded.iter().map(|d| d.triples.clone()).collect();
        let alpha_shares: Vec<u64> = decoded.iter().map(|d| d.alpha_share).collect();
        let mut ctx = SpdzContext::from_preprocessed(alpha_shares, triples).expect("spdz ctx");
        let x = 0x0123_4567_89ab_cdefu64;
        let y = 0xf0f0_f0f0_0f0f_0f0fu64;
        let xa = ctx.authenticate_lanes(&[x]).expect("x");
        let ya = ctx.authenticate_lanes(&[y]).expect("y");
        let za = ctx.and_auth_lanes(&xa, &ya).expect("and");
        let shares: Vec<AuthLane> = (0..3).map(|p| za[p][0]).collect();
        assert_eq!(ctx.open_and_record(&shares), x & y);
        ctx.verify_mac_batch().expect("triple MAC check");

        // daBits: Boolean and Z_q halves reconstruct consistently, and the
        // packed planes/arithmetic match the bundle rows.
        let mut cursor = 0usize;
        for (bi, &width) in shape.dabit_widths.iter().enumerate() {
            for (lane, _) in decoded[0].dabits[bi].arith.iter().enumerate() {
                let mut value = 0u32;
                for (plane, _) in decoded[0].dabits[bi].planes.iter().enumerate() {
                    let mut word = 0u64;
                    for d in &decoded {
                        word ^= d.dabits[bi].planes[plane].val;
                    }
                    if (word >> lane) & 1 == 1 {
                        value += 1u32 << plane;
                    }
                }
                value %= Q;
                let sum = decoded
                    .iter()
                    .fold(0u32, |acc, d| add_mod(acc, d.dabits[bi].arith[lane].val, Q));
                assert_eq!(sum, value, "daBit batch {bi} lane {lane}");
            }
            for (p, d) in decoded.iter().enumerate() {
                for (plane, plane_share) in d.dabits[bi].planes.iter().enumerate() {
                    for (lane, slot) in plane_share.macs.iter().enumerate() {
                        let idx = cursor + plane * 64 + lane;
                        let bit = pp.party_dabits[p][idx].boolean.bit;
                        assert_eq!((plane_share.val >> lane) & 1 == 1, bit);
                        assert_eq!(*slot, pp.party_dabits[p][idx].boolean.mac);
                    }
                }
                for (lane, slot) in d.dabits[bi].arith.iter().enumerate() {
                    let (val, mac) = (0..width).fold((0u32, 0u32), |(v, m), plane| {
                        let weight = ((1u64 << plane) % u64::from(Q)) as u32;
                        let d_bit = pp.party_dabits[p][cursor + plane * 64 + lane];
                        (
                            add_mod(v, mul_mod(weight, d_bit.arith.val, Q), Q),
                            add_mod(m, mul_mod(weight, d_bit.arith.mac, Q), Q),
                        )
                    });
                    assert_eq!(slot.val, val);
                    assert_eq!(slot.mac, mac);
                }
            }
            cursor += width * 64;
        }
        assert_eq!(cursor, dabits_count);

        // Key rows: the owner's values are placed in the owner's slot and
        // every party's MAC share lies on a degree-1 line with constant term
        // alpha_q * value under the bundle's Z_q key.
        let zq =
            ZqContext::from_preprocessed(decoded.iter().map(|d| d.zq_alpha_share).collect(), Q)
                .expect("zq ctx");
        let mut row = 0usize;
        for polyvec in [s1.as_slice(), s2.as_slice(), t0.as_slice()] {
            for (owner, values) in polyvec.iter().enumerate() {
                let flat: Vec<u32> = polyvec_u32(values).collect();
                for (i, &v) in flat.iter().enumerate() {
                    let target = zq.alpha_times(v);
                    let macs: Vec<u32> = decoded.iter().map(|d| d.key_rows[row][i].mac).collect();
                    let constant = sub_mod(mul_mod(2, macs[0], Q), macs[1], Q);
                    assert_eq!(constant, target, "key row {row} coefficient {i}");
                    let slope = sub_mod(macs[1], macs[0], Q);
                    for (p, &mac) in macs.iter().enumerate() {
                        assert_eq!(
                            mac,
                            add_mod(target, mul_mod(slope, p as u32 + 1, Q), Q),
                            "key row {row} coefficient {i} party {p}"
                        );
                        let expect_val = if p == owner { v } else { 0 };
                        assert_eq!(decoded[p].key_rows[row][i].val, expect_val);
                    }
                }
                row += 1;
            }
        }
        assert_eq!(row, shape.key_auth_lens.len());
    }

    #[test]
    fn networked_schemes_are_registered_and_reject_malformed_input() {
        for name in [SCHEME_NAME_44, SCHEME_NAME_65, SCHEME_NAME_87] {
            let scheme = confium_tc::registry::find(name).expect("registered");
            assert_eq!(scheme.kind(), confium_tc::registry::TcSchemeKind::Signature);
        }
        let (_, keys) = test_keys(2);
        let parties =
            PartyList::from_parties((0..2).map(|i| Party::inproc(format!("p{i}"))).collect());
        let bad_blob = Session::create(&SessionParams {
            scheme: SCHEME_NAME_44.to_string(),
            parties: parties.clone(),
            threshold: 2,
            this_party_idx: 0,
            local_share: Some(Share::new(SCHEME_NAME_44, vec![0u8; 32])),
            message: Some(b"m".to_vec()),
        });
        assert!(bad_blob.is_err(), "malformed blob rejected");
        // A blob for another party slot is rejected.
        let blobs = preprocess_attempt::<MlDsa44>(&keys).expect("preprocess");
        let wrong_slot = Session::create(&SessionParams {
            scheme: SCHEME_NAME_44.to_string(),
            parties,
            threshold: 2,
            this_party_idx: 1,
            local_share: Some(Share::new(SCHEME_NAME_44, blobs[0].clone())),
            message: Some(b"m".to_vec()),
        });
        assert!(wrong_slot.is_err(), "wrong party slot rejected");
    }
}
