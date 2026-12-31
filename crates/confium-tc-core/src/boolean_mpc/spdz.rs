//! SPDZ/TinyOT `GF(2^64)` MAC layer for 64-lane Boolean-MPC shares.
//!
//! Upgrades the semi-honest XOR-shared [`super::LaneBeaverPool`] protocol to
//! **active malicious security with abort** (`2^{-64}` soundness error):
//!
//! - Every secret-shared 64-bit lane carries per-bit information-theoretic
//!   `GF(2^64)` MAC shares (`[m_j] = [alpha] * bit_j(x)` under the irreducible
//!   polynomial `X^64 + X^4 + X^3 + X + 1`, where `alpha` is the secret
//!   global MAC key). MAC shares are degree-1 Shamir/Reed-Solomon evaluations
//!   at public points `x_p = p + 1`, so a failed batch check can identify a
//!   single corrupt party for `n >= 3` (`MacCheckFailed { parties }`): the
//!   known zero constant term of the sigma polynomial disambiguates the
//!   degree-1 line at `n = 3`, while a generic `[n, 2]` RS code needs `n >= 4`
//!   to correct one error (`n = 2` aborts without attribution).
//! - Linear operations on lanes (`xor`, `xor_public`, `and_public`,
//!   `rotate_left`) preserve the MAC invariant locally with zero interaction.
//! - Every Beaver AND gate records its opened `(d_open, e_open)` values along
//!   with their authenticated MAC shares in the internal MAC transcript.
//! - Before revealing any final output, parties run a 1-round batch
//!   Fiat–Shamir MAC check ([`SpdzContext::verify_mac_batch`]): any active
//!   single-bit corruption of any opened Beaver value anywhere in the circuit
//!   fails with probability `>= 1 - 2^{-64}` and aborts with
//!   [`BooleanMpcError::MacCheckFailed`].
//!
//! Shared by the ML-KEM MPC-over-FO Keccak/FO layer (`confium-tc-ml-kem`,
//! re-exported as `mpc_spdz`) and the full-MPC ML-DSA / SLH-DSA layers.
//! [`SpdzContext::generate`] takes its preprocessing (MAC key and
//! authenticated triples) from the OS RNG, modelling a trusted preprocessor.
//! The two-party OT paths remove that assumption:
//! [`SpdzContext::from_preprocessed_two_party`] consumes an OT-generated
//! bundle, and [`SpdzContext::from_two_party_ot_with_key`] /
//! [`SpdzContext::from_two_party_ot`] build a streaming context whose MAC key
//! shares are the two parties' OT key shares and whose triples are generated
//! lazily from the OT stack in bounded batches (and whose input sharing uses
//! OT rather than a dealer's `alpha`). For `n >= 3`,
//! [`SpdzContext::from_preprocessed`] consumes the degree-1 triples and
//! alpha shares of [`super::ot_n::preprocess_n_party`].

use sha3::{Digest as _, Sha3_256};
use zeroize::Zeroize;

use super::BooleanMpcError;

/// Multiplication in `GF(2^64) = GF(2)[X] / (X^64 + X^4 + X^3 + X + 1)`.
///
/// Branch-free and table-free: the carryless product accumulates 64 masked
/// shifted copies of `a` as a `(lo, hi)` 128-bit pair, then the high 64 bits
/// are folded twice (`x^64 = x^4 + x^3 + x + 1`). No secret-dependent
/// branches or memory accesses, so the batch MAC check keeps the module's
/// constant-time posture.
#[must_use]
pub const fn gf2_64_mul(a: u64, b: u64) -> u64 {
    let mut lo = 0u64;
    let mut hi = 0u64;
    let mut p_lo = a;
    let mut p_hi = 0u64;
    let mut i = 0;
    while i < 64 {
        let mask = 0u64.wrapping_sub((b >> i) & 1);
        lo ^= p_lo & mask;
        hi ^= p_hi & mask;
        p_hi = (p_hi << 1) | (p_lo >> 63);
        p_lo <<= 1;
        i += 1;
    }
    // Fold the high 64 bits: x^64 = x^4 + x^3 + x + 1, then fold the
    // (at most 4-bit) carry of the first fold the same way.
    let hi128 = hi as u128;
    let folded = (lo as u128) ^ hi128 ^ (hi128 << 1) ^ (hi128 << 3) ^ (hi128 << 4);
    let top = (folded >> 64) as u64;
    (folded as u64) ^ top ^ (top << 1) ^ (top << 3) ^ (top << 4)
}

/// Multiply by `X` in `GF(2^64)` (shift and conditional reduction).
#[inline]
const fn gf2_64_xtime(a: u64) -> u64 {
    let hi = a >> 63;
    (a << 1) ^ (0x1b & 0u64.wrapping_sub(hi))
}

/// Multiplication in `GF(2^64)` by a small evaluation point `x_p = p + 1`
/// (`O(log x_p)` double-and-add with [`gf2_64_xtime`] instead of the full
/// 64-step carryless loop): used when sharing MACs at the small party
/// points during preprocessing.
#[inline]
const fn gf2_64_mul_point(a: u64, point: u64) -> u64 {
    let mut res = 0u64;
    let mut acc = a;
    let mut k = point;
    while k != 0 {
        if k & 1 == 1 {
            res ^= acc;
        }
        k >>= 1;
        if k != 0 {
            acc = gf2_64_xtime(acc);
        }
    }
    res
}

/// Multiplicative inverse in `GF(2^64)` (`0` maps to `0`): `a^(2^64 − 2)`
/// by square-and-multiply over the fixed exponent (branch-free).
#[must_use]
pub const fn gf2_64_inv(a: u64) -> u64 {
    let mut res = 1u64;
    let mut base = a;
    let mut e = u64::MAX - 1;
    while e != 0 {
        if e & 1 == 1 {
            res = gf2_64_mul(res, base);
        }
        base = gf2_64_mul(base, base);
        e >>= 1;
    }
    res
}

/// Public evaluation point `x_p = p + 1` of party `p` for the degree-1
/// Shamir/Reed-Solomon MAC sharing.
#[inline]
fn party_point(p: usize) -> u64 {
    p as u64 + 1
}

/// Lagrange weights for evaluating a degree-1 polynomial at `0` from the
/// values at the points `x_0 = 1` and `x_1 = 2` (`λ_0 = 2/3`, `λ_1 = 1/3`).
const INV_THREE: u64 = gf2_64_inv(3);
const LAMBDA0: u64 = gf2_64_mul(2, INV_THREE);
const LAMBDA1: u64 = INV_THREE;

/// One party's TinyOT/SPDZ authenticated 64-bit lane share:
/// `val` holds 64 packed bit shares, and `macs[j]` holds party `p`'s 64-bit
/// MAC share on bit `j`, satisfying `XOR_p macs_p[j] == alpha * bit_j(XOR_p val_p)`.
#[derive(Debug, Clone, Copy)]
pub struct AuthLane {
    /// 64 packed bit shares.
    pub val: u64,
    /// Per-bit 64-bit MAC shares in `GF(2^64)`.
    pub macs: [u64; 64],
}

impl Default for AuthLane {
    fn default() -> Self {
        Self {
            val: 0,
            macs: [0u64; 64],
        }
    }
}

impl Zeroize for AuthLane {
    fn zeroize(&mut self) {
        self.val.zeroize();
        self.macs.zeroize();
    }
}

impl AuthLane {
    /// Bitwise XOR of two authenticated lanes (0 rounds).
    #[must_use]
    pub fn xor(&self, rhs: &Self) -> Self {
        let mut macs = [0u64; 64];
        for (dst, (&l, &r)) in macs.iter_mut().zip(self.macs.iter().zip(rhs.macs.iter())) {
            *dst = l ^ r;
        }
        Self {
            val: self.val ^ rhs.val,
            macs,
        }
    }

    /// XOR a public 64-bit constant `c` into this party's authenticated lane
    /// (party 0 flips `val`, every party adjusts MAC shares by `alpha_p`).
    #[must_use]
    pub fn xor_public(&self, c: u64, is_party_zero: bool, alpha_share: u64) -> Self {
        let mut macs = self.macs;
        for (bit, dst) in macs.iter_mut().enumerate() {
            let mask = 0u64.wrapping_sub((c >> bit) & 1);
            *dst ^= alpha_share & mask;
        }
        Self {
            val: if is_party_zero {
                self.val ^ c
            } else {
                self.val
            },
            macs,
        }
    }

    /// Multiply each bit of this authenticated lane by a public 64-bit mask `pub_bits`
    /// (`bit_j(out) = bit_j(pub_bits) & bit_j(self)`, 0 rounds).
    #[must_use]
    pub fn and_public(&self, pub_bits: u64) -> Self {
        let mut macs = [0u64; 64];
        for (bit, dst) in macs.iter_mut().enumerate() {
            let mask = 0u64.wrapping_sub((pub_bits >> bit) & 1);
            *dst = self.macs[bit] & mask;
        }
        Self {
            val: self.val & pub_bits,
            macs,
        }
    }

    /// Shift the 64 bit-lanes right by `r` (public lane permutation, 0 rounds):
    /// output lane `l` equals input lane `l + r` (zero for the top `r` lanes),
    /// and each per-bit MAC moves with its lane.
    #[must_use]
    pub fn shift_right(&self, r: u32) -> Self {
        let shift = r as usize;
        if shift >= 64 {
            return Self::default();
        }
        let mut macs = [0u64; 64];
        for (j, dst) in macs.iter_mut().enumerate().take(64 - shift) {
            *dst = self.macs[j + shift];
        }
        Self {
            val: self.val >> shift,
            macs,
        }
    }

    /// Shift the 64 bit-lanes left by `r` (public lane permutation, 0 rounds):
    /// output lane `l` equals input lane `l - r` (zero for the bottom `r`
    /// lanes), and each per-bit MAC moves with its lane.
    #[must_use]
    pub fn shift_left(&self, r: u32) -> Self {
        let shift = r as usize;
        if shift >= 64 {
            return Self::default();
        }
        let mut macs = [0u64; 64];
        for (j, dst) in macs.iter_mut().enumerate().skip(shift) {
            *dst = self.macs[j - shift];
        }
        Self {
            val: self.val << shift,
            macs,
        }
    }

    /// Rotate bits left by `r` (`0..64`), permuting the per-bit MACs in tandem (0 rounds).
    #[must_use]
    pub fn rotate_left(&self, r: u32) -> Self {
        let shift = (r as usize) & 63;
        let mut macs = [0u64; 64];
        for j in 0..64 {
            macs[(j + shift) & 63] = self.macs[j];
        }
        Self {
            val: self.val.rotate_left(r),
            macs,
        }
    }
}

/// Authenticated 64-bit Boolean Beaver triple share `(a, b, c)` where `a & b == c`
/// and every bit of `a`, `b`, `c` is MAC-authenticated under global `alpha`.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuthLaneBeaverShare {
    /// Authenticated `a`.
    pub a: AuthLane,
    /// Authenticated `b`.
    pub b: AuthLane,
    /// Authenticated `c = a & b`.
    pub c: AuthLane,
}

impl Zeroize for AuthLaneBeaverShare {
    fn zeroize(&mut self) {
        self.a.zeroize();
        self.b.zeroize();
        self.c.zeroize();
    }
}

impl AuthLaneBeaverShare {
    /// Recombine one party's output share of an authenticated AND gate from
    /// the public opened operands `d = x ⊕ a` and `e = y ⊕ b`:
    /// `z = (d ∧ b) ⊕ (e ∧ a) ⊕ c ⊕ (d ∧ e)`, where `d ∧ e` is applied to
    /// party 0 together with this party's `alpha_share` correction.
    ///
    /// This is the local step of the SPDZ/TinyOT Beaver online protocol;
    /// [`SpdzContext::and_auth_lanes`] and networked session schemes use
    /// the same recombination.
    #[must_use]
    pub fn and_share(&self, d: u64, e: u64, is_party_zero: bool, alpha_share: u64) -> AuthLane {
        let db = self.b.and_public(d);
        let ea = self.a.and_public(e);
        let sum = db.xor(&ea).xor(&self.c);
        sum.xor_public(d & e, is_party_zero, alpha_share)
    }
}

/// Optional fault-injection hook for testing active malicious security.
#[derive(Debug, Clone, Copy, Default)]
pub struct ActiveFaultInjection {
    /// Zero-based gate index whose opened `d_open` word will be corrupted.
    pub target_gate: Option<usize>,
    /// Non-zero bitmask XORed into `d_open` at `target_gate`.
    pub flip_mask: u64,
    /// When set, corrupt `party`'s MAC share of `d_open` at `target_gate`
    /// instead of the opened word itself. Models a cheating party submitting
    /// an inconsistent MAC share; the degree-1 RS MAC check then identifies
    /// exactly this party for `n >= 3`.
    pub corrupt_party_mac: Option<usize>,
}

/// Flat MAC-check transcript: record `i` has opened value `vals[i]` and
/// per-party per-bit MAC shares `macs[i * n_parties .. (i + 1) * n_parties]`.
struct OpenedTranscript {
    vals: Vec<u64>,
    macs: Vec<[u64; 64]>,
    n_parties: usize,
}

impl OpenedTranscript {
    fn new(n_parties: usize) -> Self {
        Self {
            vals: Vec::new(),
            macs: Vec::new(),
            n_parties,
        }
    }

    fn clear(&mut self) {
        self.vals.clear();
        self.macs.clear();
    }
}

/// Where a [`SpdzContext`] draws triples from when its pool runs low.
#[derive(Clone, Copy)]
enum TripleSource {
    /// OS-RNG trusted-preprocessor generator (models a trusted dealer).
    Trusted,
    /// Two-party OT preprocessing: triples are generated lazily from
    /// [`super::ot::lane_triples_two_party_with_key`] under the OT-derived
    /// [`super::ot::AuthKey`] in batches of at least `batch_words` 64-lane
    /// triples.
    TwoPartyOt {
        /// The two-party Boolean MAC key pair (`α = Δ0 ⊕ Δ1`).
        key: super::ot::AuthKey,
        /// Minimum refill batch size in 64-lane triples.
        batch_words: usize,
    },
}

/// SPDZ/TinyOT active-security session holding secret-shared `alpha`,
/// preprocessed authenticated Beaver triples, and the MAC check transcript.
pub struct SpdzContext {
    n_parties: usize,
    alpha_shares: Vec<u64>,
    triples: Vec<Vec<AuthLaneBeaverShare>>,
    cursor: usize,
    total_consumed: usize,
    opened: OpenedTranscript,
    gates_evaluated: usize,
    fault: ActiveFaultInjection,
    source: TripleSource,
}

impl Drop for SpdzContext {
    fn drop(&mut self) {
        self.alpha_shares.zeroize();
        if let TripleSource::TwoPartyOt { key, .. } = &mut self.source {
            key.delta0 = 0;
            key.delta1 = 0;
        }
        for party in &mut self.triples {
            for t in party.iter_mut() {
                t.zeroize();
            }
        }
        for m in &mut self.opened.macs {
            m.zeroize();
        }
    }
}

fn fill_u64s(count: usize) -> Result<Vec<u64>, BooleanMpcError> {
    let mut raw = vec![0u8; count * 8];
    if !raw.is_empty() {
        getrandom::fill(&mut raw).map_err(|e| BooleanMpcError::Randomness(e.to_string()))?;
    }
    let out: Vec<u64> = raw
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| u64::from_le_bytes(*c))
        .collect();
    raw.zeroize();
    Ok(out)
}

fn share_auth_lane(
    val: u64,
    alpha: u64,
    n: usize,
    rng: &mut impl Iterator<Item = u64>,
) -> Vec<AuthLane> {
    let mut out = vec![AuthLane::default(); n];
    let mut val_sum = 0u64;
    for slot in out.iter_mut().take(n - 1) {
        let v = rng.next().expect("rng");
        slot.val = v;
        val_sum ^= v;
    }
    out[n - 1].val = val ^ val_sum;

    // MAC shares are evaluations of the degree-1 polynomial
    // `alpha * bit + b * X` at the public points `x_p = p + 1`.
    for bit in 0..64 {
        let gamma = alpha & 0u64.wrapping_sub((val >> bit) & 1);
        let slope = rng.next().expect("rng");
        for (p, slot) in out.iter_mut().enumerate() {
            slot.macs[bit] = gamma ^ gf2_64_mul_point(slope, party_point(p));
        }
    }
    out
}

/// Authenticated triples are refilled in chunks of this size when a circuit
/// outgrows the context's initial allocation.
const REFILL_AUTH_TRIPLES: usize = 4096;

/// Minimum chunk size (64-lane triples) per parallel worker of a streaming
/// OT triple refill: refills are split into at most `want / 256` chunks so
/// the per-chunk fixed base-OT cost stays amortised, and refills smaller
/// than 512 triples run one sequential IKNP exchange.
const OT_PARALLEL_REFILL_MIN_WORDS: usize = 256;

/// Maximum worker chunks for one parallel streaming OT triple refill.
const OT_PARALLEL_REFILL_MAX_WORKERS: usize = 8;

/// Generate `want` 64-lane authenticated Boolean triples under `key` for the
/// streaming OT-backed context: refills of at least 512 triples are split
/// into independent chunks of at least 256 triples generated concurrently
/// (`ot::lane_triples_two_party_parallel_with_key`), smaller refills use one
/// sequential IKNP exchange.
fn ot_refill_triples(
    want: usize,
    key: &super::ot::AuthKey,
) -> Result<[Vec<AuthLaneBeaverShare>; 2], BooleanMpcError> {
    let workers = if want >= 2 * OT_PARALLEL_REFILL_MIN_WORDS {
        std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1)
            .min(OT_PARALLEL_REFILL_MAX_WORKERS)
            .min(want / OT_PARALLEL_REFILL_MIN_WORDS)
    } else {
        1
    };
    let generated = if workers > 1 {
        let chunk = want.div_ceil(workers);
        super::ot::lane_triples_two_party_parallel_with_key(want, chunk, workers, key)
    } else {
        super::ot::lane_triples_two_party_with_key(want, key)
    };
    generated.map_err(|e| BooleanMpcError::Ot(e.to_string()))
}

/// Output of the trusted-preprocessor generator ([`trusted_preprocessing`]):
/// the plaintext global MAC key `alpha`, its degree-1 per-party shares and
/// per-party authenticated lane Beaver triples.
///
/// This models a trusted dealer that hands each party exactly its own share
/// rows; networked session schemes consume those per-party rows as their
/// input blobs (the in-process simulator keeps them inside one
/// [`SpdzContext`]). Production deployments replace it with OT-based
/// preprocessing (`super::ot`).
pub struct TrustedPreprocessing {
    /// Plaintext global MAC key `alpha` (known to the dealer only).
    pub alpha: u64,
    /// Degree-1 shares `alpha_p = alpha ⊕ slope · x_p` at `x_p = p + 1`.
    pub alpha_shares: Vec<u64>,
    /// Per-party authenticated lane Beaver triples (`triples[party]`).
    pub triples: Vec<Vec<AuthLaneBeaverShare>>,
}

/// Trusted-preprocessor generator: sample a fresh degree-1 `alpha` sharing
/// and `triple_count` authenticated 64-lane Beaver triples across
/// `n_parties` from the OS RNG.
///
/// # Errors
///
/// Returns [`BooleanMpcError::TooFewParties`] when `n_parties < 2`, or
/// [`BooleanMpcError::Randomness`] if the OS RNG fails.
pub fn trusted_preprocessing(
    n_parties: usize,
    triple_count: usize,
) -> Result<TrustedPreprocessing, BooleanMpcError> {
    if n_parties < 2 {
        return Err(BooleanMpcError::TooFewParties {
            min: 2,
            got: n_parties,
        });
    }
    let alpha_rands = fill_u64s(2)?;
    let alpha = alpha_rands[0];
    let alpha_slope = alpha_rands[1];
    let alpha_shares: Vec<u64> = (0..n_parties)
        .map(|p| alpha ^ gf2_64_mul_point(alpha_slope, party_point(p)))
        .collect();
    let triples = trusted_triples(alpha, n_parties, triple_count)?;
    Ok(TrustedPreprocessing {
        alpha,
        alpha_shares,
        triples,
    })
}

/// Trusted-preprocessor triple generator under a **caller-held** global MAC
/// key `alpha`: samples `triple_count` fresh authenticated 64-lane Beaver
/// triples across `n_parties`, authenticated under the same `alpha` as an
/// earlier [`trusted_preprocessing`] call.
///
/// Networked session drivers that chain several `SPDZ-KECCAK-MPC` or
/// `SPDZ-SHA2-MPC` sessions under one global MAC key (a SHAKE sponge /
/// F-chain / XMSS tree evaluated permutation by permutation, or a SHA-2
/// sponge / F-chain / XMSS tree evaluated compression by compression) call
/// this to preprocess the triples for each session while reusing the
/// original `alpha` and its degree-1 shares.
///
/// # Errors
///
/// Returns [`BooleanMpcError::TooFewParties`] when `n_parties < 2`, or
/// [`BooleanMpcError::Randomness`] if the OS RNG fails.
pub fn trusted_triples(
    alpha: u64,
    n_parties: usize,
    triple_count: usize,
) -> Result<Vec<Vec<AuthLaneBeaverShare>>, BooleanMpcError> {
    if n_parties < 2 {
        return Err(BooleanMpcError::TooFewParties {
            min: 2,
            got: n_parties,
        });
    }
    sample_auth_triples(n_parties, triple_count, alpha)
}

/// Share a 64-lane word owned by a single party `owner` under a caller-held
/// global MAC key `alpha` (the dealer's owner-input sharing step): the
/// owner's value share carries `word`, every other value share is zero, and
/// every party receives a fresh random MAC share so the MACs lie on degree-1
/// polynomials with constant term `alpha · bit`.
///
/// # Errors
///
/// Returns [`BooleanMpcError::TooFewParties`] when `n_parties < 2`,
/// [`BooleanMpcError::PartyCountMismatch`] when `owner >= n_parties`, or
/// [`BooleanMpcError::Randomness`] if the OS RNG fails.
pub fn share_owned_lane_trusted(
    alpha: u64,
    n_parties: usize,
    owner: usize,
    word: u64,
) -> Result<Vec<AuthLane>, BooleanMpcError> {
    if n_parties < 2 {
        return Err(BooleanMpcError::TooFewParties {
            min: 2,
            got: n_parties,
        });
    }
    if owner >= n_parties {
        return Err(BooleanMpcError::PartyCountMismatch {
            expected: n_parties,
            got: owner + 1,
        });
    }
    let slopes = fill_u64s(64)?;
    let mut out = vec![AuthLane::default(); n_parties];
    out[owner].val = word;
    for (bit, &slope) in slopes.iter().enumerate() {
        let gamma = alpha & 0u64.wrapping_sub((word >> bit) & 1);
        for (p, slot) in out.iter_mut().enumerate() {
            slot.macs[bit] = gamma ^ gf2_64_mul_point(slope, party_point(p));
        }
    }
    Ok(out)
}

/// Share `lanes` plaintext 64-lane words across `n_parties` as
/// [`AuthLane`]s under a caller-held global MAC key `alpha` (the dealer's
/// input-sharing step): value shares XOR to the lane, and every bit's MAC
/// shares are evaluations of a fresh degree-1 polynomial with constant term
/// `alpha · bit` at `x_p = p + 1`.
///
/// # Errors
///
/// Returns [`BooleanMpcError::TooFewParties`] when `n_parties < 2`, or
/// [`BooleanMpcError::Randomness`] if the OS RNG fails.
pub fn share_lanes_trusted(
    alpha: u64,
    n_parties: usize,
    lanes: &[u64],
) -> Result<Vec<Vec<AuthLane>>, BooleanMpcError> {
    if n_parties < 2 {
        return Err(BooleanMpcError::TooFewParties {
            min: 2,
            got: n_parties,
        });
    }
    let rands = fill_u64s(lanes.len() * (n_parties - 1 + 64))?;
    let mut iter = rands.into_iter();
    let mut per_party = vec![Vec::with_capacity(lanes.len()); n_parties];
    for &lane in lanes {
        let sh = share_auth_lane(lane, alpha, n_parties, &mut iter);
        for p in 0..n_parties {
            per_party[p].push(sh[p]);
        }
    }
    Ok(per_party)
}

fn sample_auth_triples(
    n_parties: usize,
    triple_count: usize,
    alpha: u64,
) -> Result<Vec<Vec<AuthLaneBeaverShare>>, BooleanMpcError> {
    // Randomness per triple: 2 plain words (a, b) + 3 * (n - 1 + 64) words
    // for sharing (a, b, c) (n - 1 value share words + 64 MAC slope words).
    let words_per_triple = 2 + 3 * (n_parties - 1 + 64);
    let rands = fill_u64s(triple_count * words_per_triple)?;
    let mut iter = rands.into_iter();

    let mut triples: Vec<Vec<AuthLaneBeaverShare>> = (0..n_parties)
        .map(|_| Vec::with_capacity(triple_count))
        .collect();
    for _ in 0..triple_count {
        let a_plain = iter.next().expect("a");
        let b_plain = iter.next().expect("b");
        let c_plain = a_plain & b_plain;
        let a_sh = share_auth_lane(a_plain, alpha, n_parties, &mut iter);
        let b_sh = share_auth_lane(b_plain, alpha, n_parties, &mut iter);
        let c_sh = share_auth_lane(c_plain, alpha, n_parties, &mut iter);
        for p in 0..n_parties {
            triples[p].push(AuthLaneBeaverShare {
                a: a_sh[p],
                b: b_sh[p],
                c: c_sh[p],
            });
        }
    }
    Ok(triples)
}

impl SpdzContext {
    /// Preprocess a fresh global MAC key `[alpha]` and `triple_count`
    /// authenticated 64-bit lane Beaver triples across `n_parties`.
    ///
    /// The context refills its triple pool from OS randomness when a circuit
    /// outgrows the initial allocation, so callers may start it empty
    /// (`triple_count == 0`).
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::TooFewParties`] when `n_parties < 2`, or
    /// [`BooleanMpcError::Randomness`] if the OS RNG fails.
    pub fn generate(n_parties: usize, triple_count: usize) -> Result<Self, BooleanMpcError> {
        if n_parties < 2 {
            return Err(BooleanMpcError::TooFewParties {
                min: 2,
                got: n_parties,
            });
        }
        let pre = trusted_preprocessing(n_parties, triple_count)?;

        Ok(Self {
            n_parties,
            alpha_shares: pre.alpha_shares,
            triples: pre.triples,
            cursor: 0,
            total_consumed: 0,
            opened: OpenedTranscript::new(n_parties),
            gates_evaluated: 0,
            fault: ActiveFaultInjection::default(),
            source: TripleSource::Trusted,
        })
    }

    /// Build a two-party context whose initial triples come from the OT
    /// preprocessing stack ([`super::ot::lane_triples_two_party`]) instead of
    /// the OS-RNG trusted-preprocessor generator [`Self::generate`].
    ///
    /// The supplied `triple_words` 64-lane triples are generated from base OT,
    /// IKNP extension, COT and OT-based authenticated AND gates; the degree-1
    /// MAC key shares come from the same OT run. If the circuit consumes more
    /// than `triple_words` triples the pool falls back to the trusted
    /// generator (with the distributed alpha), so callers wanting pure OT
    /// preprocessing should size `triple_words` to the circuit.
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::Ot`] if the OT preprocessing fails.
    pub fn generate_distributed_two_party(triple_words: usize) -> Result<Self, BooleanMpcError> {
        let (party_triples, alpha_shares) = super::ot::lane_triples_two_party(triple_words)
            .map_err(|e| BooleanMpcError::Ot(e.to_string()))?;
        Self::from_preprocessed_two_party(alpha_shares, party_triples)
    }

    /// Build an n-party context (`n >= 2`) from distributed preprocessing
    /// material (per-party degree-1 `GF(2^64)` alpha shares at the public
    /// points `x_p = p + 1` and per-party authenticated 64-lane Beaver
    /// triples), e.g. produced by [`super::ot::lane_triples_two_party`] for
    /// `n = 2` or by [`super::ot_n::preprocess_n_party`] for `n >= 3`.
    ///
    /// The context's online MAC checks verify the supplied material exactly
    /// as they verify freshly generated material: any inconsistent triple or
    /// key share makes the next batch check abort (with single-share cheater
    /// identification for `n >= 3`).
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::TooFewParties`] when `n < 2`, or
    /// [`BooleanMpcError::PartyCountMismatch`] when the number of triple rows
    /// or their lengths disagree.
    pub fn from_preprocessed(
        alpha_shares: Vec<u64>,
        party_triples: Vec<Vec<AuthLaneBeaverShare>>,
    ) -> Result<Self, BooleanMpcError> {
        let n = alpha_shares.len();
        if n < 2 {
            return Err(BooleanMpcError::TooFewParties { min: 2, got: n });
        }
        if party_triples.len() != n {
            return Err(BooleanMpcError::PartyCountMismatch {
                expected: n,
                got: party_triples.len(),
            });
        }
        let triple_len = party_triples[0].len();
        if let Some(bad) = party_triples.iter().find(|row| row.len() != triple_len) {
            return Err(BooleanMpcError::PartyCountMismatch {
                expected: triple_len,
                got: bad.len(),
            });
        }
        Ok(Self {
            n_parties: n,
            alpha_shares,
            triples: party_triples,
            cursor: 0,
            total_consumed: 0,
            opened: OpenedTranscript::new(n),
            gates_evaluated: 0,
            fault: ActiveFaultInjection::default(),
            source: TripleSource::Trusted,
        })
    }

    /// Build a two-party context from distributed preprocessing material
    /// (authenticated triples and degree-1 alpha shares, e.g. produced by
    /// [`super::ot::lane_triples_two_party`]) instead of the OS-RNG
    /// trusted-preprocessor generator [`Self::generate`].
    ///
    /// The context's online MAC checks verify the supplied material exactly
    /// as they verify freshly generated material: any inconsistent triple or
    /// key share makes the next batch check abort.
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::PartyCountMismatch`] when the two parties'
    /// triple lists differ in length.
    pub fn from_preprocessed_two_party(
        alpha_shares: [u64; 2],
        party_triples: [Vec<AuthLaneBeaverShare>; 2],
    ) -> Result<Self, BooleanMpcError> {
        Self::from_preprocessed(alpha_shares.to_vec(), party_triples.into_iter().collect())
    }

    /// Build a streaming two-party OT-backed context: the Boolean MAC key
    /// shares come from OT and every triple the circuit consumes beyond the
    /// initial pool is generated lazily from the two-party OT stack
    /// ([`super::ot::lane_triples_two_party_with_key`]) in batches of
    /// `batch_words` 64-lane triples — no trusted preprocessor and no global
    /// OS-RNG triple generation.
    ///
    /// Authenticated input sharing ([`Self::authenticate_owned_lane`],
    /// [`Self::authenticate_lanes`]) on an OT-backed context also uses OT
    /// (COT authenticated bits + one-time-padded public difference) instead
    /// of the dealer's `alpha`.
    #[must_use]
    pub fn from_two_party_ot_with_key(key: super::ot::AuthKey, batch_words: usize) -> Self {
        let alpha_shares = key.alpha_shares();
        Self {
            n_parties: 2,
            alpha_shares: alpha_shares.to_vec(),
            triples: vec![Vec::new(), Vec::new()],
            cursor: 0,
            total_consumed: 0,
            opened: OpenedTranscript::new(2),
            gates_evaluated: 0,
            fault: ActiveFaultInjection::default(),
            source: TripleSource::TwoPartyOt {
                key,
                batch_words: batch_words.max(1),
            },
        }
    }

    /// Build a streaming two-party OT-backed context with a fresh Boolean
    /// [`super::ot::AuthKey`] (see [`Self::from_two_party_ot_with_key`]).
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::Ot`] on RNG failure.
    pub fn from_two_party_ot(batch_words: usize) -> Result<Self, BooleanMpcError> {
        let key = super::ot::AuthKey::random().map_err(|e| BooleanMpcError::Ot(e.to_string()))?;
        Ok(Self::from_two_party_ot_with_key(key, batch_words))
    }

    fn ensure_triples(&mut self, count: usize) -> Result<(), BooleanMpcError> {
        let have = self.triples[0].len().saturating_sub(self.cursor);
        if have >= count {
            return Ok(());
        }
        match self.source {
            TripleSource::Trusted => {
                let extra = (count - have).max(REFILL_AUTH_TRIPLES);
                let alpha = self.alpha_total();
                let more = sample_auth_triples(self.n_parties, extra, alpha)?;
                for (party, triples) in self.triples.iter_mut().zip(more) {
                    party.extend(triples);
                }
            }
            TripleSource::TwoPartyOt { key, batch_words } => {
                let want = (count - have).max(batch_words);
                let more = ot_refill_triples(want, &key)?;
                for (party, triples) in self.triples.iter_mut().zip(more) {
                    party.extend(triples);
                }
            }
        }
        Ok(())
    }

    /// Total number of authenticated triples consumed over the context's
    /// lifetime (consumed storage is reclaimed periodically, so this is not
    /// `triples.len()`).
    #[must_use]
    pub const fn triples_consumed(&self) -> usize {
        self.total_consumed
    }

    /// Authenticated value share held by `party` for the public 64-bit
    /// constant `c`: party 0 carries the value word and every party carries
    /// its `alpha`-weighted MAC share of `c`'s bits.
    #[must_use]
    pub fn public_lane(&self, party: usize, c: u64) -> AuthLane {
        let alpha = self.alpha_shares[party];
        let mut macs = [0u64; 64];
        for (bit, dst) in macs.iter_mut().enumerate() {
            if (c >> bit) & 1 == 1 {
                *dst = alpha;
            }
        }
        AuthLane {
            val: if party == 0 { c } else { 0 },
            macs,
        }
    }

    /// Authenticate a 64-lane word that belongs to party `owner`: the owner's
    /// value share carries `word`, every other value share is zero, and every
    /// party receives a random MAC share so the MACs XOR to `alpha * bits(word)`.
    ///
    /// On an OT-backed context ([`Self::from_two_party_ot_with_key`]) the
    /// authentication uses fresh COT authenticated bits and the owner's
    /// one-time-padded difference (no dealer and no global `alpha`); on the
    /// trusted context it uses the OS-RNG trusted-preprocessor sharing.
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::PartyCountMismatch`] if `owner` is out of
    /// range, [`BooleanMpcError::Ot`] if OT input authentication fails, or
    /// [`BooleanMpcError::Randomness`] if the OS RNG fails.
    pub fn authenticate_owned_lane(
        &self,
        owner: usize,
        word: u64,
    ) -> Result<Vec<AuthLane>, BooleanMpcError> {
        if owner >= self.n_parties {
            return Err(BooleanMpcError::PartyCountMismatch {
                expected: self.n_parties,
                got: owner + 1,
            });
        }
        match self.source {
            TripleSource::Trusted => {
                share_owned_lane_trusted(self.alpha_total(), self.n_parties, owner, word)
            }
            TripleSource::TwoPartyOt { key, .. } => {
                let shares =
                    super::ot::authenticate_owned_lanes_two_party_with_key(owner, &[word], &key)
                        .map_err(|e| BooleanMpcError::Ot(e.to_string()))?;
                Ok(vec![shares[0][0], shares[1][0]])
            }
        }
    }

    /// Configure an active fault injection (for testing malicious corruption detection).
    pub fn set_fault_injection(&mut self, fault: ActiveFaultInjection) {
        self.fault = fault;
    }

    /// Number of participating parties.
    #[must_use]
    pub const fn party_count(&self) -> usize {
        self.n_parties
    }

    fn alpha_total(&self) -> u64 {
        gf2_64_mul(LAMBDA0, self.alpha_shares[0]) ^ gf2_64_mul(LAMBDA1, self.alpha_shares[1])
    }

    /// Party `party`'s share of the global MAC key `alpha` (the evaluation
    /// at `x_p = p + 1` of the degree-1 key polynomial).
    ///
    /// # Panics
    ///
    /// Panics if `party >= party_count()`.
    #[must_use]
    pub fn alpha_share(&self, party: usize) -> u64 {
        self.alpha_shares[party]
    }

    /// XOR a public 64-bit constant `c` into party `party`'s share of an
    /// authenticated lane: party 0's value flips, and every party's MAC is
    /// adjusted by its own `alpha` share (0 rounds).
    #[must_use]
    pub fn xor_public(&self, lane: &AuthLane, party: usize, c: u64) -> AuthLane {
        lane.xor_public(c, party == 0, self.alpha_shares[party])
    }

    /// Authenticate a plain lane layout by attaching preprocessed `GF(2^64)`
    /// per-bit MAC shares (the simulator's input-sharing step).
    ///
    /// On an OT-backed two-party context ([`Self::from_two_party_ot_with_key`])
    /// the lanes are shared from fresh COT authenticated bits plus the
    /// one-time-padded public difference, so no dealer `alpha` is used.
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::Ot`] if OT input authentication fails, or
    /// [`BooleanMpcError::Randomness`] if the OS RNG fails.
    pub fn authenticate_lanes(
        &self,
        plain_lanes: &[u64],
    ) -> Result<Vec<Vec<AuthLane>>, BooleanMpcError> {
        match self.source {
            TripleSource::Trusted => {
                let alpha = self.alpha_total();
                share_lanes_trusted(alpha, self.n_parties, plain_lanes)
            }
            TripleSource::TwoPartyOt { key, .. } => {
                let shares =
                    super::ot::authenticate_owned_lanes_two_party_with_key(0, plain_lanes, &key)
                        .map_err(|e| BooleanMpcError::Ot(e.to_string()))?;
                Ok(vec![shares[0].clone(), shares[1].clone()])
            }
        }
    }

    /// Evaluate `width` parallel authenticated 64-bit Beaver AND gates,
    /// recording all opened `(d_open, e_open)` values in the MAC transcript.
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::PartyCountMismatch`] on a dimension
    /// mismatch or [`BooleanMpcError::InsufficientTriples`] on pool exhaustion.
    pub fn and_auth_lanes(
        &mut self,
        x_shares: &[Vec<AuthLane>],
        y_shares: &[Vec<AuthLane>],
    ) -> Result<Vec<Vec<AuthLane>>, BooleanMpcError> {
        let n = self.n_parties;
        if x_shares.len() != n || y_shares.len() != n {
            return Err(BooleanMpcError::PartyCountMismatch {
                expected: n,
                got: x_shares.len().max(y_shares.len()),
            });
        }
        let width = x_shares[0].len();
        self.ensure_triples(width)?;
        let start = self.cursor;
        self.cursor += width;
        self.total_consumed += width;

        let mut d_open = vec![0u64; width];
        let mut e_open = vec![0u64; width];
        let base = self.opened.macs.len();
        self.opened.macs.resize(base + width * 2 * n, [0u64; 64]);

        for i in 0..width {
            for p in 0..n {
                let t = &self.triples[p][start + i];
                let d_p = x_shares[p][i].xor(&t.a);
                let e_p = y_shares[p][i].xor(&t.b);
                d_open[i] ^= d_p.val;
                e_open[i] ^= e_p.val;
                self.opened.macs[base + (2 * i) * n + p] = d_p.macs;
                self.opened.macs[base + (2 * i + 1) * n + p] = e_p.macs;
            }
            if self.fault.target_gate == Some(self.gates_evaluated) {
                if let Some(party) = self.fault.corrupt_party_mac {
                    if party < n {
                        let mask = if self.fault.flip_mask == 0 {
                            1
                        } else {
                            self.fault.flip_mask
                        };
                        self.opened.macs[base + (2 * i) * n + party][0] ^= mask;
                    }
                } else {
                    d_open[i] ^= self.fault.flip_mask;
                }
            }
            self.gates_evaluated += 1;

            self.opened.vals.push(d_open[i]);
            self.opened.vals.push(e_open[i]);
        }

        let mut out = vec![vec![AuthLane::default(); width]; n];
        for (p, party_out) in out.iter_mut().enumerate() {
            let alpha_p = self.alpha_shares[p];
            for (i, dst) in party_out.iter_mut().enumerate() {
                let t = &self.triples[p][start + i];
                // [z] = (d & [b]) ^ (e & [a]) ^ [c] ^ (d & e)
                *dst = t.and_share(d_open[i], e_open[i], p == 0, alpha_p);
            }
        }

        // Reclaim consumed triple storage once it reaches two refill chunks so
        // long circuits (thousands of Keccak permutations) stay bounded.
        if self.cursor >= 2 * REFILL_AUTH_TRIPLES {
            let consumed = self.cursor;
            for party in &mut self.triples {
                for t in &mut party[..consumed] {
                    t.zeroize();
                }
                party.drain(..consumed);
            }
            self.cursor = 0;
        }
        Ok(out)
    }

    /// Record a final output lane opening into the MAC transcript and return
    /// the opened value (caller MUST call [`Self::verify_mac_batch`] before
    /// trusting or releasing the opened bytes).
    pub fn open_and_record(&mut self, lane_shares: &[AuthLane]) -> u64 {
        let mut val = 0u64;
        for sh in lane_shares {
            val ^= sh.val;
            self.opened.macs.push(sh.macs);
        }
        self.opened.vals.push(val);
        val
    }

    /// Execute the 1-round SPDZ/TinyOT batch MAC check over every opened bit
    /// in the transcript with independent Fiat-Shamir `GF(2^64)` coefficients
    /// expanded from a SHAKE256 transcript hash.
    ///
    /// On failure the degree-1 Shamir/Reed-Solomon MAC polynomial is
    /// reconstructed: with at most one corrupt MAC share and `n >= 3`, the
    /// offending party index is located and returned in
    /// [`BooleanMpcError::MacCheckFailed`]. A corrupted opened value, `n = 2`,
    /// or multiple corrupt shares abort with an empty party list.
    ///
    /// # Errors
    ///
    /// Returns [`BooleanMpcError::MacCheckFailed`] if ANY opened bit failed
    /// MAC verification (active malicious tampering detected with
    /// `>= 1 - 2^{-64}` probability).
    pub fn verify_mac_batch(&mut self) -> Result<(), BooleanMpcError> {
        use shake::digest::{ExtendableOutput as _, Update as _, XofReader as _};
        let n = self.opened.n_parties;
        if self.opened.vals.is_empty() {
            return Ok(());
        }
        let mut h = Sha3_256::new();
        sha3::Digest::update(&mut h, b"confium-spdz-gf2-64-mac-check-v3");
        for v in &self.opened.vals {
            sha3::Digest::update(&mut h, v.to_le_bytes());
        }
        let seed = h.finalize();
        let mut xof = shake::Shake256::default();
        xof.update(&seed);
        let mut reader = xof.finalize_xof();
        let mut coef_bytes = vec![0u8; 64 * 8];
        let mut coefs = [0u64; 64];

        // Accumulate V = XOR_b r_b * v_b and per-party M_p = XOR_b r_b * m_{b, p}
        // with independent random coefficients r_b from the Fiat-Shamir stream.
        let mut v_acc = 0u64;
        let mut m_acc = vec![0u64; n];

        for (idx, &v) in self.opened.vals.iter().enumerate() {
            let macs = &self.opened.macs[idx * n..(idx + 1) * n];
            reader.read(&mut coef_bytes);
            for (dst, chunk) in coefs.iter_mut().zip(coef_bytes.as_chunks::<8>().0) {
                *dst = u64::from_le_bytes(*chunk);
            }
            for bit in 0..64 {
                let r = coefs[bit];
                v_acc ^= r & 0u64.wrapping_sub((v >> bit) & 1);
                for (dst, mac) in m_acc.iter_mut().zip(macs.iter()) {
                    *dst ^= gf2_64_mul(r, mac[bit]);
                }
            }
        }
        coef_bytes.zeroize();

        // Honest sharing: `M_p = alpha * V + slope * x_p` for one slope.
        let target = gf2_64_mul(self.alpha_total(), v_acc);
        let offenders = locate_mac_fault(&m_acc, target);
        self.opened.clear();

        match offenders {
            None => Ok(()),
            Some(parties) => Err(BooleanMpcError::MacCheckFailed { parties }),
        }
    }
}

/// Check the degree-1 MAC polynomial `M_p = target + slope * x_p` against
/// the per-party batch MAC evaluations `m_acc`. Returns `None` when every
/// point is consistent with `target`; otherwise `Some(parties)` with the
/// located offender indices (empty when the failure cannot be attributed to
/// a single MAC share, e.g. `n = 2` or a corrupted opened value).
fn locate_mac_fault(m_acc: &[u64], target: u64) -> Option<Vec<usize>> {
    let n = m_acc.len();
    if n < 2 {
        return Some(Vec::new());
    }
    let on_line = |slope: u64, p: usize| m_acc[p] == target ^ gf2_64_mul(slope, party_point(p));

    // Fit through parties 0 and 1 and verify every point.
    let slope01 = gf2_64_mul(
        m_acc[0] ^ m_acc[1],
        gf2_64_inv(party_point(0) ^ party_point(1)),
    );
    if (0..n).all(|p| on_line(slope01, p)) {
        return None;
    }

    // Failure: locate the single corrupt share (n >= 3) as a degree-1
    // polynomial through at least n - 1 points whose constant term is
    // `target` (the RS/Shamir consistency constraint).
    if n >= 3 {
        for i in 0..n {
            for j in (i + 1)..n {
                let slope = gf2_64_mul(
                    m_acc[i] ^ m_acc[j],
                    gf2_64_inv(party_point(i) ^ party_point(j)),
                );
                let constant = m_acc[i] ^ gf2_64_mul(slope, party_point(i));
                if constant != target {
                    continue;
                }
                let offenders: Vec<usize> = (0..n)
                    .filter(|&p| m_acc[p] != constant ^ gf2_64_mul(slope, party_point(p)))
                    .collect();
                if offenders.len() <= 1 {
                    return Some(offenders);
                }
            }
        }
    }
    Some(Vec::new())
}

/// Per-party Fiat–Shamir batch MAC-check contribution
/// `σ_p = M_p ⊕ α_p · V` over a party's own opened-value transcript
/// (`vals`: opened 64-bit words; `own_macs`: the same party's 64-bit MAC
/// shares for each opened word; `alpha_share`: its degree-1 `alpha` share).
///
/// The Fiat–Shamir coefficients are derived from the opened values exactly
/// as in [`SpdzContext::verify_mac_batch`]. Honest contributions lie on a
/// degree-1 line through the origin (`σ_p = s · x_p`, `x_p = p + 1`); check
/// the revealed contributions of all parties with [`check_sigma_line`].
/// This is the per-party networking form of the batch check used by session
/// schemes that never hold the global `alpha` in one place.
#[must_use]
pub fn mac_check_sigma(vals: &[u64], own_macs: &[[u64; 64]], alpha_share: u64) -> u64 {
    use shake::digest::{ExtendableOutput as _, Update as _, XofReader as _};
    debug_assert_eq!(vals.len(), own_macs.len());
    let mut h = Sha3_256::new();
    sha3::Digest::update(&mut h, b"confium-spdz-gf2-64-mac-check-v3");
    for v in vals {
        sha3::Digest::update(&mut h, v.to_le_bytes());
    }
    let seed = h.finalize();
    let mut xof = shake::Shake256::default();
    xof.update(&seed);
    let mut reader = xof.finalize_xof();
    let mut coef_bytes = [0u8; 64 * 8];
    let mut coefs = [0u64; 64];
    let mut v_acc = 0u64;
    let mut m_acc = 0u64;
    for (v, macs) in vals.iter().zip(own_macs) {
        reader.read(&mut coef_bytes);
        for (dst, chunk) in coefs.iter_mut().zip(coef_bytes.as_chunks::<8>().0) {
            *dst = u64::from_le_bytes(*chunk);
        }
        for (bit, &mac) in macs.iter().enumerate() {
            let r = coefs[bit];
            v_acc ^= r & 0u64.wrapping_sub((v >> bit) & 1);
            m_acc ^= gf2_64_mul(r, mac);
        }
    }
    m_acc ^ gf2_64_mul(alpha_share, v_acc)
}

/// Check the `n` revealed MAC-check contributions `σ_p` against the band
/// degree-1 line **through the origin** `σ_p = s · x_p` (`x_p = p + 1`).
///
/// Honest sharing yields a common slope. On failure returns
/// `Err(Some(p))` when party `p` is the single located offender (`n >= 3`),
/// `Err(None)` when the fault is unattributable (`n = 2`, a corrupted
/// opened value, or several corrupt shares).
///
/// # Errors
///
/// Returns `Err(offender)` describing the located corrupt party, if any.
pub fn check_sigma_line(sigmas: &[u64]) -> std::result::Result<(), Option<usize>> {
    let n = sigmas.len();
    if n < 2 {
        return Err(None);
    }
    if n == 2 {
        if gf2_64_mul(2, sigmas[0]) == sigmas[1] {
            return Ok(());
        }
        return Err(None);
    }
    let on_line = |slope: u64, p: usize| sigmas[p] == gf2_64_mul(slope, party_point(p));
    for i in 0..n {
        for j in (i + 1)..n {
            if gf2_64_mul(sigmas[i], party_point(j)) != gf2_64_mul(sigmas[j], party_point(i)) {
                continue;
            }
            let slope = gf2_64_mul(sigmas[i], gf2_64_inv(party_point(i)));
            let offenders: Vec<usize> = (0..n).filter(|&p| !on_line(slope, p)).collect();
            if offenders.is_empty() {
                return Ok(());
            }
            if offenders.len() == 1 {
                return Err(Some(offenders[0]));
            }
        }
    }
    Err(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf2_64_field_axioms_hold() {
        // Identity, commutativity, associativity on samples; inverse of a != 0.
        for a in [1u64, 0x2, 0xdead_beef_cafe_babe, 0xffff_ffff_ffff_ffff] {
            assert_eq!(gf2_64_mul(a, 1), a);
            assert_eq!(gf2_64_mul(1, a), a);
            assert_eq!(gf2_64_mul(a, 0), 0);
        }
        let a = 0x0123_4567_89ab_cdef;
        let b = 0xfedc_ba98_7654_3210;
        let c = 0x5555_aaaa_3333_cccc;
        assert_eq!(gf2_64_mul(a, b), gf2_64_mul(b, a));
        assert_eq!(
            gf2_64_mul(gf2_64_mul(a, b), c),
            gf2_64_mul(a, gf2_64_mul(b, c))
        );
        // a^2 * a^{-1} style check: a^(2^64 - 2) is the inverse in GF(2^64).
        let mut acc = a;
        for _ in 0..62 {
            acc = gf2_64_mul(acc, acc);
            acc = gf2_64_mul(acc, a);
        }
        acc = gf2_64_mul(acc, acc);
        assert_eq!(gf2_64_mul(a, acc), 1);
    }

    #[test]
    fn gf2_64_mul_point_matches_full_multiplication() {
        let mut state = 0x0123_4567_89ab_cdefu64;
        for _ in 0..64 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            for point in 1..=16u64 {
                assert_eq!(gf2_64_mul_point(state, point), gf2_64_mul(state, point));
            }
        }
        assert_eq!(gf2_64_mul_point(0xdead_beef, 1), 0xdead_beef);
    }

    #[test]
    fn gf2_64_mul_matches_carryless_reference_on_samples() {
        // Bit-by-bit reference implementation.
        const fn reference(a: u64, b: u64) -> u64 {
            let mut acc = 0u64;
            let mut i = 0;
            while i < 64 {
                if (b >> i) & 1 == 1 {
                    let mut v = 0u128;
                    let mut j = 0;
                    while j < 64 {
                        if (a >> j) & 1 == 1 {
                            v ^= 1u128 << (i as u32 + j as u32);
                        }
                        j += 1;
                    }
                    acc ^= v as u64 ^ fold_high((v >> 64) as u64);
                }
                i += 1;
            }
            acc
        }
        const fn fold_high(hi: u64) -> u64 {
            let hi128 = hi as u128;
            let folded = hi128 ^ (hi128 << 1) ^ (hi128 << 3) ^ (hi128 << 4);
            let top = (folded >> 64) as u64;
            (folded as u64) ^ top ^ (top << 1) ^ (top << 3) ^ (top << 4)
        }
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..64 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let a = state;
            state = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
            let b = state;
            assert_eq!(gf2_64_mul(a, b), reference(a, b));
        }
    }

    #[test]
    fn authenticated_and_matches_plaintext_and_detects_tampering() {
        for n in 2usize..=4 {
            let mut ctx = SpdzContext::generate(n, 4).expect("ctx");
            let xs = vec![0x1234_5678_9abc_def0u64, 0x0fed_cba9_8765_4321];
            let ys = vec![0x00ff_00ff_00ff_00ffu64, 0xffff_0000_ffff_0000];
            let xa = ctx.authenticate_lanes(&xs).expect("auth x");
            let ya = ctx.authenticate_lanes(&ys).expect("auth y");
            let za = ctx.and_auth_lanes(&xa, &ya).expect("and");
            let mut opened = Vec::new();
            for (gate, (&x, &y)) in xs.iter().zip(ys.iter()).enumerate() {
                let shares: Vec<AuthLane> = (0..n).map(|p| za[p][gate]).collect();
                opened.push(ctx.open_and_record(&shares));
                assert_eq!(opened[gate], x & y);
            }
            ctx.verify_mac_batch().expect("honest mac check");

            // Fault injection: flip a bit in the opened d value of gate 0.
            let mut ctx = SpdzContext::generate(n, 4).expect("ctx");
            ctx.set_fault_injection(ActiveFaultInjection {
                target_gate: Some(0),
                flip_mask: 1,
                corrupt_party_mac: None,
            });
            let xa = ctx.authenticate_lanes(&xs).expect("auth x");
            let ya = ctx.authenticate_lanes(&ys).expect("auth y");
            let za = ctx.and_auth_lanes(&xa, &ya).expect("and");
            let shares: Vec<AuthLane> = (0..n).map(|p| za[p][0]).collect();
            ctx.open_and_record(&shares);
            match ctx.verify_mac_batch() {
                Err(BooleanMpcError::MacCheckFailed { parties }) => {
                    // A corrupted opened value is not attributable to a MAC share.
                    assert!(parties.is_empty());
                }
                other => panic!("expected MacCheckFailed, got {other:?}"),
            }
        }
    }

    #[test]
    fn corrupted_party_mac_share_is_identified_for_three_or_more_parties() {
        for n in 3usize..=5 {
            for cheater in 0..n {
                let mut ctx = SpdzContext::generate(n, 1).expect("ctx");
                ctx.set_fault_injection(ActiveFaultInjection {
                    target_gate: Some(0),
                    flip_mask: 1 << 9,
                    corrupt_party_mac: Some(cheater),
                });
                let xs = [0xaaaa_5555_aaaa_5555u64];
                let ys = [0x0f0f_0f0f_0f0f_0f0fu64];
                let xa = ctx.authenticate_lanes(&xs).expect("auth x");
                let ya = ctx.authenticate_lanes(&ys).expect("auth y");
                let za = ctx.and_auth_lanes(&xa, &ya).expect("and");
                let shares: Vec<AuthLane> = (0..n).map(|p| za[p][0]).collect();
                // The value itself is honest; only the MAC share is corrupt.
                assert_eq!(ctx.open_and_record(&shares), xs[0] & ys[0]);
                match ctx.verify_mac_batch() {
                    Err(BooleanMpcError::MacCheckFailed { parties }) => {
                        assert_eq!(parties, vec![cheater], "n={n}");
                    }
                    other => panic!("expected MacCheckFailed, got {other:?}"),
                }
            }
        }
    }

    #[test]
    fn two_party_mac_corruption_aborts_without_attribution() {
        let mut ctx = SpdzContext::generate(2, 1).expect("ctx");
        ctx.set_fault_injection(ActiveFaultInjection {
            target_gate: Some(0),
            flip_mask: 1,
            corrupt_party_mac: Some(1),
        });
        let xs = [0x0123_4567_89ab_cdefu64];
        let ys = [0xf0f0_f0f0_f0f0_f0f0u64];
        let xa = ctx.authenticate_lanes(&xs).expect("auth x");
        let ya = ctx.authenticate_lanes(&ys).expect("auth y");
        let za = ctx.and_auth_lanes(&xa, &ya).expect("and");
        let shares: Vec<AuthLane> = (0..2).map(|p| za[p][0]).collect();
        ctx.open_and_record(&shares);
        match ctx.verify_mac_batch() {
            Err(BooleanMpcError::MacCheckFailed { parties }) => assert!(parties.is_empty()),
            other => panic!("expected MacCheckFailed, got {other:?}"),
        }
    }

    #[test]
    fn triple_storage_is_reclaimed_and_total_consumed_stays_exact() {
        let mut ctx = SpdzContext::generate(2, 0).expect("ctx");
        let width = 3000usize;
        for _ in 0..3 {
            let x = vec![vec![AuthLane::default(); width]; 2];
            let y = vec![vec![AuthLane::default(); width]; 2];
            ctx.and_auth_lanes(&x, &y).expect("and");
        }
        assert_eq!(ctx.triples_consumed(), 3 * width);
        // Consumed storage was drained once it crossed two refill chunks.
        assert!(
            ctx.triples[0].len() < 2 * REFILL_AUTH_TRIPLES + width,
            "unreclaimed triple storage: {}",
            ctx.triples[0].len()
        );
    }

    #[test]
    fn shift_right_moves_lanes_and_macs_and_authenticated_ops_verify() {
        for n in 2usize..=3 {
            let mut ctx = SpdzContext::generate(n, 0).expect("ctx");
            let words = [0xfedc_ba98_7654_3210u64];
            let sh = ctx.authenticate_lanes(&words).expect("auth");
            let mut shifted: Vec<AuthLane> = (0..n).map(|p| sh[p][0].shift_right(16)).collect();
            // Re-authenticate the shifted plaintext: the shifted shares must open
            // to the same value and pass the MAC check.
            let opened = ctx.open_and_record(&shifted);
            ctx.verify_mac_batch().expect("shifted sharing stays valid");
            assert_eq!(opened, words[0] >> 16);

            // Out-of-range shift zeroes the lane and its MACs.
            shifted = (0..n).map(|p| sh[p][0].shift_right(64)).collect();
            assert!(shifted.iter().all(|l| l.val == 0 && l.macs == [0u64; 64]));

            // Public-lane and owner-lane authentication both pass the MAC check.
            let pub_shares: Vec<AuthLane> = (0..n).map(|p| ctx.public_lane(p, 0x1234)).collect();
            assert_eq!(ctx.open_and_record(&pub_shares), 0x1234);
            let own = ctx.authenticate_owned_lane(1, 0xabcd_ef01).expect("owned");
            assert_eq!(ctx.open_and_record(&own), 0xabcd_ef01);
            ctx.verify_mac_batch()
                .expect("public and owned lanes verify");
        }
    }
}
