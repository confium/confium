//! Oblivious transfer and OT-based correlated randomness for distributed
//! preprocessing (#663).
//!
//! The in-process SPDZ simulators (`spdz`, `zq_spdz`) take their MAC keys,
//! Beaver triples and daBits from the OS RNG, modelling a trusted
//! preprocessor. This module is the first building block that removes that
//! trust assumption with a real OT stack:
//!
//! 1. **Base OT** — Chou–Orlandi "Simplest OT" over P-256: 1-out-of-2 OT of
//!    arbitrary byte messages with three-round message passing and SHAKE256
//!    mask derivation.
//! 2. **IKNP OT extension** — κ = 128 base OTs extended into `m` arbitrary
//!    1-out-of-2 OTs using only symmetric primitives (SHAKE256 PRG and
//!    correlation-robust hash). Exposed as four serializable message rounds
//!    so any transport (e.g. `confium-net-noise`) can carry them.
//! 3. **Correlated / random OT** — [`cot_pair`] and [`rot_pair`] wrappers.
//! 4. **Two-party randomness** — semi-honest 64-lane Boolean Beaver triples
//!    ([`beaver_triples_two_party`]) and daBits
//!    ([`dabits_two_party`]) generated from the extended OTs, COT-based
//!    authenticated bits ([`authenticated_bits_two_party`]) and OT-based
//!    authenticated AND gates / triples
//!    ([`authenticated_triples_two_party`], [`lane_triples_two_party`])
//!    carrying the `SpdzContext` `GF(2^64)` degree-1 Shamir MAC invariant
//!    (`2m_0 ⊕ m_1 = 3·α·x`), and authenticated daBits valid in both MAC
//!    domains ([`authenticated_dabits_two_party`]: Boolean `GF(2^64)` and
//!    `Z_q` degree-1 MAC shares); `SpdzContext::from_preprocessed_two_party`
//!    and [`super::zq_spdz::ZqContext::from_preprocessed_two_party`] consume
//!    the result instead of the OS-RNG generators.
//! 5. **Combined bundle** — [`preprocess_two_party`] generates the complete
//!    two-party preprocessing material under one shared Boolean [`AuthKey`]
//!    and `Z_q` key pair: `triple_words` 64-lane authenticated Beaver
//!    triples, `dabit_count` authenticated daBits, and the matching
//!    [`super::spdz::SpdzContext`] / [`super::zq_spdz::ZqContext`] alpha
//!    shares ([`TwoPartyPreprocessing::spdz_context`] /
//!    [`TwoPartyPreprocessing::zq_context`]).
//! 6. **n-party preprocessing (`n >= 3`)** — [`super::ot_n`] lifts the same
//!    pairwise OT stack to any `n >= 3` parties:
//!    [`super::ot_n::preprocess_n_party`] generates n-party authenticated
//!    64-lane Boolean triples and daBits in both degree-1 Shamir MAC
//!    domains (TinyOT-style pairwise-COT authenticated bits, GMW/OT-based
//!    Boolean AND, a prefix-XOR OT bit-to-arithmetic conversion for the
//!    daBits, and a committed additive-to-degree-1 resharing), consumed
//!    through [`super::spdz::SpdzContext::from_preprocessed`] /
//!    [`super::zq_spdz::ZqContext::from_preprocessed`]. Active cheating
//!    aborts with an identified party where the layout allows (IKNP
//!    receiver rejection by the ALSZ15 check, degree-1 RS cheater
//!    identification, resharing dispute resolution); see the `ot_n` module
//!    docs for the trust assumptions and remaining caveats.
//! 7. **Streaming source** (#739) — [`TwoPartyOtPreprocessor`] holds the
//!    two parties' key shares ([`AuthKey`] + `Z_q` deltas) and generates
//!    triples, daBits and owned-input rows **in bounded batches on demand**
//!    under those same keys, so streaming SPDZ consumers (a networked
//!    full-MPC ML-DSA attempt, or an SLH-DSA `SpdzContext` refilling per
//!    Keccak permutation) replenish OT preprocessing lazily instead of
//!    materialising a dealer-shaped bundle. Owned Boolean inputs use fresh
//!    COT authenticated bits plus the owner's one-time-padded difference
//!    ([`authenticate_owned_lanes_two_party_with_key`]); owned `Z_q` inputs
//!    use fresh OT daBits plus the public difference
//!    ([`authenticate_owned_zq_two_party_with_key`]); neither needs a
//!    plaintext global `alpha`.
//! 8. **Transport-driven protocol** (#766) — [`super::ot_transport`] exposes
//!    the two-party OT preprocessing exchange as per-party state machines
//!    ([`super::ot_transport::TwoPartyOtParty`]) whose only communication is
//!    serializable [`super::ot_transport::TwoPartyOtMessage`] rounds (the
//!    IKNP/base-OT [`IkmpMsg1`], [`IkmpMsg2`], [`IkmpMsg3`] and [`IkmpMsg4`]
//!    payloads plus the public value-share opening of OT-authenticated
//!    inputs), so two parties can run triples, daBits and owned-input
//!    authentication over a real transport (e.g. `confium-net-noise`). The
//!    in-process helpers above remain the combined-view convenience API.
//!
//! The IKNP extension carries the ALSZ15 malicious-receiver consistency
//! check: after sending the `u` columns the receiver also sends, for every
//! column pair `(α, β)`, four hashes of the XORs of the corresponding PRG
//! outputs (`t_α^a ⊕ t_β^b`); the sender verifies the entries indexed by its
//! secret bits `(s_α, s_β)` / `(1−s_α, 1−s_β)` against its own `t` and `u`
//! columns and rejects inconsistent `u` columns (with `u^α ≠ u^β`). Any
//! inconsistency `r^α ≠ r^β` in the receiver's implicit choice vectors makes
//! the checked hash equality fail; a receiver that forges the check hashes
//! instead must guess the sender's secret bits. The `u^α ≠ u^β` check is
//! statistical: an honest receiver's `u` columns collide with probability at
//! most `C(κ,2)·2^{-m}`, so round-based IKNP instances require at least
//! [`MIN_IKNP_OTS`] (`κ`) extended OTs (honest abort probability below
//! `2^{-114}`); the in-process helpers pad shorter requests to that minimum
//! and truncate their outputs to the requested length. Authenticated
//! (MAC-carrying) distributed triple generation builds on the same COT
//! primitive.
//!
//! The `mask`/`decrypt` passes run over transposed per-OT 128-bit words and
//! the consistency check hashes stream the column XORs, so the large OT
//! batches the streaming source requests stay linear-time with bounded
//! transient buffers.

use serde::{Deserialize, Serialize};
use shake::digest::{ExtendableOutput as _, Update as _, XofReader as _};
use zeroize::Zeroize;

use p256::elliptic_curve::Field;
use p256::elliptic_curve::rand_core::UnwrapErr;
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::{ProjectivePoint, Scalar};

use super::ot_error::{OtError, Result};
use super::spdz::{AuthLane, AuthLaneBeaverShare, gf2_64_inv, gf2_64_mul};
use super::zq_spdz::{ZqAuth, add_mod as zq_add, mul_mod as zq_mul};

/// IKNP security parameter: number of base OTs and seed length in bits.
pub const KAPPA: usize = 128;
/// Base-OT seed size in bytes (128 bits).
pub const SEED_BYTES: usize = KAPPA / 8;
/// Compressed P-256 point size in bytes.
const POINT_BYTES: usize = 33;
/// Output size of the IKNP consistency-check hash (128 bits).
pub const CHECK_HASH_BYTES: usize = 16;
/// Minimum number of extended OTs for one IKNP instance.
///
/// The ALSZ15 malicious-receiver consistency check rejects duplicate `u`
/// columns (`u^α ≠ u^β`); for an honest receiver two `m`-bit columns collide
/// with probability `2^{-m}`, so `m = κ` keeps the honest abort probability
/// below `C(κ,2)·2^{-κ} < 2^{-114}` while any smaller `m` would make honest
/// runs fail. The round-based API rejects `n_ots < MIN_IKNP_OTS`; the
/// in-process helpers ([`extend_ot`], [`extend_ot_with_choices`]) pad short
/// requests with random OTs and return only the requested prefix.
pub const MIN_IKNP_OTS: usize = KAPPA;

fn random_scalar() -> Scalar {
    Scalar::random(&mut UnwrapErr(getrandom::SysRng))
}

fn random_bytes(out: &mut [u8]) -> Result<()> {
    getrandom::fill(out).map_err(|e| OtError::Randomness(e.to_string()))
}

fn point_to_bytes(point: &ProjectivePoint) -> Result<[u8; POINT_BYTES]> {
    let encoded = point.to_affine().to_sec1_point(true);
    let bytes = encoded.as_bytes();
    if bytes.len() != POINT_BYTES {
        return Err(OtError::InvalidMessage("unexpected P-256 point encoding"));
    }
    let mut out = [0u8; POINT_BYTES];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn point_from_bytes(bytes: &[u8]) -> Result<ProjectivePoint> {
    ProjectivePoint::from_sec1_bytes(bytes)
        .map_err(|_| OtError::InvalidMessage("bad P-256 point encoding"))
}

fn xor_mask(data: &[u8], mask: &[u8]) -> Vec<u8> {
    data.iter().zip(mask).map(|(a, b)| a ^ b).collect()
}

fn ot_mask(point: &ProjectivePoint, label: &[u8], len: usize) -> Result<Vec<u8>> {
    let encoded = point_to_bytes(point)?;
    let mut xof = shake::Shake256::default();
    xof.update(b"confium-ot-co-v1");
    xof.update(label);
    xof.update(&encoded);
    let mut out = vec![0u8; len];
    xof.finalize_xof().read(&mut out);
    Ok(out)
}

/// Sender state of one Chou–Orlandi base OT.
pub struct BaseOtSender {
    a: Scalar,
    a_pub: [u8; POINT_BYTES],
}

/// Receiver state of one Chou–Orlandi base OT.
pub struct BaseOtReceiver {
    choice: bool,
    r: Scalar,
    a_pub: ProjectivePoint,
}

impl BaseOtSender {
    /// Start the base OT: sample `a` and publish `A = a·G`.
    ///
    /// # Errors
    ///
    /// Returns [`OtError::Randomness`] or [`OtError::InvalidMessage`] on
    /// internal encoding failure.
    pub fn init() -> Result<(Self, [u8; POINT_BYTES])> {
        let a = random_scalar();
        let a_pub = point_to_bytes(&(ProjectivePoint::GENERATOR * a))?;
        Ok((Self { a, a_pub }, a_pub))
    }

    /// Encrypt the two messages `m0`, `m1` (equal length) for the receiver
    /// whose choice message is `b_pub`.
    ///
    /// # Errors
    ///
    /// Returns [`OtError::InvalidMessage`] for a malformed receiver point.
    pub fn encrypt(&self, b_pub: &[u8], m0: &[u8], m1: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        if m0.len() != m1.len() {
            return Err(OtError::InvalidMessage("base-OT message length mismatch"));
        }
        let b = point_from_bytes(b_pub)?;
        let a_pub_point = point_from_bytes(&self.a_pub)?;
        // K0 = H(a·B), K1 = H(a·(B − A)).
        let k0 = ot_mask(&(b * self.a), b"k0", m0.len())?;
        let k1 = ot_mask(&((b - a_pub_point) * self.a), b"k1", m1.len())?;
        Ok((xor_mask(m0, &k0), xor_mask(m1, &k1)))
    }
}

impl BaseOtReceiver {
    /// Choose `choice` and answer the sender's setup message `a_pub`.
    ///
    /// # Errors
    ///
    /// Returns [`OtError::InvalidMessage`] for a malformed sender point.
    pub fn choose(choice: bool, a_pub: &[u8]) -> Result<(Self, [u8; POINT_BYTES])> {
        let a = point_from_bytes(a_pub)?;
        let r = random_scalar();
        let r_g = ProjectivePoint::GENERATOR * r;
        let b = if choice { r_g + a } else { r_g };
        Ok((
            Self {
                choice,
                r,
                a_pub: a,
            },
            point_to_bytes(&b)?,
        ))
    }

    /// Decrypt the receiver's chosen ciphertext.
    ///
    /// # Errors
    ///
    /// Returns [`OtError::InvalidMessage`] on ciphertext length mismatch.
    pub fn decrypt(&self, c0: &[u8], c1: &[u8]) -> Result<Vec<u8>> {
        if c0.len() != c1.len() {
            return Err(OtError::InvalidMessage(
                "base-OT ciphertext length mismatch",
            ));
        }
        // Key point r·A = a·r·G = a·(B − b·A).
        let key_point = self.a_pub * self.r;
        let (label, ct) = if self.choice {
            (b"k1".as_slice(), c1)
        } else {
            (b"k0".as_slice(), c0)
        };
        let mask = ot_mask(&key_point, label, ct.len())?;
        Ok(xor_mask(ct, &mask))
    }
}

fn bit_get(packed: &[u8], i: usize) -> bool {
    (packed[i / 8] >> (i % 8)) & 1 == 1
}

fn bit_set(packed: &mut [u8], i: usize, value: bool) {
    if value {
        packed[i / 8] |= 1 << (i % 8);
    }
}

fn packed_bytes(nbits: usize) -> usize {
    nbits.div_ceil(8)
}

/// SHAKE256-based PRG expanding a 128-bit seed to `nbits` packed bits.
fn prg_expand(seed: &[u8; SEED_BYTES], nbits: usize) -> Vec<u8> {
    let mut xof = shake::Shake256::default();
    xof.update(b"confium-iknp-prg-v1");
    xof.update(seed);
    let mut out = vec![0u8; packed_bytes(nbits)];
    xof.finalize_xof().read(&mut out);
    out
}

/// Correlation-robust hash `H(j, x)` with a 128-bit κ-vector input `x`.
fn hash_h(j: usize, x: &[u8; SEED_BYTES], out_bytes: usize) -> Vec<u8> {
    let mut xof = shake::Shake256::default();
    xof.update(b"confium-iknp-h-v1");
    xof.update(&(j as u64).to_le_bytes());
    xof.update(x);
    let mut out = vec![0u8; out_bytes];
    xof.finalize_xof().read(&mut out);
    out
}

/// Consistency-check hash over the column pair `(alpha, beta)` and the
/// m-bit XOR vector `x = a ⊕ b (⊕ c ⊕ d)` (ALSZ15 hash-based check).
///
/// The XOR is formed in a small stack buffer and streamed into the XOF so
/// large IKNP instances never materialise an `m`-bit XOR vector per column
/// pair (the receiver hashes four combinations per pair and the sender two).
fn check_hash_xor(
    alpha: usize,
    beta: usize,
    a: &[u8],
    b: &[u8],
    c: Option<&[u8]>,
    d: Option<&[u8]>,
) -> [u8; CHECK_HASH_BYTES] {
    const CHUNK: usize = 4096;
    let mut xof = shake::Shake256::default();
    xof.update(b"confium-iknp-check-v1");
    xof.update(&(alpha as u64).to_le_bytes());
    xof.update(&(beta as u64).to_le_bytes());
    let n = a.len().min(b.len());
    let mut buf = [0u8; CHUNK];
    let mut pos = 0usize;
    while pos < n {
        let len = (n - pos).min(CHUNK);
        for (i, slot) in buf.iter_mut().enumerate().take(len) {
            let mut v = a[pos + i] ^ b[pos + i];
            if let Some(c) = c {
                v ^= c[pos + i];
            }
            if let Some(d) = d {
                v ^= d[pos + i];
            }
            *slot = v;
        }
        xof.update(&buf[..len]);
        pos += len;
    }
    let mut out = [0u8; CHECK_HASH_BYTES];
    xof.finalize_xof().read(&mut out);
    out
}

/// Transpose `KAPPA` packed bit rows into per-OT 128-bit words: `out[j]` bit
/// `i` is bit `j` of row `i` (little-endian bit order, matching the
/// `bit_get`/`bit_set` layout). Precomputing this makes the IKNP masking and
/// decrypt passes sequential over the OTs instead of striding across
/// `KAPPA` full-length columns per OT.
fn transpose_bit_rows(rows: &[Vec<u8>], n_ots: usize) -> Vec<[u64; 2]> {
    debug_assert!(rows.len() <= 128);
    let mut out = vec![[0u64; 2]; n_ots];
    for (i, row) in rows.iter().enumerate() {
        let word_idx = i / 64;
        let bit = 1u64 << (i % 64);
        for (byte_idx, &byte) in row.iter().enumerate() {
            let base = byte_idx * 8;
            if base >= n_ots {
                break;
            }
            let mut b = byte;
            while b != 0 {
                let j = base + b.trailing_zeros() as usize;
                if j < n_ots {
                    out[j][word_idx] |= bit;
                }
                b &= b - 1;
            }
        }
    }
    out
}

#[inline]
fn words_to_seed_bytes(words: [u64; 2]) -> [u8; SEED_BYTES] {
    let mut out = [0u8; SEED_BYTES];
    out[..8].copy_from_slice(&words[0].to_le_bytes());
    out[8..].copy_from_slice(&words[1].to_le_bytes());
    out
}

/// IKNP round 1 (receiver → sender): κ base-OT commitments `A_i`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IkmpMsg1 {
    /// Compressed P-256 points `A_i` (33 bytes each).
    pub a_pubs: Vec<Vec<u8>>,
}

/// IKNP round 2 (sender → receiver): κ base-OT choice points `B_i`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IkmpMsg2 {
    /// Compressed P-256 points `B_i` (33 bytes each).
    pub b_pubs: Vec<Vec<u8>>,
}

/// IKNP round 3 (receiver → sender): base-OT seed ciphertexts, the `u`
/// columns (`u^i = G(k_i^0) ⊕ G(k_i^1) ⊕ r`, `m` bits each) and the
/// malicious-receiver consistency check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IkmpMsg3 {
    /// Per base OT: encryption of `(k_i^0, k_i^1)` (16 bytes each).
    pub seed_cts: Vec<(Vec<u8>, Vec<u8>)>,
    /// κ columns of `m` packed bits each.
    pub u_cols: Vec<Vec<u8>>,
    /// ALSZ15 consistency check: for every column pair `(α, β)` (`α < β`,
    /// lexicographic order) the four [`CHECK_HASH_BYTES`]-byte hashes
    /// `Hc(t_α^a ⊕ t_β^b)` for `(a, b)` in `(0,0), (0,1), (1,0), (1,1)` order,
    /// where `t_i^b = G(k_i^b)`.
    pub consistency: Vec<u8>,
}

/// IKNP round 4 (sender → receiver): the `m` masked message pairs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IkmpMsg4 {
    /// Masked message 0 per OT.
    pub y0: Vec<Vec<u8>>,
    /// Masked message 1 per OT.
    pub y1: Vec<Vec<u8>>,
}

/// IKNP OT-extension sender state (future OT sender; base-OT receiver).
pub struct IkmpSender {
    n_ots: usize,
    l_bytes: usize,
    s: [u8; SEED_BYTES],
    base_receivers: Vec<BaseOtReceiver>,
    /// Transposed `q` rows: `q_bits[j]` bit `i` is bit `j` of row `i`.
    q_bits: Vec<[u64; 2]>,
}

impl IkmpSender {
    /// Initialise the sender: pick `s ∈ {0,1}^κ`, receive round-1 message,
    /// and produce round 2.
    ///
    /// # Errors
    ///
    /// Returns [`OtError::InvalidMessage`] for malformed input.
    pub fn start(n_ots: usize, l_bytes: usize, msg1: &IkmpMsg1) -> Result<(Self, IkmpMsg2)> {
        if n_ots < MIN_IKNP_OTS {
            return Err(OtError::InvalidMessage(
                "IKNP requires at least MIN_IKNP_OTS extended OTs",
            ));
        }
        if msg1.a_pubs.len() != KAPPA {
            return Err(OtError::InvalidMessage(
                "expected KAPPA base-OT commitments",
            ));
        }
        let mut s = [0u8; SEED_BYTES];
        random_bytes(&mut s)?;
        let mut base_receivers = Vec::with_capacity(KAPPA);
        let mut b_pubs = Vec::with_capacity(KAPPA);
        for (i, a_pub) in msg1.a_pubs.iter().enumerate() {
            let choice = bit_get(&s, i);
            let (state, b_pub) = BaseOtReceiver::choose(choice, a_pub)?;
            base_receivers.push(state);
            b_pubs.push(b_pub.to_vec());
        }
        Ok((
            Self {
                n_ots,
                l_bytes,
                s,
                base_receivers,
                q_bits: Vec::new(),
            },
            IkmpMsg2 { b_pubs },
        ))
    }

    /// Process round 3 and build the sender's random OT inputs: returns the
    /// unmasked message pairs `(x_j^0, x_j^1)` that the caller must supply?
    /// Instead: this computes `q_rows`; masking happens in [`Self::mask`].
    ///
    /// # Errors
    ///
    /// Returns [`OtError::InvalidMessage`] on malformed round-3 data.
    pub fn handle_msg3(&mut self, msg3: &IkmpMsg3) -> Result<()> {
        if msg3.seed_cts.len() != KAPPA || msg3.u_cols.len() != KAPPA {
            return Err(OtError::InvalidMessage("expected KAPPA columns"));
        }
        let row_bytes = packed_bytes(self.n_ots);
        let mut q_rows = Vec::with_capacity(KAPPA);
        let mut t_cols = Vec::with_capacity(KAPPA);
        for i in 0..KAPPA {
            let (c0, c1) = &msg3.seed_cts[i];
            let seed = self.base_receivers[i].decrypt(c0, c1)?;
            if seed.len() != SEED_BYTES {
                return Err(OtError::InvalidMessage("bad seed length"));
            }
            let seed: [u8; SEED_BYTES] = seed
                .as_slice()
                .try_into()
                .map_err(|_| OtError::InvalidMessage("bad seed length"))?;
            let t = prg_expand(&seed, self.n_ots);
            let u = &msg3.u_cols[i];
            if u.len() != row_bytes {
                return Err(OtError::InvalidMessage("bad u column length"));
            }
            let q = if bit_get(&self.s, i) {
                t.iter().zip(u).map(|(a, b)| a ^ b).collect()
            } else {
                t.clone()
            };
            q_rows.push(q);
            t_cols.push(t);
        }
        self.verify_consistency(&t_cols, msg3)?;
        self.q_bits = transpose_bit_rows(&q_rows, self.n_ots);
        Ok(())
    }

    /// ALSZ15 consistency check: for every column pair `(α, β)` the receiver
    /// must have committed to the four hashes `Hc(t_α^a ⊕ t_β^b)`; the
    /// sender checks the two entries at its secret index pair
    /// `(s_α, s_β)` and `(1−s_α, 1−s_β)`, plus `u^α ≠ u^β`. An honest
    /// receiver passes because `G(k_i^{s_i}) ⊕ u^i = G(k_i^{1−s_i}) ⊕ r`;
    /// any inconsistent implicit choice vector `r^α ≠ r^β` fails the second
    /// equality, and a receiver that forges the check hashes must guess the
    /// sender's secret bits. The duplicate-`u` check is statistical: an
    /// honest receiver aborts with probability at most `C(κ,2)·2^{-m}`, which
    /// is why instances are required to carry at least [`MIN_IKNP_OTS`] OTs.
    fn verify_consistency(&self, t_cols: &[Vec<u8>], msg3: &IkmpMsg3) -> Result<()> {
        let n_pairs = KAPPA * (KAPPA - 1) / 2;
        if msg3.consistency.len() != n_pairs * 4 * CHECK_HASH_BYTES {
            return Err(OtError::InvalidMessage("bad IKNP consistency-check length"));
        }
        let mut offset = 0usize;
        for alpha in 0..KAPPA {
            for beta in (alpha + 1)..KAPPA {
                let entry = |idx: usize| -> &[u8] {
                    let start = offset + idx * CHECK_HASH_BYTES;
                    &msg3.consistency[start..start + CHECK_HASH_BYTES]
                };
                let s_a = usize::from(bit_get(&self.s, alpha));
                let s_b = usize::from(bit_get(&self.s, beta));
                let t_ab_hash =
                    check_hash_xor(alpha, beta, &t_cols[alpha], &t_cols[beta], None, None);
                if entry(s_a * 2 + s_b) != t_ab_hash {
                    return Err(OtError::InvalidMessage("IKNP consistency check failed"));
                }
                let t_u_hash = check_hash_xor(
                    alpha,
                    beta,
                    &t_cols[alpha],
                    &t_cols[beta],
                    Some(&msg3.u_cols[alpha]),
                    Some(&msg3.u_cols[beta]),
                );
                if entry((1 - s_a) * 2 + (1 - s_b)) != t_u_hash {
                    return Err(OtError::InvalidMessage("IKNP consistency check failed"));
                }
                if msg3.u_cols[alpha] == msg3.u_cols[beta] {
                    return Err(OtError::InvalidMessage("IKNP consistency check failed"));
                }
                offset += 4 * CHECK_HASH_BYTES;
            }
        }
        Ok(())
    }

    /// The sender's correlated-OT key `s` (128 bits).
    #[must_use]
    pub fn correlation(&self) -> [u8; SEED_BYTES] {
        self.s
    }

    /// Mask `m` arbitrary message pairs with the IKNP keys.
    ///
    /// # Errors
    ///
    /// Returns [`OtError::InvalidMessage`] on shape mismatch or if round 3
    /// has not been processed.
    pub fn mask(&self, pairs: &[(Vec<u8>, Vec<u8>)]) -> Result<IkmpMsg4> {
        if pairs.len() != self.n_ots || self.q_bits.len() != self.n_ots {
            return Err(OtError::InvalidMessage("IKNP state not initialised"));
        }
        let s_shift = self.s;
        let mut y0 = Vec::with_capacity(self.n_ots);
        let mut y1 = Vec::with_capacity(self.n_ots);
        let mut q_j_plus_s = [0u8; SEED_BYTES];
        for (j, (x0, x1)) in pairs.iter().enumerate() {
            if x0.len() != self.l_bytes || x1.len() != self.l_bytes {
                return Err(OtError::InvalidMessage("message length mismatch"));
            }
            let q_j = words_to_seed_bytes(self.q_bits[j]);
            for i in 0..SEED_BYTES {
                q_j_plus_s[i] = q_j[i] ^ s_shift[i];
            }
            let h0 = hash_h(j, &q_j, self.l_bytes);
            let h1 = hash_h(j, &q_j_plus_s, self.l_bytes);
            y0.push(xor_mask(x0, &h0));
            y1.push(xor_mask(x1, &h1));
        }
        Ok(IkmpMsg4 { y0, y1 })
    }
}

/// IKNP OT-extension receiver state (future OT receiver; base-OT sender).
pub struct IkmpReceiver {
    n_ots: usize,
    l_bytes: usize,
    base_senders: Vec<BaseOtSender>,
    choices: Vec<bool>,
    /// Transposed `t` rows: `t_bits[j]` bit `i` is bit `j` of row `i`.
    t_bits: Vec<[u64; 2]>,
}

impl IkmpReceiver {
    /// Initialise the receiver and produce round 1.
    ///
    /// # Errors
    ///
    /// Returns [`OtError::Randomness`] / [`OtError::InvalidMessage`.
    pub fn start(n_ots: usize, l_bytes: usize) -> Result<(Self, IkmpMsg1)> {
        // Random choice vector r ∈ {0,1}^m.
        let mut r = vec![0u8; packed_bytes(n_ots)];
        random_bytes(&mut r)?;
        let choices: Vec<bool> = (0..n_ots).map(|j| bit_get(&r, j)).collect();
        Self::start_with_choices(n_ots, l_bytes, choices)
    }

    /// Initialise the receiver with caller-supplied choice bits (they must be
    /// secret from the sender) and produce round 1.
    ///
    /// # Errors
    ///
    /// Returns [`OtError::Randomness`] / [`OtError::InvalidMessage`].
    pub fn start_with_choices(
        n_ots: usize,
        l_bytes: usize,
        choices: Vec<bool>,
    ) -> Result<(Self, IkmpMsg1)> {
        if n_ots < MIN_IKNP_OTS {
            return Err(OtError::InvalidMessage(
                "IKNP requires at least MIN_IKNP_OTS extended OTs",
            ));
        }
        if choices.len() != n_ots {
            return Err(OtError::InvalidMessage("choice vector length mismatch"));
        }
        let mut base_senders = Vec::with_capacity(KAPPA);
        let mut a_pubs = Vec::with_capacity(KAPPA);
        for _ in 0..KAPPA {
            let (state, a_pub) = BaseOtSender::init()?;
            base_senders.push(state);
            a_pubs.push(a_pub.to_vec());
        }
        Ok((
            Self {
                n_ots,
                l_bytes,
                base_senders,
                choices,
                t_bits: Vec::new(),
            },
            IkmpMsg1 { a_pubs },
        ))
    }

    /// Process round 2 and produce round 3 (seed ciphertexts + `u` columns).
    ///
    /// # Errors
    ///
    /// Returns [`OtError::InvalidMessage`] on malformed input.
    pub fn handle_msg2(&mut self, msg2: &IkmpMsg2) -> Result<IkmpMsg3> {
        if msg2.b_pubs.len() != KAPPA {
            return Err(OtError::InvalidMessage("expected KAPPA base-OT answers"));
        }
        let row_bytes = packed_bytes(self.n_ots);
        let mut r = vec![0u8; row_bytes];
        for (j, choice) in self.choices.iter().enumerate() {
            bit_set(&mut r, j, *choice);
        }
        let mut seed_cts = Vec::with_capacity(KAPPA);
        let mut u_cols = Vec::with_capacity(KAPPA);
        let mut t_rows = Vec::with_capacity(KAPPA);
        let mut t1_rows = Vec::with_capacity(KAPPA);
        for i in 0..KAPPA {
            let mut k0 = [0u8; SEED_BYTES];
            let mut k1 = [0u8; SEED_BYTES];
            random_bytes(&mut k0)?;
            random_bytes(&mut k1)?;
            let (c0, c1) = self.base_senders[i].encrypt(&msg2.b_pubs[i], &k0, &k1)?;
            seed_cts.push((c0, c1));
            let t = prg_expand(&k0, self.n_ots);
            let t_prime = prg_expand(&k1, self.n_ots);
            let u: Vec<u8> = t
                .iter()
                .zip(&t_prime)
                .zip(&r)
                .map(|((a, b), c)| a ^ b ^ c)
                .collect();
            u_cols.push(u);
            t_rows.push(t);
            t1_rows.push(t_prime);
            k0.zeroize();
            k1.zeroize();
        }
        // ALSZ15 consistency check: commit to all four hashes for every
        // column pair before the sender reveals its messages.
        let mut consistency = Vec::with_capacity(KAPPA * (KAPPA - 1) / 2 * 4 * CHECK_HASH_BYTES);
        for alpha in 0..KAPPA {
            for beta in (alpha + 1)..KAPPA {
                for (ta, tb) in [
                    (&t_rows[alpha], &t_rows[beta]),
                    (&t_rows[alpha], &t1_rows[beta]),
                    (&t1_rows[alpha], &t_rows[beta]),
                    (&t1_rows[alpha], &t1_rows[beta]),
                ] {
                    consistency.extend_from_slice(&check_hash_xor(alpha, beta, ta, tb, None, None));
                }
            }
        }
        for row in &mut t1_rows {
            row.zeroize();
        }
        self.t_bits = transpose_bit_rows(&t_rows, self.n_ots);
        Ok(IkmpMsg3 {
            seed_cts,
            u_cols,
            consistency,
        })
    }

    /// The receiver's choice bits `r_j` (fixed at [`Self::start`]).
    #[must_use]
    pub fn choices(&self) -> &[bool] {
        &self.choices
    }

    /// Decrypt the receiver's chosen message from round 4.
    ///
    /// # Errors
    ///
    /// Returns [`OtError::InvalidMessage`] on shape mismatch or if round 2
    /// has not been processed.
    pub fn decrypt(&self, msg4: &IkmpMsg4) -> Result<Vec<Vec<u8>>> {
        if msg4.y0.len() != self.n_ots || msg4.y1.len() != self.n_ots {
            return Err(OtError::InvalidMessage("IKNP payload count mismatch"));
        }
        if self.t_bits.len() != self.n_ots {
            return Err(OtError::InvalidMessage("IKNP state not initialised"));
        }
        let mut out = Vec::with_capacity(self.n_ots);
        for j in 0..self.n_ots {
            let t_j = words_to_seed_bytes(self.t_bits[j]);
            let h = hash_h(j, &t_j, self.l_bytes);
            let ct = if self.choices[j] {
                &msg4.y1[j]
            } else {
                &msg4.y0[j]
            };
            if ct.len() != self.l_bytes {
                return Err(OtError::InvalidMessage("IKNP payload length mismatch"));
            }
            out.push(xor_mask(ct, &h));
        }
        Ok(out)
    }
}

/// Sender output of extended arbitrary-message OT: the input pairs.
pub struct OtSenderOutput {
    /// The sender's message pairs `(x_j^0, x_j^1)`.
    pub pairs: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Receiver output of extended arbitrary-message OT.
pub struct OtReceiverOutput {
    /// The receiver's choice bits.
    pub choices: Vec<bool>,
    /// The received messages `x_j^{r_j}`.
    pub messages: Vec<Vec<u8>>,
}

/// Run `m` arbitrary 1-out-of-2 OTs (of `l_bytes`-byte messages) in-process
/// from the caller-provided sender pairs.
///
/// # Errors
///
/// Propagates [`OtError`] from the IKNP rounds.
pub fn extend_ot(
    l_bytes: usize,
    pairs: &[(Vec<u8>, Vec<u8>)],
) -> Result<(OtSenderOutput, OtReceiverOutput)> {
    let receiver = extend_ot_receiver(l_bytes, pairs, None)?;
    Ok((
        OtSenderOutput {
            pairs: pairs.to_vec(),
        },
        receiver,
    ))
}

/// Run arbitrary OTs where the receiver's choice bits are caller-supplied
/// (secret from the sender).
///
/// # Errors
///
/// Propagates [`OtError`] from the IKNP rounds.
pub fn extend_ot_with_choices(
    l_bytes: usize,
    pairs: &[(Vec<u8>, Vec<u8>)],
    choices: Vec<bool>,
) -> Result<(OtSenderOutput, OtReceiverOutput)> {
    if choices.len() != pairs.len() {
        return Err(OtError::InvalidMessage("choice vector length mismatch"));
    }
    let receiver = extend_ot_receiver(l_bytes, pairs, Some(choices))?;
    Ok((
        OtSenderOutput {
            pairs: pairs.to_vec(),
        },
        receiver,
    ))
}

/// Receiver-side only form of the extended-OT exchange (the sender inputs
/// are the caller's pair values and no sender output pair list is cloned):
/// used by the correlated-OT, authenticated-bit and authenticated-AND/triple
/// generators, which discard the sender's copy of its own messages.
fn extend_ot_receiver(
    l_bytes: usize,
    pairs: &[(Vec<u8>, Vec<u8>)],
    choices: Option<Vec<bool>>,
) -> Result<OtReceiverOutput> {
    let n_ots = pairs.len();
    if let Some(c) = &choices
        && c.len() != n_ots
    {
        return Err(OtError::InvalidMessage("choice vector length mismatch"));
    }
    let total = n_ots.max(MIN_IKNP_OTS);
    if total == n_ots {
        let (receiver, msg1) = match choices {
            Some(c) => IkmpReceiver::start_with_choices(n_ots, l_bytes, c)?,
            None => IkmpReceiver::start(n_ots, l_bytes)?,
        };
        return iknp_exchange(l_bytes, pairs, msg1, receiver);
    }
    // Requests shorter than MIN_IKNP_OTS are padded with random OTs so the
    // statistical u-column distinctness check keeps its honest-abort bound,
    // and the requested prefix is returned.
    let mut padded_pairs = Vec::with_capacity(total);
    padded_pairs.extend_from_slice(pairs);
    let mut padded_choices = choices;
    for _ in n_ots..total {
        let mut m0 = vec![0u8; l_bytes];
        let mut m1 = vec![0u8; l_bytes];
        random_bytes(&mut m0)?;
        random_bytes(&mut m1)?;
        padded_pairs.push((m0, m1));
        if let Some(c) = &mut padded_choices {
            let mut b = [0u8; 1];
            random_bytes(&mut b)?;
            c.push(b[0] & 1 == 1);
        }
    }
    let (receiver, msg1) = match padded_choices {
        Some(c) => IkmpReceiver::start_with_choices(total, l_bytes, c)?,
        None => IkmpReceiver::start(total, l_bytes)?,
    };
    let mut out = iknp_exchange(l_bytes, &padded_pairs, msg1, receiver)?;
    out.choices.truncate(n_ots);
    out.messages.truncate(n_ots);
    Ok(out)
}

fn iknp_exchange(
    l_bytes: usize,
    pairs: &[(Vec<u8>, Vec<u8>)],
    msg1: IkmpMsg1,
    mut receiver: IkmpReceiver,
) -> Result<OtReceiverOutput> {
    let n_ots = pairs.len();
    let (mut sender, msg2) = IkmpSender::start(n_ots, l_bytes, &msg1)?;
    let msg3 = receiver.handle_msg2(&msg2)?;
    sender.handle_msg3(&msg3)?;
    let msg4 = sender.mask(pairs)?;
    let messages = receiver.decrypt(&msg4)?;
    Ok(OtReceiverOutput {
        choices: receiver.choices().to_vec(),
        messages,
    })
}

/// Sender output of correlated OT: correlation `delta` and messages `a_j`.
pub struct CotSender {
    /// The sender's correlation `Δ` (128 bits).
    pub delta: [u8; SEED_BYTES],
    /// Sender's messages `a_j`.
    pub messages: Vec<[u8; SEED_BYTES]>,
}

/// Receiver output of correlated OT: choices `r_j` and `a_j ⊕ r_j·Δ`.
pub struct CotReceiver {
    /// Choice bits `r_j`.
    pub choices: Vec<bool>,
    /// Correlated messages `a_j ⊕ r_j·Δ`.
    pub messages: Vec<[u8; SEED_BYTES]>,
}

/// Run `m` correlated OTs of 128-bit strings in-process.
///
/// Sender obtains a random `Δ` and messages `a_j`; receiver obtains choice
/// bits `r_j` and `a_j ⊕ r_j·Δ`.
///
/// # Errors
///
/// Propagates [`OtError`] from the IKNP rounds.
pub fn cot_pair(m: usize) -> Result<(CotSender, CotReceiver)> {
    let mut delta = [0u8; SEED_BYTES];
    random_bytes(&mut delta)?;
    cot_pair_with_correlation(m, delta)
}

/// Run `m` correlated OTs of 128-bit strings with a caller-supplied sender
/// correlation `Δ`.
///
/// # Errors
///
/// Propagates [`OtError`] from the IKNP rounds.
pub fn cot_pair_with_correlation(
    m: usize,
    delta: [u8; SEED_BYTES],
) -> Result<(CotSender, CotReceiver)> {
    let mut pairs = Vec::with_capacity(m);
    let mut a_msgs = Vec::with_capacity(m);
    for _ in 0..m {
        let mut a = [0u8; SEED_BYTES];
        random_bytes(&mut a)?;
        a_msgs.push(a);
        let b: Vec<u8> = a.iter().zip(&delta).map(|(x, d)| x ^ d).collect();
        pairs.push((a.to_vec(), b));
    }
    let receiver = extend_ot_receiver(SEED_BYTES, &pairs, None)?;
    let messages = receiver
        .messages
        .iter()
        .map(|msg| {
            <[u8; SEED_BYTES]>::try_from(msg.as_slice())
                .map_err(|_| OtError::InvalidMessage("bad COT message length"))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((
        CotSender {
            delta,
            messages: a_msgs,
        },
        CotReceiver {
            choices: receiver.choices,
            messages,
        },
    ))
}

/// Sender output of random OT: random message pairs.
pub struct RotSender {
    /// Random message pairs `(x_j^0, x_j^1)`.
    pub pairs: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Receiver output of random OT.
pub struct RotReceiver {
    /// Choice bits `r_j`.
    pub choices: Vec<bool>,
    /// The received random messages `x_j^{r_j}`.
    pub messages: Vec<Vec<u8>>,
}

/// Run `m` random 1-out-of-2 OTs of `l_bytes`-byte messages in-process.
///
/// # Errors
///
/// Propagates [`OtError`] from the IKNP rounds.
pub fn rot_pair(m: usize, l_bytes: usize) -> Result<(RotSender, RotReceiver)> {
    let mut pairs = Vec::with_capacity(m);
    for _ in 0..m {
        let mut m0 = vec![0u8; l_bytes];
        let mut m1 = vec![0u8; l_bytes];
        random_bytes(&mut m0)?;
        random_bytes(&mut m1)?;
        pairs.push((m0, m1));
    }
    let (sender, receiver) = extend_ot(l_bytes, &pairs)?;
    Ok((
        RotSender {
            pairs: sender.pairs,
        },
        RotReceiver {
            choices: receiver.choices,
            messages: receiver.messages,
        },
    ))
}

/// One party's share of a 64-lane Boolean Beaver triple.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TripleShare {
    /// Share of `a`.
    pub a: u64,
    /// Share of `b`.
    pub b: u64,
    /// Share of `c = a & b`.
    pub c: u64,
}

/// Generate `count` 64-lane Boolean Beaver triples for two parties from OT.
///
/// Party 0 acts as OT sender with random shares `a0`, `b0`; party 1 acts as
/// OT receiver with random choice bits `a1`, `b1` (one per lane). Two
/// extended-OT instances produce `a1 ∧ b0` and `a0 ∧ b1` for party 1, so the
/// XOR shares satisfy `(a0 ⊕ a1) & (b0 ⊕ b1) = c0 ⊕ c1` on every lane.
///
/// # Errors
///
/// Propagates [`OtError`] from the IKNP rounds.
pub fn beaver_triples_two_party(count: usize) -> Result<(Vec<TripleShare>, Vec<TripleShare>)> {
    let m = count * 64;
    let mut a0 = Vec::with_capacity(count);
    let mut b0 = Vec::with_capacity(count);
    for _ in 0..count {
        let mut buf = [0u8; 8];
        random_bytes(&mut buf)?;
        a0.push(u64::from_le_bytes(buf));
        random_bytes(&mut buf)?;
        b0.push(u64::from_le_bytes(buf));
    }

    // First OT instance: party 0 pairs (0, b0_lane) -> party 1 gets a1 ∧ b0.
    let mut pairs_a = Vec::with_capacity(m);
    for &word in &b0 {
        for lane in 0..64 {
            let bit = (word >> lane) & 1;
            pairs_a.push((vec![0u8], vec![bit as u8]));
        }
    }
    let r_a = extend_ot_receiver(1, &pairs_a, None)?;

    // Second OT instance: party 0 pairs (0, a0_lane) -> party 1 gets b1 ∧ a0.
    let mut pairs_b = Vec::with_capacity(m);
    for &word in &a0 {
        for lane in 0..64 {
            let bit = (word >> lane) & 1;
            pairs_b.push((vec![0u8], vec![bit as u8]));
        }
    }
    let r_b = extend_ot_receiver(1, &pairs_b, None)?;

    // Party 1's a1 = r_a choices, b1 = r_b choices.
    let mut a1 = vec![0u64; count];
    let mut b1 = vec![0u64; count];
    for word_idx in 0..count {
        let mut wa = 0u64;
        let mut wb = 0u64;
        for lane in 0..64 {
            if r_a.choices[word_idx * 64 + lane] {
                wa |= 1u64 << lane;
            }
            if r_b.choices[word_idx * 64 + lane] {
                wb |= 1u64 << lane;
            }
        }
        a1[word_idx] = wa;
        b1[word_idx] = wb;
    }

    let mut p0 = Vec::with_capacity(count);
    let mut p1 = Vec::with_capacity(count);
    for word_idx in 0..count {
        let c0 = a0[word_idx] & b0[word_idx];
        let c1 = (a1[word_idx] & b1[word_idx])
            ^ bits_to_word(&r_a.messages[word_idx * 64..(word_idx + 1) * 64])
            ^ bits_to_word(&r_b.messages[word_idx * 64..(word_idx + 1) * 64]);
        p0.push(TripleShare {
            a: a0[word_idx],
            b: b0[word_idx],
            c: c0,
        });
        p1.push(TripleShare {
            a: a1[word_idx],
            b: b1[word_idx],
            c: c1,
        });
    }
    Ok((p0, p1))
}

fn bits_to_word(messages: &[Vec<u8>]) -> u64 {
    let mut word = 0u64;
    for (lane, msg) in messages.iter().enumerate() {
        if msg.first().copied().unwrap_or(0) & 1 == 1 {
            word |= 1u64 << lane;
        }
    }
    word
}

/// One party's share of a 1-bit daBit over `q`:
/// `bit_0 ⊕ bit_1 == (arith_0 + arith_1) mod q`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DaBitShare {
    /// Boolean share of the bit.
    pub bit: bool,
    /// Additive arithmetic share of the bit modulo `q`.
    pub arith: u32,
}

/// Generate `count` daBits for two parties from OT (modulo a prime `modulus`).
///
/// Party 0 samples its Boolean share `d0` and arithmetic share `a0`; an OT
/// with receiver choice `b` (party 1's Boolean share) transfers
/// `a1 = (d0 ⊕ b) − a0 mod q`, so `a0 + a1 = d0 ⊕ b` in `Z_q`.
///
/// # Errors
///
/// Propagates [`OtError`] from the IKNP rounds.
pub fn dabits_two_party(count: usize, modulus: u32) -> Result<(Vec<DaBitShare>, Vec<DaBitShare>)> {
    if modulus == 0 {
        return Err(OtError::InvalidMessage("zero daBit modulus"));
    }
    let mut d0 = Vec::with_capacity(count);
    let mut a0 = Vec::with_capacity(count);
    let mut pairs = Vec::with_capacity(count);
    for _ in 0..count {
        let mut d = [0u8; 1];
        random_bytes(&mut d)?;
        let d0_bit = d[0] & 1 == 1;
        let mut a_buf = [0u8; 4];
        random_bytes(&mut a_buf)?;
        let a = u32::from_le_bytes(a_buf) % modulus;
        // m0 = d0 − a0, m1 = (d0 ⊕ 1) − a0 (mod q).
        let m0 = sub_mod(u32::from(d0_bit), a, modulus);
        let m1 = sub_mod(1 - u32::from(d0_bit), a, modulus);
        d0.push(d0_bit);
        a0.push(a);
        pairs.push((m0.to_le_bytes().to_vec(), m1.to_le_bytes().to_vec()));
    }
    let receiver = extend_ot_receiver(4, &pairs, None)?;

    let mut p0 = Vec::with_capacity(count);
    let mut p1 = Vec::with_capacity(count);
    for i in 0..count {
        let b = receiver.choices[i];
        let a1 = u32::from_le_bytes(
            receiver.messages[i]
                .as_slice()
                .try_into()
                .map_err(|_| OtError::InvalidMessage("bad daBit OT payload"))?,
        );
        p0.push(DaBitShare {
            bit: d0[i],
            arith: a0[i],
        });
        p1.push(DaBitShare { bit: b, arith: a1 });
    }
    Ok((p0, p1))
}

/// One party's share of a 2-party random authenticated bit under the
/// [`super::spdz::SpdzContext`] `GF(2^64)` degree-1 Shamir MAC layout:
/// value share `bit` (XOR share) and MAC share `mac`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthBitShare {
    /// XOR share of the bit.
    pub bit: bool,
    /// Degree-1 MAC share at `x_p = p + 1`.
    pub mac: u64,
}

/// Output of two-party authenticated-bit generation from bidirectional COT.
pub struct AuthBitsOutput {
    /// The degree-1 shares of the global `GF(2^64)` MAC key `α`.
    pub alpha_shares: [u64; 2],
    /// Party 0's authenticated bit shares.
    pub party0: Vec<AuthBitShare>,
    /// Party 1's authenticated bit shares.
    pub party1: Vec<AuthBitShare>,
}

/// The two-party `GF(2^64)` MAC key pair for OT-generated authenticated
/// randomness: party 0 knows `delta0`, party 1 knows `delta1`, and the
/// global key is `alpha = delta0 ⊕ delta1`.
#[derive(Debug, Clone, Copy)]
pub struct AuthKey {
    /// Party 0's key share.
    pub delta0: u64,
    /// Party 1's key share.
    pub delta1: u64,
}

impl AuthKey {
    /// Sample a fresh random key pair from the OS RNG.
    ///
    /// # Errors
    ///
    /// Returns [`OtError::Randomness`] on RNG failure.
    pub fn random() -> Result<Self> {
        let mut buf = [0u8; 16];
        random_bytes(&mut buf)?;
        let delta0 = u64::from_le_bytes(buf[..8].try_into().expect("8B"));
        let delta1 = u64::from_le_bytes(buf[8..].try_into().expect("8B"));
        Ok(Self { delta0, delta1 })
    }

    /// The global MAC key `α = Δ0 ⊕ Δ1`.
    #[must_use]
    pub fn alpha(&self) -> u64 {
        self.delta0 ^ self.delta1
    }

    /// Degree-1 alpha shares matching the [`super::spdz::SpdzContext`] MAC
    /// layout: `α0 = (3/2)Δ0`, `α1 = 3Δ1`, so `(2/3)α0 ⊕ (1/3)α1 = α`.
    #[must_use]
    pub fn alpha_shares(&self) -> [u64; 2] {
        let three_halves = gf2_64_mul(3, gf2_64_inv(2));
        [
            gf2_64_mul(three_halves, self.delta0),
            gf2_64_mul(3, self.delta1),
        ]
    }
}

fn delta_bytes(delta: u64) -> [u8; SEED_BYTES] {
    let mut out = [0u8; SEED_BYTES];
    out[..8].copy_from_slice(&delta.to_le_bytes());
    out
}

/// Generate `count` two-party random authenticated bits from bidirectional
/// correlated OT (fresh random key).
///
/// # Errors
///
/// Propagates [`OtError`] from the COT rounds.
pub fn authenticated_bits_two_party(count: usize) -> Result<AuthBitsOutput> {
    let key = AuthKey::random()?;
    authenticated_bits_two_party_with_key(count, &key)
}

/// [`authenticated_bits_two_party`] under a caller-held [`AuthKey`], so the
/// bits can be combined in authenticated AND gates with the same key.
///
/// # Errors
///
/// Propagates [`OtError`] from the COT rounds.
pub fn authenticated_bits_two_party_with_key(
    count: usize,
    key: &AuthKey,
) -> Result<AuthBitsOutput> {
    let (cot1_sender, cot1_receiver) = cot_pair_with_correlation(count, delta_bytes(key.delta0))?;
    let (cot2_sender, cot2_receiver) = cot_pair_with_correlation(count, delta_bytes(key.delta1))?;
    let three_halves = gf2_64_mul(3, gf2_64_inv(2));

    let mut party0 = Vec::with_capacity(count);
    let mut party1 = Vec::with_capacity(count);
    for j in 0..count {
        let a = u64::from_le_bytes(
            cot1_sender.messages[j][..8]
                .try_into()
                .map_err(|_| OtError::InvalidMessage("bad COT message"))?,
        );
        let c = u64::from_le_bytes(
            cot1_receiver.messages[j][..8]
                .try_into()
                .map_err(|_| OtError::InvalidMessage("bad COT message"))?,
        );
        let b = u64::from_le_bytes(
            cot2_sender.messages[j][..8]
                .try_into()
                .map_err(|_| OtError::InvalidMessage("bad COT message"))?,
        );
        let d = u64::from_le_bytes(
            cot2_receiver.messages[j][..8]
                .try_into()
                .map_err(|_| OtError::InvalidMessage("bad COT message"))?,
        );
        let x0 = cot2_receiver.choices[j]; // s
        let x1 = cot1_receiver.choices[j]; // r
        let t0 = (if x0 { key.delta0 } else { 0 }) ^ a ^ d;
        let t1 = (if x1 { key.delta1 } else { 0 }) ^ c ^ b;
        party0.push(AuthBitShare {
            bit: x0,
            mac: gf2_64_mul(three_halves, t0),
        });
        party1.push(AuthBitShare {
            bit: x1,
            mac: gf2_64_mul(3, t1),
        });
    }
    Ok(AuthBitsOutput {
        alpha_shares: key.alpha_shares(),
        party0,
        party1,
    })
}

/// One party's share of a two-party authenticated daBit: a random bit that is
/// authenticated in both MAC domains (Boolean `GF(2^64)` degree-1 Shamir
/// layout and `Z_q` degree-1 Shamir layout).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthDaBitShare {
    /// Boolean-domain share (`bit` XOR share and `GF(2^64)` MAC share).
    pub boolean: AuthBitShare,
    /// Arithmetic-domain share over `Z_q` (`val` share and `Z_q` MAC share).
    pub arith: ZqAuth,
}

/// Key material for two-party authenticated daBit generation: one
/// [`AuthKey`] pair for the Boolean domain and the two `Z_q` key shares for
/// the arithmetic domain.
pub struct AuthDaBitKey {
    /// Boolean-domain `GF(2^64)` MAC key pair.
    pub boolean: AuthKey,
    /// Party 0's `Z_q` MAC key share `Δ0`.
    pub zq_delta0: u32,
    /// Party 1's `Z_q` MAC key share `Δ1`.
    pub zq_delta1: u32,
}

fn random_mod(modulus: u32) -> Result<u32> {
    let mut buf = [0u8; 4];
    random_bytes(&mut buf)?;
    Ok(u32::from_le_bytes(buf) % modulus)
}

impl AuthDaBitKey {
    /// Sample a fresh key: random Boolean [`AuthKey`] plus random `Z_q` key
    /// shares modulo the odd `modulus`.
    ///
    /// # Errors
    ///
    /// Returns [`OtError::InvalidMessage`] for a zero/even modulus, or
    /// [`OtError::Randomness`] on RNG failure.
    pub fn random(modulus: u32) -> Result<Self> {
        if modulus < 3 || modulus.is_multiple_of(2) {
            return Err(OtError::InvalidMessage("daBit modulus must be odd >= 3"));
        }
        Ok(Self {
            boolean: AuthKey::random()?,
            zq_delta0: random_mod(modulus)?,
            zq_delta1: random_mod(modulus)?,
        })
    }

    /// Degree-1 `Z_q` alpha shares matching the
    /// [`super::zq_spdz::ZqContext`] invariant `α_q = 2α0 − α1`:
    /// `α0 = Δ0/2`, `α1 = −Δ1`, so `2α0 − α1 = Δ0 + Δ1 = α_q`.
    ///
    /// # Errors
    ///
    /// Returns [`OtError::InvalidMessage`] for a zero/even modulus.
    pub fn zq_alpha_shares(&self, modulus: u32) -> Result<[u32; 2]> {
        if modulus < 3 || modulus.is_multiple_of(2) {
            return Err(OtError::InvalidMessage("daBit modulus must be odd >= 3"));
        }
        let inv2 = modulus.div_ceil(2); // 2^{-1} mod odd modulus
        Ok([
            zq_mul(inv2, self.zq_delta0, modulus),
            sub_mod(0, self.zq_delta1, modulus),
        ])
    }
}

/// Generate `count` two-party authenticated daBits from OT, modulo the odd
/// `modulus` `q`.
///
/// The bit is the Boolean-authenticated bit from \(see [`authenticated_bits_two_party_with_key`]);
/// its arithmetic shares are `a0 = x0` (party 0's Boolean share) and
/// `a1 = x1·(1 − 2x0)` delivered to party 1 by OT, so
/// `a0 + a1 = x0 ⊕ x1 (mod q)`. The `Z_q` MAC shares hold
/// `2m0 − m1 = α_q · d (mod q)` with `α_q = Δ0 + Δ1`, using two
/// additive-correlation OTs for the cross domain terms. Callers can feed the
/// alpha shares into [`super::zq_spdz::ZqContext`] /
/// [`super::spdz::SpdzContext`].
///
/// # Errors
///
/// Returns [`OtError`] from the COT/IKNP rounds or for an invalid modulus.
pub fn authenticated_dabits_two_party(
    count: usize,
    modulus: u32,
) -> Result<(AuthDaBitKey, Vec<AuthDaBitShare>, Vec<AuthDaBitShare>)> {
    let key = AuthDaBitKey::random(modulus)?;
    let (party0, party1) = authenticated_dabits_two_party_with_key(count, modulus, &key)?;
    Ok((key, party0, party1))
}

/// [`authenticated_dabits_two_party`] under a caller-held [`AuthDaBitKey`],
/// so the daBits share the Boolean and `Z_q` MAC keys of the caller's
/// authenticated triples and alpha shares.
///
/// # Errors
///
/// Returns [`OtError`] from the COT/IKNP rounds or for an invalid modulus.
pub fn authenticated_dabits_two_party_with_key(
    count: usize,
    modulus: u32,
    key: &AuthDaBitKey,
) -> Result<(Vec<AuthDaBitShare>, Vec<AuthDaBitShare>)> {
    if modulus < 3 || modulus.is_multiple_of(2) {
        return Err(OtError::InvalidMessage("daBit modulus must be odd >= 3"));
    }
    let bits = authenticated_bits_two_party_with_key(count, &key.boolean)?;
    let inv2 = modulus.div_ceil(2);

    // OT 1 (P0 sender, P1 choice x1): delivers a1 = x1 * (1 - 2*x0) mod q.
    let mut arith_pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(count);
    let mut choices_x1: Vec<bool> = Vec::with_capacity(count);
    for j in 0..count {
        let x0 = bits.party0[j].bit;
        let x1 = bits.party1[j].bit;
        let m1 = if x0 { modulus - 1 } else { 1 };
        arith_pairs.push((0u32.to_le_bytes().to_vec(), m1.to_le_bytes().to_vec()));
        choices_x1.push(x1);
    }
    let r_arith = extend_ot_receiver(4, &arith_pairs, Some(choices_x1.clone()))?;

    // OT 2 (P1 sender, P0 choice x0): delivers Δ1 * x0 to P0.
    let d1_pair = (
        0u32.to_le_bytes().to_vec(),
        key.zq_delta1.to_le_bytes().to_vec(),
    );
    let ot2_pairs = vec![d1_pair; count];
    let choices_x0: Vec<bool> = (0..count).map(|j| bits.party0[j].bit).collect();
    let r_m0_cross = extend_ot_receiver(4, &ot2_pairs, Some(choices_x0))?;

    // OT 3 (P0 sender, P1 choice x1): delivers Δ0 * a1 to P1.
    let mut ot3_pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(count);
    let mut choices_x1_3: Vec<bool> = Vec::with_capacity(count);
    for j in 0..count {
        let x0 = bits.party0[j].bit;
        let x1 = bits.party1[j].bit;
        let val = if x0 {
            sub_mod(0, key.zq_delta0, modulus)
        } else {
            key.zq_delta0
        };
        ot3_pairs.push((0u32.to_le_bytes().to_vec(), val.to_le_bytes().to_vec()));
        choices_x1_3.push(x1);
    }
    let r_m1_cross = extend_ot_receiver(4, &ot3_pairs, Some(choices_x1_3))?;

    let mut party0 = Vec::with_capacity(count);
    let mut party1 = Vec::with_capacity(count);
    for j in 0..count {
        let x0 = bits.party0[j].bit;
        let a1 = u32::from_le_bytes(
            r_arith.messages[j]
                .as_slice()
                .try_into()
                .map_err(|_| OtError::InvalidMessage("bad daBit OT payload"))?,
        );
        let cross0 = u32::from_le_bytes(
            r_m0_cross.messages[j]
                .as_slice()
                .try_into()
                .map_err(|_| OtError::InvalidMessage("bad daBit OT payload"))?,
        );
        let cross1 = u32::from_le_bytes(
            r_m1_cross.messages[j]
                .as_slice()
                .try_into()
                .map_err(|_| OtError::InvalidMessage("bad daBit OT payload"))?,
        );
        let a0 = u32::from(x0);
        let direct0 = if x0 { key.zq_delta0 } else { 0 };
        let m0 = zq_mul(inv2, zq_add(direct0, cross0, modulus), modulus);
        let m1_inside = zq_add(zq_mul(key.zq_delta1, a1, modulus), cross1, modulus);
        let m1 = sub_mod(0, m1_inside, modulus);
        party0.push(AuthDaBitShare {
            boolean: bits.party0[j],
            arith: ZqAuth { val: a0, mac: m0 },
        });
        party1.push(AuthDaBitShare {
            boolean: bits.party1[j],
            arith: ZqAuth { val: a1, mac: m1 },
        });
    }
    Ok((party0, party1))
}

fn u64_from_msg(msg: &[u8]) -> Result<u64> {
    Ok(u64::from_le_bytes(msg.try_into().map_err(|_| {
        OtError::InvalidMessage("bad 64-bit OT payload")
    })?))
}

/// Compute `count` authenticated AND gates `c = a ∧ b` for two parties from
/// OT, under the same [`AuthKey`] as the input bits.
///
/// The value shares follow the GMW cross-term construction (two 1-bit OTs);
/// the MAC shares accumulate the eight `3Δ·a_i·b_j` terms of `3αc` through
/// six field-element OTs, yielding `2m0 ⊕ m1 = 3·α·c` with the same `α` as
/// the inputs.
///
/// # Errors
///
/// Propagates [`OtError`] from the IKNP rounds or on shape mismatch.
pub fn authenticated_and_two_party(
    key: &AuthKey,
    a0: &[AuthBitShare],
    a1: &[AuthBitShare],
    b0: &[AuthBitShare],
    b1: &[AuthBitShare],
) -> Result<(Vec<AuthBitShare>, Vec<AuthBitShare>)> {
    let count = a0.len();
    if a1.len() != count || b0.len() != count || b1.len() != count {
        return Err(OtError::InvalidMessage("AND batch length mismatch"));
    }
    let three_d0 = gf2_64_mul(3, key.delta0);
    let three_d1 = gf2_64_mul(3, key.delta1);
    let zero = [0u8; 8];
    let mut val_pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(2 * count);
    let mut val_choices: Vec<bool> = Vec::with_capacity(2 * count);
    let mut mac0_pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(3 * count);
    let mut mac0_choices: Vec<bool> = Vec::with_capacity(3 * count);
    let mut mac1_pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(3 * count);
    let mut mac1_choices: Vec<bool> = Vec::with_capacity(3 * count);
    for g in 0..count {
        let (a0b, b0b, a1b, b1b) = (a0[g].bit, b0[g].bit, a1[g].bit, b1[g].bit);
        // Value OTs (P0 sender, P1 receiver, choices a1 then b1).
        val_pairs.push((vec![0u8], vec![u8::from(b0b)]));
        val_pairs.push((vec![0u8], vec![u8::from(a0b)]));
        val_choices.push(a1b);
        val_choices.push(b1b);
        // MAC OTs sent by P0 (Δ0 terms) with P1's choices.
        mac0_pairs.push((zero.to_vec(), three_d0.to_le_bytes().to_vec())); // choice a1∧b1
        mac0_choices.push(a1b & b1b);
        mac0_pairs.push((
            zero.to_vec(),
            if a0b { three_d0 } else { 0 }.to_le_bytes().to_vec(),
        )); // choice b1 -> 3Δ0 a0 b1
        mac0_choices.push(b1b);
        mac0_pairs.push((
            zero.to_vec(),
            if b0b { three_d0 } else { 0 }.to_le_bytes().to_vec(),
        )); // choice a1 -> 3Δ0 a1 b0
        mac0_choices.push(a1b);
        // MAC OTs sent by P1 (Δ1 terms) with P0's choices.
        mac1_pairs.push((zero.to_vec(), three_d1.to_le_bytes().to_vec())); // choice a0∧b0
        mac1_choices.push(a0b & b0b);
        mac1_pairs.push((
            zero.to_vec(),
            if b1b { three_d1 } else { 0 }.to_le_bytes().to_vec(),
        )); // choice a0 -> 3Δ1 a0 b1
        mac1_choices.push(a0b);
        mac1_pairs.push((
            zero.to_vec(),
            if a1b { three_d1 } else { 0 }.to_le_bytes().to_vec(),
        )); // choice b0 -> 3Δ1 a1 b0
        mac1_choices.push(b0b);
    }
    let r_val = extend_ot_receiver(1, &val_pairs, Some(val_choices))?;
    let r_m0 = extend_ot_receiver(8, &mac0_pairs, Some(mac0_choices))?;
    let r_m1 = extend_ot_receiver(8, &mac1_pairs, Some(mac1_choices))?;

    let inv2 = gf2_64_inv(2);
    let mut c0 = Vec::with_capacity(count);
    let mut c1 = Vec::with_capacity(count);
    for g in 0..count {
        let a0b = a0[g].bit;
        let b0b = b0[g].bit;
        let a1b = a1[g].bit;
        let b1b = b1[g].bit;
        let bit = |msg: &Vec<u8>| msg.first().copied().unwrap_or(0) & 1 == 1;
        let c0_bit = a0b & b0b;
        let c1_bit = (a1b & b1b)
            ^ bit(&r_val.messages[2 * g])     // a1 ∧ b0
            ^ bit(&r_val.messages[2 * g + 1]); // a0 ∧ b1
        // P0 terms: 3Δ0 a0b0, and P0's received 3Δ1 terms.
        let t_direct = if c0_bit { three_d0 } else { 0 };
        let t6 = u64_from_msg(&r_m1.messages[3 * g])?;
        let t7 = u64_from_msg(&r_m1.messages[3 * g + 1])?;
        let t8 = u64_from_msg(&r_m1.messages[3 * g + 2])?;
        let m0 = gf2_64_mul(inv2, t_direct ^ t6 ^ t7 ^ t8);
        // P1 terms: 3Δ1 a1b1, and P1's received 3Δ0 terms.
        let t_direct1 = if a1b & b1b { three_d1 } else { 0 };
        let t3 = u64_from_msg(&r_m0.messages[3 * g])?;
        let t4 = u64_from_msg(&r_m0.messages[3 * g + 1])?;
        let t5 = u64_from_msg(&r_m0.messages[3 * g + 2])?;
        let m1 = t_direct1 ^ t3 ^ t4 ^ t5;
        c0.push(AuthBitShare {
            bit: c0_bit,
            mac: m0,
        });
        c1.push(AuthBitShare {
            bit: c1_bit,
            mac: m1,
        });
    }
    let _ = (r_m0.choices.len(), r_val.choices.len(), r_m1.choices.len());
    Ok((c0, c1))
}

/// One party's share of a two-party authenticated Boolean Beaver triple.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthTripleShare {
    /// Authenticated share of `a`.
    pub a: AuthBitShare,
    /// Authenticated share of `b`.
    pub b: AuthBitShare,
    /// Authenticated share of `c = a ∧ b`.
    pub c: AuthBitShare,
}

/// Generate `count` two-party authenticated Boolean triples (values + MACs
/// under one fresh [`AuthKey`]) from OT.
///
/// # Errors
///
/// Propagates [`OtError`] from the COT/IKNP rounds.
pub fn authenticated_triples_two_party(
    count: usize,
) -> Result<(Vec<AuthTripleShare>, Vec<AuthTripleShare>, AuthKey)> {
    let key = AuthKey::random()?;
    let (p0, p1) = authenticated_triples_two_party_with_key(count, &key)?;
    Ok((p0, p1, key))
}

/// [`authenticated_triples_two_party`] under a caller-held [`AuthKey`], so
/// the triples can be combined with other authenticated bits, daBits and
/// triples under the same MAC key.
///
/// # Errors
///
/// Propagates [`OtError`] from the COT/IKNP rounds.
pub fn authenticated_triples_two_party_with_key(
    count: usize,
    key: &AuthKey,
) -> Result<(Vec<AuthTripleShare>, Vec<AuthTripleShare>)> {
    let bits = authenticated_bits_two_party_with_key(2 * count, key)?;
    let (a0, b0) = bits.party0.split_at(count);
    let (a1, b1) = bits.party1.split_at(count);
    let (c0, c1) = authenticated_and_two_party(key, a0, a1, b0, b1)?;
    let mut p0 = Vec::with_capacity(count);
    let mut p1 = Vec::with_capacity(count);
    for i in 0..count {
        p0.push(AuthTripleShare {
            a: a0[i],
            b: b0[i],
            c: c0[i],
        });
        p1.push(AuthTripleShare {
            a: a1[i],
            b: b1[i],
            c: c1[i],
        });
    }
    Ok((p0, p1))
}

/// Pack `triple_words` 64-lane authenticated Boolean triples into the
/// [`super::spdz::SpdzContext`] per-party [`AuthLaneBeaverShare`] layout.
fn pack_lane_triples(
    triple_words: usize,
    t0: &[AuthTripleShare],
    t1: &[AuthTripleShare],
) -> [Vec<AuthLaneBeaverShare>; 2] {
    let pack_lane = |bits: &[AuthBitShare]| -> AuthLane {
        let mut val = 0u64;
        let mut macs = [0u64; 64];
        for (lane, share) in bits.iter().enumerate() {
            if share.bit {
                val |= 1u64 << lane;
            }
            macs[lane] = share.mac;
        }
        AuthLane { val, macs }
    };
    let pack_party = |triples: &[AuthTripleShare]| -> Vec<AuthLaneBeaverShare> {
        (0..triple_words)
            .map(|w| {
                let slice = &triples[w * 64..(w + 1) * 64];
                let a: Vec<AuthBitShare> = slice.iter().map(|t| t.a).collect();
                let b: Vec<AuthBitShare> = slice.iter().map(|t| t.b).collect();
                let c: Vec<AuthBitShare> = slice.iter().map(|t| t.c).collect();
                AuthLaneBeaverShare {
                    a: pack_lane(&a),
                    b: pack_lane(&b),
                    c: pack_lane(&c),
                }
            })
            .collect()
    };
    [pack_party(t0), pack_party(t1)]
}

/// Pack `triple_words` 64-lane authenticated Boolean triples into the
/// [`super::spdz::SpdzContext`] per-party [`AuthLaneBeaverShare`] layout,
/// together with the matching degree-1 alpha shares.
///
/// # Errors
///
/// Propagates [`OtError`] from the triple generation.
pub fn lane_triples_two_party(
    triple_words: usize,
) -> Result<([Vec<AuthLaneBeaverShare>; 2], [u64; 2])> {
    let lanes = triple_words * 64;
    let (t0, t1, key) = authenticated_triples_two_party(lanes)?;
    Ok((
        pack_lane_triples(triple_words, &t0, &t1),
        key.alpha_shares(),
    ))
}

/// [`lane_triples_two_party`] under a caller-held [`AuthKey`].
///
/// # Errors
///
/// Propagates [`OtError`] from the triple generation.
pub fn lane_triples_two_party_with_key(
    triple_words: usize,
    key: &AuthKey,
) -> Result<[Vec<AuthLaneBeaverShare>; 2]> {
    let lanes = triple_words * 64;
    let (t0, t1) = authenticated_triples_two_party_with_key(lanes, key)?;
    Ok(pack_lane_triples(triple_words, &t0, &t1))
}

/// Parallel form of [`lane_triples_two_party_with_key`] (#766): the request
/// is split into independent chunks of at most `chunk_words` 64-lane
/// triples, each an independent IKNP exchange under the same key shares,
/// generated concurrently by up to `threads` workers and concatenated in
/// order. Concurrent transient OT buffers stay bounded to
/// `threads × chunk_words` triples.
///
/// # Errors
///
/// Propagates [`OtError`] from the OT rounds.
pub fn lane_triples_two_party_parallel_with_key(
    triple_words: usize,
    chunk_words: usize,
    threads: usize,
    key: &AuthKey,
) -> Result<[Vec<AuthLaneBeaverShare>; 2]> {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    if triple_words == 0 {
        return Ok([Vec::new(), Vec::new()]);
    }
    let chunk_words = chunk_words.max(1);
    let n_chunks = triple_words.div_ceil(chunk_words);
    let threads = threads.max(1).min(n_chunks);
    let key = *key;
    let next = AtomicUsize::new(0);
    let results: ParallelTripleResults = Mutex::new((0..n_chunks).map(|_| None).collect());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    if idx >= n_chunks {
                        break;
                    }
                    let start = idx * chunk_words;
                    let len = chunk_words.min(triple_words - start);
                    let res = lane_triples_two_party_with_key(len, &key);
                    let mut guard = results.lock().expect("OT result lock poisoned");
                    if let Some(slot) = guard.get_mut(idx) {
                        *slot = Some(res);
                    }
                }
            });
        }
    });
    let mut out: [Vec<AuthLaneBeaverShare>; 2] = [
        Vec::with_capacity(triple_words),
        Vec::with_capacity(triple_words),
    ];
    for slot in results.into_inner().expect("OT result lock poisoned") {
        let batch = slot.ok_or(OtError::InvalidMessage("OT worker produced no result"))??;
        for (party, extra) in out.iter_mut().zip(batch) {
            party.extend(extra);
        }
    }
    Ok(out)
}

/// Complete two-party OT-preprocessing bundle under one shared pair of MAC
/// keys: authenticated 64-lane Boolean Beaver triples, authenticated daBits
/// in both MAC domains, and the degree-1 alpha shares for
/// [`super::spdz::SpdzContext`] and [`super::zq_spdz::ZqContext`].
///
/// Productionised replacement for the OS-RNG trusted preprocessor: every
/// piece is generated from base OT + IKNP extension + COT under one Boolean
/// [`AuthKey`] (`alpha = Δ0 ⊕ Δ1`) and one `Z_q` key pair (`α_q = Δ0 + Δ1`),
/// so all material is mutually consistent.
pub struct TwoPartyPreprocessing {
    /// Boolean `GF(2^64)` MAC key pair.
    pub boolean_key: AuthKey,
    /// Party 0's `Z_q` MAC key share.
    pub zq_delta0: u32,
    /// Party 1's `Z_q` MAC key share.
    pub zq_delta1: u32,
    /// Per-party 64-lane authenticated Beaver triples.
    pub party_triples: [Vec<AuthLaneBeaverShare>; 2],
    /// Per-party authenticated daBits (Boolean bit + `Z_q` value per entry).
    pub party_dabits: [Vec<AuthDaBitShare>; 2],
}

impl Drop for TwoPartyPreprocessing {
    fn drop(&mut self) {
        self.boolean_key = AuthKey {
            delta0: 0,
            delta1: 0,
        };
        self.zq_delta0 = 0;
        self.zq_delta1 = 0;
        for party in &mut self.party_triples {
            for t in party.iter_mut() {
                t.zeroize();
            }
        }
    }
}

impl TwoPartyPreprocessing {
    /// Degree-1 Boolean alpha shares for
    /// [`super::spdz::SpdzContext::from_preprocessed_two_party`].
    #[must_use]
    pub fn spdz_alpha_shares(&self) -> [u64; 2] {
        self.boolean_key.alpha_shares()
    }

    /// Degree-1 `Z_q` alpha shares for
    /// [`super::zq_spdz::ZqContext::from_preprocessed_two_party`].
    ///
    /// # Errors
    ///
    /// Returns [`OtError::InvalidMessage`] for a zero/even modulus.
    pub fn zq_alpha_shares(&self, modulus: u32) -> Result<[u32; 2]> {
        if modulus < 3 || modulus.is_multiple_of(2) {
            return Err(OtError::InvalidMessage("daBit modulus must be odd >= 3"));
        }
        let inv2 = modulus.div_ceil(2);
        Ok([
            zq_mul(inv2, self.zq_delta0, modulus),
            sub_mod(0, self.zq_delta1, modulus),
        ])
    }

    /// Build the two-party [`super::spdz::SpdzContext`] from this bundle's
    /// triples and Boolean alpha shares.
    ///
    /// # Errors
    ///
    /// Propagates [`super::BooleanMpcError`] from
    /// [`super::spdz::SpdzContext::from_preprocessed_two_party`].
    pub fn spdz_context(
        &self,
    ) -> std::result::Result<super::spdz::SpdzContext, super::BooleanMpcError> {
        super::spdz::SpdzContext::from_preprocessed_two_party(
            self.spdz_alpha_shares(),
            self.party_triples.clone(),
        )
    }

    /// Build the two-party [`super::zq_spdz::ZqContext`] from this bundle's
    /// `Z_q` alpha shares.
    ///
    /// # Errors
    ///
    /// Returns [`super::BooleanMpcError::Ot`] for an invalid modulus or
    /// propagates [`super::zq_spdz::ZqContext::from_preprocessed_two_party`].
    pub fn zq_context(
        &self,
        modulus: u32,
    ) -> std::result::Result<super::zq_spdz::ZqContext, super::BooleanMpcError> {
        let shares = self
            .zq_alpha_shares(modulus)
            .map_err(|e| super::BooleanMpcError::Ot(e.to_string()))?;
        super::zq_spdz::ZqContext::from_preprocessed_two_party(shares, modulus)
    }
}

/// Generate a complete [`TwoPartyPreprocessing`] bundle from OT:
/// `triple_words` 64-lane authenticated Boolean triples and `dabit_count`
/// authenticated daBits modulo the odd `modulus`, under one shared Boolean
/// [`AuthKey`] and `Z_q` key pair.
///
/// # Errors
///
/// Returns [`OtError`] from the OT rounds or for an invalid modulus.
pub fn preprocess_two_party(
    triple_words: usize,
    dabit_count: usize,
    modulus: u32,
) -> Result<TwoPartyPreprocessing> {
    if modulus < 3 || modulus.is_multiple_of(2) {
        return Err(OtError::InvalidMessage("daBit modulus must be odd >= 3"));
    }
    let boolean_key = AuthKey::random()?;
    let zq_delta0 = random_mod(modulus)?;
    let zq_delta1 = random_mod(modulus)?;
    let party_triples = lane_triples_two_party_with_key(triple_words, &boolean_key)?;
    let dabit_key = AuthDaBitKey {
        boolean: boolean_key,
        zq_delta0,
        zq_delta1,
    };
    let (p0, p1) = authenticated_dabits_two_party_with_key(dabit_count, modulus, &dabit_key)?;
    Ok(TwoPartyPreprocessing {
        boolean_key,
        zq_delta0,
        zq_delta1,
        party_triples,
        party_dabits: [p0, p1],
    })
}

/// Per-party 64-lane authenticated triple rows (`[party][word]`).
type TripleRows = [Vec<AuthLaneBeaverShare>; 2];

/// Worker result slots of [`TwoPartyOtPreprocessor::triples_parallel`].
type ParallelTripleResults = std::sync::Mutex<Vec<Option<Result<TripleRows>>>>;

/// Streaming two-party OT preprocessing source (#739).
///
/// Like [`preprocess_two_party`] it fixes the two parties' Boolean
/// `GF(2^64)` MAC key shares (`α = Δ0 ⊕ Δ1`) and `Z_q` key shares
/// (`α_q = Δ0 + Δ1`) and derives all randomness from the OT stack rather
/// than a trusted dealer: every triple, daBit and authenticated input is
/// generated by base OT + IKNP extension + COT under those two key shares.
/// Unlike [`preprocess_two_party`] it does not materialise a fixed-size
/// bundle: callers draw triples, daBits and owned-input rows **in bounded
/// batches on demand**, so streaming SPDZ circuits (a networked ML-DSA
/// attempt, or a `SpdzContext` that refills per Keccak permutation) can
/// replenish preprocessing lazily without holding the whole circuit's
/// material in memory or handing it out from a dealer.
///
/// All material produced by one source shares the same two MAC keys, so
/// triples, daBits and owned-input rows can be combined freely. The
/// n > 2 path lives in [`super::ot_n`] (`preprocess_n_party`), which builds
/// the n-party bundle from the same pairwise OT stack: the streaming source
/// here is two-party only.
pub struct TwoPartyOtPreprocessor {
    key: AuthDaBitKey,
    modulus: u32,
}

impl TwoPartyOtPreprocessor {
    /// Create a source with fresh two-party key shares modulo the odd
    /// `modulus` (needed for the `Z_q` MAC domain of daBits and owned
    /// inputs).
    ///
    /// # Errors
    ///
    /// Returns [`OtError::InvalidMessage`] for a zero/even modulus, or
    /// [`OtError::Randomness`] on RNG failure.
    pub fn new(modulus: u32) -> Result<Self> {
        let key = AuthDaBitKey::random(modulus)?;
        Ok(Self { key, modulus })
    }

    /// The `Z_q` modulus this source generates daBits and owned-input
    /// shares modulo.
    #[must_use]
    pub const fn modulus(&self) -> u32 {
        self.modulus
    }

    /// Degree-1 Boolean alpha shares (`α_p` at `x_p = p + 1`) for the
    /// `SpdzContext` layout (`2 α0 ⊕ α1 = 3 α`).
    #[must_use]
    pub fn boolean_alpha_shares(&self) -> [u64; 2] {
        self.key.boolean.alpha_shares()
    }

    /// Degree-1 `Z_q` alpha shares (`2 α0 − α1 = α_q`).
    ///
    /// # Errors
    ///
    /// Returns [`OtError::InvalidMessage`] for a zero/even modulus.
    pub fn zq_alpha_shares(&self) -> Result<[u32; 2]> {
        self.key.zq_alpha_shares(self.modulus)
    }

    /// Generate `triple_words` 64-lane authenticated Boolean Beaver triples
    /// per party from OT under this source's Boolean key.
    ///
    /// # Errors
    ///
    /// Propagates [`OtError`] from the OT rounds.
    pub fn triples(&self, triple_words: usize) -> Result<[Vec<AuthLaneBeaverShare>; 2]> {
        lane_triples_two_party_with_key(triple_words, &self.key.boolean)
    }

    /// Parallel form of [`Self::triples`]: the request is split into
    /// independent chunks of at most `chunk_words` 64-lane triples, each an
    /// independent IKNP exchange under the same key shares, generated
    /// concurrently by up to `threads` workers and concatenated in order.
    /// Concurrent transient OT buffers stay bounded to
    /// `threads × chunk_words` triples.
    ///
    /// # Errors
    ///
    /// Propagates [`OtError`] from the OT rounds.
    pub fn triples_parallel(
        &self,
        triple_words: usize,
        chunk_words: usize,
        threads: usize,
    ) -> Result<[Vec<AuthLaneBeaverShare>; 2]> {
        lane_triples_two_party_parallel_with_key(
            triple_words,
            chunk_words,
            threads,
            &self.key.boolean,
        )
    }

    /// Generate `count` authenticated daBits (Boolean and `Z_q` domains)
    /// per party from OT under this source's key pair.
    ///
    /// # Errors
    ///
    /// Propagates [`OtError`] from the OT rounds or for an invalid modulus.
    pub fn dabits(&self, count: usize) -> Result<[Vec<AuthDaBitShare>; 2]> {
        let (p0, p1) = authenticated_dabits_two_party_with_key(count, self.modulus, &self.key)?;
        Ok([p0, p1])
    }

    /// OT-based authenticated input sharing of the 64-lane words owned by
    /// `owner` under this source's Boolean key (no dealer and no global
    /// `alpha`: the owner opens the one-time-padded difference `w ⊕ r`
    /// against fresh COT authenticated bits `[r]`).
    ///
    /// # Errors
    ///
    /// Returns [`OtError::InvalidMessage`] for an `owner` outside the two
    /// parties, or propagates [`OtError`] from the OT rounds.
    pub fn authenticate_owned_lanes(
        &self,
        owner: usize,
        words: &[u64],
    ) -> Result<[Vec<AuthLane>; 2]> {
        authenticate_owned_lanes_two_party_with_key(owner, words, &self.key.boolean)
    }

    /// OT-based authenticated `Z_q` input sharing of the values owned by
    /// `owner` under this source's `Z_q` key shares (fresh OT daBits supply
    /// the random masks; the owner opens `v − r` and the public constant is
    /// added to the arithmetic shares).
    ///
    /// # Errors
    ///
    /// Returns [`OtError::InvalidMessage`] for an `owner` outside the two
    /// parties or an invalid modulus, or propagates [`OtError`] from the OT
    /// rounds.
    pub fn authenticate_owned_zq(&self, owner: usize, values: &[u32]) -> Result<[Vec<ZqAuth>; 2]> {
        authenticate_owned_zq_two_party_with_key(owner, values, self.modulus, &self.key)
    }

    /// Build a streaming two-party [`super::spdz::SpdzContext`] backed by
    /// this source: `alpha_shares` are the Boolean degree-1 shares and the
    /// context refills in OT-generated batches of `batch_words` triples
    /// instead of OS-RNG triples
    /// ([`super::spdz::SpdzContext::from_two_party_ot_with_key`]).
    #[must_use]
    pub fn spdz_context(&self, batch_words: usize) -> super::spdz::SpdzContext {
        super::spdz::SpdzContext::from_two_party_ot_with_key(self.key.boolean, batch_words.max(1))
    }

    /// Build a two-party [`super::zq_spdz::ZqContext`] from this source's
    /// `Z_q` alpha shares.
    ///
    /// # Errors
    ///
    /// Propagates [`super::BooleanMpcError`] for an invalid modulus or from
    /// [`super::zq_spdz::ZqContext::from_preprocessed_two_party`].
    pub fn zq_context(
        &self,
    ) -> std::result::Result<super::zq_spdz::ZqContext, super::BooleanMpcError> {
        let shares = self
            .zq_alpha_shares()
            .map_err(|e| super::BooleanMpcError::Ot(e.to_string()))?;
        super::zq_spdz::ZqContext::from_preprocessed_two_party(shares, self.modulus)
    }
}

/// OT-based authenticated Boolean input sharing of `words` owned by `owner`
/// (two parties), under a caller-held [`AuthKey`].
///
/// Fresh COT authenticated bits `[r]` (64 per 64-lane word) are generated
/// with [`authenticated_bits_two_party_with_key`]; the owner reveals the
/// one-time-padded difference `e = w ⊕ r` and `[w] = [r] ⊕ e` is obtained by
/// XORing the public constant `e` into the authenticated lanes (`val` on
/// party 0, each party's MAC share by `α_p` per set bit). No party needs the
/// global `alpha`.
///
/// # Errors
///
/// Returns [`OtError::InvalidMessage`] if `owner >= 2`, or propagates
/// [`OtError`] from the OT rounds.
pub fn authenticate_owned_lanes_two_party_with_key(
    owner: usize,
    words: &[u64],
    key: &AuthKey,
) -> Result<[Vec<AuthLane>; 2]> {
    if owner >= 2 {
        return Err(OtError::InvalidMessage("owner out of range"));
    }
    let bits = authenticated_bits_two_party_with_key(words.len() * 64, key)?;
    let alpha = key.alpha_shares();
    let mut out: [Vec<AuthLane>; 2] = [
        Vec::with_capacity(words.len()),
        Vec::with_capacity(words.len()),
    ];
    for (k, &word) in words.iter().enumerate() {
        let base = k * 64;
        let mut r = [AuthLane::default(); 2];
        for lane in 0..64 {
            let s0 = bits.party0[base + lane];
            let s1 = bits.party1[base + lane];
            if s0.bit {
                r[0].val |= 1u64 << lane;
            }
            if s1.bit {
                r[1].val |= 1u64 << lane;
            }
            r[0].macs[lane] = s0.mac;
            r[1].macs[lane] = s1.mac;
        }
        let e = word ^ r[0].val ^ r[1].val;
        out[0].push(r[0].xor_public(e, true, alpha[0]));
        out[1].push(r[1].xor_public(e, false, alpha[1]));
    }
    Ok(out)
}

/// OT-based authenticated `Z_q` input sharing of `values` owned by `owner`
/// (two parties), modulo the odd prime `modulus`, under a caller-held
/// [`AuthDaBitKey`].
///
/// `b = ceil(log2(modulus))` fresh authenticated daBits per value supply a
/// random `b`-bit mask `r` (both the Boolean and `Z_q` halves are generated;
/// the arithmetic halves are combined as `Σ 2^j a_j`); the owner reveals
/// `e = v − r mod q` and `e` is added as a public constant to the
/// `Z_q`-authenticated shares, whose degree-1 MAC invariant
/// `2 m0 − m1 = α_q · v` then holds. No party needs the global `alpha_q`.
///
/// # Errors
///
/// Returns [`OtError::InvalidMessage`] if `owner >= 2` or the modulus is
/// zero/even, or propagates [`OtError`] from the OT rounds.
pub fn authenticate_owned_zq_two_party_with_key(
    owner: usize,
    values: &[u32],
    modulus: u32,
    key: &AuthDaBitKey,
) -> Result<[Vec<ZqAuth>; 2]> {
    if owner >= 2 {
        return Err(OtError::InvalidMessage("owner out of range"));
    }
    if modulus < 3 || modulus.is_multiple_of(2) {
        return Err(OtError::InvalidMessage("daBit modulus must be odd >= 3"));
    }
    let bits = (32 - modulus.leading_zeros()) as usize;
    let dabits = {
        let (d0, d1) = authenticated_dabits_two_party_with_key(values.len() * bits, modulus, key)?;
        [d0, d1]
    };
    let alpha_q = key.zq_alpha_shares(modulus)?;
    let q64 = u64::from(modulus);
    let mut out: [Vec<ZqAuth>; 2] = [
        Vec::with_capacity(values.len()),
        Vec::with_capacity(values.len()),
    ];
    for (k, &value) in values.iter().enumerate() {
        let mut acc = [ZqAuth::default(); 2];
        let mut weight: u64 = 1;
        for plane in 0..bits {
            let idx = k * bits + plane;
            let w = weight as u32;
            for p in 0..2 {
                let d = dabits[p][idx];
                acc[p].val = zq_add(acc[p].val, zq_mul(w, d.arith.val, modulus), modulus);
                acc[p].mac = zq_add(acc[p].mac, zq_mul(w, d.arith.mac, modulus), modulus);
            }
            weight = (weight * 2) % q64;
        }
        let r = zq_add(acc[0].val, acc[1].val, modulus);
        let e = sub_mod(value % modulus, r, modulus);
        for (p, acc_p) in acc.iter_mut().enumerate() {
            let mac = zq_add(acc_p.mac, zq_mul(alpha_q[p], e, modulus), modulus);
            let val = if p == 0 {
                zq_add(acc_p.val, e, modulus)
            } else {
                acc_p.val
            };
            out[p].push(ZqAuth { val, mac });
        }
    }
    Ok(out)
}

fn sub_mod(a: u32, b: u32, modulus: u32) -> u32 {
    let v = (u64::from(a) + u64::from(modulus) - u64::from(b) % u64::from(modulus))
        % u64::from(modulus);
    v as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_ot_transfers_both_choices_only() {
        for choice in [false, true] {
            let (sender, a_pub) = BaseOtSender::init().expect("init");
            let (receiver, b_pub) = BaseOtReceiver::choose(choice, &a_pub).expect("choose");
            let m0 = b"message-zero-000";
            let m1 = b"message-one--111";
            let (c0, c1) = sender.encrypt(&b_pub, m0, m1).expect("encrypt");
            let got = receiver.decrypt(&c0, &c1).expect("decrypt");
            if choice {
                assert_eq!(got, m1);
            } else {
                assert_eq!(got, m0);
            }
        }
    }

    #[test]
    fn extend_ot_delivers_each_receiver_message() {
        let m = 37usize;
        let l = 16usize;
        let mut pairs = Vec::with_capacity(m);
        for j in 0..m {
            let x0: Vec<u8> = (0..l).map(|i| (j * 13 + i) as u8).collect();
            let x1: Vec<u8> = (0..l).map(|i| (j * 29 + i + 7) as u8).collect();
            pairs.push((x0, x1));
        }
        let (sender, receiver) = extend_ot(l, &pairs).expect("extend");
        assert_eq!(sender.pairs.len(), m);
        for (j, pair) in pairs.iter().enumerate() {
            let want = if receiver.choices[j] {
                &pair.1
            } else {
                &pair.0
            };
            assert_eq!(&receiver.messages[j], want, "OT {j}");
        }
    }

    #[test]
    fn iknp_consistency_check_rejects_tampered_u_columns() {
        let m = MIN_IKNP_OTS;
        let l = 16usize;
        let (mut receiver, msg1) = IkmpReceiver::start(m, l).expect("receiver");
        let (mut sender, msg2) = IkmpSender::start(m, l, &msg1).expect("sender");
        let mut msg3 = receiver.handle_msg2(&msg2).expect("msg3");
        // A malicious receiver commits to the honest check hashes but then
        // flips a bit in one u column (an inconsistent implicit choice vector).
        msg3.u_cols[0][0] ^= 1;
        let err = sender
            .handle_msg3(&msg3)
            .expect_err("tampered u column must be rejected");
        assert!(matches!(err, OtError::InvalidMessage(_)));
    }

    #[test]
    fn iknp_consistency_check_rejects_forged_hashes() {
        let m = MIN_IKNP_OTS;
        let l = 16usize;
        let (mut receiver, msg1) = IkmpReceiver::start(m, l).expect("receiver");
        let (mut sender, msg2) = IkmpSender::start(m, l, &msg1).expect("sender");
        let msg3 = receiver.handle_msg2(&msg2).expect("msg3");
        // The sender checks two of the four hashes per column pair — the
        // entries indexed by (s_α, s_β) and (1−s_α, 1−s_β). Flip each checked
        // entry of the first pair and expect rejection.
        let s = sender.correlation();
        let sa = usize::from(bit_get(&s, 0));
        let sb = usize::from(bit_get(&s, 1));
        for idx in [sa * 2 + sb, (1 - sa) * 2 + (1 - sb)] {
            let mut tampered = msg3.clone();
            tampered.consistency[idx * CHECK_HASH_BYTES] ^= 1;
            assert!(
                sender.handle_msg3(&tampered).is_err(),
                "forged checked hash {idx} must be rejected"
            );
        }
    }

    #[test]
    fn iknp_consistency_check_rejects_duplicate_u_columns() {
        let m = MIN_IKNP_OTS;
        let l = 16usize;
        let (mut receiver, msg1) = IkmpReceiver::start(m, l).expect("receiver");
        let (mut sender, msg2) = IkmpSender::start(m, l, &msg1).expect("sender");
        let mut msg3 = receiver.handle_msg2(&msg2).expect("msg3");
        // Two identical u columns break the sender's check.
        msg3.u_cols[1] = msg3.u_cols[0].clone();
        let err = sender
            .handle_msg3(&msg3)
            .expect_err("duplicate u columns must be rejected");
        assert!(matches!(err, OtError::InvalidMessage(_)));
    }

    #[test]
    fn iknp_consistency_check_rejects_malformed_blob_and_shape() {
        let m = MIN_IKNP_OTS;
        let l = 16usize;
        let (mut receiver, msg1) = IkmpReceiver::start(m, l).expect("receiver");
        let (mut sender, msg2) = IkmpSender::start(m, l, &msg1).expect("sender");
        let mut msg3 = receiver.handle_msg2(&msg2).expect("msg3");
        let expected = KAPPA * (KAPPA - 1) / 2 * 4 * CHECK_HASH_BYTES;
        assert_eq!(msg3.consistency.len(), expected);
        msg3.consistency.pop();
        assert!(sender.handle_msg3(&msg3).is_err());
    }

    #[test]
    fn iknp_round_api_rejects_instances_below_the_consistency_minimum() {
        let l = 16usize;
        let err = IkmpReceiver::start(MIN_IKNP_OTS - 1, l)
            .err()
            .expect("short IKNP instance must be rejected");
        assert!(matches!(err, OtError::InvalidMessage(_)));
        let (_, msg1) = IkmpReceiver::start(MIN_IKNP_OTS, l).expect("receiver");
        let err = IkmpSender::start(MIN_IKNP_OTS - 1, l, &msg1)
            .err()
            .expect("short IKNP sender instance must be rejected");
        assert!(matches!(err, OtError::InvalidMessage(_)));
        let choices = vec![false; 4];
        let pairs: Vec<(Vec<u8>, Vec<u8>)> = vec![(vec![1u8], vec![2u8]); 4];
        assert!(extend_ot_with_choices(1, &pairs, vec![false; 3]).is_err());
        // A short explicit-choice request is padded to MIN_IKNP_OTS and
        // returns only the requested prefix.
        let (_s, r) = extend_ot_with_choices(1, &pairs, choices).expect("padded choices");
        assert_eq!(r.choices.len(), 4);
        assert_eq!(r.messages.len(), 4);
    }

    #[test]
    fn cot_gives_correlated_messages() {
        let m = 50usize;
        let (sender, receiver) = cot_pair(m).expect("cot");
        assert_eq!(sender.messages.len(), m);
        for j in 0..m {
            let mut want = sender.messages[j];
            if receiver.choices[j] {
                for (w, d) in want.iter_mut().zip(sender.delta) {
                    *w ^= d;
                }
            }
            assert_eq!(receiver.messages[j], want, "COT {j}");
        }
    }

    #[test]
    fn rot_gives_one_of_two_random_messages() {
        let m = 23usize;
        let (sender, receiver) = rot_pair(m, 8).expect("rot");
        for j in 0..m {
            let want = if receiver.choices[j] {
                &sender.pairs[j].1
            } else {
                &sender.pairs[j].0
            };
            assert_eq!(&receiver.messages[j], want);
        }
    }

    #[test]
    fn beaver_triples_from_ot_satisfy_the_and_relation() {
        let count = 5usize;
        let (p0, p1) = beaver_triples_two_party(count).expect("triples");
        assert_eq!(p0.len(), count);
        for i in 0..count {
            let a = p0[i].a ^ p1[i].a;
            let b = p0[i].b ^ p1[i].b;
            let c = p0[i].c ^ p1[i].c;
            assert_eq!(c, a & b, "triple {i}");
            assert_ne!(p0[i].a, 0);
            assert_ne!(p0[i].b, 0);
        }
    }

    #[test]
    fn dabits_from_ot_are_consistent_and_random() {
        let q = 8_380_417u32;
        let count = 32usize;
        let (p0, p1) = dabits_two_party(count, q).expect("dabits");
        let mut ones = 0usize;
        for i in 0..count {
            let bit = p0[i].bit ^ p1[i].bit;
            let sum = ((u64::from(p0[i].arith) + u64::from(p1[i].arith)) % u64::from(q)) as u32;
            assert_eq!(sum, u32::from(bit), "daBit {i} inconsistent");
            if bit {
                ones += 1;
            }
        }
        assert!(ones > 0 && ones < count, "daBits must be random bits");
    }

    #[test]
    fn authenticated_bits_from_cot_satisfy_the_spdz_mac_invariant() {
        use crate::boolean_mpc::spdz::{gf2_64_inv, gf2_64_mul};
        let count = 64usize;
        let out = authenticated_bits_two_party(count).expect("auth bits");
        let alpha = gf2_64_mul(gf2_64_mul(2, gf2_64_inv(3)), out.alpha_shares[0])
            ^ gf2_64_mul(gf2_64_inv(3), out.alpha_shares[1]);
        let mut ones = 0usize;
        for j in 0..count {
            let x = out.party0[j].bit ^ out.party1[j].bit;
            let m0 = out.party0[j].mac;
            let m1 = out.party1[j].mac;
            let lhs = gf2_64_mul(2, m0) ^ m1;
            let rhs = gf2_64_mul(3, if x { alpha } else { 0 });
            assert_eq!(lhs, rhs, "MAC invariant on bit {j}");
            // Both parties' shares lie on the degree-1 polynomial with
            // constant term alpha * x.
            let slope = gf2_64_mul(2, m0) ^ m1; // 3 * alpha * x
            let inv3 = gf2_64_inv(3);
            let constant = gf2_64_mul(slope, inv3);
            assert_eq!(constant, if x { alpha } else { 0 });
            if x {
                ones += 1;
            }
        }
        assert!(
            ones > 0 && ones < count,
            "authenticated bits must be random"
        );
    }

    #[test]
    fn authenticated_and_from_cot_matches_the_inputs_and_mac_invariant() {
        use crate::boolean_mpc::spdz::gf2_64_mul;
        let key = AuthKey::random().expect("key");
        let bits_a = authenticated_bits_two_party_with_key(32, &key).expect("a bits");
        let bits_b = authenticated_bits_two_party_with_key(32, &key).expect("b bits");
        let (c0, c1) = authenticated_and_two_party(
            &key,
            &bits_a.party0,
            &bits_a.party1,
            &bits_b.party0,
            &bits_b.party1,
        )
        .expect("and");
        let alpha = key.alpha();
        for g in 0..32 {
            let a = bits_a.party0[g].bit ^ bits_a.party1[g].bit;
            let b = bits_b.party0[g].bit ^ bits_b.party1[g].bit;
            let c = c0[g].bit ^ c1[g].bit;
            assert_eq!(c, a & b, "AND value {g}");
            let lhs = gf2_64_mul(2, c0[g].mac) ^ c1[g].mac;
            let rhs = if c { gf2_64_mul(3, alpha) } else { 0 };
            assert_eq!(lhs, rhs, "AND MAC invariant {g}");
        }
        // The alpha shares reproduce the key.
        let shares = key.alpha_shares();
        let reconstructed = gf2_64_mul(gf2_64_mul(2, gf2_64_inv(3)), shares[0])
            ^ gf2_64_mul(gf2_64_inv(3), shares[1]);
        assert_eq!(reconstructed, alpha);
    }

    #[test]
    fn lane_triples_feed_an_authenticated_spdz_context() {
        use crate::boolean_mpc::spdz::SpdzContext;
        let (party_triples, alpha_shares) = lane_triples_two_party(1).expect("lane triples");
        let mut ctx =
            SpdzContext::from_preprocessed_two_party(alpha_shares, party_triples).expect("context");
        // Use the distributed triple in a real online authenticated AND gate.
        let xs = [0x1234_5678_9abc_def0u64];
        let ys = [0x0fed_cba9_8765_4321u64];
        let xa = ctx.authenticate_lanes(&xs).expect("auth x");
        let ya = ctx.authenticate_lanes(&ys).expect("auth y");
        let za = ctx.and_auth_lanes(&xa, &ya).expect("and");
        let shares: Vec<AuthLane> = za.iter().map(|party| party[0]).collect();
        let opened = ctx.open_and_record(&shares);
        ctx.verify_mac_batch()
            .expect("MAC check with distributed triple");
        assert_eq!(opened, xs[0] & ys[0]);
    }

    #[test]
    fn authenticated_dabits_from_ot_match_in_both_domains() {
        use crate::boolean_mpc::spdz::gf2_64_mul as gmul;
        use crate::boolean_mpc::zq_spdz::sub_mod as zq_sub;
        let q = 8_380_417u32;
        let count = 24usize;
        let (key, p0, p1) = authenticated_dabits_two_party(count, q).expect("dabits");
        let zq_alpha_shares = key.zq_alpha_shares(q).expect("zq alpha");
        // Z_q interpolation (λ0 = 2, λ1 = -1): α = 2α0 − α1 = Δ0 + Δ1.
        let alpha_q = {
            let two_a0 = zq_add(zq_alpha_shares[0], zq_alpha_shares[0], q);
            zq_sub(two_a0, zq_alpha_shares[1], q)
        };
        assert_eq!(alpha_q, zq_add(key.zq_delta0, key.zq_delta1, q));
        let alpha_b = key.boolean.alpha();
        let mut ones = 0usize;
        for j in 0..count {
            let d_bool = p0[j].boolean.bit ^ p1[j].boolean.bit;
            let d_arith = zq_add(p0[j].arith.val, p1[j].arith.val, q);
            assert_eq!(d_arith, u32::from(d_bool), "daBit {j} domain mismatch");
            // Z_q MAC invariant: 2m0 − m1 = α_q · d.
            let two_m0 = zq_add(p0[j].arith.mac, p0[j].arith.mac, q);
            let lhs_q = zq_sub(two_m0, p1[j].arith.mac, q);
            let rhs_q = if d_bool { alpha_q } else { 0 };
            assert_eq!(lhs_q, rhs_q, "Z_q MAC invariant {j}");
            // Boolean MAC invariant: 2m0 ⊕ m1 = 3 α_B d.
            let lhs_b = gmul(2, p0[j].boolean.mac) ^ p1[j].boolean.mac;
            let rhs_b = if d_bool { gmul(3, alpha_b) } else { 0 };
            assert_eq!(lhs_b, rhs_b, "Boolean MAC invariant {j}");
            if d_bool {
                ones += 1;
            }
        }
        assert!(ones > 0 && ones < count, "daBits must be random bits");
    }

    #[test]
    fn authenticated_dabits_validate_against_spdz_and_zq_contexts() {
        use crate::boolean_mpc::spdz::SpdzContext;
        use crate::boolean_mpc::zq_spdz::ZqContext;
        let q = 8_380_417u32;
        // One full 64-lane Boolean word of daBits.
        let count = 64usize;
        let (key, p0, p1) = authenticated_dabits_two_party(count, q).expect("dabits");

        // Boolean domain: pack the 64 boolean shares into AuthLane words and
        // open through a SpdzContext built from the distributed alpha shares.
        let mut spdz =
            SpdzContext::from_preprocessed_two_party(key.boolean.alpha_shares(), [vec![], vec![]])
                .expect("spdz ctx");
        let pack = |party: &[AuthDaBitShare]| -> AuthLane {
            let mut val = 0u64;
            let mut macs = [0u64; 64];
            for (lane, d) in party.iter().enumerate() {
                if d.boolean.bit {
                    val |= 1u64 << lane;
                }
                macs[lane] = d.boolean.mac;
            }
            AuthLane { val, macs }
        };
        let lane0 = pack(&p0);
        let lane1 = pack(&p1);
        let opened_bool = spdz.open_and_record(&[lane0, lane1]);
        spdz.verify_mac_batch()
            .expect("Boolean MAC check of daBits");
        let mut expect_bool = 0u64;
        for (lane, (a, b)) in p0.iter().zip(p1.iter()).enumerate() {
            if a.boolean.bit ^ b.boolean.bit {
                expect_bool |= 1u64 << lane;
            }
        }
        assert_eq!(opened_bool, expect_bool);

        // Z_q domain: open each arithmetic daBit share through a ZqContext.
        let mut zq =
            ZqContext::from_preprocessed_two_party(key.zq_alpha_shares(q).expect("zq alpha"), q)
                .expect("zq ctx");
        for (j, (a, b)) in p0.iter().zip(p1.iter()).enumerate() {
            let opened = zq.open_and_record(&[a.arith, b.arith]);
            let want = u32::from(a.boolean.bit ^ b.boolean.bit);
            assert_eq!(opened, want, "Z_q open of daBit {j}");
        }
        zq.verify_mac_batch().expect("Z_q MAC check of daBits");
    }

    #[test]
    fn preprocess_two_party_bundle_validates_in_both_mac_domains() {
        use crate::boolean_mpc::spdz::gf2_64_mul;
        let q = 8_380_417u32;
        let count = 64usize;
        let pp = preprocess_two_party(1, count, q).expect("bundle");
        let alpha_b = pp.boolean_key.alpha();
        assert_eq!(pp.spdz_alpha_shares(), pp.boolean_key.alpha_shares());

        // Z_q alpha shares interpolate to delta0 + delta1.
        let zq_shares = pp.zq_alpha_shares(q).expect("zq alpha");
        let two_a0 = zq_add(zq_shares[0], zq_shares[0], q);
        let alpha_q = sub_mod(two_a0, zq_shares[1], q);
        assert_eq!(alpha_q, zq_add(pp.zq_delta0, pp.zq_delta1, q));

        // Boolean domain: open the packed daBit word through the SpdzContext
        // built from the bundle's triples and alpha shares.
        let mut spdz = pp.spdz_context().expect("spdz ctx");
        let pack = |party: &[AuthDaBitShare]| -> AuthLane {
            let mut val = 0u64;
            let mut macs = [0u64; 64];
            for (lane, d) in party.iter().enumerate() {
                if d.boolean.bit {
                    val |= 1u64 << lane;
                }
                macs[lane] = d.boolean.mac;
            }
            AuthLane { val, macs }
        };
        let opened = spdz.open_and_record(&[pack(&pp.party_dabits[0]), pack(&pp.party_dabits[1])]);
        spdz.verify_mac_batch()
            .expect("Boolean MAC check of bundle daBits");
        let mut expect_bool = 0u64;
        for (lane, (a, b)) in pp.party_dabits[0]
            .iter()
            .zip(pp.party_dabits[1].iter())
            .enumerate()
        {
            if a.boolean.bit ^ b.boolean.bit {
                expect_bool |= 1u64 << lane;
            }
        }
        assert_eq!(opened, expect_bool);

        // Z_q domain: open each arithmetic daBit share through the ZqContext.
        let mut zq = pp.zq_context(q).expect("zq ctx");
        for (j, (a, b)) in pp.party_dabits[0]
            .iter()
            .zip(pp.party_dabits[1].iter())
            .enumerate()
        {
            let value = zq.open_and_record(&[a.arith, b.arith]);
            assert_eq!(value, u32::from(a.boolean.bit ^ b.boolean.bit));
            let lhs = {
                let two_m0 = zq_add(a.arith.mac, a.arith.mac, q);
                sub_mod(two_m0, b.arith.mac, q)
            };
            assert_eq!(lhs, if value == 1 { alpha_q } else { 0 }, "Z_q daBit {j}");
        }
        zq.verify_mac_batch()
            .expect("Z_q MAC check of bundle daBits");

        // The triples share the same Boolean alpha: check the lane MAC
        // invariant for every bit of the 64-lane word.
        let t0 = &pp.party_triples[0][0];
        let t1 = &pp.party_triples[1][0];
        let av = t0.a.val ^ t1.a.val;
        let bv = t0.b.val ^ t1.b.val;
        let cv = t0.c.val ^ t1.c.val;
        assert_eq!(cv, av & bv, "triple value shares");
        for bit in 0..64 {
            for (name, val, m0, m1) in [
                ("a", av, t0.a.macs[bit], t1.a.macs[bit]),
                ("b", bv, t0.b.macs[bit], t1.b.macs[bit]),
                ("c", cv, t0.c.macs[bit], t1.c.macs[bit]),
            ] {
                let rhs = if (val >> bit) & 1 == 1 {
                    gf2_64_mul(3, alpha_b)
                } else {
                    0
                };
                assert_eq!(gf2_64_mul(2, m0) ^ m1, rhs, "triple {name} MAC bit {bit}");
            }
        }
    }

    #[test]
    fn spdz_generate_distributed_two_party_runs_an_online_gate() {
        use crate::boolean_mpc::spdz::SpdzContext;
        let mut ctx = SpdzContext::generate_distributed_two_party(1).expect("distributed spdz ctx");
        let xs = [0x0123_4567_89ab_cdefu64];
        let ys = [0xf0f0_f0f0_f0f0_f0f0u64];
        let xa = ctx.authenticate_lanes(&xs).expect("auth x");
        let ya = ctx.authenticate_lanes(&ys).expect("auth y");
        let za = ctx.and_auth_lanes(&xa, &ya).expect("and");
        let shares: Vec<AuthLane> = (0..2).map(|p| za[p][0]).collect();
        let opened = ctx.open_and_record(&shares);
        ctx.verify_mac_batch().expect("MAC check with OT triples");
        assert_eq!(opened, xs[0] & ys[0]);
    }

    fn boolean_alpha_from_shares(shares: [u64; 2]) -> u64 {
        use crate::boolean_mpc::spdz::{gf2_64_inv, gf2_64_mul};
        let inv3 = gf2_64_inv(3);
        gf2_64_mul(gf2_64_mul(2, inv3), shares[0]) ^ gf2_64_mul(inv3, shares[1])
    }

    fn zq_alpha_from_shares(shares: [u32; 2], q: u32) -> u32 {
        use crate::boolean_mpc::zq_spdz::sub_mod as zq_sub;
        let two = zq_add(shares[0], shares[0], q);
        zq_sub(two, shares[1], q)
    }

    #[test]
    fn two_party_ot_preprocessor_validates_across_mac_domains() {
        use crate::boolean_mpc::spdz::gf2_64_mul as gmul;
        use crate::boolean_mpc::zq_spdz::sub_mod as zq_sub;
        let q = 8_380_417u32;
        let pp = TwoPartyOtPreprocessor::new(q).expect("preprocessor");
        let alpha_b = boolean_alpha_from_shares(pp.boolean_alpha_shares());
        let alpha_q = zq_alpha_from_shares(pp.zq_alpha_shares().expect("zq alpha"), q);

        // Two separate triple batches under the same key both validate.
        for _ in 0..2 {
            let triples = pp.triples(2).expect("triples");
            for (t0, t1) in triples[0].iter().zip(triples[1].iter()) {
                let (t0, t1) = (*t0, *t1);
                let av = t0.a.val ^ t1.a.val;
                let bv = t0.b.val ^ t1.b.val;
                let cv = t0.c.val ^ t1.c.val;
                assert_eq!(cv, av & bv, "triple value shares");
                for bit in 0..64 {
                    for (name, val, m0, m1) in [
                        ("a", av, t0.a.macs[bit], t1.a.macs[bit]),
                        ("b", bv, t0.b.macs[bit], t1.b.macs[bit]),
                        ("c", cv, t0.c.macs[bit], t1.c.macs[bit]),
                    ] {
                        let rhs = if (val >> bit) & 1 == 1 {
                            gmul(3, alpha_b)
                        } else {
                            0
                        };
                        assert_eq!(gmul(2, m0) ^ m1, rhs, "triple {name} MAC bit {bit}");
                    }
                }
            }
        }

        // daBits validate in both domains against the context key shares.
        let count = 24usize;
        let dabits = pp.dabits(count).expect("dabits");
        let mut zq = pp.zq_context().expect("zq ctx");
        for (j, (p0, p1)) in dabits[0].iter().zip(dabits[1].iter()).enumerate() {
            let (p0, p1) = (*p0, *p1);
            let d_bool = p0.boolean.bit ^ p1.boolean.bit;
            let d_arith = zq_add(p0.arith.val, p1.arith.val, q);
            assert_eq!(d_arith, u32::from(d_bool), "daBit {j} domain mismatch");
            let two_m0 = zq_add(p0.arith.mac, p0.arith.mac, q);
            assert_eq!(
                zq_sub(two_m0, p1.arith.mac, q),
                if d_bool { alpha_q } else { 0 },
                "Z_q MAC invariant {j}"
            );
            let lhs_b = gmul(2, p0.boolean.mac) ^ p1.boolean.mac;
            assert_eq!(
                lhs_b,
                if d_bool { gmul(3, alpha_b) } else { 0 },
                "Boolean MAC invariant {j}"
            );
            assert_eq!(zq.open_and_record(&[p0.arith, p1.arith]), u32::from(d_bool));
        }
        zq.verify_mac_batch().expect("Z_q daBit MAC check");
    }

    #[test]
    fn two_party_ot_preprocessor_owned_inputs_are_authenticated_without_dealer() {
        use crate::boolean_mpc::spdz::gf2_64_mul as gmul;
        use crate::boolean_mpc::zq_spdz::sub_mod as zq_sub;
        let q = 8_380_417u32;
        let pp = TwoPartyOtPreprocessor::new(q).expect("preprocessor");
        let alpha_b = boolean_alpha_from_shares(pp.boolean_alpha_shares());
        let alpha_q = zq_alpha_from_shares(pp.zq_alpha_shares().expect("zq alpha"), q);

        let words = [0x0123_4567_89ab_cdefu64, 0xfedc_ba98_7654_3210u64, 0];
        let zq_values = [0u32, 1, 7_654_321, q - 1];
        for owner in 0..2usize {
            let lanes = pp
                .authenticate_owned_lanes(owner, &words)
                .expect("owned lanes");
            for (k, &word) in words.iter().enumerate() {
                let v = lanes[0][k].val ^ lanes[1][k].val;
                assert_eq!(v, word, "owned lane {k} value for owner {owner}");
                for bit in 0..64 {
                    let rhs = if (word >> bit) & 1 == 1 {
                        gmul(3, alpha_b)
                    } else {
                        0
                    };
                    let lhs = gmul(2, lanes[0][k].macs[bit]) ^ lanes[1][k].macs[bit];
                    assert_eq!(lhs, rhs, "owned lane {k} bit {bit} MAC invariant");
                }
            }

            let shares = pp
                .authenticate_owned_zq(owner, &zq_values)
                .expect("owned zq");
            let mut zq = pp.zq_context().expect("zq ctx");
            for (k, &value) in zq_values.iter().enumerate() {
                let v = zq_add(shares[0][k].val, shares[1][k].val, q);
                assert_eq!(v, value, "owned Z_q value {k} for owner {owner}");
                let two_m0 = zq_add(shares[0][k].mac, shares[0][k].mac, q);
                let lhs = zq_sub(two_m0, shares[1][k].mac, q);
                assert_eq!(lhs, zq_mul(alpha_q, value, q), "owned Z_q MAC {k}");
                assert_eq!(
                    zq.open_and_record(&[shares[0][k], shares[1][k]]),
                    value,
                    "owned Z_q opening {k}"
                );
            }
            zq.verify_mac_batch().expect("owned Z_q MAC check");
        }
    }

    #[test]
    fn two_party_ot_preprocessor_streams_spdz_context_refills() {
        use crate::boolean_mpc::spdz::SpdzContext;
        let q = 8_380_417u32;
        let pp = TwoPartyOtPreprocessor::new(q).expect("preprocessor");
        let xs = [
            0x0123_4567_89ab_cdefu64,
            0xf0e1_d2c3_b4a5_9687u64,
            0x1111_2222_3333_4444u64,
        ];
        let ys = [
            0xf0f0_f0f0_f0f0_f0f0u64,
            0x0f0f_0f0f_0f0f_0f0fu64,
            0xdead_beef_cafe_babeu64,
        ];

        // Batch size 2: the 9 triples needed force several OT refills, all
        // under the same key shares, with the MAC check still passing.
        let mut ctx: SpdzContext = pp.spdz_context(2);
        for round in 0..3 {
            let xa = ctx.authenticate_lanes(&xs).expect("auth x");
            let ya = ctx.authenticate_lanes(&ys).expect("auth y");
            let za = ctx.and_auth_lanes(&xa, &ya).expect("and");
            let shares: Vec<AuthLane> = (0..2).map(|p| za[p][round]).collect();
            let opened = ctx.open_and_record(&shares);
            assert_eq!(opened, xs[round] & ys[round]);
        }
        ctx.verify_mac_batch().expect("streaming OT MAC check");
        assert_eq!(ctx.triples_consumed(), 9);

        // A fresh OT-backed context (no preprocessor object) also runs an
        // online gate against its OT-derived alpha shares.
        let mut fresh = SpdzContext::from_two_party_ot(2).expect("ot ctx");
        let xa = fresh.authenticate_lanes(&xs[..1]).expect("auth x");
        let ya = fresh.authenticate_lanes(&ys[..1]).expect("auth y");
        let za = fresh.and_auth_lanes(&xa, &ya).expect("and");
        let shares: Vec<AuthLane> = (0..2).map(|p| za[p][0]).collect();
        let opened = fresh.open_and_record(&shares);
        fresh.verify_mac_batch().expect("fresh OT MAC check");
        assert_eq!(opened, xs[0] & ys[0]);
    }

    #[test]
    fn two_party_ot_preprocessor_rejects_bad_configuration() {
        assert!(TwoPartyOtPreprocessor::new(0).is_err());
        assert!(TwoPartyOtPreprocessor::new(4).is_err());
        let pp = TwoPartyOtPreprocessor::new(8_380_417).expect("preprocessor");
        assert!(pp.authenticate_owned_lanes(2, &[1]).is_err());
        assert!(pp.authenticate_owned_zq(2, &[1]).is_err());
    }

    #[test]
    fn two_party_ot_preprocessor_parallel_triples_match_mac_invariant() {
        let q = 8_380_417u32;
        let pp = TwoPartyOtPreprocessor::new(q).expect("preprocessor");
        let alpha_b = boolean_alpha_from_shares(pp.boolean_alpha_shares());
        let triples = pp.triples_parallel(5, 2, 2).expect("parallel triples");
        assert_eq!(triples[0].len(), 5);
        assert_eq!(triples[1].len(), 5);
        for (w, (t0, t1)) in triples[0].iter().zip(triples[1].iter()).enumerate() {
            let (t0, t1) = (*t0, *t1);
            assert_eq!(
                t0.c.val ^ t1.c.val,
                (t0.a.val ^ t1.a.val) & (t0.b.val ^ t1.b.val),
                "parallel triple {w} value shares"
            );
            let bit = (t0.a.val ^ t1.a.val) & 1 == 1;
            assert_eq!(
                gf2_64_mul(2, t0.a.macs[0]) ^ t1.a.macs[0],
                if bit { gf2_64_mul(3, alpha_b) } else { 0 },
                "parallel triple {w} MAC bit 0"
            );
        }
    }

    #[test]
    fn two_party_ot_preprocessor_zero_batches_are_empty() {
        let pp = TwoPartyOtPreprocessor::new(8_380_417).expect("preprocessor");
        let triples = pp.triples(0).expect("empty triples");
        assert!(triples[0].is_empty() && triples[1].is_empty());
        let parallel = pp
            .triples_parallel(0, 4, 2)
            .expect("empty parallel triples");
        assert!(parallel[0].is_empty() && parallel[1].is_empty());
    }
}
