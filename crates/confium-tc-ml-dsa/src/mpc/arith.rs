//! Authenticated `Z_q` additive-share layer for the full-MPC ML-DSA signer
//! (#663).
//!
//! The Boolean-MPC circuits run on the SPDZ `GF(2^64)` authenticated-lane
//! backend ([`SpdzContext`]). The additive `Z_q` shares (mask shares, the key
//! shares, the linear `z`/`r`/`u` share arithmetic and `w = A·y`) are
//! authenticated with the additive MAC layer in
//! [`confium_tc::boolean_mpc::zq_spdz`] ([`ZqContext`]):
//!
//! - [`AuthPolyVec`] is an authenticated additive sharing of a polynomial
//!   vector (`Σ val = x`, `Σ mac = α_q · x` mod `q`); linear maps, sums, and
//!   public constants preserve the MAC.
//! - **Authenticated daBits / A2B link.** [`a2b_polys_auth`] converts an
//!   authenticated additive sharing into the 23-bit bit-sliced Boolean SPDZ
//!   representation using authenticated daBits ([`fresh_auth_dabits`]): a
//!   random 22-bit mask `r` is shared in both domains, `c = x − r` is opened
//!   and MAC-checked, and the Boolean sharing of `x` is computed by an
//!   authenticated bit-sliced adder (`[r]_B + public c mod q`). Any active
//!   corruption of an arithmetic share fails the `Z_q` MAC check with
//!   probability `>= 1 − 1/q` (abort), and the resulting Boolean shares are
//!   consistent with the authenticated arithmetic value.
//! - [`sample_mask_shares_auth`] builds the exact FIPS 204 mask `y` from
//!   authenticated daBit batches (`y = γ1 − a`, `a` uniform in `[0, 2^18)`).
//! - [`open_auth_polyvec`] opens the final `z` polynomial vector and MAC
//!   checks it before the signature is assembled.

use confium_tc::boolean_mpc::ot::AuthDaBitShare;
use confium_tc::boolean_mpc::spdz::AuthLane;
use confium_tc::boolean_mpc::zq_spdz::ZqAuth;

use crate::error::{Error, Result};
use crate::mpc::backend::{ArithBackend, BooleanBackend};
use crate::mpc::circuit::{Q_BITS, SlicedBits, mpc_add, mpc_mux, mpc_sub_const, zero_sliced};
use crate::mpc::decompose::CHUNKS_PER_POLY;
use crate::params::Params;
use crate::poly::{N, Poly, Q, add, mul, neg, sub};

/// Bits of the random mask used in the daBit-based A2B. `2^22 < q`, so the
/// mask integer does not wrap modulo `q` and a single conditional
/// subtraction reduces `r + c` into `[0, q)`.
const A2B_MASK_BITS: usize = 22;

/// An authenticated additive sharing over `Z_q` of a polynomial vector:
/// `val[party][poly][coeff]` is party `party`'s additive share and
/// `mac[party][poly][coeff]` its MAC share; `Σ_p mac_p = α_q · Σ_p val_p`.
#[derive(Clone)]
pub(crate) struct AuthPolyVec {
    pub(crate) val: Vec<Vec<Poly>>,
    pub(crate) mac: Vec<Vec<Poly>>,
}

impl AuthPolyVec {
    /// All-zero authenticated sharing for `n_parties` parties and `polys`
    /// polynomials.
    pub(crate) fn zeros(n_parties: usize, polys: usize) -> Self {
        Self {
            val: vec![vec![[0u32; N]; polys]; n_parties],
            mac: vec![vec![[0u32; N]; polys]; n_parties],
        }
    }

    pub(crate) fn party_count(&self) -> usize {
        self.val.len()
    }

    pub(crate) fn poly_count(&self) -> usize {
        self.val.first().map_or(0, Vec::len)
    }

    /// Element-wise addition of two authenticated sharings.
    pub(crate) fn add(&self, other: &Self) -> Self {
        self.zip_map(other, add)
    }

    /// Element-wise subtraction of two authenticated sharings.
    pub(crate) fn sub(&self, other: &Self) -> Self {
        self.zip_map(other, sub)
    }

    fn zip_map(&self, other: &Self, f: impl Fn(u32, u32) -> u32) -> Self {
        let map_side = |a: &Vec<Vec<Poly>>, b: &Vec<Vec<Poly>>| -> Vec<Vec<Poly>> {
            a.iter()
                .zip(b)
                .map(|(pa, pb)| {
                    pa.iter()
                        .zip(pb)
                        .map(|(x, y)| {
                            let mut out = [0u32; N];
                            for (o, (&xi, &yi)) in out.iter_mut().zip(x.iter().zip(y.iter())) {
                                *o = f(xi, yi);
                            }
                            out
                        })
                        .collect()
                })
                .collect()
        };
        Self {
            val: map_side(&self.val, &other.val),
            mac: map_side(&self.mac, &other.mac),
        }
    }

    /// Apply the same `Z_q`-linear map to every party's value share and MAC
    /// share. Linear maps commute with the additive MAC, so `L(Σ mac) =
    /// α_q · L(Σ val)`.
    pub(crate) fn map_polyvec<F>(&self, f: F) -> Self
    where
        F: Fn(&[Poly]) -> Vec<Poly>,
    {
        Self {
            val: self.val.iter().map(|p| f(p)).collect(),
            mac: self.mac.iter().map(|p| f(p)).collect(),
        }
    }

    /// Negate every coefficient (value and MAC shares).
    pub(crate) fn neg(&self) -> Self {
        let neg_side = |side: &Vec<Vec<Poly>>| -> Vec<Vec<Poly>> {
            side.iter()
                .map(|polys| {
                    polys
                        .iter()
                        .map(|poly| {
                            let mut out = [0u32; N];
                            for (o, &x) in out.iter_mut().zip(poly.iter()) {
                                *o = neg(x);
                            }
                            out
                        })
                        .collect()
                })
                .collect()
        };
        Self {
            val: neg_side(&self.val),
            mac: neg_side(&self.mac),
        }
    }

    /// Add a public constant `c` to every coefficient: party 0's value share
    /// grows by `c` and every party's MAC share by `α_p · c`.
    pub(crate) fn add_const<A: ArithBackend>(&self, zq: &A, c: u32) -> Self {
        let c = c % Q;
        let mut out = self.clone();
        for (p, party_val) in out.val.iter_mut().enumerate() {
            if p == 0 {
                for poly in party_val.iter_mut() {
                    for v in poly.iter_mut() {
                        *v = add(*v, c);
                    }
                }
            }
        }
        for (p, party_mac) in out.mac.iter_mut().enumerate() {
            let adj = mul(zq.alpha_share(p), c);
            for poly in party_mac.iter_mut() {
                for v in poly.iter_mut() {
                    *v = add(*v, adj);
                }
            }
        }
        out
    }
}

/// Authenticated additive sharing of the participants' key-share polyvectors
/// (`s1`, `s2` or `t0`): each party's own key share is input-authenticated
/// (trusted preprocessing) and the shares summed, yielding an authenticated
/// sharing whose value shares equal the plain key shares.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] or [`Error::MalformedShare`] on shape
/// mismatches, or [`Error::Randomness`] on RNG failure.
pub(crate) fn authenticate_key_polyvec<A: ArithBackend>(
    zq: &mut A,
    key_polys: &[&[Poly]],
) -> Result<AuthPolyVec> {
    let n = key_polys.len();
    if n != zq.party_count() {
        return Err(Error::RosterConfig("party count mismatch"));
    }
    let polys = key_polys.first().map_or(0, |p| p.len());
    let mut out = AuthPolyVec::zeros(n, polys);
    for (owner, values) in key_polys.iter().enumerate() {
        if values.len() != polys {
            return Err(Error::MalformedShare("key polyvec length mismatch"));
        }
        let mut flat = Vec::with_capacity(polys * N);
        for poly in values.iter() {
            flat.extend_from_slice(poly);
        }
        let shares = zq.authenticate_owned_many(owner, &flat)?;
        for (p, party_shares) in shares.iter().enumerate() {
            for (i, poly_val) in out.val[p].iter_mut().enumerate() {
                for (j, dst) in poly_val.iter_mut().enumerate() {
                    *dst = add(*dst, party_shares[i * N + j].val);
                }
            }
            for (i, poly_mac) in out.mac[p].iter_mut().enumerate() {
                for (j, dst) in poly_mac.iter_mut().enumerate() {
                    *dst = add(*dst, party_shares[i * N + j].mac);
                }
            }
        }
    }
    Ok(out)
}

/// Authenticated daBit batch for 64 lanes: `planes[j][party]` is the Boolean
/// SPDZ (authenticated lane) share of bit `j` of 64 random mask bits, and
/// `arith[party][lane]` is the `Z_q`-authenticated additive share of the
/// 64-lane integer mask `Σ_j 2^j bit_j`.
pub(crate) struct AuthDaBits {
    pub(crate) planes: SlicedBits<AuthLane>,
    pub(crate) arith: Vec<Vec<ZqAuth>>,
}

/// Source of authenticated daBit batches for the arithmetic layer.
///
/// [`AuthDaBitSource::Trusted`] generates fresh daBits from the OS RNG (the
/// simulator's trusted preprocessor). [`AuthDaBitSource::Ot`] consumes
/// OT-generated two-party daBits (e.g. from
/// `confium_tc::boolean_mpc::ot::preprocess_two_party`) in order: each
/// `width`-plane batch takes the next `width * 64` daBits, packs the Boolean
/// shares into [`AuthLane`] words, and combines the arithmetic shares into
/// the 64-lane `Z_q` integer mask. The OT daBits must share the Boolean and
/// `Z_q` MAC keys of the contexts built from the same preprocessing bundle.
// The OT arm is exercised by the arith-layer OT tests; a networked signer
// entry point wiring it end to end is still open (see FULL-MPC-RESEARCH §7).
#[allow(dead_code)]
pub(crate) enum AuthDaBitSource<'a> {
    /// OS-random trusted preprocessing.
    Trusted,
    /// OT-generated two-party daBits with a consumption cursor.
    Ot {
        /// Party 0's authenticated daBits.
        party0: &'a [AuthDaBitShare],
        /// Party 1's authenticated daBits.
        party1: &'a [AuthDaBitShare],
        /// Index of the next unconsumed daBit.
        cursor: usize,
    },
}

#[allow(dead_code)]
impl<'a> AuthDaBitSource<'a> {
    /// Adopt two parties' OT-generated daBits (from the same
    /// `TwoPartyPreprocessing` bundle that built the Boolean and `Z_q`
    /// contexts).
    #[must_use]
    pub(crate) fn ot(party0: &'a [AuthDaBitShare], party1: &'a [AuthDaBitShare]) -> Self {
        Self::Ot {
            party0,
            party1,
            cursor: 0,
        }
    }

    /// Number of OT daBits consumed so far (zero for [`Self::Trusted`]).
    #[must_use]
    pub(crate) fn consumed(&self) -> usize {
        match self {
            Self::Trusted => 0,
            Self::Ot { cursor, .. } => *cursor,
        }
    }
}

/// Generate a fresh authenticated daBit batch (`width` bit planes × 64
/// lanes), either from OS randomness (`source = Trusted`) or from
/// OT-generated two-party daBits (`source = Ot`).
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] on a party-count mismatch (OT daBits are
/// two-party only), [`Error::MalformedShare`] when the OT pool is exhausted
/// or malformed, or [`Error::Randomness`] on RNG failure.
pub(crate) fn fresh_auth_dabits<B, A>(
    width: usize,
    ctx_b: &B,
    zq: &mut A,
    source: &mut AuthDaBitSource<'_>,
) -> Result<AuthDaBits>
where
    B: BooleanBackend<Word = AuthLane>,
    A: ArithBackend,
{
    let n = ctx_b.party_count();
    if zq.party_count() != n {
        return Err(Error::RosterConfig("party count mismatch"));
    }
    match source {
        AuthDaBitSource::Trusted => {
            let mut words = vec![0u64; width];
            for word in &mut words {
                let mut buf = [0u8; 8];
                getrandom::fill(&mut buf).map_err(|e| Error::Randomness(e.to_string()))?;
                *word = u64::from_le_bytes(buf);
            }
            // Boolean authenticated sharing of the 64-lane mask planes.
            let bool_shares = ctx_b.authenticate_lanes(&words)?;
            let mut planes: SlicedBits<AuthLane> = zero_sliced(width, n);
            for (p, party_planes) in bool_shares.iter().enumerate() {
                for (j, lane) in party_planes.iter().enumerate() {
                    planes[j][p] = *lane;
                }
            }
            // Arithmetic authenticated sharing of the same 64-lane integers.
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
            let arith = zq.authenticate_random_many(&lane_values)?;
            Ok(AuthDaBits { planes, arith })
        }
        AuthDaBitSource::Ot {
            party0,
            party1,
            cursor,
        } => {
            if n != 2 {
                return Err(Error::RosterConfig("OT daBits are two-party only"));
            }
            if party0.len() != party1.len() {
                return Err(Error::MalformedShare("OT daBit party lengths differ"));
            }
            if width > 32 {
                return Err(Error::MalformedShare("OT daBit batch exceeds 32 planes"));
            }
            let start = *cursor;
            let end = start + width * 64;
            if end > party0.len() {
                return Err(Error::MalformedShare("OT daBit pool exhausted"));
            }
            let mut planes: SlicedBits<AuthLane> = Vec::with_capacity(width);
            let mut arith: Vec<Vec<ZqAuth>> = vec![vec![ZqAuth::default(); 64]; 2];
            let mut weight = 1u32;
            for plane in 0..width {
                let mut vals = [0u64; 2];
                let mut macs = [[0u64; 64]; 2];
                for lane in 0..64 {
                    let idx = start + plane * 64 + lane;
                    let d0 = party0[idx];
                    let d1 = party1[idx];
                    if d0.boolean.bit {
                        vals[0] |= 1u64 << lane;
                    }
                    if d1.boolean.bit {
                        vals[1] |= 1u64 << lane;
                    }
                    macs[0][lane] = d0.boolean.mac;
                    macs[1][lane] = d1.boolean.mac;
                    for (p, d) in [d0, d1].into_iter().enumerate() {
                        arith[p][lane].val = add(arith[p][lane].val, mul(weight, d.arith.val));
                        arith[p][lane].mac = add(arith[p][lane].mac, mul(weight, d.arith.mac));
                    }
                }
                planes.push(vec![
                    AuthLane {
                        val: vals[0],
                        macs: macs[0],
                    },
                    AuthLane {
                        val: vals[1],
                        macs: macs[1],
                    },
                ]);
                weight = weight.wrapping_mul(2);
            }
            *cursor = end;
            Ok(AuthDaBits { planes, arith })
        }
    }
}

/// Convert 64 authenticated additive shares (mod `q`, one per lane) into
/// 23-bit Boolean SPDZ shares consistent with the `Z_q` MACs, using
/// authenticated daBits.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] / [`Error::MalformedShare`] on shape
/// mismatches, or propagates Boolean-backend errors and
/// [`crate::Error::MacCheckFailed`] on a failed `Z_q` MAC check.
pub(crate) fn a2b_64_auth<B, A>(
    x: &[Vec<ZqAuth>],
    ctx_b: &mut B,
    zq: &mut A,
    dabits: &mut usize,
    source: &mut AuthDaBitSource<'_>,
) -> Result<SlicedBits<AuthLane>>
where
    B: BooleanBackend<Word = AuthLane>,
    A: ArithBackend,
{
    let n = ctx_b.party_count();
    if x.len() != n || zq.party_count() != n {
        return Err(Error::RosterConfig("party count mismatch"));
    }
    if x.iter().any(|s| s.len() != 64) {
        return Err(Error::MalformedShare("a2b batch must hold 64 lanes"));
    }

    let dab = fresh_auth_dabits(A2B_MASK_BITS, ctx_b, zq, source)?;
    *dabits += A2B_MASK_BITS * 64;

    // c = x − r (masked difference over Z_q, MACs preserved).
    let mut c_shares: Vec<Vec<ZqAuth>> = vec![Vec::with_capacity(64); n];
    for (p, party_x) in x.iter().enumerate() {
        for (x_lane, r_lane) in party_x.iter().zip(dab.arith[p].iter()) {
            c_shares[p].push(ZqAuth {
                val: sub(x_lane.val, r_lane.val),
                mac: sub(x_lane.mac, r_lane.mac),
            });
        }
    }
    let openings: Vec<Vec<ZqAuth>> = (0..64)
        .map(|lane| (0..n).map(|p| c_shares[p][lane]).collect())
        .collect();
    let mut c_open = [0u32; 64];
    c_open.copy_from_slice(&zq.open_batch(&openings));
    zq.verify_mac_batch()?;

    // Public constant planes of the opened masked differences.
    let mut c_planes: SlicedBits<AuthLane> = zero_sliced(Q_BITS, n);
    for (j, plane) in c_planes.iter_mut().enumerate() {
        let word = c_open.iter().enumerate().fold(0u64, |acc, (lane, &v)| {
            acc | (u64::from((v >> j) & 1) << lane)
        });
        for (p, slot) in plane.iter_mut().enumerate() {
            *slot = ctx_b.public_lane(p, word);
        }
    }

    // r planes padded to Q_BITS with authenticated zero planes.
    let mut r_bits: SlicedBits<AuthLane> = zero_sliced(Q_BITS, n);
    for (j, plane) in dab.planes.iter().enumerate() {
        r_bits[j] = plane.clone();
    }

    // sum = r + c (Q_BITS + 1 bits), then one conditional subtract of q.
    let sum = mpc_add(&r_bits, &c_planes, ctx_b)?;
    let (diff, borrow) = mpc_sub_const(&sum, u64::from(Q), ctx_b)?;
    let acc = mpc_mux(&borrow, &sum[..Q_BITS], &diff[..Q_BITS], ctx_b)?;
    Ok(acc)
}

/// Convert an authenticated additive polynomial-vector sharing into
/// bit-sliced Boolean SPDZ shares (one `SlicedBits` per 64-coefficient
/// chunk) via authenticated daBits.
///
/// # Errors
///
/// Propagates [`a2b_64_auth`] errors.
pub(crate) fn a2b_polys_auth<B, A>(
    x: &AuthPolyVec,
    ctx_b: &mut B,
    zq: &mut A,
    dabits: &mut usize,
    source: &mut AuthDaBitSource<'_>,
) -> Result<Vec<SlicedBits<AuthLane>>>
where
    B: BooleanBackend<Word = AuthLane>,
    A: ArithBackend,
{
    let n = x.party_count();
    if n != ctx_b.party_count() || n != zq.party_count() {
        return Err(Error::RosterConfig("party count mismatch"));
    }
    let polys = x.poly_count();
    let mut out = Vec::with_capacity(polys * CHUNKS_PER_POLY);
    for poly_idx in 0..polys {
        for chunk in 0..CHUNKS_PER_POLY {
            let base = chunk * 64;
            let lanes: Vec<Vec<ZqAuth>> = (0..n)
                .map(|p| {
                    (0..64)
                        .map(|lane| ZqAuth {
                            val: x.val[p][poly_idx][base + lane],
                            mac: x.mac[p][poly_idx][base + lane],
                        })
                        .collect()
                })
                .collect();
            out.push(a2b_64_auth(&lanes, ctx_b, zq, dabits, source)?);
        }
    }
    Ok(out)
}

/// Distributed exact ML-DSA mask shares with the FIPS 204 distribution
/// `y ∈ [−γ1 + 1, γ1]`, authenticated over `Z_q`.
///
/// Each 64-coefficient chunk draws `z_bits` authenticated daBit planes: the
/// bits define a uniform integer `a ∈ [0, 2^z_bits) = [0, 2γ1)` in the
/// arithmetic domain, and `y = γ1 − a` is an authenticated linear operation.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] on a party-count mismatch, or propagates
/// daBit generation errors.
pub(crate) fn sample_mask_shares_auth<B, A>(
    params: &Params,
    ctx_b: &B,
    zq: &mut A,
    dabits: &mut usize,
    source: &mut AuthDaBitSource<'_>,
) -> Result<AuthPolyVec>
where
    B: BooleanBackend<Word = AuthLane>,
    A: ArithBackend,
{
    let n = ctx_b.party_count();
    if zq.party_count() != n {
        return Err(Error::RosterConfig("party count mismatch"));
    }
    let mut a = AuthPolyVec::zeros(n, params.l);
    for poly_idx in 0..params.l {
        for chunk in 0..CHUNKS_PER_POLY {
            let base = chunk * 64;
            let dab = fresh_auth_dabits(params.z_bits, ctx_b, zq, source)?;
            *dabits += params.z_bits * 64;
            for p in 0..n {
                for lane in 0..64 {
                    let share = dab.arith[p][lane];
                    a.val[p][poly_idx][base + lane] = share.val;
                    a.mac[p][poly_idx][base + lane] = share.mac;
                }
            }
        }
    }
    Ok(a.neg().add_const(zq, params.gamma1))
}

/// Open an authenticated additive polynomial-vector sharing: reconstruct
/// every coefficient (`Σ val mod q`), then run the `Z_q` batch MAC check.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] on a party-count mismatch, or
/// [`crate::Error::MacCheckFailed`] on a failed `Z_q` MAC check.
pub(crate) fn open_auth_polyvec<A: ArithBackend>(x: &AuthPolyVec, zq: &mut A) -> Result<Vec<Poly>> {
    let n = x.party_count();
    if n != zq.party_count() {
        return Err(Error::RosterConfig("party count mismatch"));
    }
    let polys = x.poly_count();
    let mut out = vec![[0u32; N]; polys];
    let mut openings: Vec<Vec<ZqAuth>> = Vec::with_capacity(polys * N);
    for i in 0..polys {
        for j in 0..N {
            openings.push(
                (0..n)
                    .map(|p| ZqAuth {
                        val: x.val[p][i][j],
                        mac: x.mac[p][i][j],
                    })
                    .collect(),
            );
        }
    }
    let opened = zq.open_batch(&openings);
    let mut iter = opened.into_iter();
    for poly in out.iter_mut() {
        for dst in poly.iter_mut() {
            *dst = iter.next().expect("opened coefficient");
        }
    }
    zq.verify_mac_batch()?;
    Ok(out)
}

/// Convert a 23-bit bit-sliced authenticated Boolean chunk (64 lanes) back
/// into authenticated `Z_q` additive shares using authenticated daBits
/// (B2A): for each bit plane, open `e = b ⊕ d` against a fresh daBit plane
/// and take `[b]_A = e ? 1 − [d]_A : [d]_A (mod q)`; the planes are summed as
/// `Σ_j 2^j [b_j]_A`, a linear operation so the `Z_q` MACs carry through.
///
/// # Errors
///
/// Returns [`Error::RosterConfig`] / [`Error::MalformedShare`] on shape
/// mismatch, or propagates backend errors.
pub(crate) fn b2a_64_auth<B, A>(
    bits: &SlicedBits<AuthLane>,
    ctx_b: &mut B,
    zq: &mut A,
    dabits: &mut usize,
    source: &mut AuthDaBitSource<'_>,
) -> Result<Vec<Vec<ZqAuth>>>
where
    B: BooleanBackend<Word = AuthLane>,
    A: ArithBackend,
{
    let n = ctx_b.party_count();
    if zq.party_count() != n {
        return Err(Error::RosterConfig("party count mismatch"));
    }
    if bits.len() != Q_BITS || bits.iter().any(|plane| plane.len() != n) {
        return Err(Error::MalformedShare("b2a input must be 23 bits"));
    }
    let mut acc: Vec<Vec<ZqAuth>> = vec![vec![ZqAuth::default(); 64]; n];
    let mut pow2 = 1u32;
    for plane in bits.iter() {
        let dab = fresh_auth_dabits(1, ctx_b, zq, source)?;
        *dabits += 64;
        let e_shares: Vec<AuthLane> = (0..n).map(|p| plane[p].xor(&dab.planes[0][p])).collect();
        let e_word = BooleanBackend::open_lane(ctx_b, &e_shares);
        for lane in 0..64 {
            let e_bit = (e_word >> lane) & 1 == 1;
            let d_lane: Vec<ZqAuth> = (0..n).map(|p| dab.arith[p][lane]).collect();
            let b_lane: Vec<ZqAuth> = if e_bit {
                let neg = zq.scale(&d_lane, Q - 1);
                zq.add_const(&neg, 1)
            } else {
                d_lane
            };
            let scaled_all = zq.scale(&b_lane, pow2);
            for (acc_party, scaled) in acc.iter_mut().zip(scaled_all.iter()) {
                let updated = zq.add(&acc_party[lane..lane + 1], std::slice::from_ref(scaled));
                acc_party[lane] = updated[0];
            }
        }
        pow2 = ((u64::from(pow2) * 2) % u64::from(Q)) as u32;
    }
    BooleanBackend::verify_opens(ctx_b)?;
    Ok(acc)
}

/// Convert bit-sliced authenticated Boolean chunks (one `SlicedBits` per
/// 64-coefficient chunk) into an authenticated additive polynomial-vector
/// sharing ([`AuthPolyVec`]) using [`b2a_64_auth`].
///
/// # Errors
///
/// Propagates [`b2a_64_auth`] errors.
pub(crate) fn b2a_polys_auth<B, A>(
    chunks: &[SlicedBits<AuthLane>],
    polys: usize,
    ctx_b: &mut B,
    zq: &mut A,
    dabits: &mut usize,
    source: &mut AuthDaBitSource<'_>,
) -> Result<AuthPolyVec>
where
    B: BooleanBackend<Word = AuthLane>,
    A: ArithBackend,
{
    let n = ctx_b.party_count();
    if chunks.len() != polys * CHUNKS_PER_POLY {
        return Err(Error::MalformedShare("b2a chunk count mismatch"));
    }
    let mut out = AuthPolyVec::zeros(n, polys);
    for (idx, chunk) in chunks.iter().enumerate() {
        let lanes = b2a_64_auth(chunk, ctx_b, zq, dabits, source)?;
        let poly_idx = idx / CHUNKS_PER_POLY;
        let base = (idx % CHUNKS_PER_POLY) * 64;
        for ((val_party, mac_party), lane_shares) in
            out.val.iter_mut().zip(out.mac.iter_mut()).zip(lanes.iter())
        {
            for (lane, share) in lane_shares.iter().enumerate() {
                val_party[poly_idx][base + lane] = share.val;
                mac_party[poly_idx][base + lane] = share.mac;
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mpc::backend::BooleanBackend;
    use crate::mpc::circuit::{open_planes, unpack_values};
    use confium_tc::boolean_mpc::spdz::SpdzContext;
    use confium_tc::boolean_mpc::zq_spdz::ZqContext;
    use ml_dsa::MlDsa44;

    #[test]
    fn authenticated_mask_shares_have_fips_distribution_and_valid_macs() {
        let params = Params::of::<MlDsa44>();
        let gamma1 = i64::from(params.gamma1);
        for n in [2usize, 3] {
            let ctx_b = SpdzContext::generate(n, 0).expect("bool ctx");
            let mut zq = ZqContext::generate(n, Q).expect("zq ctx");
            let mut dabits = 0usize;
            let mut source = AuthDaBitSource::Trusted;
            let y = sample_mask_shares_auth(&params, &ctx_b, &mut zq, &mut dabits, &mut source)
                .expect("mask");
            assert_eq!(dabits, params.l * N * params.z_bits);
            let mut negatives = 0usize;
            let total = params.l * N;
            for i in 0..params.l {
                for j in 0..N {
                    let mut v = 0u32;
                    for party in &y.val {
                        v = add(v, party[i][j]);
                    }
                    // Degree-1 MAC polynomial: interpolate at 0 from parties
                    // 0 and 1 (2·m_0 − m_1) and check every share lies on it.
                    let m0 = y.mac[0][i][j];
                    let m1 = y.mac[1][i][j];
                    assert_eq!(sub(mul(2, m0), m1), zq.alpha_times(v), "MAC invariant on y");
                    let slope = sub(m1, m0);
                    for (p, &m) in y.mac.iter().map(|party| &party[i][j]).enumerate() {
                        let want = add(zq.alpha_times(v), mul(slope, (p + 1) as u32));
                        assert_eq!(m, want, "MAC shares must lie on the degree-1 polynomial");
                    }
                    let centered = if v > Q / 2 {
                        i64::from(v) - i64::from(Q)
                    } else {
                        i64::from(v)
                    };
                    assert!(
                        centered >= -(gamma1 - 1) && centered <= gamma1,
                        "mask coefficient {centered} outside [−γ1+1, γ1] for n={n}"
                    );
                    if centered < 0 {
                        negatives += 1;
                    }
                }
            }
            assert!(
                negatives > total / 4 && negatives < 3 * total / 4,
                "uniform mask must hit both signs: {negatives}/{total}"
            );
        }
    }

    #[test]
    fn a2b_auth_matches_arithmetic_values_and_aborts_on_corruption() {
        for n in [2usize, 3] {
            let mut ctx_b = SpdzContext::generate(n, 0).expect("bool ctx");
            let mut zq = ZqContext::generate(n, Q).expect("zq ctx");
            let vals: Vec<u32> = (0..64).map(|i| (i as u32 * 123_457 + 99) % Q).collect();
            let shares = zq.authenticate_random_many(&vals).expect("auth");
            let lanes: Vec<Vec<ZqAuth>> = (0..n)
                .map(|p| (0..64).map(|l| shares[p][l]).collect())
                .collect();
            let mut dabits = 0usize;
            let mut source = AuthDaBitSource::Trusted;
            let bits =
                a2b_64_auth(&lanes, &mut ctx_b, &mut zq, &mut dabits, &mut source).expect("a2b");
            assert_eq!(dabits, A2B_MASK_BITS * 64);
            assert_eq!(bits.len(), Q_BITS);

            // Open the Boolean planes: they must encode exactly `vals`.
            let words = open_planes(&bits, &mut ctx_b);
            ctx_b.verify_opens().expect("Boolean MAC check");
            assert_eq!(unpack_values(&words, 64, Q_BITS), vals);

            // A corrupted arithmetic share aborts at the Z_q MAC check.
            let mut ctx_b2 = SpdzContext::generate(n, 0).expect("bool ctx");
            let mut zq2 = ZqContext::generate(n, Q).expect("zq ctx");
            let shares2 = zq2.authenticate_random_many(&vals).expect("auth");
            let mut lanes2: Vec<Vec<ZqAuth>> = (0..n)
                .map(|p| (0..64).map(|l| shares2[p][l]).collect())
                .collect();
            lanes2[0][5].val = add(lanes2[0][5].val, 1);
            let res = a2b_64_auth(&lanes2, &mut ctx_b2, &mut zq2, &mut dabits, &mut source);
            assert!(matches!(res, Err(Error::MacCheckFailed { .. })));
        }
    }

    #[test]
    fn b2a_auth_round_trips_a2b_values() {
        for n in [2usize, 3] {
            let mut ctx_b = SpdzContext::generate(n, 0).expect("bool ctx");
            let mut zq = ZqContext::generate(n, Q).expect("zq ctx");
            let mut dabits = 0usize;
            let mut source = AuthDaBitSource::Trusted;
            let vals: Vec<u32> = (0..64).map(|i| ((i as u32 * 100_003) + 7) % Q).collect();
            let shares = zq.authenticate_random_many(&vals).expect("auth");
            let lanes: Vec<Vec<ZqAuth>> = (0..n)
                .map(|p| (0..64).map(|l| shares[p][l]).collect())
                .collect();
            let bits =
                a2b_64_auth(&lanes, &mut ctx_b, &mut zq, &mut dabits, &mut source).expect("a2b");
            let back =
                b2a_64_auth(&bits, &mut ctx_b, &mut zq, &mut dabits, &mut source).expect("b2a");
            for (lane, &want) in vals.iter().enumerate() {
                let per_party: Vec<ZqAuth> = (0..n).map(|p| back[p][lane]).collect();
                assert_eq!(zq.open_and_record(&per_party), want, "b2a lane {lane}");
            }
            zq.verify_mac_batch().expect("b2a MAC check");
        }
    }

    #[test]
    fn a2b_b2a_round_trip_consumes_ot_generated_dabits() {
        use confium_tc::boolean_mpc::ot::preprocess_two_party;
        // a2b needs A2B_MASK_BITS planes and b2a needs Q_BITS planes of
        // 64-lane daBits; the Boolean triples cover the a2b adder/mux gates.
        let triple_words = 96usize;
        let dabit_count = (A2B_MASK_BITS + Q_BITS) * 64;
        let pp = preprocess_two_party(triple_words, dabit_count, Q).expect("ot preprocessing");
        let mut ctx_b = pp.spdz_context().expect("spdz ctx");
        let mut zq = pp.zq_context(Q).expect("zq ctx");
        let mut source = AuthDaBitSource::ot(&pp.party_dabits[0], &pp.party_dabits[1]);

        let vals: Vec<u32> = (0..64).map(|i| ((i as u32 * 73_421) + 11) % Q).collect();
        let shares = zq.authenticate_random_many(&vals).expect("auth x");
        let lanes: Vec<Vec<ZqAuth>> = (0..2).map(|p| shares[p].clone()).collect();

        let mut dabits = 0usize;
        let bits = a2b_64_auth(&lanes, &mut ctx_b, &mut zq, &mut dabits, &mut source)
            .expect("a2b with OT daBits");
        assert_eq!(dabits, A2B_MASK_BITS * 64);
        let back = b2a_64_auth(&bits, &mut ctx_b, &mut zq, &mut dabits, &mut source)
            .expect("b2a with OT daBits");
        assert_eq!(dabits, dabit_count);
        assert_eq!(source.consumed(), dabit_count);
        assert!(
            ctx_b.triples_consumed() <= triple_words,
            "a2b must run on the OT-preprocessed triples, not the trusted refill"
        );
        for (lane, &want) in vals.iter().enumerate() {
            let per_party: Vec<ZqAuth> = (0..2).map(|p| back[p][lane]).collect();
            assert_eq!(zq.open_and_record(&per_party), want, "b2a lane {lane}");
        }
        zq.verify_mac_batch()
            .expect("Z_q MAC check of round-tripped shares");

        // Exhausted pool is rejected instead of falling back to OS randomness.
        let mut used = AuthDaBitSource::ot(&pp.party_dabits[0], &pp.party_dabits[1]);
        let _ = fresh_auth_dabits(A2B_MASK_BITS, &ctx_b, &mut zq, &mut used).expect("first batch");
        let _ = fresh_auth_dabits(Q_BITS, &ctx_b, &mut zq, &mut used).expect("second batch");
        assert!(fresh_auth_dabits(1, &ctx_b, &mut zq, &mut used).is_err());
    }
}
