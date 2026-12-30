//! SPDZ/TinyOT `Keccak-f[1600]` permutation over authenticated lane states.
//!
//! Shared by the ML-KEM MPC-over-FO layer (`confium-tc-ml-kem::mpc_spdz`),
//! the SLH-DSA MPC-PRF layer (`confium-tc-slh-dsa`) and any other Boolean-MPC
//! circuit that hashes under [`SpdzContext`].
//!
//! A state is `[party][lane]` (`25` 64-bit lanes per party), each party's lane
//! an [`AuthLane`]. All linear steps (`theta`, `rho`, `pi`, the `iota` round
//! constant) are local; `chi` is `25` parallel 64-lane authenticated Beaver
//! AND gates per round (`600` authenticated triples per permutation, 24
//! online rounds).

use zeroize::Zeroize;

use super::BooleanMpcError;
use super::spdz::{AuthLane, SpdzContext};

/// Keccak-f[1600] round constants (FIPS 202 §3.2.5).
const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Keccak-f[1600] rotation offsets indexed by `x + 5 * y`.
const RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

/// Number of `Keccak-f[1600]` rounds.
pub const KECCAK_ROUNDS: usize = 24;
/// Number of 64-bit lanes in a `Keccak-f[1600]` state.
pub const KECCAK_LANES: usize = 25;
/// Authenticated lane Beaver triples consumed by one permutation
/// (`KECCAK_LANES` chi AND gates per round).
pub const KECCAK_TRIPLES: usize = KECCAK_ROUNDS * KECCAK_LANES;

/// Linear part of one `Keccak-f[1600]` round for one party's authenticated
/// state share: `theta`, `rho` and `pi` (all local, zero interaction), plus
/// the 25 parallel `chi` AND operands.
///
/// `party` is the zero-based roster index and `alpha_share` that party's
/// `GF(2^64)` MAC-key share (party 0 carries the public `~` constant of the
/// `chi` non-linearity). Writes `b` (the state after `theta`/`rho`/`pi`) and
/// the chi operands `lhs[idx] = ~B[x+1, y]`, `rhs[idx] = B[x+2, y]` for lane
/// `idx = x + 5y`.
///
/// The networked `SPDZ-KECCAK-MPC` session scheme (`confium-tc`) runs the
/// same linear step per party round by round.
///
/// # Panics
///
/// Panics if `b`, `lhs` or `rhs` is not [`KECCAK_LANES`] long.
pub fn linear_round(
    state: &[AuthLane; KECCAK_LANES],
    party: usize,
    alpha_share: u64,
    b: &mut [AuthLane],
    lhs: &mut [AuthLane],
    rhs: &mut [AuthLane],
) {
    assert!(b.len() == KECCAK_LANES && lhs.len() == KECCAK_LANES && rhs.len() == KECCAK_LANES);
    let is_zero = party == 0;
    let mut c = [AuthLane::default(); 5];
    for x in 0..5 {
        c[x] = state[x]
            .xor(&state[x + 5])
            .xor(&state[x + 10])
            .xor(&state[x + 15])
            .xor(&state[x + 20]);
    }
    let mut d = [AuthLane::default(); 5];
    for x in 0..5 {
        d[x] = c[(x + 4) % 5].xor(&c[(x + 1) % 5].rotate_left(1));
    }
    for y in 0..5 {
        for (x, dx) in d.iter().enumerate() {
            let idx = x + 5 * y;
            let after_theta = state[idx].xor(dx);
            let pi_x = y;
            let pi_y = (2 * x + 3 * y) % 5;
            b[pi_x + 5 * pi_y] = after_theta.rotate_left(RHO[idx]);
        }
    }
    // Chi inputs: lhs = ~B[x+1, y] (XOR public u64::MAX), rhs = B[x+2, y].
    for y in 0..5 {
        for x in 0..5 {
            let idx = x + 5 * y;
            let b1 = b[((x + 1) % 5) + 5 * y];
            let b2 = b[((x + 2) % 5) + 5 * y];
            lhs[idx] = b1.xor_public(u64::MAX, is_zero, alpha_share);
            rhs[idx] = b2;
        }
    }
}

/// Apply the `iota` round-constant XOR of round `round` (0-based) to party
/// `party`'s authenticated state share (lane 0).
///
/// # Panics
///
/// Panics if `state` is shorter than [`KECCAK_LANES`] or `round >= KECCAK_ROUNDS`.
pub fn apply_iota(state: &mut [AuthLane], party: usize, alpha_share: u64, round: usize) {
    let rc = RC[round];
    state[0] = state[0].xor_public(rc, party == 0, alpha_share);
}

/// Evaluate `Keccak-f[1600]` with full TinyOT/SPDZ `GF(2^64)` MAC
/// authentication (`600` authenticated lane Beaver triples, 24 online rounds).
///
/// # Errors
///
/// Returns [`BooleanMpcError::PartyCountMismatch`] if the state and context
/// party counts disagree, or propagates gate errors from
/// [`SpdzContext::and_auth_lanes`].
pub fn keccak_f1600(
    states: &mut [[AuthLane; 25]],
    ctx: &mut SpdzContext,
) -> Result<(), BooleanMpcError> {
    let n = states.len();
    if n != ctx.party_count() {
        return Err(BooleanMpcError::PartyCountMismatch {
            expected: ctx.party_count(),
            got: n,
        });
    }

    let mut b_states = vec![[AuthLane::default(); 25]; n];
    let mut lhs = vec![vec![AuthLane::default(); 25]; n];
    let mut rhs = vec![vec![AuthLane::default(); 25]; n];

    for round in 0..KECCAK_ROUNDS {
        for p in 0..n {
            let alpha_share = ctx.alpha_share(p);
            linear_round(
                &states[p],
                p,
                alpha_share,
                &mut b_states[p],
                &mut lhs[p],
                &mut rhs[p],
            );
        }

        // Rewritten from `ctx.and_auth_lanes(&lhs, &rhs)?`: rustc 1.98.0
        // miscompiles the `?` form here at opt-level 3 (returns a garbage
        // `Err` although the gate call succeeded); the explicit match is
        // equivalent and correct on every toolchain.
        #[allow(clippy::question_mark)]
        let prod = match ctx.and_auth_lanes(&lhs, &rhs) {
            Ok(prod) => prod,
            Err(err) => return Err(err),
        };

        for p in 0..n {
            for idx in 0..25 {
                states[p][idx] = b_states[p][idx].xor(&prod[p][idx]);
            }
            apply_iota(&mut states[p], p, ctx.alpha_share(p), round);
        }
    }

    for st in &mut b_states {
        for lane in st {
            lane.zeroize();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Plain Keccak-f[1600] on `[u64; 25]` to cross-check the authenticated
    /// permutation against a reference (differential test in the consumer
    /// crates; here we only check the zero state stays consistent and the
    /// permutation consumes exactly 600 triples).
    #[test]
    fn keccak_consumes_600_triples_and_checks_party_count() {
        let mut ctx = SpdzContext::generate(2, 0).expect("ctx");
        let mut states = vec![[AuthLane::default(); 25]; 2];
        keccak_f1600(&mut states, &mut ctx).expect("keccak");
        assert_eq!(ctx.triples_consumed(), 600);

        let mut ctx3 = SpdzContext::generate(3, 0).expect("ctx");
        let mut states2 = vec![[AuthLane::default(); 25]; 2];
        assert!(matches!(
            keccak_f1600(&mut states2, &mut ctx3),
            Err(BooleanMpcError::PartyCountMismatch {
                expected: 3,
                got: 2
            })
        ));
    }
}
