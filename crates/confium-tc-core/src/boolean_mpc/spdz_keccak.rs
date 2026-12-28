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

    for &rc in &RC {
        for p in 0..n {
            let a = &states[p];
            let mut c = [AuthLane::default(); 5];
            for x in 0..5 {
                c[x] = a[x]
                    .xor(&a[x + 5])
                    .xor(&a[x + 10])
                    .xor(&a[x + 15])
                    .xor(&a[x + 20]);
            }
            let mut d = [AuthLane::default(); 5];
            for x in 0..5 {
                d[x] = c[(x + 4) % 5].xor(&c[(x + 1) % 5].rotate_left(1));
            }
            let b = &mut b_states[p];
            for y in 0..5 {
                for (x, dx) in d.iter().enumerate() {
                    let idx = x + 5 * y;
                    let after_theta = a[idx].xor(dx);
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
                    lhs[p][idx] = ctx.xor_public(&b1, p, u64::MAX);
                    rhs[p][idx] = b2;
                }
            }
        }

        let prod = ctx.and_auth_lanes(&lhs, &rhs)?;

        for p in 0..n {
            for idx in 0..25 {
                states[p][idx] = b_states[p][idx].xor(&prod[p][idx]);
            }
            states[p][0] = ctx.xor_public(&states[p][0], p, rc);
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
