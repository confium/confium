//! Maliciously-secure TinyOT/SPDZ `GF(2^64)` MAC layer for Boolean-MPC
//! `Keccak-f[1600]` and FO-transform openings (issue #489).
//!
//! The generic authenticated-lane layer ([`SpdzContext`], [`AuthLane`],
//! [`AuthLaneBeaverShare`], [`ActiveFaultInjection`], [`gf2_64_mul`]) and the
//! authenticated `Keccak-f[1600]` permutation live in
//! `confium_tc::boolean_mpc::{spdz, spdz_keccak}` and are re-exported here;
//! this module keeps the SHA3-512-over-MPC specialisation.
//!
//! Upgrades [`crate::mpc_keccak`] from semi-honest online security to
//! **active malicious security with abort** (`2^{-64}` soundness error):
//!
//! - Every secret-shared 64-bit lane carries per-bit information-theoretic
//!   `GF(2^64)` MAC shares (`[m_j] = [alpha] * bit_j(x)` under irreducible
//!   polynomial `X^64 + X^4 + X^3 + X + 1`, where `alpha = XOR_p alpha_p` is
//!   the secret-shared global MAC key).
//! - All linear Keccak operations (`theta`, `rho` bit rotations, `pi`, `iota`
//!   public constants) preserve the MAC invariant locally with **zero
//!   interaction** (rotating a lane permutes its 64 per-bit MACs).
//! - Every `chi` Beaver AND gate records its opened `(d_open, e_open)` values
//!   along with their authenticated MAC shares into the internal MAC transcript.
//! - Before revealing any final output (`K`), parties execute a 1-round batch
//!   Fiat-Shamir MAC check ([`SpdzContext::verify_mac_batch`]): any active
//!   single-bit corruption of ANY opened Beaver value anywhere in the circuit
//!   fails with probability `>= 1 - 2^{-64}` and aborts with
//!   [`crate::Error::MalformedShare`].

use zeroize::Zeroize;

use crate::error::Result;

pub use confium_tc::boolean_mpc::spdz::{
    ActiveFaultInjection, AuthLane, AuthLaneBeaverShare, SpdzContext, gf2_64_mul,
};

/// Evaluate `Keccak-f[1600]` with full TinyOT/SPDZ `GF(2^64)` MAC
/// authentication (`600` authenticated lane Beaver triples, 24 online rounds).
///
/// Delegates to the shared `confium-tc-core` permutation
/// (`confium_tc::boolean_mpc::spdz_keccak::keccak_f1600`).
///
/// # Errors
///
/// Propagates errors from [`SpdzContext::and_auth_lanes`].
pub fn mpc_spdz_keccak_f1600(states: &mut [[AuthLane; 25]], ctx: &mut SpdzContext) -> Result<()> {
    Ok(confium_tc::boolean_mpc::spdz_keccak::keccak_f1600(
        states, ctx,
    )?)
}

/// Evaluate authenticated Boolean-MPC `SHA3-512` over secret-shared 64-byte
/// input (e.g. `m' || H(ek)`), verify ALL `600 * 2 + 8` opened lane MACs via
/// SPDZ batch check, and return the authenticated 64-byte digest ONLY if the
/// MAC check passes.
///
/// # Errors
///
/// Returns [`crate::Error::MalformedShare`] if active tampering is detected.
pub fn mpc_spdz_sha3_512_verified(
    secret_input_64: &[u8; 64],
    ctx: &mut SpdzContext,
) -> Result<[u8; 64]> {
    let mut plain_lanes = [0u64; 8];
    for (i, chunk) in secret_input_64.as_chunks::<8>().0.iter().enumerate() {
        plain_lanes[i] = u64::from_le_bytes(*chunk);
    }
    let auth_in = ctx.authenticate_lanes(&plain_lanes)?;
    plain_lanes.zeroize();

    let n = ctx.party_count();
    let mut states = vec![[AuthLane::default(); 25]; n];
    for p in 0..n {
        states[p][..8].copy_from_slice(&auth_in[p]);
        // SHA3-512 rate = 72 bytes (9 lanes): lane 8 holds domain sep 0x06 at byte 0 and 0x80 at byte 7.
        let pad_lane: u64 = 0x06u64 | (0x80u64 << 56);
        states[p][8] = ctx.xor_public(&states[p][8], p, pad_lane);
    }

    mpc_spdz_keccak_f1600(&mut states, ctx)?;

    // Open output lanes into transcript, THEN run batch MAC check before releasing.
    let mut digest = [0u8; 64];
    for lane_idx in 0..8 {
        let shares: Vec<AuthLane> = states.iter().map(|st| st[lane_idx]).collect();
        let word = ctx.open_and_record(&shares);
        digest[lane_idx * 8..(lane_idx + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    for st in &mut states {
        for lane in st {
            lane.zeroize();
        }
    }

    ctx.verify_mac_batch()?;
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;
    use sha3::{Digest as _, Sha3_512};

    #[test]
    fn spdz_sha3_512_honest_matches_sha3_crate_bit_for_bit() {
        let mut input = [0u8; 64];
        getrandom::fill(&mut input).expect("rng");
        let expected: [u8; 64] = Sha3_512::digest(input).into();

        let mut ctx = SpdzContext::generate(3, 600).expect("spdz ctx");
        let got = mpc_spdz_sha3_512_verified(&input, &mut ctx).expect("honest spdz sha3_512");
        assert_eq!(got, expected);
    }

    #[test]
    fn spdz_detects_single_bit_active_corruption_mid_keccak_and_aborts() {
        let mut input = [0u8; 64];
        getrandom::fill(&mut input).expect("rng");

        // Flip ONE single bit in gate #317 (round 12 of Keccak-f[1600])!
        let mut ctx = SpdzContext::generate(3, 600).expect("spdz ctx");
        ctx.set_fault_injection(ActiveFaultInjection {
            target_gate: Some(317),
            flip_mask: 1u64 << 41,
            corrupt_party_mac: None,
        });
        let err = mpc_spdz_sha3_512_verified(&input, &mut ctx)
            .expect_err("single-bit active fault MUST abort SPDZ MAC check");
        assert!(
            matches!(err, Error::MacCheckFailed { .. }),
            "expected MacCheckFailed MAC abort, got {err:?}"
        );
    }
}
