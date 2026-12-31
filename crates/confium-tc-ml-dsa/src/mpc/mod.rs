//! Full-MPC threshold ML-DSA (`#628` research prototype).
//!
//! Unlike the five-round masked-aggregation protocol in [`crate::sign`] and
//! the TALUS one-round protocol in [`crate::talus`] — both of which reveal
//! `w`, `c·s2` and `c·t0` to the aggregating participant — this module keeps
//! every secret intermediate secret-shared and evaluates the FIPS 204
//! rejection predicates under Boolean MPC. The only values that leave the
//! MPC are the public signature fields (`w1`, `h`, `z`) and a single
//! acceptance bit per attempt.
//!
//! # Layers
//!
//! - `beaver` — OS-seeded preprocessing material (64-lane Boolean Beaver
//!   triples and `Z_q` daBits) modelling the offline phase.
//! - `arith` — authenticated `Z_q` additive-share layer (SPDZ `Z_q` MACs,
//!   daBit-based A2B into the Boolean SPDZ layer) used by
//!   [`sign_authenticated`].
//! - `backend` — share-type abstraction: semi-honest `u64` XOR shares
//!   (`LaneBeaverPool`) and SPDZ/TinyOT `GF(2^64)` authenticated lanes
//!   (`SpdzContext`) drive the same circuits.
//! - `circuit` — bit-sliced gates over 64-lane share words.
//! - `decompose` — `A2B`, `Decompose`, `MakeHint` and infinity-norm circuits
//!   over `Z_q = 8380417`.
//! - `signer` — the full-MPC signing driver.
//! - `dkg` — full-MPC key derivation: `t = A·s1 + s2` in the MPC layer,
//!   `Power2Round` circuit, `t1` opened and `t0` shares via authenticated B2A.
//! - `network` — the same circuits as the round-by-round `Full-MPC-ML-DSA-*`
//!   framework session schemes; every roster takes its per-attempt
//!   preprocessing from the OT stack — two-party rosters from the two-party
//!   preprocessor ([`network::preprocess_attempt_ot_two_party`], #739),
//!   three-or-more-party rosters from the n-party OT bundle
//!   ([`network::preprocess_attempt_ot_n_party`], #765) — instead of the
//!   trusted dealer.
//!
//! [`sign`] (semi-honest) and [`sign_authenticated`] (active security with
//! abort) are the entry points; the trust model, the cost model and the
//! gap to a distributed actively-secure protocol are documented in
//! `docs/FULL-MPC-RESEARCH.md` and `SECURITY.md`.

mod arith;
mod backend;
mod beaver;
mod circuit;
mod decompose;
mod dkg;
pub mod network;
mod signer;

pub use dkg::{FullMpcKeyDerivation, derive_t_from_s1_s2, keys_from_dealerless_dkg};
pub use network::{
    FullMpcMlDsa44, FullMpcMlDsa65, FullMpcMlDsa87, SCHEME_NAME_44, SCHEME_NAME_65, SCHEME_NAME_87,
    STATUS_ACCEPTED, STATUS_REJECTED, preprocess_attempt, preprocess_attempt_ot,
    preprocess_attempt_ot_n_party, preprocess_attempt_ot_two_party, sign_networked,
};
pub use signer::{MpcKeyShare, MpcSignature, sign, sign_authenticated};
