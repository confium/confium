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
//! - [`beaver`](crate::mpc::beaver) — OS-seeded preprocessing material (64-lane
//!   Boolean Beaver triples and `Z_q` daBits) modelling the offline phase.
//! - [`circuit`](crate::mpc::circuit) — bit-sliced gates over `u64` lanes.
//! - [`decompose`](crate::mpc::decompose) — `A2B`, `Decompose`, `MakeHint`
//!   and infinity-norm circuits over `Z_q = 8380417`.
//! - [`signer`](crate::mpc::signer) — the full-MPC signing driver.
//!
//! [`sign`] is the entry point; the trust model, the cost model and the
//! gap to a distributed actively-secure protocol are documented in
//! `docs/FULL-MPC-RESEARCH.md` and `SECURITY.md`.

mod beaver;
mod circuit;
mod decompose;
mod signer;

pub use signer::{MpcKeyShare, MpcSignature, sign};
