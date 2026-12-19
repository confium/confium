#![forbid(unsafe_code)]
//! `confium-benchmarks` — criterion benches for the confium hot paths.
//!
//! Run all benches:
//! ```sh
//! cargo bench -p confium-benchmarks
//! ```
//!
//! Run a single bench:
//! ```sh
//! cargo bench -p confium-benchmarks --bench composite_verify
//! ```
//!
//! HTML reports land in `target/criterion/`. Open `report/index.html`
//! to see per-iteration timings, regression detection, and outlier
//! analysis.
//!
//! The [`ct`] module is the dudect-style constant-time timing harness;
//! its example runs the timing checks:
//! ```sh
//! cargo run --release -p confium-benchmarks --example ct_timing
//! ```

pub mod ct;
