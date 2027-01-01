//! ACVP conformance vectors for Confium's post-quantum implementations.
//!
//! The vectors and the test drivers live in `tests/`: ML-DSA (FIPS 204),
//! ML-KEM (FIPS 203), and SLH-DSA (FIPS 205) keyGen, sigGen/encapDecap and
//! sigVer cases replayed against the `ml-dsa`, `ml-kem` and `slh-dsa`
//! crates.
//!
//! This crate exposes no library API. The empty library target keeps the
//! workspace member a valid Cargo package for source filters that only carry
//! `src/` targets, such as crane's clean dummy source in the Nix build.
