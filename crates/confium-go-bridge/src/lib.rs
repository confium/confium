//! C ABI bridge backing the Go bindings (`crates/confium-go`).
//!
//! This crate builds the static library `libconfium_go.a` that the Go
//! package links via cgo. The C declarations live in
//! `crates/confium-go/include/confium_go.h`; each function in [`ffi`]
//! matches one of them.
//!
//! Return codes: `0` success, `-1` invalid threshold / party count,
//! `-2` corrupt share blob, `-3` protocol error.

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod ffi;
