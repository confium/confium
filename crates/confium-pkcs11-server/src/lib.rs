//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::pkcs11_server` (feature `adapters`); this crate's API is not a
//! stable surface.
//!
//! PKCS#11 server dispatching to Confium threshold protocol.
//!
//! This is the Mode 2 cornerstone. Exposes the PKCS#11 API (`C_Sign`,
//! `C_Decrypt`, `C_GenerateKeyPair`, etc.) and internally dispatches
//! to threshold protocol. Existing PKCS#11 consumers (OpenSSL, OpenSSH,
//! Java KeyStore, nginx, Apache) work unchanged.
//!
//! The full PKCS#11 v3.0 surface is ~40+ functions. This crate provides
//! the dispatch layer that routes calls to a quorum coordinator; the
//! real PKCS#11 FFI shim is generated separately.
//!
//! The [`mechanism`] module maps classical PKCS#11 signature mechanisms
//! (RSA PKCS#1 v1.5 / PSS, ECDSA) and the PKCS#11 v3.2 ML-DSA signature
//! and ML-KEM decapsulation mechanisms onto Confium's threshold schemes
//! so a standard consumer sees standard signatures and KEM outputs.
//!
//! See `TODO.roadmap/28-mode2-pki-replacement.md` for full spec.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod dispatch;
pub mod mechanism;
pub mod slot;
pub mod token;

pub use dispatch::*;
pub use mechanism::*;
pub use slot::*;
pub use token::*;
