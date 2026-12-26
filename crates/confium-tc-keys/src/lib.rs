//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::tc_keys` (feature `threshold`); this crate's API is not a
//! stable surface.
//!
//! Key lifecycle, HSM protection, and production hardening for threshold keys.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![allow(dead_code)] // Key-lifecycle structs are pub API for upcoming HSM/KMS work

pub mod hsm_protection;
pub mod integrity;
pub mod key_mgmt_and_protocols;
pub mod production_hardening;
pub mod stealth_address;
pub mod threshold_bip32;
