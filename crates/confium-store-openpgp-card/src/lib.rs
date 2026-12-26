//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::store_openpgp_card` (feature `store-openpgp-card`); this crate's API is not a
//! stable surface.
//!
//! OpenPGP card backend (YubiKey OpenPGP applet, Nitrokey, Gnuk).
//!
//! Standards-only: uses the OpenPGP card v3+ spec. No vendor-specific
//! SDKs. All OpenPGP-compatible smartcards work.
//!
//! The OpenPGP card spec natively supports:
//! - SIG slot (signing)
//! - DEC slot (decryption)
//! - AUT slot (authentication)
//!
//! Real hardware integration is provided by the `pcsc-backend` feature,
//! which adds `PcscOpenpgpCardBackend` (via the `openpgp-card` +
//! `card-backend-pcsc` crates, which depend on PCSC). Without that
//! feature this crate provides the trait interface and an in-memory
//! mock backend for testing.
//!
//! See `TODO.roadmap/34-identity-and-hardware.md` for full spec.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod backend;
mod slot;

pub use backend::*;
pub use slot::*;

#[cfg(feature = "rnp-backend")]
mod rnp_backend;

#[cfg(feature = "rnp-backend")]
pub use rnp_backend::*;

#[cfg(feature = "pcsc-backend")]
mod pcsc_backend;

#[cfg(feature = "pcsc-backend")]
pub use pcsc_backend::*;
