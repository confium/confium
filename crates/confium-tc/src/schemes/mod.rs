//! Built-in threshold-cryptography schemes that ship with `confium-tc`.
//!
//! Real TC schemes (FROST, GG18, …) live in plugin crates. The scheme here
//! is a deterministic mock used to exercise the full session lifecycle
//! end-to-end without any real cryptographic math.

pub mod mock;
pub mod ot_preprocessing;
pub mod spdz_and_layer;
pub mod spdz_keccak;
pub mod spdz_sha2;

pub use mock::MockTcSigScheme;
pub use ot_preprocessing::OtPreprocessing2pcScheme;
pub use spdz_and_layer::SpdzAndLayerScheme;
pub use spdz_keccak::SpdzKeccakScheme;
pub use spdz_sha2::SpdzSha2Scheme;
