//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::cbom` (feature `cbom`); this crate's API is not a
//! stable surface.
//!
//! CBOM generation for Confium: a CycloneDX 1.6 Cryptography Bill of
//! Materials scanner for Rust source trees.
//!
//! Aligning with CISA's post-quantum cryptography migration guidance —
//! which makes establishing a cryptographic algorithm inventory the first
//! migration step — this crate walks a Rust source tree, detects
//! cryptographic primitive usage, and emits a CycloneDX 1.6 CBOM document
//! plus a human summary table. It can scan any Rust tree, including the
//! confium workspace itself (`--self`).
//!
//! # Detection scope (v1)
//!
//! Detection is **dependency-based**: the scanner reads the production
//! dependency sections (`[dependencies]` and `target.<cfg>.dependencies`)
//! of every `Cargo.toml` under the scan root, resolves renamed and
//! workspace-inherited declarations, and maps each dependency through the
//! static [`KNOWN_CRATES`] table. Source-level pattern matching of
//! primitive names is out of scope, as are `[dev-dependencies]` and
//! `[build-dependencies]` (test/build-only usage is not inventoried).
//! Adding coverage for a new crate is one table entry.
//!
//! # Output
//!
//! - [`scan_to_cbom`]: CycloneDX 1.6 CBOM JSON — see the `model` module for the
//!   schema mapping (cryptoProperties, OIDs, security levels, and the
//!   `confium:cbom:` extension properties carrying post-quantum status
//!   and provenance).
//! - [`render_table`]: human summary table.
//! - [`scan_entries`]: the raw per-manifest detections, for programmatic
//!   consumers.
//!
//! # Example
//!
//! ```no_run
//! use confium_cbom::{lookup, scan_to_cbom};
//!
//! // The detection table is data; each row carries OID / security-level
//! // metadata, and post-quantum algorithms are flagged:
//! assert_eq!(lookup("p256").unwrap()[0].oid, Some("1.2.840.10045.3.1.7"));
//! assert!(lookup("ml-dsa").unwrap()[0].pq);
//!
//! // Scanning a tree yields a CycloneDX 1.6 document:
//! let bom = scan_to_cbom("/path/to/rust/tree").expect("scan succeeds");
//! assert_eq!(bom.spec_version, "1.6");
//! println!("{}", bom.to_json().expect("json serializes"));
//! ```
//!
//! # Command line
//!
//! [`cli`] provides the command-line front end (`--self`, `--json`,
//! `--table`) for adoption by `confium-cli`; this crate ships no binary
//! target yet.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod cli;
mod error;
mod model;
mod report;
mod scanner;
mod table;

pub use cli::{CliOptions, OutputFormat, cli};
pub use error::CbomError;
pub use model::{
    AlgorithmProperties, Bom, Component, CryptoProperties, Metadata, Property, ProtocolProperties,
    Tools,
};
pub use report::{algorithm_properties, is_post_quantum, render_table};
pub use scanner::{DetectedAlgorithm, component_from, scan_entries, scan_to_cbom};
pub use table::{AssetKind, CryptoCrate, KNOWN_CRATES, lookup};
