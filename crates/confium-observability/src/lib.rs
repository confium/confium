//! **Internal implementation crate of [`confium`](https://docs.rs/confium):** depend
//! on `confium` and use `confium::observability` (feature `observability`); this crate's API is not a
//! stable surface.
//!
//! Enterprise observability utilities: structured logging, trace correlation,
//! metric cardinality, RNG testing, zeroization audit, syslog forwarding.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![allow(dead_code)] // sketch data structures expose pub fields for upcoming consumers

pub mod data_structures_and_utils;
pub mod observability_and_enterprise;
