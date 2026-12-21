//! Enterprise observability utilities: structured logging, trace correlation,
//! metric cardinality, RNG testing, zeroization audit, syslog forwarding.

#![forbid(unsafe_code)]
#![allow(missing_docs)] // tracked in issue #538 (missing_docs)
#![allow(dead_code)] // sketch data structures expose pub fields for upcoming consumers

pub mod data_structures_and_utils;
pub mod observability_and_enterprise;
