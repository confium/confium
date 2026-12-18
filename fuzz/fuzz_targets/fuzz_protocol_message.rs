//! Fuzz target: coordinator protocol message decoding.
//!
//! The JSON deserializer for the coordinator wire message must reject
//! arbitrary bytes without panicking.

#![no_main]

use confium_tc::coordinator::net::ProtocolMessage;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(msg) = serde_json::from_slice::<ProtocolMessage>(data) {
        let _ = format!("{msg:?}");
    }
});
