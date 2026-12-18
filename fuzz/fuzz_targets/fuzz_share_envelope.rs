//! Fuzz target: share envelope deserialization + verification.
//!
//! Exercises the ShareEnvelope JSON parser with arbitrary byte input.
//! The target must not panic on malformed JSON.

#![no_main]

use confium_tc::share_envelope::ShareEnvelope;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(envelope) = ShareEnvelope::from_bytes(data) {
        let _ = envelope.verify(b"fuzz-test-key-not-secret-1234");
    }
});
