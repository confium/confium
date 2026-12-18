//! Fuzz target: share envelope deserialization + verification.
//!
//! Exercises the ShareEnvelope JSON parser with arbitrary byte input.
//! The target must not panic on malformed JSON.

#![no_main]

use confium_tc::share_envelope::ShareEnvelope;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(envelope) = ShareEnvelope::from_bytes(data) {
        // The verification key is irrelevant to the parser fuzz surface
        // (it only drives the HMAC comparison path) — derive it from the
        // input rather than a hard-coded literal.
        let _ = envelope.verify(data);
    }
});
