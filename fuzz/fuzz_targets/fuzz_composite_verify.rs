//! Fuzz target: composite signature verification with arbitrary bytes.
//!
//! Splits the input into an Ed25519 public key, a signature and a
//! message, wraps them in a composite signature and runs verification.

#![no_main]

use confium_composite::{ComponentSignature, CompositeSignature, ED25519, ed25519_verifier};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 96 {
        return;
    }
    let (pk_bytes, rest) = data.split_at(32);
    let (sig_bytes, msg) = rest.split_at(64);

    let component = ComponentSignature {
        algorithm: ED25519.to_string(),
        public_key: pk_bytes.to_vec(),
        signature: sig_bytes.to_vec(),
    };
    let composite = CompositeSignature::new(vec![component]);

    let _ = composite.verify(msg, ed25519_verifier);
});
