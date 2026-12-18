//! Fuzz target: COSE_Sign1 decoding.
//!
//! The CBOR decoder must reject arbitrary bytes without panicking.

#![no_main]

use confium_composite::cose::CoseSign1;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = CoseSign1::decode(data);
});
