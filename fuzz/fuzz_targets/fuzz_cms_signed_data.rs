//! Fuzz target: CMS SignedData verification logic.
//!
//! Parses arbitrary JSON into `SignedData` and runs the verifier with an
//! always-Ok callback; the fuzz surface is the verifier's internal logic
//! (signer certificate resolution, signed-bytes computation), not the
//! callback's correctness.

#![no_main]

use confium_pki::cms::{SignedData, verify_signed_data};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let sd: SignedData = match serde_json::from_slice(data) {
        Ok(sd) => sd,
        Err(_) => return,
    };
    let _ = verify_signed_data(&sd, b"", |_signer_idx, _pk, _data, _sig| Ok(()));
});
