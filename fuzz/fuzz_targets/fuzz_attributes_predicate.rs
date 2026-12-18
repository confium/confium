//! Fuzz target: attribute predicate DSL parser + evaluator.
//!
//! Parses arbitrary UTF-8 as an attribute predicate and evaluates it
//! against an empty and a synthetic signer attribute set.

#![no_main]

use confium_attributes::{SignerAttributes, evaluate, parse};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(predicate) = parse(s) else {
        return;
    };
    let _ = evaluate(&predicate, &[]);
    let signer = SignerAttributes::new();
    let _ = evaluate(&predicate, &[&signer]);
});
