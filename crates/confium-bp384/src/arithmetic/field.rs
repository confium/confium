//! Field arithmetic modulo the brainpoolP384r1 prime `p` (RFC 5639 §3.6).
//!
//! Generic Montgomery backend provided by `primefield`.
#![allow(deprecated)] // the upstream `primefield` macro calls the deprecated `bits()` spelling

use crate::U384;
use elliptic_curve::ff::PrimeField;
use elliptic_curve::ops::BatchInvert;
use elliptic_curve::subtle::{Choice, ConstantTimeEq, CtOption};

/// Constant representing the modulus serialized as hex (RFC 5639 §3.6).
const MODULUS_HEX: &str = "8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA197FB71123ACD3A729901D1A71874700133107EC53";

primefield::monty_field_params! {
    name: FieldParams,
    modulus: MODULUS_HEX,
    uint: U384,
    byte_order: primefield::ByteOrder::BigEndian,
    multiplicative_generator: 2,
    doc: "Montgomery parameters for brainpoolP384r1's field modulus"
}

primefield::monty_field_element! {
    name: FieldElement,
    params: FieldParams,
    uint: U384,
    doc: "Element in the brainpoolP384r1 finite field modulo p"
}

primefield::monty_field_arithmetic! {
    name: FieldElement,
    params: FieldParams,
    uint: U384
}

impl BatchInvert for FieldElement {}

#[cfg(test)]
mod tests {
    use super::{FieldElement, U384};

    primefield::test_primefield!(FieldElement, U384);
}
