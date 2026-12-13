//! Field arithmetic modulo the brainpoolP512r1 prime `p` (RFC 5639 §3.7).
//!
//! Generic Montgomery backend provided by `primefield`.
#![allow(deprecated)] // the upstream `primefield` macro calls the deprecated `bits()` spelling

use crate::U512;
use elliptic_curve::ff::PrimeField;
use elliptic_curve::ops::BatchInvert;
use elliptic_curve::subtle::{Choice, ConstantTimeEq, CtOption};

/// Constant representing the modulus serialized as hex (RFC 5639 §3.7).
const MODULUS_HEX: &str = "AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA703308717D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C68528AA6056583A48F3";

primefield::monty_field_params! {
    name: FieldParams,
    modulus: MODULUS_HEX,
    uint: U512,
    byte_order: primefield::ByteOrder::BigEndian,
    multiplicative_generator: 2,
    doc: "Montgomery parameters for brainpoolP512r1's field modulus"
}

primefield::monty_field_element! {
    name: FieldElement,
    params: FieldParams,
    uint: U512,
    doc: "Element in the brainpoolP512r1 finite field modulo p"
}

primefield::monty_field_arithmetic! {
    name: FieldElement,
    params: FieldParams,
    uint: U512
}

impl BatchInvert for FieldElement {}

#[cfg(test)]
mod tests {
    use super::{FieldElement, U512};

    primefield::test_primefield!(FieldElement, U512);
}
