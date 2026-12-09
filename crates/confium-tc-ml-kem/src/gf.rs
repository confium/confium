//! GF(2^8) arithmetic for byte-wise Shamir sharing.
//!
//! Bytes are elements of GF(2)\[x\]/(x^8 + x^4 + x^3 + x + 1) — the same
//! field AES uses (reduction polynomial `0x11B`). Addition is XOR,
//! multiplication is carry-less with reduction, and inversion is
//! exponentiation to 254 (the multiplicative group has order 255). This
//! gives the sharing layer its information-theoretic security: for every
//! secret byte, T−1 shares are uniform and independent of it.

/// Multiply two field elements.
#[must_use]
pub fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut out = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            out ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= 0x1B;
        }
        b >>= 1;
    }
    out
}

/// Exponentiate: `base^exp` in the field.
#[must_use]
pub fn pow(mut base: u8, mut exp: u16) -> u8 {
    let mut acc = 1u8;
    while exp != 0 {
        if exp & 1 != 0 {
            acc = mul(acc, base);
        }
        base = mul(base, base);
        exp >>= 1;
    }
    acc
}

/// Multiplicative inverse. Zero maps to zero (callers validate distinct
/// nonzero indices before dividing, so this arm is a safety net, not a
/// defined algebraic value).
#[must_use]
pub fn inv(a: u8) -> u8 {
    if a == 0 { 0 } else { pow(a, 254) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_field_known_products() {
        // Classic Rijndael examples over x^8+x^4+x^3+x+1.
        assert_eq!(mul(0x57, 0x83), 0xC1);
        assert_eq!(mul(0x57, 0x13), 0xFE);
    }

    #[test]
    fn inverse_round_trips() {
        // {53}·{CA} = {01} per the AES specification.
        assert_eq!(mul(0x53, 0xCA), 0x01);
        assert_eq!(inv(0x53), 0xCA);
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 0x01, "a = {a:#04x}");
        }
    }

    #[test]
    fn addition_is_xor() {
        assert_eq!(mul(0x00, 0xAB), 0x00);
        // a·(b ^ c) = a·b ^ a·c — linearity in the second argument.
        let (a, b, c) = (0x57u8, 0x13u8, 0x9Eu8);
        assert_eq!(mul(a, b ^ c), mul(a, b) ^ mul(a, c));
    }
}
