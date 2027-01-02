//! GF(2^8) arithmetic for byte-wise Shamir sharing.
//!
//! Bytes are elements of GF(2)\[x\]/(x^8 + x^4 + x^3 + x + 1) — the same
//! field AES uses (reduction polynomial `0x11B`). Addition is XOR,
//! multiplication is carry-less with reduction, and inversion is
//! exponentiation to 254 (the multiplicative group has order 255). This
//! gives the sharing layer its information-theoretic security: for every
//! secret byte, T−1 shares are uniform and independent of it.
//!
//! All three operations are branch-free: fixed iteration counts and
//! masked selects, no secret-dependent control flow.

/// Multiply two field elements (fixed 8-step shift-and-add, branch-free).
#[must_use]
pub fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut out = 0u8;
    for _ in 0..8 {
        // XOR `a` in only when the low bit of `b` is set.
        let take = 0u8.wrapping_sub(b & 1);
        out ^= a & take;
        // Reduce by the AES polynomial when the high bit of `a` is set:
        // (a & 0x80) >> 7 is 0 or 1, multiplied by 0x1B without a branch.
        let reduce = ((a & 0x80) >> 7).wrapping_mul(0x1B);
        a = (a << 1) ^ reduce;
        b >>= 1;
    }
    out
}

/// Exponentiate: `base^exp` in the field (fixed 16-step square-and-multiply,
/// branch-free; the exponent is treated as secret).
#[must_use]
pub fn pow(mut base: u8, exp: u16) -> u8 {
    let mut acc = 1u8;
    for bit in 0..16 {
        let select = 0u8.wrapping_sub(((exp >> bit) & 1) as u8);
        let multiplied = mul(acc, base);
        acc = (acc & !select) | (multiplied & select);
        base = mul(base, base);
    }
    acc
}

/// Multiplicative inverse. Zero maps to zero (callers validate distinct
/// nonzero indices before dividing, so this arm is a safety net, not a
/// defined algebraic value).
///
/// Computed as `a^254 = a^2 · a^4 · a^8 · a^16 · a^32 · a^64 · a^128`:
/// a fixed squaring chain with no branches. `0^254 = 0` naturally, so the
/// zero case needs no branch either.
#[must_use]
pub fn inv(a: u8) -> u8 {
    let a2 = mul(a, a);
    let a4 = mul(a2, a2);
    let a8 = mul(a4, a4);
    let a16 = mul(a8, a8);
    let a32 = mul(a16, a16);
    let a64 = mul(a32, a32);
    let a128 = mul(a64, a64);
    let p64 = mul(a2, a4);
    let p128 = mul(p64, a8);
    let p256 = mul(p128, a16);
    let p512 = mul(p256, a32);
    let p1024 = mul(p512, a64);
    mul(p1024, a128)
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
        assert_eq!(inv(0), 0);
    }

    #[test]
    fn addition_is_xor() {
        assert_eq!(mul(0x00, 0xAB), 0x00);
        // a·(b ^ c) = a·b ^ a·c — linearity in the second argument.
        let (a, b, c) = (0x57u8, 0x13u8, 0x9Eu8);
        assert_eq!(mul(a, b ^ c), mul(a, b) ^ mul(a, c));
    }

    #[test]
    fn pow_matches_repeated_multiplication() {
        for base in [0u8, 1, 2, 0x57, 0xFF] {
            let mut expected = 1u8;
            for _ in 0..5 {
                expected = mul(expected, base);
            }
            assert_eq!(pow(base, 5), expected, "base = {base:#04x}");
        }
        assert_eq!(pow(0, 0), 1);
        assert_eq!(pow(0, 5), 0);
        // exp = 254 equals the inverse for every nonzero element.
        for a in 1..=255u8 {
            assert_eq!(pow(a, 254), inv(a), "a = {a:#04x}");
        }
        // The full exponent range is total.
        for a in [0u8, 1, 0x53, 0xFF] {
            let _ = pow(a, u16::MAX);
        }
    }
}
