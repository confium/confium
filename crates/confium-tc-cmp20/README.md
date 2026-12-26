# confium-tc-cmp20

> **Internal crate.** Implementation detail of the [`confium`](https://crates.io/crates/confium) package.
> Depend on `confium` instead and use `confium::tc_cmp20` (feature `threshold`); this crate's API is not a stable surface.

CMP20 threshold ECDSA over P-256, P-384 and P-521 for Confium (issues #362, #370)

## Schemes

| Name | Kind | Produces |
|---|---|---|
| `CMP20-ECDSA-P256` | Dkg | per-party share + joint P-256 key |
| `CMP20-ECDSA-P256-SIGN` | Signature | 64-byte (r, s) P-256 signature |
| `CMP20-ECDSA-P256-Dealer` | Dkg | shares of an existing P-256 scalar |
| `CMP20-ECDSA-P384` | Dkg | per-party share + joint P-384 key |
| `CMP20-ECDSA-P384-SIGN` | Signature | 96-byte (r, s) P-384 signature |
| `CMP20-ECDSA-P384-Dealer` | Dkg | shares of an existing P-384 scalar |
| `CMP20-ECDSA-P521` | Dkg | per-party share + joint P-521 key |
| `CMP20-ECDSA-P521-SIGN` | Signature | 132-byte (r, s) P-521 signature |
| `CMP20-ECDSA-P521-Dealer` | Dkg | shares of an existing P-521 scalar |

The dealer schemes share an existing private scalar (Feldman VSS with
the existing public key as the root commitment), so a key that
verifiers already trust becomes T-of-N without changing its public key.
The dealer sees the scalar at setup time; run the split on an air-gapped
machine and destroy the scalar afterwards (see #368 ceremony tooling).

P-521 covers the 256-bit classical security level, completing the
curve spectrum from 128-bit (P-256) upward.

## Verify without Confium

P-256, P-384 and P-521 signatures are standard ECDSA: verify with
OpenSSL, Botan, or any ECDSA implementation over SHA-256 (P-256),
SHA-384 (P-384), or SHA-512 (P-521).

## Documentation

Full API documentation: https://docs.rs/confium-tc-cmp20

## License

BSD-2-Clause
