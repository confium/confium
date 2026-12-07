# confium-tc-cmp20

CMP20 threshold ECDSA over P-256 and P-384 for Confium (issues #362, #370)

## Schemes

| Name | Kind | Produces |
|---|---|---|
| `CMP20-ECDSA-P256` | Dkg | per-party share + joint P-256 key |
| `CMP20-ECDSA-P256-SIGN` | Signature | 64-byte (r, s) P-256 signature |
| `CMP20-ECDSA-P256-Dealer` | Dkg | shares of an existing P-256 scalar |
| `CMP20-ECDSA-P384` | Dkg | per-party share + joint P-384 key |
| `CMP20-ECDSA-P384-SIGN` | Signature | 96-byte (r, s) P-384 signature |
| `CMP20-ECDSA-P384-Dealer` | Dkg | shares of an existing P-384 scalar |

The dealer schemes share an existing private scalar (Feldman VSS with
the existing public key as the root commitment), so a key that
verifiers already trust becomes T-of-N without changing its public key.
The dealer sees the scalar at setup time; run the split on an air-gapped
machine and destroy the scalar afterwards (see #368 ceremony tooling).

## Verify without Confium

P-256 and P-384 signatures are standard ECDSA: verify with OpenSSL,
Botan, or any ECDSA implementation over SHA-256 (P-256) / SHA-384
(P-384).

## Documentation

Full API documentation: https://docs.rs/confium-tc-cmp20

## License

BSD-2-Clause
