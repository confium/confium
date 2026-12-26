# confium-tc-rsa

> **Internal crate.** Implementation detail of the [`confium`](https://crates.io/crates/confium) package.
> Depend on `confium` instead and use `confium::tc_rsa` (feature `threshold`); this crate's API is not a stable surface.

Shoup threshold RSA over 2048/3072/4096-bit moduli for Confium
(issues #363, #371).

## Schemes

| Name | Kind | Produces |
|---|---|---|
| `Shoup-RSA2048` / `-3072` / `-4096` | Signature | standard RSA signature |
| `Shoup-RSA2048-Dealer` / `-3072` / `-4096` | Dkg | shares of an existing key |

The dealer ceremony shares the existing private exponent `d` with an
integer Shamir polynomial and Feldman commitments; the public key and
key ID never change. Signing is one round of partial signatures
(`σ_i = m^{2 d_i} mod N`) and a Lagrange combination cleared by
`Δ = n!` with Shoup's Bezout correction. Output verifies with OpenSSL,
Botan, or any RSA implementation for PKCS#1 v1.5 and PSS over
SHA-256/384/512.

## Trust model and status

The dealer sees `(N, e, d)` at setup — run the ceremony offline and
destroy the key material (issue #368). Partial signatures are checked by
final verification; a bad partial is identified by elimination. A
non-interactive proof-of-correctness layer is future work. The scheme
signs with the documented in-process path; production deployments should
pair it with the ceremony tooling.

## License

BSD-2-Clause
