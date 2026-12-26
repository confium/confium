# confium-bp512

> **Internal crate.** Implementation detail of the [`confium`](https://crates.io/crates/confium) package.
> Depend on `confium` instead and use `confium::bp512` (feature `threshold`); this crate's API is not a stable surface.

`brainpoolP512r1` (RFC 5639 §3.7) prime-order elliptic curve, pure Rust,
on the RustCrypto `elliptic-curve` stack.

Fills the 512-bit Brainpool curve gap in Confium's curve coverage
(confium#461): BSI TR-03111 ecosystems require it, and RFC 9980 OpenPGP
names it in composite algorithms (`MlKem1024Bp512`, `MlDsa87Bp512`).

## Design

- Field (`GF(p)`) and scalar (`GF(q)`) arithmetic: generic Montgomery
  backend via [`primefield`].
- Point arithmetic: [`primeorder`]'s generic prime-order implementation
  (same generation as the upstream `bp256`/`bp384` crates).
- ECDSA: the unmodified RustCrypto [`ecdsa`] crate (SHA-512 digest
  binding, RFC 6979 deterministic nonces available via `SigningKey`).
- `#![forbid(unsafe_code)]`, `#![no_std]`.

## Verification

- Scalar multiplication cross-checked against an independent pure-Python
  affine implementation over the RFC 5639 parameters (six `k·G` vectors,
  `q·G = identity`).
- Used by CMP20 threshold ECDSA (`CMP20-ECDSA-BP512`) whose signatures
  verify under the unmodified `ecdsa` verifier.

[`primefield`]: https://crates.io/crates/primefield
[`primeorder`]: https://crates.io/crates/primeorder
[`ecdsa`]: https://crates.io/crates/ecdsa
