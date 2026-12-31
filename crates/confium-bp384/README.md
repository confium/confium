# confium-bp384

> **Internal crate.** Implementation detail of the [`confium`](https://crates.io/crates/confium) package.
> Depend on `confium` instead and use `confium::bp384` (feature `threshold`); this crate's API is not a stable surface.

`brainpoolP384r1` (RFC 5639 §3.6) prime-order elliptic curve, pure Rust,
on the RustCrypto `elliptic-curve` stack.

Fills the 384-bit Brainpool curve gap (confium#768) alongside
[`confium-bp512`]. BSI TR-03111 ecosystems require the Brainpool family,
and draft-ietf-openpgp-nist-bp-comp-05 names the curve in the composite
signature scheme `ML-DSA-65+ECDSA-brainpoolP384r1` (algorithm ID 43).

## Design

- Field (`GF(p)`) and scalar (`GF(q)`) arithmetic: generic Montgomery
  backend via [`primefield`].
- Point arithmetic: [`primeorder`]'s generic prime-order implementation
  (same generation as `confium-bp512` and the upstream `bp256`/`bp384`
  crates).
- ECDSA: the unmodified RustCrypto [`ecdsa`] crate (SHA-384 digest
  binding, RFC 6979 deterministic nonces available via `SigningKey`).
- `#![forbid(unsafe_code)]`, `#![no_std]`.

## Verification

- Curve constants (p, a, b, order, generator) taken from RFC 5639 §3.6
  and cross-checked against OpenSSL's `brainpoolP384r1` group.
- Scalar multiplication cross-checked against an independent pure-Python
  affine implementation over the RFC parameters (six `k·G` vectors,
  `q·G = identity`).
- ECDSA signatures produced over this curve verify under the unmodified
  `ecdsa` verifier; DER round-trip is tested.

[`confium-bp512`]: https://crates.io/crates/confium-bp512
[`primefield`]: https://crates.io/crates/primefield
[`primeorder`]: https://crates.io/crates/primeorder
[`ecdsa`]: https://crates.io/crates/ecdsa
