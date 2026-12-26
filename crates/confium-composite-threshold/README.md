# confium-composite-threshold

> **Internal crate.** Implementation detail of the [`confium`](https://crates.io/crates/confium) package.
> Depend on `confium` instead and use `confium::composite_threshold` (feature `pki`); this crate's API is not a stable surface.

RFC 9980 composite threshold signatures (ML-DSA-87+Ed448) — assemble, split, and verify threshold-generated component signatures for Confium

Threshold-signs with both components of the OpenPGP v6 composite
algorithm `ML-DSA-87+Ed448` (RFC 9980, signature algorithm ID 31) —
ML-DSA-87 via `confium-tc-ml-dsa`, Ed448 via `confium-tc-frost-ed448` —
and multiplexes the two standard component signatures into the
RFC 9980 §5.3.1 artifact: the 114-octet Ed448 signature followed by the
4627-octet ML-DSA-87 signature.

## Installation

```sh
cargo add confium-composite-threshold
```

## Documentation

Full API documentation: https://docs.rs/confium-composite-threshold

## License

BSD-2-Clause
