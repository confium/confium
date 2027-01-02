# confium-tc-hqc

> **Internal crate.** Implementation detail of the [`confium`](https://crates.io/crates/confium) package.
> Depend on `confium` instead and use `confium::tc_hqc` (feature `threshold`); this crate's API is not a stable surface.

Threshold HQC (FIPS 207) — dealer sharing of an existing key-generation
seed and T-of-N **controlled** decapsulation for HQC-128, HQC-192, and
HQC-256.

Standard FIPS 207 keygen/encapsulation/decapsulation via `confium-hqc`;
byte-wise Shamir sharing over GF(2^8) of the 32-byte key-generation seed
with SHAKE256 share commitments; T-of-N threshold decapsulation that
reconstructs the seed in memory, derives the decapsulation key,
decapsulates, and zeroizes.

**Research crate.** It provides T-of-N *control* (no coalition below the
threshold can decapsulate), not T-of-N *computation* (the combiner
transiently holds the reconstructed key; there is no MPC-over-FO for
HQC). See [SECURITY.md](SECURITY.md) for the authoritative scope
statement.

## Installation

```sh
cargo add confium-tc-hqc
```

## Documentation

Full API documentation: https://docs.rs/confium-tc-hqc

## License

BSD-2-Clause
