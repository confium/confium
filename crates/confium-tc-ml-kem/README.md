# confium-tc-ml-kem

> **Internal crate.** Implementation detail of the [`confium`](https://crates.io/crates/confium) package.
> Depend on `confium` instead and use `confium::tc_ml_kem` (feature `threshold`); this crate's API is not a stable surface.

Threshold ML-KEM (FIPS 203) — dealer sharing of an existing decapsulation
seed and T-of-N **controlled** decapsulation for ML-KEM-512, ML-KEM-768,
and ML-KEM-1024.

Standard FIPS 203 keygen/encapsulation via the RustCrypto `ml-kem` crate;
byte-wise Shamir sharing over GF(2^8) with SHAKE256 share commitments;
T-of-N threshold decapsulation that reconstructs the seed in memory,
decapsulates, and zeroizes.

**Research crate.** It provides T-of-N *control* (no coalition below the
threshold can decapsulate), not T-of-N *computation* (the combiner
transiently holds the reconstructed key; MPC over the Fujisaki–Okamoto
transform is future work). See [SECURITY.md](SECURITY.md) for the
authoritative scope statement.

## Installation

```sh
cargo add confium-tc-ml-kem
```

## Documentation

Full API documentation: https://docs.rs/confium-tc-ml-kem

## License

BSD-2-Clause
