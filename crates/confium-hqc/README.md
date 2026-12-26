# confium-hqc

> **Internal crate.** Implementation detail of the [`confium`](https://crates.io/crates/confium) package.
> Depend on `confium` instead and use `confium::hqc` (feature `threshold`); this crate's API is not a stable surface.

HQC (FIPS 207) post-quantum KEM support — the standard parameter sets
HQC-128, HQC-192 and HQC-256.

HQC (Hamming Quasi-Cyclic) is the code-based KEM selected by NIST as
the alternate to ML-KEM in 2025. This crate wraps the pure-Rust
[`hqc-kem`](https://crates.io/crates/hqc-kem) implementation for
standard-artifact key generation, encapsulation and decapsulation.

Threshold sharing for HQC is a follow-on (issue #523).

```rust
use confium_hqc::{ParameterSet, decapsulate, encapsulate, keygen};

let kp = keygen(ParameterSet::Hqc128);
let (ct, ss1) = encapsulate(ParameterSet::Hqc128, &kp.encapsulation_key)?;
let ss2 = decapsulate(ParameterSet::Hqc128, &kp.decapsulation_key, &ct)?;
assert_eq!(ss1, ss2);
```

## License

BSD-2-Clause
