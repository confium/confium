# confium-cbom

> **Internal crate.** Implementation detail of the [`confium`](https://crates.io/crates/confium) package.
> Depend on `confium` instead and use `confium::cbom` (feature `cbom`); this crate's API is not a stable surface.

CycloneDX 1.6 CBOM (Cryptography Bill of Materials) scanner: inventory the
cryptographic algorithms a Rust source tree uses, aligned with CISA's
PQC-migration guidance (algorithm inventory is migration step one).

## Library

```rust
use confium_cbom::{lookup, scan_to_cbom};

// The detection table is data; each row carries OID / security-level
// metadata, and post-quantum algorithms are flagged:
assert_eq!(lookup("p256").unwrap()[0].oid, Some("1.2.840.10045.3.1.7"));

// Scanning a tree yields a CycloneDX 1.6 document:
let bom = scan_to_cbom("/path/to/rust/tree").expect("scan succeeds");
println!("{}", bom.to_json().expect("json serializes"));
```

Detection is dependency-based (v1): the scanner parses `Cargo.toml`
manifests against a data table of known crypto crates — each row carries
the asset name, standard OID where one exists, FIPS/NIST category or
classical security level, and a post-quantum flag. Multi-algorithm crates
(e.g. `sha3` → SHA-3 + SHAKE) expand to multiple entries.

## Command line

`cli::run` provides `--self` (scan the confium workspace itself), `--json`
(CycloneDX CBOM document) and `--table` (human summary) modes, intended
for adoption by `confium-cli` as a subcommand.
