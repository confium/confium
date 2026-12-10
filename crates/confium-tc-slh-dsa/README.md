# confium-tc-slh-dsa

Threshold SLH-DSA (FIPS 205) **research prototype** — dealer sharing of
an existing signing seed and T-of-N **controlled** signing for all
twelve FIPS 205 parameter sets (SHAKE and SHA2 families, 128/192/256
levels, `s` and `f` variants).

Standard FIPS 205 keygen/signing/verification via the RustCrypto
`slh-dsa` crate; byte-wise Shamir sharing over GF(2^8) with SHAKE256
share commitments; T-of-N threshold signing that reconstructs the seed
in memory, signs, self-verifies, and zeroizes.

**Research crate.** It provides T-of-N *control* (no coalition below
the threshold can sign), not T-of-N *computation*: the combiner
transiently holds the reconstructed key during signing, and the
ceremony cost is the single-holder signing cost plus one
self-verification (FIPS 205 signing is inherently serial — FORS +
hypertree; measured 1.5–2x a plain sign, never cheaper). No MPC
construction is claimed; there is effectively no threshold-SLH-DSA
literature, and this crate is the documented feasibility baseline. See
[SECURITY.md](SECURITY.md) for the authoritative scope statement, the
one-time-leak analysis, and the measured cost note.

## Installation

```sh
cargo add confium-tc-slh-dsa
```

## Documentation

Full API documentation: https://docs.rs/confium-tc-slh-dsa

## License

BSD-2-Clause

## Threshold SOTA positioning

See [docs/HAYSTACK-ALIGNMENT.md](docs/HAYSTACK-ALIGNMENT.md) for the comparison against NIST's Haystack threshold-HBS construction and the measured latency breakdown of our ceremony.
