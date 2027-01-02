# confium-tc-slh-dsa

> **Internal crate.** Implementation detail of the [`confium`](https://crates.io/crates/confium) package.
> Depend on `confium` instead and use `confium::tc_slh_dsa` (feature `research`); this crate's API is not a stable surface.

Threshold SLH-DSA (FIPS 205) **research prototype** — dealer sharing of
an existing signing seed and T-of-N **controlled** signing for all
twelve FIPS 205 parameter sets (SHAKE and SHA2 families, 128/192/256
levels, `s` and `f` variants).

Standard FIPS 205 keygen/signing/verification via the RustCrypto
`slh-dsa` crate; byte-wise Shamir sharing over GF(2^8) with SHAKE256
share commitments; T-of-N threshold signing that reconstructs the seed
in memory, signs, self-verifies, and zeroizes.

**Research crate.** Its registered schemes provide T-of-N *control* (no
coalition below the threshold can sign): the combiner transiently holds
the reconstructed key during signing, and the ceremony cost is the
single-holder signing cost plus one self-verification (FIPS 205 signing
is inherently serial — FORS + hypertree; measured 1.5–2x a plain sign,
never cheaper). The crate also carries a computation-grade `mpc_prf`
threshold-PRF layer (PRAWNS/Aker-style Boolean-MPC `Keccak-f[1600]` /
`SHAKE256` and `SHA-256` / `SHA-512` circuits) for all twelve FIPS 205
parameter sets, where no party reconstructs `(SK.seed, SK.prf)`, plus the
SPDZ-authenticated `mpc_spdz_prf` layer (active security with abort on
tamper): one XMSS tree and the full signing computation (FORS + hypertree
+ `PRF_msg`) under authenticated lanes for SHAKE and SHA2 sets, and the
`xmss_session` driver that runs the top XMSS tree hash-by-hash as
`n`-party SPDZ sessions over the framework round engine —
`SPDZ-KECCAK-MPC` per Keccak permutation for the SHAKE sets and
`SPDZ-SHA2-MPC` per SHA-256 compression for the SHA2 sets. For a
two-party roster, both layers also have an OT-preprocessed path
(`SessionSponge::new_two_party_ot_for_suite`,
`mpc_spdz_prf::spdz_sign_sha2_ot_two_party`, …) covering all twelve FIPS
205 sets with no trusted preprocessor — the SHA2 sets need 4,200 OT
triples per SHA-256 compression, so that path is offline-heavy. Those
layers are a research prototype (in-process driver, trusted preprocessing
outside the two-party OT paths, not constant-time). See
[SECURITY.md](SECURITY.md) for the authoritative scope statement, the
one-time-leak analysis, and the measured cost note; the remaining
network-distributed construction is analysed in
[docs/DISTRIBUTED-FEASIBILITY.md](docs/DISTRIBUTED-FEASIBILITY.md).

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
