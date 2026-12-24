# sdith-sys

Verify-only Rust FFI bindings to the official SDitH reference
implementation ([sdith/sdith], Apache-2.0), vendored under `upstream/`
at a pinned revision (`ce7adf06476674d4ff990f378f83f9981cd6745b`).

This is a private `-sys` crate for [confium-verify-pqc]: it carries the
only `unsafe` in the SDitH verify path. The public API is safe; the raw
`unsafe extern` declarations are documented with their preconditions.

The vendored C is compiled in its portable reference-only configuration
(`ONLY_REF_IMPLEMENTATION`; no AVX2 paths), so all twelve NIST Round 3
on-ramp parameter sets share one core:

| Set | NIST category | Public key | Signature |
|-----|--------------:|-----------:|----------:|
| SDiTH-CAT1-SHORT | 1 | 70 B | 3721 B |
| SDiTH-CAT1-SHORT-CIPHERPOW | 1 | 70 B | 3721 B |
| SDiTH-CAT1-FAST | 1 | 70 B | 4914 B |
| SDiTH-CAT1-FAST-CIPHERPOW | 1 | 70 B | 4643 B |
| SDiTH-CAT3-SHORT | 3 | 98 B | 8484 B |
| SDiTH-CAT3-SHORT-CIPHERPOW | 3 | 98 B | 8484 B |
| SDiTH-CAT3-FAST | 3 | 98 B | 10852 B |
| SDiTH-CAT3-FAST-CIPHERPOW | 3 | 98 B | 10452 B |
| SDiTH-CAT5-SHORT | 5 | 132 B | 15147 B |
| SDiTH-CAT5-SHORT-CIPHERPOW | 5 | 132 B | 15147 B |
| SDiTH-CAT5-FAST | 5 | 132 B | 19144 B |
| SDiTH-CAT5-FAST-CIPHERPOW | 5 | 132 B | 19144 B |

Verification dispatches on the exported `signature_parameters` object
for each set. Signing is available in the vendored C but deliberately
not exposed — Confium's on-ramp promise is verifier-only.

[confium-verify-pqc]: ../confium-verify-pqc/
[sdith/sdith]: https://github.com/sdith/sdith
