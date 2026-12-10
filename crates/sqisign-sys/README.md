# sqisign-sys

Verify-only Rust FFI bindings to the official SQIsign reference
implementation ([SQISign/the-sqisign], Apache-2.0), vendored under
`upstream/` at a pinned revision.

This is a private `-sys` crate for [confium-verify-pqc]: it carries
the only `unsafe` in the Confium on-ramp verify stack. The public API
is safe; the raw `unsafe extern` declarations are documented with
their preconditions.

The vendored C is compiled verify-only (`ENABLE_SIGN` undefined) with
all three NIST Round 3 on-ramp parameter sets linked into one binary:

| Set | NIST category | Public key | Signature |
|-----|--------------:|-----------:|----------:|
| `SQIsign_p324_3` | 1 | 83 B | 200 B |
| `SQIsign_p500_27` | 3 | 129 B | 306 B |
| `SQIsign_p664_17` | 5 | 169 B | 406 B |

`build.rs` mirrors the upstream CMake `ref` build flags and include
layout (extracted from the upstream `compile_commands.json` at the
vendored revision). Per-variant symbols are namespaced
`sqisign_<variant>_ref_*` by the upstream header machinery; the
parameter-independent "generic" objects are compiled once with the
upstream `gen_` namespace.

The vendored tree's PQClean-derived SHAKE/SHA3/AES/DRBG support code
collides symbol-for-symbol with the vendored MAYO-C tree
(`mayo-sys`); `build.rs` renames every shared identifier to
`cfm_sqisign_*` via `-D` so the two archives have disjoint symbol
sets. When re-vendoring, recompute the intersection (`nm -gU` over
both crates' archives) and extend the `SHARED_SYMBOLS` list.

[confium-verify-pqc]: ../confium-verify-pqc/
[SQISign/the-sqisign]: https://github.com/SQISign/the-sqisign
