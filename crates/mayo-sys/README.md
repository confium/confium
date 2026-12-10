# mayo-sys

Verify-only Rust FFI bindings to the official MAYO reference
implementation ([PQCMayo/MAYO-C], Apache-2.0), vendored under
`upstream/` at a pinned revision.

This is a private `-sys` crate for [confium-verify-pqc]: it carries
the only `unsafe` in the MAYO verify path. The public API is safe;
the raw `unsafe extern` declarations are documented with their
preconditions.

The vendored C is compiled in the upstream dynamic-parameters
configuration (`MAYO_BUILD_TYPE=ref`), so all four NIST Round 3
on-ramp parameter sets share one core:

| Set | NIST category | Public key | Signature |
|-----|--------------:|-----------:|----------:|
| MAYO-1 | 1 | 1456 B | 464 B |
| MAYO-2 | 1 | 2986 B | 681 B |
| MAYO-3 | 3 | 2928 B | 239 B |
| MAYO-5 | 5 | 5554 B | 964 B |

The per-variant NIST API shims are not compiled (their
`crypto_sign_verify` symbols would collide across variants); the FFI
calls the core `mayo_verify` with each set's exported parameter
object. Signing is available in the vendored C but deliberately not
exposed.

The vendored tree's PQClean-derived SHAKE/SHA3/AES/DRBG support code
collides symbol-for-symbol with the vendored SQIsign tree
(`sqisign-sys`); `build.rs` renames every shared identifier to
`cfm_mayo_*` via `-D` so the two archives have disjoint symbol sets.
When re-vendoring, recompute the intersection (`nm -gU` over both
crates' archives) and extend the `SHARED_SYMBOLS` list.

[confium-verify-pqc]: ../confium-verify-pqc/
[PQCMayo/MAYO-C]: https://github.com/PQCMayo/MAYO-C
