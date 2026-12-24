# confium-verify-pqc

Verify-only support for the NIST on-ramp Round 3 post-quantum
signature candidates (issue #419). On 2026-05-14 NIST advanced nine
candidates to Round 3: FAEST, HAWK, MAYO, MQOM, QR-UOV, SDitH, SNOVA,
SQIsign, and UOV.

Confium's verifier promise: accept *standard artifacts* from these
schemes even though Confium does not sign with them. This crate is
that promise — there is no signing path here, by design.

## Coverage

| Candidate | Parameter sets | Backend | Feature |
|-----------|---------------|---------|---------|
| SQIsign | `SQIsign_p324_3` (cat 1), `SQIsign_p500_27` (cat 3), `SQIsign_p664_17` (cat 5) | Vendored official reference C (`sqisign-sys`), verify-only build | `sqisign` |
| MAYO | MAYO-1, MAYO-2 (cat 1), MAYO-3 (cat 3), MAYO-5 (cat 5) | Vendored official reference C (`mayo-sys`) | `mayo` |
| SDitH | 12 sets `SDiTH-CAT{1,3,5}-{SHORT,FAST}` (+ `-CIPHERPOW`) | Vendored official reference C (`sdith-sys`) | `sdith` |
| FAEST | FAEST-128s/f, -192s/f, -256s/f, FAEST-EM-128s/f, -192s/f, -256s/f | Pure-Rust [`faest`](https://crates.io/crates/faest) 0.3 (FAEST team) | `faest` |
| FN-DSA (Falcon) | `FN-DSA-512` (cat 1), `FN-DSA-1024` (cat 5) | Pure-Rust [`fn-dsa`](https://crates.io/crates/fn-dsa) 0.4 | `fn-dsa` |
| HAWK | `HAWK-512` (cat 1) | Pure-Rust [`hawk512`](https://crates.io/crates/hawk512) 0.1 | `hawk` |
| MQOM | 18 instances (`MQOM3-L1-gf16-fast-ct`, …) | Pure-Rust [`quadric-mqom`](https://crates.io/crates/quadric-mqom) 0.2 | `mqom` |
| QR-UOV | 30 instances (`QRUOV1_Q127_L3_AES`, …) | Pure-Rust [`quadric-qruov`](https://crates.io/crates/quadric-qruov) 0.2 | `qruov` |
| SNOVA | 18 instances (`SNOVA_I_K`, …, `SNOVA_V_S_AES`) | Pure-Rust [`snova`](https://crates.io/crates/snova) 0.1 | `snova` |
| UOV | uov-Ip, uov-Is, uov-III, uov-V (classic and compressed public keys) | Pure-Rust [`quadric-uov`](https://crates.io/crates/quadric-uov) 0.3 | `uov` |

The `onramp` feature enables every on-ramp candidate above (SQIsign,
MAYO, SDitH, FAEST, HAWK, MQOM, QR-UOV, SNOVA, UOV). FN-DSA is a separate
standard-track (FIPS 206) scheme and has its own `fn-dsa` feature.

All nine Round 3 candidates are covered. The unmaintained `sqisign`
(2022) and `mayo` (2023) crates found on crates.io were deliberately
avoided in favour of the vendored official reference C.

## Usage

```rust
use confium_verify_pqc::verify_nist_round3;

let ok = verify_nist_round3("SQIsign_p324_3", &pk, &msg, &sig);
```

`true` iff the signature verifies. Unknown algorithms and
wrong-length artifacts are also `false`; use the typed per-scheme
APIs (`confium_verify_pqc::{sqisign, mayo, sdith, faest, hawk, mqom, qruov, snova, uov}`)
to distinguish failure modes.

## OIDs

NIST CSOR has not assigned algorithm OIDs to any on-ramp Round 3
candidate as of 2026-12-10. Algorithm identifiers here are the
upstream `CRYPTO_ALGNAME` strings from the submission reference code.

## Unsafe code

This crate carries `#![forbid(unsafe_code)]`. All `unsafe` is
confined to the dedicated `-sys` crates (`sqisign-sys`, `mayo-sys`,
`sdith-sys`) that vendor the upstream reference C with documented safety
invariants; the FAEST, FN-DSA, HAWK, MQOM, QR-UOV, SNOVA and UOV
paths are pure Rust end to end.

## Tests

`cargo test -p confium-verify-pqc --features onramp` runs the
known-answer tests built from the official NIST submission
`PQCsignKAT` files (`tests/vectors/`), including tampered-signature,
tampered-key, tampered-message, and truncated-signature rejection
cases; the pure-Rust backends also carry deterministic round-trip
tests.
