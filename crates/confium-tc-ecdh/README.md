# confium-tc-ecdh

Threshold ECDH — dealer-based threshold Diffie-Hellman key agreement.
A trusted dealer Shamir-splits an **existing** static private scalar;
any `T` of the `N` holders run a two-round agreement against a peer's
public key and every one of them derives the **same shared secret,
byte-identical to the standard single-holder ECDH output**.

Supported groups (one feature each, all enabled by default):

| Curve | Feature | Agreement scheme | Dealer scheme | Shared secret |
|-------|---------|------------------|---------------|---------------|
| X25519 | `x25519` | `Threshold-ECDH-X25519` | `Threshold-ECDH-X25519-DEALER` | 32-byte u-coordinate |
| X448 | `x448` | `Threshold-ECDH-X448` | `Threshold-ECDH-X448-DEALER` | 56-byte u-coordinate |
| P-256 | `p256` | `Threshold-ECDH-P256` | `Threshold-ECDH-P256-DEALER` | 32-byte x-coordinate |
| P-384 | `p384` | `Threshold-ECDH-P384` | `Threshold-ECDH-P384-DEALER` | 48-byte x-coordinate |
| P-521 | `p521` | `Threshold-ECDH-P521` | `Threshold-ECDH-P521-DEALER` | 66-byte x-coordinate |

Gap table:

| Group | Status |
|-------|--------|
| X25519, X448, P-256, P-384, P-521 | Supported |
| X25519+ML-KEM-768 / X448+ML-KEM-1024 hybrid KEM | Out of scope here — compose this crate with `confium-tc-ml-kem` |

## Combiner model (per family)

- **P-256 / P-384 / P-521 — in-group combining (T-of-N computation).**
  Party `i` publishes only the partial point `Xᵢ = [xᵢ]·Y`; the combiner
  Lagrange-combines partials in the group (`Σ [λᵢ]·Xᵢ = [x]·Y` by
  linearity of scalar multiplication) and outputs the x-coordinate
  (the fixed-width left-padded encoding: 32/48/66 bytes).
  Scalar shares never leave their parties; nobody reconstructs the
  key. Shares verify against **Feldman commitments** `Cⱼ = [aⱼ]·G`
  (the CMP20 VSS approach), so tampered shares and inconsistent
  dealers are rejected at parse time.
- **X25519 / X448 — scalar combining (T-of-N control).** The
  Montgomery u-coordinate has no addition, so partial u-values cannot
  be combined. The combiner Lagrange-combines the **scalars**
  (`Σ λᵢ·xᵢ = x` in the scalar field) and runs exactly one *unclamped*
  ladder `u([x]·Y)`. Standard private keys are clamped (which
  annihilates the small-order torsion), so the dealt scalar
  `c mod ℓ` reproduces the one-shot output exactly; the combiner
  transiently holds the reconstructed scalar, exactly like
  `confium-tc-ml-kem`'s controlled decapsulation. Coefficient
  commitments are **hash-based binding digests** (SHA-512 for X25519,
  SHAKE256 for X448); blob tamper is detected by a per-party binding
  digest, but — unlike Feldman points — hash commitments cannot verify
  share membership, so a *malicious* dealer is out of scope for the
  Montgomery family.

Both combiners are tested byte-identical against the plain one-shot
libraries (`x25519-dalek`'s `x25519`, the `x448` crate, and the
`p256`/`p384`/`p521` ECDH modules) for prefix and non-prefix subsets
at 2-of-3 and 3-of-5.

## Standard-output equivalence

For every curve, the threshold output equals the single-holder output
because the DH output is a linear image of the scalar: `[x]·Y` is a
sum of `[λᵢ·xᵢ]·Y` terms (P-curves, combined in the group) or
`u([Σ λᵢ·xᵢ]·Y)` (Montgomery curves, combined in the scalar field).
Lagrange interpolation over any `T` participating indices reconstructs
`x` exactly, so the result is independent of which subset participates
and identical to a single holder holding `x`.

Peer public keys are validated (length, curve membership, low-order
rejection for the Montgomery curves). As in plain RFC 7748, the
byte-identity contract covers standard peer public keys; applications
needing contributory guarantees should authenticate the agreement
result (AEAD).

## Crate maintenance notes

- The `p521` crate (0.14) provides the P-521 arithmetic
  (`NistP521`/`Scalar` via `primefield`/`primeorder`) and the standard
  one-shot ECDH module, exactly mirroring the `p256`/`p384` crates.
  Two P-521-specific quirks are handled in-crate: the 521-bit order
  spans only 65.125 of the 66 storage bytes, so keygen rejection-samples
  until the drawn scalar is canonical (≈2⁻⁷ acceptance per draw), and
  the scalar `FieldScalar::random` re-hash path widens its entropy draw
  to the full 66-byte encoding (the 64-byte wide draw the other curves
  use would leave the top 9 bits always zero).

## Crate maintenance notes

- The `x448` crate (0.6) provides the standard RFC 7748 X448 one-shot.
  Its stable line has been dormant since 2020 (activity continues only
  as `0.14.0-pre.*` aligned with ed448-goldilocks 0.14 pre-releases).
  It is used for the standard one-shot, clamping semantics, and base
  point; scalar-field arithmetic and the threshold ladder run on
  `num-bigint` (a workspace dependency of CMP20).
- `x25519-dalek` 3 provides the standard X25519 one-shot; the scalar
  field and the unclamped ladder use `curve25519-dalek` (already in
  the workspace graph via rustls).
- The X448 finishing ladder is implemented in-crate (RFC 7748 §4,
  including the final conditional swap) because the reconstructed
  scalar c̄ is generally not clamped, and the ecosystem ladders are
  only sound for clamped (LSB-clear) scalars. It is pinned against the
  RFC 7748 §5.2 X448 test vectors.

## Installation

```sh
cargo add confium-tc-ecdh
```

## Documentation

Full API documentation: https://docs.rs/confium-tc-ecdh

## License

BSD-2-Clause
