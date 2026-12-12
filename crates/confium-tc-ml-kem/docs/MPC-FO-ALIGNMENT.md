# MPC-over-FO alignment analysis for `confium-tc-ml-kem`

Status: design & prototype alignment for confium/confium#417. Research
context only — this crate remains a research prototype (see
`SECURITY.md`).

## What we ship today

`confium-tc-ml-kem` ships two layers:

1. **Control-grade threshold decapsulation** (`dealer`, `session`,
   `inprocess`): dealer Shamir-shares the FIPS 203 64-byte seed `(d, z)`
   over `GF(2^8)` with domain-separated SHAKE256 commitments; a combiner
   reconstructs `(d, z)` in memory, runs standard `ml-kem` decapsulation,
   and zeroizes.
2. **MPC-over-FO primitives (`mpc_fo`)**: executable building blocks
   aligned with ePrint 2026/2220 for moving from control-grade to
   computation-grade threshold ML-KEM without revealing the decapsulation
   key `s`, the candidate message `m`, or the implicit-rejection bit `b`:
   - T-of-N Shamir-shared K-PKE linear decryption `w = v - s^T u` in the
     exact FIPS 203 ring `R_q = Z_3329[X] / (X^256 + 1)` (0 online
     rounds; `s` is never reconstructed).
   - Logarithmic-depth Beaver-triple oblivious equality `[b] = [c' == c]`
     over `GF(2)` over arbitrary ciphertext lengths (768 / 1088 / 1568 B
     for ML-KEM-512 / 768 / 1024).
   - Concurrent `K_perp` + 1-round Beaver-triple oblivious FO mux
     `[K] = [K_perp] XOR ([b] AND ([K_real] XOR [K_perp]))` so `b` is
     never revealed to any party.

## Alignment with ePrint 2026/2220 (MPC-over-FO ML-KEM)

| Stage of FIPS 203 `ML-KEM.Decaps` | Standard single-party | Control-grade (`inprocess`) | ePrint 2026/2220 MPC-over-FO | Status in `confium-tc-ml-kem` |
|---|---|---|---|---|
| Key generation | `(ek, dk=(s, ek, h, z))` | Trusted dealer shares `(d, z)` | Trusted dealer shares `s` in `R_3329` and `z` in `GF(2)^256` | `mpc_fo::share_kpke_secret` implemented |
| Step 1: `w = v - s^T u` | Local over `R_3329` | After reconstructing `(d, z)` | Local over additive/Shamir `[s]` (0 online rounds) | `mpc_fo::kpke_partial_decrypt` implemented |
| Step 2: `m' = Compress_1(w)` | Local rounding | After reconstructing `(d, z)` | Arithmetic-to-Boolean (`A2B`) conversion over `Z_3329` -> `GF(2)` | Pending (needs garbled/daBit A2B circuit) |
| Step 3: `(K', r') = G(m' || h)` | Local SHA3-512 | After reconstructing `(d, z)` | Boolean-MPC Keccak-f[1600] over `[m']` (24 rounds of Chi ANDs) | Pending (needs Boolean Keccak-f circuit) |
| Step 4: `c' = K-PKE.Enc(ek, m', r')` | Local CBD + NTT + compress | After reconstructing `(d, z)` | Boolean-to-Arithmetic (`B2A`) + linear NTT over `[r']` + A2B compress | Pending (follows Step 2/3 circuits) |
| Step 5: `K_perp = J(z || c)` | Local SHAKE256 | After reconstructing `(d, z)` | Concurrent Boolean-MPC Keccak-f[1600] over `[z]` + public `c` | Concurrent interface ready (`mpc_fo::fo_oblivious_select`) |
| Step 6: `b = (c == c')` | Constant-time byte compare | Constant-time byte compare | Logarithmic-depth Beaver AND tree over `GF(2)` (`b` never opened) | `mpc_fo::oblivious_ct_equal` implemented |
| Step 7: `K = b ? K' : K_perp` | Constant-time cmov | Constant-time cmov | 1-round Beaver mux `[K] = [K_perp] ^ ([b] & ([K'] ^ [K_perp]))` | `mpc_fo::fo_oblivious_select` implemented |

## Remaining gap to full computation-grade MPC-over-FO

Two general Boolean-MPC circuits bridge `mpc_fo`'s algebraic/FO-mux
layer to a full end-to-end computation-grade FIPS 203 `Decaps`:

1. **Boolean Keccak-f[1600] over Beaver triples** (`24 * 1600 = 38,400`
   AND gates per permutation; 24 online rounds, batched across `G`, `J`,
   and CBD XOF calls in parallel).
2. **`A2B` / `B2A` over `q = 3329`** via edaBits / daBits to convert
   between `R_3329` polynomial shares and `GF(2)` Keccak input/output
   wires (`Compress_1`, `Compress_{d_u}`, `Compress_{d_v}`, and CBD
   noise sampling).

Once those two circuits connect `kpke_partial_decrypt` to
`oblivious_ct_equal` + `fo_oblivious_select`, the combiner will never
observe `(d, z)`, `s`, `m'`, `c'`, or `b` at any point in decapsulation.

## Sources

- Threshold ML-KEM via MPC-over-FO (ePrint 2026/2220): trusted dealer,
  Beaver-triple preprocessing, concurrent `K_perp` computation with
  oblivious FO mux preserving implicit rejection (`b` never revealed).
- NIST FIPS 203 (ML-KEM standard, August 2024).
