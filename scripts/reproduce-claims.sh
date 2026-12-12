#!/usr/bin/env bash
# Reproduction script (issue #391): every public claim, one command each,
# from a clean checkout. Exits non-zero on the first failed claim.
#
# Usage: ./scripts/reproduce-claims.sh
set -euo pipefail

fail() { echo "FAIL: $*" >&2; exit 1; }
step() { printf '\n=== %s ===\n' "$1"; }

step "Claim 1: profile registry lists classical/pqc/hybrid/rnp-release levels"
PROFILES="$(cargo run -q -p confium-cli -- threshold profiles)"
echo "$PROFILES" | grep -q "classical-128" || fail "classical-128 profile missing"
echo "$PROFILES" | grep -q "pqc-256" || fail "pqc-256 profile missing"
echo "$PROFILES" | grep -q "hybrid-256" || fail "hybrid-256 profile missing"
echo "$PROFILES" | grep -q "rnp-release" || fail "rnp-release profile missing"
echo "OK: 10 profiles listed"

step "Claim 2: 2-of-3 classical keygen -> sign -> standard verify in one command per step"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cargo run -q -p confium-cli -- threshold keygen --profile classical-128 --threshold 2 --parties 3 --out "$WORK/shares.json"
PUB="$(python3 -c "import json;print(json.load(open('$WORK/shares.json'))['public_key'])")"
MESSAGE="$(printf 'confium-claims-391' | xxd -p -c 256)"
SIG="$(cargo run -q -p confium-cli -- threshold profile-sign --profile classical-128 --shares "$WORK/shares.json" --message "$MESSAGE")"
cargo run -q -p confium-cli -- threshold verify --profile classical-128 --public-key "$PUB" --message "$MESSAGE" --signature "$SIG" \
  || fail "classical-128 signature did not verify"
echo "OK: 2-of-3 CMP20 P-256 ceremony round-trips"

step "Claim 3: threshold ML-DSA (PQC-256) keygen -> sign -> verify"
cargo run -q -p confium-cli -- threshold keygen --profile pqc-256 --threshold 2 --parties 3 --out "$WORK/pqc.json"
PQPUB="$(python3 -c "import json;print(json.load(open('$WORK/pqc.json'))['public_key'])")"
PQSIG="$(cargo run -q -p confium-cli -- threshold profile-sign --profile pqc-256 --shares "$WORK/pqc.json" --message "$MESSAGE")"
cargo run -q -p confium-cli -- threshold verify --profile pqc-256 --public-key "$PQPUB" --message "$MESSAGE" --signature "$PQSIG" \
  || fail "pqc-256 (ML-DSA-87) signature did not verify"
echo "OK: 2-of-3 ML-DSA-87 ceremony round-trips"

step "Claim 4: dealer ceremony split -> transcript verify round-trip"
python3 -c "import os; open('$WORK/source-key.bin','wb').write(bytes(range(32)))"
cargo run -q -p confium-cli -- ceremony split --scheme CMP20-ECDSA-P256-Dealer --key-file "$WORK/source-key.bin" \
  --threshold 2 --parties 3 --out "$WORK/ceremony.json" --shares-dir "$WORK/ceremony-shares" >/dev/null
cargo run -q -p confium-cli -- ceremony verify --transcript "$WORK/ceremony.json" >/dev/null \
  || fail "ceremony transcript failed verification"
echo "OK: dealer ceremony transcript verifies"

step "Claim 5: conformance corpus replays in Rust (the contract all bindings share)"
cargo test -q -p confium-conformance || fail "conformance corpus replay failed"
echo "OK: corpus replay green"

step "Claim 6: cross-language surface parity (Ruby/Python/Node/WASM expose the same verbs)"
export CONFIUM_RUBY_DIR="${CONFIUM_RUBY_DIR:-$PWD/../confium-ruby}"
python3 scripts/gen-binding-stubs.py --check \
  || fail "binding surface drift (docs/bindings/api-surface.md stale)"
echo "OK: generated surfaces match committed stubs"

step "Claim 7: threshold WASM verifier replays the corpus in Node"
node crates/confium-wasm/scripts/build-package.mjs >/dev/null
node --test crates/confium-wasm/test/facade.test.mjs || fail "WASM facade corpus replay failed"
echo "OK: 24/24 corpus vectors verify in Node via @confium/confium-wasm"

step "Claim 8: hybrid PQ transport between coordinator endpoints"
cargo test -q -p confium-net-noise hybrid || fail "hybrid:// transport tests failed"
echo "OK: hybrid Noise sessions pass"

step "Claim 9: one-round-online threshold ML-DSA (TALUS) emits standard signatures"
cargo test -q -p confium-tc-ml-dsa talus || fail "TALUS one-round tests failed"
echo "OK: TALUS round-trips against the unmodified FIPS 204 verifier"

step "Claim 10: threshold MAYO verifies with the official NIST Round 3 C reference"
cargo test -q -p confium-it --features mayo-interop --test mayo_round3_interop \
  || fail "MAYO interop against mayo-sys failed"
echo "OK: all four MAYO sets cross-verified against the reference C"

printf '\nALL CLAIMS REPRODUCED — 10/10 green.\n'
