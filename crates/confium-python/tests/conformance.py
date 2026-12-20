"""Replay the cross-language conformance corpus (issue #452).

The runner implements the $CONFIUM_CONFORMANCE_DIR contract: read every
*.json fixture, dispatch on `scheme` to the binding's native verifier,
and assert `verified == verdict` per case. Run under the feature set
that includes `threshold-pqc` (the CI conformance step builds with it).
"""

import json
import os
from pathlib import Path

import pytest

import confium


def corpus_dir() -> Path:
    env = os.environ.get("CONFIUM_CONFORMANCE_DIR")
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[2] / "confium-conformance" / "fixtures"


def fixture_files():
    files = sorted(corpus_dir().glob("*.json"))
    assert files, (
        f"no conformance fixtures in {corpus_dir()}; run "
        "`cargo run -p confium-conformance --bin generate-conformance-fixtures` "
        "or set CONFIUM_CONFORMANCE_DIR"
    )
    return files


def verify_case(scheme: str, public_key: bytes, message: bytes, signature: bytes) -> bool:
    if scheme == "CMP20-ECDSA-P256":
        return confium.tc.Cmp20.verify(public_key, message, signature, "P-256")
    if scheme == "CMP20-ECDSA-P384":
        return confium.tc.Cmp20.verify(public_key, message, signature, "P-384")
    if scheme == "CMP20-ECDSA-BP512":
        return confium.tc.Cmp20.verify(public_key, message, signature, "BP512")
    if scheme == "CMP20-ECDSA-SECP256K1":
        return confium.tc.Cmp20.verify(public_key, message, signature, "SECP256K1")
    if scheme == "CMP20-ECDSA-P521":
        return confium.tc.Cmp20.verify(public_key, message, signature, "P-521")
    if scheme == "Threshold-ML-DSA-44":
        return confium.tc_pqc.MlDsa.verify(public_key, message, signature, "ML-DSA-44")
    if scheme == "Threshold-ML-DSA-65":
        return confium.tc_pqc.MlDsa.verify(public_key, message, signature, "ML-DSA-65")
    if scheme == "Threshold-ML-DSA-87":
        return confium.tc_pqc.MlDsa.verify(public_key, message, signature, "ML-DSA-87")
    pytest.fail(f"conformance runner has no verifier for scheme {scheme!r}")


@pytest.mark.parametrize("path", fixture_files(), ids=lambda p: p.stem)
def test_scheme_corpus(path):
    corpus = json.loads(path.read_text())
    assert corpus["schema"] == 1, f"{path.name}: unknown corpus schema"
    public_key = bytes.fromhex(corpus["public_key_hex"])
    for case in corpus["cases"]:
        message = bytes.fromhex(case["message_hex"])
        signature = bytes.fromhex(case["signature_hex"])
        got = verify_case(corpus["scheme"], public_key, message, signature)
        assert got == case["verdict"], (
            f"{corpus['scheme']} / {case['name']}: verifier returned {got}, "
            f"corpus expects {case['verdict']}"
        )
