"""Threshold-PQC binding tests (ML-DSA + ML-KEM).

Run with: `pytest tests/test_tc_pqc.py`

These tests exercise ``confium.tc_pqc``, which is only present when the
native module was built with the ``threshold-pqc`` Cargo feature:

    maturin develop --features threshold-pqc

When the module is absent (the default build) every test in this file
is skipped, so the suite stays green on lean builds.

All crypto is real (no mocks). ML-DSA signatures are verified through
the binding's standard FIPS 204 verifier (empty context — the same
path the WASM verifier uses); ML-KEM shared secrets are compared
against the encapsulator's value.
"""

from __future__ import annotations

import pytest

import confium

tc_pqc = getattr(confium, "tc_pqc", None)

pytestmark = pytest.mark.skipif(
    tc_pqc is None,
    reason="native module built without the threshold-pqc feature",
)

MESSAGE = b"bindings-pqc round trip"


# ---------------------------------------------------------------------------
# ML-DSA (FIPS 204)
# ---------------------------------------------------------------------------


class TestMlDsa:
    def test_generate_key_shapes(self) -> None:
        kg = tc_pqc.MlDsa.generate_key("ML-DSA-65")
        assert isinstance(kg["expanded_key"], bytes)
        assert isinstance(kg["public_key"], bytes)
        # ML-DSA-65 expanded key (rho|K|tr|s1|s2|t0) and public key sizes.
        assert len(kg["expanded_key"]) == 4032
        assert len(kg["public_key"]) == 1952

    def test_dealer_sign_verify_round_trip(self) -> None:
        kg = tc_pqc.MlDsa.generate_key("ML-DSA-65")
        out = tc_pqc.MlDsa.dealer_keygen(kg["expanded_key"], 3, 5, "ML-DSA-65")
        assert len(out["shares"]) == 5
        assert all(isinstance(s, bytes) for s in out["shares"])
        assert len(out["commitments"]) == 5
        assert all(len(c) == 32 for c in out["commitments"])
        assert len(out["commitment_digest"]) == 32
        # The aggregate public key equals the original key's.
        assert out["public_key"] == kg["public_key"]

        sig = tc_pqc.MlDsa.threshold_sign(out["shares"][:3], 3, MESSAGE, "ML-DSA-65")
        # Standard ML-DSA-65 signature size.
        assert len(sig) == 3309
        assert tc_pqc.MlDsa.verify(out["public_key"], MESSAGE, sig, "ML-DSA-65") is True

    def test_verify_rejects_wrong_message(self) -> None:
        kg = tc_pqc.MlDsa.generate_key("ML-DSA-65")
        out = tc_pqc.MlDsa.dealer_keygen(kg["expanded_key"], 2, 3, "ML-DSA-65")
        sig = tc_pqc.MlDsa.threshold_sign(out["shares"][:2], 2, MESSAGE, "ML-DSA-65")
        assert tc_pqc.MlDsa.verify(out["public_key"], b"tampered", sig, "ML-DSA-65") is False

    def test_threshold_sign_rejects_below_threshold(self) -> None:
        kg = tc_pqc.MlDsa.generate_key("ML-DSA-65")
        out = tc_pqc.MlDsa.dealer_keygen(kg["expanded_key"], 3, 5, "ML-DSA-65")
        with pytest.raises(RuntimeError):
            tc_pqc.MlDsa.threshold_sign(out["shares"][:2], 3, MESSAGE, "ML-DSA-65")

    def test_unknown_parameter_set_raises_value_error(self) -> None:
        with pytest.raises(ValueError):
            tc_pqc.MlDsa.generate_key("ML-DSA-99")

    def test_all_parameter_sets_round_trip(self) -> None:
        for name, expanded_len, public_len, sig_len in [
            ("ML-DSA-44", 2560, 1312, 2420),
            ("ML-DSA-65", 4032, 1952, 3309),
            ("ML-DSA-87", 4896, 2592, 4627),
        ]:
            kg = tc_pqc.MlDsa.generate_key(name)
            assert len(kg["expanded_key"]) == expanded_len
            assert len(kg["public_key"]) == public_len
            out = tc_pqc.MlDsa.dealer_keygen(kg["expanded_key"], 2, 3, name)
            sig = tc_pqc.MlDsa.threshold_sign(out["shares"][:2], 2, MESSAGE, name)
            assert len(sig) == sig_len
            assert tc_pqc.MlDsa.verify(out["public_key"], MESSAGE, sig, name) is True


# ---------------------------------------------------------------------------
# ML-KEM (FIPS 203)
# ---------------------------------------------------------------------------


class TestMlKem:
    def test_keygen_shapes(self) -> None:
        kp = tc_pqc.MlKem.keygen("ML-KEM-768")
        assert isinstance(kp["encapsulation_key"], bytes)
        assert isinstance(kp["decapsulation_seed"], bytes)
        assert len(kp["encapsulation_key"]) == 1184
        assert len(kp["decapsulation_seed"]) == 64  # (d, z)

    def test_dealer_encapsulate_decapsulate_round_trip(self) -> None:
        kp = tc_pqc.MlKem.keygen("ML-KEM-768")
        out = tc_pqc.MlKem.dealer_keygen(kp["decapsulation_seed"], 3, 5, "ML-KEM-768")
        assert len(out["shares"]) == 5
        # The dealer-derived encapsulation key equals the original's.
        assert out["encapsulation_key"] == kp["encapsulation_key"]

        enc = tc_pqc.MlKem.encapsulate(out["encapsulation_key"], "ML-KEM-768")
        assert len(enc["ciphertext"]) == 1088
        assert len(enc["shared_secret"]) == 32

        recovered = tc_pqc.MlKem.threshold_decapsulate(
            out["shares"][:3], 3, enc["ciphertext"]
        )
        assert recovered == enc["shared_secret"]

    def test_threshold_decapsulate_rejects_below_threshold(self) -> None:
        kp = tc_pqc.MlKem.keygen("ML-KEM-768")
        out = tc_pqc.MlKem.dealer_keygen(kp["decapsulation_seed"], 3, 5, "ML-KEM-768")
        enc = tc_pqc.MlKem.encapsulate(out["encapsulation_key"], "ML-KEM-768")
        with pytest.raises(RuntimeError):
            tc_pqc.MlKem.threshold_decapsulate(out["shares"][:2], 3, enc["ciphertext"])

    def test_all_parameter_sets_round_trip(self) -> None:
        sizes = {"ML-KEM-512": (800, 768), "ML-KEM-768": (1184, 1088), "ML-KEM-1024": (1568, 1568)}
        for name, (ek_len, ct_len) in sizes.items():
            kp = tc_pqc.MlKem.keygen(name)
            assert len(kp["encapsulation_key"]) == ek_len
            out = tc_pqc.MlKem.dealer_keygen(kp["decapsulation_seed"], 2, 3, name)
            enc = tc_pqc.MlKem.encapsulate(out["encapsulation_key"], name)
            assert len(enc["ciphertext"]) == ct_len
            recovered = tc_pqc.MlKem.threshold_decapsulate(out["shares"][:2], 2, enc["ciphertext"])
            assert recovered == enc["shared_secret"]
