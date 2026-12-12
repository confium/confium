#!/usr/bin/env python3
"""Extract ACVP conformance fixture subsets for confium-acvp.

Pulls the official NIST ACVP sample vectors (prompt + expectedResults) from
the usnistgov/ACVP-Server repository and writes compact subsets under
tests/fixtures/. Provenance (source URL + commit) is embedded in each
fixture and mirrored in manifest.json.

Usage:
    python3 tests/extract-fixtures.py --repo /path/to/ACVP-Server

The script never talks to the network; point it at a local checkout (or a
downloaded copy of gen-val/json-files) so the exact inputs stay auditable.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess

SOURCE_REPO = "https://github.com/usnistgov/ACVP-Server"
SOURCE_COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
EXTRACTED = "2026-12-10"

FILES = {
    "ml-dsa-keyGen": "ML-DSA-keyGen-FIPS204",
    "ml-dsa-sigGen": "ML-DSA-sigGen-FIPS204",
    "ml-dsa-sigVer": "ML-DSA-sigVer-FIPS204",
    "ml-kem-keyGen": "ML-KEM-keyGen-FIPS203",
    "ml-kem-encapDecap": "ML-KEM-encapDecap-FIPS203",
    "slh-dsa-keyGen": "SLH-DSA-keyGen-FIPS205",
    "slh-dsa-sigGen": "SLH-DSA-sigGen-FIPS205",
    "slh-dsa-sigVer": "SLH-DSA-sigVer-FIPS205",
}


def load(base: pathlib.Path, acvp_dir: str):
    def read(kind: str):
        return json.loads((base / acvp_dir / f"{kind}.json").read_text())

    return read("prompt"), read("expectedResults")


def group_meta(g: dict) -> dict:
    keep = (
        "tgId",
        "testType",
        "parameterSet",
        "deterministic",
        "signatureInterface",
        "preHash",
        "externalMu",
        "function",
    )
    return {k: g[k] for k in keep if k in g}


def by_tc(group_prompt: dict, group_expected: dict) -> list[dict]:
    """Pair prompt and expected test cases by tcId."""
    expected = {t["tcId"]: t for t in group_expected["tests"]}
    out = []
    for pt in group_prompt["tests"]:
        tc = expected[pt["tcId"]]
        out.append({"prompt": pt, "expected": tc})
    return out


def smallest(cases: list[dict]) -> dict:
    """The case with the shortest combined prompt payload."""
    return min(cases, key=lambda c: sum(len(v) for v in c["prompt"].values() if isinstance(v, str)))


def first_bool(cases: list[dict], want: bool) -> dict:
    return next(c for c in cases if c["expected"]["testPassed"] is want)


def write(fixtures: pathlib.Path, name: str, algorithm: str, mode: str, groups: list[dict]) -> int:
    doc = {
        "algorithm": algorithm,
        "mode": mode,
        "provenance": {
            "source": SOURCE_REPO,
            "commit": SOURCE_COMMIT,
            "path": f"gen-val/json-files/{FILES[name]}/{{prompt,expectedResults}}.json",
            "extracted": EXTRACTED,
            "note": (
                "Subset of the official NIST ACVP sample vectors. prompt fields "
                "drive the IUT; expected fields hold the published answers."
            ),
        },
        "groups": groups,
    }
    path = fixtures / f"{name}.json"
    path.write_text(json.dumps(doc, indent=1) + "\n")
    cases = sum(len(g["tests"]) for g in groups)
    print(f"{name}: {len(groups)} groups, {cases} cases, {path.stat().st_size} bytes")
    return cases


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=pathlib.Path, required=True,
                    help="Path to a checkout of usnistgov/ACVP-Server")
    ap.add_argument("--out", type=pathlib.Path, default=pathlib.Path(__file__).parent / "fixtures")
    args = ap.parse_args()
    base = args.repo / "gen-val" / "json-files"
    fixtures = args.out
    fixtures.mkdir(parents=True, exist_ok=True)

    counts: dict[str, int] = {}

    # ---- ML-DSA keyGen: seed -> pk, sk (2 cases per parameter set) ----------
    pr, ex = load(base, FILES["ml-dsa-keyGen"])
    groups = [
        {**group_meta(g), "tests": by_tc(g, eg)[:2]}
        for g, eg in zip(pr["testGroups"], ex["testGroups"])
    ]
    counts["ml-dsa-keyGen"] = write(fixtures, "ml-dsa-keyGen", "ML-DSA", "keyGen", groups)

    # ---- ML-DSA sigGen: pure (non-preHash) variants only -------------------
    pr, ex = load(base, FILES["ml-dsa-sigGen"])
    groups = []
    for g, eg in zip(pr["testGroups"], ex["testGroups"]):
        if g.get("preHash") != "pure" and "preHash" in g:
            continue
        if g.get("signatureInterface") == "internal" and g.get("deterministic") is False and g.get("externalMu"):
            continue  # mu + explicit rnd is not reachable via the crate's public API
        groups.append({**group_meta(g), "tests": [smallest(by_tc(g, eg))]})
    counts["ml-dsa-sigGen"] = write(fixtures, "ml-dsa-sigGen", "ML-DSA", "sigGen", groups)

    # ---- ML-DSA sigVer: pure variants, one pass + one fail each ------------
    pr, ex = load(base, FILES["ml-dsa-sigVer"])
    groups = []
    for g, eg in zip(pr["testGroups"], ex["testGroups"]):
        if g.get("preHash") not in (None, "pure"):
            continue
        cases = by_tc(g, eg)
        groups.append({**group_meta(g), "tests": [first_bool(cases, True), first_bool(cases, False)]})
    counts["ml-dsa-sigVer"] = write(fixtures, "ml-dsa-sigVer", "ML-DSA", "sigVer", groups)

    # ---- ML-KEM keyGen: (d, z) -> ek, dk (2 cases per parameter set) -------
    pr, ex = load(base, FILES["ml-kem-keyGen"])
    groups = [
        {**group_meta(g), "tests": by_tc(g, eg)[:2]}
        for g, eg in zip(pr["testGroups"], ex["testGroups"])
    ]
    counts["ml-kem-keyGen"] = write(fixtures, "ml-kem-keyGen", "ML-KEM", "keyGen", groups)

    # ---- ML-KEM encapDecap: encapsulation AFT + decapsulation VAL ----------
    pr, ex = load(base, FILES["ml-kem-encapDecap"])
    groups = []
    for g, eg in zip(pr["testGroups"], ex["testGroups"]):
        if g["function"] not in ("encapsulation", "decapsulation"):
            continue  # keyCheck groups are out of scope for this crate
        groups.append({**group_meta(g), "tests": by_tc(g, eg)[:2]})
    counts["ml-kem-encapDecap"] = write(fixtures, "ml-kem-encapDecap", "ML-KEM", "encapDecap", groups)

    # ---- SLH-DSA keyGen: all twelve FIPS 205 parameter sets ----------------
    pr, ex = load(base, FILES["slh-dsa-keyGen"])
    groups = [
        {**group_meta(g), "tests": by_tc(g, eg)[:2]}
        for g, eg in zip(pr["testGroups"], ex["testGroups"])
    ]
    counts["slh-dsa-keyGen"] = write(fixtures, "slh-dsa-keyGen", "SLH-DSA", "keyGen", groups)

    # ---- SLH-DSA sigGen: pure variants, all twelve sets ---------------------
    # Every pure group is reachable through the crate API: external =
    # context signing, internal = slh_sign_internal, deterministic =
    # opt_rand = PK.seed, randomized = opt_rand = additionalRandomness.
    pr, ex = load(base, FILES["slh-dsa-sigGen"])
    groups = []
    for g, eg in zip(pr["testGroups"], ex["testGroups"]):
        if g.get("preHash") not in (None, "pure"):
            continue
        groups.append({**group_meta(g), "tests": [smallest(by_tc(g, eg))]})
    counts["slh-dsa-sigGen"] = write(fixtures, "slh-dsa-sigGen", "SLH-DSA", "sigGen", groups)

    # ---- SLH-DSA sigVer: pure variants, smallest pass + smallest fail ------
    pr, ex = load(base, FILES["slh-dsa-sigVer"])
    groups = []
    for g, eg in zip(pr["testGroups"], ex["testGroups"]):
        if g.get("preHash") not in (None, "pure"):
            continue
        cases = by_tc(g, eg)

        def lightest(cases: list[dict], want: bool) -> dict:
            return min(
                (c for c in cases if c["expected"]["testPassed"] is want),
                key=lambda c: sum(
                    len(v) for v in c["prompt"].values() if isinstance(v, str)
                ),
            )

        groups.append(
            {**group_meta(g), "tests": [lightest(cases, True), lightest(cases, False)]}
        )
    counts["slh-dsa-sigVer"] = write(fixtures, "slh-dsa-sigVer", "SLH-DSA", "sigVer", groups)

    manifest = {
        "source": SOURCE_REPO,
        "commit": SOURCE_COMMIT,
        "extracted": EXTRACTED,
        "counts": counts,
    }
    (fixtures / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
    print(f"total cases: {sum(counts.values())}")


if __name__ == "__main__":
    main()
