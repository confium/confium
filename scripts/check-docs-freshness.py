#!/usr/bin/env python3
"""Docs freshness gate.

Fails when the documentation drifts from the workspace metadata:

1. `docs/workspace-map.mdx` must list exactly the workspace crates
   (`cargo metadata --no-deps`) — no missing crate, no stale crate name.
2. The crate-count statements in the workspace map and the core docs
   must equal the actual workspace member count.

Run locally: `python3 scripts/check-docs-freshness.py`
"""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Files that state the workspace crate count in prose.
COUNT_FILES = [
    "docs/workspace-map.mdx",
    "docs/index.mdx",
    "docs/conventions.mdx",
    "docs/develop.mdx",
    "docs/installation.mdx",
    "README.adoc",
]

WORKSPACE_MAP = "docs/workspace-map.mdx"


def workspace_members() -> set[str]:
    out = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    meta = json.loads(out)
    return {p["name"] for p in meta["packages"]}


def check_workspace_map(members: set[str]) -> list[str]:
    """The workspace map must list exactly the workspace crates."""
    errors: list[str] = []
    text = (ROOT / WORKSPACE_MAP).read_text()
    listed = set(re.findall(r"^\| `(confium(?:-[a-z0-9-]+)?)` \|", text, re.M))

    missing = sorted(members - listed)
    stale = sorted(listed - members)
    if missing:
        errors.append(f"{WORKSPACE_MAP}: crates missing from the map: {missing}")
    if stale:
        errors.append(f"{WORKSPACE_MAP}: crates listed that are not workspace members: {stale}")

    # The header comment carries the totals: <!-- N crates total, M categorized -->
    header = re.search(r"<!-- (\d+) crates total, (\d+) categorized -->", text)
    if not header:
        errors.append(f"{WORKSPACE_MAP}: missing the '<!-- N crates total, M categorized -->' header")
    else:
        total, categorized = int(header.group(1)), int(header.group(2))
        if total != len(members):
            errors.append(
                f"{WORKSPACE_MAP}: header says {total} crates total, workspace has {len(members)}"
            )
        if categorized != len(listed):
            errors.append(
                f"{WORKSPACE_MAP}: header says {categorized} categorized, map lists {len(listed)}"
            )
    return errors


def check_counts(members: set[str]) -> list[str]:
    """Every 'N crates' statement in the core docs must match the count."""
    errors: list[str] = []
    expected = len(members)
    pattern = re.compile(r"(\d+)\s+(?:workspace\s+)?crates\b")
    for rel in COUNT_FILES:
        path = ROOT / rel
        if not path.exists():
            errors.append(f"{rel}: file missing")
            continue
        for match in pattern.finditer(path.read_text()):
            found = int(match.group(1))
            if found != expected:
                line = path.read_text()[: match.start()].count("\n") + 1
                errors.append(
                    f"{rel}:{line}: says '{match.group(0)}', workspace has {expected} crates"
                )
    return errors


def main() -> int:
    members = workspace_members()
    if not members:
        print("check-docs-freshness: cargo metadata returned no packages", file=sys.stderr)
        return 1

    errors = check_workspace_map(members) + check_counts(members)
    if errors:
        print("Docs freshness gate FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print(
        f"Docs freshness gate passed: workspace map and crate counts match the "
        f"{len(members)} workspace crates."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
