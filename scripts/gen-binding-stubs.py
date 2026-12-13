#!/usr/bin/env python3
"""Generate per-language API stubs and cross-language surface matrix (#457).

Scans the exported Rust binding annotations for Python (PyO3), Node (napi),
WASM (wasm-bindgen), and Ruby (magnus, when confium-ruby is present) and writes:

  docs/bindings/surface/python.pyi
  docs/bindings/surface/node.d.ts
  docs/bindings/surface/wasm.d.ts
  docs/bindings/surface/ruby.rbs        (when confium-ruby checkout is available)
  docs/bindings/api-surface.md          (cross-language surface parity matrix)

With --check, fails loudly if any committed stub or the parity matrix is stale
or if a canonical verification surface is missing from a binding without an
explicit entry in docs/bindings/surface-allowlist.json.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _ruby_repo_root() -> Path:
    """Locate the sibling `confium-ruby` checkout.

    A plain checkout keeps it beside this repository; a git worktree
    does not, so fall back to the git common directory's parent.
    """
    env = os.environ.get("CONFIUM_RUBY_DIR")
    if env:
        return Path(env)
    common = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--path-format=absolute", "--git-common-dir"],
        capture_output=True,
        text=True,
        check=False,
    )
    if common.returncode == 0:
        sibling = Path(common.stdout.strip()).parent.parent / "confium-ruby"
        if (sibling / "ext" / "confium_native" / "src").is_dir():
            return sibling
    return ROOT.parent / "confium-ruby"
CRATES = ROOT / "crates"
OUT_DIR = ROOT / "docs" / "bindings" / "surface"
MATRIX_PATH = ROOT / "docs" / "bindings" / "api-surface.md"
ALLOWLIST_PATH = ROOT / "docs" / "bindings" / "surface-allowlist.json"

# Canonical core capabilities expected across every binding unless allowlisted.
CANONICAL_SURFACES = [
    "version",
    "Cmp20.keygen",
    "Cmp20.sign",
    "Cmp20.verify",
    "Gg18.keygen",
    "Gg18.sign",
    "MlDsa.verify",
]


def balanced_braces(text: str) -> str:
    depth = 0
    for i, ch in enumerate(text):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[: i + 1]
    return text


def scan_python(src_dir: Path) -> dict[str, set[str]]:
    surfaces: dict[str, set[str]] = defaultdict(set)
    for f in sorted(src_dir.rglob("*.rs")):
        text = f.read_text(encoding="utf8")
        # Map Rust struct name -> Python class name
        py_names: dict[str, str] = {}
        for m in re.finditer(
            r'#\[pyclass(?:\([^)]*name\s*=\s*"([^"]+)"[^)]*\))?[^\]]*\]\s*(?:pub\s+)?struct\s+(\w+)',
            text,
        ):
            py_name = m.group(1) or m.group(2)
            py_names[m.group(2)] = py_name
            surfaces[py_name]
        for m in re.finditer(r"#\[pymethods\]\s*impl\s+(\w+)\s*\{", text):
            cls_name = py_names.get(m.group(1), m.group(1))
            block = balanced_braces(text[m.start() :])
            for fn in re.finditer(r"(?:pub\s+)?fn\s+(\w+)\s*(?:<[^>]*>)?\s*\(", block):
                name = fn.group(1)
                if not name.startswith("_") and name != "new":
                    surfaces[cls_name].add(name)
        for m in re.finditer(
            r"#\[pyfunction(?:\([^)]*\))?\]\s*(?:pub\s+)?fn\s+(\w+)\s*(?:<[^>]*>)?\s*\(",
            text,
        ):
            surfaces["module"].add(m.group(1))
    return surfaces


def scan_node(src_dir: Path) -> dict[str, set[str]]:
    surfaces: dict[str, set[str]] = defaultdict(set)
    for f in sorted(src_dir.rglob("*.rs")):
        text = f.read_text(encoding="utf8")
        for m in re.finditer(r"#\[napi(?:\([^)]*\))?\]\s*(?:pub\s+)?struct\s+(\w+)", text):
            surfaces[m.group(1)]
        for m in re.finditer(r"#\[napi\]\s*impl\s+(\w+)\s*\{", text):
            cls = m.group(1)
            block = balanced_braces(text[m.start() :])
            for fn in re.finditer(r"#\[napi(?:\([^)]*\))?\]\s*(?:pub\s+)?fn\s+(\w+)", block):
                surfaces[cls].add(fn.group(1))
        # Top-level #[napi] functions (outside impl blocks)
        stripped = re.sub(r"#\[napi\]\s*impl\s+\w+\s*\{.*?\n\}", "", text, flags=re.S)
        for fn in re.finditer(r"#\[napi(?:\([^)]*\))?\]\s*(?:pub\s+)?fn\s+(\w+)", stripped):
            surfaces["module"].add(fn.group(1))
    return surfaces


def scan_wasm(src_dir: Path) -> dict[str, set[str]]:
    surfaces: dict[str, set[str]] = defaultdict(set)
    for f in sorted(src_dir.rglob("*.rs")):
        text = f.read_text(encoding="utf8")
        for m in re.finditer(r"#\[wasm_bindgen(?:\([^)]*\))?\]\s*(?:pub\s+)?struct\s+(\w+)", text):
            surfaces[m.group(1)]
        for m in re.finditer(r"#\[wasm_bindgen\]\s*impl\s+(\w+)\s*\{", text):
            cls = m.group(1)
            block = balanced_braces(text[m.start() :])
            for fn in re.finditer(
                r"#\[wasm_bindgen(?:\(([^)]*)\))?\]\s*(?:pub(?:\([^)]*\))?\s+)?fn\s+(\w+)",
                block,
            ):
                attrs, rust_name = fn.group(1) or "", fn.group(2)
                js = re.search(r'js_name\s*=\s*"?(\w+)"?', attrs)
                surfaces[cls].add(js.group(1) if js else rust_name)
        stripped = re.sub(r"#\[wasm_bindgen\]\s*impl\s+\w+\s*\{.*?\n\}", "", text, flags=re.S)
        for fn in re.finditer(
            r"#\[wasm_bindgen(?:\(([^)]*)\))?\]\s*(?:pub\s+)?fn\s+(\w+)",
            stripped,
        ):
            attrs, rust_name = fn.group(1) or "", fn.group(2)
            js = re.search(r'js_name\s*=\s*"?(\w+)"?', attrs)
            surfaces["module"].add(js.group(1) if js else rust_name)
    return surfaces


def scan_ruby(src_dir: Path) -> dict[str, set[str]]:
    surfaces: dict[str, set[str]] = defaultdict(set)
    for f in sorted(src_dir.rglob("*.rs")):
        text = f.read_text(encoding="utf8")
        var_to_mod: dict[str, str] = {}
        for m in re.finditer(r'let\s+(\w+)\s*=\s*\w+\.define_module\("([^"]+)"\)\?', text):
            var_to_mod[m.group(1)] = m.group(2)
            surfaces[m.group(2)]
        for m in re.finditer(r'let\s+(\w+)\s*=\s*\w+\.define_class\("([^"]+)"', text):
            var_to_mod[m.group(1)] = m.group(2)
            surfaces[m.group(2)]
        for m in re.finditer(r'(\w+)\.define_(?:module_function|method)\(\s*"([^"]+)"', text):
            owner = var_to_mod.get(m.group(1), m.group(1))
            surfaces[owner].add(m.group(2))
    return surfaces


def render_stub(lang: str, surfaces: dict[str, set[str]]) -> str:
    if lang == "python":
        lines = [
            "# GENERATED by scripts/gen-binding-stubs.py (issue #457).",
            "# Do not hand-edit; regenerate after Rust binding surface changes.",
            "",
            "from typing import Any",
            "",
        ]
        for fn in sorted(surfaces.get("module", set())):
            lines.append(f"def {fn}(*args: Any, **kwargs: Any) -> Any: ...")
        if surfaces.get("module"):
            lines.append("")
        for cls in sorted(k for k in surfaces if k != "module"):
            lines.append(f"class {cls}:")
            methods = sorted(surfaces[cls])
            if not methods:
                lines.append("    ...")
            for m in methods:
                lines.append(f"    def {m}(self, *args: Any, **kwargs: Any) -> Any: ...")
            lines.append("")
        return "\n".join(lines)

    if lang == "ruby":
        lines = [
            "# GENERATED by scripts/gen-binding-stubs.py (issue #457).",
            "# Do not hand-edit; regenerate after Rust binding surface changes.",
            "",
            "module Confium",
        ]
        for cls in sorted(surfaces):
            lines.append(f"  module {cls}")
            for m in sorted(surfaces[cls]):
                lines.append(f"    def self.{m}: (*untyped) -> untyped")
            lines.append("  end")
        lines.append("end")
        lines.append("")
        return "\n".join(lines)

    # TypeScript (.d.ts) for node and wasm
    lines = [
        f"// GENERATED by scripts/gen-binding-stubs.py for {lang} (issue #457).",
        "// Do not hand-edit; regenerate after Rust binding surface changes.",
        "",
    ]
    for fn in sorted(surfaces.get("module", set())):
        lines.append(f"export function {fn}(...args: unknown[]): unknown;")
    if surfaces.get("module"):
        lines.append("")
    for cls in sorted(k for k in surfaces if k != "module"):
        lines.append(f"export class {cls} {{")
        for m in sorted(surfaces[cls]):
            lines.append(f"  {m}(...args: unknown[]): unknown;")
        lines.append("}")
        lines.append("")
    return "\n".join(lines)


def has_capability(lang: str, cap: str, surfaces: dict[str, set[str]]) -> bool:
    if "." not in cap:
        return cap in surfaces.get("module", set()) or any(cap in ms for ms in surfaces.values())
    cls, method = cap.split(".", 1)
    if method in surfaces.get(cls, set()):
        return True
    # WASM exposes verifier classes (EcdsaVerifier / MlDsaVerifier) + facade verify().
    if lang == "wasm":
        if cap == "Cmp20.verify" and "verify" in surfaces.get("EcdsaVerifier", set()):
            return True
        if cap == "MlDsa.verify" and "verify" in surfaces.get("MlDsaVerifier", set()):
            return True
    return False


def render_matrix(
    all_surfaces: dict[str, dict[str, set[str]]],
    allowlist: dict[str, dict[str, str]],
) -> str:
    langs = [l for l in ["python", "node", "wasm", "ruby"] if l in all_surfaces]
    header = "| Capability | " + " | ".join(langs) + " |"
    sep = "|---|" + "|".join(["---"] * len(langs)) + "|"
    lines = [
        "# Cross-language binding API surface",
        "",
        "Generated by `scripts/gen-binding-stubs.py` (issue #457). Every canonical",
        "capability must either be exposed by each binding or explicitly justified",
        "in `docs/bindings/surface-allowlist.json`.",
        "",
        header,
        sep,
    ]
    for cap in CANONICAL_SURFACES:
        cells = []
        for lang in langs:
            if has_capability(lang, cap, all_surfaces[lang]):
                cells.append("exposed")
            elif cap in allowlist.get(lang, {}):
                cells.append(f"allowlisted ({allowlist[lang][cap]})")
            else:
                cells.append("MISSING")
        lines.append(f"| `{cap}` | " + " | ".join(cells) + " |")

    lines.extend(["", "## Exported class/module counts", ""])
    lines.append("| Binding | Classes / modules | Methods / functions | Stub |")
    lines.append("|---|---:|---:|---|")
    ext_map = {"python": "python.pyi", "node": "node.d.ts", "wasm": "wasm.d.ts", "ruby": "ruby.rbs"}
    for lang in langs:
        cls_count = len([k for k in all_surfaces[lang] if k != "module"])
        fn_count = sum(len(v) for v in all_surfaces[lang].values())
        lines.append(f"| {lang} | {cls_count} | {fn_count} | `docs/bindings/surface/{ext_map[lang]}` |")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="fail on drift or un-allowlisted gaps")
    args = ap.parse_args()

    allowlist: dict[str, dict[str, str]] = {}
    if ALLOWLIST_PATH.exists():
        allowlist = json.loads(ALLOWLIST_PATH.read_text(encoding="utf8"))

    all_surfaces: dict[str, dict[str, set[str]]] = {
        "python": scan_python(CRATES / "confium-python" / "src"),
        "node": scan_node(CRATES / "confium-node" / "src"),
        "wasm": scan_wasm(CRATES / "confium-wasm" / "src"),
    }

    ruby_root = _ruby_repo_root()
    ruby_src = ruby_root / "ext" / "confium_native" / "src"
    if ruby_src.exists():
        all_surfaces["ruby"] = scan_ruby(ruby_src)

    ok = True
    # Gate 1: every canonical capability must be present OR explicitly allowlisted.
    for lang, surfaces in all_surfaces.items():
        for cap in CANONICAL_SURFACES:
            if not has_capability(lang, cap, surfaces) and cap not in allowlist.get(lang, {}):
                print(
                    f"::error::{lang} binding is missing `{cap}` — port it or add a reason to docs/bindings/surface-allowlist.json",
                    file=sys.stderr,
                )
                ok = False

    ext_map = {"python": "pyi", "node": "d.ts", "wasm": "d.ts", "ruby": "rbs"}
    for lang, surfaces in all_surfaces.items():
        target = OUT_DIR / f"{lang}.{ext_map[lang]}"
        content = render_stub(lang, surfaces)
        if args.check:
            committed = target.read_text(encoding="utf8") if target.exists() else ""
            if committed != content:
                print(
                    f"::error::{target.relative_to(ROOT)} is stale — run python3 scripts/gen-binding-stubs.py",
                    file=sys.stderr,
                )
                ok = False
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf8")
            print(f"wrote {target.relative_to(ROOT)}")

    matrix = render_matrix(all_surfaces, allowlist)
    if args.check:
        committed = MATRIX_PATH.read_text(encoding="utf8") if MATRIX_PATH.exists() else ""
        if committed != matrix:
            print(
                "::error::docs/bindings/api-surface.md is stale — run python3 scripts/gen-binding-stubs.py",
                file=sys.stderr,
            )
            ok = False
    else:
        MATRIX_PATH.parent.mkdir(parents=True, exist_ok=True)
        MATRIX_PATH.write_text(matrix, encoding="utf8")
        print(f"wrote {MATRIX_PATH.relative_to(ROOT)}")

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
