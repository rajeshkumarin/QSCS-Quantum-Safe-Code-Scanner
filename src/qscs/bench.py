"""Accuracy benchmark over a labelled corpus.

Labels live next to the code they describe:
  * inline:  ``... // QSCS-EXPECT[PQC001,PQC016]`` on the line that must produce those rules;
  * sidecar: ``<file>.expect`` with ``<line>: RULE,RULE`` rows, for formats without comments.
Every line without a label is expected to produce no finding, so false positives count.
"""
from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path

from .engine import ScanOptions, scan

MARK = re.compile(r"QSCS-EXPECT\[([A-Z0-9, ]*)\]")


def load_expectations(root: Path) -> dict[tuple[str, int], set[str]]:
    exp: dict[tuple[str, int], set[str]] = {}
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if p.suffix == ".expect":
            target = rel[: -len(".expect")]
            for line in p.read_text("utf-8").splitlines():
                if ":" in line and not line.startswith("#"):
                    ln, rules = line.split(":", 1)
                    exp[(target, int(ln))] = {r.strip() for r in rules.split(",") if r.strip()}
            continue
        try:
            text = p.read_text("utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for i, line in enumerate(text.splitlines(), 1):
            m = MARK.search(line)
            if m:
                exp[(rel, i)] = {r.strip() for r in m.group(1).split(",") if r.strip()}
    return exp


def _lang(rel: str) -> str:
    parts = rel.split("/")
    return parts[0] if len(parts) > 1 else "root"


def run(root: Path, profile: str = "nist") -> dict:
    root = Path(root)
    exp = load_expectations(root)
    res = scan(root, ScanOptions(profile=profile))
    got: dict[tuple[str, int], set[str]] = defaultdict(set)
    for f in res.findings:
        got[(f.file, f.line)].add(f.rule_id)
    stats: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    errors = []
    for key in sorted(set(exp) | set(got)):
        e, g = exp.get(key, set()), got.get(key, set())
        s = stats[_lang(key[0])]
        tp, fp, fn = e & g, g - e, e - g
        s["tp"] += len(tp)
        s["fp"] += len(fp)
        s["fn"] += len(fn)
        for r in sorted(fp):
            errors.append(f"FP {key[0]}:{key[1]} {r}")
        for r in sorted(fn):
            errors.append(f"FN {key[0]}:{key[1]} {r}")
    total = {"tp": 0, "fp": 0, "fn": 0}
    for s in stats.values():
        for k in total:
            total[k] += s[k]
    out = {"by_group": {}, "errors": errors, "warnings": res.warnings}
    for name, s in sorted(stats.items()) + [("TOTAL", total)]:
        p = s["tp"] / (s["tp"] + s["fp"]) if s["tp"] + s["fp"] else 1.0
        r = s["tp"] / (s["tp"] + s["fn"]) if s["tp"] + s["fn"] else 1.0
        out["by_group"][name] = {**s, "precision": round(p, 4), "recall": round(r, 4)}
    return out


def render(out: dict) -> str:
    lines = [f"{'group':14} {'TP':>5} {'FP':>5} {'FN':>5} {'precision':>10} {'recall':>8}"]
    for name, s in out["by_group"].items():
        lines.append(f"{name:14} {s['tp']:>5} {s['fp']:>5} {s['fn']:>5} {s['precision']:>10.3f} {s['recall']:>8.3f}")
    if out["errors"]:
        lines.append("")
        lines.extend(out["errors"])
    return "\n".join(lines) + "\n"
