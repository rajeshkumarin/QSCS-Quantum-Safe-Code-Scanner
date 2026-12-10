"""Inline suppressions, fingerprints and baselines."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from . import __version__

# qscs: ignore[PQC001,PQC002] reason="legacy interop, ticket SEC-123"
INLINE_RX = re.compile(r"qscs:\s*ignore\[(?P<rules>[A-Za-z0-9*,\s]*)\](?:\s*reason\s*=\s*(?:\"(?P<r1>[^\"]+)\"|"
                       r"'(?P<r2>[^']+)'|(?P<r3>\S+)))?")


def parse_inline(lines: list[str], comment_lines: list[str]) -> tuple[dict[int, list[tuple[set, str]]], list[int]]:
    """Return ({line: [(rules, reason)]}, [lines with a suppression missing its reason])."""
    sup: dict[int, list[tuple[set, str]]] = {}
    missing: list[int] = []
    for i, cline in enumerate(comment_lines, 1):
        if "qscs" not in cline:
            continue
        for m in INLINE_RX.finditer(cline):
            rules = {r.strip().upper() for r in m.group("rules").split(",") if r.strip()} or {"*"}
            reason = m.group("r1") or m.group("r2") or m.group("r3")
            if not reason:
                missing.append(i)
                continue
            sup.setdefault(i, []).append((rules, reason))
            code_part = lines[i - 1][:m.start()] if i - 1 < len(lines) else ""
            if not code_part.strip() or code_part.strip() in ("#", "//", "/*", "--", ";", "<!--", "*"):
                sup.setdefault(i + 1, []).append((rules, reason))  # comment-only line applies to the next line
    return sup, missing


def apply_inline(findings, sup) -> None:
    for f in findings:
        for rules, reason in sup.get(f.line, ()):
            if "*" in rules or f.rule_id in rules:
                f.suppressed = reason
                break


_WS = re.compile(r"\s+")


def assign_fingerprints(findings) -> None:
    """Stable across line shifts: rule, path, algorithm and normalised evidence, plus occurrence index."""
    counts: dict[str, int] = {}
    for f in sorted(findings, key=lambda x: x.sort_key()):
        evidence = _WS.sub(" ", (f.snippet or f.match).strip())
        base = hashlib.sha256("|".join([f.rule_id, f.file, f.algorithm or "", f.param or "", evidence])
                              .encode("utf-8")).hexdigest()[:24]
        n = counts.get(base, 0)
        counts[base] = n + 1
        f.fingerprint = f"{base}:{n}"


def write_baseline(findings, path: Path) -> int:
    fps = sorted({f.fingerprint for f in findings if f.suppressed is None})
    data = {"tool": "qscs", "version": __version__, "format": 1, "fingerprints": fps}
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return len(fps)


def load_baseline(path: Path) -> set[str]:
    data = json.loads(path.read_text("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("fingerprints"), list):
        raise ValueError(f"{path} is not a QSCS baseline file")
    return set(data["fingerprints"])


def apply_baseline(findings, known: set[str]) -> None:
    for f in findings:
        f.baseline_state = "unchanged" if f.fingerprint in known else "new"
