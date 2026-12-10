"""Scan orchestration: discovery -> per-file analysis -> merge -> classify -> suppress -> baseline."""
from __future__ import annotations

import os
import re
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .catalog import SIZED_FAMILY
from .detect.certs import detect_binary_der, detect_keys
from .detect.configs import detect_configs
from .detect.deps import detect_dependencies, is_dependency_file, is_lockfile
from .detect.python_ast import analyze_python
from .detect.tokens import _DISABLE_CTX, detect_line, has_crypto_context, key_size_on_line
from .discovery import BINARY_CERT_SUFFIXES, DEFAULT_MAX_BYTES, Candidate, discover
from .lexer import language_for, split_views
from .model import CHANNEL_RANK, SEV_RANK, Finding, classify, load_profile
from .suppress import apply_baseline, apply_inline, assign_fingerprints, load_baseline, parse_inline

_SECRET_KV = re.compile(
    r"""(?i)(["']?[\w.-]*?(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|"""
    r"""client[_-]?secret|credential|auth[_-]?key|authorization|bearer)[\w.-]*["']?\s*(?:=>|[:=])\s*)(["']?)"""
    r"""([^"'\s,;}{]+)""")
_LONG_B64 = re.compile(r"[A-Za-z0-9+/=_-]{40,}")
_TEST_PATH = re.compile(
    r"(?i)(^|/)(tests?|testing|__tests__|spec|specs|testdata|test-data|test_data|fixtures?|mocks?|examples?|"
    r"samples?|demos?|benchmarks?|tests?[-_][^/]*|[^/]*[-_]tests?|test_?ca)(/|$)|(^|/)(test_[^/]*\.py|[^/]*_test\.(go|py|rb)|[^/]*\.(test|spec)\.[jt]sx?|"
    r"[^/]*Tests?\.(java|kt|cs|scala|swift)|tests?\.rs|[^/]*_tests?\.rs)$")


_IMPORT = re.compile(r"^\s*(?:import\b|from\s+[\w.]+\s+import\b|#\s*include\b|using\s+[\w.]+\s*;|require(?:_once)?\b|"
                     r"use\s+[\w:]+|extern\s+crate\b|@import\b|const\s+\w+\s*=\s*require\()")
_GO_IMPORT_LINE = re.compile(r'^\s*(?:\w+\s+)?"[\w./-]+"\s*$')
_NO_SECURITY_FLAG = re.compile(r"usedforsecurity\s*=\s*False")
_CLASSICAL_KE = {"X25519", "X448", "ECDH", "EC", "FFDH"}  # qscs: ignore[*] reason="algorithm ids used as data"


def _contextualise(findings: list[Finding], raw_lines: list[str], lang: str) -> None:
    """Lower noise: imports are inventory; classical groups next to a hybrid or inside a flagged
    pinned group list are already represented by that finding."""
    by_line: dict[int, list[Finding]] = {}
    for f in findings:
        by_line.setdefault(f.line, []).append(f)
    for ln, fs in by_line.items():
        line = raw_lines[ln - 1] if 0 < ln <= len(raw_lines) else ""
        is_import = bool(_IMPORT.match(line)) or (lang == "go" and bool(_GO_IMPORT_LINE.match(line)))
        has_hybrid = any(f.algorithm == "HYBRID-KEM" for f in fs)
        pinned = any(f.rule_id == "PQC016" for f in fs)
        if _NO_SECURITY_FLAG.search(line):
            for f in fs:
                if f.algorithm in ("MD5", "SHA-1", "MD4") and f.channel != "ast":
                    f.extras["drop"] = True
        for f in fs:
            if f.channel in ("code", "string") and is_import:
                f.extras["non_security_use"] = True
                f.tags.append("import")
            elif f.algorithm in _CLASSICAL_KE and f.channel in ("code", "pattern"):
                if has_hybrid:
                    f.extras["non_security_use"] = True
                    f.extras["note"] = "classical fallback group alongside a hybrid post-quantum group"
                elif pinned:
                    f.extras["non_security_use"] = True
                    f.extras["note"] = "covered by the PQC016 finding on this line"


_NAMING_DIGEST = re.compile(
    r"(?i)\b\w*(name|_id|id|key|cache\w*|etag|tag|slug|label\w*|job|version|revision|hash)\s*=\s*"
    r"([^\n]*\.hex(digest)?\(\)|(md5|sha1)\()")
_STRONG_CHANNELS = ("config", "certificate", "ast", "secret", "dependency")


def _file_level(findings: list[Finding], raw_lines: list[str]) -> None:
    """Hashes used only to build names are not security use; repeated bare references to an
    algorithm in one file are reported once at full severity, the rest as info."""
    for f in findings:
        if f.algorithm in ("MD5", "SHA-1", "MD4") and f.channel not in ("comment", "doc"):
            window = "\n".join(raw_lines[f.line - 1:f.line + 3])
            if _NAMING_DIGEST.search(window):
                f.extras["non_security_use"] = True
                f.extras["note"] = "digest used to derive a name or identifier"
    first: dict[tuple, int] = {}
    strong: dict[str, int] = {}
    near: dict[str, list[int]] = {}
    for f in findings:
        if f.algorithm and f.channel in _STRONG_CHANNELS:
            near.setdefault(f.algorithm, []).append(f.line)
        if f.algorithm and (f.channel in _STRONG_CHANNELS or f.param):
            strong.setdefault(f.algorithm, f.line)
    for f in sorted(findings, key=lambda x: x.line):
        if f.channel not in ("code", "string", "pattern") or f.extras.get("non_security_use"):
            continue
        if f.rule_id.startswith("DEP") or not f.algorithm:
            continue
        close = [ln for ln in near.get(f.algorithm, ()) if ln != f.line and abs(ln - f.line) <= 3]
        if close:
            f.extras["repeat_of"] = close[0]
            continue
        if f.param:
            continue
        key = (f.rule_id, f.algorithm)
        anchor = strong.get(f.algorithm)
        if anchor is not None and anchor != f.line:
            f.extras["repeat_of"] = anchor
        elif key in first:
            f.extras["repeat_of"] = first[key]
        else:
            first[key] = f.line


def redact(line: str) -> str:
    line = _SECRET_KV.sub(lambda m: m.group(1) + m.group(2) + "[REDACTED]", line)
    line = _LONG_B64.sub("[REDACTED]", line)
    return line.strip()[:240]


def is_test_path(rel: str) -> bool:
    return bool(_TEST_PATH.search(rel))


@dataclass
class FileResult:
    rel: str
    status: str                       # scanned | binary | error
    findings: list = field(default_factory=list)
    warnings: list = field(default_factory=list)


def _merge(findings: list[Finding]) -> list[Finding]:
    best: dict[tuple, int] = {}
    for f in findings:
        k = (f.line, f.rule_id)
        best[k] = min(best.get(k, 99), CHANNEL_RANK.get(f.channel, 50))
    kept = [f for f in findings if CHANNEL_RANK.get(f.channel, 50) == best[(f.line, f.rule_id)]]
    out: dict[tuple, Finding] = {}
    for f in sorted(kept, key=lambda x: (x.line, x.column)):
        k = (f.line, f.rule_id, f.algorithm, f.klass, f.match if f.channel in ("dependency", "config") else "")
        prev = out.get(k)
        if prev is None or (not prev.param and f.param):
            if prev is not None:
                f.column = min(f.column, prev.column)
            out[k] = f
    return list(out.values())


def _infer_sizes(findings: list[Finding], code_lines: list[str]) -> None:
    """Attach key sizes set on a later line (kpg.initialize(1024)) to the nearest RSA/DSA/DH finding above."""
    sized = sorted((f for f in findings if f.algorithm in SIZED_FAMILY and not f.param and f.channel not in
                    ("comment", "doc") and code_lines[f.line - 1].strip()), key=lambda f: f.line)
    if not sized:
        return
    used = {f.line for f in findings if f.algorithm in SIZED_FAMILY}
    for i, line in enumerate(code_lines, 1):
        if i in used or not line.strip():
            continue
        bits = key_size_on_line(line)
        if not bits:
            continue
        cands = [f for f in sized if 0 <= i - f.line <= 15 and not f.param]
        if cands:
            cands[-1].param = str(bits)
            cands[-1].extras["key_size_line"] = i


def analyze_file(cand: Candidate, profile_id: str) -> FileResult:
    rel = cand.rel
    try:
        raw = cand.path.read_bytes()[: cand.limit]
    except OSError as e:
        return FileResult(rel, "error", warnings=[f"{rel}: cannot read ({e.__class__.__name__})"])
    try:
        return _analyze(rel, raw, profile_id)
    except Exception as e:  # never let one file abort the scan
        return FileResult(rel, "error", warnings=[f"{rel}: analysis error ({e.__class__.__name__}: {e})"[:300]])


def _analyze(rel: str, raw: bytes, profile_id: str) -> FileResult:
    profile = load_profile(profile_id)
    suffix = os.path.splitext(rel.lower())[1]
    if b"\x00" in raw[:8192]:
        if suffix in BINARY_CERT_SUFFIXES:
            fs = detect_binary_der(raw, rel)
            for f in fs:
                f.file = rel
                classify(f, profile)
            return FileResult(rel, "scanned", fs)
        return FileResult(rel, "binary")
    text = raw.decode("utf-8", errors="replace").lstrip("﻿").replace("\r\n", "\n").replace("\r", "\n")
    raw_lines = text.split("\n")
    findings: list[Finding] = []
    work_lines = list(raw_lines)
    if "-----BEGIN" in text or "ssh-" in text or "ecdsa-sha2" in text or "PuTTY-User-Key" in text:
        kf, mask = detect_keys(text, rel)
        findings.extend(kf)
        for a, b in mask:
            for ln in range(a, min(b, len(work_lines)) + 1):
                work_lines[ln - 1] = ""
    work = "\n".join(work_lines)
    lang = language_for(rel)
    if is_dependency_file(rel):
        findings.extend(detect_dependencies(rel, text))
    comm_lines: list[str] = [""] * len(raw_lines)
    if not is_lockfile(rel):
        code, comm = split_views(work, lang)
        code_lines, comm_lines = code.split("\n"), comm.split("\n")
        doc_lines: set[int] = set()
        if lang == "python":
            res = analyze_python(text)
            if res is not None:
                findings.extend(res[0])
                doc_lines = res[1]
        allow_weak = has_crypto_context(code)
        cont_disabled = False
        is_doc = lang == "doc"
        for i, cl in enumerate(code_lines, 1):
            if not cl.strip():
                cont_disabled = False
                continue
            in_doc = i in doc_lines
            fs = detect_line(cl, i, allow_weak and not in_doc, disabled_line=cont_disabled)
            if in_doc:
                for f in fs:
                    f.channel = "doc"
            findings.extend(fs)
            if lang == "properties":
                cont_disabled = (cont_disabled or bool(_DISABLE_CTX.search(cl))) and cl.rstrip().endswith("\\")
        for i, cm in enumerate(comm_lines, 1):
            if cm.strip():
                for f in detect_line(cm, i, False):
                    f.channel = "doc" if is_doc else "comment"
                    findings.append(f)
        if not is_doc:
            findings.extend(detect_configs(code, lang, rel))
        if not (lang == "python" and doc_lines is not None and any(f.channel == "ast" for f in findings)):
            _infer_sizes(findings, [ln if not _IMPORT.match(ln) else "" for ln in code_lines])
    findings = _merge(findings)
    if is_dependency_file(rel):
        dep_lines = {f.line for f in findings if f.channel == "dependency"}
        findings = [f for f in findings if not (f.channel in ("code", "string") and f.line in dep_lines)]
    _contextualise(findings, raw_lines, lang)
    _file_level(findings, raw_lines)
    findings = [f for f in findings if not f.extras.get("drop")]
    test = is_test_path(rel)
    for f in findings:
        f.file = rel
        if not f.snippet and 0 < f.line <= len(raw_lines):
            f.snippet = redact(raw_lines[f.line - 1])
        f.match = redact(f.match)[:120]
        if test:
            f.tags.append("test")
        classify(f, profile)
    sup, missing = parse_inline(raw_lines, comm_lines)
    apply_inline(findings, sup)
    warnings = [f"{rel}:{ln}: qscs: ignore without reason=\"...\" is not honoured" for ln in missing]
    return FileResult(rel, "scanned", findings, warnings)


@dataclass
class ScanOptions:
    excludes: list = field(default_factory=list)
    exclude_paths: list = field(default_factory=list)
    max_bytes: int = DEFAULT_MAX_BYTES
    jobs: int = 0
    profile: str = "nist"
    baseline: Path | None = None
    cloud_snapshot: Path | None = None   # directory or file of qscs-cloud-snapshot/1 JSON
    code: bool = True                    # False: cloud-only run


@dataclass
class ScanResult:
    target: str
    root: Path
    profile_id: str
    profile_name: str
    findings: list
    files_scanned: int
    skipped: dict
    warnings: list
    baseline_used: bool = False
    cloud: dict | None = None

    def active(self):
        return [f for f in self.findings if f.suppressed is None]

    def to_dict(self, snippets: bool = True) -> dict:
        from collections import Counter
        act = self.active()
        return {
            "schema": "qscs-report/1",
            "tool": {"name": "QSCS", "version": __version__},
            "profile": {"id": self.profile_id, "name": self.profile_name},
            "target": self.target,
            "read_only": True,
            "summary": {
                "files_scanned": self.files_scanned,
                "files_skipped": dict(sorted(self.skipped.items())),
                "findings": len(act),
                "suppressed": len(self.findings) - len(act),
                "new_since_baseline": sum(1 for f in act if f.baseline_state == "new") if self.baseline_used else None,
                "by_severity": {s: c for s, c in sorted(Counter(f.severity for f in act).items(),
                                                       key=lambda kv: SEV_RANK[kv[0]])},
                "by_class": dict(sorted(Counter(f.klass for f in act).items())),
                "by_rule": dict(sorted(Counter(f.rule_id for f in act).items())),
            },
            "warnings": sorted(self.warnings),
            "cloud": self.cloud,
            "findings": [f.to_dict(snippets) for f in self.findings],
        }


def _jobs(n_files: int, requested: int) -> int:
    if requested and requested > 0:
        return requested
    if n_files < 200:
        return 1
    return max(1, min(8, (os.cpu_count() or 2)))


def scan(target: str | Path, opts: ScanOptions | None = None) -> ScanResult:
    opts = opts or ScanOptions()
    profile = load_profile(opts.profile)
    root = Path(target).expanduser().resolve()
    if opts.code and not root.is_dir():
        raise ValueError(f"Target is not a directory: {target}")
    if opts.code:
        cands, skipped = discover(root, opts.excludes, opts.exclude_paths, opts.max_bytes)
    else:
        cands, skipped = [], {}
    jobs = _jobs(len(cands), opts.jobs)
    if jobs == 1:
        results = [analyze_file(c, profile.id) for c in cands]
    else:
        with ProcessPoolExecutor(max_workers=jobs) as ex:
            results = list(ex.map(analyze_file, cands, [profile.id] * len(cands), chunksize=16))
    findings, warnings, scanned = [], [], 0
    skipped = dict(skipped)
    skipped["binary"] = 0
    skipped["error"] = 0
    for r in results:
        warnings.extend(r.warnings)
        if r.status == "scanned":
            scanned += 1
            findings.extend(r.findings)
        else:
            skipped[r.status] = skipped.get(r.status, 0) + 1
    cloud_meta = None
    if opts.cloud_snapshot:
        from .cloud import analyze as analyze_cloud
        cfs, cloud_meta = analyze_cloud(Path(opts.cloud_snapshot))
        for f in cfs:
            classify(f, profile)
        findings.extend(cfs)
    findings.sort(key=lambda f: f.sort_key())
    assign_fingerprints(findings)
    used = False
    if opts.baseline:
        apply_baseline(findings, load_baseline(Path(opts.baseline)))
        used = True
    return ScanResult(str(target) if opts.code else "(cloud only)", root, profile.id, profile.name, findings, scanned,
                      skipped, warnings, used, cloud_meta)
