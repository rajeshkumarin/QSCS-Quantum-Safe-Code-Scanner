"""Read-only cloud inventory: collect a snapshot with the provider CLIs, then analyse it offline.

    qscs cloud collect --cloud aws,gcp -o cloud-snapshot/
    qscs scan . --cloud-snapshot cloud-snapshot/
    qscs scan . --cloud aws,gcp            # collect + analyse in one run
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from . import aws, azure, gcp
from . import runner as _runner
from .common import SNAPSHOT_SCHEMA, gaps, not_offered, services_disabled

PROVIDERS = {"aws": aws, "gcp": gcp, "azure": azure}


@dataclass
class CloudOptions:
    providers: list = field(default_factory=list)
    aws_profile: str | None = None
    aws_regions: str | None = None
    gcp_scope: str | None = None
    azure_subscription: str | None = None
    azure_tenant: str | None = None
    workers: int = 8


def parse_providers(value: str | None) -> list[str]:
    out = []
    for p in (value or "").split(","):
        p = p.strip().lower()
        if not p:
            continue
        if p == "all":
            out.extend(PROVIDERS)
        elif p in PROVIDERS:
            out.append(p)
        else:
            raise ValueError(f"Unknown cloud provider '{p}'. Choose from: {', '.join(PROVIDERS)}, all")
    return list(dict.fromkeys(out))


def collect(opts: CloudOptions, out_dir: Path, runner=None, log=None) -> list[Path]:
    """Collect each provider into out_dir/<provider>.json. Never raises on cloud errors: they are recorded."""
    runner = runner or _runner.run
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    jobs = []  # (provider, label, thunk)
    for p in opts.providers:
        if p == "aws":
            profiles = _split(opts.aws_profile) or [None]
            for prof in profiles:
                jobs.append((p, prof, lambda prof=prof: aws.collect(runner, prof, opts.aws_regions, opts.workers)))
        elif p == "gcp":
            for sc in _split(opts.gcp_scope) or [None]:
                jobs.append((p, sc, lambda sc=sc: gcp.collect(runner, sc, opts.workers)))
        else:
            for sub in _split(opts.azure_subscription) or [None]:
                jobs.append((p, sub, lambda sub=sub: azure.collect(runner, sub, opts.azure_tenant, opts.workers)))
    multi = {p: sum(1 for j in jobs if j[0] == p) > 1 for p in opts.providers}
    for p, label, thunk in jobs:
        if log:
            log(f"Collecting {p}{' ' + label if label else ''} (read-only)...")
        snap = thunk()
        name = f"{p}-{_safe(label)}.json" if multi[p] and label else f"{p}.json"
        path = out_dir / name
        path.write_text(json.dumps(snap, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")
        failed = sum(1 for c in snap["calls"] if not c["ok"])
        if log:
            log(f"  {p}{' ' + label if label else ''}: {len(snap['calls'])} calls, {failed} not checked -> {path}")
        written.append(path)
    return written


def _split(v: str | None) -> list[str]:
    return [x.strip() for x in (v or "").split(",") if x.strip()]


def _safe(v: str) -> str:
    import re
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", v).strip("_")[:80]


def load_snapshots(path: Path) -> list[dict]:
    path = Path(path)
    files = sorted(path.glob("*.json")) if path.is_dir() else [path]
    snaps = []
    for f in files:
        data = json.loads(f.read_text("utf-8"))
        if data.get("schema") != SNAPSHOT_SCHEMA:
            continue
        if data.get("provider") not in PROVIDERS:
            raise ValueError(f"{f}: unknown provider {data.get('provider')!r}")
        snaps.append(data)
    if not snaps:
        raise ValueError(f"No QSCS cloud snapshot found in {path}")
    return snaps


def scope_label(s: dict) -> str:
    sc = s.get("scope") or {}
    if s.get("provider") == "aws":
        return f"{sc.get('profile') or 'default'} ({sc.get('account') or '?'})"
    if s.get("provider") == "gcp":
        return str(sc.get("scope") or "?")
    return str(sc.get("subscription") or sc.get("tenant") or "?")


def analyze(path: Path) -> tuple[list, dict]:
    findings, meta = [], {"providers": [], "not_checked": []}
    for s in load_snapshots(path):
        fs = PROVIDERS[s["provider"]].analyze(s)
        findings.extend(fs)
        g = gaps(s)
        meta["providers"].append({"provider": s["provider"], "scope": s.get("scope"), "label": scope_label(s),
                                  "collected_at": s.get("collected_at"), "calls": len(s.get("calls") or []),
                                  "not_checked": len(g), "not_offered_in_region": not_offered(s),
                                  "services_not_enabled": services_disabled(s),
                                  "findings": len(fs)})
        meta["not_checked"].extend(g)
    meta["providers"].sort(key=lambda p: (p["provider"], p["label"]))
    meta["not_checked"].sort(key=lambda g: (g["provider"] or "", g["check"] or "", g["scope"] or ""))
    return findings, meta
