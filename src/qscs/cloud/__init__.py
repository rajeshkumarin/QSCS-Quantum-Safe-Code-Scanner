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
from .common import SNAPSHOT_SCHEMA, gaps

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
    for p in opts.providers:
        if log:
            log(f"Collecting {p} (read-only)...")
        if p == "aws":
            snap = aws.collect(runner, opts.aws_profile, opts.aws_regions, opts.workers)
        elif p == "gcp":
            snap = gcp.collect(runner, opts.gcp_scope, opts.workers)
        else:
            snap = azure.collect(runner, opts.azure_subscription, opts.azure_tenant, opts.workers)
        path = out_dir / f"{p}.json"
        path.write_text(json.dumps(snap, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")
        failed = sum(1 for c in snap["calls"] if not c["ok"])
        if log:
            log(f"  {p}: {len(snap['calls'])} calls, {failed} not checked -> {path}")
        written.append(path)
    return written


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


def analyze(path: Path) -> tuple[list, dict]:
    findings, meta = [], {"providers": [], "not_checked": []}
    for s in load_snapshots(path):
        fs = PROVIDERS[s["provider"]].analyze(s)
        findings.extend(fs)
        g = gaps(s)
        meta["providers"].append({"provider": s["provider"], "scope": s.get("scope"),
                                  "collected_at": s.get("collected_at"), "calls": len(s.get("calls") or []),
                                  "not_checked": len(g), "findings": len(fs)})
        meta["not_checked"].extend(g)
    meta["not_checked"].sort(key=lambda g: (g["provider"] or "", g["check"] or "", g["scope"] or ""))
    return findings, meta
