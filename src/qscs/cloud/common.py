"""Shared snapshot and finding helpers for cloud providers."""
from __future__ import annotations

import base64
import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from functools import lru_cache
from importlib import resources

from .. import __version__
from ..catalog import SIG
from ..model import Finding
from .runner import CallResult

SNAPSHOT_SCHEMA = "qscs-cloud-snapshot/1"


@lru_cache(maxsize=1)
def policies() -> dict:
    return json.loads(resources.files("qscs").joinpath("data/cloud/policies.json").read_text("utf-8"))


class Recorder:
    """Runs commands and records every call (including failures) into the snapshot."""

    def __init__(self, provider: str, runner, workers: int = 8):
        self.provider = provider
        self.runner = runner
        self.calls: list[dict] = []
        self.workers = workers

    def call(self, key: str, argv: list[str], scope: str = "global", params: dict | None = None) -> CallResult:
        res: CallResult = self.runner(argv)
        rec = {"key": key, "scope": scope, "params": params or {}, "ok": res.ok}
        if res.ok:
            rec["data"] = res.data
        else:
            rec["error_kind"], rec["error"] = res.error_kind, res.error
        self.calls.append(rec)
        return res

    def parallel(self, fn, items):
        with ThreadPoolExecutor(max_workers=self.workers) as ex:
            return list(ex.map(fn, items))

    def snapshot(self, scope: dict) -> dict:
        calls = sorted(self.calls, key=lambda c: (c["key"], c["scope"], json.dumps(c["params"], sort_keys=True)))
        return {"schema": SNAPSHOT_SCHEMA, "provider": self.provider, "tool": {"name": "QSCS", "version": __version__},
                "collected_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
                "scope": scope, "calls": calls}


def calls(snap: dict, key: str):
    for c in snap.get("calls") or []:
        if c.get("key") == key and c.get("ok"):
            yield c


def _kind(c: dict) -> str | None:
    """Re-classify from the stored message so older snapshots benefit from classifier fixes."""
    from .runner import _classify
    k = c.get("error_kind")
    if k in ("cli-missing", "timeout") or not c.get("error"):
        return k
    new = _classify(c["error"])
    return k if new == "error" and k else new


def gaps(snap: dict) -> list[dict]:
    """Failed checks, with identical failures (same check, scope and reason) grouped and counted."""
    grouped: dict = {}
    for c in snap.get("calls") or []:
        if c.get("ok") or (c.get("params") or {}).get("superseded"):
            continue
        kind = _kind(c)
        if kind in ("not-in-region", "service-disabled"):
            continue
        key = (c.get("key"), c.get("scope"), kind)
        g = grouped.setdefault(key, {"provider": snap.get("provider"), "check": c.get("key"), "scope": c.get("scope"),
                                     "reason": kind, "detail": (c.get("error") or "")[:300], "count": 0})
        g["count"] += 1
    return list(grouped.values())


def not_offered(snap: dict) -> int:
    return sum(1 for c in snap.get("calls") or [] if not c.get("ok") and _kind(c) == "not-in-region")


def services_disabled(snap: dict) -> list[str]:
    return sorted({f"{c.get('key')} [{c.get('scope')}]" for c in snap.get("calls") or []
                   if not c.get("ok") and _kind(c) == "service-disabled"
                   and not (c.get("params") or {}).get("superseded")})


def cfind(rule: str, uri: str, snippet: str, message: str, *, provider: str, service: str, resource: str,
          algorithm: str | None = None, param: str | None = None, klass: str | None = None,
          function: str | None = None, confidence: str = "high", **extras) -> Finding:
    f = Finding(rule, uri, 0, 1, snippet[:200], snippet=snippet[:200], channel="cloud", algorithm=algorithm,
                param=param, function=function, klass=klass, confidence=confidence, message=message)
    f.extras.update({"provider": provider, "service": service, "resource_id": resource})
    f.extras.update({k: v for k, v in extras.items() if v is not None})
    f.tags.append("cloud")
    return f


_PEM = re.compile(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.S)


def cert_findings(pem_or_der, uri: str, label: str, *, provider: str, service: str, resource: str,
                  first_only: bool = True) -> list[Finding]:
    """Findings for a certificate given as PEM text or base64 DER (public data only)."""
    from ..detect.certs import DERError, _cert_findings, parse_certificate
    ders = []
    if isinstance(pem_or_der, str) and "BEGIN CERTIFICATE" in pem_or_der:
        for m in _PEM.finditer(pem_or_der):
            try:
                ders.append(base64.b64decode("".join(m.group(1).split())))
            except ValueError:
                continue
    elif isinstance(pem_or_der, str):
        try:
            ders.append(base64.b64decode("".join(pem_or_der.split())))
        except ValueError:
            return []
    if first_only:
        ders = ders[:1]
    out = []
    for der in ders:
        try:
            info = parse_certificate(der)
        except (DERError, IndexError, ValueError):
            continue
        for f in _cert_findings(info, 0, label):
            g = cfind(f.rule_id, uri, f.snippet, f"{label}: {f.algorithm} {f.param or ''}".strip(), provider=provider,
                      service=service, resource=resource, algorithm=f.algorithm, param=f.param,
                      function=f.function or SIG)
            g.extras.update(f.extras)
            out.append(g)
    return out
