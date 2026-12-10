"""Finding model, severity scale and profile-driven classification."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources

from .catalog import (ALGORITHMS, BROKEN, DRAFT, HYBRID, KE, LEGACY_PROTO, LHASH, PQC, PRESTD, QV, SIG, SYM,
                      is_undersized)
from .rules import RULES

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}            # lower = more severe
SECURITY_SEVERITY = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0}
CONFIDENCES = ["high", "medium", "low"]
CONF_RANK = {c: i for i, c in enumerate(CONFIDENCES)}

# Detection channels, best first. Used to pick a winner when two channels
# report the same rule on the same line.
CHANNELS = ["cloud", "certificate", "config", "ast", "dependency", "secret", "pattern", "code", "string", "comment", "doc"]
CHANNEL_RANK = {c: i for i, c in enumerate(CHANNELS)}

CLASS_TEXT = {
    "secret": "private key material",
    "broken": "classically broken or disallowed today",
    "legacy-protocol": "obsolete protocol version",
    "pq-downgrade": "post-quantum key exchange disabled by explicit classical-only configuration",
    "pq-not-enabled": "post-quantum key exchange not enabled",
    "pq-not-available": "post-quantum key exchange not offered by the service (track vendor support)",
    "qv-key-establishment": "quantum-vulnerable key establishment (harvest-now-decrypt-later exposure)",
    "qv-signature": "quantum-vulnerable signature",
    "qv-unspecified": "quantum-vulnerable public-key cryptography",
    "tls12-max": "TLS 1.3 not enabled",
    "legacy-hash": "legacy hash",
    "legacy-hash-mention": "legacy hash referenced (no hashing call detected)",
    "pqc-draft": "obsolete pre-standard post-quantum name",
    "pqc-prestandard": "pre-standard post-quantum algorithm",
    "pqc": "NIST post-quantum algorithm (positive inventory)",
    "hybrid": "hybrid post-quantum mechanism (positive inventory)",
    "symmetric": "symmetric cipher",
    "dependency": "cryptographic dependency (inventory)",
    "dependency-below-floor": "dependency version below post-quantum floor",
    "runtime-below-floor": "runtime version below post-quantum floor",
    "dependency-no-pqc": "dependency without post-quantum support",
}


@dataclass
class Finding:
    rule_id: str
    file: str
    line: int
    column: int = 1
    match: str = ""
    snippet: str = ""
    channel: str = "code"
    algorithm: str | None = None
    param: str | None = None
    function: str | None = None
    klass: str | None = None
    confidence: str | None = None
    message: str | None = None
    extras: dict = field(default_factory=dict)
    tags: list = field(default_factory=list)
    # filled by classify()
    status: str | None = None
    severity: str = "info"
    title: str = ""
    deadline: str | None = None
    fingerprint: str = ""
    suppressed: str | None = None
    baseline_state: str | None = None

    @property
    def location(self) -> str:
        return self.file if self.line <= 0 else f"{self.file}:{self.line}"

    def sort_key(self):
        return (self.file, self.line, self.column, self.rule_id, self.algorithm or "", self.param or "", self.match)

    def to_dict(self, snippets: bool = True) -> dict:
        rule = RULES[self.rule_id]
        d = {
            "rule_id": self.rule_id,
            "title": self.title,
            "message": self.message,
            "severity": self.severity,
            "security_severity": SECURITY_SEVERITY[self.severity],
            "confidence": self.confidence,
            "class": self.klass,
            "status": self.status,
            "algorithm": self.algorithm,
            "parameter": self.param,
            "function": self.function,
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "match": self.match,
            "channel": self.channel,
            "tags": sorted(self.tags),
            "deadline": self.deadline,
            "explanation": rule.explanation,
            "recommendation": rule.recommendation,
            "fingerprint": self.fingerprint,
        }
        if snippets:
            d["snippet"] = self.snippet
        if self.extras:
            d["details"] = dict(sorted(self.extras.items()))
        if self.suppressed is not None:
            d["suppressed"] = self.suppressed
        if self.baseline_state is not None:
            d["baseline_state"] = self.baseline_state
        return d


# ---------------------------------------------------------------- profiles

@dataclass
class Profile:
    id: str
    name: str
    classes: dict
    overrides: list
    deadlines: dict

    def severity(self, klass: str, alg: str | None, param: str | None) -> tuple[str, str | None]:
        sev = self.classes.get(klass, "info")
        note = None
        for o in self.overrides:
            if o.get("algorithm") != alg:
                continue
            if "param_not_in" in o and (param or "") in o["param_not_in"]:
                continue
            sev, note = o["severity"], o.get("note")
            break
        return sev, note


PROFILE_IDS = ["nist", "cnsa2"]


@lru_cache(maxsize=None)
def load_profile(pid: str) -> Profile:
    if pid not in PROFILE_IDS:
        raise ValueError(f"Unknown profile '{pid}'. Choose from: {', '.join(PROFILE_IDS)}")
    raw = json.loads(resources.files("qscs").joinpath("data", "profiles", f"{pid}.json").read_text("utf-8"))
    return Profile(raw["id"], raw["name"], raw["classes"], raw.get("overrides", []), raw.get("deadlines", {}))


# ---------------------------------------------------------------- classification

def _class_for(status: str, function: str) -> str:
    if status == BROKEN:
        return "broken"
    if status == LEGACY_PROTO:
        return "legacy-protocol"
    if status == QV:
        if function == KE:
            return "qv-key-establishment"
        if function == SIG:
            return "qv-signature"
        return "qv-unspecified"
    return {HYBRID: "hybrid", PQC: "pqc", DRAFT: "pqc-draft", PRESTD: "pqc-prestandard", SYM: "symmetric",
            LHASH: "legacy-hash"}.get(status, "qv-unspecified")


def display_name(alg_id: str | None, param: str | None) -> str:
    if alg_id is None:
        return param or ""
    a = ALGORITHMS[alg_id]
    if not param:
        return a.name
    if alg_id == "HYBRID-KEM":
        return param
    if param.isdigit() and alg_id not in ("FFDH",):
        return f"{a.name}-{param}"
    return f"{a.name} {param}"


def classify(f: Finding, profile: Profile) -> Finding:
    alg = ALGORITHMS.get(f.algorithm) if f.algorithm else None
    if alg is not None:
        f.status = alg.status
        f.function = f.function or alg.function
        if is_undersized(alg.id, f.param):
            f.rule_id, f.klass, f.status = "PQC009", "broken", BROKEN
        elif f.klass is None:
            f.klass = _class_for(alg.status, f.function)
    f.klass = f.klass or "dependency"
    if f.klass == "legacy-hash" and f.channel == "code":
        f.klass = "legacy-hash-mention"
    sev, note = profile.severity(f.klass, f.algorithm, f.param)
    if f.confidence is None:
        f.confidence = "medium"
    if f.channel in ("comment", "doc"):
        sev, f.confidence = "info", "low"
        f.tags.append(f.channel)
    if f.extras.get("non_security_use"):
        sev = "info"
    if f.extras.get("repeat_of") and SEV_RANK[sev] < SEV_RANK["low"]:
        sev = "info"
        f.extras.setdefault("note", f"further reference; this asset is reported at line {f.extras['repeat_of']}")
    if "test" in f.tags and SEV_RANK[sev] < SEV_RANK["info"]:
        sev = SEVERITIES[min(SEV_RANK[sev] + 1, SEV_RANK["low"])] if sev != "low" else "info"
    f.severity = sev
    f.title = RULES[f.rule_id].title
    f.deadline = profile.deadlines.get(f.klass)
    if note:
        f.extras["profile_note"] = note
    if not f.message:
        name = display_name(f.algorithm, f.param)
        f.message = f"{name}: {CLASS_TEXT.get(f.klass, f.klass)}" if name else CLASS_TEXT.get(f.klass, f.klass)
    return f
