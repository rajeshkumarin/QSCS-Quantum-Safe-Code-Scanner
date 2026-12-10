"""Terminal output."""
from __future__ import annotations

from collections import Counter

from ..model import SEV_RANK, SEVERITIES

_COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}
_RESET = "\033[0m"


def render(result, min_severity: str = "low", color: bool = False, new_only: bool = False, quiet: bool = False) -> str:
    act = [f for f in result.active() if not (new_only and f.baseline_state == "unchanged")]
    counts = Counter(f.severity for f in act)
    out = [f"QSCS {result.to_dict(False)['tool']['version']} | read-only scan | profile: {result.profile_id}",
           f"Target: {result.target}",
           f"Files scanned: {result.files_scanned} | skipped: {sum(result.skipped.values())} | "
           f"findings: {len(act)} | suppressed: {len(result.findings) - len(result.active())}",
           "Severity: " + ", ".join(f"{s}={counts.get(s, 0)}" for s in SEVERITIES)]
    if result.baseline_used:
        out.append(f"New since baseline: {sum(1 for f in act if f.baseline_state == 'new')}")
    shown = [f for f in act if SEV_RANK[f.severity] <= SEV_RANK[min_severity]]
    shown.sort(key=lambda f: (SEV_RANK[f.severity], f.file, f.line, f.rule_id))
    if not quiet:
        for f in shown:
            sev = f.severity.upper()
            if color:
                sev = _COLORS[f.severity] + sev + _RESET
            out.append("")
            out.append(f"[{sev}] {f.rule_id} {f.message}")
            out.append(f"  {f.location}  confidence={f.confidence}  via={f.channel}"
                       + (f"  [{', '.join(sorted(set(f.tags)))}]" if f.tags else "")
                       + (f"  baseline={f.baseline_state}" if f.baseline_state else ""))
            if f.snippet:
                out.append(f"  > {f.snippet}")
            if f.deadline:
                out.append(f"  Deadline: {f.deadline}")
        hidden = len(act) - len(shown)
        if hidden:
            out.append("")
            out.append(f"({hidden} lower-severity findings hidden; use --min-severity info or a report format)")
    cloud = getattr(result, "cloud", None)
    if cloud:
        out.append("")
        for pr in cloud["providers"]:
            out.append(f"Cloud {pr['provider']} {pr.get('label', '')}: {pr['calls']} read-only calls, {pr['findings']} findings, "
                       f"{pr['not_checked']} not checked (collected {pr['collected_at']})")
        for g in cloud["not_checked"][:15]:
            n = g.get("count", 1)
            out.append(f"  not checked: {g['provider']} {g['check']} [{g['scope']}] {g['reason']}"
                       + (f" (x{n})" if n > 1 else ""))
        if len(cloud["not_checked"]) > 15:
            out.append(f"  ... {len(cloud['not_checked']) - 15} more in the JSON/HTML report")
    if not act:
        out.append("No configured indicators found. This does not prove post-quantum readiness.")
    for w in result.warnings[:20]:
        out.append(f"warning: {w}")
    return "\n".join(out) + "\n"
