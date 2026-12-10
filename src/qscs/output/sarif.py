"""SARIF 2.1.0 for GitHub code scanning and other platforms."""
from __future__ import annotations

from .. import __version__
from ..model import SECURITY_SEVERITY, SEV_RANK
from ..rules import RULES

_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_PRECISION = {"high": "high", "medium": "medium", "low": "low"}
MAX_RESULTS = 25000


def to_sarif(result, snippets: bool = True, include_info: bool = True, include_cloud: bool = False) -> dict:
    """Cloud findings have no source file, so they are left out unless include_cloud is set
    (then they appear with their resource URI as the artifact location)."""
    findings = [f for f in result.findings if (include_info or f.severity != "info")
                and (include_cloud or f.channel != "cloud")]
    findings.sort(key=lambda f: (SEV_RANK[f.severity], f.sort_key()))
    truncated = len(findings) > MAX_RESULTS
    findings = findings[:MAX_RESULTS]
    findings.sort(key=lambda f: f.sort_key())
    used = sorted({f.rule_id for f in findings})
    worst: dict[str, str] = {}
    conf: dict[str, str] = {}
    for f in findings:
        if f.rule_id not in worst or SEV_RANK[f.severity] < SEV_RANK[worst[f.rule_id]]:
            worst[f.rule_id] = f.severity
        conf[f.rule_id] = min(conf.get(f.rule_id, "low"), f.confidence or "low",
                              key=lambda c: {"high": 0, "medium": 1, "low": 2}[c])
    rules = []
    for rid in used:
        r = RULES[rid]
        rules.append({
            "id": rid,
            "name": r.title.replace(" ", ""),
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.explanation},
            "help": {"text": f"{r.explanation}\n\nRecommendation: {r.recommendation}",
                     "markdown": f"{r.explanation}\n\n**Recommendation:** {r.recommendation}"},
            "defaultConfiguration": {"level": _LEVEL[worst[rid]]},
            "properties": {"tags": ["security", "cryptography", "post-quantum"],
                           "security-severity": f"{max(SECURITY_SEVERITY[worst[rid]], 0.1):.1f}",
                           "precision": _PRECISION[conf[rid]]},
        })
    index = {rid: i for i, rid in enumerate(used)}
    results = []
    for f in findings:
        res = {
            "ruleId": f.rule_id,
            "ruleIndex": index[f.rule_id],
            "level": _LEVEL[f.severity],
            "message": {"text": f.message or RULES[f.rule_id].title},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.file, "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": max(f.line, 1), "startColumn": max(f.column, 1)}}}],
            "partialFingerprints": {"qscsFingerprint/v1": f.fingerprint},
            "properties": {"severity": f.severity, "security-severity": f"{SECURITY_SEVERITY[f.severity]:.1f}",
                           "confidence": f.confidence, "class": f.klass, "algorithm": f.algorithm,
                           "parameter": f.param, "channel": f.channel, "deadline": f.deadline},
        }
        if snippets and f.snippet:
            res["locations"][0]["physicalLocation"]["region"]["snippet"] = {"text": f.snippet}
        if f.suppressed is not None:
            res["suppressions"] = [{"kind": "inSource", "justification": f.suppressed}]
        if f.baseline_state:
            res["baselineState"] = f.baseline_state
        res["properties"] = {k: v for k, v in res["properties"].items() if v is not None}
        results.append(res)
    run = {
        "tool": {"driver": {"name": "QSCS", "version": __version__, "semanticVersion": __version__,
                            "informationUri": "https://csrc.nist.gov/projects/post-quantum-cryptography",
                            "rules": rules}},
        "results": results,
        "columnKind": "unicodeCodePoints",
        "properties": {"profile": result.profile_id},
    }
    if truncated:
        run["invocations"] = [{"executionSuccessful": True, "toolExecutionNotifications": [
            {"level": "warning", "message": {"text": f"Results truncated to {MAX_RESULTS} (most severe kept)."}}]}]
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}
