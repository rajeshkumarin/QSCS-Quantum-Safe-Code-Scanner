"""Compare two QSCS CBOMs (for example main vs. a pull request)."""
from __future__ import annotations

import json
from pathlib import Path

VULNERABLE = {"quantum-vulnerable", "broken", "legacy-protocol", "legacy-hash", "pqc-draft"}


def _load(path: Path) -> dict[str, dict]:
    data = json.loads(Path(path).read_text("utf-8"))
    if data.get("bomFormat") != "CycloneDX":
        raise ValueError(f"{path} is not a CycloneDX BOM")
    out = {}
    for c in data.get("components") or []:
        ref = c.get("bom-ref") or c.get("purl") or c.get("name")
        props = {p.get("name"): p.get("value") for p in c.get("properties") or []}
        occ = (c.get("evidence") or {}).get("occurrences") or []
        out[ref] = {"name": c.get("name"), "status": props.get("qscs:status"),
                    "severity": props.get("qscs:severity"), "occurrences": len(occ)}
    return out


def diff(old: Path, new: Path) -> dict:
    a, b = _load(old), _load(new)
    added = [dict(ref=r, **b[r]) for r in sorted(set(b) - set(a))]
    removed = [dict(ref=r, **a[r]) for r in sorted(set(a) - set(b))]
    changed = [{"ref": r, "name": b[r]["name"], "status": b[r]["status"], "before": a[r]["occurrences"],
                "after": b[r]["occurrences"]} for r in sorted(set(a) & set(b))
               if a[r]["occurrences"] != b[r]["occurrences"]]
    return {"added": added, "removed": removed, "changed": changed,
            "added_vulnerable": [x for x in added if x["status"] in VULNERABLE]}


def render_text(d: dict) -> str:
    lines = [f"Added: {len(d['added'])}  Removed: {len(d['removed'])}  Changed: {len(d['changed'])}  "
             f"Added quantum-vulnerable/broken: {len(d['added_vulnerable'])}"]
    for x in d["added"]:
        lines.append(f"+ {x['name']}  [{x['status'] or 'library'}]  occurrences={x['occurrences']}")
    for x in d["removed"]:
        lines.append(f"- {x['name']}  [{x['status'] or 'library'}]")
    for x in d["changed"]:
        lines.append(f"~ {x['name']}  occurrences {x['before']} -> {x['after']}")
    return "\n".join(lines) + "\n"
