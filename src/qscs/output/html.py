"""Self-contained HTML report (no external resources, all values escaped)."""
from __future__ import annotations

import html

from ..model import SEV_RANK, SEVERITIES

_CSS = """
body{font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;margin:2rem;color:#172033;background:#fff}
h1{font-size:1.5rem;margin:0 0 .25rem} .sub{color:#56607a;margin-bottom:1.25rem}
.cards{display:flex;gap:.75rem;flex-wrap:wrap;margin:1rem 0}
.card{border:1px solid #dde2ea;border-radius:8px;padding:.6rem .9rem;min-width:7rem}
.card b{display:block;font-size:1.4rem}
table{border-collapse:collapse;width:100%;margin-top:1rem}
th,td{border-bottom:1px solid #e6e9ef;padding:6px 8px;text-align:left;vertical-align:top}
th{background:#f4f6f9;position:sticky;top:0} code{font:12px ui-monospace,Menlo,monospace;overflow-wrap:anywhere}
.sev{font-weight:600;text-transform:uppercase;font-size:12px}
.critical{color:#a50e0e}.high{color:#c5221f}.medium{color:#b06000}.low{color:#1967d2}.info{color:#5f6368}
.note{background:#f4f6f9;padding:.75rem 1rem;border-radius:8px} label{margin-right:.75rem}
"""
_JS = """
function f(){var on={};document.querySelectorAll('input[data-s]').forEach(function(c){on[c.dataset.s]=c.checked});
document.querySelectorAll('tbody tr').forEach(function(r){r.style.display=on[r.dataset.s]?'':'none'})}
document.querySelectorAll('input[data-s]').forEach(function(c){c.addEventListener('change',f)});f();
"""


def render(result, snippets: bool = True) -> str:
    e = html.escape
    act = sorted(result.active(), key=lambda f: (SEV_RANK[f.severity], f.file, f.line))
    counts = {s: sum(1 for f in act if f.severity == s) for s in SEVERITIES}
    rows = []
    for f in act:
        cells = [f'<td class="sev {f.severity}">{e(f.severity)}</td>', f"<td>{e(f.rule_id)}</td>",
                 f"<td>{e(f.message or '')}<br><small>{e(f.deadline or '')}</small></td>",
                 f"<td><code>{e(f.file)}:{f.line}</code></td>", f"<td>{e(f.confidence or '')}</td>"]
        if snippets:
            cells.append(f"<td><code>{e(f.snippet or '')}</code></td>")
        rows.append(f'<tr data-s="{e(f.severity)}">' + "".join(cells) + "</tr>")
    head = ["Severity", "Rule", "Finding", "Location", "Confidence"] + (["Evidence"] if snippets else [])
    filters = "".join(f'<label><input type="checkbox" data-s="{s}" {"checked" if s != "info" else ""}> {s} '
                      f"({counts[s]})</label>" for s in SEVERITIES)
    cards = "".join(f'<div class="card"><span class="{s}">{s}</span><b>{counts[s]}</b></div>' for s in SEVERITIES)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>QSCS report</title><style>{_CSS}</style></head><body>
<h1>QSCS &ndash; Quantum-Safe Code Scanner</h1>
<div class="sub">Target <code>{e(result.target)}</code> &middot; profile {e(result.profile_name)} &middot;
files scanned {result.files_scanned} &middot; findings {len(act)} &middot; suppressed {len(result.findings) - len(act)}</div>
<div class="cards">{cards}</div>
<p class="note">Static evidence only. Findings show where classical or post-quantum cryptography appears in source,
configuration, certificates and dependencies; they require engineering review and are not proof of exploitability or
compliance. Reports may contain source snippets: store them as sensitive artifacts.</p>
<div>{filters}</div>
<table><thead><tr>{''.join(f'<th>{h}</th>' for h in head)}</tr></thead><tbody>{''.join(rows)}</tbody></table>
<script>{_JS}</script></body></html>
"""
