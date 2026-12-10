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
.src{font-size:11px;border:1px solid #dde2ea;border-radius:4px;padding:0 4px;color:#56607a}
h2{font-size:1.1rem;margin:1.5rem 0 .25rem} .gap td{color:#56607a}
"""
_JS = """
function f(){var on={};document.querySelectorAll('input[data-s],input[data-k]').forEach(function(c){
on[c.dataset.s||c.dataset.k]=c.checked});
document.querySelectorAll('tbody tr[data-s]').forEach(function(r){
r.style.display=(on[r.dataset.s]&&on[r.dataset.k])?'':'none'})}
document.querySelectorAll('input[data-s],input[data-k]').forEach(function(c){c.addEventListener('change',f)});f();
"""


def render(result, snippets: bool = True) -> str:
    e = html.escape
    act = sorted(result.active(), key=lambda f: (SEV_RANK[f.severity], f.file, f.line))
    counts = {s: sum(1 for f in act if f.severity == s) for s in SEVERITIES}
    rows = []
    for f in act:
        kind = "cloud" if f.channel == "cloud" else "code"
        cells = [f'<td class="sev {f.severity}">{e(f.severity)}</td>', f"<td>{e(f.rule_id)}</td>",
                 f"<td>{e(f.message or '')}<br><small>{e(f.deadline or '')}</small></td>",
                 f'<td><span class="src">{kind}</span> <code>{e(f.location)}</code></td>',
                 f"<td>{e(f.confidence or '')}</td>"]
        if snippets:
            cells.append(f"<td><code>{e(f.snippet or '')}</code></td>")
        rows.append(f'<tr data-s="{e(f.severity)}" data-k="{kind}">' + "".join(cells) + "</tr>")
    head = ["Severity", "Rule", "Finding", "Location", "Confidence"] + (["Evidence"] if snippets else [])
    filters = "".join(f'<label><input type="checkbox" data-s="{s}" {"checked" if s != "info" else ""}> {s} '
                      f"({counts[s]})</label>" for s in SEVERITIES)
    n_cloud = sum(1 for f in act if f.channel == "cloud")
    filters += (f' &nbsp;|&nbsp; <label><input type="checkbox" data-k="code" checked> code ({len(act) - n_cloud})'
                f'</label><label><input type="checkbox" data-k="cloud" checked> cloud ({n_cloud})</label>')
    cloud = getattr(result, "cloud", None)
    cloud_html = ""
    if cloud:
        prov = "".join(f"<tr><td>{e(p['provider'])}</td><td><code>{e(str(p.get('label') or p['scope']))}</code></td>"
                       f"<td>{e(str(p['collected_at']))}</td><td>{p['calls']}</td><td>{p['findings']}</td>"
                       f"<td>{p['not_checked']}</td></tr>" for p in cloud["providers"])
        gaps = "".join(f'<tr class="gap"><td>{e(g["provider"] or "")}</td><td><code>{e(g["check"] or "")}</code></td>'
                       f'<td>{e(g["scope"] or "")}</td><td>{e(g["reason"] or "")}</td><td>{g.get("count", 1)}</td><td><small>{e(g["detail"])}'
                       "</small></td></tr>" for g in cloud["not_checked"])
        cloud_html = ("<h2>Cloud inventory (read-only)</h2><table><thead><tr><th>Provider</th><th>Scope</th>"
                      "<th>Collected</th><th>Calls</th><th>Findings</th><th>Not checked</th></tr></thead>"
                      f"<tbody>{prov}</tbody></table>")
        if gaps:
            cloud_html += ("<h2>Not checked</h2><p class=\"note\">These checks failed (permissions, disabled "
                           "service, region not enabled). A gap is not a pass: grant read access or confirm the "
                           "service is unused.</p><table><thead><tr><th>Provider</th><th>Check</th><th>Scope</th>"
                           f"<th>Reason</th><th>Calls</th><th>Detail</th></tr></thead><tbody>{gaps}</tbody></table>")
    cards = "".join(f'<div class="card"><span class="{s}">{s}</span><b>{counts[s]}</b></div>' for s in SEVERITIES)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>QSCS report</title><style>{_CSS}</style></head><body>
<h1>QSCS &ndash; Quantum-Safe Code Scanner</h1>
<div class="sub">Target <code>{e(result.target)}</code> &middot; profile {e(result.profile_name)} &middot;
files scanned {result.files_scanned} &middot; findings {len(act)} &middot; suppressed {len(result.findings) - len(act)}</div>
<div class="cards">{cards}</div>
<p class="note">Static evidence only. Findings show where classical or post-quantum cryptography appears in source,
configuration, certificates, dependencies and (when collected) cloud resources; they require engineering review and are not proof of exploitability or
compliance. Reports may contain source snippets: store them as sensitive artifacts.</p>
<div>{filters}</div>
<table><thead><tr>{''.join(f'<th>{h}</th>' for h in head)}</tr></thead><tbody>{''.join(rows)}</tbody></table>
{cloud_html}
<script>{_JS}</script></body></html>
"""
