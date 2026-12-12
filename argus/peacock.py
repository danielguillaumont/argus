"""Peacock: a self-contained HTML drift report.

When Argus fell, Hera set his hundred eyes into the peacock's tail so they
would stay on display. This module does the same for a scan.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from datetime import datetime, timezone
from html import escape

from . import __version__, attack
from .triage import SEVERITIES, Finding

_EYE = """<svg viewBox="0 0 64 40" width="56" height="35" aria-hidden="true">
<ellipse cx="32" cy="20" rx="30" ry="18" fill="var(--eye-1)"/>
<ellipse cx="32" cy="20" rx="21" ry="13" fill="var(--eye-2)"/>
<ellipse cx="32" cy="20" rx="12" ry="9" fill="var(--eye-3)"/>
<circle cx="32" cy="20" r="5" fill="var(--eye-4)"/>
<circle cx="34" cy="18" r="1.6" fill="#fff" opacity=".85"/></svg>"""

_KIND = {"added": "+", "removed": "&minus;", "modified": "~", "renamed": "&rarr;", "mode": "%",
         "tampered": "!", "unowned": "?", "found": "*", "edited": "~", "process": "@"}  # fmt: skip

_CSS = """
:root{--bg:#f7f6f2;--panel:#fff;--ink:#1d2321;--muted:#5d6763;--line:#e2e0d8;
--critical:#b3261e;--high:#c2410c;--medium:#9a6400;--low:#0b6e8a;--info:#5d6763;--ok:#1f7a4d;
--eye-1:#0d5c63;--eye-2:#2a9d8f;--eye-3:#e9c46a;--eye-4:#14213d}
@media (prefers-color-scheme:dark){:root{--bg:#0f1413;--panel:#161d1b;--ink:#e6ebe8;--muted:#93a19b;
--line:#26302d;--critical:#ff8a80;--high:#ffab70;--medium:#f2c36b;--low:#6fd0ea;--info:#93a19b;--ok:#5fd39a}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:980px;margin:0 auto;padding:32px 16px 64px}
header{display:flex;gap:16px;align-items:center;margin-bottom:8px}
h1{font-size:22px;margin:0;letter-spacing:-.01em}
.sub{color:var(--muted);font-size:13px;margin:0 0 24px;overflow-wrap:anywhere}
.verdict{border-radius:10px;padding:14px 18px;margin-bottom:24px;font-weight:600;border:1px solid var(--line);
background:var(--panel);border-left:4px solid var(--v)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:10px;margin-bottom:20px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 14px;border-top:3px solid var(--c)}
.card b{display:block;font-size:24px;font-variant-numeric:tabular-nums}
.card span{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.filters{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}
.filters button{font:inherit;font-size:13px;border:1px solid var(--line);background:var(--panel);color:var(--ink);
border-radius:999px;padding:4px 12px;cursor:pointer}
.filters button[aria-pressed=true]{background:var(--ink);color:var(--bg);border-color:var(--ink)}
.list{background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
.f{display:grid;grid-template-columns:88px 1fr;gap:12px;padding:10px 14px;border-top:1px solid var(--line)}
.f:first-child{border-top:0}
.f[hidden]{display:none}
h2{font-size:14px;text-transform:uppercase;letter-spacing:.06em;margin:24px 0 8px}
.sev{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--s);
border:1px solid var(--s);border-radius:6px;padding:2px 6px;text-align:center;align-self:start}
.p{font:13px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow-wrap:anywhere}
.p i{font-style:normal;color:var(--muted);margin-right:6px}
.r{color:var(--muted);font-size:13px;margin:4px 0 0;padding-left:18px}
.ts{display:flex;gap:6px;flex-wrap:wrap;margin-top:6px}
.t{font:11px/1.6 ui-monospace,Menlo,Consolas,monospace;color:var(--ink);border:1px solid var(--line);border-radius:6px;padding:0 6px;text-decoration:none}
.t:hover{border-color:var(--ink)}
.v{font:11px/1.6 ui-monospace,Menlo,Consolas,monospace;border-radius:6px;padding:0 6px;color:var(--bg);background:var(--muted)}
.v.explained{background:var(--ok)}.v.contradicted,.v.forged{background:var(--critical)}
.empty{padding:16px;color:var(--muted)}
footer{color:var(--muted);font-size:12px;margin-top:40px}
"""

_JS = """
document.querySelectorAll('.filters button').forEach(b=>b.addEventListener('click',()=>{
 document.querySelectorAll('.filters button').forEach(x=>x.setAttribute('aria-pressed',x===b));
 const min=+b.dataset.min;document.querySelectorAll('.f').forEach(r=>{r.hidden=+r.dataset.rank<min})}));
"""


def _row(f: Finding) -> str:
    path = escape(f.path) if not f.old_path else f"{escape(f.old_path)} <i>&rarr;</i>{escape(f.path)}"
    reasons = "".join(f"<li>{escape(r)}</li>" for r in f.reasons)
    chips = "".join(
        f'<a class="t" href="{escape(attack.url(t))}" title="{escape(attack.name(t))}" rel="noopener">{escape(t)}</a>'
        for t in f.techniques
        if t in attack.TECHNIQUES
    )
    if f.provenance:
        verdict = escape(f.provenance.get("verdict", ""))
        who = escape(f"{f.provenance.get('source', '')}: {f.provenance.get('owner', '')}")
        chips = f'<span class="v {verdict}" title="{who}">{verdict}</span>' + chips
    return (
        f'<div class="f" data-rank="{f.rank}"><span class="sev" style="--s:var(--{f.severity})">{f.severity}</span>'
        f'<div><div class="p"><i>{_KIND.get(f.kind, "?")}</i>{path}</div><ul class="r">{reasons}</ul>'
        f"{f'<div class=ts>{chips}</div>' if chips else ''}</div></div>"
    )


def render(
    root: str,
    findings: Sequence[Finding],
    watched: int,
    baseline_created: str,
    errors: list[tuple[str, str]] | None = None,
    generated: str | None = None,
    hunt: bool = False,
) -> str:
    errors = errors or []
    now = generated or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts = Counter(f.severity for f in findings)
    top = findings[0].severity if findings else None

    if hunt and not findings:
        verdict = '<div class="verdict" style="--v:var(--ok)">Nothing on this box looks like an intruder.</div>'
    elif hunt:
        n = len(findings)
        verdict = (
            f'<div class="verdict" style="--v:var(--{top})">{n} finding{"s" if n != 1 else ""} without a baseline. '
            f'Worst: <span style="color:var(--{top})">{top}</span>.</div>'
        )
    elif not findings:
        verdict = '<div class="verdict" style="--v:var(--ok)">All eyes open. Nothing has changed since the baseline was sealed.</div>'
    else:
        n = len(findings)
        verdict = (
            f'<div class="verdict" style="--v:var(--{top})">{n} change{"s" if n != 1 else ""} since the baseline '
            f'was sealed. Worst: <span style="color:var(--{top})">{top}</span>.</div>'
        )

    cards = f'<div class="card" style="--c:var(--line)"><b>{watched}</b><span>watched</span></div>'
    cards += "".join(
        f'<div class="card" style="--c:var(--{s})"><b>{counts.get(s, 0)}</b><span>{s}</span></div>'
        for s in reversed(SEVERITIES)
    )

    filters = (
        '<div class="filters"><button aria-pressed="true" data-min="0">all</button>'
        + "".join(
            f'<button aria-pressed="false" data-min="{i}">{s}+</button>' for i, s in enumerate(SEVERITIES) if i > 0
        )
        + "</div>"
    )

    sub = escape(baseline_created) if hunt else f"baseline sealed {escape(baseline_created)}"
    body = "".join(_row(f) for f in findings) or '<div class="empty">No drift.</div>'
    unreadable = ""
    if errors:
        unreadable = (
            "<h2>Unreadable</h2><div class='list'>"
            + "".join(
                f'<div class="f"><span class="sev" style="--s:var(--info)">skip</span><div class="p">{escape(p)} '
                f"<i>{escape(e)}</i></div></div>"
                for p, e in errors
            )
            + "</div>"
        )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Argus {"Hunt" if hunt else "Drift"} Report</title><style>{_CSS}</style></head>
<body><main>
<header>{_EYE}<h1>Argus {"hunt" if hunt else "drift"} report</h1></header>
<p class="sub">{escape(root)}<br>{sub} &middot; scanned {now}</p>
{verdict}
<div class="cards">{cards}</div>
{filters if findings else ""}
<div class="list">{body}</div>
{unreadable}
<footer>argus {escape(__version__)}. The eyes are on the peacock's tail now.</footer>
</main><script>{_JS}</script></body></html>
"""
