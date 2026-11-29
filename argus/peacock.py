"""Peacock: a self-contained HTML drift report.

When Argus fell, Hera set his hundred eyes into the peacock's tail so they
would stay on display. This module does the same for a scan.
"""

from __future__ import annotations

from datetime import datetime, timezone
from html import escape
from typing import List, Optional, Tuple

from . import __version__
from .core import Changes

_EYE = """<svg viewBox="0 0 64 40" width="56" height="35" aria-hidden="true">
<ellipse cx="32" cy="20" rx="30" ry="18" fill="var(--eye-1)"/>
<ellipse cx="32" cy="20" rx="21" ry="13" fill="var(--eye-2)"/>
<ellipse cx="32" cy="20" rx="12" ry="9" fill="var(--eye-3)"/>
<circle cx="32" cy="20" r="5" fill="var(--eye-4)"/>
<circle cx="34" cy="18" r="1.6" fill="#fff" opacity=".85"/></svg>"""

_CSS = """
:root{--bg:#f7f6f2;--panel:#fff;--ink:#1d2321;--muted:#5d6763;--line:#e2e0d8;
--add:#1f7a4d;--rem:#b3261e;--mod:#9a6400;--mode:#5b4fc4;--ren:#0b6e8a;--ok:#1f7a4d;--bad:#b3261e;
--eye-1:#0d5c63;--eye-2:#2a9d8f;--eye-3:#e9c46a;--eye-4:#14213d}
@media (prefers-color-scheme:dark){:root{--bg:#0f1413;--panel:#161d1b;--ink:#e6ebe8;--muted:#93a19b;
--line:#26302d;--add:#5fd39a;--rem:#ff8a80;--mod:#f2c36b;--mode:#b3a8ff;--ren:#6fd0ea;--ok:#5fd39a;--bad:#ff8a80}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:960px;margin:0 auto;padding:32px 16px 64px}
header{display:flex;gap:16px;align-items:center;margin-bottom:8px}
h1{font-size:22px;margin:0;letter-spacing:-.01em}
.sub{color:var(--muted);font-size:13px;margin:0 0 24px;word-break:break-all}
.verdict{border-radius:10px;padding:14px 18px;margin-bottom:24px;font-weight:600;border:1px solid var(--line);background:var(--panel)}
.verdict.ok{border-left:4px solid var(--ok)}.verdict.bad{border-left:4px solid var(--bad)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin-bottom:28px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.card b{display:block;font-size:24px;font-variant-numeric:tabular-nums}
.card span{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
section{margin-bottom:24px}
h2{font-size:14px;text-transform:uppercase;letter-spacing:.06em;margin:0 0 8px;display:flex;gap:8px;align-items:center}
h2 i{width:10px;height:10px;border-radius:50%;display:inline-block}
.list{background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
.row{padding:8px 14px;border-top:1px solid var(--line);font:13px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
overflow-wrap:anywhere}
.row:first-child{border-top:0}
.row em{font-style:normal;color:var(--muted)}
footer{color:var(--muted);font-size:12px;margin-top:40px}
"""


def _section(title: str, color: str, rows: List[str]) -> str:
    if not rows:
        return ""
    body = "".join(f'<div class="row">{r}</div>' for r in rows)
    return f'<section><h2><i style="background:var({color})"></i>{escape(title)} &middot; {len(rows)}</h2><div class="list">{body}</div></section>'


def render(
    root: str,
    changes: Changes,
    watched: int,
    baseline_created: str,
    errors: Optional[List[Tuple[str, str]]] = None,
) -> str:
    errors = errors or []
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    if changes:
        verdict = f'<div class="verdict bad">{changes.total} change{"s" if changes.total != 1 else ""} since the baseline was sealed.</div>'
    else:
        verdict = '<div class="verdict ok">All eyes open. Nothing has changed since the baseline was sealed.</div>'

    stats = [
        ("watched", watched),
        ("added", len(changes.added)),
        ("modified", len(changes.modified)),
        ("removed", len(changes.removed)),
        ("renamed", len(changes.renamed)),
        ("mode", len(changes.mode_changed)),
    ]
    cards = "".join(f'<div class="card"><b>{n}</b><span>{escape(k)}</span></div>' for k, n in stats)

    sections = "".join(
        [
            _section("Modified", "--mod", [escape(p) for p in changes.modified]),
            _section("Added", "--add", [escape(p) for p in changes.added]),
            _section("Removed", "--rem", [escape(p) for p in changes.removed]),
            _section("Renamed", "--ren", [f"{escape(o)} <em>&rarr;</em> {escape(n)}" for o, n in changes.renamed]),
            _section(
                "Permissions",
                "--mode",
                [f"{escape(p)} <em>{o:o} &rarr; {n:o}</em>" for p, o, n in changes.mode_changed],
            ),
            _section("Unreadable", "--muted", [f"{escape(p)} <em>{escape(e)}</em>" for p, e in errors]),
        ]
    )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Argus Drift Report</title><style>{_CSS}</style></head>
<body><main>
<header>{_EYE}<h1>Argus drift report</h1></header>
<p class="sub">{escape(root)}<br>baseline sealed {escape(baseline_created)} &middot; scanned {now}</p>
{verdict}
<div class="cards">{cards}</div>
{sections}
<footer>argus {escape(__version__)}. The eyes are on the peacock's tail now.</footer>
</main></body></html>
"""
