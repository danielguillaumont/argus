"""Regenerate the generated parts of the explainer page (docs/index.html).

    python tools/render_site.py           # rewrite docs/sample-report.html and the coverage block
    python tools/render_site.py --check   # exit 1 if either is stale (tests/test_site.py does this)

* ``docs/sample-report.html``: the HTML report for the ``argus demo`` break-in, with the temp path
  and timestamps fixed so it's reproducible.
* The ATT&CK coverage grid between ``<!-- coverage:start -->`` and ``<!-- coverage:end -->``:
  every technique an argus rule can evidence, grouped by tactic.
"""

from __future__ import annotations

import html
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from argus import attack, demo, peacock  # noqa: E402
from argus.core import diff, snapshot  # noqa: E402
from argus.triage import rule_techniques, triage  # noqa: E402

PAGE = ROOT / "docs" / "index.html"
REPORT = ROOT / "docs" / "sample-report.html"
START, END = "<!-- coverage:start -->", "<!-- coverage:end -->"
SHOWN_ROOT = "/srv/www"
SEALED = "2026-11-29T22:04:11Z"
TACTICS = ("initial-access", "execution", "persistence", "privilege-escalation", "defense-evasion",
           "credential-access", "discovery", "command-and-control", "impact")  # fmt: skip


def sample_report() -> str:
    with tempfile.TemporaryDirectory(prefix="argus-site-") as tmp:
        root = Path(tmp) / "www"
        demo.healthy_site(root)
        base = snapshot(root)
        since = max(r.ctime_ns for r in base.values())
        for _, act in demo.ATTACKS + demo.CHURN:
            act(root)
        now = snapshot(root)
        findings = triage(diff(base, now), base, now, root, since_ns=since)
        return peacock.render(SHOWN_ROOT, findings, len(now), SEALED, generated="2026-11-29 22:05 UTC")


def coverage() -> str:
    counts = Counter(rule_techniques())
    by_tactic: dict[str, list[str]] = {t: [] for t in TACTICS}
    for tid in sorted(counts):
        for tactic in attack.TECHNIQUES[tid][1]:
            by_tactic.setdefault(tactic, []).append(tid)
    rows = []
    for tactic, tids in by_tactic.items():
        if not tids:
            continue
        chips = "".join(
            f'<a class="chip" href="{attack.url(t)}" title="{html.escape(attack.name(t))}">{t}</a>' for t in tids
        )
        rows.append(f'<div class="tactic"><h3>{tactic.replace("-", " ")}</h3><div>{chips}</div></div>')
    total = len(counts)
    return (
        f"{START}\n<p>{total} techniques across {sum(1 for t in by_tactic.values() if t)} tactics. "
        "Each one is put on a finding only when the file change is unambiguous evidence of it.</p>\n"
        f'<div class="coverage">{"".join(rows)}</div>\n{END}'
    )


def page_with_coverage(text: str) -> str:
    a, b = text.index(START), text.index(END) + len(END)
    return text[:a] + coverage() + text[b:]


def main(argv: list[str]) -> int:
    page = PAGE.read_text(encoding="utf-8")
    want_page, want_report = page_with_coverage(page), sample_report()
    if "--check" in argv:
        stale = [p.name for p, want in ((PAGE, want_page), (REPORT, want_report))
                 if not p.exists() or p.read_text(encoding="utf-8") != want]  # fmt: skip
        if stale:
            print(f"stale: {', '.join(stale)} (run python tools/render_site.py)")
            return 1
        return 0
    PAGE.write_text(want_page, encoding="utf-8", newline="\n")
    REPORT.write_text(want_report, encoding="utf-8", newline="\n")
    print(f"wrote {REPORT.relative_to(ROOT)} and the coverage block in {PAGE.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
