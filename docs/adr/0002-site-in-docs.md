# ADR 0002: The explainer page lives in `docs/`, not `site/`

- Status: accepted
- Date: 2026-11-29
- Phase: 7 ("See it in 10 seconds")

## Context

BUILD_PLAN.md puts the explainer site in `site/` and has CI generate an interactive sample
report for it. GitHub Pages can serve a branch's root or its `docs/` folder with no workflow at
all. Serving `site/` needs a Pages deploy workflow, and that workflow fails until Pages is
switched on in the repository settings, which only the owner can do.

## Decision

- The page is `docs/index.html`, so turning on Pages ("Deploy from a branch", `main`, `/docs`)
  is the whole setup. The Markdown docs next to it (`benchmarks.md`, `siem.md`,
  `provenance.md`, `attack-mapping.md`) are published by Pages' default Jekyll build as
  `.html`, which is how the page links to them.
- Generated parts are committed rather than built by CI, and tests keep them honest:
  - `tools/render_site.py` writes `docs/sample-report.html` (the demo's break-in, with fixed
    paths and times) and the ATT&CK coverage grid. `tests/test_site.py` fails if either is stale.
  - Every benchmark number on the page carries `data-bench="..."`, and `tests/test_bench.py`
    checks each one against `bench/results/`.

## Consequences

- No Pages workflow to keep green, and the page works from a plain checkout too.
- Until the owner enables Pages, the page is only viewable from the repository.
