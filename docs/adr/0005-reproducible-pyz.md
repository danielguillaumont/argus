# ADR 0005: Build argus.pyz with zipfile, reproducibly, instead of `python -m zipapp`

- Status: accepted
- Date: 2026-12-12
- Phase: 9 (drop-in tool)

## Context

The plan says `argus.pyz` is built with `python -m zipapp`. zipapp stamps each entry with the
file's mtime from the checkout and walks the directory in filesystem order. Two builds of the same
tag then give different bytes, so a published SHA-256 can only be trusted, not checked.

A file integrity monitor that asks responders to run a downloaded file on a breached box should
let them check where it came from.

## Decision

`tools/build_pyz.py` writes the same format zipapp writes: a `#!/usr/bin/env python3` line, then a
zip with `__main__.py` at its root. It uses `zipfile` directly, with:

- entries in sorted order, and only `.py` files (no `__pycache__`)
- the fixed zip epoch (1980-01-01) as every timestamp
- fixed unix permissions
- LF line endings whatever the checkout did

Verified: builds on Windows (Python 3.12) and Linux (3.10 and 3.12) are byte-identical, and
`tests/test_pyz.py` asserts two builds match.

## Consequences

- Anyone can check a release two ways:
  - **GitHub's attestation:** `gh attestation verify`.
  - **Independently:** `git checkout v1.1.0 && python tools/build_pyz.py`, then compare with
    `SHA256SUMS`.
- If a future Python or zlib changes deflate output, rebuilt digests could drift. The test only
  compares builds on one machine, so a cross-machine check stays a manual release step.
