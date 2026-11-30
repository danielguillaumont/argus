# ADR 0003: The AIDE head-to-head runs on main and nightly, not on PRs

- Status: accepted
- Date: 2026-11-30
- Phase: 5 ("Measured, not claimed"), revisited after 1.0

## Context

BUILD_PLAN.md says the benchmark runs in CI on every PR to main. The `bench` job does two things:

- **The corpus** (`bench/run.py`): 16 inert attacks in a synthetic web host, plus throughput,
  inotify time-to-alert and the WordPress false-positive check. It takes about a minute.
- **The AIDE head-to-head** (`bench/headtohead.py`): AIDE's stock Ubuntu config hashes nearly
  the whole runner twice, around an `apt-get install nginx`.

The head-to-head step has grown from about 20 to 36 minutes on hosted runners. Once it hung for
nearly an hour. Every PR waited on it, including site-only changes, and the other 13 checks
finish in about two minutes.

## Decision

- The corpus still runs on every PR, and a missed attack still fails the PR.
- The head-to-head step runs on every push to main, nightly (`17 4 * * *`) and on demand
  (`workflow_dispatch`). It is skipped on `pull_request` events.
- The job keeps its 60-minute timeout, so a hang fails instead of blocking for hours.

## Consequences

- PRs get a full green result in minutes.
- A change that only hurts the AIDE comparison is caught after merge, on main or overnight, not
  before. That is acceptable for two reasons:
  - The comparison uses the same triage code that the corpus exercises on every PR.
  - Its published numbers live in `bench/results/`. `tests/test_bench.py` still checks every
    page and README figure against those numbers on every PR.
