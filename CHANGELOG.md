# Changelog

## Unreleased

- `FORCE_COLOR` turns on colored output for pipes and CI logs (`NO_COLOR` still wins).
- README leads with a rendered screenshot of the attack demo (`tools/render_demo_svg.py`).
- A baseline seal broken while `watch` is running is now recorded in the journal (it already exited 2).
- `argus accept` takes paths relative to the watched root or to the current directory
  (`argus accept www www/about.html` works).

## 0.3.0

- **SARIF 2.1.0 output** (`scan --sarif`) with a `security-severity` score per finding, so drift shows up in
  GitHub code scanning. The action writes `argus.sarif` by default.
- **`.argusignore`**, read only when a baseline is sealed. Live edits can't hide files, and editing
  `.argusignore` is itself flagged `high`.
- `watch --ticks N` for bounded runs (and testable watch mode).
- The composite action passes every input through environment variables, so no input value can inject
  shell commands.
- Python 3.10+ (3.9 is end-of-life and no longer on current GitHub runners).

## 0.2.0

- Threat triage: a severity and reasons for every change (timestomping, web/reverse shell signatures,
  disguised executables, persistence paths, log wiping, privilege bits, new native binaries).
- A hash-chained, HMAC-signed journal of every run, plus `argus log` and `argus verify`.
- `argus accept` approves individual changes without a full reseal.
- `--fail-on` severity threshold and `--on-drift` hook (findings JSON on stdin).
- Severity-filterable `peacock` HTML report, composite GitHub Action, staged attack demo.

## 0.1.0

- `init`, `scan`, `watch`, `peacock`. HMAC-sealed baselines, rename and permission detection,
  parallel hashing.
