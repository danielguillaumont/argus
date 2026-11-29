# Changelog

## 0.7.0

- **Benchmarks you can rerun.** `bench/run.py` measures a deterministic corpus (a web host's week
  of churn with 16 inert attacks hidden in it), hashing throughput, inotify time-to-alert, and
  false positives on a real WordPress release. `bench/headtohead.py` runs AIDE and argus on the
  same Ubuntu filesystem through an `apt-get install nginx` with three attacks planted. CI reruns
  both, and `tests/test_bench.py` fails if the README numbers go stale or an attack is missed.
- **Unpacked archives aren't backdating.** 20 or more new files with preserved timestamps
  arriving within a minute (`tar x`, `cp -p`, `rsync -a`) stay `low`. Signatures still run on every
  one. Before this, unpacking WordPress raised 3,785 `high` findings.
- **Anchored ignores.** `/proc` in `-i` or `.argusignore` matches only at the watched root.
- **Packages enabling their own services** (`*.wants/x.service` linking to a unit that a
  just-installed package ships) are explained instead of `high`.
- apt's `var/log/apt/eipp.log.xz`, which apt rewrites on every run, is no longer reported as a
  scrubbed log.
- A `.pth` file in `site-packages` is `high` even with `--no-provenance` (it was only caught with
  provenance on).

## 0.6.0

- **SSH-signed baselines.** `init --sign-key KEY` writes `baseline.json.sig` with
  `ssh-keygen -Y sign -n argus-baseline`. `--allowed-signers FILE` (or `ARGUS_ALLOWED_SIGNERS`) on
  scan, watch, accept and verify refuses a baseline that isn't signed by a trusted key, with exit 2.
  `argus sign` signs on another machine. `accept` re-signs with `--sign-key` and won't silently
  invalidate a signature.
- **`argus heartbeat --max-age 1h`**: a dead-man's switch that exits 1 and fires `--on-drift` when no
  scan has been journaled within the limit. A quiet `watch` journals `alive` every 10 minutes.
- **`argus witness`** prints (or `--post`s) the journal head. `verify --witness` catches a truncated
  or rebuilt journal.
- ADR 0001 explains why signatures go through ssh-keygen instead of hand-rolled crypto.

## 0.5.0

- **Baseline format 2** records `ctime_ns` and the inode for every file. Format-1 baselines
  still load.
- **Backdated new files:** a file added since the seal whose mtime predates it, while its ctime
  doesn't, is `high` (T1070.006).
- **Append-aware logs:** an appended log or shell history is `info`, and so is a rotation
  (`x.log.1`, `x.log.1.gz`, `x.log-DATE`). A rewritten or shrunk one is `high` (T1070.002 /
  T1070.003). Content signatures no longer fire on logs.
- **Real-time watch:** inotify through ctypes on Linux (`--realtime auto|on|off`). A dropped
  file is reported in about 0.1 s.
- **Fast mode:** files with unchanged size, mtime, ctime and inode keep their hash between
  `watch` deep scans and with `scan --fast` (POSIX only).
- `watch` now notices a ctime change without a deep scan, so a timestomped edit is caught on
  the next tick.
- The dpkg database is parsed once per state and cached under a racy-timestamp guard, so
  provenance costs `watch` milliseconds per wakeup rather than a second.

## 0.4.0

- **Provenance.** Every change is checked against dpkg, rpm, pip RECORD and git `HEAD`. Changes
  that match a manifest are `explained` (info). A package file that no longer matches its
  manifest is `critical` (T1554). A tracked file edited outside git is `high`. Edited conffiles
  are named. On a real `apt-get install nginx`, all 69 changes under `/usr` are explained.
- The baseline seals package versions and manifest hashes, so a manifest rewritten without a
  version bump is caught (`forged`, critical) and explains nothing.
- A new `.pth` file that no package installed is `high` (T1546).
- `--no-provenance` and `--sysroot DIR` (for mounted images) on init, scan, watch and peacock.
- JSON and SARIF findings carry a `provenance` object; the HTML report shows it as a chip.
- MITRE ATT&CK technique IDs on every finding where the evidence is unambiguous, ATT&CK
  Navigator layers, and `argus attack-layer`.

## 0.3.1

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
