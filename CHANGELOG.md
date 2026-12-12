# Changelog

## 1.3.0

**Alpine.** Many containers are Alpine, and argus could vouch for no package file there.

- **apk provenance:** `scan`, `watch` and `hunt` read Alpine's `lib/apk/db/installed`
  directly, with no subprocess, so a mounted image or a container's root works too.
  - A modified package file is critical (`hunt`) or `contradicted` (`scan`).
  - **Symlinks are checked as well:** apk records where each package link points, so a link
    redirected to an attacker's copy is critical. dpkg and rpm can't check links.
  - **busybox's 300 applet links** (`/bin/ps -> /bin/busybox`) count as busybox's, from the list it
    writes in `/etc/busybox-paths.d/`. Each must still point at busybox.
  - `/etc` is config, as apk protects it. A baseline seals each package's database stanza, so a
    checksum rewritten without a version bump is `forged`.
- **Alpine persistence:** `/etc/periodic/*` (busybox crond) and `/etc/local.d/*` (OpenRC) are path
  rules now.
- **Fix:** the uid-0 check on `/etc/passwd` now runs when a package owns the file; Alpine ships
  it in one.
- **Measured:**
  - A clean `alpine` or `nginx:alpine` hunt has nothing above low.
  - On a running `nginx:1.27-alpine`, after a config reload, a `docker cp` deploy and an
    `apk add`, `argus hunt --container` puts all 10 Alpine plants at high or worse, with 0 other
    highs. `docker diff` lists 72 unranked lines and misses the deleted binary.
  - CI runs the unit suite on Alpine (musl, busybox), a real-apk end-to-end test on every PR, and
    the Alpine benchmark on main and nightly.

## 1.2.0

**Containers.** A running container's image is a baseline nobody had to seal.

- **`argus hunt --container NAME`**: ranks what changed in a running container since it
  started from its image.
  - It asks Docker or Podman for two things only, `inspect` and `diff`. It never runs `exec`,
    `cp` or `export`, and never writes inside the container.
  - It reads each changed file through `/proc/<pid>/root` and checks it against the image's own
    package database.
  - The incident window opens at the container's start, so new unowned keys and cron entries are
    high.
  - A deleted log or shell history is high; a deleted package file is medium.
  - It checks only the container's own processes, matched by PID namespace, including one running
    from a file that has since been deleted.
  - `--image-too` also hunts the files the image shipped.
  - Without root on the host (or on Docker Desktop), it exits 3 and prints the helper-container
    command that works.
- **Hunt, everywhere:** a package's static web page (`index.html`, `.css`, `.js`, images)
  replaced in a web root is now low (a site deploy), not a critical tampered package file.
  Scripts and executables there stay critical, and signatures still apply.
- **Measured:** on a running nginx container, after a config reload, a `docker cp` deploy and an
  apt install:
  - `argus hunt --container` puts all 9 planted attacks at high or worse in 13 findings, with no
    other high findings.
  - `docker diff` lists 160 unranked lines and cannot show the program whose file was deleted.
  - `docker diff` is the same before and after the hunt.
  - CI reruns this on main and nightly.

## 1.1.0

**No baseline? argus hunts anyway.** Most breached servers never had a baseline sealed. argus
is now a tool you copy onto one and run.

- **`argus hunt [PATH]`**: a ranked sweep of a box nobody baselined. It covers:
  - package files checked against dpkg, rpm, pip `RECORD` and git
  - dpkg manifests rewritten after install, caught by their ctime
  - unowned setuid, system-path and tmp executables
  - persistence that no package shipped, and a `systemd` unit starting a program from `/tmp`
  - web shells, a PAM bypass, extra uid-0 accounts and backdated files
  - live processes running from a deleted file or from memory

  `--since` raises anything unowned that changed inside the incident window. Hunt never writes to
  the tree. Point it at a mounted image (`argus hunt /mnt/image`) and it uses the image's own
  package database. Output: text, JSON, ECS, CEF, SARIF and the HTML report. Method and limits
  are in `docs/hunt.md`.
- **Measured:**
  - On a planted Ubuntu 24.04 box that nobody baselined, `argus hunt --since` ranks all 11 planted
    attacks #1 to #11 with no other high findings. `debsums -s` and `dpkg --verify` find 1 each.
  - Hunted from outside, through the box's root, it still finds 11/11.
  - CI reruns this on main and nightly.
- **`argus.pyz`**: the whole tool in one 71 KB file that runs on any Python 3.10+ with nothing
  installed:
  - The build is reproducible: rebuild from the tag and the bytes match.
  - Each release ships with `SHA256SUMS` and a signed GitHub build-provenance attestation
    (`gh attestation verify argus.pyz -R danielguillaumont/argus`).
  - CI runs the file in a bare `ubuntu:24.04` that has only `python3`.
- **Release workflow**: a pushed tag builds, attests, smoke-tests and publishes. PyPI (`argus-fim`)
  uses trusted publishing once the owner turns it on (`docs/release.md`).
- **GitHub Action**: `mode: hunt` (no key, no baseline) and a `since` input.
- New PAM-bypass signature (`auth sufficient pam_permit.so`, T1556.003). The ATT&CK map adds
  T1036.005, T1070, T1070.004 and T1620.

## 1.0.0

argus 1.0 is the build plan finished: provenance, forensic timestamps, real-time watch,
signatures the box's root can't forge, benchmarks against AIDE, SIEM and audit output, and a
demo you can run in ten seconds.

- **`argus demo`** ships in the package: a staged break-in in a throwaway directory, triaged,
  then a forged baseline refused with exit 2 and the journal showing the scan that caught it.
  `--open` shows the HTML report. `examples/attack_demo.py` now just runs it.
- **README** leads with the demo, a diagram of the five layers, and a comparison with AIDE,
  Tripwire OSS and `debsums` / `rpm -Va`.
- **`docs/index.html`**, an explainer page for GitHub Pages. Every number it quotes is tested
  against `bench/results`.
- The demo screenshot shows all five acts, including the HERMES alert from stderr.

## 0.8.0

- **`--format ecs`** (Elastic Common Schema 8.11, NDJSON) and **`--format cef`** (ArcSight CEF) on
  `scan` and `watch`: one event per finding, with severity, reasons, ATT&CK technique and
  sub-technique IDs, provenance verdict, and the file's hash and times. A broken seal is also an
  event (`event.action: baseline-tampered`). `watch` keeps its chatter on stderr so stdout is pure
  events. Field reference in `docs/siem.md`.
- **Six Sigma rules** in `deploy/sigma/`: critical drift, packaged file contradicted, baseline
  tampered, backdated new file, web shell, log or history tampering. Tests evaluate each rule
  against events argus really emits.
- **`argus evidence PACK.zip`**: refuses a baseline or journal that doesn't verify, then bundles
  the baseline, the journal, a fresh scan in every format, the scan cadence, a controls mapping
  (PCI DSS v4.0.1 11.5.2 / 10.3.4 / 10.7.2, NIST 800-53 SI-7(1)(2)(6)(8), AU-9(3), SOC 2 CC7.1, HIPAA
  164.312(c)) and a `VERIFY.md`, under an HMAC'd and optionally SSH-signed manifest.
- **`argus verify --evidence PACK.zip`** catches edited, added or missing files, a rebuilt
  manifest, the wrong key, and a swapped journal. Without the key, it lists what it couldn't check.
- SSH signatures take a namespace. Evidence packs use `argus-evidence`, so a pack signature can
  never pass as a baseline signature, or the reverse.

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
