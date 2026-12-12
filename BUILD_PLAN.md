# argus 1.0: Build plan

> v0.3 tells you **what** changed and **how bad it looks**. v1.0 tells you **why** it changed,
> **whether you can prove it**, and **what it means in ATT&CK terms**. It also proves all of
> that with numbers measured head-to-head against AIDE on a real Linux system.

Progress is tracked in `docs/progress.md`. Decisions that deviate from this plan get an ADR in
`docs/adr/`.

---

## 1. Assessment of v0.3.1

What I checked: `main` at `f8aa718` (1,249 lines of code, 43 tests, 88% branch coverage), the
staged attack demo, a fresh `pip install` from the tag, and CI on Linux, macOS and Windows.

### Good cop
- **The core idea is sharper than most of the market.** Severity triage with reasons
  (timestomping, web shells, disguised executables, persistence paths, log wiping) is something
  AIDE, Tripwire OSS and Samhain don't do. They report *that* a file changed, not whether to care.
- **It takes the "watcher's own integrity" problem seriously.** The HMAC-sealed baseline, the
  hash-chained journal and the `.argusignore` that's sealed at init (so a live edit can't hide
  a shell) are all subtle, correct calls.
- **There are zero dependencies,** and it installs from a tag with `pip`. It runs on all three
  OSes, writes SARIF, and ships a GitHub Action whose inputs are injection-safe.
- **The demo is honest and reproducible.** `examples/attack_demo.py` stages a real-looking
  compromise and the output is real.

### Bad cop (why a sysadmin would still pick AIDE or Wazuh)
1. **It drowns in noise on a real server.** `apt upgrade` rewrites hundreds of files in
   `/usr`, and argus calls every one a `medium` "content changed". This is the #1 complaint about
   every FIM. There's no way to tell a package update from a rootkit replacing `/usr/bin/ls`.
2. **Root beats the seal.** The HMAC key lives on the same box (`~/.argus/key`). An attacker with
   root reads the key and forges a clean baseline. The README admits it, but admitting it isn't
   fixing it.
3. **Timestomping detection is half-done.** argus catches "content changed, mtime kept". It
   misses a *new* web shell whose mtime was copied from its neighbours (`touch -r index.php
   shell.php`), which is the more common trick. The kernel's ctime, which userspace can't set,
   would catch it, but argus doesn't record ctime.
4. **It isn't real-time.** Watch mode polls. A shell can be dropped, used and deleted between
   polls.
5. **There are no numbers.** No measured detection rate or false-positive rate, and no
   head-to-head with anything. Every claim is an assertion.
6. **It doesn't speak SOC.** There's no MITRE ATT&CK mapping, no ECS/CEF output, no Sigma rules,
   and no evidence pack mapped to PCI DSS 11.5.2 or NIST SI-7. That's the language FIM buyers
   use.
7. **It's hard to *see*.** There's no explainer site or live sample report. To understand it you
   have to clone the repo and run a script.

**Verdict:** the triage engine is the moat. Spend v1.0 on items 1–5. They turn argus from
"a nicer AIDE" into "the FIM that explains every change and proves it". Then spend what's left
on 6 and 7 so people can see it.

---

## 1b. The market (researched 2026-11-29)

| | Tamper-evident baseline | Severity triage | Timestomp | Content signatures | Who-did-it | Real-time | Package-aware | SARIF / CI | Zero-dep install |
|---|---|---|---|---|---|---|---|---|---|
| **argus 0.3** | ✅ HMAC + chain | ✅ | partial | ✅ | ❌ | polling | ❌ | ✅ | ✅ |
| AIDE 0.19 | ❌ (signing removed in 0.17) | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Tripwire OSS | ✅ site/local keys | per-rule | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ (dormant since 2018) |
| Samhain | ✅ PGP | partial | ? | ❌ | ? | ? | ❌ | ❌ | ❌ |
| Wazuh FIM | ❌ (agent SQLite, no documented protection) | rule levels | ❌ | via YARA/VT | ✅ whodata | ✅ | ❌ (ignore rules) | ❌ | ❌ |
| osquery / Auditbeat | ❌ | ❌ | ❌ | partial | partial | ✅ | ❌ | ❌ | ❌ |
| Defender / FileVantage / Qualys | vendor-held | ✅ | ? | ✅ | ✅ | ✅ | Qualys partial | ❌ | ❌ (paid agents) |

**What nobody does, and argus will own:**
1. **Published detection and false-positive numbers.** No FIM publishes them.
2. **Patch day with zero alerts.** Package-update noise is the oldest open complaint in this
   space (OSSEC lists in 2008, Wazuh forums, the AIDE Ubuntu spec). debsums and `rpm -Va` verify
   packages but aren't FIMs, and they trust a package database that root can rewrite.
3. **Append-aware log integrity** (PCI DSS 10.3.4: alert on altered logs, not on appended
   entries). No open-source FIM markets it.
4. **Honest tamper evidence:** off-host anchoring, plus a dead-man's switch (PCI DSS 10.7.2:
   detect when the FIM itself stops).
5. **FIM as a CI gate:** argus is the only FIM that emits SARIF.

Mandated by: PCI DSS 4.0.1 11.5.2, 10.3.4, 10.7.2 · NIST SP 800-53r5 SI-7 (1)(2)(6)(8),
AU-9(3) · SOC 2 CC7.1 · HIPAA 164.312(c)(2) · CIS Benchmarks "ensure AIDE is installed".

---

## 2. Feature candidates: good cop / bad cop

| Feature | Good cop | Bad cop | Verdict |
|---|---|---|---|
| **Provenance layer**: check each changed file against the package manager (dpkg md5sums, rpm), Python `RECORD` files and git | Kills the #1 FIM complaint. "Explained by `nginx` 1.24 → 1.26" vs "**`/usr/bin/ls` no longer matches its package**" (a rootkit). Nobody in open source does this inside the FIM | dpkg uses MD5 (weak, but it's an *explanation*, not the seal). rpm can't be tested on Windows or macOS | ✅ **Build.** Provenance can only *lower* severity when the new content matches a trusted manifest, and it *raises* severity when a package-owned file stops matching. Triage signatures still run on explained files |
| **Append-aware log integrity**: hash the old length of each log; growth that keeps the old bytes is `info`, a rewrite or truncation is `high` | PCI DSS 10.3.4 asks for exactly this. Turns log files from FIM noise into a control | Rotated logs look like truncation | ✅ **Build.** Rotation (`x.log` → `x.log.1` with the old prefix intact) is recognised and explained |
| **Package-database cross-check**: a dpkg manifest only explains a change if the manifest itself is unchanged since baseline, or changed together with a version bump | Stops root from "explaining" a trojan by editing `md5sums` | More state in the baseline | ✅ **Build** as part of the provenance layer |
| **MITRE ATT&CK mapping** + Navigator layer export | Speaks SOC. Every finding gets a technique ID (T1505.003, T1070.006, T1098.004…). The coverage map is a strong visual | Mapping can be over-claimed | ✅ **Build.** Map only where the technique is unambiguous, and list mappings in a doc table |
| **Forensic timestamps** (record ctime; flag new files with backdated mtime) | Closes the `touch -r` gap with a signal the attacker can't fake from userspace. Good forensic talking point (MACB) | `tar`/`cp -p` also produce mtime < ctime | ✅ **Build.** Fires only for files *added after the baseline* whose mtime predates the baseline. Archive extraction is explained by provenance when it comes from a package |
| **Real-time on Linux** via inotify (ctypes, still zero dependencies) | Drop-a-shell → alert in under a second, measurable. Polling stays as the fallback | inotify needs one watch per directory and has limits. No attribution | ✅ **Build.** Events are *hints* that trigger a targeted re-hash; the deep scan stays the source of truth |
| **SSH-signed baselines** (`ssh-keygen -Y sign/verify`) | Fixes "root beats the seal": the signing key stays on your laptop or YubiKey, and the server only holds the public key. Same mechanism git uses for signed commits. No new crypto, no dependencies | Re-baselining needs the operator's key, which is the point | ✅ **Build** as an opt-in mode next to HMAC |
| **Journal witness** (export the chain head for an external store) | Answers "truncation of the tail" | Needs somewhere external to put it | ✅ **Build (small):** `argus witness`, plus documented recipes (webhook, git, syslog) |
| **Benchmark harness + head-to-head vs AIDE** on real Ubuntu with real `apt` | The headline: *"a web shell hidden inside an apt upgrade: AIDE reports N changes, argus reports 1 critical"*. Hard numbers for the README and interviews | Scenario design can be biased toward argus | ✅ **Build.** Publish the scenarios, run AIDE with its stock Ubuntu config, and report where argus loses too |
| **SIEM outputs** (ECS JSON, CEF) + **Sigma rules** | SOC roles. Testable offline | More formats to maintain | ✅ **Build (small)** |
| **Evidence pack** (`argus evidence`: baseline, journal, report and verification steps in one archive, mapped to PCI DSS 11.5.2 / NIST SI-7) | Compliance buyers ask for exactly this | Mapping isn't certification | ✅ **Build**, with a clear "whether this meets your assessment is your assessor's call" |
| **`argus demo`** built-in (lab packaged in the wheel) + explainer site on GitHub Pages with a live sample report | Seeing it takes 10 seconds, and works after `pip install` | — | ✅ **Build** |
| YARA rules (optional `yara-python` extra) | Analysts know YARA | Breaks the zero-dependency story if it's core | ➖ **Stretch:** optional extra only |
| Windows alternate data streams | Web shells hidden in `file.txt:evil.aspx` are a real trick most FIMs miss | Windows-only, needs ctypes FindFirstStreamW | ➖ **Stretch** |
| Who-did-it attribution (auditd / eBPF / ETW) | The thing commercial EDRs sell | Root, kernel features, per-OS code, big effort | ❌ **No.** Document how to pair argus with auditd |
| Agent/server fleet, web dashboard, RBAC | "Enterprise" | Huge effort, dilutes the zero-dep story, and Wazuh already exists | ❌ **No.** SIEM outputs cover fleets |
| Kernel module / IMA integration | Real-time and tamper-proof | Niche, root, distro-specific | ❌ **No** |
| ML anomaly model | Buzzword | No labelled data. Heuristics plus provenance tell a better, explainable story | ❌ **No** |

---

## 3. Phases

Each phase is one branch and one PR (`Phase N: name`), merged when CI is green.

### Phase 0: Tooling ✅
ruff lint and format, a branch-coverage gate (85%), the full OS matrix, and this plan.

### Phase 1: MITRE ATT&CK mapping
- Every triage reason that maps unambiguously carries an ATT&CK technique ID. The finding JSON,
  SARIF (`tags`, help URI) and HTML report all show it.
- `argus attack-layer` writes an ATT&CK Navigator layer (JSON) of what argus can detect, and
  `--from-scan` writes one of what a given scan *found*.
- `docs/attack-mapping.md`: a table of technique, rule, example and limits.
- **AC:** every rule with a mapping has a test asserting the technique. The layer validates
  against the Navigator layer format (version 4.5 keys present).

### Phase 2: Provenance layer: "why did it change?"
- `argus/provenance/`: `dpkg` (reads `/var/lib/dpkg/info/*.md5sums` and `*.conffiles`; no
  subprocess), `rpm` (via `rpm -qf --dump` when `rpm` exists), `python` (site-packages
  `*.dist-info/RECORD`, sha256), and `git` (blob SHA-1 vs `HEAD`, untracked and ignored status).
- Each changed file gets a `provenance` verdict: `explained` (new content matches a trusted
  manifest: package, wheel or commit), `contradicted` (a manifest owns the file and the new
  content does **not** match), or `unknown`.
- Severity rules: `explained` drops ordinary churn to `info`, but triage signatures still run,
  so a web shell in a git commit is still critical. `contradicted` makes a package or wheel
  file `critical` ("`usr/bin/ls` no longer matches package coreutils"), and a git-tracked file
  `high`. Changed package conffiles are `medium` ("admin-edited config").
- New `.pth` files in site-packages are flagged `high` (they run code at interpreter start).
- **Package-database cross-check:** the baseline records each dpkg package's version and a hash
  of its `md5sums`. A manifest that changed with no version bump is itself a `critical`
  finding, and can't explain anything.
- Provenance is on by default when the sources exist, and `--no-provenance` turns it off.
- **AC:** tests with synthetic dpkg/RECORD/git fixtures cover each verdict. A Docker/CI test on
  real Ubuntu installs a package after a baseline: the files come out `explained`, while a
  hand-modified package file is `critical`.

### Phase 3: Forensic timestamps and real-time
- Record `ctime_ns` (and inode) in the baseline (format v2, still reading v1).
- New rule: a file added after the baseline whose mtime predates the baseline, but whose ctime
  is after it, is a **backdated new file** (`high`, T1070.006).
- **Append-aware logs:** for files under `log/`/`logs/` or named `*.log`, the baseline keeps a
  hash of the content. If the file grew and its first *old-size* bytes hash the same, it's
  `info` ("appended"). A changed prefix or a truncation is `high` (T1070.002), unless a rotation
  explains it (the old content now lives in `name.1` or `name.1.gz`'s neighbour).
- Fast mode: skip re-hashing when size, mtime, ctime and inode are all unchanged (ctime can't
  be set from userspace), with a full deep scan every N ticks.
- `watch` on Linux uses inotify through ctypes for sub-second detection and falls back to
  polling elsewhere. `--realtime auto|on|off`.
- **AC:** a Linux test drops a file and asserts detection in under 1 s on inotify. The backdated
  rule has a test (Linux, macOS). A v1 baseline still loads.

### Phase 4: Root can't forge it
- `argus init --sign-key ~/.ssh/id_ed25519` writes `baseline.json.sig` with
  `ssh-keygen -Y sign -n argus-baseline`. `scan` and `verify` take `--allowed-signers FILE`
  and refuse a baseline whose signature doesn't verify (exit 2). The private key never needs
  to be on the watched host: you can sign on a laptop and copy the baseline over.
- **Dead-man's switch:** `argus heartbeat --max-age 1h` exits non-zero (and fires
  `--on-drift`) when the journal's last scan is older than the limit, covering PCI DSS 10.7.2.
- `argus witness` prints or posts the journal's chain head, so an external store can later
  prove the journal wasn't truncated. `verify --witness HEAD` checks it.
- An ADR explains HMAC vs SSH signatures, and why argus doesn't roll its own crypto.
- **AC:** tests sign and verify with a throwaway key (skipped when `ssh-keygen -Y` isn't
  available). A tampered baseline or signature exits 2. A truncated journal fails against a
  recorded witness.

### Phase 5: Measured, not claimed
- `bench/`: a scenario corpus (inert attacks and benign churn), a runner, and metrics:
  detection rate, false-positive rate at `high`, **attack rank** (how far down the output the
  attack is), time to detect, and scan throughput.
- **False-positive stress test:** run the content signatures over every file in a real
  WordPress release (downloaded in CI; it legitimately uses `base64_decode` and friends) and
  report the false-positive count.
- **Head-to-head on real Ubuntu** (CI job and Docker script): baseline, then `apt install` or
  upgrade a real package, plant one inert web shell, one timestomped binary and one SSH key
  among the churn, and run **AIDE (stock config)** and **argus** on the same tree.
- The results table is written into the README between `<!-- bench:start -->` markers, and
  `docs/benchmarks.md` holds the method and limitations.
- **AC:** the benchmark runs in CI on every PR to main and the README numbers are generated by
  it. AIDE's own output counts are reported as measured, not hand-picked.

### Phase 6: Speaks SOC and audit
- `--format ecs` (Elastic Common Schema JSON lines) and `--format cef`.
- `deploy/sigma/`: rules for critical drift, contradicted provenance, seal broken and
  backdated files.
- `argus evidence OUT.zip`: baseline, signature, journal, the latest HTML/SARIF/JSON report,
  a `VERIFY.md` with exact commands, and `controls.md` mapping to PCI DSS 4.0.1 11.5.2 / 10.3.4 /
  10.7.2, NIST SP 800-53r5 SI-7 (1)(2)(6)(8) and AU-9(3), SOC 2 CC7.1 and HIPAA 164.312(c)(2).
- **AC:** ECS output validates required fields. The evidence pack round-trips (`argus verify`
  works on the extracted pack).

### Phase 7: See it in 10 seconds
- `argus demo`: the attack lab ships inside the package and writes a report; it works right
  after `pip install`.
- An explainer site on GitHub Pages (`site/`, static, no build step): the layers, the
  head-to-head numbers, an interactive sample report generated by CI from the demo, and the
  ATT&CK coverage map.
- README revamp: problem, layered architecture (mermaid), demo, measured results, a comparison
  table against the market, and the threat model.
- Release **v1.0.0**.

### Stretch (only if time remains)
YARA extra, Windows ADS detection, container image.

---

## 3b. After 1.0: `argus hunt` (planned 2026-12-11)

### Why
Every FIM, argus 1.0 included, only helps if it was installed *before* the break-in, because it
needs a known-good baseline. Most compromised servers never had one. The people who need an
integrity tool most are the ones whose box already looks wrong, and today they get nothing from
argus.

**What responders do today** (researched 2026-12-11):
- **Package checks:** they run `dpkg --verify`, `debsums` or `rpm -Va`, which print every
  mismatch unranked, config edits included.
- **Ownership checks:** they run `dpkg -S` / `rpm -qf` by hand on anything that looks odd.
- **Process checks:** they check `/proc/*/exe` for processes running from deleted or unowned
  binaries.

Practitioner write-ups rank the same first tier (unowned setuid binaries, unowned systemd units,
unowned binaries in system paths), but no open-source tool does the ranking. The tools that
exist sit in one of three groups:
- **Raw package verifiers** (debsums, `rpm -Va`): no ranking, no persistence checks.
- **Baseline tools** (AIDE, Tripwire, rkhunter's file-properties test, Wazuh): useless without
  a pre-incident snapshot.
- **Signature scanners** (LOKI, THOR, chkrootkit): they find only what is already catalogued.

**Pitch:** *No baseline? argus still finds it.* `argus hunt` turns that manual first hour into
one command with a ranked, explained, ATT&CK-mapped answer. It reuses what 1.0 already has:
provenance readers that work on a mounted image (`--sysroot`), triage signatures and path rules,
timestamp rules, and every output format.

### Phase 8: `argus hunt`, no baseline needed
`argus hunt [ROOT] [--sysroot DIR] [--since DATE] [--format text|json|sarif|ecs|cef] [--report FILE]`
walks ROOT once. It needs no key and no baseline, and writes nothing inside ROOT. Each file
gets one verdict:

| Signal | Severity | ATT&CK |
|---|---|---|
| Package-owned file (dpkg, rpm, pip RECORD) whose content no longer matches its manifest | critical | T1554 |
| dpkg manifest (`info/*.md5sums`) whose ctime is later than the package's own `.list`: rewritten after install, maybe to hide a trojan | high | T1554, T1070 |
| setuid/setgid file that no package owns | critical | T1548.001 |
| Unowned executable or library in a system path (`/usr/bin`, `/usr/sbin`, `/usr/lib*`, `/bin`, `/sbin`, `/lib*`) | high | T1036.005 |
| Unowned persistence file: systemd unit or timer, cron entry, `ld.so.preload`, PAM config, sudoers, `rc.local`, shell profile | triage's path-rule severity | per rule |
| Package conffile edited since install | low, raised by content signatures (for example `pam_permit` in `pam.d`) | per signature |
| Content signature (web shell, reverse shell, miner) in any readable file outside package-owned paths | the signature's severity | per signature |
| mtime earlier than ctime by more than the slack, on an unowned file in a system or persistence path | high; low inside a burst of 20+ (an unpacked archive) | T1070.006 |
| `systemctl enable` link to a unit a package ships | info (explained) | |
| **Live only** (`ROOT` is `/` on Linux): a process whose `/proc/<pid>/exe` is deleted or unowned | critical when deleted, high when unowned | T1070.004, T1036 |

- **Ranking:** findings sort most severe first, and the text output ends with a timeline of the
  newest ctimes in system and persistence paths. `--since` keeps only files whose ctime is
  later than DATE.
- **Exit codes:** 0 = nothing at medium or above, 1 = medium, 2 = high or critical,
  3 = error.
- **Expected noise is explained, not shown:**
  - **Package tooling:** files that package tools generate (`/etc/alternatives`,
    `ld.so.cache`, `__pycache__`, icon and mime caches, `initramfs`, the dpkg and rpm databases)
    are explained by name.
  - **Local software:** `/usr/local` and `/opt` are reported as low ("not package-managed"),
    not high.
- **Offline images:**
  - **Mode:** `--sysroot /mnt/image` reads the image's own package database.
  - **Execution:** it never executes anything from the image. rpm uses the *host* `rpm --root`.
  - **Mounting:** the docs say to mount read-only with `noatime`.
- **Limits, documented in `docs/hunt.md`:**
  - **Live boxes:** on a live box, root can rewrite the package database. The ctime check and
    the offline-image mode are the answers, not claims of certainty.
  - **Kernel rootkits:** a kernel rootkit can hide files from every userspace tool. Hunting an
    image from a clean host is the fix.
- **Benchmark (`bench/hunt.py`)**, run in a throwaway `ubuntu:24.04` container:
  - **Churn:** install nginx and php, edit configs, add a site.
  - **Plants:** inert attacks that need no baseline to find:
    - a modified package binary with its mtime restored
    - an unowned `.so` plus `ld.so.preload`
    - a web shell in uploads
    - a root `authorized_keys`
    - a setuid shell copy in `/var/tmp`
    - an unowned systemd unit plus its enable link
    - a backdated cron file
    - `pam_permit` in `common-auth`
    - a rewritten `md5sums` that hides the modified binary
  - **Comparison:** run `debsums -s`, `dpkg --verify` and `argus hunt` on the same tree, and
    record for each tool the attacks found, where each lands, total lines, high-or-worse noise,
    and wall time.
  - **Where it runs:** CI runs it on main, nightly and on demand, like the AIDE head-to-head
    (ADR 0003). The corpus-style subset runs on every PR.
- **Offline test:** `docker export` the planted container, extract it, and hunt it with
  `--sysroot` from the runner. It must find the same attacks.

**AC:**
- [ ] **Recall:** every planted attack is high or worse in `argus hunt`, live and offline.
- [ ] **Noise:** high-or-worse false positives on the stock-plus-churn container are published
  and at most 3.
- [ ] **Results:** results are in `bench/results/hunt.json`. The README and site numbers carry
  `data-bench` and are checked by `tests/test_bench.py`.
- [ ] **Comparison:** the debsums and `dpkg --verify` columns are measured, not described.
- [ ] **Safety:** `argus hunt` never writes inside ROOT. A test asserts that the tree's
  mtimes, ctimes and file list are unchanged.
- [ ] **Coverage:** every new technique appears in the ATT&CK doc and the coverage grid.
- [ ] **Docs:** `docs/hunt.md` covers method and limits, the README gains a hunt section, and
  the site gains a "No baseline?" section.

### Phase 9: Ship it as a drop-in tool
argus is stdlib-only, so it can be one file a responder copies onto a suspect box:
`curl -LO …/argus.pyz && python3 argus.pyz hunt /`.

- **Single file:** `argus.pyz` is built with `python -m zipapp` in a release workflow. It runs
  on Python 3.10+ with nothing installed.
- **Supply chain:** the release workflow also publishes `SHA256SUMS`, plus a GitHub artifact
  attestation (`actions/attest-build-provenance`) that anyone can check with
  `gh attestation verify argus.pyz -R danielguillaumont/argus`.
- **PyPI:** publish as `argus-fim` through trusted publishing (OIDC, no token in the repo). The
  owner must add the trusted publisher on pypi.org once. Until then the step is skipped, with
  the reason stated.
- **GitHub Action:** `action.yml` gains `mode: hunt`. The Marketplace listing is an owner action
  on the release page.
- **Release:** v1.1.0, with the README install box leading with the one-file download.

**AC:**
- [ ] **Single file runs clean:** a CI job downloads the built `argus.pyz` into a fresh
  `ubuntu:24.04` container with only `python3`, and runs `hunt` and `demo` from it.
- [ ] **Provenance checks:** `gh attestation verify` passes on the release asset, and
  `SHA256SUMS` matches.
- [ ] **PyPI:** `pip install argus-fim` works from PyPI, or is skipped with the reason in the PR
  and `docs/progress.md`.

### Not now
WordPress core/plugin checksums (needs network), verifying against cached `.deb` files (Ubuntu's
`data.tar.zst` needs zstd, which joins the stdlib only in 3.14), and a fleet dashboard. Each stays
a candidate for a later plan. Container drift became Phase 10 (section 3c).

## 3c. Containers: `argus hunt --container` (planned 2026-12-12)

### Why
Web apps that get compromised increasingly run in containers. The responder's question is
"what changed in this container since it started from its image?". Today's answers:
- **`docker diff`:** lists every added, changed and deleted path, unranked, with no contents.
  Logs, caches and pid files sit next to a dropped web shell.
- **Runtime sensors (Falco, Tetragon):** good, but only if they were installed before the attack.
  That's the same "no baseline" problem argus hunt already solves for hosts.
- **Image scanners (Trivy, Grype):** look at the image's CVEs, not at what changed in a running
  container.

The image is a free baseline that nobody sealed: its layers are what shipped. argus already ranks
files without a baseline, so the container case is the hunt with a much smaller, sharper question.

### Phase 10: `argus hunt --container`
- **The drift:** `argus hunt --container NAME` asks the engine (Docker or Podman, through its CLI)
  for two things, read-only:
  - `inspect`: the container's PID, start time and image
  - `diff`: the paths added (A), changed (C) or deleted (D) since the container started
- **Read it from the outside:** the added and changed files are read through `/proc/<pid>/root`,
  the container's own view of its filesystem, with the *image's* package database. Nothing runs
  inside the container: argus never calls `exec`, `cp` or `export`, and never writes there.
- **Every drift path is inside the window.** The incident window defaults to the container's start
  time, so unowned persistence there rises to `high`, as `--since` does on a host. Package files
  that changed in a container are `critical`, because images are rebuilt, not patched in place.
- **Deletions:** a deleted file that the image's packages ship is `medium`. A deleted log or shell
  history is `high` (T1070.002/.003).
- **Processes:** only the container's processes (same PID namespace). Their executables resolve
  inside the container: running from a deleted file, from memory, or from a writable or hidden
  directory.
- **`--image-too`:** also hunts the unchanged image files, to catch an image that was poisoned
  before it ran. Off by default: that answers a different question and is slower.
- **No root, or Docker Desktop:** `/proc/<pid>/root` needs root on a Linux host. Otherwise argus
  exits 3 with the one-line alternative: hunt from a helper container that shares the target's PID
  namespace, as the Phase 8 offline benchmark does.

**Benchmark (`bench/container.py`, CI on main, nightly and on demand):**
- **The box:** the official `nginx` image (Debian-based), running.
- **Normal life:** requests served, a config edit and reload, a site deployed with `docker cp`,
  and temp and cache files written.
- **Inert plants:**
  - a web shell in the docroot
  - a modified package binary with its mtime restored
  - `ld.so.preload` pointing at a library no package installed
  - a root `authorized_keys`
  - an extra uid-0 account
  - a setuid copy of `true` in `/var/tmp`
  - a copy of `sleep` *running* from a hidden directory in `/tmp`
  - a copy of `sleep` running from `/dev/shm`, then deleted
- **The comparison:** `docker diff` and `argus hunt --container` on the same container, recording
  lines, ranks, high-or-worse noise and time.

**AC:**
- [ ] Every planted file and process is `high` or worse. High-or-worse false positives on the
  churned container are published and at most 2.
- [ ] argus never runs anything inside the container or writes to it. A test asserts the exact
  engine commands it runs (`inspect` and `diff` only), and the benchmark checks `docker diff` is
  the same before and after the hunt.
- [ ] Unit tests use a fake engine and a fake `/proc`, with no Docker needed. The real run is in
  CI on a Linux host.
- [ ] Results go to `bench/results/container.json`, and the README and site numbers carry
  `data-bench` and are checked.
- [ ] Docs: a "Containers" section in `docs/hunt.md` (method, the helper-container recipe,
  limits) and a README line. Release v1.2.0.

---

## 3d. Alpine: apk provenance (planned 2026-12-12)

Phase 10 hunts containers, and many containers are Alpine. Without apk, argus can verify no
package file there: Alpine's binaries are unowned, busybox's 300 applet links unexplained.

### Phase 11: Alpine
- **Read `/lib/apk/db/installed` directly** (no subprocess, like dpkg, so it works on an image or a
  container's root). `P`/`V` name the package, `F`/`R` the file, `Z` its checksum: `Q1` + base64
  SHA-1 (`Q2`, SHA-256, accepted). apk v3 keeps this format.
- **Symlinks are checked too.** apk records a symlink's checksum as that of its target path, so a
  package link pointed elsewhere is `critical`. dpkg and rpm can't do this.
- **busybox applet links** (`/bin/ps -> /bin/busybox`) are made by an install script, not shipped.
  busybox lists them in `/etc/busybox-paths.d/`, which counts only if a package shipped the list;
  each must still point at `/bin/busybox`.
- **Config files:** apk protects `/etc` as a whole, so `etc/` is config, except `etc/init.d`
  (OpenRC scripts) and `etc/apk`.
- **Baselines:** each package's database stanza is hashed into the seal, so a checksum rewritten
  without a version bump is `forged`, as for dpkg's `md5sums`.
- **Alpine persistence:** `/etc/periodic/*` (busybox crond) and `/etc/local.d/*` (OpenRC) join the
  path rules. The uid-0 check runs on `/etc/passwd` whether or not a package owns it (Alpine ships it).

**AC:**
- [ ] A clean `alpine` and `nginx:alpine` hunt has nothing above `low`.
- [ ] The container benchmark gains an Alpine flavor (`nginx:1.27-alpine`): every plant `high` or
  worse, at most 2 other highs, `docker diff` unchanged; CI runs it on main and nightly.
- [ ] Unit tests on a synthetic Alpine root, and a real-apk end-to-end test (`apk add`, a modified
  binary, a redirected applet link, a rewritten database, `apk del`) in CI on `alpine:3.21`, where
  the whole unit suite also runs on musl and busybox.
- [ ] Docs (provenance, hunt, README, site), release v1.3.0.

---

## 4. Safety rules
- Attack fixtures are **inert**: short strings that match a signature but don't function
  (no listener, no real C2, unroutable documentation IPs like `198.51.100.0/24`).
- Benchmarks and real-world tests touch only throwaway CI VMs or Docker containers, never
  the developer's host system directories.
- argus never deletes, quarantines or "fixes" files. It's a detector.
