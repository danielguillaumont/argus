# argus 1.0: Build plan

> v0.3 tells you **what** changed and **how bad it looks**. v1.0 tells you **why** it changed,
> **whether you can prove it**, and **what it means in ATT&CK terms**. It also proves all of
> that with numbers measured head-to-head against AIDE on a real Linux system.

`CLAUDE.md` holds the operating rules. Progress is tracked in `docs/progress.md`. Decisions that
deviate from this plan get an ADR in `docs/adr/`.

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

## 4. Safety rules
- Attack fixtures are **inert**: short strings that match a signature but don't function
  (no listener, no real C2, unroutable documentation IPs like `198.51.100.0/24`).
- Benchmarks and real-world tests touch only throwaway CI VMs or Docker containers, never
  the developer's host system directories.
- argus never deletes, quarantines or "fixes" files. It's a detector.
- No AI attribution anywhere (commits, PRs, docs).
