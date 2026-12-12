# argus

[![ci](https://github.com/danielguillaumont/argus/actions/workflows/ci.yml/badge.svg)](https://github.com/danielguillaumont/argus/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.10%E2%80%933.13-blue)
![dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![license](https://img.shields.io/badge/license-MIT-lightgrey)
[![PyPI](https://img.shields.io/pypi/v/argus-fim?label=pypi%20argus-fim)](https://pypi.org/project/argus-fim/)
[![release](https://img.shields.io/github/v/release/danielguillaumont/argus)](https://github.com/danielguillaumont/argus/releases/latest)

**A hundred-eyed file integrity monitor that tells you which changes are an attack.**

`argus` fingerprints every file in a directory, seals that baseline with an
HMAC key, and on every scan it **triages** what changed. A dropped web shell,
a timestomped config, or a wiped log lands at the top in red. A typo fix in
`about.html` sits quietly at the bottom.

**No baseline? It hunts anyway.** `argus hunt` ranks what no package, commit or admin vouches for
on a live server, a mounted disk image, or a running Docker or Podman container, Alpine included.

Pure Python standard library. No dependencies. Linux, macOS, Windows.

**[Website](https://danielguillaumont.github.io/argus/)** ·
**[Sample report](https://danielguillaumont.github.io/argus/sample-report.html)** ·
**[Benchmarks](#measured-not-claimed)** ·
**[Latest release](https://github.com/danielguillaumont/argus/releases/latest)** ·
**[GitHub Action](https://github.com/marketplace/actions/argus-integrity-scan)**

```bash
curl -LO https://github.com/danielguillaumont/argus/releases/latest/download/argus.pyz
python3 argus.pyz demo          # a staged break-in, caught in ~10 seconds
sudo python3 argus.pyz hunt /   # no baseline? hunt the box as it is
sudo python3 argus.pyz hunt --container web   # or a running container
```

One 77 KB file that runs on any Python 3.10+ with nothing installed: copy it onto a suspect box
and go. Every release is reproducible, checksummed and attested ([check a download](docs/release.md)).

![argus demo: Hermes plants a web shell, a timestomped config, an SSH key, a reverse shell, a scrubbed log and a backdated implant; argus ranks them critical and high above two harmless edits, then refuses a forged baseline with exit 2, and the journal still holds the scan that caught him](docs/demo.svg)

That's real output from `argus demo` (timestamps normalized;
[`tools/render_demo_svg.py`](tools/render_demo_svg.py) regenerates the image). Everything happens in
a throwaway directory with a throwaway key, and every "attack" is inert text.

## How it fits together

```mermaid
flowchart LR
    FS[(watched tree)] -->|hash, stat, ctime, inode| SNAP[snapshot]
    BASE[sealed baseline<br/>HMAC + optional SSH signature] --> DIFF
    SNAP --> DIFF{diff}
    DIFF --> TRIAGE[triage<br/>signatures, timestomping,<br/>backdating, log rewrites, paths]
    TRIAGE --> PROV[provenance<br/>dpkg / rpm / apk / pip / git]
    PROV --> OUT[findings ranked by severity<br/>with ATT&CK IDs]
    OUT --> T[terminal] & H[HTML report] & S[SARIF] & E[ECS / CEF + Sigma] & P[evidence pack]
    OUT --> J[(hash-chained journal)]
    J --> W[witness / heartbeat]
```

Each layer answers a different question. **Did anything change?** (hashes against a sealed
baseline). **Does it look like an attack?** (triage). **Did someone we trust make the change?**
(provenance). **Can the attacker hide it afterwards?** (seal, signature, journal, witness,
heartbeat). **Who needs to know, and in what format?** (SARIF, ECS, CEF, Sigma, evidence packs).

## Compared with what's already out there

| | argus | AIDE | Tripwire OSS | `debsums` / `rpm -Va` |
| --- | --- | --- | --- | --- |
| hashes every file under a tree | yes | yes | yes | packaged files only |
| tells a package upgrade from tampering | yes: dpkg, rpm, apk, pip, git | no | no | yes |
| notices a rewritten package manifest | yes: version + manifest hash sealed | no | no | no: trusts it |
| ranks changes by how bad they look | severity + ATT&CK technique per finding | no: flat list | per-rule severity you write | no |
| timestomping and backdating | ctime vs mtime, kernel-stamped | reports raw attributes | reports raw attributes | no |
| log rewrites vs normal appends and rotation | yes | no | no | no |
| baseline the box's root can't forge | SSH-signed, verify-only key on the box | no (signing removed) | site/local keys | no |
| journal of every check, with a witness | hash-chained, `witness`, `heartbeat` | no | no | no |
| real-time | inotify, ~0.14 s to alert | no (cron) | no (cron) | no |
| works with no baseline | `argus hunt`: servers, disk images | no | no | packaged files only |
| running containers | drift since start, against the image's own packages | no | no | no |
| SIEM / audit output | ECS, CEF, SARIF, Sigma rules, evidence packs | text | text, email | text |
| install | one file or `pip`, zero dependencies | distro package | distro package | distro package |

The AIDE row is measured, not claimed: see the head-to-head below. The other columns describe
default behaviour as documented by each project. All of them are mature tools that do their core
job well, and argus borrows the idea of a sealed baseline from all of them.

## What makes it different

Most "hash my files" tools stop at *these files changed*. argus covers the
five things those tools usually miss.

### 1. A baseline the attacker can't quietly rewrite

If the baseline is just a JSON file, anyone who can plant a web shell can
also edit the baseline to match. argus signs it (HMAC-SHA256) with a key you
keep elsewhere. A forged baseline is refused with its own exit code:

```text
$ argus scan www
HERMES WAS HERE. baseline seal does not match: it was edited, or sealed with a different key.
       The watcher was put to sleep. Trust nothing this baseline says.
$ echo $?
2
```

**Root on the box can't forge it either, if you sign.** The HMAC key has to be readable
wherever scans run, so on its own it can't stop root. Sign the baseline with an SSH key that
lives on your laptop or a hardware token. The server then only holds the public half:

```bash
argus init /srv/www -b /var/lib/argus/www.json --sign-key ~/.ssh/id_ed25519
# on the server: one line per trusted key, the same format git uses for commit signing
echo "ops@example.com namespaces=\"argus-baseline\" $(cat ~/.ssh/id_ed25519.pub)" > /etc/argus/allowed_signers
argus scan /srv/www -b /var/lib/argus/www.json --allowed-signers /etc/argus/allowed_signers
```

From then on, a baseline re-sealed on the box (even with `ARGUS_KEY`) fails with exit 2,
because nobody there can produce a matching `baseline.json.sig`. `argus sign` signs an
existing baseline on another machine, and `ARGUS_ALLOWED_SIGNERS` sets the file for every
command. This uses `ssh-keygen -Y` (OpenSSH 8.0+) rather than hand-rolled crypto
([ADR 0001](docs/adr/0001-ssh-signatures.md)).

### 2. A history the attacker can't erase

Every `init`, `scan`, `accept`, watch alert, and broken seal is appended to
`journal.jsonl`. Each entry carries the MAC of the one before it, so if an
intruder deletes the scan that caught them, or edits an entry, the chain
breaks:

```text
$ argus log www
  2026-11-29T15:20:01Z  init        6 files
  2026-11-29T15:30:00Z  scan        0 changes
  2026-11-29T15:40:00Z  scan        6 changes, worst critical
  chain intact
```

Two more guards on the history:

- **Dead-man's switch.** An intruder who can't forge anything can still stop the scanner.
  `argus heartbeat --max-age 1h` exits 1 (and fires `--on-drift`) when nothing has been
  journaled for an hour. A quiet `watch` journals `alive` every 10 minutes, so a quiet watcher
  and a dead one look different. This covers PCI DSS 10.7.2.
- **Witness.** The chain can't show entries cut off the *end*. `argus witness` prints the head
  (`3:9f2c...`), or POSTs it with `--post URL`. Keep it somewhere off the box, and
  `argus verify --witness 3:9f2c...` later proves nothing was truncated or rebuilt.

```cron
*/30 * * * * argus heartbeat /srv/www -b /var/lib/argus/www.json --max-age 1h --on-drift /usr/local/bin/argus-alert
0 * * * *    argus witness   /srv/www -b /var/lib/argus/www.json --post https://witness.internal/argus
```

### 3. Triage, not a wall of diffs

| signal | example | severity |
| --- | --- | --- |
| content changed, mtime kept (timestomping) | `touch -r` after backdooring `wp-config.php` | critical |
| web shell / reverse shell / download cradle | `system($_GET[...])`, `/dev/tcp/...`, `IEX (New-Object Net.WebClient)` | critical |
| gained setuid/setgid | `chmod u+s` | critical |
| mtime moved backwards | backdated to blend in | high |
| new file whose mtime predates the baseline (its ctime doesn't) | `touch -d 2019-03-14 implant` | high |
| log or shell history rewritten or shrunk, with no rotated copy | `sed -i '/198.51.100.7/d' access.log` | high |
| disguised executable | `avatar.jpg.php`, `invoice.pdf` renamed to `invoice.php` | high |
| new ELF / PE / Mach-O binary | a dropped implant | high |
| persistence or auth path | `authorized_keys`, cron, systemd units, sudoers, `.htaccess`, `ld.so.preload` | high |
| logs or shell history removed | anti-forensics | high |
| encoded PowerShell, `curl \| sh`, miner pool URLs | | high |
| became world-writable | | high |
| new hidden file, newly executable | | medium |
| ordinary edit / removal | | medium |
| ordinary new file / rename | | low |
| log appended, or rotated to `x.log.1` / `x.log.1.gz` | normal logging | info |

Content signatures run on the first 512 KiB of each added or modified file,
and only those. Unchanged files are never re-read for signatures. Logs are
skipped, since an access log full of scanner payloads is a record of attacks,
not one.

The timestamp rules lean on **ctime**, which the kernel stamps on every write,
chmod and rename. `touch -d` and `touch -r` can set mtime to anything, but
userspace can't set ctime. So a file that appeared after the seal but claims a
2019 mtime was backdated. It could also have been copied in with `cp -p`, `tar x`
or `rsync -a`, and the finding says so. Package installs do this too, which is
where provenance comes in: dpkg-installed files are explained, so they don't
trip it.

### 4. It knows *why* a file changed

Run AIDE or Tripwire after `apt upgrade` and you get thousands of changed files to read past.
argus asks the package managers and git first. A change that matches a trusted manifest is
**explained** and drops to `info`; one that a manifest says is wrong is **contradicted**.

| source | what argus reads | contradicted means |
| --- | --- | --- |
| dpkg (Debian, Ubuntu) | `/var/lib/dpkg/status`, `info/*.md5sums`, `info/*.list`, directly | a package file was swapped: **critical**, T1554 |
| rpm (Fedora, RHEL, SUSE) | one `rpm -qa --qf` query | the same |
| pip | every `*.dist-info/RECORD` in `site-packages` | an installed module was edited: **critical** |
| git | the blob SHA-1s at `HEAD` | a tracked file was edited outside a commit: **high** |

On a stock Ubuntu 24.04 container, `apt-get install nginx` after the baseline changes 69 files
under `/usr`, and argus explains all 69. It's checked in CI on every PR
([`tests/system/dpkg_e2e.py`](tests/system/dpkg_e2e.py)). What's left over is what
maintainer scripts made, such as the `systemctl enable` link and the `rc*.d` links. Those are
the same places an attacker would use, so argus leaves them for you to read.

Here's a real Ubuntu 24.04 run. After the baseline, curl was installed with apt and one byte
was appended to `/usr/bin/ls`:

```text
$ argus scan /usr
argus  9917 files under watch, baseline sealed 2026-11-29T19:03:50Z
   CRITICAL  ~ modified  bin/ls
                         ELF executable binary
                         no longer matches package coreutils 9.4-3ubuntu6.3 (dpkg)
                         ATT&CK T1554
       51 changes, worst: critical
       50 explained by dpkg (hidden; --show-explained lists them)
```

An explanation can't hide malware. Content signatures still apply, so a web shell that arrives
in a git commit is still critical. The manifests live on the watched box, so the baseline also
seals every package's version and manifest hash. If a manifest is rewritten without a version
bump, that's a critical finding of its own and argus won't use it to explain anything. Details
are in [docs/provenance.md](docs/provenance.md).

### 5. No baseline? It hunts anyway

Every FIM, argus's own `scan` included, needs a baseline sealed *before* the break-in. Most
compromised servers never had one. `argus hunt` is for the first hour on such a box. It asks what
the box itself can still vouch for, and ranks everything nothing vouches for:

- **Package files** that no longer match dpkg, rpm, apk (Alpine), a pip `RECORD` or a git checkout.
- **Rewritten dpkg manifests:** an `md5sums` whose inode changed after its package's `.list`.
  Userspace can't set ctime.
- **Unowned files where intruders live:**
  - setuid files
  - binaries in `/usr/bin` and `/usr/lib`
  - binaries in `/tmp`, `/dev/shm` and dot-directories
  - systemd units, cron entries, PAM, `ld.so.preload`
- **Web shells and reverse shells,** extra uid-0 accounts, and backdated files.
- **Live processes** running from a deleted file, from memory, or from `/tmp`.

![argus hunt on a planted Ubuntu 24.04 box that was never baselined: the ld.so.preload, the PAM bypass, a systemd unit starting a setuid binary from /var/tmp, a trojaned passwd behind a rewritten dpkg manifest, a tampered yes, a web shell in uploads, a backdated cron entry, a root SSH key and a preload library rank critical and high; the admin's own unit and crontab sit at medium](docs/hunt.svg)

Real output from the benchmark's planted box ([capture](docs/hunt-demo.ansi), rendered by [`tools/render_demo_svg.py --hunt`](tools/render_demo_svg.py)).

It writes nothing inside the tree, and it reads a mounted image's own package database
(`argus hunt /mnt/image`), which is how you beat a rootkit that hides files on the live box.
Method and limits are in [docs/hunt.md](docs/hunt.md). The benchmark is below.

For a running container, `sudo argus hunt --container web` ranks what changed since it started from
its image: the files `docker diff` lists, checked against the image's own packages, plus the
container's processes and deleted logs. It asks Docker (or Podman) only for `inspect` and `diff`.
Alpine images are covered too: argus reads apk's database, and checks every busybox link.

## Measured, not claimed

Every number below is regenerated by `bench/run.py`. CI reruns the corpus on every PR and the AIDE
comparison on every merge to main and nightly. The corpus
is a synthetic web host with a normal week of churn (plugin updates, uploads, log rotation,
admin edits) and 16 inert attacks hidden in it. `tests/test_bench.py` fails the build if argus
misses one or if this table goes stale. The AIDE comparison runs both tools on the same real
Ubuntu filesystem.

<!-- bench:start -->

| measure | result |
| --- | --- |
| attacks detected at `high` or worse | **16 / 16** |
| ATT&CK technique on the finding | 16 / 16 |
| worst attack rank in the output | #17 of 179 findings |
| benign changes flagged `high` | 1 of 163 (`srv/www/site0/.htaccess`) |
| real WordPress 7.1.5 unpacked as new files: content-signature hits | 0 of 3785 (3 `high` from path and name rules) |
| full scan, 7,590 files / 0.6 MiB | 10.49 s, `--fast` rescan 4.81 s |
| `watch` time to alert (inotify, median of 3) | 0.142 s |

**Head-to-head on Ubuntu 24.04.5 LTS**: baseline, `apt-get install nginx`, then one inert web shell, one timestomped binary and one SSH key planted in the churn. Both tools ran on the same filesystem; AIDE used its stock Ubuntu config.

| | AIDE 0.18.6 | argus 0.7.0 |
| --- | --- | --- |
| entries reported | 288 | 195 |
| listed in the default output | 288 | 31 (explained package churn folded into one line) |
| of those, at `high` or worse | (no severities) | 4 |
| explained by the package manager | (no) | 166 |
| attacks found | 3 / 3 | 3 / 3 |
| rank of each attack in the output | #221, #260, #50 | #2, #1, #4 |
| check time | 215.4 s | 18.4 s |

**No baseline (`argus hunt`) on Ubuntu 24.04.5 LTS**: nothing was ever sealed. The box got `nginx php-fpm debsums`, a site, an edited conffile, a deploy key, an admin unit and crontab; then the incident window opened, `htop` was installed, and 11 inert attack files were planted (a tampered package binary, a trojaned setuid binary behind a rewritten dpkg manifest, a preload library, a web shell, a root key, a setuid file in a hidden tmp directory and the unit that starts it, a backdated cron entry, a PAM backdoor).

| | debsums 3.0.2.1 | dpkg --verify | argus hunt --since |
| --- | --- | --- | --- |
| lines or findings | 1 | 2790 | 17 (16 above `low`) |
| planted files found | 1 / 11 | 1 / 11 | 11 / 11 at `high` or worse |
| other findings at `high` or worse | (no severities) | (no severities) | 0 |
| where they land | #1, –, –, –, –, –, –, –, –, –, – | #571, –, –, –, –, –, –, –, –, –, – | #5, #4, #11, #10, #1, #7, #9, #6, #3, #8, #2 |
| time | 3.2 s | 0.8 s | 15.1 s |

Hunted again from outside, through the box's root (the code path of a mounted disk image): 11 / 11 at `high` or worse.

**A running container (`argus hunt --container`)** on `nginx:1.27`: pages were served, the config was edited and reloaded, a site was deployed with `docker cp` and `procps` was installed with apt; then 9 inert attacks were planted (a web shell, a package binary modified with its mtime restored, a root key, a uid-0 account, a setuid file and a program running from hidden tmp directories, a program whose file was deleted, a preload library and `ld.so.preload`).

| | docker diff | argus hunt --container |
| --- | --- | --- |
| lines or findings | 160 | 13 |
| attacks shown | 8 / 9 listed, unranked | 9 / 9 at `high` or worse |
| other findings at `high` or worse | (no severities) | 0 |
| where they land | #143, #92, #20, #8, #36, #23, –, #124, #4 | #6, #5, #8, #4, #7, #1, #2, #10, #3 |
| container changed by the check | no | no |

**The same on Alpine** (`nginx:1.27-alpine`: apk, musl, busybox), with `procps` installed by apk and 10 plants: a web shell, busybox itself modified with its mtime restored, a busybox applet link (`/bin/netstat`) pointed at a setuid copy in a hidden tmp directory, a root key, a uid-0 account, a `/etc/periodic` job, an OpenRC `/etc/local.d` script, and programs running from a hidden directory and from a deleted file.

| | docker diff | argus hunt --container |
| --- | --- | --- |
| lines or findings | 72 | 14 |
| attacks shown | 9 / 10 listed, unranked | 10 / 10 at `high` or worse |
| other findings at `high` or worse | (no severities) | 0 |
| where they land | #65, #42, #34, #72, #13, #19, #10, #3, #48, – | #6, #3, #4, #10, #5, #7, #9, #8, #1, #2 |
| container changed by the check | no | no |

<sub>Generated by `bench/run.py` from `bench/results/`. The first table was measured with argus 0.7.0 (Python 3.12.3, Linux 6.6.87.2-microsoft-standard-WSL2, 8 CPUs), and every PR re-runs the corpus and fails if its numbers no longer hold. Each other table was produced by its own benchmark, which CI re-runs on main and nightly. Method, limits and the remaining false positives: [docs/benchmarks.md](docs/benchmarks.md).</sub>

<!-- bench:end -->

## Install

| how | command |
| --- | --- |
| one file, nothing installed | `curl -LO https://github.com/danielguillaumont/argus/releases/latest/download/argus.pyz` then `python3 argus.pyz --help` |
| pip | `pip install argus-fim` ([PyPI](https://pypi.org/project/argus-fim/)) |
| from a checkout | `python -m argus --help` |

Every `argus` command below works the same as `python3 argus.pyz`. To check a download before
you trust it on a breached box, run `gh attestation verify argus.pyz -R danielguillaumont/argus`,
or rebuild it from the tag and compare: [docs/release.md](docs/release.md).

## Commands

| command | what it does |
| --- | --- |
| `argus hunt [PATH]` | no baseline: rank what no package, commit or admin vouches for (`--since DATE`, `--report`, `--sarif`, `--format ecs`) |
| `argus hunt --container NAME` | rank what changed in a running container since it started (`--engine podman`, `--image-too`) |
| `argus init [PATH]` | hash everything and seal a baseline (`--force` reseals) |
| `argus scan [PATH]` | compare against the baseline and triage (`--json`, `--report out.html`, `--sarif out.sarif`, `--fast`) |
| `argus watch [PATH]` | keep watching and print new drift as it happens (`--ticks N` for a bounded run) |
| `argus peacock [PATH]` | scan and write a self-contained HTML report you can filter by severity |
| `argus accept [PATH] FILE...` | approve specific changes into the baseline, so you don't have to reseal everything |
| `argus verify [PATH]` | check the seal, the SSH signature (`--allowed-signers`), the journal chain, and a witness (`--witness`) |
| `argus verify --evidence PACK.zip` | check an evidence pack: manifest, MAC, signatures, seal and journal |
| `argus demo` | stage a break-in in a temp dir and watch argus catch it (`--open` shows the HTML report) |
| `argus log [PATH]` | show the scan history and verify its chain |
| `argus evidence [PATH] -o PACK.zip` | verify, scan, and bundle an auditor's evidence pack |
| `argus sign [PATH] --sign-key KEY` | SSH-sign an existing baseline (do it on your laptop) |
| `argus heartbeat [PATH] --max-age 1h` | fail if no scan has been journaled within the limit |
| `argus witness [PATH]` | print (or `--post`) the journal head for safekeeping off the box |
| `argus attack-layer` | write a MITRE ATT&CK Navigator layer of what argus covers (`--findings scan.json` maps one scan) |

Shared flags: `-b/--baseline FILE` keeps the baseline somewhere other than
`<path>/.argus/` (do this for real deployments), `-i/--ignore GLOB`
(repeatable), `-e/--eyes N` sets the parallel hashers, and `--no-journal`
skips recording the run. `--no-provenance` stops argus asking dpkg, rpm, apk, pip and git
why files changed, `--sysroot DIR` reads the package database of a mounted image, and
`--show-explained` lists the changes a package or commit accounts for instead of
counting them.

### `.argusignore`

Put one glob per line in `<path>/.argusignore` (`#` starts a comment):

```gitignore
cache/
*.tmp
wp-content/uploads/cache/*
/proc        # a leading / anchors the pattern to the watched root
```

A pattern matches the whole relative path or any one component, so `cache` hides every
directory named `cache`. Start it with `/` to match from the root only, which is what you want
for a whole-filesystem baseline: `argus init / -i /proc -i /sys -i /dev -i /run -i /tmp`.

argus reads this file **only when it seals a baseline**, and the patterns
live inside the signed baseline. Scans ignore the live file. If an intruder
appends `uploads/*` to hide their shell, the shell still shows up, and so
does the edit to `.argusignore` itself, flagged `high`.

### Alerting

```bash
# only page someone for high and critical; findings arrive as JSON on stdin
argus scan /srv/www --fail-on high \
  --on-drift 'curl -sS -X POST -H "Content-Type: application/json" --data-binary @- "$SLACK_WEBHOOK"'
```

`--fail-on` sets both the exit code and when the hook fires. The hook runs
for `scan`, `peacock`, and every new alert in `watch`.

### Exit codes

| code | meaning |
| --- | --- |
| `0` | clean, or nothing at or above `--fail-on` |
| `1` | drift detected |
| `2` | the baseline seal or the journal chain is broken (tampering, or the wrong key) |
| `3` | usage or runtime error |

`argus hunt` has no baseline to break, so its codes rank the findings instead: `0` nothing at
`medium` or above, `1` `medium`, `2` `high` or `critical`, `3` error.

### Watch mode

`argus watch` is cheap. On Linux it sleeps on **inotify** (through `ctypes`,
so there's still nothing to install) and wakes the moment something in the tree
changes. A dropped web shell is reported in about 0.1 s, and CI asserts it's under
a second. Elsewhere it polls every `--interval` seconds. `--realtime auto|on|off`
picks the mode.

Each wakeup only `stat`s files, including ctime and inode. A timestomper can
reset mtime but not ctime, so a hidden edit still moves the stat. Files whose
size, mtime, ctime and inode are unchanged keep their hash, and every
`--deep-every` ticks argus re-hashes everything anyway. On every re-hash it
re-checks the seal, and it prints only *new* findings plus a note when an
earlier change has been reverted. `argus scan --fast` uses the same shortcut for
one-off scans (POSIX only: on Windows the creation time can be forged).

```bash
argus watch /etc --interval 5 --deep-every 60 --fail-on high --on-drift ./page-oncall.sh
```

### GitHub Action

Fail a pipeline if anything touches your build output after it was produced:

```yaml
- run: make build
- uses: danielguillaumont/argus@v1.3.0
  with:
    path: dist
    init: "true"           # seal dist/ right here...
    key: ${{ secrets.ARGUS_KEY }}
- run: ./sign-and-upload.sh   # ...then make sure nothing after this mutates it
- uses: danielguillaumont/argus@v1.3.0
  id: argus
  with:
    path: dist
    fail-on: low
    key: ${{ secrets.ARGUS_KEY }}
- if: always()
  uses: github/codeql-action/upload-sarif@v3   # findings show up under Security > Code scanning
  with:
    sarif_file: argus.sarif
```

The action exposes `outputs.worst` and writes `argus-report.html` (ready to
upload as an artifact) and `argus.sarif`.

`mode: hunt` needs no baseline and no key. It is useful on a self-hosted runner you suspect, or
on a build output you never sealed:

```yaml
- uses: danielguillaumont/argus@v1.3.0
  with:
    mode: hunt
    path: /            # or a directory; a git checkout is checked against its commit
    since: 2026-12-01  # optional: raise anything unowned that changed after this
    fail-on: high      # hunt lists low and medium findings for review; fail on the real ones
```

### SIEM: ECS, CEF and Sigma

```bash
argus scan  /srv/www --format ecs     # Elastic Common Schema, one NDJSON document per finding
argus scan  /srv/www --format cef     # ArcSight CEF, one line per finding
argus watch /srv/www --format ecs >> /var/log/argus/events.ndjson   # stream it to Filebeat / Vector
```

Every event carries the severity (`event.severity` 1 to 99), the reasons, ATT&CK technique and
sub-technique IDs, the provenance verdict, and the file's hash and times. A broken seal is an
event too (`event.action: baseline-tampered`), so it pages someone instead of only exiting 2.
`deploy/sigma/` has six Sigma rules on those fields: critical drift, packaged file contradicted,
baseline tampered, backdated new file, web shell, log tampering. The tests check every rule fires
on its own case and stays quiet on churn. Field reference: [docs/siem.md](docs/siem.md).

### Evidence for auditors

```bash
argus evidence /srv/www -b /var/lib/argus/www.json -o www-2026-Q4.zip --sign-key ~/.ssh/audit_ed25519
argus verify --evidence www-2026-Q4.zip --allowed-signers auditor_allowed_signers
```

One zip with the sealed baseline, the whole journal, a fresh scan in every format, the scan
cadence ("47 checks in the last 30 days, longest gap 1.2 h"), a `controls.md` mapping each file
to PCI DSS v4.0.1 11.5.2 / 10.3.4 / 10.7.2, NIST 800-53 SI-7(1)(2)(6)(8) and AU-9(3), SOC 2 CC7.1
and HIPAA 164.312(c), and a `VERIFY.md` the auditor can follow. The manifest is HMAC'd and
optionally SSH-signed under its own namespace, and `verify --evidence` catches an edited, added
or missing file, a rebuilt manifest, or a swapped journal.

### SARIF

`argus scan --sarif out.sarif` writes SARIF 2.1.0. Each finding gets a
`security-severity` score, so GitHub code scanning (and any SARIF viewer)
sorts critical drift above routine edits.

## Deploying on a server

The rule: **keep the key and the baseline outside the tree you're watching**,
somewhere the web server user can't write.

**Linux (systemd).** [`examples/deploy/`](examples/deploy) has a hardened
oneshot service and a jittered 15-minute timer. Drift or tampering marks the
unit failed, and an `--on-drift` hook
([`argus-alert.sh`](examples/deploy/argus-alert.sh)) pushes high and critical
findings to a Slack or Discord webhook, so the evidence leaves the box before
an intruder can touch it.

```bash
sudo install -d -m 700 /var/lib/argus
sudo ARGUS_HOME=/var/lib/argus argus init /srv/www -b /var/lib/argus/www.json
sudo cp examples/deploy/argus-scan.{service,timer} /etc/systemd/system/
sudo systemctl enable --now argus-scan.timer
```

**cron**, if you'd rather:

```cron
*/15 * * * * ARGUS_HOME=/var/lib/argus argus scan /srv/www -b /var/lib/argus/www.json --fail-on high --on-drift /usr/local/bin/argus-alert
```

**Windows (Task Scheduler)**, run from an elevated PowerShell:

```powershell
$action  = New-ScheduledTaskAction -Execute "argus" -Argument 'scan C:\inetpub\wwwroot -b C:\ProgramData\argus\www.json --fail-on high'
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 15)
Register-ScheduledTask -TaskName "argus-scan" -Action $action -Trigger $trigger -User "SYSTEM" -RunLevel Highest
```

After a deploy you trust, either `argus accept` the files you changed or
reseal with `argus init --force`. Both are recorded in the journal.

## Threat model, honestly

- **The HMAC seal is only as good as the key's separation.** An attacker with root
  *and* the key can forge the seal. SSH-sign the baseline (`--sign-key` on your
  laptop, `--allowed-signers` on the server) so that forging also needs a private
  key that never touched the box.
- **The journal can be truncated from the end** by someone without the key.
  Edits, deletions in the middle, and reordering are all caught. `argus witness`
  closes that gap once its output is stored off the box, and `argus heartbeat`
  notices when scans stop arriving at all.
- **Signatures are tripwires, not antivirus.** They catch lazy, common
  tooling, and the heuristics (timestomping, double extensions, persistence
  paths) catch a lot of the rest. A careful adversary can still dodge content
  rules. They can't dodge the hash.
- **Provenance trusts the box's own package database.** Root can rewrite it.
  argus catches a manifest edited without a version bump, but not a forged version bump
  *plus* a forged manifest. `--no-provenance` turns explanations off, and a baseline sealed
  from a known-good image is your strongest reference.
- argus never follows symlinks (it records the link target), so a planted
  `ln -s / loot` can't make it walk your whole disk.

The sealing key comes from `ARGUS_KEY` if set. Otherwise argus creates a
random 256-bit key at `~/.argus/key` (mode `0600`). Set `ARGUS_HOME` to put it
somewhere else.

## Development

```bash
python -m unittest discover -s tests -v
python examples/attack_demo.py
```

The suite has over 250 tests. CI runs it on Linux, macOS, Windows and Alpine (musl, busybox)
across Python 3.10 to 3.13, plus ruff, an 85% branch-coverage gate, the attack demo, the
composite action, the one-file build (twice, byte for byte), and provenance end-to-end tests
against real dpkg (Ubuntu), rpm (Fedora) and apk (Alpine) systems. Merges to main and the
nightly run add the AIDE head-to-head, the no-baseline hunt and both container benchmarks.

## Lore

In Greek myth, **Argus Panoptes** was a giant with a hundred eyes, and some of
them were always awake. Hera set him to watch over Io. **Hermes** lulled every
eye to sleep with music and then killed him. Hera set his eyes into the tail of
the **peacock**, where they still keep watch.

So: `--eyes` is how many workers hash in parallel, watch mode never fully
sleeps, a forged baseline means Hermes got to the watcher first, and
`argus peacock` puts the eyes on display.

## License

MIT
