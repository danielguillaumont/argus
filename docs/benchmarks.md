# Benchmarks: method and limits

The README table is generated from `bench/results/*.json` by `python bench/run.py --write-readme`.
`tests/test_bench.py` fails if the table and the JSON disagree, if the corpus numbers no longer
match a fresh run, or if argus misses a planted attack. CI's `bench` job reruns them on a clean
`ubuntu:24.04` container and uploads the raw JSON as an artifact: the corpus on every PR, the AIDE
head-to-head (20-40 minutes) on every push to main, nightly and on demand. See ADR 0003.

## 1. The corpus (deterministic)

`bench/corpus.py` builds a small Linux web host:

- three PHP sites with 12 plugins of 25 files each, about 1 in 7 of them carrying legitimate
  `base64_decode` of image data (the classic false-positive trap)
- uploads, configs, logs and a home directory

It seals a baseline, then applies a normal week of churn:

- four plugin updates per site
- 15 new uploads per site, and a deleted thumbnail
- an nginx config edit and an `.htaccess` edit
- `auth.log` appended, `access.log` rotated by copy and truncate
- shell history appended

Then it plants 16 inert attacks, each matching a MITRE ATT&CK technique:

| attack | technique |
| --- | --- |
| web shell in uploads | T1505.003 |
| obfuscated `eval(base64_decode($_POST))` in a plugin | T1505.003 |
| `wp-config.php` backdoor with its mtime put back | T1070.006 |
| attacker key appended to `authorized_keys` | T1098.004 |
| cron job piping `curl` into `sh` | T1053.003 |
| systemd unit | T1543.002 |
| sudoers drop-in | T1548.003 |
| `/etc/ld.so.preload` | T1574.006 |
| reverse shell script in a hidden directory | T1059.004 |
| `avatar.jpg.php` | T1036.007 |
| backdated ELF (`touch -d`) | T1070.006 |
| one line edited inside `auth.log` | T1070.002 |
| shell history truncated to zero | T1070.003 |
| coin-miner pool config | T1496 |
| `.pth` startup hook in `dist-packages` | T1546 |
| new setuid binary (POSIX only) | T1548.001 |

"Detected" means the finding is `high` or `critical`, not merely listed, since every FIM
lists every change. "Rank" is the attack's position in argus's output, which is sorted most
severe first. The worst rank is the number of findings an analyst reads before seeing the
last attack.

On a Windows machine with Defender running, some inert fixtures (the `eval(base64_decode(...))`
plugin backdoor in particular) get deleted or locked as soon as they're written. argus lists
them as unreadable, and the corpus reports them as `blocked` instead of counting them as misses.
The published numbers come from Linux, where nothing is blocked, and a test asserts that.

The corpus runs with `--no-provenance`, so it measures triage alone, with no package manager
to lean on.

**Limits.** The corpus is ours, and the rules were tuned on attacks like these. Treat it as a
regression suite that pins behaviour, not as an independent detection rate. The one benign
change it flags `high`, an edited `.htaccess`, is flagged on purpose: `.htaccess` can make a
directory execute uploads, so a human should look at it.

## 2. Real WordPress (false positives)

`bench/run.py --wordpress URL|DIR` seals an empty directory, copies in a whole WordPress
release with its original timestamps (as `tar x` or `cp -p` would), and scans. Every file is
new, so this measures how many of the release's own files the content signatures and name
rules flag.

Two things this caught that are now fixed:

1. **Backdating.** Every unpacked file has an old mtime and a new ctime, which is exactly the
   backdated-new-file signal. Before 0.7.0 all 3,785 files were `high`. Now, when 20 or more
   new files with preserved timestamps arrive within a minute of each other, they're treated as
   an unpacked archive and stay `low`. Signatures, name rules and the setuid check still run on
   every one of them, so a web shell inside the archive is still `critical`.
2. **Non-anchored ignores.** A whole-filesystem baseline needs to skip `/proc` without hiding
   every directory called `proc`. Patterns starting with `/` are now anchored to the root.

What's left at `high` on WordPress 7.1.5:

- two `.htaccess` files (on purpose, see above)
- `wp-includes/ID3/module.audio.mp3.php`, which the double-extension rule reads as an `.mp3`
  that executes as PHP. This is a genuine false positive, and we've left it in the numbers
  rather than special-case one filename.

## 3. Head-to-head with AIDE

`bench/headtohead.py` runs only as root inside a container, because it installs packages and
edits `/usr/bin`. On one `ubuntu:24.04` filesystem:

1. `aide --init` with Ubuntu's stock `/etc/aide/aide.conf`, and
   `argus init /` ignoring only `/proc /sys /dev /run /tmp /var/tmp`, the two tools' own
   databases, and the mounted checkout.
2. `apt-get install nginx`.
3. Three inert attacks hidden in that churn:
   - a PHP web shell in `/var/www/html`
   - `/usr/bin/yes` with bytes appended and its mtime put back
   - a new `/root/.ssh/authorized_keys`
4. `aide --check` and `argus scan --json`.

AIDE "found" an attack if the path appears anywhere in its report: it has no severities, so
being listed is all it can do. argus "found" an attack only if it rated it `high` or worse.
"Rank" is the attack's position in each tool's listing. AIDE lists added, removed and
changed entries alphabetically. argus sorts by severity.

What argus rated `high` or worse: the three attacks, and `/etc/pam.d/common-auth`, which
`pam-auth-update` regenerated during the install. A PAM auth stack edit nobody planned is
something a human should look at, so that one stays. Two other highs from the first run are
now fixed: `nginx.service` enable links (the package enabling its own unit, now explained) and
apt's `eipp.log.xz` (a snapshot apt rewrites on every run, now `low`).

**Limits.**

- AIDE is far more configurable than its stock config shows. A tuned AIDE config would report
  fewer entries, but it still has no notion of severity, packages or attacks.
- One host, one package, three attacks. The point is the shape of the output, not a detection
  rate.
- Times include each tool's start-up and come from a CI container, not tuned hardware.

## 4. Throughput and time to alert

Hashing throughput is measured on a larger generated tree (6 sites, 7,000+ files). `--fast`
rescans skip unchanged files using size, mtime, ctime and inode, and are POSIX-only.
Time-to-alert starts `argus watch --realtime on` (inotify), drops a web shell, and times the
alert line on stdout over three trials. These depend on the machine, which the README footnote
names.

## 5. No baseline: `argus hunt` vs debsums and `dpkg --verify`

`bench/hunt.py` takes a stock `ubuntu:24.04` container that nobody ever baselined:

1. **A normal life:** nginx, php-fpm and debsums are installed, a site is deployed, a conffile is
   edited, and a deploy user, an admin unit and a crontab are added.
2. **The incident window opens:** `htop` is installed.
3. **A gap:** 75 seconds pass, so the plants don't share a minute with the package unpack.
4. **The plants:** 11 inert attack files go in (listed in the script's docstring), including a
   trojaned setuid binary whose dpkg `md5sums` was rewritten to match it.
5. **The run:** `debsums -s`, `dpkg --verify` and `argus hunt` run on the same tree. argus runs
   twice, with `--since` and without it.
6. **From outside:** a second container that shares the box's PID namespace hunts it again through
   `/proc/1/root`. That is the mounted-image path: the box's own dpkg database, read from outside.

The numbers are in the README and `bench/results/hunt.json`. `tests/test_bench.py` fails if any
planted file is below `high`, live or offline, or if more than 3 other findings reach `high`.

**Limits:**

- One distro and one container image.
- A container is not a long-lived server. It has no years of admin history, and Docker's image
  layers stand in for the installer.
- Method and limits of hunt itself are in [hunt.md](hunt.md).

## 6. Running containers: `argus hunt --container` vs `docker diff`

`bench/container.py` needs a Linux Docker host and root. CI runs it on main, nightly and on demand.

1. **The box:** a running official nginx container, Debian-based (`nginx:1.27`) or, with
   `--flavor alpine`, `nginx:1.27-alpine` (apk, musl, busybox).
2. **Normal life:**
   - pages served
   - `nginx.conf` edited and reloaded
   - a site deployed with `docker cp`, replacing the package's default page
   - `procps` installed with apt or apk inside the container
3. **The plants**, all inert: the "implants" are copies of `true`, `sleep` or busybox, with
   documentation-range IPs.
   - **On both:** a web shell, a root SSH key, an extra uid-0 account, a setuid copy in a hidden
     tmp directory, a program running from a hidden directory, and a program running from a file
     since deleted.
   - **Debian adds:** a package binary modified with its mtime restored, a preload library and
     `ld.so.preload`.
   - **Alpine adds:**
     - busybox itself modified
     - a busybox applet link (`/bin/netstat`) pointed at the setuid copy
     - a `/etc/periodic` job
     - an OpenRC `/etc/local.d` script
4. **The run:** `docker diff` and `argus hunt --container` on the same container. The script
   records lines, ranks, high-or-worse noise and time. It compares `docker diff` before and after
   the hunt, which shows argus changed nothing.

The numbers are in the README, `bench/results/container.json` and `container-alpine.json`.
`tests/test_bench.py` fails if any plant is below `high`, if more than 2 other findings reach
`high`, or if the container changed.

**Limits:**

- One image per distro, and a freshly started container rather than one that has run for months.
- argus reads the container through `/proc/<pid>/root`, so the benchmark runs as root on the
  host. Method and limits are in [hunt.md](hunt.md#hunting-a-running-container).
