# argus hunt: no baseline needed

Every file integrity monitor, argus's own `scan` included, needs a baseline sealed *before*
the break-in. Most compromised servers never had one. `argus hunt` is for the first hour on such a box:
one command that ranks what no package, commit or admin can vouch for.

```
argus hunt /                          # the live box, as root
argus hunt / --since 2026-12-01       # raise anything unowned that changed after the breach began
argus hunt /mnt/image                 # a mounted disk image: its own package database is used
argus hunt / --report hunt.html --sarif hunt.sarif --format ecs > hunt.ndjson
```

It needs no key and writes nothing inside the tree it hunts.

**Exit codes**

| Code | Meaning |
|---|---|
| 0 | nothing at `medium` or above |
| 1 | `medium` |
| 2 | `high` or `critical` |
| 3 | error |

## What it checks

| Signal | Severity | ATT&CK |
|---|---|---|
| A package file (dpkg, rpm, apk, a pip `RECORD`, a git checkout) that no longer matches its manifest | critical (git: high) | T1554 |
| A dpkg manifest (`info/<pkg>.md5sums`) whose inode changed after the package's `.list` | high | T1554, T1070 |
| A file of that package that changed after install and matches the rewritten manifest | critical | T1554 |
| setuid or setgid file that no package installed | critical | T1548.001 |
| ELF, PE, Mach-O or executable script in `/usr/bin`, `/usr/lib`, `/bin`, `/sbin`... that no package installed | high | T1036.005 |
| A binary in `/tmp`, `/var/tmp`, `/dev/shm` or a dot-directory outside homes | high (script: medium) | T1105 |
| `ld.so.preload` | critical | T1574.006 |
| systemd unit, cron entry, sudoers, PAM or init file that no package shipped | medium | per rule |
| ...whose `ExecStart` runs from a world-writable or hidden directory | critical | T1543.002 |
| ...that runs a command from such a directory (cron, rc, profile) | high | |
| `authorized_keys` (never packaged): listed with its key count, for review | medium | T1098.004 |
| An extra uid-0 account in `/etc/passwd` | critical | T1136.001 |
| Web shells, reverse shells, miners, PAM bypass (`auth sufficient pam_permit.so`) in any unowned, edited or uncheckable file | the signature's | per signature |
| Double extensions (`avatar.jpg.php`), `.pth` files no package installed | high | T1036.007, T1546 |
| Package config file edited since install | low (shown with `--all`) | |
| An unowned finding whose mtime is more than 2 minutes older than its ctime | high | T1070.006 |
| ...one of 20+ such files whose inodes changed within a minute (an unpacked archive) | not raised | |
| `--since`: an unowned `medium` finding whose inode changed inside the window | high | |
| **Live only** (`/` on Linux): a process whose executable was deleted | critical | T1070.004 |
| ...whose executable is an anonymous memory file (`memfd:`) | high | T1620 |
| ...whose executable lives in a world-writable or hidden directory | critical | T1036.005 |
| ...that still runs the copy a package upgrade replaced | low ("restart it") | |

## What it doesn't flag

- **Generated files:**
  - Files package tools write but don't ship are explained by name: `/etc/alternatives`,
    `ld.so.cache`, `/etc/ssl/certs`, host keys, `pam-auth-update`'s `common-*`, `__pycache__`,
    and the mime, icon and gio caches.
  - Content signatures still run on the text ones.
- **Local software:** executables under `/usr/local` and `/opt` are counted, not listed. That is
  where local software belongs.
- **Ordinary home files:** shell rc files identical to `/etc/skel` aren't listed, and changed ones
  are `low`. Neither are `known_hosts`, keys and `hosts`.
- **Other mounts and container storage:** `/proc`, `/sys`, `/dev` (except `/dev/shm`), `/run`,
  `/snap`, `/mnt`, `/media`, `/var/lib/docker` and `/var/lib/containerd` are skipped. Add more
  with `-i`.
- **Packages that reroute a file:** a dpkg diversion (`dpkg-divert`) counts as the package file
  it moved.

## Limits, stated plainly

- **On a live box, root can rewrite the package database.** The ctime check catches a
  rewritten `md5sums`, because userspace can't set ctime. apk keeps every package in one file that
  every `apk` run rewrites, so on Alpine hunt has no such check; a baseline (`argus init`) has one. An attacker who knows argus can refresh
  every file of a package's dpkg entry, though. The answer is to hunt an image from a clean host,
  not more cleverness on the suspect one.
- **A kernel rootkit can hide files from every userspace tool,** argus included. Same answer:
  hunt the disk from outside.
- **No pre-incident state means no diff.** Unowned persistence files are `medium` without
  `--since`, because a real server has admin-written units, crontabs and keys. Give hunt the
  incident window and anything unowned that changed inside it rises to `high`.
- **Timestamps:**
  - Backdating detection needs a filesystem that keeps ctime.
  - `dpkg`, `tar` and `docker` unpack with the archive's old mtimes. So 20 or more such files whose
    inodes changed within the same minute are read as an unpacked archive, not as backdating. That
    counts every file, including package files. A file timestomped in the same minute as a package
    install is masked that way; `--since` still raises it if it is unowned persistence.
  - A copy made with `tar` or `docker export` resets every ctime. Mount the original image instead.
  - Windows has no real ctime, so the time rules are off there.

## Hunting an image

- **Mount it read-only:** `mount -o ro,noatime,noexec /dev/... /mnt/image`.
- **Run it:** `argus hunt /mnt/image`. argus notices `var/lib/dpkg/status` inside the image and
  reads the image's own package database, never the host's. Pass `--sysroot` when hunting a
  subdirectory of an image.
- **Nothing runs from the image.** For rpm images argus calls the *host's* `rpm --root`.

## Alpine

Alpine's packages are checked against `lib/apk/db/installed`, which argus reads directly.
- **Links are checked too:** apk records where each package symlink points. So does busybox, for
  its 300 applet links (`/bin/ps -> /bin/busybox`). A link redirected to an attacker's copy is
  critical.
- **Alpine's own persistence places count:** `/etc/periodic/*` (busybox crond) and
  `/etc/local.d/*` (OpenRC boot scripts) are checked like cron and systemd.
- **The uid-0 check runs on `/etc/passwd` even though Alpine ships it in a package.**
- **musl has no `ld.so.preload`.** argus still flags one, since it shows intent.

A clean `alpine` or `nginx:alpine` has nothing above low. The benchmark below has an Alpine run.

## Hunting a running container

```sh
sudo argus hunt --container web        # or --engine podman
```

A container's image is a baseline nobody had to seal: its layers are what shipped. The engine
already knows which paths the container added, changed or deleted since it started from that
image. argus ranks those paths the way it ranks a host:

- **It asks the engine two read-only questions:** `inspect` (the container's PID, image and
  start time) and `diff` (what changed). It never runs `exec`, `cp` or `export`, never runs
  anything inside the container, and never writes there. The benchmark checks that `docker diff`
  is the same before and after.
- **It reads each file through `/proc/<pid>/root`**, the container's own view of its filesystem,
  and checks package files against the *image's* package database.
- **The incident window opens when the container started.** So an unowned key or cron entry that
  appeared since then is high, not medium. `--since` moves the window.
- **Deletions count:**
  - a deleted log or shell history is high (T1070.002, T1070.003)
  - a deleted file the image's packages shipped is medium
  - files deleted from `tmp` and caches are not reported
- **Processes:** only the container's own, matched by PID namespace. A program running from a
  hidden or world-writable directory, from memory or from a deleted file is reported here, even
  when `docker diff` has nothing to show because the file is gone.
- **`--image-too`** also hunts the files the image shipped, for when you don't trust the image
  either.
- **A replaced default page is a deploy.** A package's static web file (`index.html`, `.css`,
  `.js`, images) replaced in a web root is low, not a tampered package file. Executables and
  scripts there stay critical, and signatures (a web shell) still apply.

It needs root on the Linux host, because `/proc/<pid>/root` belongs to root. On Docker Desktop
(macOS, Windows) the containers run inside a VM. There, hunt from a helper container that shares
the target's PID namespace:

```sh
docker run --rm --pid=container:web -v "$PWD/argus.pyz:/argus.pyz:ro" python:3-slim \
  python3 /argus.pyz hunt /proc/1/root --since <the container's start time>
```

Limits:

- A stopped container has no `/proc/<pid>/root`. Hunt the files from `docker export` through a
  mount instead; `export` resets times, so the time rules go quiet.
- Only the container's writable layer is drift. An attacker who can rebuild or replace the image
  is out of scope without `--image-too`, and even then the image's own package database is what
  argus trusts.

## Measured

The benchmark plants inert attacks in a throwaway Ubuntu container nobody baselined. It runs
`debsums -s`, `dpkg --verify` and `argus hunt` on the same tree, then hunts the same box from
outside. Results are in the README's benchmark block and in `bench/results/hunt.json`. The method is
in `bench/hunt.py`.

The container benchmark (`bench/container.py`) runs the official nginx image. It serves pages,
edits and reloads the config, deploys a site with `docker cp` and installs `procps` with apt.
Then it plants 9 inert attacks and compares `docker diff` with `argus hunt --container`. Results
are in `bench/results/container.json`; CI reruns it on main and nightly. `--flavor alpine` runs the
same on `nginx:1.27-alpine` with Alpine's own plants (`bench/results/container-alpine.json`).
