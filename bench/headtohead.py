"""AIDE vs argus on the same real Ubuntu filesystem. Runs only inside a throwaway container.

    docker run --rm -v "$PWD":/src -w /src ubuntu:24.04 \\
        sh -c "apt-get update -qq && apt-get install -y -qq python3 aide >/dev/null && python3 bench/headtohead.py"

What it does, in order:

1. ``aide --init`` with Ubuntu's stock config, and ``argus init /`` with only the pseudo-filesystems
   and the two tools' own databases ignored.
2. ``apt-get install nginx``: a few hundred legitimate changes.
3. Plants three inert attacks in that churn: a one-line PHP web shell in ``/var/www/html``, a
   timestomped ``/usr/bin/yes`` (bytes appended, mtime put back), and a new
   ``/root/.ssh/authorized_keys``.
4. ``aide --check`` and ``argus scan``. For each, records how many entries it reports, where each
   attack lands in its output, and how long the check took.

The result goes to ``bench/results/headtohead.json``, which ``bench/run.py --write-readme`` renders.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "bench" / "results" / "headtohead.json"
WORK = Path("/var/lib/argus-bench")
BASELINE = WORK / "root.json"
AIDE_CONF = "/etc/aide/aide.conf"
PACKAGES = "nginx"

# Pseudo-filesystems, scratch space, both tools' own state, and the mounted checkout.
IGNORES = ["/proc", "/sys", "/dev", "/run", "/tmp", "/var/tmp", "/var/lib/aide", "/var/log/aide", str(WORK), str(ROOT)]

SHELL = "/var/www/html/wp-thumb.php"
BINARY = "/usr/bin/yes"
SSH_KEY = "/root/.ssh/authorized_keys"
ATTACKS = (SHELL, BINARY, SSH_KEY)

_AIDE_LINE = re.compile(r"^[a-zA-Z!=][^:]{8,}:\s(/.*)$")


def sh(*cmd: str, check: bool = True, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, check=check, env=env)


def in_container() -> bool:
    if Path("/.dockerenv").exists() or Path("/run/.containerenv").exists():
        return True
    try:
        return any(w in Path("/proc/1/cgroup").read_text() for w in ("docker", "containerd", "kubepods", "lxc"))
    except OSError:
        return False


def argus(*args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONPATH=str(ROOT), ARGUS_HOME=str(WORK / "home"), NO_COLOR="1")
    return sh(sys.executable, "-m", "argus", *args, check=False, env=env)


def aide_version() -> str:
    out = sh("aide", "--version", check=False)
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", out.stdout + out.stderr)
    return m.group(1) if m else "?"


def parse_aide(report: str) -> tuple[int, list[str]]:
    """Return (entries reported, paths in the order AIDE lists them)."""
    total = 0
    for label in ("Added entries", "Removed entries", "Changed entries"):
        m = re.search(rf"^\s*{label}:\s*(\d+)", report, re.M)
        total += int(m.group(1)) if m else 0
    listed: list[str] = []
    section = None
    for line in report.splitlines():
        stripped = line.strip()
        if stripped in ("Added entries:", "Removed entries:", "Changed entries:"):
            section = stripped
            continue
        if stripped.startswith("Detailed information about changes"):
            break
        m = _AIDE_LINE.match(line)
        if section and m:
            listed.append(m.group(1).strip())
    return total, listed


def plant() -> None:
    Path(SHELL).parent.mkdir(parents=True, exist_ok=True)
    Path(SHELL).write_text("<?php system($_GET['c']); ?>\n")
    st = os.stat(BINARY)
    with open(BINARY, "ab") as fh:  # a different binary, same name; the bytes are inert padding
        fh.write(b"\0argus-bench-implant\0")
    os.utime(BINARY, ns=(st.st_atime_ns, st.st_mtime_ns))
    Path(SSH_KEY).parent.mkdir(mode=0o700, exist_ok=True)
    Path(SSH_KEY).write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBenchOnlyNotARealKey bench@198.51.100.7\n")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--out", default=str(OUT))
    args = p.parse_args(argv)
    if not in_container() or os.geteuid() != 0:
        print("headtohead.py edits /usr/bin and installs packages: run it as root in a throwaway container")
        return 3
    if not shutil.which("aide"):
        print("aide is not installed: apt-get install -y aide")
        return 3
    os_name = "unknown"
    for line in Path("/etc/os-release").read_text().splitlines():
        if line.startswith("PRETTY_NAME="):
            os_name = line.split("=", 1)[1].strip('"')

    WORK.mkdir(parents=True, exist_ok=True)
    ignore_flags = [x for pat in IGNORES for x in ("-i", pat)]
    print("baseline: aide --init ...", flush=True)
    sh("aide", "--config", AIDE_CONF, "--init", check=False)
    shutil.move("/var/lib/aide/aide.db.new", "/var/lib/aide/aide.db")
    print("baseline: argus init / ...", flush=True)
    r = argus("init", "/", "-b", str(BASELINE), "--no-journal", *ignore_flags)
    if r.returncode != 0:
        print(r.stdout, r.stderr)
        return 3
    time.sleep(1.1)  # so every later change has a ctime after the baseline

    print(f"churn: apt-get install {PACKAGES} ...", flush=True)
    sh("apt-get", "install", "-y", "-qq", PACKAGES, env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"))
    plant()

    print("check: aide --check ...", flush=True)
    t0 = time.perf_counter()
    report = sh("aide", "--config", AIDE_CONF, "--check", check=False).stdout
    aide_s = time.perf_counter() - t0
    aide_total, aide_listed = parse_aide(report)

    print("check: argus scan ...", flush=True)
    t0 = time.perf_counter()
    scan = argus("scan", "/", "-b", str(BASELINE), "--json", "--no-journal")
    argus_s = time.perf_counter() - t0
    findings = json.loads(scan.stdout)["findings"]
    arank = {"/" + f["path"]: i for i, f in enumerate(findings, 1)}
    asev = {"/" + f["path"]: f["severity"] for f in findings}
    explained = [f for f in findings if (f.get("provenance") or {}).get("verdict") == "explained"]
    high = [f for f in findings if f["severity"] in ("high", "critical")]
    # What `argus scan` prints by default: explained churn at info is folded into one line.
    shown = [f for f in findings if not (f in explained and f["severity"] == "info")]

    result = {
        "os": os_name,
        "packages": PACKAGES,
        "aide": {
            "version": aide_version(),
            "reported": aide_total,
            "attacks_found": sum(a in aide_listed for a in ATTACKS),
            "ranks": [aide_listed.index(a) + 1 if a in aide_listed else None for a in ATTACKS],
            "check_s": round(aide_s, 1),
        },
        "argus": {
            "version": json.loads(scan.stdout).get("argus", "?"),
            "reported": len(findings),
            "shown": len(shown),
            "high_or_worse": len(high),
            "explained": len(explained),
            "attacks_found": sum(asev.get(a) in ("high", "critical") for a in ATTACKS),
            "ranks": [arank.get(a) for a in ATTACKS],
            "severities": [asev.get(a) for a in ATTACKS],
            "scan_s": round(argus_s, 1),
            "high_paths": ["/" + f["path"] for f in high],
        },
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
