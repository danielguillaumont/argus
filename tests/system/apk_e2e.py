"""End-to-end provenance check against a real apk. Run as root in a throwaway Alpine container or CI only.

    docker run --rm -v "$PWD":/src -w /src alpine sh -c "apk add python3 && python3 tests/system/apk_e2e.py"

It seals a baseline, installs a real package with ``apk add`` (``ARGUS_E2E_APK``, default ``lua5.4``),
then tampers four ways:

1. modifies the new package's binary
2. points a busybox applet link (``/bin/ps``) somewhere else
3. rewrites the binary's checksum in ``/lib/apk/db/installed`` to match the modified binary
4. ``apk del`` of another package, which must be explained, not alarming

It modifies real system files, which is why it refuses to run outside a container or CI.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORK = Path(tempfile.mkdtemp(prefix="argus-e2e-"))
ENV = dict(os.environ, ARGUS_HOME=str(WORK / "home"), NO_COLOR="1", PYTHONPATH=str(ROOT))
PKG = os.environ.get("ARGUS_E2E_APK", "lua5.4")
DB = Path("/lib/apk/db/installed")
IGNORE = ["-i", "/tmp", "-i", "/src", "-i", str(ROOT), "-i", "/var/cache"]
# Every system path except the pseudo-filesystems (/proc never ends): what an admin would seal.
ROOTS = ("/bin", "/etc", "/lib", "/sbin", "/usr")


def sh(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(args, check=check, capture_output=True, text=True, env=ENV)  # noqa: S603


def argus(*args: str) -> subprocess.CompletedProcess:
    return sh(sys.executable, "-m", "argus", *args, check=False)


def scan() -> dict:
    """Findings from every sealed root, keyed by path relative to / (``usr/bin/x``)."""
    found = {}
    for root in ROOTS:
        out = argus(
            "scan", root, "-b", str(WORK / f"{root.strip('/')}.json"), "--sysroot", "/", "--json", "--no-journal"
        )
        if out.returncode not in (0, 1, 2):
            raise SystemExit(f"scan {root} failed ({out.returncode}): {out.stderr}")
        found.update({f"{root.strip('/')}/{f['path']}": f for f in json.loads(out.stdout)["findings"]})
    return found


def seal() -> None:
    for root in ROOTS:
        out = argus(
            "init", root, "-b", str(WORK / f"{root.strip('/')}.json"), "--sysroot", "/", "--force", "--no-journal"
        )
        assert out.returncode == 0, out.stderr


def expect(cond: bool, msg: str) -> None:
    print(("PASS  " if cond else "FAIL  ") + msg)
    if not cond:
        raise SystemExit(1)


def files_of(pkg: str) -> list[str]:
    return [ln.strip() for ln in sh("apk", "info", "-qL", pkg).stdout.splitlines() if ln.strip()]


def main() -> int:
    if os.geteuid() != 0 or not (Path("/.dockerenv").exists() or os.environ.get("CI")):
        print("refusing: run as root inside a throwaway container or CI VM")
        return 3
    if not DB.is_file():
        print("no /lib/apk/db/installed: this is not Alpine")
        return 3

    # 0. a package to remove later, installed before the baseline
    sh("apk", "add", "-q", "--no-cache", "tzdata")
    seal()

    # 1. a real install is explained by apk
    sh("apk", "add", "-q", "--no-cache", PKG)
    found = scan()
    new = [p for p in files_of(PKG) if p in found]
    expect(bool(new), f"apk add {PKG}: {len(new)} new files reported")
    expect(
        all(found[p]["provenance"]["verdict"] == "explained" for p in new),
        f"every file of {PKG} explained by apk",
    )
    expect(
        found.get("lib/apk/db/installed", {}).get("provenance", {}).get("source") == "apk",
        "the database itself explained",
    )
    seal()

    # 2. a modified binary is critical, in scan and hunt
    binary = next(p for p in files_of(PKG) if p.startswith("usr/bin/") and not Path("/" + p).is_symlink())
    with open("/" + binary, "ab") as fh:
        fh.write(b"\0argus-e2e-implant\0")
    # 3. a redirected applet link
    os.unlink("/bin/ps")
    os.symlink("/tmp/argus-e2e-ps", "/bin/ps")
    found = scan()
    expect(found[binary]["severity"] == "critical", f"modified {binary}: critical")
    expect(found["bin/ps"]["severity"] == "critical", "redirected /bin/ps: critical")
    hunted = argus("hunt", "/", "--json", "--no-processes", *IGNORE)
    h = {f["path"]: f for f in json.loads(hunted.stdout)["findings"]}
    expect(hunted.returncode == 2, f"hunt exits 2 (got {hunted.returncode})")
    expect(h[binary]["severity"] == "critical" and h["bin/ps"]["severity"] == "critical", "hunt: both critical")

    # 4. rewriting the database to match the modified binary: forged, and the binary can't be vouched for
    data = Path("/" + binary).read_bytes()
    z = "Q1" + base64.b64encode(hashlib.sha1(data).digest()).decode()  # noqa: S324 - apk's own format
    name = binary.rsplit("/", 1)[1]
    text = DB.read_text(encoding="utf-8")
    text, n = re.subn(rf"(\nR:{re.escape(name)}\n(?:a:[^\n]*\n)?)Z:[^\n]*", rf"\1Z:{z}", text, count=1)
    expect(n == 1, "rewrote the checksum line")
    DB.write_text(text, encoding="utf-8")
    found = scan()
    forged = found.get("lib/apk/db/installed", {})
    expect(
        forged.get("severity") == "critical" and forged["provenance"]["verdict"] == "forged",
        "rewritten database: forged",
    )
    expect(found[binary]["severity"] == "high", f"{binary} no longer vouched for: high")

    # 5. a real apk del is explained
    os.unlink("/bin/ps")
    os.symlink("/bin/busybox", "/bin/ps")
    sh("apk", "fix", "-q", PKG)  # puts the real binary and database back
    seal()
    tz = files_of("tzdata")
    sh("apk", "del", "-q", "tzdata")
    found = scan()
    gone = [p for p in tz if p in found]
    expect(
        bool(gone) and all(found[p]["severity"] in ("info", "low") for p in gone),
        f"apk del: {len(gone)} removals explained",
    )
    print("all apk end-to-end checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
