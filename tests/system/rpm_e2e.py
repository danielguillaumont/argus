"""End-to-end provenance check against a real rpm database. Root, throwaway container only.

    docker run --rm -v "$PWD":/src -w /src fedora:41 sh -c 'dnf -y -q install python3; python3 tests/system/rpm_e2e.py'

Modifies /usr/bin/ls and /etc/login.defs inside the container.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORK = Path(tempfile.mkdtemp(prefix="argus-rpm-"))
ENV = dict(os.environ, ARGUS_HOME=str(WORK / "home"), NO_COLOR="1", PYTHONPATH=str(ROOT))


def argus(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "argus", *args], capture_output=True, text=True, env=ENV)  # noqa: S603


def expect(cond: bool, msg: str) -> None:
    print(("PASS  " if cond else "FAIL  ") + msg)
    if not cond:
        raise SystemExit(1)


def main() -> int:
    if os.geteuid() != 0 or not (Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()):
        print("refusing: run as root inside a throwaway container")
        return 3
    for root in ("/usr", "/etc"):
        out = argus("init", root, "-b", str(WORK / f"{root[1:]}.json"), "--no-journal")
        assert out.returncode == 0, out.stderr
        print(out.stdout.strip())

    with open("/usr/bin/ls", "ab") as fh:
        fh.write(b"\0")
    with open("/etc/login.defs", "a") as fh:
        fh.write("# edited\n")

    found = {}
    for root in ("/usr", "/etc"):
        out = argus("scan", root, "-b", str(WORK / f"{root[1:]}.json"), "--json", "--no-journal")
        found.update({f"{root}/{f['path']}": f for f in json.loads(out.stdout)["findings"]})

    ls = found["/usr/bin/ls"]
    expect(ls["severity"] == "critical" and ls["provenance"]["source"] == "rpm", "tampered /usr/bin/ls is critical")
    expect(found["/etc/login.defs"]["provenance"]["verdict"] == "edited-conffile", "edited login.defs is a conffile")
    print("all rpm provenance checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
