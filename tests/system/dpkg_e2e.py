"""End-to-end provenance check against a real dpkg. Run as root in a throwaway container or CI VM only.

    docker run --rm -v "$PWD":/src -w /src ubuntu-with-python3 python3 tests/system/dpkg_e2e.py

It builds a tiny inert .deb with dpkg-deb (no network), installs and upgrades it under a sealed
baseline, then tampers with it four ways. It also modifies one real coreutils file, which is why
it refuses to run outside a container or CI.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORK = Path(tempfile.mkdtemp(prefix="argus-e2e-"))
ENV = dict(os.environ, ARGUS_HOME=str(WORK / "home"), NO_COLOR="1", PYTHONPATH=str(ROOT))
PKG = "argus-e2e-fixture"


def sh(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(args, check=check, capture_output=True, text=True, env=ENV)  # noqa: S603


def argus(*args: str) -> subprocess.CompletedProcess:
    return sh(sys.executable, "-m", "argus", *args, check=False)


def build(version: str, tool: str, extra: bool = False) -> Path:
    tree = WORK / f"pkg-{version}"
    shutil.rmtree(tree, ignore_errors=True)
    (tree / "DEBIAN").mkdir(parents=True)
    (tree / f"usr/lib/{PKG}").mkdir(parents=True)
    (tree / "etc").mkdir()
    (tree / "DEBIAN/control").write_text(
        f"Package: {PKG}\nVersion: {version}\nArchitecture: all\nMaintainer: argus tests <tests@example.invalid>\n"
        "Description: inert fixture for the argus provenance test\n"
    )
    (tree / "DEBIAN/conffiles").write_text(f"/etc/{PKG}.conf\n")
    (tree / f"etc/{PKG}.conf").write_text("greeting = hello\n")
    tool_path = tree / f"usr/lib/{PKG}/tool"
    tool_path.write_text(f"#!/bin/sh\necho {tool}\n")
    tool_path.chmod(0o755)
    if extra:
        (tree / f"usr/lib/{PKG}/README").write_text("added in 1.1\n")
    deb = WORK / f"{PKG}_{version}.deb"
    sh("dpkg-deb", "--root-owner-group", "--build", str(tree), str(deb))
    return deb


def scan(root: str) -> dict:
    out = argus("scan", root, "-b", str(WORK / f"{root.strip('/') or 'root'}.json"), "--json", "--no-journal")
    if out.returncode not in (0, 1):
        raise SystemExit(f"scan failed ({out.returncode}): {out.stderr}")
    return {f["path"]: f for f in json.loads(out.stdout)["findings"]}


def seal(root: str) -> None:
    out = argus("init", root, "-b", str(WORK / f"{root.strip('/') or 'root'}.json"), "--force", "--no-journal")
    assert out.returncode == 0, out.stderr
    print(out.stdout.strip())


def expect(cond: bool, msg: str) -> None:
    print(("PASS  " if cond else "FAIL  ") + msg)
    if not cond:
        raise SystemExit(1)


def main() -> int:
    if os.geteuid() != 0 or not (Path("/.dockerenv").exists() or os.environ.get("CI")):
        print("refusing: run as root inside a throwaway container or CI VM")
        return 3
    tool = f"lib/{PKG}/tool"

    sh("dpkg", "-i", str(build("1.0", "v1")))
    seal("/usr")
    seal("/etc")

    # 1. A package upgrade: every change is explained, nothing above info.
    sh("dpkg", "-i", str(build("1.1", "v2", extra=True)))
    found = scan("/usr")
    expect(found[tool]["provenance"]["verdict"] == "explained", "upgraded package file is explained")
    expect(found[f"lib/{PKG}/README"]["severity"] == "info", "file added by the upgrade is info")
    expect(all(f["severity"] == "info" for f in found.values()), f"upgrade is all info ({len(found)} changes)")
    seal("/usr")

    # 2. Hand-modified package files: ours, and a real coreutils binary.
    Path("/usr", tool).write_text("#!/bin/sh\necho pwned\n")
    with open("/usr/bin/yes", "ab") as fh:
        fh.write(b"\0")
    found = scan("/usr")
    for path in (tool, "bin/yes"):
        f = found[path]
        expect(f["severity"] == "critical" and "T1554" in f["techniques"], f"tampered {path} is critical T1554")

    # 3. The attacker also rewrites the manifest, without a version bump.
    info = Path(f"/var/lib/dpkg/info/{PKG}.md5sums")
    lines = [ln for ln in info.read_text().splitlines() if not ln.endswith(f"/{PKG}/tool")]
    md5 = sh("md5sum", f"/usr/{tool}").stdout.split()[0]
    info.write_text("\n".join([*lines, f"{md5}  usr/{tool}"]) + "\n")
    found = scan("/usr")
    forged = [f for f in found.values() if (f.get("provenance") or {}).get("verdict") == "forged"]
    expect(len(forged) == 1 and forged[0]["severity"] == "critical", "forged manifest is critical")
    expect(found[tool]["severity"] == "high", "file vouched for by a forged manifest is not explained")

    # 4. An admin edits the package's conffile.
    Path(f"/etc/{PKG}.conf").write_text("greeting = changed\n")
    f = scan("/etc")[f"{PKG}.conf"]
    expect(f["provenance"]["verdict"] == "edited-conffile", "edited conffile is named as one")

    # 5. Removing the package explains the deletions.
    sh("dpkg", "-P", PKG)
    seal_after = scan("/usr")
    gone = {p: f for p, f in seal_after.items() if p.startswith(f"lib/{PKG}/")}
    expect(gone and all(f["kind"] == "removed" and f["severity"] == "info" for f in gone.values()),
           "files removed with the package are info")  # fmt: skip
    if os.environ.get("ARGUS_E2E_APT"):
        real_apt(os.environ["ARGUS_E2E_APT"])
    print("all provenance checks passed on", sh("sh", "-c", ". /etc/os-release; echo $PRETTY_NAME").stdout.strip())
    return 0


def real_apt(packages: str) -> None:
    """A real `apt-get install` after the baseline (needs the network, so CI only): how much is explained?"""
    seal("/usr")
    seal("/etc")
    sh("apt-get", "install", "-y", "-qq", "--no-install-recommends", *packages.split())
    for root in ("/usr", "/etc"):
        found = scan(root)
        explained = sum(1 for f in found.values() if (f.get("provenance") or {}).get("verdict") == "explained")
        loud = [f for f in found.values() if (f.get("provenance") or {}).get("verdict") != "explained"]
        print(
            f"apt-get install {packages}: {root} {len(found)} changes, {explained} explained, {len(loud)} not explained"
        )
        for f in loud:
            print(f"      {f['severity']:<8} {f['kind']:<8} {f['path']}  ({'; '.join(f['reasons'])})")
        if root == "/usr":
            expect(found and explained / len(found) >= 0.95, f"{root}: at least 95% of the install is explained")


if __name__ == "__main__":
    sys.exit(main())
