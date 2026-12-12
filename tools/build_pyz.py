"""Build ``argus.pyz``: the whole tool in one file that runs on any Python 3.10+ with nothing installed.

    python tools/build_pyz.py              # writes dist/argus.pyz
    python3 dist/argus.pyz hunt /

The format is the one ``python -m zipapp`` writes (a ``#!`` line, then a zip whose root holds
``__main__.py``), but it's written with ``zipfile`` so the bytes are reproducible: sorted entries,
fixed timestamps, fixed permissions. Anyone can rebuild a release from its tag and compare the
SHA-256 with the published ``SHA256SUMS``. See ADR 0005.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "argus"
SHEBANG = b"#!/usr/bin/env python3\n"
MAIN = b"""# argus as one file: https://github.com/danielguillaumont/argus
import sys

if sys.version_info < (3, 10):
    sys.exit("argus needs Python 3.10 or newer")

from argus.cli import main

sys.exit(main())
"""
_EPOCH = (1980, 1, 1, 0, 0, 0)  # the earliest time a zip can hold


def sources(package: Path = PACKAGE) -> list[tuple[str, bytes]]:
    """Every module in the package, as (archive name, bytes), sorted. No caches, no tests."""
    out = []
    for path in sorted(package.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        # LF whatever the checkout did (core.autocrlf), so a Windows build matches a Linux one.
        out.append((path.relative_to(package.parent).as_posix(), path.read_bytes().replace(b"\r\n", b"\n")))
    return out


def build(target: Path, package: Path = PACKAGE) -> str:
    """Write the archive and return its SHA-256."""
    target.parent.mkdir(parents=True, exist_ok=True)
    entries = [("__main__.py", MAIN), *sources(package)]
    with open(target, "wb") as fh:
        fh.write(SHEBANG)
        with zipfile.ZipFile(fh, "w") as zf:
            for name, data in entries:
                info = zipfile.ZipInfo(name, date_time=_EPOCH)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o644 << 16
                info.create_system = 3  # unix, whatever the build host is
                zf.writestr(info, data, compresslevel=9)
    target.chmod(0o755)
    return hashlib.sha256(target.read_bytes()).hexdigest()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("target", nargs="?", default=str(ROOT / "dist" / "argus.pyz"))
    args = p.parse_args(argv)
    digest = build(Path(args.target))
    print(f"{digest}  {Path(args.target).name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
