"""rpm: Fedora, RHEL and SUSE package manifests via one ``rpm -qa`` query.

The rpm database is a binary (sqlite or Berkeley DB) file, so unlike dpkg this needs the
``rpm`` binary. One query lists every installed file with its digest; it runs at most once per scan.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from .base import Entry

# One line per file: path, digest, flags, owning package, digest algorithm (1 = MD5, 8 = SHA-256).
QUERY = (
    "[%{FILENAMES}\\t%{FILEDIGESTS}\\t%{FILEFLAGS:fflags}\\t%{=NAME}-%{=VERSION}-%{=RELEASE}\\t%{=FILEDIGESTALGO}\\n]"
)
_ALGOS = {"1": "md5", "8": "sha256", "(none)": "md5"}


def parse(text: str) -> dict[str, Entry]:
    index: dict[str, Entry] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) != 5 or not parts[1] or parts[1] == "(none)":
            continue
        path, digest, flags, label, algo = parts
        name = label.rsplit("-", 2)[0]
        index[path.lstrip("/")] = Entry(
            "rpm",
            label,
            _ALGOS.get(algo, "sha256"),
            digest.lower(),
            conffile="c" in flags,
            package=name,
        )
    return index


class Rpm:
    name = "rpm"

    def __init__(self, sysroot: Path, exe: str) -> None:
        self.sysroot = Path(sysroot)
        self.exe = exe
        self._index: dict[str, Entry] | None = None

    @classmethod
    def detect(cls, sysroot: Path) -> Rpm | None:
        exe = shutil.which("rpm")
        has_db = any((Path(sysroot) / d).is_dir() for d in ("var/lib/rpm", "usr/lib/sysimage/rpm"))
        return cls(sysroot, exe) if exe and has_db else None

    def _ensure(self) -> dict[str, Entry]:
        if self._index is None:
            args = [self.exe, "-qa", "--qf", QUERY]
            if self.sysroot.resolve() != Path("/").resolve():
                args[1:1] = ["--root", str(self.sysroot)]
            try:
                out = subprocess.run(args, capture_output=True, text=True, timeout=300, check=False).stdout  # noqa: S603
            except (OSError, subprocess.SubprocessError):
                out = ""
            self._index = parse(out)
        return self._index

    def state(self) -> dict[str, list[str]]:
        """``{package: [name-version-release, ""]}``, sealed into the baseline."""
        return {e.package: [e.owner, ""] for e in sorted(self._ensure().values(), key=lambda e: e.package)}

    def lookup(self, syspath: str) -> Entry | None:
        return self._ensure().get(syspath)
