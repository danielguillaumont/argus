"""dpkg: Debian and Ubuntu package manifests, read straight from ``/var/lib/dpkg``.

No subprocess and no ``dpkg --verify``: the status file and ``info/*.md5sums`` are plain text,
and reading them directly works on a mounted disk image too (``--sysroot``).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from .base import Entry

ADMIN = "var/lib/dpkg"
# On merged-/usr systems these are symlinks into /usr, but old manifests still list the short path.
_MERGED = ("bin", "sbin", "lib", "lib32", "lib64", "libx32")


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    arch: str
    conffiles: tuple[tuple[str, str], ...]  # (path without leading /, md5)

    @property
    def label(self) -> str:
        return f"{self.name} {self.version}"


def parse_status(text: str) -> list[dict[str, str]]:
    """Split a dpkg status file into stanzas. Continuation lines keep their newline."""
    stanzas: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    last = None
    for line in text.splitlines():
        if not line.strip():
            if cur:
                stanzas.append(cur)
            cur, last = {}, None
        elif line[0] in " \t" and last:
            cur[last] += "\n" + line.strip()
        elif ":" in line:
            last, _, value = line.partition(":")
            cur[last] = value.strip()
    if cur:
        stanzas.append(cur)
    return stanzas


def _installed(stanza: dict[str, str]) -> bool:
    return stanza.get("Status", "").split()[-1:] in (["installed"], ["half-configured"], ["unpacked"])


class Dpkg:
    name = "dpkg"

    def __init__(self, sysroot: Path) -> None:
        self.sysroot = Path(sysroot)
        self.admin = self.sysroot / ADMIN
        self.packages: dict[str, Package] = {}  # manifest stem ("coreutils", "libc6:amd64") -> package
        for st in parse_status((self.admin / "status").read_text(encoding="utf-8", errors="replace")):
            if "Package" not in st or not _installed(st):
                continue
            conffiles = []
            for line in st.get("Conffiles", "").splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0].startswith("/"):
                    conffiles.append((parts[0].lstrip("/"), parts[1]))
            pkg = Package(st["Package"], st.get("Version", "?"), st.get("Architecture", ""), tuple(conffiles))
            self.packages[self._stem(pkg)] = pkg
        self._index: dict[str, Entry] | None = None

    @classmethod
    def detect(cls, sysroot: Path) -> Dpkg | None:
        return cls(sysroot) if (Path(sysroot) / ADMIN / "status").is_file() else None

    def _stem(self, pkg: Package) -> str:
        qualified = f"{pkg.name}:{pkg.arch}"
        return qualified if (self.admin / "info" / f"{qualified}.md5sums").exists() else pkg.name

    def manifest(self, stem: str) -> Path:
        return self.admin / "info" / f"{stem}.md5sums"

    def state(self) -> dict[str, list[str]]:
        """``{stem: [version, sha256 of the md5sums file]}``, sealed into the baseline."""
        out = {}
        for stem, pkg in sorted(self.packages.items()):
            try:
                digest = hashlib.sha256(self.manifest(stem).read_bytes()).hexdigest()
            except OSError:
                digest = ""
            out[stem] = [pkg.version, digest]
        return out

    def _build(self) -> dict[str, Entry]:
        merged = [d for d in _MERGED if (self.sysroot / d).is_symlink()]
        index: dict[str, Entry] = {}

        def put(path: str, entry: Entry) -> None:
            index[path] = entry
            top = path.split("/", 1)[0]
            if top in merged:
                index.setdefault("usr/" + path, entry)

        for stem, pkg in self.packages.items():
            try:
                lines = self.manifest(stem).read_text(encoding="utf-8", errors="surrogateescape").splitlines()
            except OSError:
                lines = []
            for line in lines:
                # "<32 hex md5><two spaces><path>"; the path may contain spaces.
                if len(line) > 34 and line[32:34] == "  ":
                    put(line[34:].lstrip("/"), Entry("dpkg", pkg.label, "md5", line[:32].lower(), package=stem))
            for path, md5 in pkg.conffiles:
                put(path, Entry("dpkg", pkg.label, "md5", md5.lower(), conffile=True, package=stem))
        # md5sums never lists symlinks; the .list file lists every path a package ships, links included.
        for stem, pkg in self.packages.items():
            try:
                listed = (self.admin / "info" / f"{stem}.list").read_text(encoding="utf-8", errors="surrogateescape")
            except OSError:
                continue
            for line in listed.splitlines():
                path = line.lstrip("/")
                if path and path not in index:
                    put(path, Entry("dpkg", pkg.label, "listed", "", package=stem))
        return index

    def lookup(self, syspath: str) -> Entry | None:
        if self._index is None:
            self._index = self._build()
        return self._index.get(syspath)
