"""dpkg: Debian and Ubuntu package manifests, read straight from ``/var/lib/dpkg``.

No subprocess and no ``dpkg --verify``: the status file and ``info/*.md5sums`` are plain text,
and reading them directly works on a mounted disk image too (``--sysroot``).
"""

from __future__ import annotations

import hashlib
import os
import time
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


def _signature(admin: Path) -> tuple:
    """Size, mtime, ctime and inode of the status file and every manifest. Cheap: one scandir.

    Rewriting a manifest in place moves its ctime, so a forged manifest can't hide behind a cache.
    """
    sig = []
    for d in (admin, admin / "info"):
        try:
            with os.scandir(d) as it:
                for e in it:
                    if e.name == "status" or e.name.endswith((".md5sums", ".list")):
                        st = e.stat(follow_symlinks=False)
                        sig.append((e.path, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino))
        except OSError:
            pass
    return tuple(sorted(sig))


# One parse per dpkg database state, so `argus watch` doesn't re-read 500 manifests per wakeup.
# (signature, when it was read, parsed database)
_CACHE: dict[str, tuple[tuple, int, Dpkg]] = {}
# "Racy" entries: a file changed within this long of the read could change again inside the same
# timestamp tick without moving its stat, so a cache built from it is never trusted (git's rule).
_RACY_NS = 2 * 10**9


class Dpkg:
    name = "dpkg"

    @classmethod
    def load(cls, sysroot: Path) -> Dpkg:
        admin = Path(sysroot) / ADMIN
        sig = _signature(admin)
        hit = _CACHE.get(str(admin))
        newest = max((e[3] or e[2] for e in sig), default=0)  # Windows scandir has no ctime: use mtime
        if hit and hit[0] == sig and newest < hit[1] - _RACY_NS:
            return hit[2]
        read_at = time.time_ns()
        db = cls(sysroot, {os.path.basename(e[0]) for e in sig})
        _CACHE[str(admin)] = (sig, read_at, db)
        return db

    def __init__(self, sysroot: Path, names: set[str] | None = None) -> None:
        self.sysroot = Path(sysroot)
        self.admin = self.sysroot / ADMIN
        self._names = names
        self._state: dict[str, list[str]] | None = None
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
        return cls.load(sysroot) if (Path(sysroot) / ADMIN / "status").is_file() else None

    def _stem(self, pkg: Package) -> str:
        qualified = f"{pkg.name}:{pkg.arch}"
        if self._names is not None:
            return qualified if f"{qualified}.md5sums" in self._names else pkg.name
        return qualified if (self.admin / "info" / f"{qualified}.md5sums").exists() else pkg.name

    def manifest(self, stem: str) -> Path:
        return self.admin / "info" / f"{stem}.md5sums"

    def state(self) -> dict[str, list[str]]:
        """``{stem: [version, sha256 of the md5sums file]}``, sealed into the baseline."""
        if self._state is not None:
            return self._state
        out = {}
        for stem, pkg in sorted(self.packages.items()):
            try:
                digest = hashlib.sha256(self.manifest(stem).read_bytes()).hexdigest()
            except OSError:
                digest = ""
            out[stem] = [pkg.version, digest]
        self._state = out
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
