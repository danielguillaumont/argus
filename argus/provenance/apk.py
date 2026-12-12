"""apk: Alpine Linux package manifests, read straight from ``/lib/apk/db/installed``.

No subprocess and no ``apk audit``: the database is plain text, so this works on a mounted image
or a container's root too. One stanza per package, one line per field:

* ``P`` name, ``V`` version
* ``F`` a directory; the ``R`` lines that follow are files in it
* ``Z`` the checksum of the file named by the last ``R``: ``Q1`` + base64(SHA-1). apk v3 keeps the
  same format; ``Q2`` (SHA-256) is accepted too. For a symlink it is the checksum of the link
  target, not of what it points at.

busybox's applet links (``/bin/ls -> /bin/busybox``) are made by its install script, not shipped in
the package. busybox lists them in ``/etc/busybox-paths.d/busybox``, so they count as owned by it,
and each must still point at ``/bin/busybox``: a ``/bin/ps`` redirected to a rootkit's copy is caught.

apk has no conffile list. It protects ``/etc`` as a whole, keeping an admin's edits on upgrade
(``.apk-new``), so files under ``etc/`` count as config files. Two exceptions: ``etc/init.d``, which
holds OpenRC service scripts, and ``etc/apk``, apk's own settings.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from pathlib import Path

from .base import Entry

DB = "lib/apk/db/installed"
BUSYBOX_PATHS = "etc/busybox-paths.d"
BUSYBOX_TARGET = "/bin/busybox"  # what `busybox --install -s` links every applet to
_NOT_CONFIG = ("etc/init.d/", "etc/apk/")


def _digest(z: str) -> tuple[str, str] | None:
    """``Q1...`` -> ("sha1", hex); ``Q2...`` -> ("sha256", hex). Anything else: unknown."""
    algo = {"Q1": "sha1", "Q2": "sha256"}.get(z[:2])
    if not algo:
        return None
    try:
        raw = base64.b64decode(z[2:], validate=True)
    except (binascii.Error, ValueError):
        return None
    return (algo, raw.hex()) if len(raw) == (20 if algo == "sha1" else 32) else None


def _conffile(path: str) -> bool:
    return path.startswith("etc/") and not path.startswith(_NOT_CONFIG)


def parse(text: str) -> tuple[dict[str, list[str]], dict[str, Entry]]:
    """``({package: [version, sha256 of its stanza]}, {path: Entry})``."""
    packages: dict[str, list[str]] = {}
    index: dict[str, Entry] = {}
    for stanza in text.replace("\r\n", "\n").split("\n\n"):
        name = version = ""
        cur_dir = ""
        last: str | None = None
        files: list[tuple[str, str, str]] = []  # (path, algo, digest)
        for line in stanza.split("\n"):
            key, _, value = line.partition(":")
            if key == "P":
                name = value
            elif key == "V":
                version = value
            elif key == "F":
                cur_dir = value.strip("/")
            elif key == "R":
                last = f"{cur_dir}/{value}" if cur_dir else value
                files.append((last, "listed", ""))
            elif key == "Z" and last is not None and files and files[-1][0] == last:
                d = _digest(value)
                if d:
                    files[-1] = (last, d[0], d[1])
        if not name:
            continue
        label = f"{name} {version}" if version else name
        packages[name] = [version, hashlib.sha256(stanza.strip().encode("utf-8", "surrogateescape")).hexdigest()]
        for path, algo, digest in files:
            index[path] = Entry("apk", label, algo, digest, conffile=_conffile(path), package=name)
    return packages, index


class Apk:
    name = "apk"

    def __init__(self, sysroot: Path) -> None:
        self.sysroot = Path(sysroot)
        text = (self.sysroot / DB).read_text(encoding="utf-8", errors="surrogateescape")
        self._packages, self._index = parse(text)
        self.packages = self._packages
        self._links()

    @classmethod
    def detect(cls, sysroot: Path) -> Apk | None:
        return cls(sysroot) if (Path(sysroot) / DB).is_file() else None

    def _links(self) -> None:
        """Applet links that busybox's install script made, as busybox writes them down."""
        try:
            lists = sorted((self.sysroot / BUSYBOX_PATHS).iterdir())
        except OSError:
            return
        target = hashlib.sha1(BUSYBOX_TARGET.encode(), usedforsecurity=False).hexdigest()
        for f in lists:
            owner = self._index.get(f"{BUSYBOX_PATHS}/{f.name}")
            if owner is None:
                continue  # a list no package shipped vouches for nothing
            try:
                lines = f.read_text(encoding="utf-8", errors="surrogateescape").splitlines()
            except OSError:
                continue
            for line in lines:
                path = line.strip().lstrip("/")
                if path and path not in self._index:
                    self._index[path] = Entry("apk", owner.owner, "sha1", target, package=owner.package)

    def manifest(self, stem: str) -> Path:
        return self.sysroot / DB

    def state(self) -> dict[str, list[str]]:
        """``{package: [version, sha256 of its database stanza]}``, sealed into the baseline."""
        return dict(sorted(self._packages.items()))

    def lookup(self, syspath: str) -> Entry | None:
        return self._index.get(syspath)
