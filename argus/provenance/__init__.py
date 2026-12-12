"""Provenance: *why* did a file change?

Every other FIM reports an ``apt upgrade`` as 4,000 changed files. argus asks the package
managers and git first. Each change gets a verdict:

* **explained**: the new content matches a trusted manifest (a dpkg/rpm/apk package, a pip
  wheel's RECORD, or the git commit at HEAD). Ordinary churn drops to ``info``. Content
  signatures still apply, so a web shell that arrives in a commit is still critical.
* **contradicted**: a manifest owns the file and the new content does **not** match it. A
  package or wheel file is ``critical`` (T1554, a compromised host binary); a git-tracked
  file is ``high`` (edited in place, outside the deploy).
* **edited conffile**: a package config file an admin changed. ``medium``, with the package named.
* **unknown**: nobody owns it. Triage decides alone.

The manifests live on the box being watched, so root can rewrite them. Two guards: the
baseline seals each package's version and a hash of its manifest, so a manifest that changes
without a version bump is itself a critical finding and explains nothing; and content
signatures are never switched off by an explanation.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
from collections.abc import Iterable
from pathlib import Path

from ..core import Snapshot
from ..triage import Finding
from .apk import DB as APK_DB
from .apk import Apk
from .base import Entry
from .dpkg import ADMIN as DPKG_ADMIN
from .dpkg import Dpkg
from .git import Git
from .rpm import Rpm
from .wheel import Wheels, site_dir

__all__ = ["Entry", "Provenance"]

_WINDOWS = os.name == "nt"
_RPM_DBS = ("var/lib/rpm/", "usr/lib/sysimage/rpm/")
_UNIT_DIRS = ("usr/lib/systemd/system/", "lib/systemd/system/")
# `systemctl enable` links, and the state files deb-systemd-helper keeps alongside them.
_ENABLE_LINK = re.compile(
    r"(?:^|/)(etc/systemd/system|var/lib/systemd/deb-systemd-helper-enabled)/[^/]+\.(?:wants|requires)/([^/]+)$"
)


def _b64(sha256_hex: str) -> str:
    return base64.urlsafe_b64encode(bytes.fromhex(sha256_hex)).rstrip(b"=").decode("ascii")


def _blob_sha(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


class Provenance:
    def __init__(
        self,
        root: Path,
        sysroot: Path,
        dpkg: Dpkg | None = None,
        rpm: Rpm | None = None,
        wheels: Wheels | None = None,
        git: Git | None = None,
        apk: Apk | None = None,
    ) -> None:
        self.root = Path(root)
        self.sysroot = Path(sysroot)
        self.dpkg, self.rpm, self.wheels, self.git, self.apk = dpkg, rpm, wheels, git, apk
        try:
            prefix = self.root.resolve().relative_to(self.sysroot.resolve()).as_posix()
            self.sysprefix: str | None = "" if prefix == "." else prefix
        except ValueError:
            self.sysprefix = None

    @classmethod
    def detect(cls, root: Path, sysroot: Path | str = "/") -> Provenance:
        root, sysroot = Path(root), Path(sysroot)
        dpkg = rpm = apk = None
        if not _WINDOWS or sysroot != Path("/"):
            try:
                dpkg = Dpkg.detect(sysroot)
            except OSError:
                dpkg = None
            if dpkg is None:
                try:
                    apk = Apk.detect(sysroot)
                except OSError:
                    apk = None
            rpm = Rpm.detect(sysroot) if dpkg is None and apk is None and not _WINDOWS else None
        return cls(root, sysroot, dpkg, rpm, Wheels(root), Git.detect(root), apk)

    @property
    def pkgdbs(self) -> tuple:
        """The system package databases found, in lookup order."""
        return tuple(db for db in (self.dpkg, self.rpm, self.apk) if db)

    # --- what the baseline remembers -------------------------------------

    def summary(self, files: Iterable[str] = ()) -> list[str]:
        out = []
        if self.dpkg:
            out.append(f"dpkg ({len(self.dpkg.packages)} packages)")
        if self.rpm:
            out.append("rpm")
        if self.apk:
            out.append(f"apk ({len(self.apk.packages)} packages)")
        if any("site-packages/" in f or "dist-packages/" in f for f in files):
            out.append("pip RECORD")
        if self.git:
            out.append(f"git {self.git.owner}")
        return out

    def warm(self) -> None:
        """Parse the package databases now, so the first real-time alert isn't the slow one."""
        for pkgdb in self.pkgdbs:
            pkgdb.state()
            pkgdb.lookup("")

    def _syspath(self, rel: str) -> str | None:
        if self.sysprefix is None:
            return None
        return f"{self.sysprefix}/{rel}" if self.sysprefix else rel

    def lookup(self, rel: str) -> Entry | None:
        syspath = self._syspath(rel)
        if syspath is not None:
            for pkgdb in self.pkgdbs:
                entry = pkgdb.lookup(syspath)
                if entry:
                    return entry
        if self.wheels:
            entry = self.wheels.lookup(rel)
            if entry:
                return entry
        return self.git.lookup(rel) if self.git else None

    def state(self, files: Iterable[str] = ()) -> dict:
        """Sealed into the baseline: package versions and manifest hashes, who owned each file, git HEAD."""
        out: dict = {"packages": {}, "owners": {}}
        for pkgdb in self.pkgdbs:
            out["packages"].update({f"{pkgdb.name}:{k}": v for k, v in pkgdb.state().items()})
        owners: dict[str, list[str]] = {}
        for rel in files:
            entry = self.lookup(rel)
            if entry and entry.source != "git":
                owners.setdefault(f"{entry.source}:{entry.package}", []).append(rel)
        out["owners"] = owners
        if self.git:
            out["git"] = self.git.state()
        return out

    # --- verdicts --------------------------------------------------------

    def _matches(self, rel: str, entry: Entry, new: Snapshot) -> bool | None:
        full = self.root / rel
        if full.is_symlink() and entry.source == "apk" and entry.algo in ("sha1", "sha256"):
            # apk records a symlink's checksum as that of its target path.
            try:
                raw = os.readlink(full).encode("utf-8", "surrogateescape")
            except OSError:
                return None
            return hashlib.new(entry.algo, raw, usedforsecurity=False).hexdigest() == entry.digest
        if full.is_symlink() or entry.algo == "listed":
            # A package's symlinks are vouched for by its file list; a listed path that's a regular file isn't.
            return entry.algo == "listed" and full.is_symlink() or None
        try:
            if entry.algo == "none":
                return True
            if entry.algo == "sha256":
                return rel in new and new[rel].sha256 == entry.digest
            if entry.algo == "sha256-b64":
                return rel in new and _b64(new[rel].sha256) == entry.digest
            data = full.read_bytes()
        except OSError:
            return None
        if entry.algo == "md5":
            return hashlib.md5(data, usedforsecurity=False).hexdigest() == entry.digest
        if entry.algo == "sha1":
            return hashlib.sha1(data, usedforsecurity=False).hexdigest() == entry.digest
        if entry.algo == "gitblob":
            # A Windows checkout with autocrlf has CRLF on disk and LF in the blob.
            return entry.digest in (_blob_sha(data), _blob_sha(data.replace(b"\r\n", b"\n")))
        return None

    def _cross_check(self, before: dict, findings: list[Finding]) -> tuple[set[str], set[str]]:
        """Compare package states with the baseline. Returns (changed, forged) package keys."""
        now = {}
        for pkgdb in self.pkgdbs:
            now.update({f"{pkgdb.name}:{k}": v for k, v in pkgdb.state().items()})
        then = before.get("packages", {})
        changed = {k for k in then.keys() | now.keys() if then.get(k, [None])[0] != now.get(k, [None])[0]}
        forged = {k for k in then.keys() & now.keys() if k not in changed and then[k][1] != now[k][1] and now[k][1]}
        by_path = {f.path: f for f in findings}
        for key in sorted(forged):
            source, stem = key.split(":", 1)
            db = {d.name: d for d in self.pkgdbs}.get(source)
            manifest = db.manifest(stem) if hasattr(db, "manifest") else Path("/") / stem
            try:
                rel = manifest.resolve().relative_to(self.root.resolve()).as_posix()
            except ValueError:
                rel = manifest.as_posix()
            reason = f"package manifest for {stem} changed but its version did not (rewritten to hide a modified file?)"
            f = by_path.get(rel)
            if f is None:
                f = Finding("modified", rel, "critical", [reason])
                findings.append(f)
                by_path[rel] = f
            else:
                f.bump("critical", reason)
            f.provenance = {"verdict": "forged", "source": key.split(":", 1)[0], "owner": stem}
        return changed, forged

    def _db_path(self, rel: str) -> str | None:
        syspath = self._syspath(rel)
        if syspath is None:
            return None
        if self.dpkg and syspath.startswith(DPKG_ADMIN + "/"):
            return "dpkg"
        if self.rpm and syspath.startswith(_RPM_DBS):
            return "rpm"
        if self.apk and syspath.startswith(APK_DB.rsplit("/", 1)[0] + "/"):
            return "apk"
        return None

    def apply(self, findings: list[Finding], new: Snapshot, before: dict | None) -> list[Finding]:
        """Attach a verdict to every finding, adjusting severity. Returns the findings, resorted."""
        before = before or {}
        changed, forged = self._cross_check(before, findings)
        forged_pkgs = {k.split(":", 1)[1] for k in forged}
        owners_then = {rel: key for key, rels in before.get("owners", {}).items() for rel in rels}
        old_head = before.get("git", {}).get("head")
        old_tree: dict[str, str] | None = None

        for f in findings:
            if f.kind == "mode" or (f.provenance or {}).get("verdict") == "forged":
                continue
            db = self._db_path(f.path)
            if db and not forged:
                f.explain(f"explained: {db} package database update")
                f.provenance = {"verdict": "explained", "source": db, "owner": "package database"}
                continue
            entry = self.lookup(f.path)

            if f.kind == "removed":
                then = owners_then.get(f.path)
                if entry and entry.package not in forged_pkgs:
                    what = "package" if entry.vouches else "tracked"
                    f.bump("high", f"{what} file deleted, but {entry.source} {entry.owner} still lists it")
                    f.provenance = {"verdict": "contradicted", "source": entry.source, "owner": entry.owner}
                elif then and self._owner_gone(then, f.path, changed):
                    f.explain(f"explained: removed with {then.replace(':', ' ', 1)}")
                    f.provenance = {"verdict": "explained", "source": then.split(":", 1)[0], "owner": then}
                elif self.git and old_head and old_head != self.git.head:
                    if old_tree is None:
                        old_tree = self.git.tree(old_head)
                    if self.git.repo_path(f.path) in old_tree:
                        f.explain(f"explained: deleted by a commit since {old_head[:7]}")
                        f.provenance = {"verdict": "explained", "source": "git", "owner": self.git.owner}
                continue

            if entry is None and f.kind == "added":
                why = self._enabled_unit(f.path, changed)
                if why:
                    unit_entry, unit = why
                    f.explain(f"explained: enables {unit}, shipped by {unit_entry.source} {unit_entry.owner}")
                    f.bump("low", "a service was enabled by a package installed or upgraded since the baseline")
                    f.provenance = {"verdict": "explained", "source": unit_entry.source, "owner": unit_entry.owner}
                    continue

            verdict = None
            if entry and entry.package in forged_pkgs:
                f.bump("high", f"owned by {entry.owner}, whose manifest was rewritten: argus can't vouch for it")
            elif entry:
                ok = self._matches(f.path, entry, new)
                if ok:
                    verdict = "explained"
                    how = "symlink shipped by" if entry.algo == "listed" else "matches"
                    f.explain(f"explained: {how} {entry.source} {entry.owner}")
                elif ok is False and entry.conffile:
                    verdict = "edited-conffile"
                    f.bump("medium", f"config file of {entry.owner}, edited since the package installed it")
                elif ok is False and entry.vouches:
                    verdict = "contradicted"
                    f.bump("critical", f"no longer matches package {entry.owner} ({entry.source})", ("T1554",))
                elif ok is False:
                    verdict = "contradicted"
                    f.bump("high", f"tracked file differs from git {entry.owner} (edited outside a commit)")
                if verdict:
                    f.provenance = {"verdict": verdict, "source": entry.source, "owner": entry.owner}

        findings.sort(key=lambda f: (-f.rank, f.path))
        return findings

    def _enabled_unit(self, rel: str, changed: set[str]) -> tuple[Entry, str] | None:
        """A new ``*.wants/x.service`` link to a unit that a just-installed package ships.

        Package maintainer scripts enable their own units with ``deb-systemd-helper`` or
        ``systemctl preset``. That's not persistence. A new unit *file*, or a link to a unit no
        package changed, still gets triage's full severity.
        """
        syspath = self._syspath(rel)
        m = _ENABLE_LINK.search(syspath) if syspath is not None else None
        if not m:
            return None
        unit, full = m.group(2), self.root / rel
        if full.is_symlink():
            target = os.readlink(full).replace("\\", "/").lstrip("/")
            if target not in {d + unit for d in _UNIT_DIRS}:
                return None
        elif not (m.group(1).startswith("var/") and full.is_file() and full.stat().st_size == 0):
            return None
        for pkgdb in self.pkgdbs:
            for d in _UNIT_DIRS:
                entry = pkgdb.lookup(d + unit)
                if entry and f"{entry.source}:{entry.package}" in changed:
                    return entry, unit
        return None

    def _owner_gone(self, owner_key: str, rel: str, changed: set[str]) -> bool:
        """True if the package or wheel that owned a file at baseline time was upgraded or removed."""
        source, _, package = owner_key.partition(":")
        if source == "python":
            site = site_dir(rel)
            return site is not None and not (self.root / site / package).is_dir()
        return owner_key in changed
