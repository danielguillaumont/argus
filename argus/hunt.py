"""argus hunt: the first hour on a box nobody baselined.

Every other mode compares the tree with a sealed baseline. ``hunt`` has none, so it asks what
the box itself can still vouch for:

* **the package managers.** A file dpkg, rpm, apk or a pip ``RECORD`` owns must match its manifest.
  A dpkg manifest rewritten after its package was installed (its ctime is later than the
  package's ``.list``) can't vouch for anything, and every file of that package that changed
  after install becomes critical.
* **ownership.** An executable in ``/usr/bin`` or ``/usr/lib`` that no package installed, a
  setuid file nobody owns, or a systemd unit, cron entry or ``ld.so.preload`` that no package
  shipped is where an intruder lives.
* **content and names.** Web shells, reverse shells, miners and disguised executables, from
  triage's own tables.
* **time.** An unowned file in a system or persistence path whose mtime is older than its ctime
  was backdated or copied in with its old times. ``--since`` raises anything unowned that changed
  inside the incident window.
* **live processes** (``/`` on Linux): a process running from a deleted file, from memory, or
  from a world-writable directory.

It writes nothing inside the tree it hunts. Limits are in ``docs/hunt.md``: on a live box root
can rewrite the package database, and a kernel rootkit can hide files from any userspace tool.
Hunting a mounted image from a clean host answers both.
"""

from __future__ import annotations

import base64
import bisect
import hashlib
import os
import re
import stat
import sys
import time
from collections.abc import Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath

from .core import DEFAULT_EYES, is_ignored
from .provenance import Provenance
from .provenance.base import Entry
from .provenance.dpkg import ADMIN as DPKG_ADMIN
from .triage import (
    _BAIT_EXT,
    _BINARY_MAGIC,
    _EXEC_EXT,
    PATH_RULES,
    SIGNATURES,
    Finding,
    _exts,
    is_history,
    is_log,
)

# Pseudo-filesystems, other mounts and container storage. /dev/shm is hunted: droppers love it.
HUNT_IGNORES: tuple[str, ...] = (
    "/proc",
    "/sys",
    "/dev/*",
    "/run",
    "/snap",
    "/mnt",
    "/media",
    "/lost+found",
    "/var/lib/docker",
    "/var/lib/containerd",
    "/var/lib/snapd/snaps",
    ".argus",
)
_KEEP = ("dev/shm",)

SYSTEM_DIRS = ("usr/bin/", "usr/sbin/", "usr/lib/", "usr/lib32/", "usr/lib64/", "usr/libx32/", "usr/libexec/")
SYSTEM_DIRS += ("bin/", "sbin/", "lib/", "lib32/", "lib64/", "libx32/")
WRITABLE_DIRS = ("tmp/", "var/tmp/", "dev/shm/", "run/shm/")
LOCAL_DIRS = ("usr/local/", "opt/")
WEB_DIRS = ("var/www/", "srv/", "usr/share/nginx/html/")

# Written by package tooling, not shipped in any package: explained by name. Content signatures
# still run on the text ones, so a pam_permit line in a generated common-auth is still caught.
GENERATED = (
    "etc/alternatives/*",
    "etc/ld.so.cache",
    "etc/ssl/certs/*",
    "etc/ssl/private/ssl-cert-snakeoil.key",
    "etc/ssh/ssh_host_*",
    "etc/machine-id",
    "etc/hostname",
    "etc/hosts",
    "etc/resolv.conf",
    "etc/mtab",
    "etc/fstab",
    "etc/localtime",
    "etc/timezone",
    "etc/adjtime",
    "etc/.pwd.lock",
    "etc/*-",
    "etc/subuid",
    "etc/subgid",
    "etc/pam.d/common-*",
    "etc/apparmor.d/cache/*",
    "etc/systemd/system/*.wants/*",
    "var/lib/systemd/deb-systemd-helper-enabled/*",  # deb-systemd-helper's own bookkeeping; runs nothing
    "var/lib/systemd/deb-systemd-helper-masked/*",
    "lib/apk/db/*",  # apk's own database, rewritten by every apk run
    "etc/apk/world",  # the packages an admin asked for, written by apk add
    "etc/rc?.d/*",
    "var/log/*",
    "var/backups/*",
    "usr/lib/sysimage/rpm/*",
    "usr/lib/modules/*/modules.*",
    "lib/modules/*/modules.*",
    "*/__pycache__/*.pyc",
    "usr/share/mime/*",
    "usr/share/icons/*/icon-theme.cache",
    "usr/share/info/dir",
    "usr/share/info/dir.old",
    "usr/lib/locale/locale-archive",
    "usr/lib/*/gdk-pixbuf-2.0/*/loaders.cache",
    "usr/lib/*/gio/modules/giomodule.cache",
    "usr/share/glib-2.0/schemas/gschemas.compiled",
    "usr/lib/udev/hwdb.bin",
    "usr/lib/firmware/*",
)
# Account databases are written by useradd, never shipped: they get the uid-0 check instead.
_ACCOUNT_DBS = frozenset({"passwd", "shadow", "gshadow", "group"})
# Path rules that mean nothing without a baseline: every box has hosts, known_hosts and keys.
_NO_HUNT_RULES = frozenset({"SSH or host trust config", "local account database", "password or group database"})
_LOWER = {"critical": "critical", "high": "medium", "medium": "low", "low": "low", "info": "info"}

_SCAN_BYTES = 512 * 1024
_CHUNK = 1 << 20
# Files image builders write that no package ships, accepted only with exactly this content.
_STUBS: dict[str, bytes] = {
    "usr/sbin/policy-rc.d": b"#!/bin/sh\nexit 101",  # Docker's Debian/Ubuntu images: don't start services
}
# Static web content: replacing a package's default page in a docroot is a deploy, not a trojan.
_STATIC_WEB = re.compile(r"\.(html?|css|js|mjs|map|json|txt|xml|svg|png|jpe?g|gif|ico|webp|avif|woff2?|ttf)$", re.I)
_SLACK_NS = 120 * 10**9
_BURST_MIN = 20
_BURST_NS = 60 * 10**9

# A unit or startup script that runs something from a world-writable or hidden directory.
_EXEC_LINE = re.compile(rb"^\s*Exec\w*\s*=\s*[-@:+!]*\s*(\S+)", re.M)
_RISKY_PATH = re.compile(rb"^/(?:tmp|var/tmp|dev/shm|run/shm)/|/\.[A-Za-z0-9_][^/\s]*/")
_RISKY_WORD = re.compile(
    rb"(?:^|[\s;|&(`'\"=])(/(?:tmp|var/tmp|dev/shm)/[^\s;|&)`'\"]+|/[^\s;|&)`'\"]*/\.[A-Za-z0-9_][^\s/;|&]*/[^\s;|&)`'\"]+)"
)


@dataclass
class HuntResult:
    root: str
    sysroot: str
    files: int = 0
    owned: int = 0
    verified: int = 0
    local_executables: int = 0
    sources: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    ctimes: dict[str, int] = field(default_factory=dict)
    errors: list[tuple[str, str]] = field(default_factory=list)
    processes: str = "not checked"
    elapsed_s: float = 0.0
    container: dict | None = None  # argus hunt --container: name, image, pid, started, drift counts

    def timeline(self, n: int = 10) -> list[tuple[int, Finding]]:
        """The most recent inode changes among the findings, newest first."""
        dated = [(self.ctimes[f.path], f) for f in self.findings if f.path in self.ctimes]
        return sorted(dated, key=lambda x: -x[0])[:n]

    def to_json(self) -> dict:
        return {
            "root": self.root,
            "sysroot": self.sysroot,
            "files": self.files,
            "package_owned": self.owned,
            "verified": self.verified,
            "local_executables": self.local_executables,
            "sources": self.sources,
            "processes": self.processes,
            "elapsed_s": round(self.elapsed_s, 2),
            "worst": self.findings[0].severity if self.findings else None,
            "findings": [dict(f.to_json(), ctime=_iso(self.ctimes.get(f.path))) for f in self.findings],
            "unreadable": [{"path": p, "reason": r} for p, r in self.errors],
            **({"container": self.container} if self.container else {}),
        }


def _iso(ns: int | None) -> str | None:
    if not ns:
        return None
    return datetime.fromtimestamp(ns / 1e9, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _under(path: str, prefixes: Sequence[str]) -> bool:
    return path.startswith(prefixes)


def _hidden(path: str) -> bool:
    return any(part.startswith(".") and part not in (".", "..") for part in path.split("/")[:-1])


def _walk(root: Path, ignores: Sequence[str]) -> Iterator[tuple[str, Path]]:
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        prefix = "" if rel_dir == "." else rel_dir + "/"
        kept = []
        for d in sorted(dirnames):
            rel = prefix + d
            full = Path(dirpath) / d
            if is_ignored(rel, ignores) and not rel.startswith(_KEEP):
                continue
            if full.is_symlink():
                yield rel, full
                continue
            kept.append(d)
        dirnames[:] = kept
        for name in sorted(filenames):
            rel = prefix + name
            if not is_ignored(rel, ignores) or rel.startswith(_KEEP):
                yield rel, Path(dirpath) / name


def _digests(full: Path, algos: set[str], size: int) -> tuple[dict[str, str], bytes]:
    """Stream the file once: the digests asked for, and the first 512 KiB for content checks."""
    hashers = {}
    if "md5" in algos:
        hashers["md5"] = hashlib.md5(usedforsecurity=False)
    if "sha256" in algos:
        hashers["sha256"] = hashlib.sha256()
    if "sha1" in algos:
        hashers["sha1"] = hashlib.sha1(usedforsecurity=False)
    if "gitblob" in algos:
        hashers["gitblob"] = hashlib.sha1(b"blob %d\0" % size, usedforsecurity=False)
    head = b""
    with open(full, "rb") as fh:
        first = True
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            if first:
                head, first = chunk[:_SCAN_BYTES], False
            for h in hashers.values():
                h.update(chunk)
    return {k: h.hexdigest() for k, h in hashers.items()}, head


def _matches(entry: Entry, digests: dict[str, str], full: Path) -> bool | None:
    if entry.algo == "md5":
        return digests["md5"] == entry.digest
    if entry.algo == "sha1":
        return digests["sha1"] == entry.digest
    if entry.algo == "sha256":
        return digests["sha256"] == entry.digest
    if entry.algo == "sha256-b64":
        b64 = base64.urlsafe_b64encode(bytes.fromhex(digests["sha256"])).rstrip(b"=").decode("ascii")
        return b64 == entry.digest
    if entry.algo == "gitblob":
        if digests["gitblob"] == entry.digest:
            return True
        data = full.read_bytes().replace(b"\r\n", b"\n")
        return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest() == entry.digest
    return None


_NEED = {"md5": "md5", "sha1": "sha1", "sha256": "sha256", "sha256-b64": "sha256", "gitblob": "gitblob"}


class Hunter:
    """One hunt over one tree. ``hunt()`` is the convenient entry point."""

    def __init__(
        self,
        root: Path,
        sysroot: Path | None = None,
        since_ns: int | None = None,
        ignores: Sequence[str] = HUNT_IGNORES,
        eyes: int = DEFAULT_EYES,
        live: bool | None = None,
    ) -> None:
        # abspath, not resolve(): /proc/<pid>/root is a magic link that resolve() would turn into our own /.
        self.root = Path(os.path.abspath(root))
        if sysroot:
            self.sysroot = Path(os.path.abspath(sysroot))
        elif (self.root / DPKG_ADMIN / "status").is_file() or (self.root / "etc" / "os-release").exists():
            self.sysroot = self.root  # a mounted image: use its own package database, not the host's
        else:
            self.sysroot = Path(self.root.anchor or "/")
        self.since_ns = since_ns
        self.ignores = tuple(ignores)
        self.eyes = eyes
        self.prov = Provenance.detect(self.root, self.sysroot)
        on_host = self.sysroot == Path(os.path.abspath("/")) and self.root == self.sysroot
        self.live = on_host and sys.platform.startswith("linux") if live is None else live
        self.skel = self._skel()
        self.info_ctime, self.forged = self._dpkg_manifests()
        self.diverted, self.local_diverted = self._diversions()
        self.dated: list[int] = []  # ctime of every file whose mtime is older, owned or not: finds unpacked archives

    def _diversions(self) -> tuple[dict[str, str], set[str]]:
        """``dpkg-divert`` moves a package's file aside (``/usr/bin/x`` -> ``x.distrib``): renamed, not foreign.

        Also returns the paths an admin diverted with ``--local``: what sits there now is theirs on purpose.
        """
        try:
            lines = (self.sysroot / DPKG_ADMIN / "diversions").read_text(encoding="utf-8", errors="surrogateescape")
        except OSError:
            return {}, set()
        parts = lines.splitlines()
        triples = [(parts[i].lstrip("/"), parts[i + 1].lstrip("/"), parts[i + 2]) for i in range(0, len(parts) - 2, 3)]
        local = {path for frm, _, pkg in triples if pkg == ":" for path in (frm, _merged(frm))}
        return {to: frm for frm, to, _ in triples}, local

    # --- the package database, before any file is read ---------------------

    def _dpkg_manifests(self) -> tuple[dict[str, int], dict[str, str]]:
        """Per package: when dpkg wrote its ``.list``; and the packages whose md5sums came later."""
        installed: dict[str, int] = {}
        forged: dict[str, str] = {}
        dpkg = self.prov.dpkg
        if not dpkg:
            return installed, forged
        info = dpkg.admin / "info"
        for stem in dpkg.packages:
            try:
                listed = (info / f"{stem}.list").stat().st_ctime_ns
            except OSError:
                continue
            installed[stem] = listed
            try:
                sums = (info / f"{stem}.md5sums").stat().st_ctime_ns
            except OSError:
                continue
            if sums > listed + _SLACK_NS:
                forged[stem] = _iso(sums) or "?"
        return installed, forged

    def _skel(self) -> dict[str, set[bytes]]:
        """Stock shell dotfiles: ``/etc/skel`` for users, ``base-files``' ``dot.*`` for root on Debian."""
        out: dict[str, set[bytes]] = {}
        for folder, prefix in (("etc/skel", ""), ("usr/share/base-files", "dot")):
            try:
                for p in (self.sysroot / folder).iterdir():
                    if p.name.startswith(prefix + ".") and p.is_file() and not p.is_symlink():
                        out.setdefault(p.name[len(prefix) :], set()).add(p.read_bytes()[:_SCAN_BYTES])
            except OSError:
                pass
        return out

    def _sys(self, rel: str) -> str:
        sp = self.prov._syspath(rel)
        return rel if sp is None else sp

    # --- one file ---------------------------------------------------------

    def examine(self, rel: str, full: Path) -> tuple[Finding | None, int, str]:
        """Returns ``(finding or None, ctime, tally)``; tally is owned, verified, local or ""."""
        st = full.lstat()
        sp = self._sys(rel)
        if stat.S_ISLNK(st.st_mode):
            return self._symlink(rel, full, sp), st.st_ctime_ns, ""
        if not stat.S_ISREG(st.st_mode):
            return None, 0, ""
        if os.name != "nt" and st.st_mtime_ns < st.st_ctime_ns - _SLACK_NS:
            self.dated.append(st.st_ctime_ns)
        if self.prov.dpkg and sp.startswith(DPKG_ADMIN + "/"):
            return self._dpkg_admin(rel, sp), st.st_ctime_ns, ""
        entry = self.prov.lookup(rel)
        if entry is None and sp in self.diverted and self.prov.dpkg:
            entry = self.prov.dpkg.lookup(self.diverted[sp])
        if entry and entry.algo in _NEED:
            return self._owned(rel, full, sp, st, entry)
        if entry:
            # Listed by a package but not checksummed (pam-auth-update's common-*, for one): content only.
            with open(full, "rb") as fh:
                head = fh.read(_SCAN_BYTES)
            f = Finding("found", rel, "info")
            self._content(f, head, sp)
            return (f if f.severity != "info" else None), st.st_ctime_ns, "owned"
        return self._unowned(rel, full, sp, st)

    def _dpkg_admin(self, rel: str, sp: str) -> Finding | None:
        name = PurePosixPath(sp).name
        stem = name[: -len(".md5sums")] if name.endswith(".md5sums") else None
        if stem and stem in self.forged:
            pkg = self.prov.dpkg.packages[stem]
            f = Finding("tampered", rel, "info")
            f.bump(
                "high",
                f"manifest of {pkg.label} rewritten at {self.forged[stem]}, after the package was installed",
                ("T1554", "T1070"),
            )
            return f
        return None

    def _owned(self, rel, full, sp, st, entry: Entry):
        digests, head = _digests(full, {_NEED[entry.algo]}, st.st_size)
        ok = _matches(entry, digests, full)
        forged = entry.source == "dpkg" and entry.package in self.forged
        after = st.st_ctime_ns > self.info_ctime.get(entry.package, st.st_ctime_ns) + _SLACK_NS
        if ok and not (forged and after):
            return None, st.st_ctime_ns, "verified"
        if ok:
            f = Finding(
                "tampered", rel, "info", provenance={"verdict": "forged", "source": "dpkg", "owner": entry.owner}
            )
            f.bump(
                "critical",
                f"changed after {entry.owner} was installed, and that package's manifest was rewritten to match",
                ("T1554",),
            )
            self._content(f, head, sp)
            return f, st.st_ctime_ns, "owned"
        if entry.conffile:
            f = Finding(
                "edited",
                rel,
                "info",
                provenance={"verdict": "edited-conffile", "source": entry.source, "owner": entry.owner},
            )
            f.bump("low", f"config file of {entry.owner}, edited since the package installed it")
            self._content(f, head, sp)
            return f, st.st_ctime_ns, "owned"
        if _under(sp, WEB_DIRS) and _STATIC_WEB.search(sp) and not st.st_mode & 0o111:
            f = Finding(
                "edited",
                rel,
                "info",
                provenance={"verdict": "replaced-web-content", "source": entry.source, "owner": entry.owner},
            )
            f.bump("low", f"web page {entry.owner} shipped as a default, replaced (a site deploy?)")
            self._content(f, head, sp)
            return f, st.st_ctime_ns, "owned"
        f = Finding(
            "tampered",
            rel,
            "info",
            provenance={"verdict": "contradicted", "source": entry.source, "owner": entry.owner},
        )
        if entry.vouches:
            f.bump("critical", f"no longer matches package {entry.owner} ({entry.source})", ("T1554",))
        else:
            f.bump("high", f"tracked file differs from git {entry.owner} (edited outside a commit)")
        self._content(f, head, sp)
        return f, st.st_ctime_ns, "owned"

    def _symlink(self, rel: str, full: Path, sp: str) -> Finding | None:
        entry = self.prov.lookup(rel)
        if any(fnmatchcase(sp, g) for g in GENERATED):
            return None
        try:
            target = os.readlink(full)
        except OSError:
            return None
        if entry is not None:
            # apk records each symlink's target (its checksum); dpkg and rpm don't, so their links pass.
            if entry.source == "apk" and entry.algo in ("sha1", "sha256"):
                raw = target.encode("utf-8", "surrogateescape")
                if hashlib.new(entry.algo, raw, usedforsecurity=False).hexdigest() != entry.digest:
                    f = Finding(
                        "tampered",
                        rel,
                        "info",
                        provenance={"verdict": "contradicted", "source": "apk", "owner": entry.owner},
                    )
                    f.bump(
                        "critical",
                        f"package symlink now points at {target}, not where {entry.owner} put it",
                        ("T1554",),
                    )
                    return f
            return None
        if _under(sp, SYSTEM_DIRS) and _RISKY_PATH.search(target.encode("utf-8", "surrogateescape")):
            f = Finding("unowned", rel, "info")
            f.bump("high", f"system path links into a world-writable or hidden directory ({target})", ("T1036.005",))
            return f
        return None

    def _unowned(self, rel, full, sp, st):
        mode = st.st_mode
        with open(full, "rb") as fh:
            head = fh.read(_SCAN_BYTES)
        f = Finding("found", rel, "info")
        generated = any(fnmatchcase(sp, g) for g in GENERATED)
        binary = next((label for magic, label in _BINARY_MAGIC if head.startswith(magic)), None)
        script = head.startswith(b"#!") and bool(mode & 0o111)
        executable = bool(binary) or script
        tally = ""

        def owned_rule(severity: str, reason: str, techniques: Sequence[str] = ()) -> None:
            f.kind = "unowned"
            f.bump(severity, reason, techniques)

        if mode & (stat.S_ISUID | stat.S_ISGID):
            owned_rule("critical", "setuid/setgid file that no package installed", ("T1548.001",))
        if _under(sp, LOCAL_DIRS):
            tally = "local" if executable else ""
        elif generated or _STUBS.get(sp) == head.strip():
            generated = True
        elif _under(sp, SYSTEM_DIRS):
            if sp in self.local_diverted:
                owned_rule("medium", "replaces a package file the admin moved aside (dpkg-divert --local)")
            elif executable:
                owned_rule(
                    "high", f"{binary or 'script'} in a system directory that no package installed", ("T1036.005",)
                )
            else:
                owned_rule("low", "file in a system directory that no package installed")
        elif _under(sp, WRITABLE_DIRS) or (_hidden(sp) and not _under(sp, ("home/", "root/"))):
            if binary:
                owned_rule("high", f"{binary} executable in a world-writable or hidden directory", ("T1105",))
            elif script:
                owned_rule("medium", "executable script in a world-writable or hidden directory", ("T1059.004",))
        elif binary and _hidden(sp):
            owned_rule("medium", f"{binary} executable hidden in a dot-directory of a home", ("T1564.001",))

        if not generated and self._persistence(f, sp, head):
            f.kind = "unowned"
        self._names(f, sp)
        self._content(f, head, sp)
        if f.severity == "info":
            return None, st.st_ctime_ns, tally
        if self.since_ns and st.st_ctime_ns >= self.since_ns and f.severity == "medium":
            f.bump("high", f"changed inside the incident window (since {_iso(self.since_ns)})")
        if (
            os.name != "nt"
            and st.st_ctime_ns
            and st.st_mtime_ns < st.st_ctime_ns - _SLACK_NS
            and not _under(sp, WEB_DIRS)
        ):
            # Judged after the walk: one backdated file is a red flag, fifty in a minute are an unpacked archive.
            f.provenance = dict(f.provenance or {}, backdated=st.st_mtime_ns)
        return f, st.st_ctime_ns, tally

    # --- rules -------------------------------------------------------------

    def _persistence(self, f: Finding, sp: str, head: bytes) -> bool:
        """Unowned persistence and auth files. True if one of triage's path rules applies."""
        name = PurePosixPath(sp).name
        if name in _ACCOUNT_DBS:  # the uid-0 check in _content covers passwd
            return False
        for rule in PATH_RULES:
            if not rule.matches(sp, name):
                continue
            if rule.reason in _NO_HUNT_RULES:
                return False
            if rule.reason == "shell startup file" and _under(sp, ("home/", "root/")):
                if head in self.skel.get(name, ()):
                    return False
                f.bump("low", "shell startup file, changed from the stock copy", rule.techniques)
            elif rule.reason == "web server execution config (can turn uploads into code)":
                f.bump("low", f"{rule.reason}, not shipped by a package", rule.techniques)
            elif rule.reason == "SSH authorized keys":
                keys = sum(1 for ln in head.splitlines() if ln.strip() and not ln.lstrip().startswith(b"#"))
                f.bump(
                    "medium",
                    f"SSH authorized keys ({keys} key{'s' if keys != 1 else ''}): each one grants login",
                    rule.techniques,
                )
            else:
                f.bump(_LOWER[rule.severity], f"{rule.reason} that no package shipped", rule.techniques)
            break
        else:
            return False
        targets = (
            [m.group(1) for m in _EXEC_LINE.finditer(head)]
            if ("systemd" in sp or sp.endswith((".service", ".timer")))
            else []
        )
        if any(_RISKY_PATH.search(t) for t in targets):
            f.bump("critical", "starts a program from a world-writable or hidden directory", ("T1543.002",))
        elif not targets:
            hit = _RISKY_WORD.search(head)
            if hit:
                where = hit.group(1).decode("utf-8", "replace")
                f.bump("high", f"runs something from a world-writable or hidden directory ({where})")
        return True

    def _names(self, f: Finding, sp: str) -> None:
        exts = _exts(sp)
        if len(exts) >= 2:
            if exts[-1] in _BAIT_EXT and any(e in _EXEC_EXT for e in exts[:-1]):
                f.bump("high", f"executable hiding behind .{exts[-1]} (double extension)", ("T1036.007",))
            elif exts[-1] in _EXEC_EXT and exts[-2] in _BAIT_EXT:
                f.bump("high", f"looks like a .{exts[-2]} but executes as .{exts[-1]}", ("T1036.007",))
        name = PurePosixPath(sp).name
        if name.endswith(".pth") and {"site-packages", "dist-packages"} & set(sp.split("/")[:-1]):
            f.bump(
                "high", ".pth file in site-packages that no package installed (runs at every Python start)", ("T1546",)
            )

    def _content(self, f: Finding, head: bytes, sp: str) -> None:
        if not head or is_log(sp) or is_history(sp) or sp.endswith(".pyc"):
            return
        if sp.endswith("etc/passwd"):
            # Owned or not: Alpine ships /etc/passwd in a package, Debian writes it at install.
            extra = [
                ln.split(b":", 1)[0].decode("utf-8", "replace")
                for ln in head.splitlines()
                if ln.count(b":") >= 3 and ln.split(b":")[2] == b"0" and not ln.startswith((b"root:", b"#"))
            ]
            if extra:
                f.bump("critical", f"extra uid-0 account: {', '.join(extra)}", ("T1136.001",))
        for sig in SIGNATURES:
            if sig.pattern.search(head):
                f.bump(sig.severity, f"content matches: {sig.label}", sig.techniques)

    # --- processes ---------------------------------------------------------

    def processes(self, proc: Path = Path("/proc"), only: set[str] | None = None) -> tuple[list[Finding], str]:
        """Processes running from deleted, memory-only, writable or hidden executables.

        ``only`` limits the check to these PIDs (a container's); their ``exe`` links already resolve
        inside the container, which is ``self.root``.
        """
        found: list[Finding] = []
        seen = denied = 0
        for d in proc.iterdir() if proc.is_dir() else ():
            if not d.name.isdigit() or (only is not None and d.name not in only):
                continue
            try:
                exe = os.readlink(d / "exe")
            except PermissionError:
                denied += 1
                continue
            except OSError:
                continue  # kernel threads have no exe
            seen += 1
            try:
                comm = (d / "comm").read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                comm = "?"
            who = f"process {d.name} ({comm})"
            if exe.startswith("/memfd:"):
                f = Finding("process", exe, "info")
                f.bump("high", f"{who} runs from an anonymous memory file", ("T1620",))
                found.append(f)
            elif exe.endswith(" (deleted)"):
                path = exe[: -len(" (deleted)")]
                rel = path.lstrip("/")
                entry = self.prov.lookup(rel)
                f = Finding("process", path, "info")
                if entry and (self.root / rel).is_file():
                    f.bump("low", f"{who} still runs the copy of {path} that a package upgrade replaced (restart it)")
                else:
                    f.bump("critical", f"{who} runs from a file that has since been deleted", ("T1070.004",))
                found.append(f)
            elif _under(exe.lstrip("/"), WRITABLE_DIRS) or (
                _hidden(exe.lstrip("/")) and not self.prov.lookup(exe.lstrip("/"))
            ):
                f = Finding("process", exe, "info")
                f.bump("critical", f"{who} runs from a world-writable or hidden directory", ("T1036.005",))
                found.append(f)
        note = f"{seen} checked" + (f", {denied} not readable (run as root to see them)" if denied else "")
        return found, note


def _listed(root: Path, paths: Sequence[str], ignores: Sequence[str]) -> list[tuple[str, Path]]:
    """The files and symlinks among ``paths``, minus ignored ones; directories are skipped."""
    out = []
    for rel in sorted(set(paths)):
        rel = rel.strip("/")
        if not rel or (is_ignored(rel, ignores) and not rel.startswith(_KEEP)):
            continue
        full = root / rel
        try:
            mode = full.lstat().st_mode
        except OSError:
            continue  # gone since the engine listed it
        if stat.S_ISREG(mode) or stat.S_ISLNK(mode):
            out.append((rel, full))
    return out


def _merged(path: str) -> str:
    """The other name of a path on a merged-/usr system: ``sbin/x`` <-> ``usr/sbin/x``."""
    if path.startswith("usr/") and path[4:].startswith(("bin/", "sbin/", "lib")):
        return path[4:]
    return f"usr/{path}" if path.startswith(("bin/", "sbin/", "lib")) else path


def _backdated(result: HuntResult, dated: Sequence[int] = ()) -> None:
    """An unowned file in a sensitive path whose mtime is older than its ctime.

    ``touch -d`` sets mtime; the kernel sets ctime and userspace can't. Twenty or more such files
    whose inodes changed within a minute of each other are an unpacked archive, not an implant.
    ``dated`` holds the ctime of every walked file with an older mtime, package files included:
    ``dpkg`` and ``docker`` both unpack with the archive's times.
    """
    flagged = sorted(
        ((result.ctimes[f.path], f) for f in result.findings if (f.provenance or {}).get("backdated")),
        key=lambda x: (x[0], x[1].path),
    )
    times = sorted(dated) or [t for t, _ in flagged]
    for t, f in flagged:
        mtime = f.provenance.pop("backdated")
        if not f.provenance:
            f.provenance = None
        n = bisect.bisect_right(times, t + _BURST_NS) - bisect.bisect_left(times, t - _BURST_NS)
        if n >= _BURST_MIN:
            f.reasons.append(
                f"one of {n} files copied in with their old timestamps within a minute (an unpacked archive)"
            )
        else:
            f.bump(
                "high",
                f"mtime claims {_iso(mtime)} but the inode changed at {_iso(t)}: backdated or copied in with old times",
                ("T1070.006",),
            )


def hunt(
    root: Path | str,
    sysroot: Path | str | None = None,
    since_ns: int | None = None,
    ignores: Sequence[str] = HUNT_IGNORES,
    eyes: int = DEFAULT_EYES,
    live: bool | None = None,
    paths: Sequence[str] | None = None,
    proc: Path = Path("/proc"),
    pids: set[str] | None = None,
) -> HuntResult:
    """Hunt ``root``. ``paths`` limits it to those root-relative files (a container's drift) instead of
    walking everything; ``pids`` limits the process check to those processes."""
    started = time.monotonic()
    h = Hunter(Path(root), Path(sysroot) if sysroot else None, since_ns, ignores, eyes, live)
    result = HuntResult(str(h.root), str(h.sysroot), sources=h.prov.summary())

    def work(item: tuple[str, Path]):
        rel, full = item
        try:
            return rel, h.examine(rel, full), None
        except OSError as exc:
            return rel, None, exc.strerror or str(exc)

    files = list(_walk(h.root, h.ignores)) if paths is None else _listed(h.root, paths, h.ignores)
    with ThreadPoolExecutor(max_workers=max(1, eyes)) as pool:
        for rel, out, err in pool.map(work, files):
            if out is None:
                if err:
                    result.errors.append((rel, err))
                continue
            finding, ctime, tally = out
            result.files += 1
            if tally in ("owned", "verified"):
                result.owned += 1
                result.verified += tally == "verified"
            elif tally == "local":
                result.local_executables += 1
            if finding is not None:
                result.findings.append(finding)
                result.ctimes[finding.path] = ctime
    _backdated(result, h.dated)
    if h.live:
        procs, result.processes = h.processes(proc, pids)
        result.findings += procs
    result.findings = [f for f in result.findings if f.severity != "info"]
    result.findings.sort(key=lambda f: (-f.rank, f.path))
    result.elapsed_s = time.monotonic() - started
    return result
