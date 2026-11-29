"""Snapshotting and diffing: the eyes themselves."""

from __future__ import annotations

import fnmatch
import hashlib
import os
import stat
from collections.abc import Iterable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_IGNORES: tuple[str, ...] = (
    ".git",
    ".hg",
    ".svn",
    ".argus",
    "__pycache__",
    "*.pyc",
    ".DS_Store",
    "Thumbs.db",
    ".venv",
    "node_modules",
)

_CHUNK = 1 << 20  # 1 MiB
DEFAULT_EYES = min(32, (os.cpu_count() or 4) * 4)


@dataclass(frozen=True)
class FileRecord:
    """What Argus remembers about a single file."""

    sha256: str
    size: int
    mode: int
    mtime_ns: int
    # Inode change time. Userspace can set mtime (``touch -d``) but not ctime: the kernel stamps
    # it on every write, chmod and rename. 0 means unknown (a format-1 baseline). On Windows
    # this is the creation time, which userspace *can* set, so argus leans on it less there.
    ctime_ns: int = 0
    ino: int = 0

    def to_json(self) -> dict:
        return {
            "sha256": self.sha256,
            "size": self.size,
            "mode": self.mode,
            "mtime_ns": self.mtime_ns,
            "ctime_ns": self.ctime_ns,
            "ino": self.ino,
        }

    @classmethod
    def from_json(cls, data: dict) -> FileRecord:
        return cls(
            data["sha256"],
            int(data["size"]),
            int(data["mode"]),
            int(data["mtime_ns"]),
            int(data.get("ctime_ns", 0)),
            int(data.get("ino", 0)),
        )

    def same_inode_state(self, other: FileRecord) -> bool:
        """Size, mtime, ctime and inode all unchanged: the content can't have changed (POSIX)."""
        return bool(self.ctime_ns) and (self.size, self.mtime_ns, self.ctime_ns, self.ino) == (
            other.size,
            other.mtime_ns,
            other.ctime_ns,
            other.ino,
        )


Snapshot = dict[str, FileRecord]


@dataclass
class Changes:
    """The difference between what Argus saw and what it sees now."""

    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)
    mode_changed: list[tuple[str, int, int]] = field(default_factory=list)
    renamed: list[tuple[str, str]] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.added) + len(self.removed) + len(self.modified) + len(self.mode_changed) + len(self.renamed)

    def __bool__(self) -> bool:
        return self.total > 0

    def to_json(self) -> dict:
        return {
            "added": self.added,
            "removed": self.removed,
            "modified": self.modified,
            "mode_changed": [{"path": p, "old": oct(o), "new": oct(n)} for p, o, n in self.mode_changed],
            "renamed": [{"old": o, "new": n} for o, n in self.renamed],
            "total": self.total,
        }

    def keys(self) -> set:
        """Stable identity of each change, used by watch mode to report only what's new."""
        out = {("added", p) for p in self.added}
        out |= {("removed", p) for p in self.removed}
        out |= {("modified", p) for p in self.modified}
        out |= {("mode", p, o, n) for p, o, n in self.mode_changed}
        out |= {("renamed", o, n) for o, n in self.renamed}
        return out


IGNORE_FILE = ".argusignore"


def load_ignore_file(root: Path) -> list[str]:
    """Read ``<root>/.argusignore``: one glob per line, ``#`` starts a comment.

    This is only read when a baseline is *sealed*. Scans use the patterns stored
    inside the sealed baseline, so an intruder can't append ``uploads/*`` to the
    live file to make their web shell disappear.
    """
    path = Path(root) / IGNORE_FILE
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (FileNotFoundError, IsADirectoryError):
        return []
    out = []
    for line in lines:
        line = line.split("#", 1)[0].strip().rstrip("/")
        if line:
            out.append(line)
    return out


def is_ignored(rel: str, patterns: Iterable[str]) -> bool:
    """Match a forward-slash relative path against glob patterns.

    A pattern matches if it matches the whole path or any single component,
    so ``node_modules`` hides the directory wherever it appears. A leading ``/`` anchors the
    pattern to the watched root: ``/proc`` hides ``proc`` and everything under it, but not
    ``usr/src/proc``.
    """
    parts = rel.split("/")
    for pat in patterns:
        if pat.startswith("/"):
            anchored = pat.strip("/")
            if any(fnmatch.fnmatchcase("/".join(parts[:i]), anchored) for i in range(1, len(parts) + 1)):
                return True
            continue
        if fnmatch.fnmatchcase(rel, pat):
            return True
        if any(fnmatch.fnmatchcase(part, pat) for part in parts):
            return True
    return False


def iter_files(root: Path, ignores: Sequence[str]) -> Iterator[tuple[str, Path]]:
    """Yield ``(relative_posix_path, absolute_path)`` for every watched file, sorted."""
    root = Path(root)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        prefix = "" if rel_dir == "." else rel_dir + "/"
        kept = []
        for d in sorted(dirnames):
            full = Path(dirpath) / d
            if is_ignored(prefix + d, ignores):
                continue
            if full.is_symlink():  # record the link itself, never descend through it
                yield prefix + d, full
                continue
            kept.append(d)
        dirnames[:] = kept
        for name in sorted(filenames):
            rel = prefix + name
            if not is_ignored(rel, ignores):
                yield rel, Path(dirpath) / name


def hash_file(path: Path, st: os.stat_result | None = None) -> str:
    """SHA-256 of a file's contents, or of its target if it is a symlink.

    Pass the ``lstat`` result if you have it: most watched files are small, and skipping a
    second ``lstat`` and the read that only confirms EOF is a third of the syscalls per file.
    """
    if stat.S_ISLNK(st.st_mode) if st is not None else path.is_symlink():
        return hashlib.sha256(b"symlink:" + os.readlink(path).encode("utf-8", "surrogateescape")).hexdigest()
    with open(path, "rb") as fh:
        chunk = fh.read(_CHUNK)
        h = hashlib.sha256(chunk)
        if len(chunk) == _CHUNK:  # a short read of a regular file is EOF
            for chunk in iter(lambda: fh.read(_CHUNK), b""):
                h.update(chunk)
    return h.hexdigest()


def _stat(path: Path) -> os.stat_result:
    return path.lstat()


# Fast mode trusts ctime, which only POSIX kernels guarantee userspace can't set.
FAST_SAFE = os.name != "nt"


def _record(path: Path, previous: FileRecord | None = None) -> FileRecord:
    st = _stat(path)
    rec = FileRecord("", st.st_size, stat.S_IMODE(st.st_mode), st.st_mtime_ns, st.st_ctime_ns, st.st_ino)
    fast = previous is not None and FAST_SAFE and rec.same_inode_state(previous)
    sha = previous.sha256 if fast else hash_file(path, st)
    return FileRecord(sha, rec.size, rec.mode, rec.mtime_ns, rec.ctime_ns, rec.ino)


def snapshot(
    root: Path,
    ignores: Sequence[str] = DEFAULT_IGNORES,
    eyes: int = DEFAULT_EYES,
    errors: list[tuple[str, str]] | None = None,
    reuse: Snapshot | None = None,
) -> Snapshot:
    """Hash every watched file under ``root`` using ``eyes`` parallel workers.

    Files that can't be read are skipped and reported via ``errors`` as
    ``(path, reason)`` pairs, so one locked file never blinds the whole scan.

    With ``reuse`` (fast mode), a file whose size, mtime, ctime and inode all match its record
    there keeps that record's hash instead of being re-read. Only on POSIX, where ctime can't be
    forged from userspace.
    """
    files = list(iter_files(root, ignores))
    reuse = reuse or {}

    def work(item: tuple[str, Path]):
        rel, full = item
        try:
            return rel, _record(full, reuse.get(rel)), None
        except OSError as exc:
            return rel, None, exc.strerror or str(exc)

    result: Snapshot = {}
    with ThreadPoolExecutor(max_workers=max(1, eyes)) as pool:
        for rel, rec, err in pool.map(work, files):
            if rec is not None:
                result[rel] = rec
            elif errors is not None:
                errors.append((rel, err))
    return result


def glance(root: Path, ignores: Sequence[str] = DEFAULT_IGNORES) -> dict[str, tuple[int, int, int, int, int]]:
    """Cheap stat-only look: ``{path: (size, mode, mtime_ns, ctime_ns, ino)}``. No hashing.

    ctime is in here because a timestomper resets mtime, and the kernel still moves ctime.
    """
    out = {}
    for rel, full in iter_files(root, ignores):
        try:
            st = _stat(full)
        except OSError:
            continue
        out[rel] = (st.st_size, stat.S_IMODE(st.st_mode), st.st_mtime_ns, st.st_ctime_ns, st.st_ino)
    return out


def diff(old: Snapshot, new: Snapshot) -> Changes:
    """Compare two snapshots. Content-identical remove+add pairs become renames."""
    changes = Changes()
    old_keys, new_keys = set(old), set(new)

    for path in sorted(old_keys & new_keys):
        a, b = old[path], new[path]
        if a.sha256 != b.sha256:
            changes.modified.append(path)
        elif a.mode != b.mode:
            changes.mode_changed.append((path, a.mode, b.mode))

    gone = sorted(old_keys - new_keys)
    born = sorted(new_keys - old_keys)

    by_hash: dict[str, list[str]] = {}
    for path in gone:
        by_hash.setdefault(old[path].sha256, []).append(path)

    for path in born:
        candidates = by_hash.get(new[path].sha256)
        if candidates:
            changes.renamed.append((candidates.pop(0), path))
        else:
            changes.added.append(path)

    renamed_from = {o for o, _ in changes.renamed}
    changes.removed = [p for p in gone if p not in renamed_from]
    return changes
