"""Real-time wakeups for ``argus watch``: Linux inotify through ctypes, no dependencies.

inotify only tells argus *when* to look. Every wakeup still goes through the same stat walk,
hash and triage as a polling tick, so a missed or overflowed event costs latency but never
correctness, and the periodic deep scan still runs.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import errno
import os
import select
import struct
import sys
import time
from collections.abc import Sequence
from pathlib import Path

from .core import is_ignored
from .seal import ArgusError

IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_Q_OVERFLOW = 0x00004000
IN_ONLYDIR = 0x01000000
IN_DONT_FOLLOW = 0x02000000
IN_ISDIR = 0x40000000
IN_NONBLOCK = 0o4000
IN_CLOEXEC = 0o2000000

MASK = (
    IN_MODIFY
    | IN_ATTRIB
    | IN_CLOSE_WRITE
    | IN_MOVED_FROM
    | IN_MOVED_TO
    | IN_CREATE
    | IN_DELETE
    | IN_DELETE_SELF
    | IN_MOVE_SELF
    | IN_ONLYDIR
    | IN_DONT_FOLLOW
)
_HEADER = struct.Struct("iIII")  # wd, mask, cookie, len
_DEBOUNCE = 0.05  # coalesce a burst (an editor's write-rename dance, a tar extract) into one look


class Unavailable(ArgusError):
    pass


class Inotify:
    """Recursive inotify watch on a tree, honouring argus ignore patterns."""

    def __init__(self, root: Path, ignores: Sequence[str]) -> None:
        if not sys.platform.startswith("linux"):
            raise Unavailable("inotify is Linux-only")
        name = ctypes.util.find_library("c") or "libc.so.6"
        try:
            self._libc = ctypes.CDLL(name, use_errno=True)
            init = self._libc.inotify_init1
        except (OSError, AttributeError) as exc:
            raise Unavailable(f"no inotify in libc ({exc})") from None
        fd = init(IN_NONBLOCK | IN_CLOEXEC)
        if fd < 0:
            raise Unavailable(f"inotify_init1 failed: {os.strerror(ctypes.get_errno())}")
        self.fd = fd
        self.root = Path(root)
        self.ignores = list(ignores)
        self.dirs: dict[int, str] = {}
        self.overflowed = False
        self.add_tree("")

    def _add(self, rel: str) -> None:
        path = self.root / rel if rel else self.root
        wd = self._libc.inotify_add_watch(self.fd, os.fsencode(str(path)), MASK)
        if wd < 0:
            err = ctypes.get_errno()
            if err == errno.ENOSPC:
                raise Unavailable("out of inotify watches (raise fs.inotify.max_user_watches, or use --realtime off)")
            return  # vanished or unreadable: the next deep scan reports it
        self.dirs[wd] = rel

    def add_tree(self, rel: str) -> None:
        top = self.root / rel if rel else self.root
        self._add(rel)
        for dirpath, dirnames, _ in os.walk(top, followlinks=False):
            base = os.path.relpath(dirpath, self.root).replace(os.sep, "/")
            base = "" if base == "." else base + "/"
            kept = []
            for d in dirnames:
                sub = base + d
                if is_ignored(sub, self.ignores) or (Path(dirpath) / d).is_symlink():
                    continue
                self._add(sub)
                kept.append(d)
            dirnames[:] = kept

    def wait(self, timeout: float) -> set[str]:
        """Block until something under the tree changes or ``timeout`` passes. Returns touched paths."""
        touched: set[str] = set()
        ready, _, _ = select.select([self.fd], [], [], max(0.0, timeout))
        if not ready:
            return touched
        time.sleep(_DEBOUNCE)
        while True:
            try:
                buf = os.read(self.fd, 64 * 1024)
            except BlockingIOError:
                break
            if not buf:
                break
            offset = 0
            while offset + _HEADER.size <= len(buf):
                wd, mask, _cookie, length = _HEADER.unpack_from(buf, offset)
                raw = buf[offset + _HEADER.size : offset + _HEADER.size + length]
                offset += _HEADER.size + length
                if mask & IN_Q_OVERFLOW:
                    self.overflowed = True
                    continue
                name = os.fsdecode(raw.rstrip(b"\0"))
                parent = self.dirs.get(wd)
                if parent is None:
                    continue
                rel = f"{parent}/{name}" if parent and name else (name or parent)
                if rel and is_ignored(rel, self.ignores):
                    continue
                touched.add(rel)
                if mask & IN_ISDIR and mask & (IN_CREATE | IN_MOVED_TO):
                    self.add_tree(rel)
        return touched

    def close(self) -> None:
        os.close(self.fd)


def start(root: Path, ignores: Sequence[str], mode: str) -> tuple[Inotify | None, str]:
    """Pick the wakeup source for ``--realtime auto|on|off``. Returns (watcher, description)."""
    if mode == "off":
        return None, "polling"
    try:
        return Inotify(root, ignores), "inotify"
    except Unavailable as exc:
        if mode == "on":
            raise
        return None, f"polling ({exc})"
