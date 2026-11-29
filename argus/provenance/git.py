"""git: blob SHA-1s of the commit at ``HEAD``.

A deployed web root that is a git checkout changes through ``git pull``. Every file that now
matches ``HEAD`` is explained by a commit; a tracked file that doesn't match was edited in place.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from .base import Entry

_TIMEOUT = 30


def toplevel(start: Path) -> Path | None:
    for d in (start, *start.parents):
        if (d / ".git").exists():
            return d
    return None


def _git(top: Path, *args: str) -> str | None:
    exe = shutil.which("git")
    if not exe:
        return None
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0")
    try:
        proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
            [exe, "-C", str(top), "-c", "core.fsmonitor=false", *args],
            capture_output=True,
            timeout=_TIMEOUT,
            env=env,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout.decode("utf-8", "surrogateescape") if proc.returncode == 0 else None


class Git:
    name = "git"

    def __init__(self, root: Path, top: Path, head: str, subject: str) -> None:
        self.root = Path(root)
        self.top = top
        self.head = head
        self.subject = subject
        self._tree: dict[str, str] | None = None
        try:
            self.prefix = self.root.resolve().relative_to(top.resolve()).as_posix()
        except ValueError:
            self.prefix = ""
        if self.prefix == ".":
            self.prefix = ""

    @classmethod
    def detect(cls, root: Path) -> Git | None:
        top = toplevel(Path(root).resolve())
        if top is None:
            return None
        out = _git(top, "log", "-1", "--format=%H %s", "HEAD")
        if not out or not out.strip():
            return None
        head, _, subject = out.strip().partition(" ")
        return cls(root, top, head, subject)

    def repo_path(self, rel: str) -> str:
        return f"{self.prefix}/{rel}" if self.prefix else rel

    @property
    def owner(self) -> str:
        return f"commit {self.head[:7]}"

    def state(self) -> dict[str, str]:
        return {"head": self.head}

    def tree(self, commit: str) -> dict[str, str]:
        """``{path: blob sha}`` for every regular file in a commit (empty if git can't read it)."""
        out = _git(self.top, "ls-tree", "-r", "-z", "--full-tree", commit) or ""
        tree = {}
        for item in out.split("\0"):
            meta, _, path = item.partition("\t")
            parts = meta.split()
            if len(parts) == 3 and parts[1] == "blob" and parts[0] != "120000":
                tree[path] = parts[2]
        return tree

    def lookup(self, rel: str) -> Entry | None:
        if self._tree is None:
            self._tree = self.tree(self.head)
        sha = self._tree.get(self.repo_path(rel))
        return Entry("git", self.owner, "gitblob", sha, package="git") if sha else None
