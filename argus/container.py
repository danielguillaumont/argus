"""argus hunt --container: what changed in a running container since it started from its image.

The image is a baseline nobody had to seal: its layers are what shipped. The engine already knows
which paths a container added, changed or deleted (``docker diff``). argus ranks those paths the
way ``argus hunt`` ranks a host. It reads each file through ``/proc/<pid>/root``, the container's
own view of its filesystem, against the *image's* package database. It also checks the
container's own processes.

argus only asks the engine read-only questions (``inspect`` and ``diff``). It never runs
``exec``, ``cp`` or ``export``, never runs anything inside the container, and never writes there.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import hunt as hunt_mod
from .core import DEFAULT_EYES, is_ignored
from .provenance import Provenance
from .seal import ArgusError
from .triage import Finding

ENGINES = ("docker", "podman")
Runner = Callable[[Sequence[str]], str]

HELPER = (
    'docker run --rm --pid=container:{name} -v "$PWD/argus.pyz:/argus.pyz:ro" python:3-slim '
    "python3 /argus.pyz hunt /proc/1/root --since {started}"
)
_LOGS = re.compile(r"^(var/log/|.*\.log$|(root|home/[^/]+)/\.\w*_?history$)")


@dataclass
class Container:
    name: str
    id: str
    pid: int
    started: str  # as the engine reported it, ISO 8601
    started_ns: int
    image: str
    engine: str


@dataclass
class Drift:
    added: list[str] = field(default_factory=list)
    changed: list[str] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)


def _run(cmd: Sequence[str]) -> str:
    try:
        proc = subprocess.run(list(cmd), capture_output=True, text=True, timeout=120)
    except FileNotFoundError as exc:
        raise ArgusError(f"{cmd[0]} is not installed or not on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise ArgusError(f"{' '.join(cmd)} timed out") from exc
    if proc.returncode != 0:
        raise ArgusError(f"{' '.join(cmd)} failed: {(proc.stderr or proc.stdout).strip()[:300]}")
    return proc.stdout


def find_engine(preferred: str | None = None) -> str:
    for name in (preferred,) if preferred else ENGINES:
        if name and shutil.which(name):
            return name
    raise ArgusError(f"no container engine found ({preferred or ' or '.join(ENGINES)} not on PATH)")


def parse_time(text: str) -> int:
    """Docker and Podman timestamps (nanosecond fractions, ``Z`` or ``+00:00``) as epoch nanoseconds."""
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:?\d\d)?", text.strip())
    if not m:
        raise ArgusError(f"can't read the container's start time: {text!r}")
    base, frac, tz = m.groups()
    tz = "+00:00" if tz in (None, "Z") else tz if ":" in tz else tz[:3] + ":" + tz[3:]
    dt = datetime.fromisoformat(base + tz).astimezone(timezone.utc)
    return int(dt.timestamp()) * 10**9 + int(((frac or "") + "000000000")[:9])


def inspect(engine: str, name: str, run: Runner = _run) -> Container:
    data = json.loads(run([engine, "inspect", "--type", "container", name]) or "[]")
    if not data:
        raise ArgusError(f"no container named {name}")
    c = data[0]
    state = c.get("State") or {}
    if not state.get("Running") or not state.get("Pid"):
        raise ArgusError(f"container {name} is not running: hunt a stopped one with `{engine} export` and a mount")
    return Container(
        name=(c.get("Name") or name).lstrip("/"),
        id=c.get("Id", "")[:12],
        pid=int(state["Pid"]),
        started=state.get("StartedAt", ""),
        started_ns=parse_time(state.get("StartedAt", "")),
        image=(c.get("Config") or {}).get("Image") or c.get("ImageName") or c.get("Image", "?"),
        engine=engine,
    )


def diff(engine: str, name: str, run: Runner = _run) -> Drift:
    drift = Drift()
    for line in run([engine, "diff", name]).splitlines():
        kind, _, path = line.strip().partition(" ")
        rel = path.strip().lstrip("/")
        if not rel:
            continue
        {"A": drift.added, "C": drift.changed, "D": drift.deleted}.get(kind, []).append(rel)
    return drift


def _same_pid_ns(proc: Path, pid: int) -> set[str]:
    """Every PID on the host in the container's PID namespace, the container's init included."""
    try:
        target = os.readlink(proc / str(pid) / "ns" / "pid")
    except OSError:
        return {str(pid)}
    out = set()
    for d in proc.iterdir():
        if d.name.isdigit():
            try:
                if os.readlink(d / "ns" / "pid") == target:
                    out.add(d.name)
            except OSError:
                continue
    return out or {str(pid)}


def _deletions(prov: Provenance, deleted: Sequence[str]) -> list[Finding]:
    found = []
    for rel in deleted:
        if is_ignored(rel, hunt_mod.HUNT_IGNORES):
            continue
        f = Finding("removed", rel, "info")
        if _LOGS.match(rel):
            history = "history" in rel.rsplit("/", 1)[-1]
            f.bump(
                "high",
                f"{'shell history' if history else 'log'} deleted inside the container",
                ("T1070.003" if history else "T1070.002",),
            )
        else:
            entry = prov.lookup(rel)
            if entry is not None and entry.package:
                f.bump("medium", f"deleted, though the image's package {entry.owner} ships it")
        if f.severity != "info":
            found.append(f)
    return found


def hunt_container(
    name: str,
    engine: str | None = None,
    image_too: bool = False,
    since_ns: int | None = None,
    ignores: Sequence[str] = hunt_mod.HUNT_IGNORES,
    eyes: int = DEFAULT_EYES,
    processes: bool = True,
    run: Runner = _run,
    proc: Path = Path("/proc"),
) -> hunt_mod.HuntResult:
    engine = engine or find_engine()
    c = inspect(engine, name, run)
    drift = diff(engine, name, run)
    root = proc / str(c.pid) / "root"
    started_iso = hunt_mod._iso(c.started_ns) or c.started
    try:
        os.listdir(root)
    except OSError as exc:
        why = "it needs root on the host" if isinstance(exc, PermissionError) else "it isn't reachable here"
        if not sys.platform.startswith("linux"):
            why = "this host has no /proc (Docker Desktop runs containers inside a VM)"
        raise ArgusError(
            f"can't read {root}: {why}. Run argus as root on the Linux host, or hunt from a helper "
            f"container that shares its PID namespace:\n  {HELPER.format(name=c.name, started=started_iso)}"
        ) from exc
    window = since_ns if since_ns is not None else c.started_ns
    paths = None if image_too else drift.added + drift.changed
    pids = _same_pid_ns(proc, c.pid) if processes else None
    result = hunt_mod.hunt(root, root, window, ignores, eyes, live=processes, paths=paths, proc=proc, pids=pids)
    gone = _deletions(Provenance.detect(root, root), drift.deleted)
    result.findings = sorted(result.findings + gone, key=lambda f: (-f.rank, f.path))
    result.container = {
        "name": c.name,
        "id": c.id,
        "image": c.image,
        "engine": c.engine,
        "pid": c.pid,
        "started": started_iso,
        "added": len(drift.added),
        "changed": len(drift.changed),
        "deleted": len(drift.deleted),
        "scope": "image and drift" if image_too else "drift",
    }
    return result
