"""SIEM output: Elastic Common Schema (NDJSON) and ArcSight CEF, one event per finding.

Both formats carry the same facts: what changed, how bad argus thinks it is and why, the
ATT&CK techniques, the provenance verdict, and the file's hash and times. Tampering with the
baseline or journal is an event too (``baseline-tampered``), so a SIEM alert can fire on the
one thing an attacker most wants to stay quiet.

``deploy/sigma/`` has Sigma rules written against the ECS fields below.
"""

from __future__ import annotations

import json
import socket
import time
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from . import __version__
from .core import FileRecord
from .triage import Finding

ECS_VERSION = "8.11.0"

# event.severity is a number; these match the risk scores Elastic Security uses for its own rules.
ECS_SEVERITY = {"info": 1, "low": 21, "medium": 47, "high": 73, "critical": 99}
CEF_SEVERITY = {"info": 1, "low": 3, "medium": 5, "high": 8, "critical": 10}
_EVENT_TYPE = {"added": "creation", "modified": "change", "removed": "deletion", "renamed": "change", "mode": "change",
               "tampered": "info", "unowned": "info", "found": "info", "edited": "info", "process": "info"}  # fmt: skip
_ACTION = {"added": "file-added", "modified": "file-modified", "removed": "file-removed",
           "renamed": "file-renamed", "mode": "permissions-changed",
           "tampered": "package-file-tampered", "unowned": "unowned-file", "found": "suspicious-file",
           "edited": "config-edited", "process": "suspicious-process"}  # fmt: skip


def _iso(ns: int | float | None = None) -> str:
    ts = time.time() if ns is None else ns / 1e9
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _threat(techniques: Sequence[str]) -> dict:
    """ECS splits sub-techniques out: T1505.003 is technique T1505, subtechnique T1505.003."""
    if not techniques:
        return {}
    parents = sorted({t.split(".")[0] for t in techniques})
    subs = sorted(t for t in techniques if "." in t)
    technique: dict = {
        "id": parents,
        "reference": [f"https://attack.mitre.org/techniques/{t}/" for t in parents],
    }
    if subs:
        technique["subtechnique"] = {
            "id": subs,
            "reference": [f"https://attack.mitre.org/techniques/{t.replace('.', '/')}/" for t in subs],
        }
    return {"framework": "MITRE ATT&CK", "technique": technique}


def _file(root: Path, f: Finding, rec: FileRecord | None) -> dict:
    full = (Path(root) / f.path).as_posix()
    p = PurePosixPath(f.path)
    out: dict = {"path": full, "name": p.name, "directory": (Path(root) / p.parent).as_posix(), "type": "file"}
    if p.suffix:
        out["extension"] = p.suffix[1:]
    if rec is not None:
        out.update(size=rec.size, hash={"sha256": rec.sha256}, mtime=_iso(rec.mtime_ns), mode=f"{rec.mode & 0o7777:o}")
        if rec.ctime_ns:
            out["ctime"] = _iso(rec.ctime_ns)
        if rec.ino:
            out["inode"] = str(rec.ino)
    return out


def ecs_event(root: Path, f: Finding, rec: FileRecord | None, host: str, now: str) -> dict:
    """One ECS document for one finding."""
    argus: dict = {"severity": f.severity, "kind": f.kind, "reasons": list(f.reasons), "root": str(root)}
    if f.provenance:
        argus["provenance"] = dict(f.provenance)
    if f.old_path:
        argus["old_path"] = f.old_path
    doc = {
        "@timestamp": now,
        "ecs": {"version": ECS_VERSION},
        "message": f"argus: {f.severity} {f.kind} {f.path}: {'; '.join(f.reasons)}",
        "event": {
            "kind": "alert",
            "category": ["file"],
            "type": [_EVENT_TYPE[f.kind]],
            "action": _ACTION[f.kind],
            "severity": ECS_SEVERITY[f.severity],
            "risk_score": float(ECS_SEVERITY[f.severity]),
            "module": "argus",
            "dataset": "argus.drift",
            "provider": "argus",
            "reason": "; ".join(f.reasons),
            "created": now,
        },
        "file": _file(root, f, rec),
        "host": {"name": host},
        "observer": {"vendor": "argus", "product": "argus", "version": __version__, "type": "file-integrity"},
        "rule": {"id": f"argus/{f.kind}/{f.severity}", "name": f.reasons[-1], "ruleset": "argus", "category": f.kind},
        "tags": ["argus", "fim", f.severity],
        "argus": argus,
    }
    threat = _threat(f.techniques)
    if threat:
        doc["threat"] = threat
    return doc


def ecs(
    root: Path,
    findings: Sequence[Finding],
    records: Mapping[str, FileRecord],
    host: str | None = None,
) -> list[dict]:
    """Every finding as an ECS document. ``records`` maps a path to its newest known record."""
    host = host or socket.gethostname()
    now = _iso()
    return [ecs_event(root, f, records.get(f.path), host, now) for f in findings]


def ecs_tampered(root: Path, problem: str, host: str | None = None) -> dict:
    """The event a SIEM most needs: the baseline or journal no longer verifies."""
    now = _iso()
    return {
        "@timestamp": now,
        "ecs": {"version": ECS_VERSION},
        "message": f"argus: baseline or journal tampered with: {problem}",
        "event": {
            "kind": "alert",
            "category": ["file", "configuration"],
            "type": ["change"],
            "action": "baseline-tampered",
            "severity": ECS_SEVERITY["critical"],
            "risk_score": 99.0,
            "module": "argus",
            "dataset": "argus.integrity",
            "provider": "argus",
            "reason": problem,
            "created": now,
        },
        "host": {"name": host or socket.gethostname()},
        "observer": {"vendor": "argus", "product": "argus", "version": __version__, "type": "file-integrity"},
        "rule": {"id": "argus/tampered", "name": "argus baseline or journal tampered", "ruleset": "argus"},
        "threat": _threat(["T1565.001"]),
        "tags": ["argus", "fim", "critical"],
        "argus": {"severity": "critical", "kind": "tampered", "reasons": [problem], "root": str(root)},
    }


def ndjson(docs: Sequence[dict]) -> str:
    return "".join(json.dumps(d, separators=(",", ":"), sort_keys=True) + "\n" for d in docs)


# --- CEF ----------------------------------------------------------------------


def _cef_header(value: str) -> str:
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _cef_ext(value: object) -> str:
    return str(value).replace("\\", "\\\\").replace("=", "\\=").replace("\r", "\\r").replace("\n", "\\n")


def cef_line(sig: str, name: str, severity: str, ext: Mapping[str, object]) -> str:
    head = "|".join(_cef_header(x) for x in ("argus", "argus", __version__, sig, name))
    # A custom-string label without its value is noise: drop both.
    empty = {k + "Label" for k, v in ext.items() if k[:2] == "cs" and v in (None, "")}
    body = " ".join(f"{k}={_cef_ext(v)}" for k, v in ext.items() if v not in (None, "") and k not in empty)
    return f"CEF:0|{head}|{CEF_SEVERITY[severity]}|{body}"


def cef(root: Path, findings: Sequence[Finding], records: Mapping[str, FileRecord], host: str | None = None) -> str:
    host = host or socket.gethostname()
    rt = int(time.time() * 1000)
    lines = []
    for f in findings:
        rec = records.get(f.path)
        full = (Path(root) / f.path).as_posix()
        ext: dict[str, object] = {
            "rt": rt,
            "dvchost": host,
            "cat": "file-integrity",
            "act": _ACTION[f.kind],
            "filePath": full,
            "fname": PurePosixPath(f.path).name,
            "oldFilePath": (Path(root) / f.old_path).as_posix() if f.old_path else None,
            "msg": "; ".join(f.reasons),
            "cs1Label": "mitreTechniques",
            "cs1": ",".join(f.techniques),
            "cs2Label": "provenance",
            "cs2": " ".join(str(v) for v in (f.provenance or {}).values()),
            "cs3Label": "argusSeverity",
            "cs3": f.severity,
        }
        if rec is not None:
            ext.update(fsize=rec.size, fileHash=rec.sha256, fileModificationTime=rec.mtime_ns // 1_000_000)
        lines.append(
            cef_line(f"argus/{f.kind}/{f.severity}", f"{f.severity} {f.kind}: {f.reasons[-1]}", f.severity, ext)
        )
    return "".join(line + "\n" for line in lines)


def cef_tampered(problem: str, host: str | None = None) -> str:
    ext = {"rt": int(time.time() * 1000), "dvchost": host or socket.gethostname(), "cat": "file-integrity",
           "act": "baseline-tampered", "msg": problem, "cs1Label": "mitreTechniques", "cs1": "T1565.001"}  # fmt: skip
    return cef_line("argus/tampered", "argus baseline or journal tampered", "critical", ext) + "\n"
