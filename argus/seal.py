"""The seal: HMAC-signed baselines.

A file integrity monitor is only as trustworthy as its baseline. If an
intruder can rewrite the baseline to match their changes, the watcher is
blind. In the myth, Hermes lulled all hundred of Argus's eyes to sleep
before striking. The seal is how Argus notices that it was put to sleep.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import secrets
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

from .core import FileRecord, Snapshot

FORMAT_VERSION = 2
READABLE_FORMATS = (1, 2)  # format 1 had no ctime_ns/ino; those read as 0


class ArgusError(Exception):
    """Base error for argus."""


class SealBroken(ArgusError):
    """The baseline was modified after it was sealed, or sealed with another key."""


def argus_home() -> Path:
    return Path(os.environ.get("ARGUS_HOME") or Path.home() / ".argus")


def key_path() -> Path:
    return argus_home() / "key"


def load_key(create: bool = False) -> bytes:
    """Return the sealing key.

    ``ARGUS_KEY`` (env) wins, which suits CI secrets. Otherwise a random
    256-bit key is kept at ``~/.argus/key`` (override with ``ARGUS_HOME``).
    Keep that key off the machine you're watching if you can.
    """
    env = os.environ.get("ARGUS_KEY")
    if env:
        return env.encode("utf-8")
    path = key_path()
    if path.exists():
        return bytes.fromhex(path.read_text(encoding="ascii").strip())
    if not create:
        raise ArgusError(f"no sealing key found at {path} (set ARGUS_KEY or run `argus init`)")
    path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    path.write_text(key.hex() + "\n", encoding="ascii")
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)
    return key


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def sign(payload: dict, key: bytes) -> str:
    return hmac.new(key, _canonical(payload), hashlib.sha256).hexdigest()


def save_baseline(
    path: Path,
    root: Path,
    records: Snapshot,
    ignores: Sequence[str],
    key: bytes,
    provenance: dict | None = None,
) -> dict:
    payload = {
        "argus": FORMAT_VERSION,
        "root": str(Path(root).resolve()),
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ignores": list(ignores),
        "files": {rel: rec.to_json() for rel, rec in sorted(records.items())},
    }
    if provenance is not None:
        payload["provenance"] = provenance
    doc = dict(payload, seal=sign(payload, key))
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return payload


def load_baseline(path: Path, key: bytes) -> tuple[dict, Snapshot]:
    """Load and verify a baseline. Raises :class:`SealBroken` on any tampering."""
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ArgusError(f"no baseline at {path} (run `argus init` first)") from None
    except (ValueError, UnicodeDecodeError):
        raise SealBroken(f"baseline at {path} is not valid JSON") from None

    if not isinstance(doc, dict) or "seal" not in doc:
        raise SealBroken("baseline carries no seal")
    seal = doc.pop("seal")
    if not isinstance(seal, str) or not hmac.compare_digest(sign(doc, key), seal):
        raise SealBroken("baseline seal does not match: it was edited, or sealed with a different key")
    if doc.get("argus") not in READABLE_FORMATS:
        raise ArgusError(f"unsupported baseline format {doc.get('argus')!r}")

    records: dict[str, FileRecord] = {rel: FileRecord.from_json(r) for rel, r in doc["files"].items()}
    return doc, records
