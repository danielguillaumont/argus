"""The journal: a hash-chained, HMAC-signed history of everything argus saw.

Each entry carries the MAC of the one before it. Editing or deleting an
entry, or inserting a fake one, breaks the chain at that point. That way an
intruder can't quietly erase the scan that caught them, even if they reseal
a fresh baseline afterwards.

Limitation: an attacker without the key can still cut entries off the *end*
of the file. Ship entries somewhere else (``--on-drift``) if that matters.
"""

from __future__ import annotations

import contextlib
import json
from datetime import datetime, timezone
from pathlib import Path

from .seal import sign

GENESIS = "0" * 64


def journal_path(baseline: Path) -> Path:
    return Path(baseline).with_name("journal.jsonl")


def _last_mac(path: Path) -> str:
    if not path.exists():
        return GENESIS
    last = GENESIS
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                with contextlib.suppress(ValueError):
                    last = json.loads(line).get("mac", last)
    return last


def append(path: Path, key: bytes, event: str, **fields) -> dict:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "event": event,
        **fields,
        "prev": _last_mac(path),
    }
    entry["mac"] = sign(entry, key)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n")
    return entry


def head(entries: list[dict]) -> str:
    """The chain head as ``<count>:<mac of the last entry>``: what a witness records."""
    return f"{len(entries)}:{entries[-1]['mac'] if entries else GENESIS}"


def check_witness(entries: list[dict], witness: str) -> str | None:
    """Compare the journal with a head recorded earlier. Returns the problem, or None.

    The chain alone can't show that entries were cut off the *end*. A witness kept somewhere
    else can: the journal must still contain that many entries, and the entry at that position
    must still carry the same MAC.
    """
    count, sep, mac = witness.strip().partition(":")
    if not sep or not count.isdigit() or len(mac) != 64:
        return f"witness {witness!r} is not <count>:<64 hex>"
    n = int(count)
    if n > len(entries):
        return f"journal truncated: the witness saw {n} entries, only {len(entries)} remain"
    seen = entries[n - 1]["mac"] if n else GENESIS
    if seen != mac:
        return f"journal rewritten: entry {n} no longer matches the witness"
    return None


def last_event(entries: list[dict], events: tuple[str, ...]) -> dict | None:
    return next((e for e in reversed(entries) if e.get("event") in events), None)


def verify(path: Path, key: bytes) -> tuple[list[dict], str | None]:
    """Return ``(entries, problem)``. ``problem`` is None when the chain is intact."""
    path = Path(path)
    if not path.exists():
        return [], None
    entries: list[dict] = []
    prev = GENESIS
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
                mac = entry.pop("mac")
            except (ValueError, KeyError, AttributeError):
                return entries, f"line {lineno}: unreadable entry"
            if entry.get("prev") != prev:
                return entries, f"line {lineno}: chain broken (an entry before it was removed or reordered)"
            if sign(entry, key) != mac:
                return entries, f"line {lineno}: entry was edited after it was written"
            entry["mac"] = mac
            entries.append(entry)
            prev = mac
    return entries, None
