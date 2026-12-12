"""Shared types for provenance sources."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Entry:
    """What a manifest says one file should be."""

    source: str  # dpkg | rpm | apk | python | git
    owner: str  # "coreutils 9.4-3ubuntu6", "requests 2.32.3", "HEAD 1a2b3c4"
    algo: str  # md5 | sha1 | sha256 | sha256-b64 | gitblob | listed | none
    digest: str
    conffile: bool = False
    package: str = ""  # key for the package-database cross-check

    @property
    def vouches(self) -> bool:
        """Package and wheel files are owned by a vendor; a contradiction there means a tampered binary."""
        return self.source in ("dpkg", "rpm", "apk", "python")
