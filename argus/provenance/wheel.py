"""Python packages: ``*.dist-info/RECORD`` files in site-packages and dist-packages.

Each RECORD lists every file pip installed with its SHA-256 (urlsafe base64, unpadded), so a
``pip install`` is explained file by file, and an edited module in an installed package is not.
"""

from __future__ import annotations

import csv
import io
import posixpath
from pathlib import Path

from .base import Entry

SITE_DIRS = ("site-packages", "dist-packages")


def site_dir(rel: str) -> str | None:
    """The root-relative site-packages directory a path lives in, if any."""
    parts = rel.split("/")
    for i in range(len(parts) - 1, -1, -1):
        if parts[i] in SITE_DIRS:
            return "/".join(parts[: i + 1])
    return None


def _dist_label(dist_info: str) -> str:
    stem = dist_info[: -len(".dist-info")]
    name, _, version = stem.partition("-")
    return f"{name} {version}".strip()


class Wheels:
    name = "python"

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self._sites: dict[str, dict[str, Entry]] = {}

    def _load(self, site: str) -> dict[str, Entry]:
        index: dict[str, Entry] = {}
        base = self.root / site
        try:
            dist_infos = sorted(p for p in base.iterdir() if p.name.endswith(".dist-info"))
        except OSError:
            dist_infos = []
        for di in dist_infos:
            try:
                text = (di / "RECORD").read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            label = _dist_label(di.name)
            for row in csv.reader(io.StringIO(text)):
                if not row or not row[0]:
                    continue
                rel = posixpath.normpath(posixpath.join(site, row[0].replace("\\", "/")))
                if rel.startswith("../") or rel == "..":
                    continue
                algo, _, digest = (row[1] if len(row) > 1 else "").partition("=")
                if algo == "sha256" and digest:
                    index[rel] = Entry("python", label, "sha256-b64", digest, package=di.name)
                elif rel == f"{site}/{di.name}/RECORD":
                    # RECORD can't contain its own hash; it is vouched for by being listed.
                    index[rel] = Entry("python", label, "none", "", package=di.name)
        return index

    def lookup(self, rel: str) -> Entry | None:
        site = site_dir(rel)
        if site is None:
            return None
        if site not in self._sites:
            self._sites[site] = self._load(site)
        return self._sites[site].get(rel)
