"""SARIF 2.1.0 output, so findings show up in GitHub code scanning (and any SARIF viewer)."""

from __future__ import annotations

from collections.abc import Sequence

from . import __version__
from .triage import Finding

_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
# GitHub sorts and labels security alerts by this score (critical >= 9.0, high >= 7.0, medium >= 4.0).
_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.0", "low": "3.0", "info": "1.0"}
_RULES = {
    "added": "a file appeared that is not in the sealed baseline",
    "modified": "a file's contents differ from the sealed baseline",
    "removed": "a file in the sealed baseline is gone",
    "renamed": "a file moved without its contents changing",
    "mode": "a file's permission bits changed",
    "tampered": "a package-owned file no longer matches its package manifest",
    "unowned": "a file no package installed, in a place where that matters",
    "found": "a file whose name or content looks like an attack",
    "edited": "a package config file was edited since install",
    "process": "a running process whose executable looks like an attack",
}


def render(findings: Sequence[Finding]) -> dict:
    rules: list[dict] = []
    index: dict[str, int] = {}
    results: list[dict] = []

    for f in findings:
        rule_id = f"argus/{f.kind}/{f.severity}"
        if rule_id not in index:
            index[rule_id] = len(rules)
            rules.append(
                {
                    "id": rule_id,
                    "name": f"{f.severity.title()}{f.kind.title()}File",
                    "shortDescription": {"text": f"{f.severity}: {_RULES[f.kind]}"},
                    "defaultConfiguration": {"level": _LEVEL[f.severity]},
                    "properties": {"security-severity": _SCORE[f.severity], "tags": ["security", "integrity"]},
                }
            )
        moved = f" (was {f.old_path})" if f.old_path else ""
        results.append(
            {
                "ruleId": rule_id,
                "ruleIndex": index[rule_id],
                "level": _LEVEL[f.severity],
                "message": {"text": f"{f.kind}{moved}: " + "; ".join(f.reasons)},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.path, "uriBaseId": "%SRCROOT%"}}}],
                "properties": {
                    "severity": f.severity,
                    "techniques": f.techniques,
                    "tags": [f"attack.{t.lower()}" for t in f.techniques],
                    **({"provenance": f.provenance} if f.provenance else {}),
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "argus",
                        "version": __version__,
                        "informationUri": "https://github.com/danielguillaumont/argus",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
