"""MITRE ATT&CK vocabulary: technique IDs on findings, and Navigator layers.

Findings only carry a technique when the file change is unambiguous evidence of it. A new
``authorized_keys`` entry *is* T1098.004. A modified ``config.php`` is not evidence of
anything in particular, so it gets no technique.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable

ATTACK_VERSION = "16"

# id -> (name, tactic shortnames)
TECHNIQUES: dict[str, tuple[str, tuple[str, ...]]] = {
    "T1505.003": ("Server Software Component: Web Shell", ("persistence",)),
    "T1505": ("Server Software Component", ("persistence",)),
    "T1070.006": ("Indicator Removal: Timestomp", ("defense-evasion",)),
    "T1070.002": ("Indicator Removal: Clear Linux or Mac System Logs", ("defense-evasion",)),
    "T1070.003": ("Indicator Removal: Clear Command History", ("defense-evasion",)),
    "T1098.004": ("Account Manipulation: SSH Authorized Keys", ("persistence", "privilege-escalation")),
    "T1136.001": ("Create Account: Local Account", ("persistence",)),
    "T1053.003": ("Scheduled Task/Job: Cron", ("execution", "persistence", "privilege-escalation")),
    "T1053.006": ("Scheduled Task/Job: Systemd Timers", ("execution", "persistence", "privilege-escalation")),
    "T1543.002": ("Create or Modify System Process: Systemd Service", ("persistence", "privilege-escalation")),
    "T1543.001": ("Create or Modify System Process: Launch Agent", ("persistence", "privilege-escalation")),
    "T1543.004": ("Create or Modify System Process: Launch Daemon", ("persistence", "privilege-escalation")),
    "T1037.004": ("Boot or Logon Initialization Scripts: RC Scripts", ("persistence", "privilege-escalation")),
    "T1546.004": (
        "Event Triggered Execution: Unix Shell Configuration Modification",
        ("persistence", "privilege-escalation"),
    ),
    "T1547.001": (
        "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
        ("persistence", "privilege-escalation"),
    ),
    "T1574.006": (
        "Hijack Execution Flow: Dynamic Linker Hijacking",
        ("persistence", "privilege-escalation", "defense-evasion"),
    ),
    "T1556.003": (
        "Modify Authentication Process: Pluggable Authentication Modules",
        ("credential-access", "defense-evasion", "persistence"),
    ),
    "T1548.001": ("Abuse Elevation Control Mechanism: Setuid and Setgid", ("privilege-escalation", "defense-evasion")),
    "T1548.003": (
        "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
        ("privilege-escalation", "defense-evasion"),
    ),
    "T1222.002": ("File and Directory Permissions Modification: Linux and Mac", ("defense-evasion",)),
    "T1036.007": ("Masquerading: Double File Extension", ("defense-evasion",)),
    "T1036.008": ("Masquerading: Masquerade File Type", ("defense-evasion",)),
    "T1564.001": ("Hide Artifacts: Hidden Files and Directories", ("defense-evasion",)),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", ("execution",)),
    "T1059.006": ("Command and Scripting Interpreter: Python", ("execution",)),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", ("execution",)),
    "T1027.010": ("Obfuscated Files or Information: Command Obfuscation", ("defense-evasion",)),
    "T1105": ("Ingress Tool Transfer", ("command-and-control",)),
    "T1496": ("Resource Hijacking", ("impact",)),
    "T1554": ("Compromise Host Software Binary", ("persistence",)),
    "T1546": ("Event Triggered Execution", ("persistence", "privilege-escalation")),
    "T1036.005": ("Masquerading: Match Legitimate Resource Name or Location", ("defense-evasion",)),
    "T1070": ("Indicator Removal", ("defense-evasion",)),
    "T1070.004": ("Indicator Removal: File Deletion", ("defense-evasion",)),
    "T1620": ("Reflective Code Loading", ("defense-evasion",)),
}


def name(technique: str) -> str:
    return TECHNIQUES[technique][0]


def url(technique: str) -> str:
    base, _, sub = technique.partition(".")
    return f"https://attack.mitre.org/techniques/{base}/" + (f"{sub}/" if sub else "")


def label(technique: str) -> str:
    return f"{technique} {name(technique)}"


def layer(
    counts: Counter | dict[str, int],
    title: str,
    description: str,
) -> dict:
    """An ATT&CK Navigator layer (format 4.5) scoring each technique by count."""
    top = max(counts.values(), default=1)
    techniques = []
    for tid in sorted(counts):
        for tactic in TECHNIQUES[tid][1]:
            techniques.append(
                {
                    "techniqueID": tid,
                    "tactic": tactic,
                    "score": counts[tid],
                    "comment": name(tid),
                    "enabled": True,
                    "showSubtechniques": "." in tid,
                }
            )
    return {
        "name": title,
        "versions": {"attack": ATTACK_VERSION, "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": description,
        "techniques": techniques,
        "gradient": {"colors": ["#e9f5f2", "#2a9d8f", "#0d5c63"], "minValue": 0, "maxValue": top},
        "legendItems": [],
        "showTacticRowBackground": True,
        "selectTechniquesAcrossTactics": True,
    }


def coverage_layer(rule_techniques: Iterable[str]) -> dict:
    return layer(
        Counter(rule_techniques),
        "argus detection coverage",
        "Techniques argus can evidence from file changes. Score = number of argus rules that map to it.",
    )
