"""Triage: decide which changes deserve a human's attention first.

A raw diff treats a README typo and a dropped web shell the same way. Triage gives every
change a severity, the reasons behind it, and (where the evidence is unambiguous) the
MITRE ATT&CK technique it points to:

* **timestomping**: the content changed but the mtime did not, or moved backwards
* **known-bad content**: web shells, reverse shells, download cradles, miners
* **disguised executables**: ``invoice.pdf.exe``, ``avatar.jpg.php``, new ELF/PE binaries
* **persistence and auth paths**: ``authorized_keys``, cron, systemd, sudoers, PAM, shell rc files
* **anti-forensics**: logs and shell history removed
* **privilege bits**: new setuid/setgid, world-writable, newly executable
"""

from __future__ import annotations

import fnmatch
import re
import stat
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .core import Changes, Snapshot

SEVERITIES: tuple[str, ...] = ("info", "low", "medium", "high", "critical")
RANK = {name: i for i, name in enumerate(SEVERITIES)}

_SCAN_BYTES = 512 * 1024


@dataclass(frozen=True)
class Signature:
    label: str
    severity: str
    pattern: re.Pattern[bytes]
    techniques: tuple[str, ...]


# Matched against the first 512 KiB of added and modified files only.
SIGNATURES: tuple[Signature, ...] = (
    Signature(
        "PHP eval of an encoded payload",
        "critical",
        re.compile(rb"eval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|rawurldecode)\s*\(", re.I),
        ("T1505.003",),
    ),
    Signature(
        "command execution from request input",
        "critical",
        re.compile(
            rb"(?:system|shell_exec|passthru|exec|popen|proc_open|assert)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)",
            re.I,
        ),
        ("T1505.003",),
    ),
    Signature(
        "JSP/ASPX command shell",
        "critical",
        re.compile(rb"Runtime\.getRuntime\(\)\.exec\(\s*request\.getParameter|Process\.Start\(\s*Request\b", re.I),
        ("T1505.003",),
    ),
    Signature("bash /dev/tcp reverse shell", "critical", re.compile(rb"/dev/(?:tcp|udp)/[\w.\-]+/\d+"), ("T1059.004",)),
    Signature("netcat shell", "critical", re.compile(rb"\b(?:nc|ncat|netcat)\b[^\n]{0,60}\s-[ec]\s"), ("T1059.004",)),
    Signature("python pty shell", "critical", re.compile(rb"pty\.spawn\(\s*['\"]/bin/(?:ba|z)?sh"), ("T1059.006",)),
    Signature(
        "PowerShell download cradle",
        "critical",
        re.compile(rb"(?:IEX|Invoke-Expression)[\s(]+New-Object\s+(?:System\.)?Net\.WebClient", re.I),
        ("T1059.001", "T1105"),
    ),
    Signature(
        "encoded PowerShell command",
        "high",
        re.compile(rb"powershell(?:\.exe)?\b[^\n]{0,80}\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}", re.I),
        ("T1059.001", "T1027.010"),
    ),
    Signature(
        "pipes a download straight into a shell",
        "high",
        re.compile(rb"(?:curl|wget)\s[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"),
        ("T1105", "T1059.004"),
    ),
    Signature("crypto-miner pool URL", "high", re.compile(rb"stratum\+(?:tcp|ssl)://", re.I), ("T1496",)),
)

_BINARY_MAGIC = (
    (b"\x7fELF", "ELF"),
    (b"MZ", "Windows PE"),
    (b"\xcf\xfa\xed\xfe", "Mach-O"),
    (b"\xfe\xed\xfa\xcf", "Mach-O"),
)

_EXEC_EXT = frozenset(
    [
        "php",
        "php3",
        "php4",
        "php5",
        "php7",
        "phtml",
        "phar",
        "jsp",
        "jspx",
        "asp",
        "aspx",
        "ashx",
        "cgi",
        "pl",
        "py",
        "sh",
        "bash",
        "ps1",
        "psm1",
        "bat",
        "cmd",
        "exe",
        "dll",
        "scr",
        "so",
        "vbs",
        "hta",
    ]
)
_BAIT_EXT = frozenset(
    [
        "jpg",
        "jpeg",
        "png",
        "gif",
        "bmp",
        "ico",
        "webp",
        "svg",
        "pdf",
        "txt",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "csv",
        "zip",
        "mp3",
        "mp4",
    ]
)


@dataclass(frozen=True)
class PathRule:
    """A sensitive location. ``names`` match the file name, ``globs`` the relative path."""

    reason: str
    severity: str
    techniques: tuple[str, ...] = ()
    names: frozenset[str] = frozenset()
    globs: tuple[str, ...] = ()

    def matches(self, path: str, name: str) -> bool:
        return name in self.names or any(fnmatch.fnmatchcase(path, g) for g in self.globs)


# First match wins, so specific rules come before broad ones.
PATH_RULES: tuple[PathRule, ...] = (
    PathRule("SSH authorized keys", "high", ("T1098.004",), frozenset({"authorized_keys", "authorized_keys2"})),
    PathRule("dynamic linker preload", "critical", ("T1574.006",), frozenset({"ld.so.preload"})),
    PathRule("sudo rules", "high", ("T1548.003",), frozenset({"sudoers"}), ("*sudoers.d/*",)),
    PathRule("PAM authentication module config", "high", ("T1556.003",), frozenset({"pam.conf"}), ("*pam.d/*",)),
    PathRule("systemd timer", "high", ("T1053.006",), globs=("*.timer",)),
    PathRule("systemd service", "high", ("T1543.002",), globs=("*.service", "*systemd/system/*", "*systemd/user/*")),
    PathRule("cron job", "high", ("T1053.003",), frozenset({"crontab"}), ("*cron*/*",)),
    PathRule("rc startup script", "high", ("T1037.004",), frozenset({"rc.local", "rc.common"})),
    PathRule(
        "shell startup file",
        "high",
        ("T1546.004",),
        frozenset(
            {".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".zshenv", "bash.bashrc"}
        ),
        ("*profile.d/*",),
    ),
    PathRule("macOS launch agent", "high", ("T1543.001",), globs=("*LaunchAgents/*",)),
    PathRule("macOS launch daemon", "high", ("T1543.004",), globs=("*LaunchDaemons/*",)),
    PathRule("Windows startup folder", "high", ("T1547.001",), globs=("*Start Menu/Programs/Startup/*",)),
    PathRule("local account database", "high", ("T1136.001",), frozenset({"passwd"})),
    PathRule("password or group database", "high", (), frozenset({"shadow", "gshadow", "group"})),
    PathRule(
        "web server execution config (can turn uploads into code)",
        "high",
        ("T1505",),
        frozenset({".htaccess", ".user.ini", "web.config"}),
    ),
    PathRule("init script", "high", (), globs=("*init.d/*",)),
    PathRule(
        "SSH or host trust config",
        "high",
        (),
        frozenset({"sshd_config", "known_hosts", "hosts"}),
        ("*/.ssh/*", ".ssh/*"),
    ),
)

_LOG_NAMES = frozenset({"wtmp", "btmp", "utmp", "lastlog", "auth.log", "secure", "syslog", "messages"})
_HISTORY_NAMES = frozenset(
    {".bash_history", ".zsh_history", ".python_history", ".sh_history", "ConsoleHost_history.txt"}
)


@dataclass
class Finding:
    kind: str  # added | removed | modified | renamed | mode
    path: str
    severity: str = "info"
    reasons: list[str] = field(default_factory=list)
    old_path: str | None = None
    techniques: list[str] = field(default_factory=list)
    provenance: dict | None = None
    # Content-signature hits survive a provenance explanation: a web shell in a commit is still a web shell.
    pinned: list[tuple[str, str, tuple[str, ...]]] = field(default_factory=list, repr=False, compare=False)

    def bump(self, severity: str, reason: str, techniques: Sequence[str] = ()) -> None:
        if RANK[severity] > RANK[self.severity]:
            self.severity = severity
        self.reasons.append(reason)
        for t in techniques:
            if t not in self.techniques:
                self.techniques.append(t)

    def explain(self, reason: str) -> None:
        """A trusted manifest vouches for this change: drop to the content-signature floor."""
        self.severity = max((sev for sev, _, _ in self.pinned), key=RANK.__getitem__, default="info")
        self.techniques = list(dict.fromkeys(t for _, _, ts in self.pinned for t in ts))
        self.reasons = [reason] + [why for _, why, _ in self.pinned]

    @property
    def rank(self) -> int:
        return RANK[self.severity]

    def to_json(self) -> dict:
        out = {
            "kind": self.kind,
            "path": self.path,
            "severity": self.severity,
            "reasons": self.reasons,
            "techniques": self.techniques,
        }
        if self.old_path:
            out["old_path"] = self.old_path
        if self.provenance:
            out["provenance"] = self.provenance
        return out


def rule_techniques() -> list[str]:
    """One entry per (rule, technique) pair: what argus *can* evidence. Feeds the coverage layer."""
    out = [t for s in SIGNATURES for t in s.techniques]
    out += [t for r in PATH_RULES for t in r.techniques]
    # Behavioural rules in this module that aren't in the tables above.
    out += ["T1070.006", "T1070.006", "T1070.002", "T1070.003", "T1548.001", "T1548.001", "T1222.002", "T1222.002"]
    out += ["T1036.007", "T1036.007", "T1036.008", "T1564.001", "T1105"]
    # Provenance rules (argus/provenance): a package or wheel file that no longer matches its manifest,
    # and a .pth file no package installed.
    out += ["T1554", "T1546"]
    return out


def _exts(path: str) -> list[str]:
    name = PurePosixPath(path).name.lower().lstrip(".")
    return name.split(".")[1:]


def _check_name(f: Finding, path: str) -> None:
    exts = _exts(path)
    if len(exts) >= 2:
        if exts[-1] in _BAIT_EXT and any(e in _EXEC_EXT for e in exts[:-1]):
            f.bump("high", f"executable hiding behind .{exts[-1]} (double extension)", ("T1036.007",))
        elif exts[-1] in _EXEC_EXT and exts[-2] in _BAIT_EXT:
            f.bump("high", f"looks like a .{exts[-2]} but executes as .{exts[-1]}", ("T1036.007",))
    name = PurePosixPath(path).name
    if path == ".argusignore":
        f.bump("high", "argus ignore rules changed (would hide files at the next reseal)")
    for rule in PATH_RULES:
        if rule.matches(path, name):
            f.bump(rule.severity, rule.reason, rule.techniques)
            break
    if f.kind == "added" and name.startswith(".") and len(name) > 1:
        f.bump("medium", "new hidden file", ("T1564.001",))


def _check_content(f: Finding, full: Path) -> None:
    try:
        with open(full, "rb") as fh:
            head = fh.read(_SCAN_BYTES)
    except OSError:
        return
    for magic, label in _BINARY_MAGIC:
        if head.startswith(magic):
            f.bump("high", f"{label} executable binary", ("T1105",) if f.kind == "added" else ())
            break
    for sig in SIGNATURES:
        if sig.pattern.search(head):
            f.bump(sig.severity, f"content matches: {sig.label}", sig.techniques)
            f.pinned.append((sig.severity, f"content matches: {sig.label}", sig.techniques))


def _check_mode(f: Finding, old: int, new: int) -> None:
    gained = new & ~old
    if gained & (stat.S_ISUID | stat.S_ISGID):
        f.bump("critical", "gained setuid/setgid bit", ("T1548.001",))
    if gained & stat.S_IWOTH:
        f.bump("high", "became world-writable", ("T1222.002",))
    if gained & 0o111 and not old & 0o111:
        f.bump("medium", "became executable", ("T1222.002",))


def is_log(path: str) -> bool:
    p = PurePosixPath(path)
    return p.name in _LOG_NAMES or p.suffix == ".log" or "log" in p.parts or "logs" in p.parts


def is_history(path: str) -> bool:
    return PurePosixPath(path).name in _HISTORY_NAMES


def triage(changes: Changes, old: Snapshot, new: Snapshot, root: Path) -> list[Finding]:
    """Turn a diff into findings, sorted most severe first."""
    root = Path(root)
    findings: list[Finding] = []

    for path in changes.modified:
        f = Finding("modified", path, "medium", ["content changed"])
        a, b = old[path], new[path]
        if b.mtime_ns == a.mtime_ns:
            f.bump("critical", "content changed but mtime was preserved (timestomping)", ("T1070.006",))
        elif b.mtime_ns < a.mtime_ns:
            f.bump("high", "mtime moved backwards (timestomping)", ("T1070.006",))
        _check_name(f, path)
        _check_content(f, root / path)
        findings.append(f)

    for path in changes.added:
        f = Finding("added", path, "low", ["new file"])
        _check_name(f, path)
        _check_content(f, root / path)
        if new[path].mode & (stat.S_ISUID | stat.S_ISGID):
            f.bump("critical", "new file is setuid/setgid", ("T1548.001",))
        findings.append(f)

    for path in changes.removed:
        f = Finding("removed", path, "medium", ["file removed"])
        if is_history(path):
            f.bump("high", "shell history removed (anti-forensics)", ("T1070.003",))
        elif is_log(path):
            f.bump("high", "log removed (anti-forensics)", ("T1070.002",))
        _check_name(f, path)
        findings.append(f)

    for old_path, path in changes.renamed:
        f = Finding("renamed", path, "low", ["moved, content unchanged"], old_path=old_path)
        old_ext, new_ext = (_exts(old_path) or [""])[-1], (_exts(path) or [""])[-1]
        if new_ext in _EXEC_EXT and old_ext not in _EXEC_EXT:
            f.bump("high", f"renamed to an executable extension (.{old_ext or '?'} -> .{new_ext})", ("T1036.008",))
        if is_log(old_path) and not is_log(path):
            f.bump("medium", "log moved out of a log location")
        _check_name(f, path)
        findings.append(f)

    for path, o, n in changes.mode_changed:
        f = Finding("mode", path, "low", [f"permissions {o:o} -> {n:o}"])
        _check_mode(f, o, n)
        _check_name(f, path)
        findings.append(f)

    findings.sort(key=lambda f: (-f.rank, f.path))
    return findings


def worst(findings: Sequence[Finding]) -> str | None:
    return max(findings, key=lambda f: f.rank).severity if findings else None


def at_least(findings: Sequence[Finding], severity: str) -> list[Finding]:
    return [f for f in findings if f.rank >= RANK[severity]]
