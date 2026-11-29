"""Triage: decide which changes deserve a human's attention first.

A raw diff treats a README typo and a dropped web shell the same way. Triage
gives every change a severity and the reasons behind it, using heuristics
that incident responders actually use:

* **timestomping**: the content changed but the mtime did not, or moved backwards
* **known-bad content**: web shells, reverse shells, download cradles, miners
* **disguised executables**: ``invoice.pdf.exe``, ``avatar.jpg.php``, new ELF/PE binaries
* **persistence and auth paths**: ``authorized_keys``, cron, systemd, sudoers, ``.htaccess``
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

# (label, severity, pattern) — matched against the first 512 KiB of added/modified files.
SIGNATURES: Sequence[tuple[str, str, re.Pattern[bytes]]] = [
    (
        "PHP eval of an encoded payload",
        "critical",
        re.compile(rb"eval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|rawurldecode)\s*\(", re.I),
    ),
    (
        "command execution from request input",
        "critical",
        re.compile(
            rb"(?:system|shell_exec|passthru|exec|popen|proc_open|assert)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)",
            re.I,
        ),
    ),
    (
        "JSP/ASPX command shell",
        "critical",
        re.compile(rb"Runtime\.getRuntime\(\)\.exec\(\s*request\.getParameter|Process\.Start\(\s*Request\b", re.I),
    ),
    ("bash /dev/tcp reverse shell", "critical", re.compile(rb"/dev/(?:tcp|udp)/[\w.\-]+/\d+")),
    ("netcat shell", "critical", re.compile(rb"\b(?:nc|ncat|netcat)\b[^\n]{0,60}\s-[ec]\s")),
    ("python pty shell", "critical", re.compile(rb"pty\.spawn\(\s*['\"]/bin/(?:ba|z)?sh")),
    (
        "PowerShell download cradle",
        "critical",
        re.compile(rb"(?:IEX|Invoke-Expression)[\s(]+New-Object\s+(?:System\.)?Net\.WebClient", re.I),
    ),
    (
        "encoded PowerShell command",
        "high",
        re.compile(rb"powershell(?:\.exe)?\b[^\n]{0,80}\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}", re.I),
    ),
    (
        "pipes a download straight into a shell",
        "high",
        re.compile(rb"(?:curl|wget)\s[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"),
    ),
    ("crypto-miner pool URL", "high", re.compile(rb"stratum\+(?:tcp|ssl)://", re.I)),
]

_BINARY_MAGIC = (
    (b"\x7fELF", "ELF"),
    (b"MZ", "Windows PE"),
    (b"\xcf\xfa\xed\xfe", "Mach-O"),
    (b"\xfe\xed\xfa\xcf", "Mach-O"),
)

_EXEC_EXT = {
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
}
_BAIT_EXT = {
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
}

_SENSITIVE_NAMES = {
    "authorized_keys",
    "authorized_keys2",
    "known_hosts",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".zshrc",
    ".zprofile",
    "sudoers",
    "passwd",
    "shadow",
    "group",
    "crontab",
    ".htaccess",
    ".user.ini",
    "web.config",
    "ld.so.preload",
    "rc.local",
    "hosts",
    "pam.conf",
    "sshd_config",
}
_SENSITIVE_GLOBS = (
    "*/.ssh/*",
    ".ssh/*",
    "*cron*/*",
    "*sudoers.d/*",
    "*systemd/*",
    "*.service",
    "*.timer",
    "*pam.d/*",
    "*init.d/*",
    "*LaunchAgents/*",
    "*LaunchDaemons/*",
    "*Start Menu/Programs/Startup/*",
)

_LOG_NAMES = {
    "wtmp",
    "btmp",
    "utmp",
    "lastlog",
    "auth.log",
    "secure",
    "syslog",
    "messages",
    ".bash_history",
    ".zsh_history",
    ".python_history",
    "ConsoleHost_history.txt",
}


@dataclass
class Finding:
    kind: str  # added | removed | modified | renamed | mode
    path: str
    severity: str = "info"
    reasons: list[str] = field(default_factory=list)
    old_path: str | None = None

    def bump(self, severity: str, reason: str) -> None:
        if RANK[severity] > RANK[self.severity]:
            self.severity = severity
        self.reasons.append(reason)

    @property
    def rank(self) -> int:
        return RANK[self.severity]

    def to_json(self) -> dict:
        out = {"kind": self.kind, "path": self.path, "severity": self.severity, "reasons": self.reasons}
        if self.old_path:
            out["old_path"] = self.old_path
        return out


def _exts(path: str) -> list[str]:
    name = PurePosixPath(path).name.lower().lstrip(".")
    return name.split(".")[1:]


def _check_name(f: Finding, path: str) -> None:
    exts = _exts(path)
    if len(exts) >= 2:
        if exts[-1] in _BAIT_EXT and any(e in _EXEC_EXT for e in exts[:-1]):
            f.bump("high", f"executable hiding behind .{exts[-1]} (double extension)")
        elif exts[-1] in _EXEC_EXT and exts[-2] in _BAIT_EXT:
            f.bump("high", f"looks like a .{exts[-2]} but executes as .{exts[-1]}")
    name = PurePosixPath(path).name
    if path == ".argusignore":
        f.bump("high", "argus ignore rules changed (would hide files at the next reseal)")
    if name in _SENSITIVE_NAMES or any(fnmatch.fnmatchcase(path, g) for g in _SENSITIVE_GLOBS):
        f.bump("high", "persistence or authentication path")
    if f.kind == "added" and name.startswith(".") and len(name) > 1:
        f.bump("medium", "new hidden file")


def _check_content(f: Finding, full: Path) -> None:
    try:
        with open(full, "rb") as fh:
            head = fh.read(_SCAN_BYTES)
    except OSError:
        return
    for magic, label in _BINARY_MAGIC:
        if head.startswith(magic):
            f.bump("high", f"{label} executable binary")
            break
    for label, severity, pattern in SIGNATURES:
        if pattern.search(head):
            f.bump(severity, f"content matches: {label}")


def _check_mode(f: Finding, old: int, new: int) -> None:
    gained = new & ~old
    if gained & (stat.S_ISUID | stat.S_ISGID):
        f.bump("critical", "gained setuid/setgid bit")
    if gained & stat.S_IWOTH:
        f.bump("high", "became world-writable")
    if gained & 0o111 and not old & 0o111:
        f.bump("medium", "became executable")


def _is_log(path: str) -> bool:
    p = PurePosixPath(path)
    return p.name in _LOG_NAMES or p.suffix == ".log" or "log" in p.parts or "logs" in p.parts


def triage(changes: Changes, old: Snapshot, new: Snapshot, root: Path) -> list[Finding]:
    """Turn a diff into findings, sorted most severe first."""
    root = Path(root)
    findings: list[Finding] = []

    for path in changes.modified:
        f = Finding("modified", path, "medium", ["content changed"])
        a, b = old[path], new[path]
        if b.mtime_ns == a.mtime_ns:
            f.bump("critical", "content changed but mtime was preserved (timestomping)")
        elif b.mtime_ns < a.mtime_ns:
            f.bump("high", "mtime moved backwards (timestomping)")
        _check_name(f, path)
        _check_content(f, root / path)
        findings.append(f)

    for path in changes.added:
        f = Finding("added", path, "low", ["new file"])
        _check_name(f, path)
        _check_content(f, root / path)
        if new[path].mode & (stat.S_ISUID | stat.S_ISGID):
            f.bump("critical", "new file is setuid/setgid")
        findings.append(f)

    for path in changes.removed:
        f = Finding("removed", path, "medium", ["file removed"])
        if _is_log(path):
            f.bump("high", "log or shell history removed (anti-forensics)")
        _check_name(f, path)
        findings.append(f)

    for old_path, path in changes.renamed:
        f = Finding("renamed", path, "low", ["moved, content unchanged"], old_path=old_path)
        old_ext, new_ext = (_exts(old_path) or [""])[-1], (_exts(path) or [""])[-1]
        if new_ext in _EXEC_EXT and old_ext not in _EXEC_EXT:
            f.bump("high", f"renamed to an executable extension (.{old_ext or '?'} -> .{new_ext})")
        if _is_log(old_path) and not _is_log(path):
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
