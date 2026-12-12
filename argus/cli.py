"""Command-line interface."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, attack, container, evidence, hunt, journal, peacock, realtime, sarif, siem, sshsig
from .core import DEFAULT_EYES, DEFAULT_IGNORES, Changes, diff, glance, load_ignore_file, snapshot
from .provenance import Provenance
from .seal import ArgusError, SealBroken, load_baseline, load_key, save_baseline
from .triage import SEVERITIES, Finding, at_least, rule_techniques, triage, worst

EXIT_CLEAN = 0
EXIT_DRIFT = 1
EXIT_HERMES = 2  # the baseline or journal was tampered with
EXIT_ERROR = 3

_SEV_STYLE = {"critical": "1;41;97", "high": "1;31", "medium": "33", "low": "36", "info": "2"}
_KIND_LABEL = {
    "modified": "~ modified",
    "added": "+ added   ",
    "removed": "- removed ",
    "renamed": "> renamed ",
    "mode": "% mode    ",
    # argus hunt: no baseline, so a verdict instead of a change
    "tampered": "! tampered",
    "unowned": "? unowned ",
    "found": "* found   ",
    "edited": "~ edited  ",
    "process": "@ process ",
}
_GENERIC = {"content changed", "new file", "file removed", "moved, content unchanged"}


class _Style:
    def __init__(self, stream) -> None:
        tty = hasattr(stream, "isatty") and stream.isatty()
        # NO_COLOR (no-color.org) wins; FORCE_COLOR turns color on for pipes, CI logs and screenshots.
        self.on = not os.environ.get("NO_COLOR") and (tty or bool(os.environ.get("FORCE_COLOR")))
        if self.on and tty and os.name == "nt":
            os.system("")  # noqa: S605,S607 -- empty command; turns on ANSI escape handling in the Windows console

    def __call__(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.on else text


def _out(msg: str = "") -> None:
    print(msg, flush=True)


def _err(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def _baseline_path(root: Path, explicit: str | None) -> Path:
    return Path(explicit) if explicit else root / ".argus" / "baseline.json"


def _root(arg: str) -> Path:
    root = Path(arg).resolve()
    if not root.is_dir():
        raise ArgusError(f"{arg} is not a directory")
    return root


def _plural(n: int, word: str) -> str:
    if n == 1:
        return f"1 {word}"
    return f"{n} {word[:-1] + 'ies' if word.endswith('y') else word + 's'}"


def _print_findings(findings: Sequence[Finding], s: _Style, prefix: str = "  ") -> None:
    for f in findings:
        sev = s(_SEV_STYLE[f.severity], f" {f.severity.upper():<8} ")
        path = f"{f.old_path} -> {f.path}" if f.old_path else f.path
        _out(f"{prefix}{sev} {s('1', _KIND_LABEL[f.kind])}  {path}")
        pad = " " * (len(prefix) + 23)
        for reason in f.reasons:
            if reason not in _GENERIC:
                _out(f"{pad}{s('2', reason)}")
        if f.techniques:
            _out(f"{pad}{s('35', 'ATT&CK ' + ', '.join(f.techniques))}")


def _print_errors(errors: Sequence[tuple[str, str]], s: _Style) -> None:
    for path, reason in errors:
        _err(f"  {s('2', 'unreadable')}  {path}  ({reason})")


def _journal(args: argparse.Namespace, bpath: Path, key: bytes, event: str, **fields) -> None:
    if getattr(args, "no_journal", False):
        return
    try:
        journal.append(journal.journal_path(bpath), key, event, **fields)
    except OSError as exc:
        _err(f"argus: could not write journal ({exc.strerror or exc})")


def _digest(findings: Sequence[Finding]) -> str:
    blob = json.dumps([f.to_json() for f in findings], sort_keys=True).encode()
    return hashlib.sha256(blob).hexdigest()


def _run_hook(cmd: str | None, payload: dict) -> None:
    """Pipe the findings as JSON into a user command: a webhook curl, a Slack script, a pager."""
    if not cmd:
        return
    try:
        # --on-drift is a command the operator wrote on their own command line, so a shell is the point.
        proc = subprocess.run(cmd, shell=True, input=json.dumps(payload), text=True, timeout=60)  # noqa: S602
        if proc.returncode:
            _err(f"argus: --on-drift hook exited {proc.returncode}")
    except (OSError, subprocess.SubprocessError) as exc:
        _err(f"argus: --on-drift hook failed: {exc}")


def _payload(root: Path, meta: dict, watched: int, findings: Sequence[Finding], errors) -> dict:
    return {
        "argus": __version__,
        "root": str(root),
        "baseline_created": meta["created"],
        "watched": watched,
        "worst": worst(findings),
        "findings": [f.to_json() for f in findings],
        "unreadable": [{"path": p, "reason": r} for p, r in errors],
    }


_MACHINE = ("ecs", "cef")


def _format(args: argparse.Namespace) -> str:
    """``--json`` is shorthand for ``--format json``."""
    return "json" if getattr(args, "json", False) else getattr(args, "format", None) or "text"


def _siem(fmt: str, root: Path, findings: Sequence[Finding], records: dict) -> str:
    if fmt == "ecs":
        return siem.ndjson(siem.ecs(root, findings, records))
    return siem.cef(root, findings, records)


def _allowed_signers(args: argparse.Namespace) -> str | None:
    return getattr(args, "allowed_signers", None) or os.environ.get("ARGUS_ALLOWED_SIGNERS") or None


def _check_signature(args: argparse.Namespace, bpath: Path) -> str | None:
    """Verify the SSH signature when an allowed-signers file is configured. Returns the signer."""
    allowed = _allowed_signers(args)
    if not allowed:
        return None
    return sshsig.verify(bpath, Path(allowed), getattr(args, "signer", None))


def _load_verified(args: argparse.Namespace, bpath: Path, key: bytes):
    meta, baseline = load_baseline(bpath, key)
    signer = _check_signature(args, bpath)
    return meta, baseline, signer


def _load(args: argparse.Namespace):
    root = _root(args.path)
    bpath = _baseline_path(root, args.baseline)
    key = load_key()
    try:
        meta, baseline, _ = _load_verified(args, bpath, key)
    except SealBroken as exc:
        _journal(args, bpath, key, "seal_broken", reason=str(exc))
        raise
    ignores = meta.get("ignores", list(DEFAULT_IGNORES)) + list(getattr(args, "ignore", None) or [])
    return root, bpath, key, meta, baseline, ignores


# --- commands -------------------------------------------------------------


def _provenance(args: argparse.Namespace, root: Path) -> Provenance | None:
    if getattr(args, "no_provenance", False):
        return None
    return Provenance.detect(root, getattr(args, "sysroot", None) or "/")


def _created_ns(meta: dict) -> int | None:
    try:
        when = datetime.strptime(meta["created"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (KeyError, ValueError):
        return None
    return int(when.timestamp()) * 10**9


def _triage(args, root: Path, changes: Changes, baseline, current, meta: dict) -> list[Finding]:
    findings = triage(changes, baseline, current, root, since_ns=_created_ns(meta))
    prov = _provenance(args, root)
    if prov is not None:
        findings = prov.apply(findings, current, meta.get("provenance"))
    return findings


def _explained(f: Finding) -> bool:
    return bool(f.provenance) and f.provenance.get("verdict") == "explained"


def _quiet(f: Finding) -> bool:
    """Explained and nothing else to say: the package manager or a commit accounts for it."""
    return _explained(f) and f.severity == "info"


def _shown(findings: Sequence[Finding], args: argparse.Namespace) -> list[Finding]:
    return list(findings) if getattr(args, "show_explained", False) else [f for f in findings if not _quiet(f)]


def _print_explained(findings: Sequence[Finding], args: argparse.Namespace, s: _Style, pad: str = "       ") -> None:
    quiet = [f for f in findings if _quiet(f)]
    if not quiet:
        return
    by = ", ".join(sorted({f.provenance["source"] for f in quiet}))
    tail = "" if getattr(args, "show_explained", False) else " (hidden; --show-explained lists them)"
    _out(f"{pad}{s('32', f'{len(quiet)} explained by {by}')}{s('2', tail)}")


def _sign_or_drop(args: argparse.Namespace, bpath: Path) -> Path | None:
    """SSH-sign a freshly written baseline, or remove a signature that no longer matches it."""
    if getattr(args, "sign_key", None):
        return sshsig.sign(bpath, Path(args.sign_key))
    stale = sshsig.sig_path(bpath)
    if stale.exists():
        stale.unlink()
        _err(f"argus: removed {stale.name}: it signed the old baseline (pass --sign-key to re-sign)")
    return None


def cmd_init(args: argparse.Namespace) -> int:
    s = _Style(sys.stdout)
    root = _root(args.path)
    bpath = _baseline_path(root, args.baseline)
    existed = bpath.exists()
    if existed and not args.force:
        raise ArgusError(f"baseline already exists at {bpath} (use --force to reseal, or `argus accept`)")
    ignores = list(DEFAULT_IGNORES) + load_ignore_file(root) + list(args.ignore or [])
    key = load_key(create=True)
    errors: list[tuple[str, str]] = []
    t0 = time.perf_counter()
    records = snapshot(root, ignores, eyes=args.eyes, errors=errors)
    prov = _provenance(args, root)
    save_baseline(bpath, root, records, ignores, key, prov.state(records) if prov else None)
    signed = _sign_or_drop(args, bpath)
    _journal(args, bpath, key, "reseal" if existed else "init", files=len(records))
    _print_errors(errors, s)
    _out(f"{s('1;36', 'argus')}  sealed {_plural(len(records), 'file')} in {time.perf_counter() - t0:.2f}s")
    _out(f"       baseline  {bpath}")
    sources = prov.summary(records) if prov else []
    if sources:
        _out(f"       provenance  {', '.join(sources)}")
    if signed:
        _out(f"       signature  {signed}")
    return EXIT_CLEAN


def cmd_scan(args: argparse.Namespace) -> int:
    s = _Style(sys.stdout)
    root, bpath, key, meta, baseline, ignores = _load(args)
    errors: list[tuple[str, str]] = []
    reuse = baseline if getattr(args, "fast", False) else None
    current = snapshot(root, ignores, eyes=args.eyes, errors=errors, reuse=reuse)
    findings = _triage(args, root, diff(baseline, current), baseline, current, meta)
    payload = _payload(root, meta, len(current), findings, errors)

    _journal(
        args,
        bpath,
        key,
        "scan",
        files=len(current),
        changes=len(findings),
        worst=worst(findings),
        digest=_digest(findings),
    )

    fmt = _format(args)
    if fmt == "json":
        _out(json.dumps(payload, indent=2))
    elif fmt in _MACHINE:
        sys.stdout.write(_siem(fmt, root, findings, {**baseline, **current}))
        sys.stdout.flush()
    else:
        _out(f"{s('1;36', 'argus')}  {_plural(len(current), 'file')} under watch, baseline sealed {meta['created']}")
        _print_errors(errors, s)
        if findings:
            _print_findings(_shown(findings, args), s)
            top = findings[0].severity
            _out(f"       {s('1', _plural(len(findings), 'change'))}, worst: {s(_SEV_STYLE[top], top)}")
            _print_explained(findings, args, s)
        else:
            _out(f"       {s('1;32', 'all eyes open. no drift.')}")

    if getattr(args, "report", None):
        Path(args.report).write_text(
            peacock.render(str(root), findings, len(current), meta["created"], errors), encoding="utf-8"
        )
        if fmt == "text":
            _out(f"       report    {args.report}")

    if getattr(args, "sarif", None):
        Path(args.sarif).write_text(json.dumps(sarif.render(findings), indent=2), encoding="utf-8")
        if fmt == "text":
            _out(f"       sarif     {args.sarif}")

    failing = at_least(findings, args.fail_on)
    if failing:
        _run_hook(args.on_drift, payload)
    return EXIT_DRIFT if failing else EXIT_CLEAN


def _since(text: str) -> int:
    """``--since``: a date (``2026-12-01``), a UTC time (``2026-12-01T09:30``), or a span back from now (``3d``)."""
    text = text.strip()
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            when = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        return int(when.timestamp()) * 10**9
    try:
        return time.time_ns() - int(_duration(text) * 10**9)
    except argparse.ArgumentTypeError:
        raise argparse.ArgumentTypeError(f"not a date or a duration: {text!r} (try 2026-12-01 or 3d)") from None


def cmd_hunt(args: argparse.Namespace) -> int:
    """No baseline: rank what on this box no package, commit or admin can vouch for."""
    s = _Style(sys.stdout)
    ignores = list(hunt.HUNT_IGNORES) + list(args.ignore or [])
    if args.container:
        if args.path != "/" or args.sysroot:
            raise ArgusError("--container hunts the container's own filesystem: drop the path and --sysroot")
        result = container.hunt_container(
            args.container,
            engine=args.engine,
            image_too=args.image_too,
            since_ns=args.since,
            ignores=ignores,
            eyes=args.eyes,
            processes=not args.no_processes,
        )
        root = Path(result.root)
    else:
        if args.engine or args.image_too:
            raise ArgusError("--engine and --image-too go with --container NAME")
        root = Path(os.path.abspath(args.path))  # not resolve(): /proc/<pid>/root must stay what it says
        if not root.is_dir():
            raise ArgusError(f"{args.path} is not a directory")
        if args.sysroot and not Path(args.sysroot).is_dir():
            raise ArgusError(f"{args.sysroot} is not a directory")
        live = False if args.no_processes else None
        result = hunt.hunt(root, args.sysroot, args.since, ignores, eyes=args.eyes, live=live)
    findings = result.findings
    fmt = _format(args)

    if fmt == "json":
        _out(json.dumps({"argus": __version__, "mode": "hunt", **result.to_json()}, indent=2))
    elif fmt in _MACHINE:
        sys.stdout.write(_siem(fmt, root, findings, {}))
        sys.stdout.flush()
    else:
        what = ", ".join(result.sources) or "no package database"
        if result.container:
            c = result.container
            _out(
                f"{s('1;36', 'argus hunt')}  container {s('1', c['name'])} "
                f"({c['image']}, {c['engine']} pid {c['pid']}, started {c['started']})"
            )
            _out(
                f"       since it started: {c['added']} added, {c['changed']} changed, {c['deleted']} deleted; "
                f"{_plural(result.files, 'file')} read, {result.verified} verified against the image's "
                f"{what} ({result.elapsed_s:.1f} s)"
            )
        else:
            _out(
                f"{s('1;36', 'argus hunt')}  {result.root}  {_plural(result.files, 'file')}, "
                f"{result.verified} verified against {what} ({result.elapsed_s:.1f} s)"
            )
        if result.processes != "not checked":
            _out(f"       processes: {result.processes}")
        _print_errors(result.errors[:10], s)
        if len(result.errors) > 10:
            _err(f"  {s('2', f'... and {len(result.errors) - 10} more unreadable')}")
        shown = findings if args.all else [f for f in findings if f.severity != "low"]
        _print_findings(shown, s)
        quiet = len(findings) - len(shown)
        if findings:
            top = findings[0].severity
            _out(f"       {s('1', _plural(len(findings), 'finding'))}, worst: {s(_SEV_STYLE[top], top)}")
        else:
            _out(f"       {s('1;32', 'nothing here looks like an intruder.')}")
        if quiet:
            _out(f"       {s('2', f'{quiet} low (edited configs and the like) hidden; --all lists them')}")
        if result.local_executables:
            n = result.local_executables
            local = f"{n} executable{'s' if n != 1 else ''} under /usr/local and /opt not package-managed (normal)"
            _out(f"       {s('2', local)}")
        timeline = [(t, f) for t, f in result.timeline() if f.severity != "low"]
        if timeline:
            _out(f"       {s('1', 'newest first:')}")
            for t, f in timeline:
                when = datetime.fromtimestamp(t / 1e9, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                _out(f"         {s('2', when)}  {f.path}")

    if args.report:
        Path(args.report).write_text(
            peacock.render(result.root, findings, result.files, "hunt, no baseline", result.errors, hunt=True),
            encoding="utf-8",
        )
        if fmt == "text":
            _out(f"       report    {args.report}")
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(sarif.render(findings), indent=2), encoding="utf-8")
        if fmt == "text":
            _out(f"       sarif     {args.sarif}")

    top = worst(findings)
    if top in ("high", "critical"):
        return EXIT_HERMES
    return EXIT_DRIFT if top == "medium" else EXIT_CLEAN


def cmd_peacock(args: argparse.Namespace) -> int:
    args.report = args.output
    args.json = False
    return cmd_scan(args)


def _candidates(raw: str, root: Path) -> list[str]:
    """Ways to read a user-supplied path: relative to the watched root first, then from the cwd."""
    rel = raw.replace("\\", "/")
    while rel.startswith("./"):
        rel = rel[2:]
    out = [rel]
    p = Path(raw)
    with contextlib.suppress(ValueError, OSError):
        out.append((p if p.is_absolute() else Path.cwd() / p).resolve().relative_to(root).as_posix())
    return out


def cmd_accept(args: argparse.Namespace) -> int:
    """Approve specific changes into the baseline without resealing everything."""
    s = _Style(sys.stdout)
    root, bpath, key, meta, baseline, ignores = _load(args)
    if not args.files:
        raise ArgusError("name the files to accept (paths relative to the watched directory)")
    if sshsig.sig_path(bpath).exists() and not args.sign_key:
        raise ArgusError("this baseline is SSH-signed: pass --sign-key to re-sign it after accepting")
    current = snapshot(root, ignores, eyes=args.eyes)
    accepted = []
    for raw in args.files:
        options = _candidates(raw, root)
        rel = next((c for c in options if c in current or c in baseline), options[0])
        if rel in current:
            baseline[rel] = current[rel]
            accepted.append(("updated", rel))
        elif rel in baseline:
            del baseline[rel]
            accepted.append(("dropped", rel))
        else:
            raise ArgusError(f"{raw}: not in the baseline or the tree")
    save_baseline(bpath, root, baseline, meta.get("ignores", ignores), key, meta.get("provenance"))
    _sign_or_drop(args, bpath)
    _journal(args, bpath, key, "accept", files=[r for _, r in accepted])
    for verb, rel in accepted:
        _out(f"  {s('32', verb)}  {rel}")
    _out(f"{s('1;36', 'argus')}  resealed baseline with {_plural(len(accepted), 'accepted change')}")
    return EXIT_CLEAN


def _verify_evidence(args: argparse.Namespace) -> int:
    s = _Style(sys.stdout)
    try:
        key = load_key()
    except ArgusError:
        key = None
    allowed = _allowed_signers(args)
    lines = evidence.verify(Path(args.evidence), key, Path(allowed) if allowed else None, args.signer)
    for ok, msg in lines:
        _out(f"  {s('32', 'ok') if ok else s('33', '--')}  {msg}")
    if not any(ok for ok, msg in lines[1:]):
        _out(f"       {s('33', 'only the plain hash list was checked; that alone proves little')}")
    return EXIT_CLEAN


def cmd_verify(args: argparse.Namespace) -> int:
    """Check the seal and the journal chain without scanning the tree."""
    if args.evidence:
        return _verify_evidence(args)
    s = _Style(sys.stdout)
    root = _root(args.path)
    bpath = _baseline_path(root, args.baseline)
    key = load_key()
    meta, baseline, signer = _load_verified(args, bpath, key)
    _out(f"  {s('32', 'ok')}  baseline seal intact ({_plural(len(baseline), 'file')}, sealed {meta['created']})")
    if signer:
        _out(f"  {s('32', 'ok')}  SSH signature verifies: signed by {signer}")
    elif sshsig.sig_path(bpath).exists():
        _out(f"  {s('33', '--')}  baseline is SSH-signed; pass --allowed-signers to check it")
    entries, problem = journal.verify(journal.journal_path(bpath), key)
    if problem:
        raise SealBroken(f"journal {problem}")
    _out(f"  {s('32', 'ok')}  journal chain intact ({_plural(len(entries), 'entry')})")
    if args.witness:
        problem = journal.check_witness(entries, args.witness)
        if problem:
            raise SealBroken(problem)
        _out(f"  {s('32', 'ok')}  journal still holds the witnessed head {args.witness.split(':')[0]}")
    return EXIT_CLEAN


def cmd_evidence(args: argparse.Namespace) -> int:
    """Verify, scan, and bundle everything an auditor needs into one zip."""
    s = _Style(sys.stdout)
    root, bpath, key, meta, baseline, ignores = _load(args)
    signer = _check_signature(args, bpath)
    _, problem = journal.verify(journal.journal_path(bpath), key)
    if problem:
        raise SealBroken(f"journal {problem}")
    errors: list[tuple[str, str]] = []
    current = snapshot(root, ignores, eyes=args.eyes, errors=errors)
    findings = _triage(args, root, diff(baseline, current), baseline, current, meta)
    payload = _payload(root, meta, len(current), findings, errors)
    out = Path(args.output)
    _journal(args, bpath, key, "scan", files=len(current), changes=len(findings), worst=worst(findings),
             digest=_digest(findings), evidence=out.name)  # fmt: skip
    records = {**baseline, **current}
    techniques = Counter(t for f in findings for t in f.techniques)
    artifacts = {
        "findings.json": json.dumps(payload, indent=2) + "\n",
        "findings.sarif": json.dumps(sarif.render(findings), indent=2) + "\n",
        "findings.ecs.ndjson": siem.ndjson(siem.ecs(root, findings, records)),
        "report.html": peacock.render(str(root), findings, len(current), meta["created"], errors),
        "attack-layer.json": json.dumps(
            attack.layer(techniques, f"argus scan of {root}", f"Techniques evidenced on {root}"), indent=2
        )
        + "\n",
    }
    allowed = _allowed_signers(args)
    pack = evidence.build(
        out,
        root=root,
        bpath=bpath,
        key=key,
        meta=meta,
        baseline_files=len(baseline),
        payload=payload,
        artifacts=artifacts,
        signer=signer,
        allowed_signers=Path(allowed) if allowed else None,
        sign_key=Path(args.sign_key) if args.sign_key else None,
        host=socket.gethostname(),
    )
    _out(f"{s('1;36', 'argus')}  evidence pack {out}")
    _out(f"       {_plural(len(current), 'file')} under watch, {_plural(len(findings), 'change')}, "
         f"worst: {worst(findings) or 'none'}")  # fmt: skip
    c = pack["cadence"]
    _out(f"       journal {pack['journal']['entries']} entries, {c['checks']} checks recorded, "
         f"{c['checks_last_30d']} in the last 30 days")  # fmt: skip
    _out(f"       witness {pack['journal']['head']}")
    _out(f"       check it: argus verify --evidence {out.name}")
    return EXIT_CLEAN


def cmd_demo(args: argparse.Namespace) -> int:
    from . import demo

    tty = sys.stdout.isatty()
    report = None if args.no_report else Path(args.report).resolve()
    return demo.run(
        report,
        pace=0.0 if args.fast or not tty else 0.6,
        color=_Style(sys.stdout).on,
        open_report=args.open,
    )


_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def _duration(text: str) -> float:
    """``90``, ``90s``, ``15m``, ``1h``, ``2d`` -> seconds."""
    text = text.strip().lower()
    unit = _UNITS.get(text[-1:]) if text else None
    try:
        value = float(text[:-1] if unit else text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a duration: {text!r} (try 90s, 15m, 1h, 2d)") from None
    if value <= 0:
        raise argparse.ArgumentTypeError("duration must be positive")
    return value * (unit or 1)


def _ago(seconds: float) -> str:
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size:
            return f"{seconds / size:.1f}{unit}"
    return f"{seconds:.0f}s"


_ALIVE_EVENTS = ("scan", "watch", "alive", "init", "reseal")
_ALIVE_EVERY = 600  # seconds between "alive" journal entries from a quiet `watch`


def cmd_heartbeat(args: argparse.Namespace) -> int:
    """Dead-man's switch: fail when no scan has been journaled within ``--max-age``."""
    s = _Style(sys.stdout)
    root = _root(args.path)
    bpath = _baseline_path(root, args.baseline)
    entries, problem = journal.verify(journal.journal_path(bpath), load_key())
    if problem:
        raise SealBroken(f"journal {problem}")
    last = journal.last_event(entries, _ALIVE_EVENTS)
    now = datetime.now(timezone.utc)
    age = None
    if last:
        then = datetime.strptime(last["ts"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        age = (now - then).total_seconds()
    fresh = age is not None and age <= args.max_age
    payload = {
        "argus": __version__,
        "root": str(root),
        "heartbeat": {
            "ok": fresh,
            "last": last["ts"] if last else None,
            "last_event": last["event"] if last else None,
            "age_seconds": age,
            "max_age_seconds": args.max_age,
        },
    }
    if args.json:
        _out(json.dumps(payload, indent=2))
    elif fresh:
        _out(f"  {s('32', 'ok')}  last {last['event']} {_ago(age)} ago (limit {_ago(args.max_age)})")
    else:
        seen = f"last {last['event']} {_ago(age)} ago" if last else "no scan has ever been journaled"
        _out(f"  {s('1;31', 'STALE')}  {seen}, limit {_ago(args.max_age)}: is the watcher still running?")
    if not fresh:
        _run_hook(args.on_drift, payload)
        return EXIT_DRIFT
    return EXIT_CLEAN


def cmd_witness(args: argparse.Namespace) -> int:
    """Print (or POST) the journal's chain head, for an outside store to keep."""
    root = _root(args.path)
    bpath = _baseline_path(root, args.baseline)
    entries, problem = journal.verify(journal.journal_path(bpath), load_key())
    if problem:
        raise SealBroken(f"journal {problem}")
    head = journal.head(entries)
    _out(head)
    if args.post:
        _post_witness(args.post, {"argus": __version__, "root": str(root), "head": head, "entries": len(entries)})
    return EXIT_CLEAN


def _post_witness(url: str, payload: dict) -> None:
    from urllib.parse import urlparse
    from urllib.request import Request, urlopen

    if urlparse(url).scheme not in ("http", "https"):
        raise ArgusError(f"--post needs an http(s) URL, got {url!r}")
    req = Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})  # noqa: S310
    try:
        with urlopen(req, timeout=30) as resp:  # noqa: S310 - scheme checked above
            if resp.status >= 300:
                raise ArgusError(f"witness POST to {url} returned HTTP {resp.status}")
    except OSError as exc:
        raise ArgusError(f"witness POST to {url} failed: {exc}") from None


def cmd_sign(args: argparse.Namespace) -> int:
    """SSH-sign an existing baseline. The private key never has to touch the watched host."""
    s = _Style(sys.stdout)
    root = _root(args.path)
    bpath = _baseline_path(root, args.baseline)
    if not bpath.is_file():
        raise ArgusError(f"no baseline at {bpath}")
    try:
        meta, _ = load_baseline(bpath, load_key())
        checked = f"HMAC seal intact, sealed {meta['created']}"
    except ArgusError as exc:
        if isinstance(exc, SealBroken):
            raise
        checked = "HMAC seal not checked here (no sealing key on this machine)"
    out = sshsig.sign(bpath, Path(args.sign_key))
    _out(f"{s('1;36', 'argus')}  signed {bpath}")
    _out(f"       signature  {out}")
    _out(f"       {s('2', checked)}")
    return EXIT_CLEAN


def cmd_attack_layer(args: argparse.Namespace) -> int:
    """Write an ATT&CK Navigator layer: what argus can detect, or what a scan found."""
    if args.findings:
        try:
            doc = json.loads(Path(args.findings).read_text(encoding="utf-8"))
            findings = doc["findings"]
        except (OSError, ValueError, KeyError, TypeError):
            raise ArgusError(f"{args.findings}: expected the JSON written by `argus scan --json`") from None
        counts: dict[str, int] = {}
        for f in findings:
            for t in f.get("techniques", []):
                if t in attack.TECHNIQUES:
                    counts[t] = counts.get(t, 0) + 1
        layer = attack.layer(counts, "argus scan findings", f"Techniques evidenced by {doc.get('root', 'a scan')}")
    else:
        layer = attack.coverage_layer(rule_techniques())
    text = json.dumps(layer, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
        _err(f"argus: wrote {len({t['techniqueID'] for t in layer['techniques']})} techniques to {args.output}")
    else:
        _out(text)
    return EXIT_CLEAN


def cmd_log(args: argparse.Namespace) -> int:
    s = _Style(sys.stdout)
    root = _root(args.path)
    bpath = _baseline_path(root, args.baseline)
    entries, problem = journal.verify(journal.journal_path(bpath), load_key())
    for e in entries[-args.limit :] if args.limit else entries:
        detail = ""
        if e["event"] in ("scan", "watch"):
            w = e.get("worst")
            detail = f"{_plural(e.get('changes', 0), 'change')}" + (f", worst {s(_SEV_STYLE[w], w)}" if w else "")
        elif e["event"] in ("init", "reseal"):
            detail = _plural(e.get("files", 0), "file")
        elif e["event"] == "accept":
            detail = ", ".join(e.get("files", []))
        elif e["event"] == "seal_broken":
            detail = s("1;31", "baseline tampering detected")
        _out(f"  {s('2', e['ts'])}  {e['event']:<11} {detail}")
    if not entries:
        _out("  (journal is empty)")
    if problem:
        raise SealBroken(f"journal {problem}")
    _out(f"  {s('32', 'chain intact')}")
    return EXIT_CLEAN


def cmd_watch(args: argparse.Namespace) -> int:
    """Poll forever. Cheap stat checks every tick, a full re-hash every ``--deep-every`` ticks.

    Argus never slept with all his eyes shut. Some stay open on every tick, and
    all of them open on the deep ones.
    """
    fmt = _format(args)
    # In a SIEM format, stdout carries only events; the chatter goes to stderr.
    say = _err if fmt in _MACHINE else _out
    s = _Style(sys.stderr if fmt in _MACHINE else sys.stdout)
    root, bpath, key, meta, baseline, ignores = _load(args)

    rt, how = realtime.start(root, ignores, args.realtime)
    prov = _provenance(args, root)
    if prov is not None:
        prov.warm()
    say(
        f"{s('1;36', 'argus')}  watching {root}  ({how}, at least every {args.interval}s, "
        f"deep scan every {args.deep_every} ticks)"
    )
    reported: set = set()
    last_glance = None
    current = None
    last_alive = float("-inf")
    tick = 0
    try:
        while True:
            look = glance(root, ignores)
            if tick % args.deep_every == 0 or look != last_glance:
                try:
                    _load_verified(args, bpath, key)  # re-check the seal: has anyone put us to sleep?
                except SealBroken as exc:
                    _journal(args, bpath, key, "seal_broken", reason=str(exc))
                    raise
                deep = tick % args.deep_every == 0
                # Between deep scans, files whose size, mtime, ctime and inode haven't moved keep their hash.
                current = snapshot(root, ignores, eyes=args.eyes, reuse=None if deep else current)
                changes = diff(baseline, current)
                keys = changes.keys()
                fresh, healed = keys - reported, reported - keys
                stamp = s("2", datetime.now().strftime("%H:%M:%S"))
                if fresh:
                    only = Changes(
                        added=[p for p in changes.added if ("added", p) in fresh],
                        removed=[p for p in changes.removed if ("removed", p) in fresh],
                        modified=[p for p in changes.modified if ("modified", p) in fresh],
                        mode_changed=[m for m in changes.mode_changed if ("mode", *m) in fresh],
                        renamed=[r for r in changes.renamed if ("renamed", *r) in fresh],
                    )
                    findings = _triage(args, root, only, baseline, current, meta)
                    if fmt in _MACHINE:
                        sys.stdout.write(_siem(fmt, root, findings, {**baseline, **current}))
                        sys.stdout.flush()
                    else:
                        _print_findings(_shown(findings, args), s, prefix=f"{stamp}  ")
                        _print_explained(findings, args, s, pad=f"{stamp}  ")
                    _journal(
                        args,
                        bpath,
                        key,
                        "watch",
                        files=len(current),
                        changes=len(findings),
                        worst=worst(findings),
                        digest=_digest(findings),
                    )
                    if at_least(findings, args.fail_on):
                        _run_hook(args.on_drift, _payload(root, meta, len(current), findings, []))
                if healed:
                    say(f"{stamp}  {s('32', _plural(len(healed), 'earlier change') + ' reverted to baseline')}")
                reported = keys
                if fresh:
                    last_alive = time.monotonic()
                elif deep and time.monotonic() - last_alive >= _ALIVE_EVERY:
                    # A quiet watcher still says it's alive, so `argus heartbeat` can tell quiet from dead.
                    _journal(args, bpath, key, "alive", files=len(current), changes=len(keys))
                    last_alive = time.monotonic()
            last_glance = look
            tick += 1
            if args.ticks and tick >= args.ticks:
                return EXIT_DRIFT if reported else EXIT_CLEAN
            if rt is not None:
                rt.wait(args.interval)
            else:
                time.sleep(args.interval)
    except KeyboardInterrupt:
        say(f"\n{s('1;36', 'argus')}  eyes closed.")
        return EXIT_DRIFT if reported else EXIT_CLEAN
    finally:
        if rt is not None:
            rt.close()


# --- wiring ---------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argus",
        description="A hundred-eyed file integrity monitor with tamper-sealed baselines and threat triage.",
        epilog="exit codes: 0 clean, 1 drift detected, 2 baseline or journal tampered with, 3 error",
    )
    p.add_argument("--version", action="version", version=f"argus {__version__}")
    sub = p.add_subparsers(dest="command", required=True, metavar="command")

    def common(sp: argparse.ArgumentParser, ignore: bool = True) -> None:
        sp.add_argument("path", nargs="?", default=".", help="directory to watch (default: .)")
        sp.add_argument("-b", "--baseline", help="baseline file (default: <path>/.argus/baseline.json)")
        sp.add_argument(
            "--allowed-signers",
            metavar="FILE",
            help="refuse a baseline whose SSH signature doesn't verify against this file "
            "(default: $ARGUS_ALLOWED_SIGNERS)",
        )
        sp.add_argument("--signer", metavar="ID", help="require this principal from the allowed-signers file")
        if ignore:
            sp.add_argument("-i", "--ignore", action="append", metavar="GLOB", help="extra ignore pattern (repeatable)")
            sp.add_argument(
                "-e", "--eyes", type=int, default=DEFAULT_EYES, help=f"parallel hashers (default: {DEFAULT_EYES})"
            )
            sp.add_argument("--no-journal", action="store_true", help="don't record this run in the journal")
            sp.add_argument(
                "--no-provenance", action="store_true", help="don't ask dpkg, rpm, apk, pip or git why files changed"
            )
            sp.add_argument("--sysroot", metavar="DIR", help="system root whose package database to read (default: /)")

    def alerting(sp: argparse.ArgumentParser) -> None:
        sp.add_argument(
            "--fail-on",
            choices=SEVERITIES,
            default="info",
            metavar="SEVERITY",
            help="exit 1 / fire hooks only at or above this severity: " + ", ".join(SEVERITIES),
        )
        sp.add_argument("--on-drift", metavar="CMD", help="shell command to run on drift; findings JSON on stdin")
        sp.add_argument("--show-explained", action="store_true", help="also list changes a package or commit explains")

    sp = sub.add_parser("demo", help="watch argus catch a staged break-in, in a throwaway directory (~10 s)")
    sp.add_argument("--report", default="argus-demo-report.html", help="HTML report path")
    sp.add_argument("--no-report", action="store_true", help="don't write the HTML report")
    sp.add_argument("--open", action="store_true", help="open the report in a browser afterwards")
    sp.add_argument("--fast", action="store_true", help="no pauses between steps")
    sp.set_defaults(func=cmd_demo)

    sp = sub.add_parser(
        "hunt",
        help="no baseline needed: rank what on a live box or a mounted image looks like an intruder",
        description="Exit codes: 0 nothing at medium or above, 1 medium, 2 high or critical, 3 error.",
    )
    sp.add_argument("path", nargs="?", default="/", help="what to hunt (default: /)")
    sp.add_argument(
        "--sysroot", metavar="DIR", help="root of the system whose package database applies (default: auto)"
    )
    sp.add_argument(
        "--container",
        metavar="NAME",
        help="hunt what changed in this running container since it started (Linux host, as root)",
    )
    sp.add_argument("--engine", choices=container.ENGINES, help="with --container: docker or podman (default: auto)")
    sp.add_argument("--image-too", action="store_true", help="with --container: also hunt the files the image shipped")
    sp.add_argument(
        "--since",
        type=_since,
        metavar="WHEN",
        help="start of the incident window (2026-12-01, 2026-12-01T09:30 UTC, or 3d): raises what changed after it",
    )
    sp.add_argument("--json", action="store_true", help="machine-readable output (same as --format json)")
    sp.add_argument("--format", choices=("text", "json", "ecs", "cef"), default="text")
    sp.add_argument("--report", metavar="FILE", help="also write the HTML report here")
    sp.add_argument("--sarif", metavar="FILE", help="also write SARIF here")
    sp.add_argument("--all", action="store_true", help="also list low findings (edited configs and the like)")
    sp.add_argument("--no-processes", action="store_true", help="skip the running-process checks")
    sp.add_argument("-i", "--ignore", action="append", metavar="GLOB", help="extra ignore pattern (repeatable)")
    sp.add_argument("-e", "--eyes", type=int, default=DEFAULT_EYES, help=f"parallel readers (default: {DEFAULT_EYES})")
    sp.set_defaults(func=cmd_hunt)

    sp = sub.add_parser("init", help="hash everything and seal a baseline")
    common(sp)
    sp.add_argument("-f", "--force", action="store_true", help="overwrite (reseal) an existing baseline")
    sp.add_argument("--sign-key", metavar="KEY", help="also SSH-sign the baseline with this private key")
    sp.set_defaults(func=cmd_init)

    sp = sub.add_parser("scan", help="compare the tree against the sealed baseline and triage the drift")
    common(sp)
    alerting(sp)
    sp.add_argument("--json", action="store_true", help="machine-readable output (same as --format json)")
    sp.add_argument(
        "--format",
        choices=("text", "json", "ecs", "cef"),
        default="text",
        help="ecs: Elastic Common Schema NDJSON, cef: ArcSight CEF, one event per finding",
    )
    sp.add_argument("--report", metavar="FILE.html", help="also write an HTML report")
    sp.add_argument("--sarif", metavar="FILE.sarif", help="also write SARIF 2.1.0 (GitHub code scanning)")
    sp.add_argument(
        "--fast",
        action="store_true",
        help="don't re-hash files whose size, mtime, ctime and inode are unchanged (POSIX only)",
    )
    sp.set_defaults(func=cmd_scan)

    sp = sub.add_parser("watch", help="keep watching and report drift as it happens")
    common(sp)
    alerting(sp)
    sp.add_argument("-n", "--interval", type=float, default=2.0, help="seconds between looks (default: 2)")
    sp.add_argument("--deep-every", type=int, default=30, help="full re-hash every N ticks (default: 30)")
    sp.add_argument("--ticks", type=int, default=0, help="stop after N ticks (default: 0, run until Ctrl-C)")
    sp.add_argument(
        "--realtime",
        choices=("auto", "on", "off"),
        default="auto",
        help="wake on inotify events instead of only polling (Linux; default: auto)",
    )
    sp.add_argument(
        "--format",
        choices=("text", "ecs", "cef"),
        default="text",
        help="stream findings to stdout as ECS NDJSON or CEF for a SIEM shipper",
    )
    sp.set_defaults(func=cmd_watch)

    sp = sub.add_parser("evidence", help="verify, scan, and write an evidence pack (zip) for an auditor")
    common(sp)
    sp.add_argument("-o", "--output", default="argus-evidence.zip", help="zip to write (default: argus-evidence.zip)")
    sp.add_argument("--sign-key", metavar="KEY", help="also SSH-sign the pack's manifest with this private key")
    sp.set_defaults(func=cmd_evidence)

    sp = sub.add_parser("peacock", help="scan and write a self-contained HTML report")
    common(sp)
    alerting(sp)
    sp.add_argument("-o", "--output", default="argus-report.html", help="report path (default: argus-report.html)")
    sp.set_defaults(func=cmd_peacock)

    sp = sub.add_parser("accept", help="approve specific changes into the baseline")
    common(sp)
    sp.add_argument("files", nargs="*", help="paths (relative to the watched directory) to accept")
    sp.add_argument("--sign-key", metavar="KEY", help="re-sign the updated baseline with this SSH key")
    sp.set_defaults(func=cmd_accept)

    sp = sub.add_parser("verify", help="check the baseline seal, its SSH signature, and the journal chain")
    common(sp, ignore=False)
    sp.add_argument("--witness", metavar="HEAD", help="journal head recorded earlier by `argus witness`")
    sp.add_argument("--evidence", metavar="PACK.zip", help="check an evidence pack instead of a live baseline")
    sp.set_defaults(func=cmd_verify)

    sp = sub.add_parser("sign", help="SSH-sign an existing baseline (e.g. on a laptop, then copy the .sig back)")
    common(sp, ignore=False)
    sp.add_argument("--sign-key", metavar="KEY", required=True, help="SSH private key to sign with")
    sp.set_defaults(func=cmd_sign)

    sp = sub.add_parser("heartbeat", help="dead-man's switch: fail if no scan was journaled recently")
    common(sp, ignore=False)
    sp.add_argument("--max-age", type=_duration, default=3600, metavar="AGE", help="e.g. 15m, 1h, 2d (default: 1h)")
    sp.add_argument("--json", action="store_true", help="machine-readable output")
    sp.add_argument("--on-drift", metavar="CMD", help="shell command to run when stale; status JSON on stdin")
    sp.set_defaults(func=cmd_heartbeat)

    sp = sub.add_parser("witness", help="print the journal's chain head for safekeeping elsewhere")
    common(sp, ignore=False)
    sp.add_argument("--post", metavar="URL", help="also POST it as JSON to this http(s) URL")
    sp.set_defaults(func=cmd_witness)

    sp = sub.add_parser("log", help="show the tamper-evident scan history")
    common(sp, ignore=False)
    sp.add_argument("-n", "--limit", type=int, default=0, help="only the last N entries")
    sp.set_defaults(func=cmd_log)

    sp = sub.add_parser("attack-layer", help="write a MITRE ATT&CK Navigator layer")
    sp.add_argument("--findings", metavar="SCAN.json", help="layer of what this scan found (`argus scan --json`)")
    sp.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")
    sp.set_defaults(func=cmd_attack_layer)

    return p


def main(argv: Sequence[str] | None = None) -> int:
    with contextlib.suppress(AttributeError, ValueError):
        sys.stdout.reconfigure(errors="replace")  # type: ignore[union-attr]
    args = build_parser().parse_args(argv)
    s = _Style(sys.stderr)
    try:
        return args.func(args)
    except SealBroken as exc:
        fmt = _format(args)
        if fmt in _MACHINE:
            root = Path(getattr(args, "path", ".")).resolve()
            sys.stdout.write(
                siem.ndjson([siem.ecs_tampered(root, str(exc))]) if fmt == "ecs" else siem.cef_tampered(str(exc))
            )
            sys.stdout.flush()
        _err(f"{s('1;31', 'HERMES WAS HERE.')} {exc}.")
        _err("       The watcher was put to sleep. Trust nothing this baseline says.")
        return EXIT_HERMES
    except ArgusError as exc:
        _err(f"argus: {exc}")
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
