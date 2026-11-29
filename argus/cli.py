"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from . import __version__, peacock
from .core import DEFAULT_EYES, DEFAULT_IGNORES, Changes, diff, glance, snapshot
from .seal import ArgusError, SealBroken, load_baseline, load_key, save_baseline

EXIT_CLEAN = 0
EXIT_DRIFT = 1
EXIT_HERMES = 2  # the baseline itself was tampered with
EXIT_ERROR = 3


class _Style:
    def __init__(self, stream) -> None:
        self.on = stream.isatty() and not os.environ.get("NO_COLOR")
        if self.on and os.name == "nt":
            os.system("")  # turns on ANSI escape handling in the Windows console

    def __call__(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.on else text


def _out(msg: str = "") -> None:
    print(msg, flush=True)


def _err(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def _baseline_path(root: Path, explicit: Optional[str]) -> Path:
    return Path(explicit) if explicit else root / ".argus" / "baseline.json"


def _root(arg: str) -> Path:
    root = Path(arg).resolve()
    if not root.is_dir():
        raise ArgusError(f"{arg} is not a directory")
    return root


def _print_changes(changes: Changes, s: _Style, prefix: str = "  ") -> None:
    rows: List[Tuple[str, str, str]] = []
    rows += [("33", "~ modified", p) for p in changes.modified]
    rows += [("32", "+ added   ", p) for p in changes.added]
    rows += [("31", "- removed ", p) for p in changes.removed]
    rows += [("36", "> renamed ", f"{o} -> {n}") for o, n in changes.renamed]
    rows += [("35", "% mode    ", f"{p}  {o:o} -> {n:o}") for p, o, n in changes.mode_changed]
    for code, label, text in rows:
        _out(f"{prefix}{s(code, label)}  {text}")


def _print_errors(errors: Sequence[Tuple[str, str]], s: _Style) -> None:
    for path, reason in errors:
        _err(f"  {s('2', '! unreadable')}  {path}  ({reason})")


# --- commands -------------------------------------------------------------


def cmd_init(args: argparse.Namespace) -> int:
    s = _Style(sys.stdout)
    root = _root(args.path)
    bpath = _baseline_path(root, args.baseline)
    if bpath.exists() and not args.force:
        raise ArgusError(f"baseline already exists at {bpath} (use --force to reseal)")
    ignores = list(DEFAULT_IGNORES) + list(args.ignore or [])
    key = load_key(create=True)
    errors: List[Tuple[str, str]] = []
    t0 = time.perf_counter()
    records = snapshot(root, ignores, eyes=args.eyes, errors=errors)
    save_baseline(bpath, root, records, ignores, key)
    _print_errors(errors, s)
    _out(f"{s('1;36', 'argus')}  sealed {len(records)} files in {time.perf_counter() - t0:.2f}s")
    _out(f"       baseline  {bpath}")
    return EXIT_CLEAN


def _scan(args: argparse.Namespace):
    root = _root(args.path)
    bpath = _baseline_path(root, args.baseline)
    meta, baseline = load_baseline(bpath, load_key())
    ignores = meta.get("ignores", list(DEFAULT_IGNORES)) + list(args.ignore or [])
    errors: List[Tuple[str, str]] = []
    current = snapshot(root, ignores, eyes=args.eyes, errors=errors)
    return root, meta, current, diff(baseline, current), errors


def cmd_scan(args: argparse.Namespace) -> int:
    s = _Style(sys.stdout)
    root, meta, current, changes, errors = _scan(args)

    if args.json:
        _out(json.dumps({"root": str(root), "baseline_created": meta["created"], "watched": len(current),
                         "changes": changes.to_json(), "unreadable": [{"path": p, "reason": r} for p, r in errors]},
                        indent=2))
    else:
        _out(f"{s('1;36', 'argus')}  {len(current)} files under watch, baseline sealed {meta['created']}")
        _print_errors(errors, s)
        if changes:
            _print_changes(changes, s)
            _out(f"       {s('1;31', f'{changes.total} change' + ('s' if changes.total != 1 else ''))}")
        else:
            _out(f"       {s('1;32', 'all eyes open. no drift.')}")

    if getattr(args, "report", None):
        Path(args.report).write_text(
            peacock.render(str(root), changes, len(current), meta["created"], errors), encoding="utf-8"
        )
        if not args.json:
            _out(f"       report    {args.report}")
    return EXIT_DRIFT if changes else EXIT_CLEAN


def cmd_peacock(args: argparse.Namespace) -> int:
    args.report = args.output
    args.json = False
    return cmd_scan(args)


def cmd_watch(args: argparse.Namespace) -> int:
    """Poll forever. Cheap stat checks every tick, a full re-hash every ``--deep-every`` ticks.

    Argus never slept with all his eyes shut. Some stay open on every tick, and
    all of them open on the deep ones.
    """
    s = _Style(sys.stdout)
    root = _root(args.path)
    bpath = _baseline_path(root, args.baseline)
    key = load_key()
    meta, baseline = load_baseline(bpath, key)
    ignores = meta.get("ignores", list(DEFAULT_IGNORES)) + list(args.ignore or [])

    _out(f"{s('1;36', 'argus')}  watching {root}  (every {args.interval}s, deep scan every {args.deep_every} ticks)")
    reported: set = set()
    last_glance = None
    tick = 0
    try:
        while True:
            look = glance(root, ignores)
            deep = tick % args.deep_every == 0
            if deep or look != last_glance:
                load_baseline(bpath, key)  # re-check the seal: has anyone put us to sleep?
                current = snapshot(root, ignores, eyes=args.eyes)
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
                    _print_changes(only, s, prefix=f"{stamp}  ")
                if healed:
                    _out(f"{stamp}  {s('32', f'{len(healed)} earlier change(s) reverted to baseline')}")
                reported = keys
            last_glance = look
            tick += 1
            time.sleep(args.interval)
    except KeyboardInterrupt:
        _out(f"\n{s('1;36', 'argus')}  eyes closed.")
        return EXIT_DRIFT if reported else EXIT_CLEAN


# --- wiring ---------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argus",
        description="A hundred-eyed file integrity monitor with tamper-sealed baselines.",
        epilog="exit codes: 0 clean, 1 drift detected, 2 baseline seal broken, 3 error",
    )
    p.add_argument("--version", action="version", version=f"argus {__version__}")
    sub = p.add_subparsers(dest="command", required=True, metavar="command")

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("path", nargs="?", default=".", help="directory to watch (default: .)")
        sp.add_argument("-b", "--baseline", help="baseline file (default: <path>/.argus/baseline.json)")
        sp.add_argument("-i", "--ignore", action="append", metavar="GLOB", help="extra ignore pattern (repeatable)")
        sp.add_argument("-e", "--eyes", type=int, default=DEFAULT_EYES, help=f"parallel hashers (default: {DEFAULT_EYES})")

    sp = sub.add_parser("init", help="hash everything and seal a baseline")
    common(sp)
    sp.add_argument("-f", "--force", action="store_true", help="overwrite (reseal) an existing baseline")
    sp.set_defaults(func=cmd_init)

    sp = sub.add_parser("scan", help="compare the tree against the sealed baseline")
    common(sp)
    sp.add_argument("--json", action="store_true", help="machine-readable output")
    sp.add_argument("--report", metavar="FILE.html", help="also write an HTML report")
    sp.set_defaults(func=cmd_scan)

    sp = sub.add_parser("watch", help="keep watching and report drift as it happens")
    common(sp)
    sp.add_argument("-n", "--interval", type=float, default=2.0, help="seconds between looks (default: 2)")
    sp.add_argument("--deep-every", type=int, default=30, help="full re-hash every N ticks (default: 30)")
    sp.set_defaults(func=cmd_watch)

    sp = sub.add_parser("peacock", help="scan and write a self-contained HTML report")
    common(sp)
    sp.add_argument("-o", "--output", default="argus-report.html", help="report path (default: argus-report.html)")
    sp.set_defaults(func=cmd_peacock)

    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        sys.stdout.reconfigure(errors="replace")  # type: ignore[attr-defined]
    except (AttributeError, ValueError):
        pass
    args = build_parser().parse_args(argv)
    s = _Style(sys.stderr)
    try:
        return args.func(args)
    except SealBroken as exc:
        _err(f"{s('1;31', 'HERMES WAS HERE.')} {exc}.")
        _err("       The watcher was put to sleep. Trust nothing this baseline says.")
        return EXIT_HERMES
    except ArgusError as exc:
        _err(f"argus: {exc}")
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
