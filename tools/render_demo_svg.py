"""Render real, colored argus terminal output into the README's SVG screenshots.

    python tools/render_demo_svg.py            # docs/demo.svg, from a fresh examples/attack_demo.py run
    python tools/render_demo_svg.py --hunt     # docs/hunt.svg, from the saved docs/hunt-demo.ansi

The demo runs anywhere, so it's re-run each time. The hunt needs a planted Linux box, so its output
is captured once in bench/hunt.py's container (see docs/hunt-demo.ansi's first line) and rendered
from the file. Either way the ANSI colors become SVG text spans inside a terminal window.
"""

import argparse
import os
import re
import subprocess
import sys
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "demo.svg"
HUNT_IN = ROOT / "docs" / "hunt-demo.ansi"
HUNT_OUT = ROOT / "docs" / "hunt.svg"

FG = "#d6deda"
BG = "#0f1513"
COLORS = {"31": "#ff7b72", "32": "#5fd39a", "33": "#f2c36b", "35": "#c9a7ff", "36": "#6fd0ea", "97": "#ffffff"}
CRIT_BG = "#b3261e"
CHAR_W, LINE_H, PAD, TOP = 8.4, 19, 20, 44
SGR = re.compile(r"\x1b\[([0-9;]*)m")


def run_demo() -> str:
    env = dict(os.environ, FORCE_COLOR="1", PYTHONIOENCODING="utf-8")
    env.pop("NO_COLOR", None)
    proc = subprocess.run(
        [sys.executable, str(ROOT / "examples" / "attack_demo.py")],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,  # the HERMES alert goes to stderr; the screenshot needs it
        text=True,
        encoding="utf-8",
        cwd=str(ROOT),
    )
    text = proc.stdout
    # Keep the screenshot short and machine-independent: drop temp paths and the report line.
    lines = []
    for line in text.splitlines():
        plain = SGR.sub("", line)
        if "baseline  " in plain or "report    " in plain or "report: " in plain or plain.startswith("(exit code"):
            continue
        line = re.sub(r"baseline sealed \S+", "baseline sealed 2026-11-29T22:04:11Z", line)
        line = re.sub(r"20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ", "2026-11-29T22:04:11Z", line)
        line = re.sub(r"sealed \d+ files in [\d.]+s", "sealed 7 files in 0.02s", line)
        lines.append(line)
    while lines and not SGR.sub("", lines[-1]).strip():
        lines.pop()
    return "\n".join(lines)


def spans(line: str):
    """Yield (text, fg, bold, dim, bg) runs for one line of ANSI text."""
    fg, bold, dim, bg = FG, False, False, None
    pos = 0
    for m in SGR.finditer(line):
        if m.start() > pos:
            yield line[pos : m.start()], fg, bold, dim, bg
        for code in (m.group(1) or "0").split(";"):
            if code in ("", "0"):
                fg, bold, dim, bg = FG, False, False, None
            elif code == "1":
                bold = True
            elif code == "2":
                dim = True
            elif code == "41":
                bg = CRIT_BG
            elif code in COLORS:
                fg = COLORS[code]
        pos = m.end()
    if pos < len(line):
        yield line[pos:], fg, bold, dim, bg


def hunt_capture(path: Path = HUNT_IN) -> str:
    """The saved hunt transcript, minus its provenance comment and the timeline at the end."""
    lines = path.read_text(encoding="utf-8").splitlines()
    if lines and lines[0].startswith("#"):
        lines = lines[1:]
    plain = [SGR.sub("", ln) for ln in lines]
    cut = next((i for i, ln in enumerate(plain) if ln.strip() == "newest first:"), len(lines))
    return "\n".join(lines[:cut]).rstrip()


def render(
    text: str, title: str = "argus — attack demo", label: str = "argus triaging a staged web server compromise"
) -> str:
    lines = text.split("\n")
    cols = max(len(SGR.sub("", line)) for line in lines)
    width = int(cols * CHAR_W + PAD * 2)
    height = int(TOP + len(lines) * LINE_H + PAD)
    body = []
    for i, line in enumerate(lines):
        y = TOP + i * LINE_H + 14
        x = PAD
        for chunk, fg, bold, dim, bg in spans(line):
            w = len(chunk) * CHAR_W
            if bg:
                body.append(
                    f'<rect x="{x:.1f}" y="{y - 14}" width="{w:.1f}" height="{LINE_H - 2}" rx="3" fill="{bg}"/>'
                )
            attrs = f'fill="{fg}"' + (' font-weight="700"' if bold else "") + (' opacity="0.6"' if dim else "")
            if chunk.strip():
                body.append(f'<text x="{x:.1f}" y="{y}" {attrs} xml:space="preserve">{escape(chunk)}</text>')
            x += w
    dots = "".join(
        f'<circle cx="{PAD + 6 + i * 18}" cy="20" r="6" fill="{c}"/>'
        for i, c in enumerate(("#ff5f57", "#febc2e", "#28c840"))
    )
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
        f'role="img" aria-label="{escape(label)}">'
        f'<rect width="{width}" height="{height}" rx="10" fill="{BG}"/>{dots}'
        f'<text x="{width / 2:.0f}" y="24" fill="#7d8a85" font-size="12" text-anchor="middle">{escape(title)}</text>'
        f'<g font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="14">{"".join(body)}</g></svg>\n'
    )


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--hunt", action="store_true", help="render docs/hunt-demo.ansi into docs/hunt.svg")
    args = p.parse_args(argv)
    if args.hunt:
        text = hunt_capture()
        HUNT_OUT.write_text(
            render(
                text,
                "argus hunt — a planted Ubuntu box that was never baselined",
                "argus hunt ranking eleven planted attacks on a server with no baseline, critical first",
            ),
            encoding="utf-8",
            newline="\n",
        )
        print(f"wrote {HUNT_OUT.relative_to(ROOT)} ({len(text.splitlines())} lines)")
        return 0
    text = run_demo()
    if "CRITICAL" not in text:
        print("demo output looks wrong:\n" + text, file=sys.stderr)
        return 1
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(render(text), encoding="utf-8", newline="\n")
    print(f"wrote {OUT.relative_to(ROOT)} ({len(text.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
