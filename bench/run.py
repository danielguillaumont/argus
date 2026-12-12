"""argus benchmark: detection, false positives, attack rank, throughput and time to detect.

    python bench/run.py                       # corpus + throughput, prints a table
    python bench/run.py --wordpress DIR|URL   # also: signature false positives on a real WordPress
    python bench/run.py --json out.json       # machine-readable results
    python bench/run.py --write-readme        # regenerate the README block from bench/results/

The corpus numbers are deterministic, so tests/test_bench.py checks them. Timing numbers
depend on the machine and are reported with the machine they came from.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "bench"))

from corpus import ATTACKS, attacks, benign_churn, build_host  # noqa: E402

from argus import __version__, cli  # noqa: E402
from argus.triage import RANK  # noqa: E402

RESULTS = ROOT / "bench" / "results"
README = ROOT / "README.md"
START, END = "<!-- bench:start -->", "<!-- bench:end -->"


def _argus(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = cli.main(list(argv))
    return code, out.getvalue()


@contextlib.contextmanager
def _workdir():
    work = Path(tempfile.mkdtemp(prefix="argus-bench-"))
    saved = {k: os.environ.get(k) for k in ("ARGUS_HOME", "ARGUS_KEY", "NO_COLOR")}
    os.environ.update(ARGUS_HOME=str(work / "home"), NO_COLOR="1")
    os.environ.pop("ARGUS_KEY", None)
    try:
        yield work
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(work, ignore_errors=True)


def corpus() -> dict:
    """Benign churn with every inert attack hidden in it. Deterministic."""
    with _workdir() as work:
        host, bpath = work / "host", str(work / "baseline.json")
        build_host(host)
        _argus("init", str(host), "-b", bpath, "--no-journal", "--no-provenance")
        benign = set(benign_churn(host))
        planted = attacks()
        for a in planted:
            a.apply(host)
        _, out = _argus("scan", str(host), "-b", bpath, "--json", "--no-journal", "--no-provenance")
        # Desktop antivirus (Windows Defender, for one) deletes or locks some inert fixtures because they
        # match its PHP-backdoor signatures. argus reports those as unreadable; the corpus reports them
        # as blocked rather than counting them as misses.
        unreadable = {u["path"] for u in json.loads(out)["unreadable"]}
        blocked = {a.name for a in planted if a.path in unreadable or not (host / a.path).exists()}
    findings = json.loads(out)["findings"]
    rank = {f["path"]: i for i, f in enumerate(findings, 1)}
    by_path = {f["path"]: f for f in findings}
    rows = []
    for a in planted:
        f = by_path.get(a.path)
        rows.append(
            {
                "attack": a.name,
                "path": a.path,
                "severity": f["severity"] if f else None,
                "detected": bool(f) and RANK[f["severity"]] >= RANK["high"],
                "technique": a.technique,
                "technique_matched": bool(f) and a.technique in f["techniques"],
                "rank": rank.get(a.path),
                "blocked": a.name in blocked,
            }
        )
    scored = [r for r in rows if not r["blocked"]]
    benign -= {a.path for a in planted}
    noisy = sorted(p for p in benign if p in by_path and RANK[by_path[p]["severity"]] >= RANK["high"])
    return {
        "attacks": len(scored),
        "attacks_in_corpus": len(ATTACKS),
        "blocked": sorted(blocked),
        "detected": sum(r["detected"] for r in scored),
        "techniques_matched": sum(r["technique_matched"] for r in scored),
        "worst_rank": max(r["rank"] or 10**9 for r in scored),
        "findings": len(findings),
        "benign_changes": len(benign),
        "benign_high": len(noisy),
        "benign_high_paths": noisy,
        "rows": rows,
    }


def throughput(sites: int = 6, plugins: int = 20, files_per_plugin: int = 60) -> dict:
    with _workdir() as work:
        host = work / "host"
        build_host(host, sites=sites, plugins=plugins, files_per_plugin=files_per_plugin)
        files = sum(1 for p in host.rglob("*") if p.is_file())
        size = sum(p.stat().st_size for p in host.rglob("*") if p.is_file())
        bpath = str(work / "b.json")
        t0 = time.perf_counter()
        _argus("init", str(host), "-b", bpath, "--no-journal", "--no-provenance")
        init_s = time.perf_counter() - t0
        t0 = time.perf_counter()
        _argus("scan", str(host), "-b", bpath, "--no-journal", "--no-provenance")
        scan_s = time.perf_counter() - t0
        fast_s = None
        if os.name != "nt":
            t0 = time.perf_counter()
            _argus("scan", str(host), "-b", bpath, "--no-journal", "--no-provenance", "--fast")
            fast_s = time.perf_counter() - t0
    return {
        "files": files,
        "mib": round(size / 2**20, 1),
        "init_s": round(init_s, 2),
        "scan_s": round(scan_s, 2),
        "fast_scan_s": round(fast_s, 2) if fast_s is not None else None,
        "files_per_s": round(files / scan_s),
    }


def time_to_detect(trials: int = 3) -> dict | None:
    """Linux only: drop a file under `argus watch --realtime on` and time the alert."""
    if not sys.platform.startswith("linux"):
        return None
    out = []
    with _workdir() as work:
        host = work / "host"
        build_host(host, sites=1, plugins=2, files_per_plugin=5)
        bpath = str(work / "b.json")
        _argus("init", str(host), "-b", bpath, "--no-journal")
        env = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONPATH=str(ROOT))
        for i in range(trials):
            proc = subprocess.Popen(  # noqa: S603
                [sys.executable, "-m", "argus", "watch", str(host), "-b", bpath, "--realtime", "on", "-n", "30",
                 "--ticks", "2", "--no-journal"],
                stdout=subprocess.PIPE, text=True, env=env,
            )  # fmt: skip
            proc.stdout.readline()
            time.sleep(0.5)
            target = f"shell{i}.php"
            t0 = time.monotonic()
            (host / "srv/www/site0" / target).write_text("<?php system($_GET['c']); ?>\n")
            for line in proc.stdout:
                if target in line:
                    out.append(time.monotonic() - t0)
                    break
            proc.wait(timeout=10)
            proc.stdout.close()
    return {"trials": trials, "median_s": round(sorted(out)[len(out) // 2], 3), "max_s": round(max(out), 3)}


def _fetch_wordpress(src: str, dest: Path) -> Path:
    if Path(src).is_dir():
        return Path(src)
    archive = dest / "wordpress.tar.gz"
    with urllib.request.urlopen(src, timeout=120) as resp, open(archive, "wb") as fh:  # noqa: S310 - CI-supplied URL
        shutil.copyfileobj(resp, fh)
    with tarfile.open(archive) as tar:
        tar.extractall(dest, filter="data")
    return dest / "wordpress"


def wordpress(src: str) -> dict:
    """Plant a whole real WordPress release as 'new files' and count signature hits."""
    with _workdir() as work:
        wp = _fetch_wordpress(src, work)
        version = "unknown"
        vfile = wp / "wp-includes" / "version.php"
        if vfile.exists():
            for line in vfile.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("$wp_version"):
                    version = line.split("'")[1]
        site = work / "site"
        site.mkdir()
        bpath = str(work / "b.json")
        _argus("init", str(site), "-b", bpath, "--no-journal", "--no-provenance")
        shutil.copytree(wp, site, dirs_exist_ok=True)
        _, out = _argus("scan", str(site), "-b", bpath, "--json", "--no-journal", "--no-provenance")
    findings = json.loads(out)["findings"]
    signature_hits = [f for f in findings if any(r.startswith("content matches") for r in f["reasons"])]
    high = [f for f in findings if RANK[f["severity"]] >= RANK["high"]]
    return {
        "version": version,
        "files": len(findings),
        "signature_hits": len(signature_hits),
        "high_or_worse": len(high),
        "examples": [{"path": f["path"], "severity": f["severity"], "reasons": f["reasons"]} for f in high[:10]],
    }


def machine() -> dict:
    return {
        "argus": __version__,
        "python": platform.python_version(),
        "os": f"{platform.system()} {platform.release()}",
        "cpus": os.cpu_count(),
    }


# --- README block -----------------------------------------------------------


def render(results: dict) -> str:
    c = results["corpus"]
    lines = [
        START,
        "",
        "| measure | result |",
        "| --- | --- |",
        f"| attacks detected at `high` or worse | **{c['detected']} / {c['attacks']}** |",
        f"| ATT&CK technique on the finding | {c['techniques_matched']} / {c['attacks']} |",
        f"| worst attack rank in the output | #{c['worst_rank']} of {c['findings']} findings |",
        f"| benign changes flagged `high` | {c['benign_high']} of {c['benign_changes']}"
        + (f" (`{'`, `'.join(c['benign_high_paths'])}`)" if c["benign_high_paths"] else "")
        + " |",
    ]
    wp = results.get("wordpress")
    if wp:
        lines.append(
            f"| real WordPress {wp['version']} unpacked as new files: content-signature hits | "
            f"{wp['signature_hits']} of {wp['files']} ({wp['high_or_worse']} `high` from path and name rules) |"
        )
    t = results.get("throughput")
    if t:
        fast = f", `--fast` rescan {t['fast_scan_s']} s" if t.get("fast_scan_s") is not None else ""
        lines.append(f"| full scan, {t['files']:,} files / {t['mib']} MiB | {t['scan_s']} s{fast} |")
    d = results.get("detect")
    if d:
        lines.append(f"| `watch` time to alert (inotify, median of {d['trials']}) | {d['median_s']} s |")
    h = results.get("headtohead")
    if h:
        lines += [
            "",
            f"**Head-to-head on {h['os']}**: baseline, `apt-get install {h['packages']}`, then one inert web "
            "shell, one timestomped binary and one SSH key planted in the churn. Both tools ran on the "
            "same filesystem; AIDE used its stock Ubuntu config.",
            "",
            "| | AIDE " + h["aide"]["version"] + " | argus " + h["argus"]["version"] + " |",
            "| --- | --- | --- |",
            f"| entries reported | {h['aide']['reported']} | {h['argus']['reported']} |",
            f"| listed in the default output | {h['aide']['reported']} | {h['argus']['shown']} "
            "(explained package churn folded into one line) |",
            f"| of those, at `high` or worse | (no severities) | {h['argus']['high_or_worse']} |",
            f"| explained by the package manager | (no) | {h['argus']['explained']} |",
            "| attacks found | " + f"{h['aide']['attacks_found']} / 3 | {h['argus']['attacks_found']} / 3 |",
            "| rank of each attack in the output | "
            + ", ".join(f"#{r}" if r else "missed" for r in h["aide"]["ranks"])
            + " | "
            + ", ".join(f"#{r}" if r else "missed" for r in h["argus"]["ranks"])
            + " |",
            f"| check time | {h['aide']['check_s']} s | {h['argus']['scan_s']} s |",
        ]

    def ranks(rs):
        return ", ".join(f"#{r}" if r else "–" for r in rs)

    hu = results.get("hunt")
    if hu:
        a, ds, dv = hu["argus"], hu["debsums"], hu["dpkg_verify"]
        n = len(hu["attacks"])

        lines += [
            "",
            f"**No baseline (`argus hunt`) on {hu['os']}**: nothing was ever sealed. The box got "
            f"`{' '.join(hu['packages']['before'])}`, a site, an edited conffile, a deploy key, an admin unit and "
            f"crontab; then the incident window opened, `{' '.join(hu['packages']['during'])}` was installed, and "
            f"{n} inert attack files were planted (a tampered package binary, a trojaned setuid binary behind a "
            "rewritten dpkg manifest, a preload library, a web shell, a root key, a setuid file in a hidden tmp "
            "directory and the unit that starts it, a backdated cron entry, a PAM backdoor).",
            "",
            f"| | debsums {ds['version']} | dpkg --verify | argus hunt --since |",
            "| --- | --- | --- | --- |",
            f"| lines or findings | {ds['lines']} | {dv['lines']} | {a['findings']} ({a['shown']} above `low`) |",
            f"| planted files found | {ds['found']} / {n} | {dv['found']} / {n} "
            f"| {a['found']} / {n} at `high` or worse |",
            f"| other findings at `high` or worse | (no severities) | (no severities) | {len(a['false_high'])} |",
            f"| where they land | {ranks(ds['ranks'])} | {ranks(dv['ranks'])} | {ranks(a['ranks'])} |",
            f"| time | {ds['s']} s | {dv['s']} s | {a['s']} s |",
        ]
        if hu.get("offline"):
            o = hu["offline"]
            lines.append(
                f"\nHunted again from outside, through the box's root (the code path of a mounted disk image): "
                f"{o['found']} / {n} at `high` or worse."
            )
    co = results.get("container")
    if co:
        a, dd, n = co["argus"], co["docker_diff"], co["n"]
        lines += [
            "",
            f"**A running container (`argus hunt --container`)** on `{co['image']}`: pages were served, the config "
            "was edited and reloaded, a site was deployed with `docker cp` and `procps` was installed with apt; then "
            f"{n} inert attacks were planted (a web shell, a package binary modified with its mtime restored, a root "
            "key, a uid-0 account, a setuid file and a program running from hidden tmp directories, a program whose "
            "file was deleted, a preload library and `ld.so.preload`).",
            "",
            "| | docker diff | argus hunt --container |",
            "| --- | --- | --- |",
            f"| lines or findings | {dd['lines']} | {a['findings']} |",
            f"| attacks shown | {dd['listed']} / {n} listed, unranked | {a['found']} / {n} at `high` or worse |",
            f"| other findings at `high` or worse | (no severities) | {a['false_high_count']} |",
            f"| where they land | {ranks(dd['ranks'])} | {ranks(a['ranks'])} |",
            f"| container changed by the check | no | {'no' if co['container_untouched'] else 'YES'} |",
        ]
    ca = results.get("container_alpine")
    if ca:
        a, dd, n = ca["argus"], ca["docker_diff"], ca["n"]
        lines += [
            "",
            f"**The same on Alpine** (`{ca['image']}`: apk, musl, busybox), with `procps` installed by apk and "
            f"{n} plants: a web shell, busybox itself modified with its mtime restored, a busybox applet link "
            "(`/bin/netstat`) pointed at a setuid copy in a hidden tmp directory, a root key, a uid-0 account, a "
            "`/etc/periodic` job, an OpenRC `/etc/local.d` script, and programs running from a hidden directory and "
            "from a deleted file.",
            "",
            "| | docker diff | argus hunt --container |",
            "| --- | --- | --- |",
            f"| lines or findings | {dd['lines']} | {a['findings']} |",
            f"| attacks shown | {dd['listed']} / {n} listed, unranked | {a['found']} / {n} at `high` or worse |",
            f"| other findings at `high` or worse | (no severities) | {a['false_high_count']} |",
            f"| where they land | {ranks(dd['ranks'])} | {ranks(a['ranks'])} |",
            f"| container changed by the check | no | {'no' if ca['container_untouched'] else 'YES'} |",
        ]
    m = results["machine"]
    lines += [
        "",
        f"<sub>Generated by `bench/run.py` from `bench/results/`. The first table was measured with argus "
        f"{m['argus']} (Python {m['python']}, {m['os']}, {m['cpus']} CPUs), and every PR re-runs the corpus and "
        "fails if its numbers no longer hold. Each other table was produced by its own benchmark, which CI re-runs "
        "on main and nightly. Method, limits and the remaining false positives: "
        "[docs/benchmarks.md](docs/benchmarks.md).</sub>",
        "",
        END,
    ]
    return "\n".join(lines)


def load_results() -> dict:
    out = json.loads((RESULTS / "bench.json").read_text(encoding="utf-8"))
    h2h = RESULTS / "headtohead.json"
    if h2h.exists():
        out["headtohead"] = json.loads(h2h.read_text(encoding="utf-8"))
    for name in ("hunt", "container", "container-alpine"):
        f = RESULTS / f"{name}.json"
        if f.exists():
            out[name.replace("-", "_")] = json.loads(f.read_text(encoding="utf-8"))
    return out


def write_readme(results: dict) -> None:
    text = README.read_text(encoding="utf-8")
    a, b = text.index(START), text.index(END) + len(END)
    README.write_text(text[:a] + render(results) + text[b:], encoding="utf-8", newline="\n")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--wordpress", metavar="DIR|URL", help="also measure signature false positives on WordPress")
    p.add_argument("--json", metavar="FILE", help="write results here")
    p.add_argument("--save", action="store_true", help="write bench/results/bench.json")
    p.add_argument("--write-readme", action="store_true", help="regenerate the README block from bench/results/")
    p.add_argument("--quick", action="store_true", help="corpus only")
    args = p.parse_args(argv)

    if args.write_readme and not (args.save or args.json):
        write_readme(load_results())
        print("README benchmark block regenerated from bench/results/")
        return 0

    results = {"machine": machine(), "corpus": corpus()}
    if not args.quick:
        results["throughput"] = throughput()
        results["detect"] = time_to_detect()
    if args.wordpress:
        results["wordpress"] = wordpress(args.wordpress)

    c = results["corpus"]
    print(f"corpus: {c['detected']}/{c['attacks']} attacks at high+, worst rank #{c['worst_rank']} of {c['findings']}")
    print(f"        {c['benign_high']}/{c['benign_changes']} benign changes at high+ {c['benign_high_paths']}")
    for r in c["rows"]:
        mark = "AV  " if r["blocked"] else "ok  " if r["detected"] else "MISS"
        print(f"  {mark} #{r['rank']!s:<4} {r['severity'] or '-':<8} {r['attack']}")
    if c["blocked"]:
        print(f"  (AV = antivirus deleted or locked the inert fixture, so argus could not read it: {c['blocked']})")
    for key in ("throughput", "detect", "wordpress"):
        if results.get(key):
            print(f"{key}: {json.dumps(results[key])}")
    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    if args.save:
        RESULTS.mkdir(parents=True, exist_ok=True)
        (RESULTS / "bench.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8", newline="\n")
    if args.write_readme:
        merged = load_results() if (RESULTS / "bench.json").exists() else results
        write_readme(merged)
    return 0 if c["detected"] == c["attacks"] else 1


if __name__ == "__main__":
    sys.exit(main())
