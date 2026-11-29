"""Phase 3: ctime-backed timestamps, append-aware logs, fast mode, and inotify wakeups."""

import gzip
import json
import os
import queue
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from test_triage import Base

from argus import cli, core
from argus.core import FileRecord, diff, glance, snapshot
from argus.seal import load_baseline, load_key, sign
from argus.triage import triage

REPO = Path(__file__).resolve().parent.parent
OLD = 1_546_300_800 * 10**9  # 2019-01-01


class Forensics(Base):
    def findings(self, since_ns=None):
        now = snapshot(self.root)
        return {f.path: f for f in triage(diff(self.base, now), self.base, now, self.root, since_ns=since_ns)}

    def since(self):
        return time.time_ns() - 10**9


class TestBackdated(Forensics):
    def test_new_file_with_old_mtime_is_backdated(self):
        since = self.since()
        self.write("uploads/cache.php", "<?php echo 1;\n", mtime=OLD)
        f = self.findings(since)["uploads/cache.php"]
        self.assertEqual(f.severity, "high")
        self.assertIn("T1070.006", f.techniques)
        self.assertIn("mtime claims 2019-01-01", " ".join(f.reasons))

    def test_unpacked_archive_is_not_backdating(self):
        """tar x / cp -p keep old mtimes on hundreds of files at once. That's a deploy, not an implant."""
        since = self.since()
        for i in range(25):
            self.write(f"wp-includes/f{i}.php", f"<?php // {i}\n", mtime=OLD)
        self.write("wp-includes/shell.php", "<?php system($_GET['c']); ?>\n", mtime=OLD)
        found = self.findings(since)
        f = found["wp-includes/f3.php"]
        self.assertEqual(f.severity, "low")
        self.assertNotIn("T1070.006", f.techniques)
        self.assertIn("one of 26 new files", " ".join(f.reasons))
        # Content signatures still run on every file in the burst.
        self.assertEqual(found["wp-includes/shell.php"].severity, "critical")

    def test_honest_new_file_is_not(self):
        since = self.since()
        self.write("uploads/new.txt", "hi\n")
        f = self.findings(since)["uploads/new.txt"]
        self.assertEqual(f.severity, "low")

    def test_no_baseline_time_no_rule(self):
        self.write("uploads/cache.php", "<?php echo 1;\n", mtime=OLD)
        self.assertEqual(self.findings(None)["uploads/cache.php"].severity, "low")

    def test_cli_applies_rule_from_baseline_created(self):
        self.run_cli("init", str(self.root))
        self.write("uploads/old.txt", "x\n", mtime=OLD)
        _, out, _ = self.run_cli("scan", str(self.root), "--json", "--no-journal")
        f = {x["path"]: x for x in json.loads(out)["findings"]}["uploads/old.txt"]
        self.assertEqual(f["severity"], "high")


class TestRecords(Forensics):
    def test_ctime_and_inode_recorded(self):
        rec = snapshot(self.root)["index.php"]
        self.assertGreater(rec.ctime_ns, 0)
        if os.name != "nt":
            self.assertGreater(rec.ino, 0)

    def test_format_1_baseline_still_loads(self):
        self.run_cli("init", str(self.root))
        bpath = self.root / ".argus" / "baseline.json"
        doc = json.loads(bpath.read_text(encoding="utf-8"))
        doc.pop("seal")
        doc["argus"] = 1
        for rec in doc["files"].values():
            rec.pop("ctime_ns")
            rec.pop("ino")
        doc["seal"] = sign(doc, load_key())
        bpath.write_text(json.dumps(doc), encoding="utf-8")
        meta, records = load_baseline(bpath, load_key())
        self.assertEqual(meta["argus"], 1)
        self.assertEqual(records["index.php"].ctime_ns, 0)
        code, _, _ = self.run_cli("scan", str(self.root), "--no-journal")
        self.assertEqual(code, cli.EXIT_CLEAN)

    def test_same_inode_state_needs_ctime(self):
        a = FileRecord("x", 1, 0o644, 5)
        self.assertFalse(a.same_inode_state(a))  # format-1 record: never trusted for fast mode
        b = FileRecord("x", 1, 0o644, 5, 7, 9)
        self.assertTrue(b.same_inode_state(FileRecord("y", 1, 0o600, 5, 7, 9)))
        self.assertFalse(b.same_inode_state(FileRecord("x", 1, 0o644, 5, 8, 9)))


@unittest.skipIf(os.name == "nt", "fast mode trusts ctime, which only POSIX protects")
class TestFastMode(Forensics):
    def setUp(self):
        super().setUp()
        # Some filesystems (Docker Desktop bind mounts, older ext3) keep ctime at jiffy resolution, so an
        # edit made microseconds after the baseline can share its ctime. Real edits never land that fast.
        time.sleep(0.05)

    def test_unchanged_files_are_not_rehashed(self):
        with mock.patch.object(core, "hash_file", wraps=core.hash_file) as spy:
            again = snapshot(self.root, reuse=self.base)
        self.assertEqual(spy.call_count, 0)
        self.assertEqual(again, self.base)

    def test_timestomped_edit_is_still_rehashed(self):
        p = self.root / "wp-config.php"
        rec = self.base["wp-config.php"]
        p.write_text("<?php define('DB', 'y');\n", encoding="utf-8")  # same size
        os.utime(p, ns=(rec.mtime_ns, rec.mtime_ns))
        now = snapshot(self.root, reuse=self.base)
        self.assertNotEqual(now["wp-config.php"].sha256, rec.sha256)
        self.assertEqual(diff(self.base, now).modified, ["wp-config.php"])

    def test_glance_sees_a_timestomp(self):
        before = glance(self.root)
        p = self.root / "wp-config.php"
        rec = self.base["wp-config.php"]
        time.sleep(0.01)
        p.write_text("<?php define('DB', 'y');\n", encoding="utf-8")
        os.utime(p, ns=(rec.mtime_ns, rec.mtime_ns))
        after = glance(self.root)
        self.assertEqual(before["wp-config.php"][:3], after["wp-config.php"][:3])  # size, mode, mtime: same
        self.assertNotEqual(before["wp-config.php"], after["wp-config.php"])  # ctime moved

    def test_cli_fast_scan(self):
        self.run_cli("init", str(self.root))
        self.write("index.php", "<?php system($_GET['c']); ?>\n")
        code, out, _ = self.run_cli("scan", str(self.root), "--fast", "--no-journal")
        self.assertEqual(code, cli.EXIT_DRIFT)
        self.assertIn("CRITICAL", out)


class TestLogs(Forensics):
    LOG = "logs/access.log"

    def append(self, rel, text):
        with open(self.root / rel, "a", encoding="utf-8", newline="") as fh:
            fh.write(text)

    def test_append_is_info(self):
        self.append(self.LOG, "GET /wp-login.php?cmd=system($_GET['c'])\n")  # a logged attack, not an attack
        f = self.findings()[self.LOG]
        self.assertEqual(f.severity, "info")
        self.assertIn("appended", f.reasons[0])
        self.assertEqual(f.techniques, [])

    def test_truncation_is_high(self):
        (self.root / self.LOG).write_bytes(b"")
        f = self.findings()[self.LOG]
        self.assertEqual(f.severity, "high")
        self.assertIn("T1070.002", f.techniques)
        self.assertIn("shrank", f.reasons[-1])

    def test_rewritten_line_is_high(self):
        (self.root / self.LOG).write_bytes(b"GET /about\nGET /more\n")
        f = self.findings()[self.LOG]
        self.assertEqual(f.severity, "high")
        self.assertIn("rewritten", f.reasons[-1])

    def test_apt_eipp_snapshot_is_low(self):
        """apt replaces var/log/apt/eipp.log.xz on every run. It was never meant to be appended to."""
        self.write("var/log/apt/eipp.log.xz", "first run")
        self.base = snapshot(self.root)
        self.write("var/log/apt/eipp.log.xz", "second")
        f = self.findings()["var/log/apt/eipp.log.xz"]
        self.assertEqual(f.severity, "low")
        self.assertIn("rewrites on every run", f.reasons[0])

    def test_copytruncate_rotation_is_info(self):
        old = (self.root / self.LOG).read_bytes()
        (self.root / "logs/access.log.1").write_bytes(old + b"GET /later\n")
        (self.root / self.LOG).write_bytes(b"")
        found = self.findings()
        self.assertEqual(found[self.LOG].severity, "info")
        self.assertIn("rotated: earlier content is now in logs/access.log.1", found[self.LOG].reasons[0])

    def test_gzip_rotation_is_info(self):
        old = (self.root / self.LOG).read_bytes()
        with gzip.open(self.root / "logs/access.log.1.gz", "wb") as fh:
            fh.write(old)
        (self.root / self.LOG).write_bytes(b"GET /new\n")
        self.assertEqual(self.findings()[self.LOG].severity, "info")

    def test_history(self):
        self.write("home/u/.bash_history", "ls\n")
        self.base = snapshot(self.root)
        self.append("home/u/.bash_history", "cd /tmp\n")
        self.assertEqual(self.findings()["home/u/.bash_history"].severity, "info")
        (self.root / "home/u/.bash_history").write_bytes(b"")
        f = self.findings()["home/u/.bash_history"]
        self.assertEqual((f.severity, f.techniques), ("high", ["T1070.003"]))

    def test_new_log_skips_signatures(self):
        self.write("logs/error.log", "PHP Warning: eval(base64_decode( in x.php\n")
        self.assertEqual(self.findings()["logs/error.log"].severity, "low")


@unittest.skipUnless(sys.platform.startswith("linux"), "inotify is Linux-only")
class TestRealtime(Base):
    def test_detects_a_dropped_file_in_under_a_second(self):
        self.run_cli("init", str(self.root))
        env = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONPATH=str(REPO))
        proc = subprocess.Popen(  # noqa: S603
            [sys.executable, "-m", "argus", "watch", str(self.root), "--realtime", "on", "-n", "30", "--ticks", "2"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        lines: queue.Queue = queue.Queue()
        threading.Thread(target=lambda: [lines.put(ln) for ln in proc.stdout], daemon=True).start()
        try:
            header = lines.get(timeout=10)
            self.assertIn("(inotify", header)
            time.sleep(0.5)  # let the first deep scan finish and the watcher block on inotify
            t0 = time.monotonic()
            (self.root / "uploads" / "shell.php").write_text("<?php system($_GET['c']); ?>\n", encoding="utf-8")
            while True:
                line = lines.get(timeout=5)
                if "uploads/shell.php" in line:
                    break
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.0, f"took {elapsed:.2f}s")
            self.assertEqual(proc.wait(timeout=10), cli.EXIT_DRIFT)
        finally:
            proc.kill()
            proc.wait()
            proc.stdout.close()
            proc.stderr.close()

    def test_new_directories_are_watched(self):
        from argus.realtime import Inotify

        rt = Inotify(self.root, [".argus"])
        try:
            (self.root / "deep").mkdir()
            self.assertIn("deep", rt.wait(2))
            (self.root / "deep" / "x.txt").write_text("x", encoding="utf-8")
            self.assertIn("deep/x.txt", rt.wait(2))
        finally:
            rt.close()


class TestRealtimeFallback(Base):
    def test_auto_falls_back_off_linux(self):
        self.run_cli("init", str(self.root))
        with mock.patch("argus.realtime.sys.platform", "darwin"):
            code, out, _ = self.run_cli("watch", str(self.root), "--ticks", "1", "-n", "0", "--no-journal")
            self.assertEqual(code, cli.EXIT_CLEAN)
            self.assertIn("polling (inotify is Linux-only)", out)
            code, _, err = self.run_cli("watch", str(self.root), "--realtime", "on", "--ticks", "1", "--no-journal")
            self.assertEqual(code, cli.EXIT_ERROR)
            self.assertIn("Linux-only", err)

    def test_off(self):
        self.run_cli("init", str(self.root))
        _, out, _ = self.run_cli("watch", str(self.root), "--realtime", "off", "--ticks", "1", "-n", "0")
        self.assertIn("(polling,", out)


if __name__ == "__main__":
    unittest.main()
