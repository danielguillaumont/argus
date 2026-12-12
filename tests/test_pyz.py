"""argus.pyz: the one-file build runs on its own and rebuilds byte for byte."""

import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import build_pyz  # noqa: E402

from argus import __version__  # noqa: E402


class TestPyz(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name)
        cls.pyz = cls.dir / "argus.pyz"
        cls.digest = build_pyz.build(cls.pyz)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_pyz(self, *args):
        # -I: isolated, so the checkout's own argus package can't stand in for the one in the zip.
        return subprocess.run(
            [sys.executable, "-I", str(self.pyz), *args], capture_output=True, text=True, cwd=self.dir, timeout=120
        )

    def test_rebuilds_byte_for_byte(self):
        again = self.dir / "again.pyz"
        self.assertEqual(build_pyz.build(again), self.digest)
        self.assertEqual(again.read_bytes(), self.pyz.read_bytes())

    def test_holds_the_package_and_nothing_else(self):
        names = zipfile.ZipFile(self.pyz).namelist()
        self.assertEqual(names[0], "__main__.py")
        self.assertIn("argus/cli.py", names)
        self.assertIn("argus/provenance/__init__.py", names)
        self.assertTrue(all(n == "__main__.py" or n.startswith("argus/") for n in names), names)
        self.assertFalse([n for n in names if "__pycache__" in n or not n.endswith(".py")])
        self.assertTrue(self.pyz.read_bytes().startswith(b"#!/usr/bin/env python3\n"))

    def test_runs_on_its_own(self):
        r = self.run_pyz("--version")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), f"argus {__version__}")

    def test_demo_and_hunt_run_from_the_zip(self):
        demo = self.run_pyz("demo", "--fast")
        self.assertEqual(demo.returncode, 0, demo.stderr[-2000:])
        self.assertIn("HERMES WAS HERE", demo.stdout + demo.stderr)
        tree = self.dir / "tree"
        (tree / "tmp").mkdir(parents=True)
        (tree / "tmp" / "x.php").write_text("<?php system($_GET['c']); ?>\n")
        hunt = self.run_pyz("hunt", str(tree), "--sysroot", str(tree), "--no-processes", "--json")
        self.assertEqual(hunt.returncode, 2, hunt.stderr)
        self.assertIn("tmp/x.php", hunt.stdout)


if __name__ == "__main__":
    unittest.main()
