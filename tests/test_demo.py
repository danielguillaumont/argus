"""Phase 7: `argus demo` tells the whole story and leaves nothing behind."""

import contextlib
import io
import os
import re
import tempfile
import unittest
from pathlib import Path

from argus import cli, demo


class TestDemo(unittest.TestCase):
    def run_demo(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["demo", "--fast", *argv])
        return code, out.getvalue(), err.getvalue()

    def test_the_story_plays_out(self):
        before = os.environ.get("ARGUS_HOME")
        code, out, err = self.run_demo("--no-report")
        self.assertEqual(code, 0, out + err)
        for step in range(1, 6):
            self.assertIn(f"[{step}/5]", out)
        self.assertRegex(out, r"CRITICAL\s+\+ added\s+uploads/avatar\.jpg\.php")
        self.assertRegex(out, r"CRITICAL\s+~ modified\s+wp-config\.php")
        self.assertRegex(out, r"INFO\s+~ modified\s+logs/error\.log")
        self.assertIn("HERMES WAS HERE", err)
        self.assertIn("seal_broken", out)
        self.assertIn("chain intact", out)
        self.assertEqual(os.environ.get("ARGUS_HOME"), before)

    def test_report_is_written_where_asked(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "r.html"
            code, out, _ = self.run_demo("--report", str(report))
            self.assertEqual(code, 0)
            self.assertIn("<html", report.read_text(encoding="utf-8").lower())
            # The tail names the report. Compare resolved paths: Windows runners give TEMP as an 8.3
            # short path (RUNNER~1), and argus prints the long form.
            shown = [ln.split("report:", 1)[1].strip() for ln in out.splitlines() if "report:" in ln]
            self.assertEqual([Path(p).resolve() for p in shown], [report.resolve()])

    def test_attacks_and_churn_are_inert(self):
        """Every fixture is text with documentation-range IPs, per the project's safety rules."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            demo.healthy_site(root)
            for _, act in demo.ATTACKS + demo.CHURN:
                act(root)
            text = "".join(p.read_text(encoding="utf-8") for p in root.rglob("*") if p.is_file())
        for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
            self.assertTrue(ip.startswith(("198.51.100.", "203.0.113.")), ip)


if __name__ == "__main__":
    unittest.main()
