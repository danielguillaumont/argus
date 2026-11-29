"""Phase 7: the explainer page's generated parts are fresh, and the sample report shows the demo."""

import contextlib
import io
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import render_site  # noqa: E402


class TestSite(unittest.TestCase):
    def test_generated_parts_are_fresh(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = render_site.main(["--check"])
        self.assertEqual(code, 0, out.getvalue())

    def test_sample_report_shows_the_break_in(self):
        report = (ROOT / "docs" / "sample-report.html").read_text(encoding="utf-8")
        for path in ("uploads/avatar.jpg.php", "wp-config.php", ".cache/.update.sh", "lib/libcache.so"):
            self.assertIn(path, report)
        self.assertIn("/srv/www", report)
        self.assertNotIn("argus-site-", report)  # no temp paths leak into the published page

    def test_coverage_lists_every_rule_technique(self):
        page = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        from argus.triage import rule_techniques

        for tid in set(rule_techniques()):
            self.assertIn(f">{tid}</a>", page)


if __name__ == "__main__":
    unittest.main()
