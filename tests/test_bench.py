"""The benchmark corpus is deterministic, so its headline numbers are tested like any other behaviour.

If a triage change makes argus miss a planted attack, rank it below the noise, or start flagging
ordinary churn as high, this fails before the README can claim otherwise.
"""

import json
import os
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "bench"))

import run  # noqa: E402
from corpus import ATTACKS  # noqa: E402


class TestCorpus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = run.corpus()

    def test_every_attack_is_high_or_worse(self):
        missed = [r["attack"] for r in self.c["rows"] if not r["detected"] and not r["blocked"]]
        self.assertEqual(missed, [])

    def test_every_attack_carries_its_technique(self):
        wrong = [r["attack"] for r in self.c["rows"] if not r["technique_matched"] and not r["blocked"]]
        self.assertEqual(wrong, [])

    def test_no_fixture_was_blocked(self):
        if self.c["blocked"] and os.name == "nt":
            self.skipTest(
                f"antivirus deleted or locked inert fixtures before argus could read them: {self.c['blocked']}"
            )
        self.assertEqual(self.c["blocked"], [])

    def test_attacks_rank_above_the_churn(self):
        # Every planted attack sits in the top N of the output, where N is the number of attacks plus
        # the one benign change flagged by design (an edited .htaccess).
        self.assertLessEqual(self.c["worst_rank"], self.c["attacks"] + 1)
        self.assertGreater(self.c["findings"], 10 * self.c["attacks"])

    def test_benign_churn_stays_quiet(self):
        self.assertEqual(self.c["benign_high_paths"], ["srv/www/site0/.htaccess"])

    def test_attack_list_matches_platform(self):
        expected = len(ATTACKS) - (os.name == "nt") * sum(a.posix_only for a in ATTACKS) - len(self.c["blocked"])
        self.assertEqual(self.c["attacks"], expected)


class TestPublishedNumbers(unittest.TestCase):
    """The README block and bench/results must agree, and the corpus part must match a fresh run."""

    def setUp(self):
        if not (run.RESULTS / "bench.json").exists():
            self.skipTest("bench/results/bench.json not generated yet")
        self.saved = run.load_results()

    def test_readme_block_is_fresh(self):
        text = run.README.read_text(encoding="utf-8")
        block = text[text.index(run.START) : text.index(run.END) + len(run.END)]
        self.assertEqual(block, run.render(self.saved), "run: python bench/run.py --write-readme")

    def lookup(self, path):
        value = self.saved
        for part in path.split("."):
            value = value[int(part)] if isinstance(value, list) else value[part]
        return value

    def test_site_numbers_match_the_results(self):
        """The site and its share card mark every number they quote with data-bench="path.into.results"."""
        for name, at_least in (("docs/index.html", 16), ("tools/social-card.html", 9)):
            page = (run.ROOT / name).read_text(encoding="utf-8")
            quoted = re.findall(r'data-bench="([\w.]+)">([^<]*)<', page)
            self.assertGreaterEqual(len(quoted), at_least, name)
            for path, shown in quoted:
                value = self.lookup(path)
                self.assertEqual(shown, str(value), f"{name} shows {shown} for {path}, results say {value}")

    def test_hunt_meets_its_bar(self):
        """Phase 8: every planted file high or worse, live and from outside; at most 3 other highs."""
        h = self.saved.get("hunt")
        if not h:
            self.skipTest("bench/results/hunt.json not generated yet (bench/hunt.py, in a container)")
        n = len(h["attacks"])
        self.assertEqual(h["argus"]["found"], n, h["argus"]["severities"])
        self.assertEqual(h["offline"]["found"], n, h["offline"]["severities"])
        self.assertLessEqual(len(h["argus"]["false_high"]), 3, h["argus"]["false_high"])
        self.assertLessEqual(len(h["argus_no_window"]["false_high"]), 3, h["argus_no_window"]["false_high"])

    def test_container_hunt_meets_its_bar(self):
        """Phases 10 and 11: every plant high or worse, at most 2 other highs, the container left as it was."""
        for key in ("container", "container_alpine"):
            c = self.saved.get(key)
            if not c:
                self.skipTest(f"bench/results/{key.replace('_', '-')}.json not generated yet (bench/container.py)")
            with self.subTest(key):
                self.assertEqual(c["argus"]["found"], c["n"], c["argus"]["severities"])
                self.assertLessEqual(c["argus"]["false_high_count"], 2, c["argus"]["false_high"])
                self.assertTrue(c["container_untouched"], c["diff_changed_during_hunt"])

    def test_share_card_draws_the_results(self):
        """The card's race is static, so its bar and pin positions are checked against the ranks too."""
        card = (run.ROOT / "tools" / "social-card.html").read_text(encoding="utf-8")
        total = self.lookup("headtohead.aide.reported")
        aide = card.split('class="lane them"', 1)[1].split('class="lane us"', 1)[0]
        pins = [float(x) for x in re.findall(r'class="pin" style="left:([\d.]+)%"', aide)]
        self.assertEqual(pins, [round(100 * r / total, 2) for r in self.lookup("headtohead.aide.ranks")])
        fill = float(re.search(r"\.us \.fill \{ width: ([\d.]+)%", card).group(1))
        self.assertEqual(fill, round(100 * self.lookup("headtohead.argus.shown") / total, 2))

    def test_saved_corpus_matches_a_fresh_run(self):
        if os.name == "nt":
            self.skipTest("published numbers come from Linux (includes the setuid attack)")
        fresh = run.corpus()
        self.assertEqual(json.dumps(fresh, sort_keys=True), json.dumps(self.saved["corpus"], sort_keys=True))


if __name__ == "__main__":
    unittest.main()
