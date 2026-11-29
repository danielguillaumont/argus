import json
import os
import unittest

from test_triage import Base

from argus import attack, cli
from argus.triage import PATH_RULES, SIGNATURES, rule_techniques


class TestGeneratedDocs(unittest.TestCase):
    def test_attack_doc_is_current(self):
        import importlib.util
        from pathlib import Path

        root = Path(__file__).resolve().parent.parent
        spec = importlib.util.spec_from_file_location("gen_attack_doc", root / "tools" / "gen_attack_doc.py")
        gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gen)
        committed = (root / "docs" / "attack-mapping.md").read_text(encoding="utf-8").replace("\r\n", "\n")
        self.assertEqual(committed, gen.render(), "run: python tools/gen_attack_doc.py")


class TestVocabulary(unittest.TestCase):
    def test_every_rule_maps_to_a_known_technique(self):
        for t in rule_techniques():
            self.assertIn(t, attack.TECHNIQUES, t)
        for sig in SIGNATURES:
            self.assertTrue(sig.techniques, f"signature {sig.label!r} has no technique")
        for rule in PATH_RULES:
            for t in rule.techniques:
                self.assertIn(t, attack.TECHNIQUES)

    def test_url(self):
        self.assertEqual(attack.url("T1505.003"), "https://attack.mitre.org/techniques/T1505/003/")
        self.assertEqual(attack.url("T1105"), "https://attack.mitre.org/techniques/T1105/")

    def test_coverage_layer_shape(self):
        layer = attack.coverage_layer(rule_techniques())
        self.assertEqual(layer["versions"]["layer"], "4.5")
        self.assertEqual(layer["domain"], "enterprise-attack")
        ids = {t["techniqueID"] for t in layer["techniques"]}
        self.assertGreaterEqual(len(ids), 25)
        for t in layer["techniques"]:
            self.assertIn(t["tactic"], attack.TECHNIQUES[t["techniqueID"]][1])
            self.assertGreaterEqual(t["score"], 1)


class TestFindingsCarryTechniques(Base):
    def techniques(self, path):
        return self.findings()[path].techniques

    def test_webshell(self):
        self.write("uploads/x.php", "<?php system($_GET['c']); ?>\n")
        self.assertIn("T1505.003", self.techniques("uploads/x.php"))

    def test_timestomp(self):
        self.write("wp-config.php", "<?php // edited\n", mtime=self.base["wp-config.php"].mtime_ns)
        self.assertIn("T1070.006", self.techniques("wp-config.php"))

    def test_persistence_paths(self):
        cases = {
            ".ssh/authorized_keys": "T1098.004",
            "etc/cron.d/backup": "T1053.003",
            "etc/systemd/system/update.service": "T1543.002",
            "etc/systemd/system/update.timer": "T1053.006",
            "etc/sudoers.d/90-admin": "T1548.003",
            "etc/pam.d/sshd": "T1556.003",
            "home/user/.bashrc": "T1546.004",
            "etc/rc.local": "T1037.004",
        }
        for path in cases:
            self.write(path, "x\n")
        found = self.findings()
        for path, technique in cases.items():
            self.assertIn(technique, found[path].techniques, path)
            self.assertEqual(found[path].severity, "high", path)

    def test_ld_preload_is_critical(self):
        self.write("etc/ld.so.preload", "/lib/x.so\n")
        f = self.findings()["etc/ld.so.preload"]
        self.assertEqual((f.severity, f.techniques), ("critical", ["T1574.006"]))

    def test_log_and_history_removal(self):
        self.write("home/user/.bash_history", "ls\n")
        self.base = __import__("argus.core", fromlist=["snapshot"]).snapshot(self.root)
        (self.root / "logs/access.log").unlink()
        (self.root / "home/user/.bash_history").unlink()
        found = self.findings()
        self.assertEqual(found["logs/access.log"].techniques, ["T1070.002"])
        self.assertEqual(found["home/user/.bash_history"].techniques, ["T1070.003"])

    def test_masquerading(self):
        self.write("uploads/avatar.jpg.php", "<?php echo 1;\n")
        (self.root / "uploads/invoice.pdf").rename(self.root / "uploads/invoice.php")
        found = self.findings()
        self.assertIn("T1036.007", found["uploads/avatar.jpg.php"].techniques)
        self.assertIn("T1036.008", found["uploads/invoice.php"].techniques)

    def test_hidden_file(self):
        self.write(".cache/.x", "x")
        self.assertIn("T1564.001", self.techniques(".cache/.x"))

    @unittest.skipIf(os.name == "nt", "POSIX permission bits")
    def test_setuid(self):
        os.chmod(self.root / "index.php", 0o4755)
        self.assertIn("T1548.001", self.techniques("index.php"))

    def test_plain_edit_has_no_technique(self):
        self.write("index.php", "<?php echo 'hello';\n", mtime=self.later("index.php"))
        self.assertEqual(self.techniques("index.php"), [])


class TestOutputs(Base):
    def test_cli_coverage_layer(self):
        code, out, _ = self.run_cli("attack-layer")
        self.assertEqual(code, cli.EXIT_CLEAN)
        self.assertEqual(json.loads(out)["name"], "argus detection coverage")

    def test_layer_from_scan_json(self):
        self.run_cli("init", str(self.root))
        self.write("uploads/x.php", "<?php system($_GET['c']); ?>\n")
        _, out, _ = self.run_cli("scan", str(self.root), "--json", "--no-journal")
        scan = self.tmp / "scan.json"
        scan.write_text(out, encoding="utf-8")
        layer_file = self.tmp / "layer.json"
        code, _, _ = self.run_cli("attack-layer", "--findings", str(scan), "-o", str(layer_file))
        self.assertEqual(code, cli.EXIT_CLEAN)
        ids = {t["techniqueID"] for t in json.loads(layer_file.read_text(encoding="utf-8"))["techniques"]}
        self.assertEqual(ids, {"T1505.003"})

    def test_layer_rejects_bad_input(self):
        bad = self.tmp / "bad.json"
        bad.write_text("[]", encoding="utf-8")
        code, _, err = self.run_cli("attack-layer", "--findings", str(bad))
        self.assertEqual(code, cli.EXIT_ERROR)

    def test_text_sarif_and_html_show_techniques(self):
        self.run_cli("init", str(self.root))
        self.write("uploads/x.php", "<?php system($_GET['c']); ?>\n")
        sarif_path, html_path = self.tmp / "o.sarif", self.tmp / "o.html"
        _, out, _ = self.run_cli(
            "scan", str(self.root), "--no-journal", "--sarif", str(sarif_path), "--report", str(html_path)
        )
        self.assertIn("ATT&CK T1505.003", out)
        result = json.loads(sarif_path.read_text(encoding="utf-8"))["runs"][0]["results"][0]
        self.assertIn("attack.t1505.003", result["properties"]["tags"])
        self.assertIn("https://attack.mitre.org/techniques/T1505/003/", html_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
