"""Phase 6: evidence packs round-trip through `argus verify --evidence`, and tampering is caught."""

import hashlib
import json
import os
import unittest
import zipfile
from datetime import datetime, timezone

from test_signatures import Keys, _can_sign
from test_triage import Base

from argus import cli, evidence


def rewrite(src, dst, change=None, add=None, drop=()):
    """Copy a zip, replacing, adding or dropping members."""
    change, add = change or {}, add or {}
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w") as zout:
        for name in zin.namelist():
            if name in drop:
                continue
            zout.writestr(name, change.get(name, zin.read(name)))
        for name, data in add.items():
            zout.writestr(name, data)


class Pack(Base):
    def setUp(self):
        super().setUp()
        self.run_cli("init", str(self.root))
        self.run_cli("scan", str(self.root))
        self.write("uploads/thumb.php", "<?php system($_GET['c']); ?>\n")
        self.zip = self.tmp / "pack.zip"

    def make(self, *extra):
        code, out, err = self.run_cli("evidence", str(self.root), "-o", str(self.zip), *extra)
        self.assertEqual(code, cli.EXIT_CLEAN, err)
        return out

    def verify(self, path=None, *extra):
        return self.run_cli("verify", "--evidence", str(path or self.zip), *extra)


class TestEvidence(Pack):
    def test_round_trip(self):
        out = self.make()
        self.assertIn("witness 3:", out)
        code, out, err = self.verify()
        self.assertEqual(code, cli.EXIT_CLEAN, err)
        self.assertIn("all 10 files match MANIFEST.sha256", out)
        self.assertIn("manifest HMAC verifies", out)
        self.assertIn("baseline seal intact", out)
        self.assertIn("journal chain intact (3 entries", out)

    def test_extracted_pack_verifies_with_plain_verify(self):
        """The plan's acceptance criterion: `argus verify` works on the extracted pack."""
        self.make()
        out_dir = self.tmp / "extracted"
        with zipfile.ZipFile(self.zip) as zf:
            zf.extractall(out_dir)
            head = json.loads(zf.read("pack.json"))["journal"]["head"]
        code, out, err = self.run_cli("verify", "-b", str(out_dir / "baseline" / "baseline.json"), "--witness", head)
        self.assertEqual(code, cli.EXIT_CLEAN, err)
        self.assertIn("baseline seal intact", out)
        self.assertIn("journal chain intact (3 entries)", out)
        self.assertIn("journal still holds the witnessed head 3", out)

    def test_contents(self):
        self.make()
        with zipfile.ZipFile(self.zip) as zf:
            names = set(zf.namelist())
            pack = json.loads(zf.read("pack.json"))
            manifest = zf.read("MANIFEST.sha256").decode()
            findings = json.loads(zf.read("scan/findings.json"))
            ecs = [json.loads(line) for line in zf.read("scan/findings.ecs.ndjson").decode().splitlines()]
            controls = zf.read("controls.md").decode()
            verify_md = zf.read("VERIFY.md").decode()
            for line in manifest.splitlines():  # `sha256sum -c` format
                digest, name = line.split("  ", 1)
                self.assertEqual(hashlib.sha256(zf.read(name)).hexdigest(), digest)
        for name in ("baseline/baseline.json", "baseline/journal.jsonl", "scan/report.html", "scan/findings.sarif",
                     "scan/attack-layer.json", "VERIFY.md", "controls.md", "MANIFEST.sha256.mac"):  # fmt: skip
            self.assertIn(name, names)
        self.assertEqual(pack["format"], "argus-evidence/1")
        self.assertEqual(pack["scan"]["worst"], "critical")
        self.assertEqual(pack["scan"]["by_severity"], {"critical": 1})
        self.assertEqual(pack["cadence"]["checks"], 2)  # the earlier scan, and the one the pack ran
        self.assertEqual(findings["findings"][0]["path"], "uploads/thumb.php")
        self.assertEqual(ecs[0]["event"]["action"], "file-added")
        for control in ("11.5.2", "10.3.4", "10.7.2", "SI-7(1)", "SI-7(2)", "SI-7(6)", "SI-7(8)", "AU-9(3)",
                        "CC7.1", "164.312(c)"):  # fmt: skip
            self.assertIn(control, controls)
        self.assertIn(pack["journal"]["head"], verify_md)

    def test_edited_file_is_caught(self):
        self.make()
        bad = self.tmp / "bad.zip"
        rewrite(self.zip, bad, change={"scan/findings.json": b'{"findings": []}'})
        code, _, err = self.verify(bad)
        self.assertEqual(code, cli.EXIT_HERMES)
        self.assertIn("scan/findings.json does not match the manifest", err)

    def test_rebuilt_manifest_fails_the_mac(self):
        """An attacker who edits a file *and* recomputes the hash list still can't produce the MAC."""
        self.make()
        with zipfile.ZipFile(self.zip) as zf:
            files = {n: zf.read(n) for n in zf.namelist() if not n.startswith("MANIFEST")}
            mac = zf.read("MANIFEST.sha256.mac")
        files["scan/findings.json"] = b'{"findings": []}'
        manifest = "".join(f"{hashlib.sha256(d).hexdigest()}  {n}\n" for n, d in sorted(files.items()))
        bad = self.tmp / "bad.zip"
        rewrite(self.zip, bad, change={"scan/findings.json": files["scan/findings.json"],
                                       "MANIFEST.sha256": manifest.encode(), "MANIFEST.sha256.mac": mac})  # fmt: skip
        code, _, err = self.verify(bad)
        self.assertEqual(code, cli.EXIT_HERMES)
        self.assertIn("HMAC does not verify", err)

    def test_extra_or_missing_files_are_caught(self):
        self.make()
        extra = self.tmp / "extra.zip"
        rewrite(self.zip, extra, add={"scan/innocent.txt": b"nothing to see"})
        code, _, err = self.verify(extra)
        self.assertEqual(code, cli.EXIT_HERMES)
        self.assertIn("scan/innocent.txt", err)
        missing = self.tmp / "missing.zip"
        rewrite(self.zip, missing, drop={"baseline/journal.jsonl"})
        code, _, err = self.verify(missing)
        self.assertEqual(code, cli.EXIT_HERMES)
        self.assertIn("missing from the pack", err)

    def test_wrong_key(self):
        self.make()
        os.environ["ARGUS_KEY"] = "a-different-key-entirely"
        code, _, err = self.verify()
        self.assertEqual(code, cli.EXIT_HERMES)
        self.assertIn("wrong key", err)

    def test_without_a_key_says_what_it_could_not_check(self):
        self.make()
        os.environ["ARGUS_HOME"] = str(self.tmp / "auditor")
        code, out, _ = self.verify()
        self.assertEqual(code, cli.EXIT_CLEAN)
        self.assertIn("all 10 files match", out)
        self.assertIn("not checked (needs the argus key", out)
        self.assertIn("proves little", out)

    def test_refuses_a_tampered_baseline(self):
        b = self.root / ".argus" / "baseline.json"
        b.write_text(b.read_text().replace("index.php", "index.phx"))
        code, _, err = self.run_cli("evidence", str(self.root), "-o", str(self.zip))
        self.assertEqual(code, cli.EXIT_HERMES)
        self.assertFalse(self.zip.exists())

    def test_not_a_zip(self):
        bogus = self.tmp / "bogus.zip"
        bogus.write_text("nope")
        code, _, err = self.verify(bogus)
        self.assertEqual(code, cli.EXIT_ERROR)
        self.assertIn("not a readable evidence pack", err)


class TestCadence(unittest.TestCase):
    def test_gaps_and_recent_checks(self):
        now = datetime(2026, 11, 29, tzinfo=timezone.utc)
        entries = [
            {"ts": "2026-09-01T00:00:00Z", "event": "init"},
            {"ts": "2026-09-01T01:00:00Z", "event": "scan"},
            {"ts": "2026-11-20T00:00:00Z", "event": "alive"},
            {"ts": "2026-11-28T00:00:00Z", "event": "watch"},
            {"ts": "2026-11-28T06:00:00Z", "event": "accept"},
        ]
        c = evidence.cadence(entries, now)
        self.assertEqual(c["checks"], 3)
        self.assertEqual(c["checks_last_30d"], 2)
        self.assertEqual(c["first"], "2026-09-01T01:00:00Z")
        self.assertEqual(c["longest_gap_hours"], 1919.0)
        self.assertIsNone(evidence.cadence([], now)["longest_gap_hours"])


@unittest.skipUnless(_can_sign(), "needs ssh-keygen with -Y (OpenSSH 8.0+)")
class TestSignedEvidence(Keys):
    def setUp(self):
        super().setUp()
        pub = (self.tmp / "ops_key.pub").read_text(encoding="utf-8").strip()
        self.allowed.write_text(f'ops@example.invalid namespaces="argus-baseline,argus-evidence" {pub}\n')
        self.run_cli("init", str(self.root), "--sign-key", str(self.key))
        self.zip = self.tmp / "pack.zip"

    def test_signed_pack(self):
        code, _, err = self.run_cli("evidence", str(self.root), "-o", str(self.zip), "--sign-key", str(self.key),
                                    "--allowed-signers", str(self.allowed))  # fmt: skip
        self.assertEqual(code, cli.EXIT_CLEAN, err)
        code, out, err = self.run_cli("verify", "--evidence", str(self.zip), "--allowed-signers", str(self.allowed))
        self.assertEqual(code, cli.EXIT_CLEAN, err)
        self.assertIn("manifest SSH signature verifies: signed by ops@example.invalid", out)
        self.assertIn("baseline SSH signature verifies: signed by ops@example.invalid", out)

    def test_a_baseline_signature_is_not_an_evidence_signature(self):
        """Namespaces keep the two apart: a key trusted only for baselines can't vouch for a pack."""
        self.run_cli("evidence", str(self.root), "-o", str(self.zip), "--sign-key", str(self.key))
        pub = (self.tmp / "ops_key.pub").read_text(encoding="utf-8").strip()
        self.allowed.write_text(f'ops@example.invalid namespaces="argus-baseline" {pub}\n')
        code, _, err = self.run_cli("verify", "--evidence", str(self.zip), "--allowed-signers", str(self.allowed))
        self.assertEqual(code, cli.EXIT_HERMES)


if __name__ == "__main__":
    unittest.main()
