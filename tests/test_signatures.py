"""Phase 4: SSH-signed baselines, the heartbeat dead-man's switch, and journal witnesses."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import unittest
from datetime import datetime, timedelta
from unittest import mock

from test_triage import Base

from argus import cli, journal, sshsig
from argus.seal import load_key


def _can_sign() -> bool:
    return bool(shutil.which("ssh-keygen")) and sshsig.available()


class Keys(Base):
    def keypair(self, name, principal):
        key = self.tmp / name
        subprocess.run(  # noqa: S603,S607
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", principal, "-f", str(key)],
            check=True,
            capture_output=True,
        )
        return key

    def setUp(self):
        super().setUp()
        self.key = self.keypair("ops_key", "ops@example.invalid")
        self.allowed = self.tmp / "allowed_signers"
        pub = (self.tmp / "ops_key.pub").read_text(encoding="utf-8").strip()
        self.allowed.write_text(f'ops@example.invalid namespaces="argus-baseline" {pub}\n', encoding="utf-8")
        self.bpath = self.root / ".argus" / "baseline.json"

    def scan(self, *extra):
        return self.run_cli("scan", str(self.root), "--no-journal", "--allowed-signers", str(self.allowed), *extra)


@unittest.skipUnless(_can_sign(), "needs ssh-keygen with -Y (OpenSSH 8.0+)")
class TestSignedBaseline(Keys):
    def setUp(self):
        super().setUp()
        code, out, err = self.run_cli("init", str(self.root), "--sign-key", str(self.key))
        self.assertEqual(code, cli.EXIT_CLEAN, err)
        self.assertIn("signature", out)

    def test_signed_baseline_verifies(self):
        self.assertTrue(sshsig.sig_path(self.bpath).exists())
        code, _, err = self.scan()
        self.assertEqual(code, cli.EXIT_CLEAN, err)
        code, out, _ = self.run_cli("verify", str(self.root), "--allowed-signers", str(self.allowed))
        self.assertEqual(code, cli.EXIT_CLEAN)
        self.assertIn("signed by ops@example.invalid", out)

    def test_reseal_by_root_on_the_box_is_refused(self):
        # The attacker has ARGUS_KEY (they're root here) but not the SSH private key.
        self.write("uploads/x.php", "<?php system($_GET['c']); ?>\n")
        old_sig = sshsig.sig_path(self.bpath).read_bytes()
        self.run_cli("init", str(self.root), "--force", "--no-journal")
        code, _, err = self.scan()
        self.assertEqual(code, cli.EXIT_HERMES)
        self.assertIn("not SSH-signed", err)
        sshsig.sig_path(self.bpath).write_bytes(old_sig)  # ...and putting the old signature back
        code, _, err = self.scan()
        self.assertEqual(code, cli.EXIT_HERMES)
        self.assertIn("does not verify", err)

    def test_tampered_signature_is_refused(self):
        sig = sshsig.sig_path(self.bpath)
        lines = sig.read_text(encoding="ascii").splitlines()
        body = lines[3]
        lines[3] = body[:10] + ("A" if body[10] != "A" else "B") + body[11:]
        sig.write_text("\n".join(lines) + "\n", encoding="ascii")
        code, _, _ = self.scan()
        self.assertEqual(code, cli.EXIT_HERMES)

    def test_stranger_key_is_refused(self):
        stranger = self.keypair("stranger", "mallory@example.invalid")
        self.run_cli("sign", str(self.root), "--sign-key", str(stranger))
        code, _, err = self.scan()
        self.assertEqual(code, cli.EXIT_HERMES)
        self.assertIn("not from any key", err)

    def test_env_allowed_signers(self):
        self.run_cli("init", str(self.root), "--force", "--no-journal")  # unsigned now
        with mock.patch.dict(os.environ, {"ARGUS_ALLOWED_SIGNERS": str(self.allowed)}):
            code, _, _ = self.run_cli("scan", str(self.root), "--no-journal")
        self.assertEqual(code, cli.EXIT_HERMES)

    def test_accept_needs_and_uses_the_sign_key(self):
        self.write("about.html", "<h1>new</h1>\n")
        code, _, err = self.run_cli("accept", str(self.root), "about.html")
        self.assertEqual(code, cli.EXIT_ERROR)
        self.assertIn("--sign-key", err)
        code, _, err = self.run_cli("accept", str(self.root), "about.html", "--sign-key", str(self.key))
        self.assertEqual(code, cli.EXIT_CLEAN, err)
        self.assertEqual(self.scan()[0], cli.EXIT_CLEAN)

    def test_sign_command_on_another_machine(self):
        self.run_cli("init", str(self.root), "--force", "--no-journal")
        with mock.patch.dict(os.environ, {"ARGUS_HOME": str(self.tmp / "laptop")}):  # no sealing key here
            code, out, err = self.run_cli("sign", str(self.root), "--sign-key", str(self.key))
        self.assertEqual(code, cli.EXIT_CLEAN, err)
        self.assertIn("HMAC seal not checked", out)
        self.assertEqual(self.scan()[0], cli.EXIT_CLEAN)

    def test_watch_rechecks_the_signature(self):
        def tamper(_seconds):
            sshsig.sig_path(self.bpath).unlink(missing_ok=True)

        with mock.patch("argus.cli.time.sleep", tamper):
            code, _, err = self.run_cli(
                "watch", str(self.root), "--allowed-signers", str(self.allowed),
                "--ticks", "3", "-n", "0", "--deep-every", "1", "--realtime", "off",
            )  # fmt: skip
        self.assertEqual(code, cli.EXIT_HERMES)


class TestSignatureErrors(Keys):
    def test_missing_allowed_signers_file(self):
        self.run_cli("init", str(self.root))
        code, _, err = self.run_cli("scan", str(self.root), "--allowed-signers", str(self.tmp / "nope"))
        self.assertEqual(code, cli.EXIT_ERROR)
        self.assertIn("not found", err)

    def test_missing_ssh_keygen(self):
        self.run_cli("init", str(self.root))
        with mock.patch.dict(os.environ, {"ARGUS_SSH_KEYGEN": str(self.tmp / "no-such-binary")}):
            code, _, err = self.run_cli("sign", str(self.root), "--sign-key", str(self.key))
        self.assertEqual(code, cli.EXIT_ERROR)

    def test_sign_without_baseline(self):
        code, _, err = self.run_cli("sign", str(self.root), "--sign-key", str(self.key))
        self.assertEqual(code, cli.EXIT_ERROR)
        self.assertIn("no baseline", err)

    def setUp(self):
        if not shutil.which("ssh-keygen"):
            self.skipTest("needs ssh-keygen")
        super().setUp()


class Later(datetime):
    """Two hours from now: what the clock says when nobody has scanned for a while."""

    @classmethod
    def now(cls, tz=None):
        return datetime.now(tz) + timedelta(hours=2)


class TestHeartbeat(Base):
    def test_fresh(self):
        self.run_cli("init", str(self.root))
        self.run_cli("scan", str(self.root))
        code, out, _ = self.run_cli("heartbeat", str(self.root), "--max-age", "1h")
        self.assertEqual(code, cli.EXIT_CLEAN)
        self.assertIn("last scan", out)

    def test_stale_fires_the_hook(self):
        self.run_cli("init", str(self.root))
        sink = self.tmp / "hb.json"
        hook = (
            f'"{sys.executable}" -c "import sys,shutil; shutil.copyfileobj(sys.stdin, open(sys.argv[1], \'w\'))"'
            f' "{sink}"'
        )
        with mock.patch("argus.cli.datetime", Later):
            code, out, _ = self.run_cli("heartbeat", str(self.root), "--max-age", "30m", "--on-drift", hook)
        self.assertEqual(code, cli.EXIT_DRIFT)
        self.assertIn("STALE", out)
        payload = json.loads(sink.read_text(encoding="utf-8"))["heartbeat"]
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["last_event"], "init")
        self.assertGreater(payload["age_seconds"], 7000)

    def test_never_scanned(self):
        self.run_cli("init", str(self.root), "--no-journal")
        code, out, _ = self.run_cli("heartbeat", str(self.root), "--json")
        self.assertEqual(code, cli.EXIT_DRIFT)
        self.assertIsNone(json.loads(out)["heartbeat"]["last"])

    def test_broken_journal_is_tampering(self):
        self.run_cli("init", str(self.root))
        self.run_cli("scan", str(self.root))
        jpath = self.root / ".argus" / "journal.jsonl"
        lines = jpath.read_text(encoding="utf-8").splitlines()
        jpath.write_text(lines[1] + "\n", encoding="utf-8")
        self.assertEqual(self.run_cli("heartbeat", str(self.root))[0], cli.EXIT_HERMES)

    def test_quiet_watch_writes_alive(self):
        self.run_cli("init", str(self.root), "--no-journal")
        self.run_cli("watch", str(self.root), "--ticks", "1", "-n", "0", "--realtime", "off")
        entries, _ = journal.verify(self.root / ".argus" / "journal.jsonl", load_key())
        self.assertEqual(entries[-1]["event"], "alive")
        self.assertEqual(self.run_cli("heartbeat", str(self.root))[0], cli.EXIT_CLEAN)

    def test_durations(self):
        self.assertEqual(cli._duration("90"), 90)
        self.assertEqual(cli._duration("15m"), 900)
        self.assertEqual(cli._duration("2d"), 172800)
        with self.assertRaises(argparse.ArgumentTypeError):
            cli._duration("soon")
        with self.assertRaises(argparse.ArgumentTypeError):
            cli._duration("0")
        self.assertEqual(cli._ago(5400), "1.5h")


class TestWitness(Base):
    def journal_file(self):
        return self.root / ".argus" / "journal.jsonl"

    def setUp(self):
        super().setUp()
        self.run_cli("init", str(self.root))
        self.run_cli("scan", str(self.root))
        self.run_cli("scan", str(self.root))
        code, out, _ = self.run_cli("witness", str(self.root))
        self.assertEqual(code, cli.EXIT_CLEAN)
        self.head = out.strip()

    def test_head_format_and_verify(self):
        count, mac = self.head.split(":")
        self.assertEqual(count, "3")
        self.assertEqual(len(mac), 64)
        self.run_cli("scan", str(self.root))  # the journal keeps growing: still consistent
        code, out, _ = self.run_cli("verify", str(self.root), "--witness", self.head)
        self.assertEqual(code, cli.EXIT_CLEAN)
        self.assertIn("witnessed head 3", out)

    def test_truncation_is_caught(self):
        lines = self.journal_file().read_text(encoding="utf-8").splitlines()
        self.journal_file().write_text("\n".join(lines[:2]) + "\n", encoding="utf-8")
        self.assertEqual(self.run_cli("verify", str(self.root))[0], cli.EXIT_CLEAN)  # the chain alone can't tell
        code, _, err = self.run_cli("verify", str(self.root), "--witness", self.head)
        self.assertEqual(code, cli.EXIT_HERMES)
        self.assertIn("truncated", err)

    def test_rewritten_journal_is_caught(self):
        # Someone holding the key rebuilds the whole chain without the scans.
        self.journal_file().unlink()
        for _ in range(3):
            journal.append(self.journal_file(), load_key(), "scan", changes=0)
        code, _, err = self.run_cli("verify", str(self.root), "--witness", self.head)
        self.assertEqual(code, cli.EXIT_HERMES)
        self.assertIn("rewritten", err)

    def test_bad_witness_string(self):
        self.assertIn("not <count>", journal.check_witness([], "nonsense"))
        self.assertIsNone(journal.check_witness([], journal.head([])))

    def test_post(self):
        seen = {}

        class Resp:
            status = 201

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake_urlopen(req, timeout):
            seen["body"] = json.loads(req.data)
            return Resp()

        with mock.patch("urllib.request.urlopen", fake_urlopen):
            code, _, _ = self.run_cli("witness", str(self.root), "--post", "https://witness.example.invalid/argus")
        self.assertEqual(code, cli.EXIT_CLEAN)
        self.assertEqual(seen["body"]["entries"], 3)
        code, _, err = self.run_cli("witness", str(self.root), "--post", "file:///etc/passwd")
        self.assertEqual(code, cli.EXIT_ERROR)

    def test_post_failure(self):
        def boom(req, timeout):
            raise OSError("connection refused")

        with mock.patch("urllib.request.urlopen", boom):
            code, _, err = self.run_cli("witness", str(self.root), "--post", "https://witness.example.invalid/")
        self.assertEqual(code, cli.EXIT_ERROR)
        self.assertIn("failed", err)


if __name__ == "__main__":
    unittest.main()
