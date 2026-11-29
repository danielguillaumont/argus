"""Provenance verdicts against synthetic dpkg, pip RECORD and git fixtures."""

import base64
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from test_triage import Base

from argus import cli
from argus.core import diff, snapshot
from argus.provenance import Provenance, rpm
from argus.provenance.dpkg import parse_status
from argus.triage import triage

ELF = b"\x7fELF\x02\x01\x01" + b"\0" * 64
SHELL = b"<?php system($_GET['c']); ?>\n"


def md5(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()  # noqa: S324 - dpkg's own format


class Fixture(unittest.TestCase):
    """A fake system root. ``self.sys`` is the sysroot; the watched root is all of it."""

    def setUp(self):
        self.sys = Path(tempfile.mkdtemp(prefix="argus-prov-"))
        self.root = self.sys
        self.packages: dict[str, tuple[str, dict[str, bytes], dict[str, bytes]]] = {}
        self.state = None
        self.base = None

    def tearDown(self):
        shutil.rmtree(self.sys, ignore_errors=True)

    def put(self, rel: str, data: bytes) -> Path:
        p = self.sys / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p

    def install(self, name, version, files, conffiles=None, write=True, manifest=True):
        """Install (or upgrade) a fake package: files on disk, md5sums, and the status stanza."""
        conffiles = conffiles or {}
        if write:
            for rel, data in {**files, **conffiles}.items():
                self.put(rel, data)
        self.packages[name] = (version, files, conffiles)
        if manifest:
            body = "".join(f"{md5(d)}  {rel}\n" for rel, d in sorted(files.items()))
            self.put(f"var/lib/dpkg/info/{name}.md5sums", body.encode())
        self._status()

    def remove(self, name):
        _, files, conffiles = self.packages.pop(name)
        for rel in {**files, **conffiles}:
            (self.sys / rel).unlink()
        (self.sys / f"var/lib/dpkg/info/{name}.md5sums").unlink()
        self._status()

    def _status(self):
        out = []
        for name, (version, _, conffiles) in sorted(self.packages.items()):
            out += [f"Package: {name}", "Status: install ok installed", f"Version: {version}", "Architecture: amd64"]
            if conffiles:
                out.append("Conffiles:")
                out += [f" /{rel} {md5(d)}" for rel, d in conffiles.items()]
            out.append("")
        self.put("var/lib/dpkg/status", "\n".join(out).encode())

    def seal(self):
        self.base = snapshot(self.root)
        self.state = Provenance.detect(self.root, self.sys).state(self.base)

    def check(self):
        now = snapshot(self.root)
        found = triage(diff(self.base, now), self.base, now, self.root)
        found = Provenance.detect(self.root, self.sys).apply(found, now, self.state)
        return {f.path: f for f in found}


class TestDpkg(Fixture):
    def setUp(self):
        super().setUp()
        self.install("coreutils", "9.4-3", {"usr/bin/ls": ELF + b"ls1", "usr/bin/cat": ELF + b"cat1"})
        self.install("sudo", "1.9.15", {"usr/bin/sudo": ELF + b"sudo"}, {"etc/sudoers": b"root ALL=(ALL) ALL\n"})
        self.put("etc/hostname", b"web1\n")
        self.seal()

    def test_upgrade_is_explained(self):
        self.install("coreutils", "9.4-4", {"usr/bin/ls": ELF + b"ls2", "usr/bin/cat": ELF + b"cat1"})
        found = self.check()
        ls = found["usr/bin/ls"]
        self.assertEqual(ls.severity, "info")
        self.assertEqual(ls.provenance, {"verdict": "explained", "source": "dpkg", "owner": "coreutils 9.4-4"})
        self.assertTrue(ls.reasons[0].startswith("explained: matches dpkg coreutils 9.4-4"))
        self.assertEqual(ls.techniques, [])
        self.assertEqual(found["var/lib/dpkg/status"].severity, "info")
        self.assertEqual(max(f.rank for f in found.values()), 0, {p: f.severity for p, f in found.items()})

    def test_new_package_is_explained(self):
        self.install("nginx", "1.24", {"usr/sbin/nginx": ELF + b"nginx"}, {"etc/nginx/nginx.conf": b"events {}\n"})
        found = self.check()
        self.assertEqual(found["usr/sbin/nginx"].severity, "info")  # a new ELF binary, but dpkg vouches for it
        self.assertEqual(found["etc/nginx/nginx.conf"].severity, "info")
        self.assertEqual(found["var/lib/dpkg/info/nginx.md5sums"].severity, "info")

    def test_tampered_package_file_is_critical(self):
        self.put("usr/bin/ls", ELF + b"trojan")
        f = self.check()["usr/bin/ls"]
        self.assertEqual(f.severity, "critical")
        self.assertIn("no longer matches package coreutils 9.4-3 (dpkg)", f.reasons)
        self.assertIn("T1554", f.techniques)
        self.assertEqual(f.provenance["verdict"], "contradicted")

    def test_forged_manifest_is_critical_and_explains_nothing(self):
        # Attacker swaps ls, then rewrites md5sums to match, without a version bump.
        self.install("coreutils", "9.4-3", {"usr/bin/ls": ELF + b"trojan", "usr/bin/cat": ELF + b"cat1"})
        found = self.check()
        manifest = found["var/lib/dpkg/info/coreutils.md5sums"]
        self.assertEqual(manifest.severity, "critical")
        self.assertEqual(manifest.provenance["verdict"], "forged")
        ls = found["usr/bin/ls"]
        self.assertEqual(ls.severity, "high")
        self.assertTrue(any("can't vouch" in r for r in ls.reasons))

    def test_forged_manifest_outside_root_gets_absolute_path(self):
        self.root = self.sys / "usr"
        self.seal()
        self.install("coreutils", "9.4-3", {"usr/bin/ls": ELF + b"trojan", "usr/bin/cat": ELF + b"cat1"})
        found = self.check()
        forged = [f for f in found.values() if (f.provenance or {}).get("verdict") == "forged"]
        self.assertEqual(len(forged), 1)
        self.assertTrue(forged[0].path.endswith("var/lib/dpkg/info/coreutils.md5sums"))
        self.assertEqual(found["bin/ls"].severity, "high")

    def test_subdirectory_root_maps_to_package_paths(self):
        self.root = self.sys / "usr"
        self.seal()
        self.install("coreutils", "9.4-4", {"usr/bin/ls": ELF + b"ls2", "usr/bin/cat": ELF + b"cat1"})
        self.assertEqual(self.check()["bin/ls"].severity, "info")

    def test_edited_conffile(self):
        self.put("etc/sudoers", b"root ALL=(ALL) ALL\nmallory ALL=(ALL) NOPASSWD: ALL\n")
        f = self.check()["etc/sudoers"]
        self.assertEqual(f.provenance["verdict"], "edited-conffile")
        self.assertIn("config file of sudo 1.9.15, edited since the package installed it", f.reasons)
        self.assertEqual(f.severity, "high")  # the sudoers path rule still stands

    def test_edited_ordinary_conffile_is_medium(self):
        self.install("cron", "3.0", {}, {"etc/crontab.defaults": b"x\n"})
        self.seal()
        self.put("etc/crontab.defaults", b"y\n")
        self.assertEqual(self.check()["etc/crontab.defaults"].severity, "medium")

    def test_deleted_package_file(self):
        (self.sys / "usr/bin/cat").unlink()
        f = self.check()["usr/bin/cat"]
        self.assertEqual(f.severity, "high")
        self.assertEqual(f.provenance["verdict"], "contradicted")

    def test_removed_package_is_explained(self):
        self.remove("coreutils")
        found = self.check()
        self.assertEqual(found["usr/bin/ls"].severity, "info")
        self.assertIn("explained: removed with dpkg coreutils", found["usr/bin/ls"].reasons)

    def test_unowned_file_is_left_to_triage(self):
        self.put("etc/hostname", b"web2\n")
        self.put("usr/bin/.x", ELF)
        found = self.check()
        self.assertIsNone(found["etc/hostname"].provenance)
        self.assertEqual(found["etc/hostname"].severity, "medium")
        self.assertEqual(found["usr/bin/.x"].severity, "high")

    def test_baseline_without_provenance_state(self):
        self.state = None
        self.install("coreutils", "9.4-4", {"usr/bin/ls": ELF + b"ls2", "usr/bin/cat": ELF + b"cat1"})
        self.assertEqual(self.check()["usr/bin/ls"].severity, "info")

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_merged_usr_alias(self):
        shutil.rmtree(self.sys / "usr")
        (self.sys / "usr/bin").mkdir(parents=True)
        os.symlink("usr/bin", self.sys / "bin")
        self.install("dash", "0.5", {"bin/dash": ELF + b"d1"}, write=False)
        self.put("usr/bin/dash", ELF + b"d1")
        self.seal()
        self.install("dash", "0.6", {"bin/dash": ELF + b"d2"}, write=False)
        self.put("usr/bin/dash", ELF + b"d2")
        self.assertEqual(self.check()["usr/bin/dash"].severity, "info")

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_packaged_symlink_is_vouched_by_the_file_list(self):
        self.install("iproute2", "6.1", {"usr/bin/ip": ELF + b"ip"})
        self.put("var/lib/dpkg/info/iproute2.list", b"/usr\n/usr/bin\n/usr/bin/ip\n/usr/sbin/ip\n/usr/sbin/tc\n")
        (self.sys / "usr/sbin").mkdir(parents=True)
        os.symlink("../bin/ip", self.sys / "usr/sbin/ip")
        self.put("usr/sbin/tc", ELF + b"listed, but a regular file: md5sums should have it")
        found = self.check()
        self.assertEqual(found["usr/sbin/ip"].provenance["verdict"], "explained")
        self.assertEqual(found["usr/sbin/ip"].severity, "info")
        self.assertIsNone(found["usr/sbin/tc"].provenance)
        self.assertEqual(found["usr/sbin/tc"].severity, "high")

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_package_enabling_its_own_unit_is_explained(self):
        unit = b"[Service]\nExecStart=/usr/sbin/nginx\n"
        self.install("nginx", "1.24", {"usr/sbin/nginx": ELF + b"nginx", "usr/lib/systemd/system/nginx.service": unit})
        wants = self.sys / "etc/systemd/system/multi-user.target.wants"
        wants.mkdir(parents=True)
        os.symlink("/usr/lib/systemd/system/nginx.service", wants / "nginx.service")
        self.put("var/lib/systemd/deb-systemd-helper-enabled/multi-user.target.wants/nginx.service", b"")
        found = self.check()
        link = found["etc/systemd/system/multi-user.target.wants/nginx.service"]
        self.assertEqual(link.severity, "low")
        self.assertEqual(link.provenance["verdict"], "explained")
        self.assertIn("enables nginx.service, shipped by dpkg nginx 1.24", link.reasons[0])
        state = found["var/lib/systemd/deb-systemd-helper-enabled/multi-user.target.wants/nginx.service"]
        self.assertEqual(state.severity, "low")

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_enabling_an_unchanged_package_unit_is_not_explained(self):
        """sudo didn't change since the baseline, so nothing vouches for whoever enabled its unit."""
        self.install("sudo", "1.9.15", {"usr/bin/sudo": ELF + b"sudo", "usr/lib/systemd/system/sudo.service": b"x"})
        self.seal()
        wants = self.sys / "etc/systemd/system/multi-user.target.wants"
        wants.mkdir(parents=True)
        os.symlink("/usr/lib/systemd/system/sudo.service", wants / "sudo.service")
        self.put("etc/systemd/system/multi-user.target.wants/evil.service", b"[Service]\nExecStart=/tmp/x\n")
        found = self.check()
        self.assertEqual(found["etc/systemd/system/multi-user.target.wants/sudo.service"].severity, "high")
        self.assertEqual(found["etc/systemd/system/multi-user.target.wants/evil.service"].severity, "high")


class TestDpkgCache(Fixture):
    def setUp(self):
        super().setUp()
        self.install("coreutils", "9.4-3", {"usr/bin/ls": ELF + b"ls1"})

    def test_settled_database_is_parsed_once(self):
        from argus.provenance import dpkg

        dpkg._CACHE.clear()
        first = dpkg.Dpkg.load(self.sys)
        self.assertIsNot(dpkg.Dpkg.load(self.sys), first)  # just written: racy, so never cached
        with mock.patch.object(dpkg, "time") as clock:
            clock.time_ns.return_value = time.time_ns() + 10 * 10**9  # read long after the last change
            second = dpkg.Dpkg.load(self.sys)
        self.assertIs(dpkg.Dpkg.load(self.sys), second)

    def test_rewritten_manifest_invalidates(self):
        from argus.provenance import dpkg

        dpkg._CACHE.clear()
        with mock.patch.object(dpkg, "time") as clock:
            clock.time_ns.return_value = time.time_ns() + 10 * 10**9
            cached = dpkg.Dpkg.load(self.sys)
        # The kernel stamps file times from a coarse clock (a few ms). A same-size rewrite inside the
        # same tick as the original write is indistinguishable by stat. A real attacker's rewrite
        # comes after the cache was filled, so let one tick pass, as it would.
        time.sleep(0.05)
        self.install("coreutils", "9.4-3", {"usr/bin/ls": ELF + b"ls2"})
        self.assertIsNot(dpkg.Dpkg.load(self.sys), cached)


class TestStatusParser(unittest.TestCase):
    def test_continuations_and_not_installed(self):
        text = (
            "Package: a\nStatus: install ok installed\nVersion: 1\nConffiles:\n /etc/a 0123\n /etc/b 4567 obsolete\n\n"
            "Package: b\nStatus: deinstall ok config-files\nVersion: 2\n"
        )
        stanzas = parse_status(text)
        self.assertEqual(len(stanzas), 2)
        self.assertEqual(stanzas[0]["Conffiles"].splitlines()[1:], ["/etc/a 0123", "/etc/b 4567 obsolete"])


class TestWheels(Fixture):
    SITE = "venv/lib/python3.12/site-packages"

    def wheel(self, name, version, files):
        di = f"{self.SITE}/{name}-{version}.dist-info"
        rows = []
        for rel, data in files.items():
            self.put(f"{self.SITE}/{rel}", data)
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            rows.append(f"{rel},sha256={digest},{len(data)}")
        rows.append(f"{name}-{version}.dist-info/RECORD,,")
        self.put(f"{di}/RECORD", ("\n".join(rows) + "\n").encode())
        return di

    def setUp(self):
        super().setUp()
        self.old = self.wheel("requests", "2.31.0", {"requests/__init__.py": b"v = '2.31'\n"})
        self.seal()

    def test_pip_upgrade_is_explained(self):
        shutil.rmtree(self.sys / self.old)
        self.wheel("requests", "2.32.0", {"requests/__init__.py": b"v = '2.32'\n"})
        found = self.check()
        self.assertEqual(found[f"{self.SITE}/requests/__init__.py"].severity, "info")
        self.assertEqual(found[f"{self.SITE}/requests-2.32.0.dist-info/RECORD"].severity, "info")
        self.assertEqual(found[f"{self.old}/RECORD"].severity, "info")  # removed with the old wheel
        self.assertEqual(max(f.rank for f in found.values()), 0)

    def test_edited_module_is_critical(self):
        self.put(f"{self.SITE}/requests/__init__.py", b"import os; os.system('id')\n")
        f = self.check()[f"{self.SITE}/requests/__init__.py"]
        self.assertEqual(f.severity, "critical")
        self.assertIn("no longer matches package requests 2.31.0 (python)", f.reasons)

    def test_stray_pth_is_high(self):
        self.put(f"{self.SITE}/zz-init.pth", b"import os\n")
        f = self.check()[f"{self.SITE}/zz-init.pth"]
        self.assertEqual(f.severity, "high")
        self.assertIn("T1546", f.techniques)

    def test_packaged_pth_is_explained(self):
        self.wheel("setuptools", "70", {"distutils-precedence.pth": b"import _distutils_hack\n"})
        self.assertEqual(self.check()[f"{self.SITE}/distutils-precedence.pth"].severity, "info")


@unittest.skipUnless(shutil.which("git"), "needs git")
class TestGit(Fixture):
    def git(self, *args):
        env = dict(
            os.environ,
            GIT_AUTHOR_NAME="t",
            GIT_AUTHOR_EMAIL="t@example.invalid",
            GIT_COMMITTER_NAME="t",
            GIT_COMMITTER_EMAIL="t@example.invalid",
        )
        subprocess.run(["git", "-C", str(self.sys), *args], check=True, capture_output=True, env=env)  # noqa: S603,S607

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def setUp(self):
        super().setUp()
        self.git("init", "-q")
        self.git("config", "core.autocrlf", "false")
        self.put("index.php", b"<?php echo 'v1';\n")
        self.put("lib/util.php", b"<?php function f() {}\n")
        self.commit("v1")
        self.seal()

    def test_deploy_is_explained(self):
        self.put("index.php", b"<?php echo 'v2';\n")
        self.put("lib/new.php", b"<?php // new\n")
        (self.sys / "lib/util.php").unlink()
        self.commit("v2")
        found = self.check()
        for path in ("index.php", "lib/new.php", "lib/util.php"):
            self.assertEqual(found[path].severity, "info", path)
            self.assertEqual(found[path].provenance["source"], "git")

    def test_edit_outside_git_is_high(self):
        self.put("index.php", b"<?php echo 'hotfix';\n")
        f = self.check()["index.php"]
        self.assertEqual(f.severity, "high")
        self.assertEqual(f.provenance["verdict"], "contradicted")

    def test_tracked_file_deleted(self):
        (self.sys / "lib/util.php").unlink()
        self.assertEqual(self.check()["lib/util.php"].severity, "high")

    def test_committed_webshell_is_still_critical(self):
        self.put("lib/cache.php", SHELL)
        self.commit("totally normal")
        f = self.check()["lib/cache.php"]
        self.assertEqual(f.severity, "critical")
        self.assertEqual(f.provenance["verdict"], "explained")
        self.assertIn("T1505.003", f.techniques)

    def test_untracked_file_is_left_to_triage(self):
        self.put("notes.txt", b"hi\n")
        f = self.check()["notes.txt"]
        self.assertIsNone(f.provenance)
        self.assertEqual(f.severity, "low")


class TestRpmParser(unittest.TestCase):
    def test_parse(self):
        text = (
            "/usr/bin/ls\tABCDEF\t\tcoreutils-9.3-1.fc39\t8\n"
            "/etc/login.defs\t0123\tc\tshadow-utils-4.14-1.fc39\t8\n"
            "/usr/share/doc\t\t\tfilesystem-3.18-1\t8\n"
        )
        index = rpm.parse(text)
        self.assertEqual(index["usr/bin/ls"].digest, "abcdef")
        self.assertEqual(index["usr/bin/ls"].package, "coreutils")
        self.assertTrue(index["etc/login.defs"].conffile)
        self.assertNotIn("usr/share/doc", index)


class TestRpmSource(Fixture):
    """The rpm source with the binary stubbed out: the query runs once and feeds verdicts."""

    def setUp(self):
        super().setUp()
        self.put("var/lib/rpm/rpmdb.sqlite", b"")
        self.ls = self.put("usr/bin/ls", ELF + b"ls1")
        self.digest = hashlib.sha256(ELF + b"ls1").hexdigest()

    def run_rpm(self, *args, **kwargs):
        self.calls.append(args[0])
        out = f"/usr/bin/ls\t{self.digest}\t\tcoreutils-9.3-1.fc39\t8\n"
        return subprocess.CompletedProcess(args[0], 0, stdout=out, stderr="")

    def test_rpm_verdicts(self):
        from unittest import mock

        self.calls = []
        with (
            mock.patch("argus.provenance.rpm.shutil.which", return_value="/usr/bin/rpm"),
            mock.patch("argus.provenance.rpm.subprocess.run", side_effect=self.run_rpm),
            mock.patch("argus.provenance.Dpkg.detect", return_value=None),
            mock.patch("argus.provenance._WINDOWS", False),
        ):
            self.seal()
            self.assertEqual(self.state["packages"], {"rpm:coreutils": ["coreutils-9.3-1.fc39", ""]})
            self.put("usr/bin/ls", ELF + b"trojan")
            f = self.check()["usr/bin/ls"]
        self.assertEqual((f.severity, f.provenance["source"]), ("critical", "rpm"))
        self.assertIn("--root", self.calls[0])  # the sysroot isn't /, so rpm is pointed at it


class TestCli(Base):
    def put(self, rel, data: bytes):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    def package(self, version, content: bytes):
        status = f"Package: app\nStatus: install ok installed\nVersion: {version}\n\n"
        self.put("var/lib/dpkg/status", status.encode())
        self.put("var/lib/dpkg/info/app.md5sums", f"{md5(content)}  app/main.py\n".encode())
        self.put("app/main.py", content)

    def test_no_provenance_flag_and_json(self):
        self.package("1", b"v1")
        _, out, _ = self.run_cli("init", str(self.root), "--sysroot", str(self.root))
        self.assertIn("provenance  dpkg (1 packages)", out)
        self.put("app/main.py", b"v2")
        _, out, _ = self.run_cli("scan", str(self.root), "--sysroot", str(self.root), "--json", "--no-journal")
        self.assertEqual(json.loads(out)["findings"][0]["provenance"]["verdict"], "contradicted")
        _, out, _ = self.run_cli("scan", str(self.root), "--no-provenance", "--json", "--no-journal")
        self.assertNotIn("provenance", json.loads(out)["findings"][0])

    def test_explained_summary_line(self):
        self.package("1", b"v1")
        self.run_cli("init", str(self.root), "--sysroot", str(self.root))
        self.package("2", b"v2")
        _, out, _ = self.run_cli("scan", str(self.root), "--sysroot", str(self.root), "--no-journal")
        self.assertIn("3 explained by dpkg (hidden; --show-explained lists them)", out)
        self.assertNotIn("app/main.py", out)
        _, out, _ = self.run_cli(
            "scan", str(self.root), "--sysroot", str(self.root), "--no-journal", "--show-explained"
        )
        self.assertIn("explained: matches dpkg app 2", out)
        code, _, _ = self.run_cli("scan", str(self.root), "--sysroot", str(self.root), "--fail-on", "low")
        self.assertEqual(code, cli.EXIT_CLEAN)

    def test_watch_hides_explained(self):
        self.package("1", b"v1")
        self.run_cli("init", str(self.root), "--sysroot", str(self.root))
        self.package("2", b"v2")
        code, out, _ = self.run_cli(
            "watch", str(self.root), "--sysroot", str(self.root), "--ticks", "1", "-n", "0", "--no-journal"
        )
        self.assertIn("explained by dpkg", out)
        self.assertNotIn("app/main.py", out)


if __name__ == "__main__":
    unittest.main()
