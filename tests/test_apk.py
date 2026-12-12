"""Alpine: apk's installed database, busybox's applet links, and hunt and scan on an Alpine root."""

import base64
import hashlib
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from test_provenance import ELF, SHELL

from argus import hunt
from argus.core import diff, snapshot
from argus.provenance import Provenance
from argus.provenance.apk import Apk, parse
from argus.triage import triage

POSIX = os.name == "posix"


def q1(data: bytes) -> str:
    return "Q1" + base64.b64encode(hashlib.sha1(data).digest()).decode()  # noqa: S324 - apk's own format


class AlpineFixture(unittest.TestCase):
    """A small Alpine root: busybox (with applet links), musl, alpine-baselayout, nginx."""

    def setUp(self):
        self.sys = Path(tempfile.mkdtemp(prefix="argus-apk-"))
        self.packages: dict[str, tuple[str, dict, dict]] = {}
        self.install(
            "busybox",
            "1.37.0-r14",
            {"bin/busybox": ELF + b"busybox", "etc/busybox-paths.d/busybox": b"bin/ls\nbin/ps\nusr/bin/wget\n"},
        )
        self.install(
            "musl",
            "1.2.5-r12",
            {"lib/ld-musl-x86_64.so.1": ELF + b"musl"},
            links={"lib/libc.musl-x86_64.so.1": "ld-musl-x86_64.so.1"},
        )
        self.install(
            "alpine-baselayout-data",
            "3.6.8-r1",
            {
                "etc/passwd": b"root:x:0:0:root:/root:/bin/sh\nnginx:x:101:101::/var/lib/nginx:/sbin/nologin\n",
                "etc/init.d/.keep": b"",
            },
        )
        self.install(
            "nginx",
            "1.27.5-r1",
            {"usr/sbin/nginx": ELF + b"nginx", "usr/share/nginx/html/index.html": b"<h1>Welcome</h1>\n"},
        )
        self.put("etc/os-release", b"ID=alpine\n")
        if POSIX:
            for applet in ("bin/ls", "bin/ps", "usr/bin/wget"):
                self.link(applet, "/bin/busybox")

    def tearDown(self):
        shutil.rmtree(self.sys, ignore_errors=True)

    def put(self, rel: str, data: bytes) -> Path:
        p = self.sys / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p

    def link(self, rel: str, target: str) -> None:
        p = self.sys / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if p.is_symlink() or p.exists():
            p.unlink()
        os.symlink(target, p)

    def install(self, name, version, files, links=None, write=True):
        links = links or {}
        if write:
            for rel, data in files.items():
                self.put(rel, data)
            if POSIX:
                for rel, target in links.items():
                    self.link(rel, target)
        self.packages[name] = (version, files, links)
        self.write_db()

    def write_db(self, override: dict[str, str] | None = None) -> None:
        """``override`` forces the Z line of a path, as an attacker rewriting the database would."""
        stanzas = []
        for name, (version, files, links) in self.packages.items():
            lines = [f"C:Q1fake{name}=", f"P:{name}", f"V:{version}", "A:x86_64"]
            by_dir: dict[str, list[tuple[str, str]]] = {}
            for rel, data in files.items():
                by_dir.setdefault(rel.rsplit("/", 1)[0], []).append((rel.rsplit("/", 1)[1], q1(data)))
            for rel, target in links.items():
                by_dir.setdefault(rel.rsplit("/", 1)[0], []).append((rel.rsplit("/", 1)[1], q1(target.encode())))
            for d in sorted(by_dir):
                lines.append(f"F:{d}")
                for fname, z in by_dir[d]:
                    lines += [f"R:{fname}", "a:0:0:755", f"Z:{(override or {}).get(f'{d}/{fname}', z)}"]
            stanzas.append("\n".join(lines))
        self.put("lib/apk/db/installed", ("\n\n".join(stanzas) + "\n\n").encode())

    def hunt(self, **kw):
        kw.setdefault("live", False)
        return hunt.hunt(self.sys, self.sys, **kw)

    def found(self, **kw):
        return {f.path: f for f in self.hunt(**kw).findings}


class TestParse(unittest.TestCase):
    def test_fields_digests_and_config_files(self):
        text = (
            "P:pkg\nV:1-r0\nF:usr/bin\nR:tool\nZ:" + q1(b"x") + "\nF:etc\nR:pkg.conf\nZ:" + q1(b"c")
            + "\nF:etc/init.d\nR:pkg\nZ:" + q1(b"s") + "\nF:etc/apk\nR:keys\nR:nodigest\nZ:Qbogus\n\n"
            "P:other\nV:2\nF:usr/lib\nR:big\nZ:Q2" + base64.b64encode(hashlib.sha256(b"y").digest()).decode() + "\n"
        )  # fmt: skip
        packages, index = parse(text)
        self.assertEqual(set(packages), {"pkg", "other"})
        self.assertEqual(packages["pkg"][0], "1-r0")
        tool = index["usr/bin/tool"]
        self.assertEqual((tool.source, tool.owner, tool.algo), ("apk", "pkg 1-r0", "sha1"))
        self.assertEqual(tool.digest, hashlib.sha1(b"x").hexdigest())  # noqa: S324
        self.assertTrue(index["etc/pkg.conf"].conffile)
        self.assertFalse(index["etc/init.d/pkg"].conffile)  # OpenRC scripts are code, not config
        self.assertFalse(index["etc/apk/keys"].conffile)
        self.assertEqual(index["etc/apk/nodigest"].algo, "listed")  # an unreadable Z vouches for nothing
        self.assertEqual(index["usr/lib/big"].algo, "sha256")
        self.assertTrue(tool.vouches)

    def test_a_rewritten_digest_changes_the_package_state(self):
        a, _ = parse("P:pkg\nV:1\nF:bin\nR:x\nZ:" + q1(b"1") + "\n")
        b, _ = parse("P:pkg\nV:1\nF:bin\nR:x\nZ:" + q1(b"2") + "\n")
        self.assertEqual(a["pkg"][0], b["pkg"][0])
        self.assertNotEqual(a["pkg"][1], b["pkg"][1])

    def test_crlf_and_junk(self):
        packages, index = parse("garbage\r\n\r\nP:pkg\r\nV:1\r\nR:top\r\nZ:" + q1(b"t") + "\r\n")
        self.assertIn("pkg", packages)
        self.assertIn("top", index)


class TestDatabase(AlpineFixture):
    def test_busybox_applet_links_belong_to_busybox_and_point_at_it(self):
        db = Apk(self.sys)
        ps = db.lookup("bin/ps")
        self.assertEqual(ps.owner, "busybox 1.37.0-r14")
        self.assertEqual(ps.digest, hashlib.sha1(b"/bin/busybox").hexdigest())  # noqa: S324

    def test_a_link_list_no_package_shipped_vouches_for_nothing(self):
        self.put("etc/busybox-paths.d/evil", b"usr/bin/backdoor\n")
        self.assertIsNone(Apk(self.sys).lookup("usr/bin/backdoor"))

    def test_detected_and_summarised(self):
        prov = Provenance.detect(self.sys, self.sys)
        self.assertIsNotNone(prov.apk)
        self.assertIsNone(prov.dpkg)
        self.assertEqual(prov.summary(), ["apk (4 packages)"])
        self.assertEqual(prov.lookup("usr/sbin/nginx").source, "apk")


class TestHunt(AlpineFixture):
    def test_a_clean_alpine_root_is_quiet(self):
        self.put("lib/apk/db/lock", b"")
        self.put("etc/apk/world", b"nginx\n")
        result = self.hunt()
        self.assertEqual([f.path for f in result.findings if f.severity != "low"], [])
        self.assertIn("apk (4 packages)", result.sources)

    def test_a_modified_package_binary(self):
        self.put("bin/busybox", ELF + b"busybox" + b"\0implant")
        f = self.found()["bin/busybox"]
        self.assertEqual((f.kind, f.severity), ("tampered", "critical"))
        self.assertIn("busybox 1.37.0-r14 (apk)", f.reasons[0])

    @unittest.skipUnless(POSIX, "needs symlinks")
    def test_a_redirected_busybox_applet(self):
        self.put("var/tmp/.x/ps", ELF + b"rootkit")
        self.link("bin/ps", "/var/tmp/.x/ps")
        found = self.found()
        self.assertEqual(found["bin/ps"].severity, "critical")
        self.assertIn("now points at /var/tmp/.x/ps", found["bin/ps"].reasons[0])
        self.assertNotIn("bin/ls", found)

    @unittest.skipUnless(POSIX, "needs symlinks")
    def test_a_redirected_package_symlink(self):
        self.put("tmp/.l/libc.so", ELF + b"evil")
        self.link("lib/libc.musl-x86_64.so.1", "/tmp/.l/libc.so")
        self.assertEqual(self.found()["lib/libc.musl-x86_64.so.1"].severity, "critical")

    def test_an_applet_replaced_by_a_real_file(self):
        p = self.sys / "usr/bin/wget"
        if p.is_symlink():
            p.unlink()
        self.put("usr/bin/wget", ELF + b"trojaned wget")
        self.assertEqual(self.found()["usr/bin/wget"].severity, "critical")

    def test_uid0_in_a_packaged_passwd(self):
        self.put("etc/passwd", b"root:x:0:0:root:/root:/bin/sh\ntoor:x:0:0::/root:/bin/sh\n")
        f = self.found()["etc/passwd"]
        self.assertEqual(f.severity, "critical")
        self.assertIn("extra uid-0 account: toor", f.reasons)

    def test_alpine_persistence(self):
        self.put("etc/periodic/15min/sync", b"#!/bin/sh\necho ok\n")
        self.put("etc/local.d/net.start", b"#!/bin/sh\necho ok\n")
        found = self.found()
        self.assertEqual(found["etc/periodic/15min/sync"].severity, "medium")  # ADR 0004: medium without a window
        self.assertEqual(found["etc/local.d/net.start"].severity, "medium")
        found = self.found(since_ns=time.time_ns() - 3600 * 10**9)
        self.assertEqual(found["etc/periodic/15min/sync"].severity, "high")
        self.assertIn("T1037.004", found["etc/local.d/net.start"].techniques)

    def test_a_web_shell_and_a_deploy(self):
        self.put("usr/share/nginx/html/index.html", b"<!doctype html><title>shop</title>\n")
        self.put("usr/share/nginx/html/up/a.php", SHELL)
        found = self.found()
        self.assertEqual(found["usr/share/nginx/html/index.html"].severity, "low")
        self.assertEqual(found["usr/share/nginx/html/up/a.php"].severity, "critical")


class TestScan(AlpineFixture):
    """argus scan with a baseline: apk explains upgrades and catches a rewritten database."""

    def seal(self):
        self.base = snapshot(self.sys)
        self.state = Provenance.detect(self.sys, self.sys).state(self.base)

    def check(self):
        now = snapshot(self.sys)
        found = triage(diff(self.base, now), self.base, now, self.sys)
        return {f.path: f for f in Provenance.detect(self.sys, self.sys).apply(found, now, self.state)}

    def test_an_upgrade_is_explained_and_a_trojan_is_not(self):
        self.seal()
        self.install(
            "nginx",
            "1.27.6-r0",
            {"usr/sbin/nginx": ELF + b"nginx 1.27.6", "usr/share/nginx/html/index.html": b"<h1>Welcome</h1>\n"},
        )
        self.put("bin/busybox", ELF + b"trojan")
        found = self.check()
        self.assertEqual(found["usr/sbin/nginx"].provenance["verdict"], "explained")
        self.assertEqual(found["lib/apk/db/installed"].provenance["verdict"], "explained")
        self.assertEqual(found["bin/busybox"].severity, "critical")

    def test_a_rewritten_database_is_forged(self):
        self.seal()
        self.put("bin/busybox", ELF + b"trojan")
        self.write_db(override={"bin/busybox": q1(ELF + b"trojan")})
        found = self.check()
        db = found["lib/apk/db/installed"]
        self.assertEqual((db.severity, db.provenance["verdict"]), ("critical", "forged"))
        self.assertIn("busybox changed but its version did not", db.reasons[-1])
        self.assertEqual(found["bin/busybox"].severity, "high")

    @unittest.skipUnless(POSIX, "needs symlinks")
    def test_a_redirected_applet_after_the_baseline(self):
        self.seal()
        self.put("var/tmp/.x/ps", ELF + b"rootkit")
        self.link("bin/ps", "/var/tmp/.x/ps")
        f = self.check()["bin/ps"]
        self.assertEqual(f.severity, "critical")
        self.assertEqual(f.provenance["verdict"], "contradicted")


if __name__ == "__main__":
    unittest.main()
