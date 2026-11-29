"""Phase 6: ECS and CEF output, and the Sigma rules written against it."""

import json
import re
import unittest
import uuid
from pathlib import Path

from test_triage import Base

from argus import cli, siem
from argus.core import snapshot
from argus.triage import Finding

REPO = Path(__file__).resolve().parent.parent
SIGMA = REPO / "deploy" / "sigma"
OLD = 1_546_300_800 * 10**9

# The slice of ECS 8.11 argus writes: field -> (type, allowed values). Types follow the ECS field
# reference: keyword, date, long, float, plus "keyword[]" for array-valued keyword fields.
ECS = {
    "@timestamp": ("date", None),
    "ecs.version": ("keyword", None),
    "message": ("keyword", None),
    "event.kind": ("keyword", {"alert", "enrichment", "event", "metric", "state", "pipeline_error", "signal"}),
    "event.category": ("keyword[]", {"file", "configuration", "intrusion_detection", "host"}),
    "event.type": ("keyword[]", {"change", "creation", "deletion", "info", "access"}),
    "event.action": ("keyword", None),
    "event.severity": ("long", None),
    "event.risk_score": ("float", None),
    "event.module": ("keyword", None),
    "event.dataset": ("keyword", None),
    "event.provider": ("keyword", None),
    "event.reason": ("keyword", None),
    "event.created": ("date", None),
    "file.path": ("keyword", None),
    "file.name": ("keyword", None),
    "file.directory": ("keyword", None),
    "file.extension": ("keyword", None),
    "file.type": ("keyword", {"file", "dir", "symlink"}),
    "file.size": ("long", None),
    "file.hash.sha256": ("keyword", None),
    "file.mtime": ("date", None),
    "file.ctime": ("date", None),
    "file.inode": ("keyword", None),
    "file.mode": ("keyword", None),
    "host.name": ("keyword", None),
    "observer.vendor": ("keyword", None),
    "observer.product": ("keyword", None),
    "observer.version": ("keyword", None),
    "observer.type": ("keyword", None),
    "rule.id": ("keyword", None),
    "rule.name": ("keyword", None),
    "rule.ruleset": ("keyword", None),
    "rule.category": ("keyword", None),
    "threat.framework": ("keyword", {"MITRE ATT&CK"}),
    "threat.technique.id": ("keyword[]", None),
    "threat.technique.reference": ("keyword[]", None),
    "threat.technique.subtechnique.id": ("keyword[]", None),
    "threat.technique.subtechnique.reference": ("keyword[]", None),
    "tags": ("keyword[]", None),
}
# ECS says which event.type values go with which event.category.
ALLOWED_TYPES = {"file": {"access", "change", "creation", "deletion", "info"}, "configuration": {"change", "creation"}}
DATE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")


def flatten(doc, prefix=""):
    out = {}
    for k, v in doc.items():
        if isinstance(v, dict):
            out.update(flatten(v, f"{prefix}{k}."))
        else:
            out[prefix + k] = v
    return out


class EcsCase(Base):
    def assertEcs(self, doc):
        flat = flatten(doc)
        for field in ("@timestamp", "ecs.version", "event.kind", "event.category", "event.type", "message"):
            self.assertIn(field, flat)
        for field, value in flat.items():
            if field.startswith("argus."):
                continue  # our own namespace, as ECS recommends for custom fields
            self.assertIn(field, ECS, f"{field} is not an ECS field argus is meant to write")
            kind, allowed = ECS[field]
            values = value if kind.endswith("[]") else [value]
            if kind.endswith("[]"):
                self.assertIsInstance(value, list, field)
            for v in values:
                if kind.startswith("keyword"):
                    self.assertIsInstance(v, str, field)
                elif kind == "date":
                    self.assertRegex(v, DATE, field)
                elif kind == "long":
                    self.assertIsInstance(v, int, field)
                elif kind == "float":
                    self.assertIsInstance(v, float, field)
                if allowed:
                    self.assertIn(v, allowed, field)
        for cat in flat["event.category"]:
            for t in flat["event.type"]:
                self.assertIn(t, ALLOWED_TYPES[cat], f"event.type {t} is not valid for event.category {cat}")
        self.assertEqual(flat["ecs.version"], siem.ECS_VERSION)
        for t in flat.get("threat.technique.id", []):
            self.assertRegex(t, r"^T\d{4}$")
        for t in flat.get("threat.technique.subtechnique.id", []):
            self.assertRegex(t, r"^T\d{4}\.\d{3}$")


class TestEcs(EcsCase):
    def drift(self):
        self.run_cli("init", str(self.root), "--no-journal")
        self.write("uploads/thumb.php", "<?php system($_GET['c']); ?>\n")
        self.write("uploads/old.txt", "x\n", mtime=OLD)
        self.write("index.php", "<?php echo 'changed';\n")
        (self.root / "uploads/invoice.pdf").unlink()

    def test_every_event_is_valid_ecs(self):
        self.drift()
        code, out, _ = self.run_cli("scan", str(self.root), "--format", "ecs", "--no-journal")
        self.assertEqual(code, cli.EXIT_DRIFT)
        docs = [json.loads(line) for line in out.splitlines()]
        self.assertEqual(len(docs), 4)
        for doc in docs:
            self.assertEcs(doc)
        by_path = {Path(d["file"]["path"]).name: d for d in docs}
        shell = by_path["thumb.php"]
        self.assertEqual(shell["event"]["action"], "file-added")
        self.assertEqual(shell["event"]["type"], ["creation"])
        self.assertEqual(shell["event"]["severity"], 99)
        self.assertEqual(shell["threat"]["technique"]["id"], ["T1505"])
        self.assertEqual(shell["threat"]["technique"]["subtechnique"]["id"], ["T1505.003"])
        self.assertEqual(len(shell["file"]["hash"]["sha256"]), 64)
        self.assertEqual(by_path["invoice.pdf"]["event"]["type"], ["deletion"])
        self.assertIn("hash", by_path["invoice.pdf"]["file"])  # a removed file keeps its baseline hash
        self.assertEqual(by_path["old.txt"]["threat"]["technique"]["subtechnique"]["id"], ["T1070.006"])

    def test_tampering_is_an_event(self):
        self.run_cli("init", str(self.root), "--no-journal")
        bpath = self.root / ".argus" / "baseline.json"
        bpath.write_text(bpath.read_text(encoding="utf-8").replace("index.php", "index.phx"), encoding="utf-8")
        code, out, err = self.run_cli("scan", str(self.root), "--format", "ecs", "--no-journal")
        self.assertEqual(code, cli.EXIT_HERMES)
        doc = json.loads(out)
        self.assertEcs(doc)
        self.assertEqual(doc["event"]["action"], "baseline-tampered")
        self.assertEqual(doc["event"]["severity"], 99)
        self.assertIn("HERMES", err)

    def test_clean_scan_prints_nothing(self):
        self.run_cli("init", str(self.root), "--no-journal")
        code, out, _ = self.run_cli("scan", str(self.root), "--format", "ecs", "--no-journal")
        self.assertEqual((code, out), (cli.EXIT_CLEAN, ""))

    def test_watch_streams_events_and_keeps_chatter_on_stderr(self):
        self.run_cli("init", str(self.root), "--no-journal")
        self.write("uploads/thumb.php", "<?php system($_GET['c']); ?>\n")
        code, out, err = self.run_cli(
            "watch", str(self.root), "--format", "ecs", "--ticks", "1", "-n", "0.01", "--realtime", "off", "--no-journal"
        )  # fmt: skip
        self.assertEqual(code, cli.EXIT_DRIFT)
        self.assertEqual(json.loads(out)["file"]["name"], "thumb.php")
        self.assertIn("watching", err)


def parse_cef(line):
    """Split a CEF line, honouring its escapes. Returns (header fields, extension dict)."""
    assert line.startswith("CEF:")
    head, i, cur = [], 0, ""
    body = line[4:]
    while len(head) < 7:
        c = body[i]
        if c == "\\":
            cur += body[i + 1]
            i += 2
            continue
        if c == "|":
            head.append(cur)
            cur = ""
        else:
            cur += c
        i += 1
    ext = body[i:]
    pairs = re.findall(r"(\w+)=((?:\\.|[^\\=])*?)(?=\s\w+=|$)", ext)
    unescape = {"\\=": "=", "\\\\": "\\", "\\n": "\n", "\\r": "\r"}
    return head, {k: re.sub(r"\\[=\\nr]", lambda m: unescape[m.group(0)], v) for k, v in pairs}


class TestCef(Base):
    def test_scan_cef(self):
        self.run_cli("init", str(self.root), "--no-journal")
        self.write("uploads/thumb.php", "<?php system($_GET['c']); ?>\n")
        code, out, _ = self.run_cli("scan", str(self.root), "--format", "cef", "--no-journal")
        self.assertEqual(code, cli.EXIT_DRIFT)
        head, ext = parse_cef(out.strip())
        self.assertEqual(head[:3], ["0", "argus", "argus"])
        self.assertEqual(head[4], "argus/added/critical")
        self.assertEqual(head[6], "10")
        self.assertEqual(ext["cs1"], "T1505.003")
        self.assertEqual(ext["fname"], "thumb.php")
        self.assertNotIn("cs2Label", ext)  # no provenance, so no empty label

    def test_escaping_round_trips(self):
        nasty = "a=b|c\\d\nnext"
        line = siem.cef_line("sig|1", "name\\x|y", "high", {"msg": nasty, "filePath": "/srv/a=b.php"})
        head, ext = parse_cef(line)
        self.assertEqual(head[4:6], ["sig|1", "name\\x|y"])
        self.assertEqual(head[6], "8")
        self.assertEqual(ext["msg"], nasty)
        self.assertEqual(ext["filePath"], "/srv/a=b.php")
        self.assertNotIn("\n", line)

    def test_tampered_cef(self):
        head, ext = parse_cef(siem.cef_tampered("baseline seal does not verify").strip())
        self.assertEqual(head[4], "argus/tampered")
        self.assertEqual(ext["act"], "baseline-tampered")


# --- Sigma ---------------------------------------------------------------------


def load_rule(path):
    """Parse the YAML subset the rules in deploy/sigma use: nested maps, lists, quoted scalars."""
    lines = [
        (len(raw) - len(raw.lstrip()), raw.strip())
        for raw in path.read_text(encoding="utf-8").splitlines()
        if raw.strip() and not raw.lstrip().startswith("#")
    ]
    node, i = _block(lines, 0)
    assert i == len(lines), f"{path.name}: could not parse line {i + 1}"
    return node


def _block(lines, i):
    indent = lines[i][0]
    if lines[i][1].startswith("- "):
        out = []
        while i < len(lines) and lines[i][0] == indent and lines[i][1].startswith("- "):
            out.append(_scalar(lines[i][1][2:]))
            i += 1
        return out, i
    out = {}
    while i < len(lines) and lines[i][0] == indent:
        key, _, value = lines[i][1].partition(":")
        i += 1
        if value.strip():
            out[key.strip()] = _scalar(value.strip())
        elif i < len(lines) and lines[i][0] > indent:
            out[key.strip()], i = _block(lines, i)
        else:
            out[key.strip()] = None
    return out, i


def _scalar(text):
    if text.startswith("'") and text.endswith("'"):
        return text[1:-1].replace("''", "'")
    return text


def _get(doc, dotted):
    node = doc
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _selection_matches(sel, doc):
    for field, want in sel.items():
        name, _, modifier = field.partition("|")
        have = _get(doc, name)
        haves = [str(h) for h in (have if isinstance(have, list) else [have] if have is not None else [])]
        wants = [str(w) for w in (want if isinstance(want, list) else [want])]
        if modifier == "contains":
            ok = any(w in h for w in wants for h in haves)
        else:
            ok = any(w == h for w in wants for h in haves)
        if not ok:
            return False
    return True


def fires(rule, doc):
    det = rule["detection"]
    cond = det["condition"]
    m = re.fullmatch(r"(\w+)(?: and not (\w+))?", cond)
    assert m, f"condition {cond!r} is outside the subset these tests evaluate"
    hit = _selection_matches(det[m.group(1)], doc)
    if m.group(2):
        hit = hit and not _selection_matches(det[m.group(2)], doc)
    return hit


def event(kind, sev, techniques=(), provenance=None, reasons=("x",)):
    f = Finding(kind, "usr/bin/yes", sev, list(reasons), techniques=list(techniques))
    f.provenance = provenance
    return siem.ecs_event(Path("/"), f, None, "web1", "2026-11-29T00:00:00.000Z")


class TestSigma(EcsCase):
    def setUp(self):
        super().setUp()
        self.rules = {p.stem: load_rule(p) for p in sorted(SIGMA.glob("*.yml"))}

    def test_rules_are_well_formed(self):
        self.assertGreaterEqual(len(self.rules), 6)
        ids = set()
        for name, r in self.rules.items():
            for key in ("title", "id", "status", "description", "logsource", "detection", "level", "tags"):
                self.assertIn(key, r, f"{name}: missing {key}")
            uuid.UUID(r["id"])
            self.assertNotIn(r["id"], ids)
            ids.add(r["id"])
            self.assertIn(r["level"], {"informational", "low", "medium", "high", "critical"})
            self.assertEqual(r["logsource"], {"product": "argus", "service": "fim"})
            self.assertTrue(all(t.startswith("attack.") for t in r["tags"]), name)
            for sel in (v for k, v in r["detection"].items() if k != "condition"):
                for field in sel:
                    base = field.split("|")[0]
                    self.assertTrue(
                        base in ECS or base.startswith("argus."), f"{name}: {base} isn't a field argus writes"
                    )

    def test_each_rule_fires_on_its_case_and_not_on_churn(self):
        cases = {
            "argus_critical_drift": event("added", "critical", ["T1505.003"]),
            "argus_package_file_contradicted": event(
                "modified",
                "critical",
                ["T1554"],
                {"verdict": "contradicted", "source": "dpkg", "owner": "coreutils 9.4"},
            ),
            "argus_baseline_tampered": siem.ecs_tampered(Path("/"), "baseline seal does not verify"),
            "argus_backdated_new_file": event("added", "high", ["T1070.006"]),
            "argus_web_shell": event("added", "critical", ["T1505.003"]),
            "argus_log_or_history_tampering": event("modified", "high", ["T1070.002"]),
        }
        churn = [
            event("modified", "info", [], {"verdict": "explained", "source": "dpkg", "owner": "nginx 1.24"}),
            event("added", "low"),
            event("modified", "high", [], {"verdict": "contradicted", "source": "git", "owner": "main@abc1234"}),
            event("modified", "critical", ["T1070.006"], reasons=("content changed but mtime was preserved",)),
        ]
        self.assertEqual(set(cases), set(self.rules))
        for name, doc in cases.items():
            self.assertEcs(doc)
            self.assertTrue(fires(self.rules[name], doc), f"{name} should fire on its own case")
        for name, rule in self.rules.items():
            for doc in churn[:3]:
                self.assertFalse(fires(rule, doc), f"{name} fired on churn: {doc['message']}")
        # A timestomped *edit* is critical drift, but it isn't a backdated *new* file.
        self.assertFalse(fires(self.rules["argus_backdated_new_file"], churn[3]))
        self.assertTrue(fires(self.rules["argus_critical_drift"], churn[3]))

    def test_rules_fire_on_a_real_scan(self):
        self.run_cli("init", str(self.root), "--no-journal")
        self.write("uploads/thumb.php", "<?php system($_GET['c']); ?>\n")
        _, out, _ = self.run_cli("scan", str(self.root), "--format", "ecs", "--no-journal")
        doc = json.loads(out)
        fired = sorted(n for n, r in self.rules.items() if fires(r, doc))
        self.assertEqual(fired, ["argus_critical_drift", "argus_web_shell"])


class TestFileFields(Base):
    def test_record_fields(self):
        snap = snapshot(self.root)
        f = Finding("modified", "index.php", "medium", ["content changed"])
        doc = siem.ecs_event(self.root, f, snap["index.php"], "web1", "2026-11-29T00:00:00.000Z")
        self.assertEqual(doc["file"]["size"], snap["index.php"].size)
        self.assertEqual(doc["file"]["extension"], "php")
        self.assertNotIn("threat", doc)


if __name__ == "__main__":
    unittest.main()
