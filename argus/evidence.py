"""Evidence packs: one zip an auditor can check without trusting the box it came from.

``argus evidence pack.zip`` verifies the baseline and journal, runs a fresh scan, and bundles:

* ``baseline/``: the sealed baseline, its SSH signature and allowed-signers file if present
* ``baseline/journal.jsonl``: the full hash-chained history, next to the baseline so a plain
  ``argus verify -b baseline/baseline.json`` works on the extracted pack
* ``scan/``: this scan as JSON, SARIF, ECS NDJSON and the HTML report
* ``pack.json``: the facts in machine-readable form (journal head, scan cadence, severities)
* ``controls.md``: which compliance controls each file evidences
* ``VERIFY.md``: how to check all of it, step by step
* ``MANIFEST.sha256``: ``sha256sum -c`` compatible, over every other file, plus an HMAC of it
  (``MANIFEST.sha256.mac``) and, with ``--sign-key``, an SSH signature (``MANIFEST.sha256.sig``)

``argus verify --evidence pack.zip`` checks the manifest, the MAC and signature when it can, and
then re-verifies the baseline seal and the journal chain from the copies inside the pack.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import shutil
import tempfile
import zipfile
from collections import Counter
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, journal, sshsig
from .seal import ArgusError, SealBroken, load_baseline

FORMAT = "argus-evidence/1"
MANIFEST = "MANIFEST.sha256"
_ANCHORS = {MANIFEST, MANIFEST + ".mac", MANIFEST + ".sig"}
_SCAN_EVENTS = ("scan", "watch", "alive")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _mac(data: bytes, key: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def _ts(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def cadence(entries: Sequence[dict], now: datetime | None = None) -> dict:
    """How often this tree was actually checked: what PCI DSS 11.5.2's "at least weekly" asks."""
    now = now or datetime.now(timezone.utc)
    times = sorted(_ts(e["ts"]) for e in entries if e.get("event") in _SCAN_EVENTS and "ts" in e)
    gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:], strict=False)]
    return {
        "checks": len(times),
        "first": times[0].strftime("%Y-%m-%dT%H:%M:%SZ") if times else None,
        "last": times[-1].strftime("%Y-%m-%dT%H:%M:%SZ") if times else None,
        "checks_last_30d": sum((now - t).days < 30 for t in times),
        "longest_gap_hours": round(max(gaps) / 3600, 1) if gaps else None,
    }


CONTROLS = """# Controls evidenced by this pack

This maps the files in the pack to the controls they're usually cited for. It's guidance for
whoever writes up the assessment, not a certification: your assessor decides what's sufficient.

| Framework | Control | What it asks | Evidence in this pack |
| --- | --- | --- | --- |
| PCI DSS v4.0.1 | 11.5.2 | A change-detection mechanism alerts on unauthorized modification of critical files, with comparisons at least weekly | `scan/` (this comparison), `pack.json` → `cadence` (how often comparisons ran, longest gap), `baseline/journal.jsonl` (every past comparison) |
| PCI DSS v4.0.1 | 10.3.4 | File integrity monitoring on audit logs, so existing log data can't change without an alert | `scan/findings.json`: logs are append-aware, and a rewritten, shrunk or deleted log is `high` (T1070.002). `baseline/journal.jsonl` is itself an append-only, hash-chained log |
| PCI DSS v4.0.1 | 10.7.2 | Failures of critical security controls are detected and alerted | `baseline/journal.jsonl`: `alive` entries from `argus watch` and the scan cadence; `argus heartbeat` alerts when they stop |
| NIST SP 800-53 r5 | SI-7 | Integrity verification of software, firmware and information | `baseline/baseline.json` (sealed hashes of every watched file), `scan/` |
| NIST SP 800-53 r5 | SI-7(1) | Integrity checks at startup, at transitions, or at a set frequency | `pack.json` → `cadence`, `baseline/journal.jsonl` |
| NIST SP 800-53 r5 | SI-7(2) | Automated notification when integrity verification finds discrepancies | `scan/findings.ecs.ndjson` (SIEM events), `--on-drift` hooks, `deploy/sigma/` rules |
| NIST SP 800-53 r5 | SI-7(6) | Cryptographic mechanisms to detect unauthorized changes | SHA-256 per file, HMAC-SHA256 seal on the baseline, optional SSH signature (`baseline/baseline.json.sig`) |
| NIST SP 800-53 r5 | SI-7(8) | Audit records for integrity violations | `baseline/journal.jsonl` (every scan with its worst severity and a digest of its findings) |
| NIST SP 800-53 r5 | AU-9(3) | Cryptographic protection of audit information | `baseline/journal.jsonl` is an HMAC hash chain; `pack.json` → `journal.head` is the witness |
| AICPA SOC 2 (TSC 2017, rev. 2022) | CC7.1 | Detection and monitoring procedures identify configuration changes that introduce vulnerabilities | `scan/` triaged by severity and ATT&CK technique, with package-manager provenance |
| HIPAA Security Rule | 164.312(c)(1), (c)(2) | Protect ePHI from improper alteration or destruction, and corroborate it hasn't been altered | `baseline/`, `scan/`, `baseline/journal.jsonl` for the watched tree |
"""


def _verify_md(pack: dict) -> str:
    j, b, sc = pack["journal"], pack["baseline"], pack["scan"]
    signed = (
        f"SSH-signed by `{b['signer']}`" if b.get("signer") else ("SSH-signed" if b["signed"] else "not SSH-signed")
    )
    sev = ", ".join(f"{n} {s}" for s, n in sc["by_severity"].items()) or "none"
    return f"""# Verifying this evidence pack

Made by argus {pack["argus"]} on {pack["created"]} for `{pack["root"]}` on host `{pack["host"]}`.

| | |
| --- | --- |
| Files under watch | {sc["watched"]} |
| Changes since the baseline | {sc["findings"]} (worst: {sc["worst"] or "none"}; {sev}) |
| Baseline | sealed {b["created"]}, {b["files"]} files, {signed} |
| Journal | {j["entries"]} entries, head `{j["head"]}` |
| Checks recorded | {pack["cadence"]["checks"]} ({pack["cadence"]["checks_last_30d"]} in the last 30 days, longest gap {pack["cadence"]["longest_gap_hours"]} h) |

## 1. Nothing in the pack was changed

```bash
unzip -d pack {pack["name"]} && cd pack
sha256sum -c {MANIFEST}           # every file matches the manifest
```

Anyone could regenerate a plain hash list, so the manifest is anchored two more ways:

- `{MANIFEST}.mac` is an HMAC-SHA256 of the manifest under the argus key. Whoever holds the key
  can check it with `argus verify --evidence {pack["name"]}`.
- `{MANIFEST}.sig`, if present, is an SSH signature (namespace `argus-evidence`) from a key that
  never had to be on the server:

```bash
ssh-keygen -Y verify -f YOUR_allowed_signers -I SIGNER -n argus-evidence -s {MANIFEST}.sig < {MANIFEST}
```

## 2. The baseline and the journal are genuine

```bash
argus verify --evidence {pack["name"]} --allowed-signers YOUR_allowed_signers
```

This checks the manifest, re-verifies the baseline's HMAC seal and SSH signature, and walks the
journal's hash chain from the copies inside the pack. The extracted pack works with a plain
`argus verify` too, because the journal sits next to the baseline:

```bash
argus verify -b pack/baseline/baseline.json --allowed-signers YOUR_allowed_signers --witness {j["head"]}
```

Both need the argus key (`ARGUS_KEY`) for the HMAC seal; the SSH signature needs only the public key. Use your own allowed-signers file. The one
in `baseline/` shows which key the operator trusted; it doesn't prove anything by itself.

## 3. The journal wasn't cut short later

The journal head when this pack was made was `{j["head"]}`. Write it into your audit record. Next
time, `argus verify --witness {j["head"]}` on the server proves the journal still contains every
entry up to this one, so nothing that happened before this pack can be quietly erased afterwards.

See `controls.md` for which controls each file evidences.
"""


def build(
    out: Path,
    *,
    root: Path,
    bpath: Path,
    key: bytes,
    meta: dict,
    baseline_files: int,
    payload: dict,
    artifacts: dict[str, str | bytes],
    signer: str | None = None,
    allowed_signers: Path | None = None,
    sign_key: Path | None = None,
    host: str = "",
) -> dict:
    """Write the zip. ``artifacts`` maps a name under ``scan/`` to its contents. Returns pack.json."""
    out = Path(out)
    entries, problem = journal.verify(journal.journal_path(bpath), key)
    if problem:
        raise SealBroken(f"journal {problem}")
    files: dict[str, bytes] = {"baseline/baseline.json": Path(bpath).read_bytes()}
    sig = sshsig.sig_path(bpath)
    if sig.exists():
        files["baseline/baseline.json.sig"] = sig.read_bytes()
    if allowed_signers:
        files["baseline/allowed_signers"] = Path(allowed_signers).read_bytes()
    jpath = journal.journal_path(bpath)
    files["baseline/journal.jsonl"] = jpath.read_bytes() if jpath.exists() else b""
    for name, data in artifacts.items():
        files[f"scan/{name}"] = data.encode("utf-8") if isinstance(data, str) else data

    counts = Counter(f["severity"] for f in payload["findings"])
    order = ("critical", "high", "medium", "low", "info")
    pack = {
        "format": FORMAT,
        "argus": __version__,
        "name": out.name,
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": host,
        "root": str(root),
        "baseline": {
            "sha256": _sha(files["baseline/baseline.json"]),
            "created": meta["created"],
            "files": baseline_files,
            "signed": sig.exists(),
            "signer": signer,
        },
        "journal": {"entries": len(entries), "head": journal.head(entries)},
        "cadence": cadence(entries),
        "scan": {
            "watched": payload["watched"],
            "findings": len(payload["findings"]),
            "worst": payload["worst"],
            "by_severity": {s: counts[s] for s in order if counts[s]},
        },
    }
    files["pack.json"] = (json.dumps(pack, indent=2) + "\n").encode("utf-8")
    files["controls.md"] = CONTROLS.encode("utf-8")
    files["VERIFY.md"] = _verify_md(pack).encode("utf-8")

    manifest = "".join(f"{_sha(data)}  {name}\n" for name, data in sorted(files.items())).encode("utf-8")
    anchors = {MANIFEST: manifest, MANIFEST + ".mac": (_mac(manifest, key) + "\n").encode("ascii")}
    if sign_key:
        with tempfile.TemporaryDirectory(prefix="argus-evidence-") as tmp:
            mpath = Path(tmp) / MANIFEST
            mpath.write_bytes(manifest)
            anchors[MANIFEST + ".sig"] = sshsig.sign(mpath, Path(sign_key), sshsig.EVIDENCE_NAMESPACE).read_bytes()

    out.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = out.with_name(out.name + ".partial")
    with zipfile.ZipFile(tmp_out, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in {**files, **anchors}.items():
            zf.writestr(name, data)
    tmp_out.replace(out)
    return pack


def verify(
    path: Path,
    key: bytes | None,
    allowed_signers: Path | None = None,
    signer: str | None = None,
) -> list[tuple[bool | None, str]]:
    """Check a pack. Returns ``(ok, message)`` lines, where ``ok is None`` means "couldn't check".

    Raises :class:`SealBroken` on the first thing that's provably wrong.
    """
    path = Path(path)
    try:
        zf = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile) as exc:
        raise ArgusError(f"{path} is not a readable evidence pack: {exc}") from None
    out: list[tuple[bool | None, str]] = []
    with zf, tempfile.TemporaryDirectory(prefix="argus-verify-") as tmp:
        names = set(zf.namelist())
        if MANIFEST not in names:
            raise SealBroken(f"{MANIFEST} is missing from the pack")
        manifest = zf.read(MANIFEST)
        listed: dict[str, str] = {}
        for line in manifest.decode("utf-8").splitlines():
            digest, _, name = line.partition("  ")
            listed[name] = digest
        for name, digest in sorted(listed.items()):
            if name not in names:
                raise SealBroken(f"{name} is listed in the manifest but missing from the pack")
            if _sha(zf.read(name)) != digest:
                raise SealBroken(f"{name} does not match the manifest: it was changed after the pack was made")
        extra = sorted(names - set(listed) - _ANCHORS)
        if extra:
            raise SealBroken(f"files not in the manifest were added to the pack: {', '.join(extra)}")
        out.append((True, f"all {len(listed)} files match {MANIFEST}"))

        if MANIFEST + ".mac" in names and key:
            mac = zf.read(MANIFEST + ".mac").decode("ascii").strip()
            if not hmac.compare_digest(mac, _mac(manifest, key)):
                raise SealBroken("the manifest's HMAC does not verify: the pack was rebuilt, or this is the wrong key")
            out.append((True, "manifest HMAC verifies under this argus key"))
        else:
            out.append((None, "manifest HMAC not checked (needs the argus key: ARGUS_KEY or ~/.argus/key)"))

        mdir = Path(tmp) / "m"
        mdir.mkdir()
        if MANIFEST + ".sig" in names:
            if allowed_signers:
                (mdir / MANIFEST).write_bytes(manifest)
                (mdir / (MANIFEST + ".sig")).write_bytes(zf.read(MANIFEST + ".sig"))
                who = sshsig.verify(mdir / MANIFEST, allowed_signers, signer, sshsig.EVIDENCE_NAMESPACE)
                out.append((True, f"manifest SSH signature verifies: signed by {who}"))
            else:
                out.append((None, "manifest is SSH-signed; pass --allowed-signers to check it"))

        bdir = Path(tmp) / "b"
        bdir.mkdir()
        bpath = bdir / "baseline.json"
        bpath.write_bytes(zf.read("baseline/baseline.json"))
        (bdir / "journal.jsonl").write_bytes(zf.read("baseline/journal.jsonl"))
        if "baseline/baseline.json.sig" in names:
            (bdir / "baseline.json.sig").write_bytes(zf.read("baseline/baseline.json.sig"))
        pack = json.loads(zf.read("pack.json"))

        if key:
            meta, base = load_baseline(bpath, key)
            out.append(
                (True, f"baseline seal intact ({len(base)} file{'s' * (len(base) != 1)}, sealed {meta['created']})")
            )
            entries, problem = journal.verify(journal.journal_path(bpath), key)
            if problem:
                raise SealBroken(f"journal {problem}")
            if journal.head(entries) != pack["journal"]["head"]:
                raise SealBroken("journal head does not match pack.json: the journal was swapped")
            out.append((True, f"journal chain intact ({len(entries)} entries, head {pack['journal']['head'][:16]}...)"))
        else:
            out.append((None, "baseline seal and journal chain not checked (needs the argus key)"))

        if (bdir / "baseline.json.sig").exists():
            if allowed_signers:
                who = sshsig.verify(bpath, allowed_signers, signer)
                out.append((True, f"baseline SSH signature verifies: signed by {who}"))
            else:
                out.append((None, "baseline is SSH-signed; pass --allowed-signers to check it"))
        shutil.rmtree(bdir, ignore_errors=True)
    return out
