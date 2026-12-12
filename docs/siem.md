# SIEM integration and audit evidence

## Events: ECS and CEF

```bash
argus scan  /srv/www --format ecs            # one Elastic Common Schema document per finding (NDJSON)
argus scan  /srv/www --format cef            # one ArcSight CEF line per finding
argus watch /srv/www --format ecs >> /var/log/argus/events.ndjson   # stream; chatter goes to stderr
```

A clean scan prints nothing. If the baseline or journal fails verification, argus still exits 2,
and in `ecs`/`cef` mode it also prints a `baseline-tampered` event, so the one thing an intruder
most wants to stay quiet reaches the SIEM like any other alert.

### ECS fields

| field | example | notes |
| --- | --- | --- |
| `event.kind` | `alert` | |
| `event.category` / `event.type` | `["file"]` / `["creation"]` | `creation`, `change` or `deletion` |
| `event.action` | `file-added` | also `file-modified`, `file-removed`, `file-renamed`, `permissions-changed`, `baseline-tampered` |
| `event.severity`, `event.risk_score` | `99` | info 1, low 21, medium 47, high 73, critical 99, matching Elastic Security's scale |
| `event.dataset` | `argus.drift` | `argus.integrity` for tampering |
| `event.reason`, `message` | `new file; content matches: ...` | every reason argus gave |
| `file.path`, `file.name`, `file.directory`, `file.extension` | | absolute paths |
| `file.hash.sha256`, `file.size`, `file.mtime`, `file.ctime`, `file.inode`, `file.mode` | | from the new record, or the baseline's for a removed file |
| `threat.framework` | `MITRE ATT&CK` | |
| `threat.technique.id` / `.subtechnique.id` | `["T1505"]` / `["T1505.003"]` | ECS splits sub-techniques out |
| `rule.id` | `argus/added/critical` | |
| `observer.*`, `host.name` | | |
| `argus.severity`, `argus.kind`, `argus.reasons`, `argus.provenance.{verdict,source,owner}`, `argus.old_path` | | argus's own namespace, as ECS recommends for custom fields |

`tests/test_siem.py` checks every emitted field against the ECS 8.11 types and the
`event.category`/`event.type` pairings ECS allows.

### Shipping

Point Filebeat (`filestream` input with the `ndjson` parser), Elastic Agent, Vector or Fluent Bit
at the NDJSON file. For CEF, pipe `--format cef` to `logger -n SIEM_HOST -P 514 -t argus` or
let rsyslog forward it.

## Sigma rules

`deploy/sigma/` holds six rules against the ECS fields above (`logsource: product: argus,
service: fim`):

| rule | fires on | level |
| --- | --- | --- |
| `argus_critical_drift` | any critical finding | critical |
| `argus_package_file_contradicted` | a dpkg/rpm/apk/pip file that no longer matches its package, or a forged manifest (T1554) | critical |
| `argus_baseline_tampered` | the baseline, its signature or the journal failed verification | critical |
| `argus_backdated_new_file` | a new file with a pre-baseline mtime (T1070.006); bulk archive extracts are already excluded | high |
| `argus_web_shell` | a web shell signature in a new or changed file (T1505.003) | critical |
| `argus_log_or_history_tampering` | a log or shell history rewritten, shrunk or deleted (T1070.002/.003) | high |

Convert them with pySigma's `sigma convert -t <backend> deploy/sigma/` for your SIEM. The field
names are already ECS, so an ECS-based backend needs no field mapping.
`tests/test_siem.py` evaluates every rule against events argus really emits: each one fires on
its own case and stays quiet on ordinary churn.

## Evidence packs

```bash
argus evidence /srv/www -b /var/lib/argus/www.json -o www-2026-Q4.zip --sign-key ~/.ssh/audit_ed25519
argus verify --evidence www-2026-Q4.zip --allowed-signers auditor_allowed_signers
```

`argus evidence` refuses to run on a baseline or journal that doesn't verify (exit 2). Otherwise
it runs a fresh scan, journals it, and writes one zip:

| path | what |
| --- | --- |
| `baseline/baseline.json` (+ `.sig`, `allowed_signers`) | the sealed baseline as it stands |
| `baseline/journal.jsonl` | the full hash-chained history, including the scan that made this pack |
| `scan/findings.json`, `.sarif`, `.ecs.ndjson`, `report.html`, `attack-layer.json` | this scan, in every format |
| `pack.json` | machine-readable facts: journal head, scan cadence (checks in the last 30 days, longest gap), severities |
| `controls.md` | which file evidences PCI DSS v4.0.1 11.5.2, 10.3.4, 10.7.2, NIST 800-53 SI-7(1)(2)(6)(8), AU-9(3), SOC 2 CC7.1, HIPAA 164.312(c) |
| `VERIFY.md` | step-by-step checks for the auditor, with this pack's own values filled in |
| `MANIFEST.sha256` | `sha256sum -c` compatible hash of every file above |
| `MANIFEST.sha256.mac` | HMAC-SHA256 of the manifest under the argus key |
| `MANIFEST.sha256.sig` | with `--sign-key`: SSH signature, namespace `argus-evidence` |

`argus verify --evidence` checks the manifest (no edited, missing or extra files), the MAC when
it has the key, the SSH signature when given `--allowed-signers`, and then re-verifies the
baseline seal and journal chain from the copies in the zip. Without the key it says exactly what
it couldn't check, rather than passing silently.

Allowed-signers entries name the namespaces a key is trusted for. To use one key for both
baselines and packs:

```
ops@example.com namespaces="argus-baseline,argus-evidence" ssh-ed25519 AAAA...
```

A key trusted only for `argus-baseline` can't vouch for a pack, and the reverse is also true.
