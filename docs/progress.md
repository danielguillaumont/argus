# Progress

| Phase | Status | PR | Notes |
|---|---|---|---|
| 0: Tooling | ✅ 2026-11-29 | #8 | ruff (E, F, W, B, I, UP, S, SIM), 85% branch-coverage gate (88% at merge), full OS matrix on PRs |
| 1: MITRE ATT&CK mapping | ✅ 2026-11-29 | #10 | 29 techniques across signatures, paths and behavioural rules; text/JSON/SARIF/HTML output; Navigator coverage and per-scan layers; generated mapping doc with a drift test |
| 2: Provenance layer | ✅ 2026-11-29 | #11 | dpkg/rpm/pip/git verdicts; real Ubuntu e2e (inert .deb: upgrade, tamper, forged manifest, conffile, removal) plus a real `apt-get install nginx` (69/69 under /usr explained); real Fedora rpm e2e |
| 3: Forensic timestamps and real-time | ✅ 2026-11-29 | #12 | format-2 baselines (ctime, inode), backdated-new-file rule, append/rotation-aware logs, inotify watch (~0.1 s to alert, CI asserts < 1 s), fast mode |
| 4: Root can't forge it | ✅ 2026-11-29 | #13 | ssh-keygen -Y signed baselines with allowed-signers, `sign`, heartbeat dead-man's switch with `alive` entries, journal witness with `verify --witness`, ADR 0001 |
| 5: Measured, not claimed | ✅ 2026-11-29 | #14 | corpus 16/16 at high+ (worst rank #17 of 179, 1/163 benign high); AIDE head-to-head on Ubuntu 24.04 (attacks at #2/#1/#4 vs AIDE #221/#260/#50, 4 highs); 0 signature hits on 3,785 WordPress files; found and fixed archive-extract backdating FPs, systemd enable-link and eipp.log.xz FPs; anchored ignores; CI bench job |
| 6: Speaks SOC and audit | ✅ 2026-11-29 | #15 | ECS 8.11 + CEF on scan/watch (tamper event included), 6 Sigma rules evaluated against real events, `argus evidence` packs with controls mapping, `verify --evidence` round-trip and tamper tests |
| 7: See it in 10 seconds | ✅ 2026-11-29 | #16 | `argus demo` in the package (five acts, ~0.7 s with `--fast`), README revamp (mermaid layers, comparison table), `docs/index.html` explainer with tested numbers, v1.0.0 |
| 8: argus hunt, no baseline needed | ✅ 2026-12-12 | #25 | baseline-free sweep: package files vs dpkg/rpm/pip/git, rewritten dpkg manifests by ctime, unowned setuid/system/tmp executables, persistence, signatures, live processes; benchmark vs debsums and `dpkg --verify` in `bench/results/hunt.json`; unowned persistence starts at medium ([ADR 0004](adr/0004-hunt-persistence-severity.md)); 11/11 planted attacks high or worse live and offline, 0 other highs, vs 1/11 for debsums and `dpkg --verify` |
| 9: Ship it as a drop-in tool | ✅ 2026-12-12 | #26 | reproducible 71 KB `argus.pyz` (zipfile, not zipapp: [ADR 0005](adr/0005-reproducible-pyz.md)), bare-container smoke test on every PR, tag-driven release with SHA256SUMS and build-provenance attestations verified after upload, action `mode: hunt`, v1.1.0; on [PyPI](https://pypi.org/project/argus-fim/) through trusted publishing (no token stored), `pip install argus-fim` checked in a fresh container; [release run](https://github.com/danielguillaumont/argus/actions/runs/48925788686): published assets pass `sha256sum -c` and `gh attestation verify` (signed by `release.yml@refs/tags/v1.1.0`), and a local rebuild of the tag matches the published SHA-256 |

## After 1.0

- 2026-11-30: the AIDE head-to-head moved off PRs to main, nightly and on demand; the corpus still gates every PR ([ADR 0003](adr/0003-headtohead-off-prs.md)). The bench job has a 60-minute timeout (#21).
