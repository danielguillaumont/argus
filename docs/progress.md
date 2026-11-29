# Progress

| Phase | Status | PR | Notes |
|---|---|---|---|
| 0: Tooling | ✅ 2026-11-29 | #8 | ruff (E, F, W, B, I, UP, S, SIM), 85% branch-coverage gate (88% at merge), full OS matrix on PRs |
| 1: MITRE ATT&CK mapping | ✅ 2026-11-29 | #10 | 29 techniques across signatures, paths and behavioural rules; text/JSON/SARIF/HTML output; Navigator coverage and per-scan layers; generated mapping doc with a drift test |
| 2: Provenance layer | ✅ 2026-11-29 | #11 | dpkg/rpm/pip/git verdicts; real Ubuntu e2e (inert .deb: upgrade, tamper, forged manifest, conffile, removal) plus a real `apt-get install nginx` (69/69 under /usr explained); real Fedora rpm e2e |
| 3: Forensic timestamps and real-time | ✅ 2026-11-29 | #12 | format-2 baselines (ctime, inode), backdated-new-file rule, append/rotation-aware logs, inotify watch (~0.1 s to alert, CI asserts < 1 s), fast mode |
| 4: Root can't forge it | ✅ 2026-11-29 | #13 | ssh-keygen -Y signed baselines with allowed-signers, `sign`, heartbeat dead-man's switch with `alive` entries, journal witness with `verify --witness`, ADR 0001 |
| 5: Measured, not claimed | ⏳ | | |
| 6: Speaks SOC and audit | ⏳ | | |
| 7: See it in 10 seconds | ⏳ | | |
