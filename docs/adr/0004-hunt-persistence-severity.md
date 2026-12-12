# ADR 0004: In `argus hunt`, unowned persistence files start at medium

- Status: accepted
- Date: 2026-12-11
- Phase: 8 (`argus hunt`)

## Context

BUILD_PLAN.md (Phase 8) gives an unowned persistence file the severity of triage's matching path
rule, which is usually `high`. That covers systemd units, cron entries, sudoers, PAM files,
init scripts and shell profiles.

In `scan` that is right. There, a *new* unit since the baseline is something to look at now.

`hunt` has no baseline, so it sees every unit, crontab and key an admin ever wrote. A real server
has an app unit in `/etc/systemd/system`, a root crontab and a deploy key, and none of those are
packaged. At `high`, every server would open the hunt with a column of false alarms. Responders
would learn to skip it, and that's exactly where the planted unit would sit.

## Decision

- An unowned persistence file starts one step below the path rule: `high` becomes `medium`.
  `ld.so.preload` stays `critical`, since a legitimate one is rare.
- It goes back up when there is evidence, not just existence:
  - **Runs from somewhere suspicious:** a unit whose `ExecStart` runs from a world-writable or
    hidden directory is `critical`. A cron, rc or profile line that does the same is `high`.
  - **Backdated:** its mtime is older than its ctime. A real `touch -d` gets `high`; a burst of
    20 or more is an unpacked archive and doesn't count.
  - **`--since`:** its inode changed inside the incident window the responder gives, so it rises
    to `high`.
- `authorized_keys` files are never packaged. They are `medium`, listed with their key count for
  review.

## Consequences

- Without `--since`, a planted unit that starts a binary from `/usr/local/bin` sits at `medium`
  beside the admin's own units. The benchmark reports both runs (with and without the window),
  so this is measured, not hidden.
- With `--since`, an admin's own change inside the window is also raised. That is the right
  call during an incident: the window is when the responder trusts nothing.
