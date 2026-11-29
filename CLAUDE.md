# CLAUDE.md: operating rules for building argus 1.0

`BUILD_PLAN.md` is the source of truth. Read it before starting a phase. If you need to deviate,
write an ADR in `docs/adr/` explaining why, then continue.

## Workflow
- One phase at a time, in order:
  1. `git checkout main && git pull`, then create branch `phase-N-short-name`.
  2. Make small Conventional Commits (`feat:`, `fix:`, `test:`, `docs:`, `ci:`, `refactor:`).
  3. Run the local check below until it's green.
  4. Push and open a PR titled `Phase N: <name>`. Its body lists each acceptance criterion with
     ✅ and the test or command that proves it.
  5. Squash-merge only when CI is green. If CI fails, fix on the same branch.
  6. Update `docs/progress.md`.
- If an acceptance criterion can't be met in this environment, skip it with a reason in the
  test, the PR and `docs/progress.md`. Don't drop it silently.

## Local check
```bash
ruff check . && ruff format --check .
coverage run -m unittest discover -s tests && coverage report      # fails under 85% branch
python examples/attack_demo.py
```
Linux-only behaviour (dpkg, inotify, ctime) is checked in Docker before pushing:
```bash
docker run --rm -v "$PWD":/src -w /src <ubuntu image with python3> python3 -m unittest discover -s tests
```

## Code standards
- **The runtime has zero dependencies.** Standard library only. Optional extras must stay
  optional and be tested both with and without them.
- Python 3.10+, type hints on new code, dataclasses for value objects.
- Errors are actionable. Exit codes: 0 clean, 1 drift, 2 tampering, 3 error.
- Every new behaviour gets tests. Unit tests make no network calls.
- argus is a detector: it never modifies, deletes or quarantines watched files.

## Safety
- Attack fixtures are inert: strings that match a signature, never working tools. Use
  documentation-range IPs (`198.51.100.0/24`, `203.0.113.0/24`).
- Real-system tests run only in CI VMs or throwaway containers.

## Git and attribution
- Don't add Claude, Anthropic or any AI as an author, co-author or contributor. No
  `Co-Authored-By` trailers and no "generated with" lines, anywhere.
- Never force-push `main`. Never commit `.argus/`, keys or tokens.
