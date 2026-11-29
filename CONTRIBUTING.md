# Contributing

argus runs on the standard library only. Please keep it that way: no runtime dependencies.

```bash
python -m unittest discover -s tests -v   # the whole suite, a few seconds
python examples/attack_demo.py            # end-to-end sanity check
python tools/render_demo_svg.py           # if you changed CLI output, refresh docs/demo.svg
```

## Adding a triage rule

Rules live in [`argus/triage.py`](argus/triage.py).

- **Content signature:** add a `(label, severity, compiled bytes regex)` tuple to `SIGNATURES`.
  Anchor it on something an attacker *needs* (`$_GET` reaching `system(`, `/dev/tcp/host/port`),
  not on a variable name they can rename.
- **Path or name heuristic:** extend `_SENSITIVE_NAMES`, `_SENSITIVE_GLOBS`, `_EXEC_EXT` or `_BAIT_EXT`.
- Every rule needs a test in `tests/test_triage.py` that builds the file and asserts the severity,
  and ideally a test showing a lookalike benign file is *not* flagged.

Keep test fixtures inert: they should look like attacker tooling to a regex, not work as it.

## Security issues

Please don't open public issues for ways to blind argus. See [SECURITY.md](SECURITY.md).
