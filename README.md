# argus

**A hundred-eyed file integrity monitor with tamper-sealed baselines.**

`argus` takes a SHA-256 fingerprint of every file in a directory, seals that
baseline with an HMAC key, and tells you exactly what changed afterwards:
files added, modified, removed, renamed, or with new permissions. If someone
edits the baseline to hide their tracks, argus refuses to trust it and exits
loudly.

Pure Python standard library. No dependencies. Linux, macOS, Windows.

```text
$ argus init /srv/www
argus  sealed 1,284 files in 0.41s
       baseline  /srv/www/.argus/baseline.json

$ argus scan /srv/www
argus  1284 files under watch, baseline sealed 2026-11-29T22:04:11Z
  ~ modified    wp-includes/functions.php
  + added       wp-content/uploads/2026/11/shell.php
  > renamed     .htaccess -> .htaccess.bak
       3 changes
```

## Why another FIM?

Tools like Tripwire and AIDE are powerful but heavy to set up. Most quick
"hash my files" scripts share one flaw: **the baseline is just a file**. An
intruder who can plant a web shell can usually rewrite `baseline.json` as
well, and then the monitor reports that nothing changed.

argus signs the baseline with a key you can keep somewhere else (an env var
in CI, a secrets manager, a different machine). An edited baseline fails
verification, and argus exits with its own code instead of reporting a clean
tree:

```text
$ argus scan /srv/www
HERMES WAS HERE. baseline seal does not match: it was edited, or sealed with a different key.
       The watcher was put to sleep. Trust nothing this baseline says.
$ echo $?
2
```

## Install

```bash
pip install git+https://github.com/<you>/argus
# or just run it from a checkout:
python -m argus --help
```

## Usage

| command | what it does |
| --- | --- |
| `argus init [PATH]` | hash everything and seal a baseline (`--force` to reseal after a deploy you trust) |
| `argus scan [PATH]` | compare against the baseline (`--json` for machines, `--report out.html` for humans) |
| `argus watch [PATH]` | keep watching and print drift as it happens |
| `argus peacock [PATH]` | scan and write a self-contained HTML report |

Common flags: `-b/--baseline FILE` puts the baseline somewhere other than
`<path>/.argus/`, `-i/--ignore GLOB` (repeatable) skips matching files, and
`-e/--eyes N` sets how many files are hashed in parallel.

### Exit codes

| code | meaning |
| --- | --- |
| `0` | clean, nothing changed |
| `1` | drift detected |
| `2` | the baseline seal is broken (tampering, or the wrong key) |
| `3` | usage or runtime error |

These make argus easy to drop into cron, systemd timers, and CI.

### Watch mode

`argus watch` is built to be cheap. Every tick it only `stat`s files (size,
mode, mtime). It re-hashes when that metadata changes, plus a full deep scan
every `--deep-every` ticks, which catches changes made with a forged mtime.
On every re-hash it also re-checks the baseline seal. It prints only *new*
changes, and tells you when an earlier change has been reverted.

```bash
argus watch /etc --interval 5 --deep-every 60
```

### In CI: catch unexpected changes to build output

```yaml
- run: pip install git+https://github.com/<you>/argus
- run: argus init dist
- run: ./post-build-step.sh   # anything that shouldn't touch dist/
- run: argus scan dist --report argus-report.html
  env:
    ARGUS_KEY: ${{ secrets.ARGUS_KEY }}
```

## The sealing key

- `ARGUS_KEY` (env var) wins if set, which suits CI secrets.
- Otherwise argus creates a random 256-bit key at `~/.argus/key` (mode `0600`)
  on first `init`. Set `ARGUS_HOME` to put it elsewhere.

The seal is only as good as the key's separation from the files it protects.
An attacker who has root *and* the key can forge a baseline. For real
assurance, keep the key off the box, or ship the baseline to read-only
storage.

## What it records

For each file: SHA-256, size, permission bits, and mtime. argus records
symlinks as links (it hashes the target path) and never follows them, so a
planted `ln -s / loot` can't make it walk the whole disk. Unreadable files are
reported, not silently skipped.

Ignored by default: `.git`, `.hg`, `.svn`, `.argus`, `__pycache__`, `*.pyc`,
`.DS_Store`, `Thumbs.db`, `.venv`, `node_modules`.

## Development

```bash
python -m unittest discover -s tests -v
```

## Lore

In Greek myth, **Argus Panoptes** was a giant with a hundred eyes, and some of
them were always awake. Hera set him to watch over Io. **Hermes** lulled every
eye to sleep with music and then killed him. Hera set his eyes into the tail of
the **peacock**, where they still keep watch.

So: `--eyes` is how many workers hash in parallel, watch mode never fully
sleeps, a forged baseline means Hermes got to the watcher first, and
`argus peacock` puts the eyes on display.

## License

MIT
