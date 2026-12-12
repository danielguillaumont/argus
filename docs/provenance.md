# Provenance: why did a file change?

`argus scan` diffs the tree against the sealed baseline, triages each change, and then asks
every manifest it can find who owns the file. Provenance is on by default when a source exists.
`--no-provenance` turns it off, and `--sysroot DIR` points it at a mounted disk image.

## Verdicts

| verdict | when | effect |
| --- | --- | --- |
| `explained` | the new content matches a dpkg/rpm package, a pip RECORD, or git `HEAD` | severity drops to `info`, unless a content signature matched |
| `contradicted` | a manifest owns the file and the content doesn't match, or the file is gone while a manifest still lists it | package/wheel: `critical` (T1554); git: `high` |
| `edited-conffile` | a dpkg/rpm config file differs from the packaged version | `medium`, the package is named; path rules (sudoers, PAM...) still apply |
| `forged` | a package's manifest changed but its version didn't | `critical`, and that package explains nothing |
| *(none)* | no manifest owns the file | triage decides alone |

Every finding in `--json` and SARIF output carries a `provenance` object
(`verdict`, `source`, `owner`) when there is one. The HTML report shows it as a chip.

## Sources

**dpkg** is read straight from `var/lib/dpkg`: the `status` file for installed packages,
versions and conffile MD5s, `info/<pkg>.md5sums` for file MD5s, and `info/<pkg>.list` for
symlinks (md5sums never lists them). On merged-`/usr` systems, a manifest entry for `bin/x` also
matches `usr/bin/x`. No subprocess is involved, so it works on an offline image.

**rpm** runs one `rpm -qa --qf` query per scan, which returns every file with its digest
(SHA-256 on current distros), config flag, and owning package. It runs only if `rpm` and an rpm
database exist.

**apk** (Alpine) is read straight from `lib/apk/db/installed`, with no subprocess:
- **Checksums:** each file's `Z` checksum is `Q1` + base64 SHA-1 (`Q2`, SHA-256, is accepted too).
  For a symlink, apk records the checksum of its target path, so a package link pointed somewhere
  else is `contradicted`. dpkg and rpm can't check links.
- **busybox applet links:** the links like `/bin/ls -> /bin/busybox` are made by busybox's install
  script, so they aren't in the database. argus counts the paths listed in
  `/etc/busybox-paths.d/busybox` as busybox's, provided a package shipped that list, and each must
  still point at `/bin/busybox`.
- **Config files:** apk has no conffile list; it protects `/etc` as a whole. So `etc/` counts as
  config, except `etc/init.d` (OpenRC scripts) and `etc/apk`.
- **Forged entries:** the baseline seals a hash of each package's database stanza. A checksum
  rewritten without a version bump is `forged`.

**pip** reads every `*.dist-info/RECORD` under a `site-packages` or `dist-packages` directory
that holds a changed file. A `.pth` file that no RECORD vouches for is `high` (T1546), because
Python executes `.pth` lines at every interpreter start.

**git** applies when the watched root is inside a work tree. It compares each file's blob SHA-1
to `git ls-tree HEAD` and allows for CRLF checkouts. Deletions are explained if the file was
tracked in the baseline's `HEAD` and isn't in the current one. git runs with a fixed argv,
`core.fsmonitor=false`, and no shell.

## Removals

A deleted file still listed by an installed package is `contradicted`. A deletion is
`explained` only if the package or wheel that owned the file *at baseline time* was upgraded or
removed. The baseline records owners for exactly this. A deleted log with no owner is still
the anti-forensics finding it always was.

## What the baseline seals

```json
"provenance": {
  "packages": {"dpkg:coreutils": ["9.4-3ubuntu6", "<sha256 of coreutils.md5sums>"]},
  "owners":   {"dpkg:coreutils": ["bin/ls", "bin/cat"]},
  "git":      {"head": "1a2b3c4..."}
}
```

It's covered by the same HMAC as the file hashes, so it can't be edited to make a forged
manifest look like the original.

## Limits

- Root can forge a version bump *and* a matching manifest. argus can't tell that from a real
  upgrade by reading the box alone. A baseline sealed from a known-good image, kept off the box,
  is the stronger reference.
- pip RECORD only covers files under `site-packages`. Console scripts in `bin/` aren't
  looked up.
- git only knows `HEAD`. A malicious commit made on the box explains its own files, though
  content signatures still run on them.
- Files that maintainer scripts generate (`ld.so.cache`, `systemctl enable` links, `rc*.d`
  links) aren't in any manifest, so they stay unexplained.

## Tests

- `tests/test_provenance.py`: synthetic dpkg, rpm, pip and git fixtures for every verdict.
- `tests/system/dpkg_e2e.py`: on a real Ubuntu container, builds and installs an inert `.deb`,
  upgrades, tampers with it, forges its manifest, edits its conffile, and removes it. With
  `ARGUS_E2E_APT=nginx` (set in CI) it also measures a real `apt-get install`.
- `tests/system/rpm_e2e.py`: tampers with `/usr/bin/ls` and `/etc/login.defs` on Fedora.
