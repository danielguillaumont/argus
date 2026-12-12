# Releases: what ships, how to check it, how to cut one

## What a release contains

| file | what it is |
|---|---|
| `argus.pyz` | The whole tool in one file. It runs on any Python 3.10+ with nothing installed: `python3 argus.pyz hunt /`. |
| `argus_fim-X.Y.Z-py3-none-any.whl`, `argus_fim-X.Y.Z.tar.gz` | The wheel and sdist, for `pip install`. |
| `SHA256SUMS` | The SHA-256 of each of the files above. |

Each file also has a signed **build-provenance attestation**: GitHub's record of which workflow,
commit and tag built it.

## Check a download before you run it

Use a clean machine for this, not the suspect box. The point is not to trust the box you're
investigating.

```bash
curl -LO https://github.com/danielguillaumont/argus/releases/latest/download/argus.pyz
curl -LO https://github.com/danielguillaumont/argus/releases/latest/download/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify argus.pyz -R danielguillaumont/argus
```

Or rebuild it yourself and compare. The build is reproducible ([ADR 0005](adr/0005-reproducible-pyz.md)):

```bash
git clone https://github.com/danielguillaumont/argus && cd argus && git checkout v1.1.0
python3 tools/build_pyz.py   # prints the SHA-256: the same line as in SHA256SUMS
```

Then copy the checked file to the box and run `python3 argus.pyz hunt /` as root.

## Cutting a release (maintainer)

1. Bump `argus/__init__.py` `__version__` and add a `## X.Y.Z` section to `CHANGELOG.md`.
   Merge that through a PR as usual.
2. Tag main and push the tag: `git tag vX.Y.Z && git push origin vX.Y.Z`.
3. `.github/workflows/release.yml` then runs these steps:
   1. It checks that the tag matches `__version__`.
   2. It builds `argus.pyz`, the wheel and the sdist, writes `SHA256SUMS`, and attests all three.
   3. It runs `argus.pyz` in a bare `ubuntu:24.04` with only `python3`.
   4. It publishes the GitHub release, with notes from the changelog, then downloads the
      release again and verifies the checksums and the attestation.

### PyPI (one-time setup by the repository owner)

PyPI uses **trusted publishing**: the workflow proves who it is with an OIDC token, so no PyPI
password or API token is ever stored in the repository. Until this setup is done, the `pypi` job
is skipped and the `pypi-skipped` job says why.

1. Sign in at <https://pypi.org>. Go to *Your account → Publishing → Add a new pending publisher*
   and fill in:
   - PyPI project name: `argus-fim`
   - Owner: `danielguillaumont`, repository: `argus`
   - Workflow name: `release.yml`
   - Environment name: `pypi`
2. On GitHub, open *Settings → Environments → New environment* and name it `pypi`.
   Optionally, add yourself as a required reviewer so each upload waits for your click.
3. On GitHub, open *Settings → Secrets and variables → Actions → Variables* and add
   `PYPI_PUBLISH` with the value `true`.

The next tag publishes to PyPI. To publish a release that already exists, open its `release` run in
the Actions tab and choose *Re-run all jobs*. The GitHub release step re-uploads the same bytes.

### GitHub Marketplace (optional, owner)

`action.yml` already has the branding and both modes, `scan` and `hunt`. To list it, edit the
release on GitHub and tick *Publish this Action to the GitHub Marketplace*. GitHub asks you to
accept the Marketplace terms the first time.
