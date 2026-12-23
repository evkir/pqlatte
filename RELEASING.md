# Releasing

Releases are published to PyPI by `.github/workflows/release.yml` using
Trusted Publishing (OIDC). No PyPI token exists in this repository.

## One-time setup

1. PyPI → Account settings → Publishing → **Add a new pending publisher**:
   project `pqlatte`, owner `evkir`, repository `pqlatte`,
   workflow `release.yml`, environment `pypi`.
2. GitHub → Settings → Environments → **New environment** `pypi`.
   Add yourself as a required reviewer and limit deployment to tags `v*`.

## Each release

```bash
git checkout main && git pull
# first, in a normal PR: __version__ in src/pqlatte/__init__.py and CHANGELOG.md
git tag -a vX.Y.Z -m "pqlatte X.Y.Z"
git push origin vX.Y.Z
```

The workflow tests first, then builds in a job of its own with nothing but uv and the
tools pinned by hash in `.github/build-constraints.txt`. PyPI shows the build's
attestation next to each file.

The workflow refuses to publish if the tag does not equal
`v` + `pqlatte.__version__`. Approve the `pypi` deployment in the Actions tab.
PyPI never accepts the same version twice, so a bad release is fixed by a new
version, not by re-uploading.
