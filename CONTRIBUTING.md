# Contributing to SecureWatch

Contributions to scans, packaging, reports, documentation, accessibility, and
tests are welcome. SecureWatch handles sensitive host data and can run with root
privileges, so changes should be small enough to review and verify.

## Choose the right channel

- Search existing issues before opening a [bug report](https://github.com/Aymane27-Rio/SecureWatch/issues/new/choose), feature request, or general feedback item.
- For a larger change, open an issue first to discuss the problem and proposed
  behavior. A small, well-scoped fix can go directly to a pull request.
- Follow [SECURITY.md](SECURITY.md) for a suspected vulnerability. Do not post
  exploit details, credentials, or private reports in a public issue or PR.
- For help using a release, see [SUPPORT.md](SUPPORT.md). Accessibility feedback
  is also welcome; see [ACCESSIBILITY.md](ACCESSIBILITY.md).

## Set up a development checkout

Use Python 3.11 or newer and Node.js 24 for the dashboard. Host scans also need
the Linux commands described in [README.md](README.md). Docker Engine and Compose
are needed for local container checks.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r python/requirements.txt \
  -r python/dev-requirements.txt -r webapi/requirements.txt \
  -r backend/requirements.txt
npm --prefix frontend ci
```

The [development guide](docs/DEVELOPMENT.md) explains the components. Avoid
running full scans against a shared or production host while developing. Use
synthetic events and disposable hosts for tests that need root or systemd.

## Make a change

1. Create a branch from current `main`. Keep unrelated changes in separate PRs.
2. Explain the user-visible behavior and any effect on report schemas, coverage
   classification, installed files, or existing configuration.
3. Add focused tests for changed behavior and update the relevant documentation.
   If you add an audit outcome, update both the Python and dashboard coverage
   rules through `frontend/src/coverage-rules.json`.
4. Keep private reports, unredacted logs, API keys, `.env` files, real hostnames,
   usernames, and IP addresses out of commits, screenshots, test fixtures, and
   PR descriptions. Use synthetic examples or redact data before sharing it.
5. Open a PR against `main` using the repository template. Describe what you
   tested, the result, and any remaining risk or manual review needed.

## Check your work

Run the checks relevant to your change. CI also runs integration and package
checks across supported Linux environments.

```bash
make test
npm --prefix frontend test
npm --prefix frontend run build
bash -n scripts/securewatch.sh modules/*.sh packaging/*.sh
```

For Python changes, run Black and Flake8 on the paths listed in
[CI](.github/workflows/ci.yml). For dashboard interaction changes, run
`npm --prefix frontend run test:browser` after installing Playwright's Chromium
dependencies, then review keyboard and narrow-layout behavior manually.
Document checks you could not run rather than marking them as passed.

By participating, you agree to the [code of conduct](CODE_OF_CONDUCT.md).
