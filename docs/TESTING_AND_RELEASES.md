# Testing and releases

Run source commands from the repository root unless a section says otherwise.

## Tests and CI

Create the local environment once, then run the deterministic unit tests whenever you change the code:

```bash
make venv
make test
```

The unit tests use temporary logs, reports, and databases; they do not scan the development machine. CI builds packages twice to check repeatability and install-tests the Debian package on Debian, Ubuntu, and Kali and the RPM on Fedora and openSUSE Tumbleweed, including integrity-baseline setup, a scan, and an HTML report in each environment.

Debian CI and the Debian release-container test also exercise a higher-version
upgrade, removal, and reinstallation. They verify preserved configuration, baseline
and report contents, ownership, permissions, and expected dpkg states. The shared
installed-package smoke test uses `scan --no-delivery`. Lifecycle testing requires
root, `SECUREWATCH_DISPOSABLE_TEST=1`, and a Docker/Podman container marker; the helper
is intended for disposable containers, where it modifies and removes SecureWatch.
Systemd timer execution remains a host/VM validation step.

Dashboard qualification uses Node.js 24 and pinned Playwright/axe tooling:

```bash
cd frontend
npm ci
npx playwright install chromium --only-shell
npm test
npm run test:browser
```

CI browser checks run on Ubuntu 24.04 with Playwright's dependency installer.
They exercise the production build with synthetic API responses: keyboard focus,
filters, disclosures, persona guidance, pagination, CSV contents, empty/error states,
and narrow layouts at 320/375 px. Axe checks the rendered views, including expanded
guidance. Release draft creation requires this browser job as well as the existing
verification job. Test results/traces contain synthetic data and are ignored by Git.

For each release candidate, also review keyboard use with a real API, browser zoom,
contrast in the deployed theme, and a native screen reader. Verify report selection,
announced result counts, visible focus, horizontal table scrolling, and exported
rows against the selected filters. These human checks remain part of qualification;
automated scans cover only some accessibility issues, as explained in the
[Playwright accessibility guide](https://playwright.dev/docs/accessibility-testing).

CI and release verification also audit the resolved Python runtime/development
environment with `python -m pip_audit --strict --progress-spinner off`. Both API
requirement files are installed for that check. Known advisories and audit failures
block verification; advisory data is fetched from the audit service. This checks
Python package metadata against known advisories, with coverage distinct from
container OS packages and application exploitability. Release verification runs
frontend unit tests before building the dashboard, alongside its npm audit policy.

To run the actual host scan manually, use `make run`; it reads system state and writes generated files under `data/`.

## Releases

[`v0.5.0`](https://github.com/Aymane27-Rio/SecureWatch/releases/tag/v0.5.0)
is the first published stable Linux release. It was qualified against the exact
tagged revision; later releases need their own checks.

Release versions use semantic version tags. Use a suffix for pre-releases, for example `v0.5.0-rc.6`; use `v0.5.0` for a stable release. Before tagging each candidate, require green `main` CI and the pre-tag human checks in the [qualification checklist](RELEASE_QUALIFICATION.md) against its exact merged revision. Review the tag workflow and draft before publication.

Pushing a `v*` tag runs the release workflow. The tag must match `VERSION`; the workflow rebuilds and install-tests the Debian package and tests the RPM on Fedora and openSUSE Tumbleweed, generates checksums, and creates a GitHub draft with version-correct install instructions and release notes. It then builds, smoke-tests, and publishes the three GHCR images. Tags containing a suffix are marked as pre-releases; a tag such as `v0.5.0` creates a stable release draft. Review all release jobs, make the images public, verify anonymous pulls, and then publish the draft from the GitHub Releases page.

From a source checkout, verify a published release's public package downloads,
checksum manifest, tag commit, and anonymous Linux amd64 image manifests with:

```bash
python3 packaging/verify_published_release.py v0.5.0
```

The verifier uses the Python standard library and does not require GitHub
credentials. It checks image metadata and downloaded package bytes; a Docker
Engine pull and working quickstart stack are separate release gates.

On a disposable Linux x86_64 host with Docker Engine and the Compose plugin,
exercise the published images and quickstart stack with:

```bash
bash packaging/smoke-test-public-quickstart.sh v0.5.0
```

The script verifies the public release, pulls its images into a temporary
Compose project, checks the dashboard, API authorization, and monitoring health,
then removes its test containers, volumes, and temporary files. It does not read
the checkout's private `data/` directory or `.env`. A maintainer can run the
same check on a disposable GitHub-hosted runner through **Actions → Public
release quickstart → Run workflow**, entering the published tag. Podman is a
separate runtime and does not satisfy this Docker Engine check.

For a prerelease, the downloadable Debian filename uses a dot before the suffix
(for example, `securewatch_0.5.0.rc.2_all.deb`), while its internal Debian
package version uses a tilde (`0.5.0~rc.2`) for upgrade ordering. Release notes
and `SHA256SUMS` use the downloadable filename.
