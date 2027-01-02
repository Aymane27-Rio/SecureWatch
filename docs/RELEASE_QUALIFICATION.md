# 0.5.0 release record and qualification checklist

[`v0.5.0`](https://github.com/Aymane27-Rio/SecureWatch/releases/tag/v0.5.0)
is published from commit `96290edb47a3e69a7361f77b230b5a01682dc39e`.
The [tagged release workflow](https://github.com/Aymane27-Rio/SecureWatch/actions/runs/53205659079),
public package and image verification, and
[Docker Engine public quickstart](https://github.com/Aymane27-Rio/SecureWatch/actions/runs/53207308029)
passed. The maintainer accepted the documented optional AIDE coverage gap on
their Kali host and reported no release-blocking tester feedback at the stable
decision point. The remaining sections preserve prerelease history and provide
a checklist for future candidates; each future tag needs its own evidence.

For each future release, the version in `VERSION`, changelog and rendered notes
must agree. A passing pull request qualifies only the revision it tested.
Record the merged commit SHA, require green `main` CI, and complete pre-tag
checks against that revision before pushing the tag. The tag triggers separate
release checks and a draft. Review their results and draft assets before
publication. Keep test output, toolchain versions, package hashes and redacted
host notes with the release record. Private reports, archives, configuration
and API keys must stay out of the repository and public release assets.

## Prerelease and stable evidence

`0.5.0-rc.5` is [published as a prerelease](https://github.com/Aymane27-Rio/SecureWatch/releases/tag/v0.5.0-rc.5)
from commit `8cf9049961997b8ad1811a1d666dbec869ba6992`.
`0.5.0-rc.4` was tagged but its GHCR publishing job failed; its draft was not
published. `0.5.0-rc.6` was published as a prerelease from commit
`4879cc3ced435de362b9f790c634c889bda44338`.

On December 30, 2026, the public release verifier passed for `v0.5.0-rc.5`.
It resolved the tag to the commit above; downloaded the `.deb`, `.rpm`, and
`SHA256SUMS`; matched package bytes against the checksum manifest and GitHub's
recorded SHA-256 digests; and obtained anonymous GHCR manifests for the exporter,
API, and dashboard with Linux amd64 entries. The manifest digests were:

| Image | SHA-256 manifest digest |
| --- | --- |
| exporter | `10b12c100a5d03f8c34c9e5c9b8446c8da70b749bbd972996e86ce7dded9cfa8` |
| webapi | `9336a1873b80f8d5360c29a9e47670f31b306c899fbfd69fc911a731144a00c7` |
| frontend | `0c012c2fa3831c029f79e237171a81587f37264864cc738a23df9626c2d551f0` |

The maintainer also installed RC5 on Kali, confirmed `doctor` was ready and
`integrity verify --strict` reported no changes after the upgrade. The existing
configuration and data were preserved, and the service and timer stayed
disabled. These observations do not establish an RC5 full-scan result.

On December 31, 2026, the maintainer qualified the published
[`v0.5.0-rc.6`](https://github.com/Aymane27-Rio/SecureWatch/releases/tag/v0.5.0-rc.6)
candidate on Kali. The native upgrade preserved configuration and data; doctor,
strict integrity verification, the private scan and regenerated HTML report
passed. The scan produced 24 events with no failed or partial checks. AIDE was
unavailable because its input database was not initialized; the authentication
journal fallback completed after checking 17 entries. A timer-triggered scan,
controlled local delivery, and a real-API dashboard review also passed. The
maintainer reported no RC6 tester defects as of this date. The
[`v0.5.0-rc.6` release workflow](https://github.com/Aymane27-Rio/SecureWatch/actions/runs/53043334802)
passed all jobs. Public package downloads matched their checksum manifest, and
anonymous GHCR manifests were available for the three Linux amd64 images.
The [public quickstart workflow](https://github.com/Aymane27-Rio/SecureWatch/actions/runs/53047370158)
pulled those exact images with Docker Engine, checked five healthy services and
API/dashboard/monitoring endpoints, then removed the temporary stack.

For stable `0.5.0`, the maintainer installed the exact candidate on Kali,
preserved configuration and data, and passed `doctor`, strict integrity
verification, a private scan, regenerated HTML, controlled delivery and a
real-API dashboard review. The scan had 24 events, no failed or partial checks,
and one unavailable optional AIDE check because its input database was absent.
The packaged service and timer bytes matched RC6, whose timer-triggered host
scan had passed. Public package downloads matched `SHA256SUMS` and GitHub's
recorded digests; three GHCR manifests were available anonymously. The public
Docker Engine quickstart pulled those exact images, checked the stack and
removed its temporary resources. RC6 evidence supported unchanged behavior;
version-sensitive checks were repeated on the stable candidate. The public
quickstart ran after publication because it verifies public release assets.

## Candidate identity and automated gates

| Gate | Evidence to record |
| --- | --- |
| Source identity | Merged SHA, `VERSION`, clean checkout, tag target and workflow run URL. Tag and `VERSION` must match. |
| Python and shell | CI Python 3.11 tests, Black, Flake8, compile and shell syntax results; resolved Python audit result. |
| Dashboard | Node 24 locked install, unit tests, production build, npm audit, and pinned Chromium/axe browser checks on Ubuntu 24.04. |
| APIs and Compose | Authenticated/unauthenticated API responses, Compose build/start/stop, health and NGINX configuration checks from the release workflow. |
| Prebuilt containers | For release tags containing the GHCR workflow, confirm all three versioned images were published, then anonymously pull them and start `docker-compose.quickstart.yml` on Linux x86_64. Record image digests and health results. |
| Native packages | Two byte-identical builds per package in one toolchain, SHA-256 sums, package metadata, and installed CLI/report scans on Debian, Ubuntu, Kali, Fedora and openSUSE as applicable. Record toolchain, image and Python versions. |
| Lifecycle and recovery | Disposable Debian upgrade/removal/reinstallation and native archive/restore results, including preserved state and scan-lock handoff. Record any host/VM service and timer evidence separately. |
| Release assets | Draft `.deb`, `.rpm`, `SHA256SUMS`, rendered notes and install filenames match the candidate; inspect the draft before publication. |

CI and the release workflow run the mandatory automated checks. The release
workflow creates a draft after verification and package install tests, then
publishes GHCR images. All release jobs must pass before publication. CI checks
on a PR do not establish that a subsequently merged commit or tag passed the same
workflow.
Same-toolchain repeatability does not prove reproducibility across distributions
or builders.

After a release is public and its GHCR packages are public, run
`bash packaging/smoke-test-public-quickstart.sh TAG` on a disposable Linux
x86_64 Docker Engine host, or dispatch **Public release quickstart** with that
tag in GitHub Actions. The check downloads and verifies public release assets,
pulls the published images, starts an isolated Compose project, checks the API,
dashboard and monitoring endpoints, and removes test containers and volumes.
Record its workflow URL or terminal output. It never substitutes for the
candidate's host scan or human dashboard review.

## Human acceptance on the candidate

Record the host, installed candidate package version, date, command results and
redacted observations. Do not overwrite or publish existing private host data.
The maintainer's December 13 Kali lifecycle test used an earlier source revision;
it is useful history, but it does not qualify RC6 or stable `0.5.0`.

1. Review `securewatch doctor`, `integrity verify --strict`, a native
   `scan --no-delivery`, and regenerated `report` on a supported host. Check
   private artifact permissions and inspect every failed, partial and unavailable
   coverage event. An exit status of zero does not mean every audit succeeded.
2. Confirm the opt-in systemd service and timer start, finish and stop as intended
   on a disposable host or an approved maintenance window. Verify no validation
   drop-ins remain. Record startup/shutdown and configuration persistence after
   a candidate upgrade; the automated Debian lifecycle test covers the default
   package state in a container.
3. Test delivery modes against controlled mail, webhook and API endpoints. Record
   success, timeout/failure diagnostics, preserved local artifacts and the scan
   exit status. Use test destinations; `--no-delivery` is the safe local baseline.
4. Open the candidate dashboard through the real API. Navigate with a keyboard
   and a screen reader; check report selection, announced result counts,
   disclosure labels, filters and CSV rows. Review at 200% and 400% browser zoom,
   at a narrow viewport, and in the deployed theme. Record browser, assistive
   technology and any blocking defects.
5. Review install/configuration/backup instructions, issue intake and the
   candidate's release notes against the actual packages. Make a deliberate call
   on each known limitation below and any new defect before publication.
6. If this candidate publishes GHCR images, set the exporter, webapi and
   frontend container packages to **Public** in GitHub package settings. From
   an unauthenticated Docker client, pull each image using the exact release
   tag. Start the quickstart Compose stack with a temporary `.env` and private
   data directories; confirm the dashboard, API authorization and health
   checks. Stop it and remove test volumes afterward. Do not publish the
   release while its advertised images are inaccessible.

If a future gate fails, fix it on a new revision and repeat affected checks.
If the candidate was already tagged, use a new version for changed code; do
not silently move a published tag. Do not qualify a future release based only
on green automation.

## Known scope limits to review

| Area | Current boundary |
| --- | --- |
| Audit | Optional tools and sources can be absent or fail. Authentication parsing covers supported current files and a bounded system-journal fallback for `sshd`, `sshd-session`, and `sudo`; rotated files, user journals, and other identifiers are not covered. AIDE requires an initialized database; a recognized missing input database is unavailable coverage, while other scanner errors remain failures. Findings and severity are advisory. |
| Host operations | No automatic remediation. Default timer is opt-in. Host scans can be lengthy when optional scanners run and some package checks may contact repositories. |
| Recovery | Native same-host default configuration/data is documented and tested in a disposable Debian container. Custom paths, cross-host migration, Compose `.env`, API SQLite and monitoring volumes need separate recovery plans. |
| Dashboard | Automated browser tests use synthetic API routes and one pinned Chromium engine. Screen-reader, zoom and real-API acceptance remain human checks. |
| Platforms | Native packages are Linux only. Windows and macOS need separate designs. Package repeatability is demonstrated only within the tested toolchains. |

Stable `0.5.0` is scoped to the Linux native CLI and documented optional
dashboard. Broader deployment recovery, other operating
systems and automatic remediation are later work, with their own validation.
See the [roadmap](ROADMAP.md) for the proposed sequence and acceptance criteria.
