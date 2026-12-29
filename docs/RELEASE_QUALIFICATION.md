# 0.5.0 release qualification

`0.5.0-rc.3` was published as a prerelease from commit
`07522baee0f440563b5b830a8e329e6723d5498d`.
`0.5.0-rc.4` was tagged but its GHCR publishing job failed; do not publish its
draft or reuse its tag. `0.5.0-rc.5` is prepared for qualification. Use this
checklist for this candidate and the first stable release. Their version in
`VERSION`, changelog and rendered release notes must agree. A passing
pull request qualifies only the revision it tested. Record the merged commit
SHA; require green `main` CI and complete the pre-tag human checks against that
revision before pushing a new release tag. The tag triggers release-specific
checks and a draft. Review their results and the draft assets before
publication. A stable `v0.5.0` tag needs a separate decision after candidate
feedback and any fixes.

This checklist is a procedure, not a claim that the candidate has passed. Keep
test output, image/toolchain versions, package hashes, and any redacted host
notes with the release record. Private reports, archives, configuration and API
keys must stay out of the repository and public release assets.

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

## Human acceptance on the candidate

Record the host, installed candidate package version, date, command results and
redacted observations. Do not overwrite or publish existing private host data.
The maintainer's December 13 Kali lifecycle test used an earlier source revision;
it is useful history, but it does not qualify `0.5.0-rc.4`.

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

If a gate fails, fix it on a new revision and repeat affected checks. If the
candidate was already tagged, use a new prerelease number for changed code; do
not silently move a published tag. Do not call `0.5.0` stable based only on
green automation.

## Known scope limits to review

| Area | Current boundary |
| --- | --- |
| Audit | Optional tools and sources can be absent or fail. Authentication parsing covers supported current files, not journald or rotated logs. AIDE requires an initialized database; a recognized missing input database is unavailable coverage, while other scanner errors remain failures. Findings and severity are advisory. |
| Host operations | No automatic remediation. Default timer is opt-in. Host scans can be lengthy when optional scanners run and some package checks may contact repositories. |
| Recovery | Native same-host default configuration/data is documented and tested in a disposable Debian container. Custom paths, cross-host migration, Compose `.env`, API SQLite and monitoring volumes need separate recovery plans. |
| Dashboard | Automated browser tests use synthetic API routes and one pinned Chromium engine. Screen-reader, zoom and real-API acceptance remain human checks. |
| Platforms | Native packages are Linux only. Windows and macOS need separate designs. Package repeatability is demonstrated only within the tested toolchains. |

The first stable `0.5.0` release can be scoped to the Linux native CLI and
documented optional dashboard. Broader deployment recovery, other operating
systems and automatic remediation are later work, with their own validation.
See the [roadmap](ROADMAP.md) for the proposed sequence and acceptance criteria.
