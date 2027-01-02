# Changelog

Changes are grouped by release; versions follow Semantic Versioning. Entries under
Unreleased are development work and do not declare a stable release.

## Unreleased

### Security

- Refuse privileged scans with untrusted storage paths, open the shared scan
  lock without truncation, and avoid path-based chown after report writes.
- Export report readability and freshness metrics, and alert when the latest
  report is missing, invalid, unreadable, or stale.
- Send the API ingestion key to curl through standard input instead of a
  process argument, and reject header-breaking newline characters.

### Documentation

- Add contributor, conduct, security, support, and accessibility guidance,
  a pull request template, and clearer issue routing.
- Record the completed `0.5.0` release qualification and update development
  documents after publication.
- Put the native CLI quickstart and coverage/drift summary at the top of the
  README, move detailed operations into linked guides, and add a first-module
  contribution path.

## 0.5.0

This is the first published stable Linux release, prepared from the
`0.5.0-rc.6` line. The native CLI and optional dashboard remain within the
documented Linux scope. The exact merged stable revision passed qualification.

### Maintenance

- Add a manual Docker Engine check that pulls published release images and runs
  the quickstart stack in an isolated project, with cleanup after the test.

## 0.5.0-rc.6

This prerelease includes changes merged after the published `0.5.0-rc.5`.
It was published from commit `4879cc3ced435de362b9f790c634c889bda44338`.

### Maintenance

- Reuse a complete draft release when a tag workflow is rerun. Refuse duplicate
  or partial drafts and verify existing asset SHA-256 digests before proceeding.
- Verify published package bytes, release tag identity, and anonymously available
  Linux amd64 container manifests with a read-only release qualification command.
- Retry the openSUSE OSS repository through a direct listed mirror in disposable
  CI containers when its default mirror refresh fails.

### Added

- Inspect recent system-journal `sshd`, `sshd-session`, and `sudo` entries when
  neither supported authentication log file exists. Bound journal reads and
  report entry-limit truncation as partial audit coverage.
- Write authentication audit output to a private temporary file and publish it
  atomically, preserving existing output if publication fails.

## 0.5.0-rc.5

This candidate follows the tagged but unpublished `0.5.0-rc.4`. Its runtime
scanner and dashboard code are unchanged from `0.5.0-rc.3`; the release
workflow passed after the GHCR package permissions were corrected, and
`0.5.0-rc.5` was published as a prerelease.

### Fixed

- Test the dashboard NGINX configuration inside the running Compose stack, where
  the `webapi` upstream hostname resolves. A standalone container test blocked
  RC4's GHCR publishing job before any images were pushed.

## 0.5.0-rc.4

This candidate includes changes made after the published `0.5.0-rc.3`.
Its tag was pushed, but the GHCR smoke test failed and this candidate was not
published. The corrected workflow is part of `0.5.0-rc.5`.

### Added

- Publish versioned GHCR images for the exporter, API, and dashboard after
  release qualification. Add a Compose quickstart using those images and a
  release gate for public pulls and a working stack.
- Show the dashboard's scan comparison, audit coverage gaps, and advisory
  guidance near the top of the README with synthetic-data screenshots.

### Fixed

- Include the README screenshots in native package documentation so image links
  work when the README is read from an installed package.

## 0.5.0-rc.3

This candidate includes changes made after `0.5.0-rc.2`. It is not a stable
release; see [the qualification checklist](docs/RELEASE_QUALIFICATION.md) for
the evidence required before tagging or publishing it.

### Documentation

- Record the post-stable roadmap for analyst data, company-host integration,
  opt-in remediation, optional AI follow-up and ongoing UI acceptance.

### Fixed

- Report an explicitly missing AIDE input database as unavailable audit coverage,
  while preserving generic failures for other AIDE errors.
- Match prerelease Debian download filenames in release notes and `SHA256SUMS`.
  Keep the package's internal `~` version for correct Debian upgrade ordering.

## 0.5.0-rc.2

This candidate includes changes made after `0.5.0-rc.1`. It is not a stable
release; see [the qualification checklist](docs/RELEASE_QUALIFICATION.md) for
the evidence required before tagging or publishing it.

### Fixed

- Correct dashboard language, history-list semantics, collapsed-navigation labels
  and CSV accessible names. Add keyboard skip/focus support, result announcements,
  and labelled event scrolling/disclosures; improve advisory-label contrast.
- Contain narrow-screen table overflow, keep expanded guidance in view while
  scrolling, and distinguish failed/unloaded report counts from a valid empty scan.
- Bound local mail submission with a configurable 15-second default and forced
  termination after a one-second grace. Retain reports and continue webhook/API
  delivery after timeouts; reject invalid limits or missing timeout support
  without attempting unbounded mail delivery.
- Select GNU `gnutimeout` or verified GNU `timeout` for mail supervision. Reject
  non-GNU timeout implementations whose forced termination can leave child
  processes alive and retain the scan lock.
- Bound each audit check's runtime and captured output, including authentication
  parser output. Retain completed events, report timeout/output-limit failures,
  stop remaining process-group members and continue later checks. Make both limits
  configurable with defaults compatible with retained package configuration.
- Update both API services to FastAPI 0.168.0 and Starlette 1.10.0 after dependency
  auditing identified advisories in the previously resolved Starlette 0.48.0.
- Update the Python packaging toolchain during source environment and image setup;
  the clean Python 3.11 audit identified advisories in inherited setuptools 79.0.1.
- Return a nonzero scan status for failed mail, Slack webhook or API ingestion
  requests, retaining local artifacts and attempting remaining delivery channels.
  Report incomplete API delivery configuration and keep sensitive transport output
  out of terminal diagnostics. Honor a webhook set in the scan configuration.
- Report HTML generation failures through scan exit status and diagnostics while
  retaining JSON results and configured delivery behavior. Support a bare output
  filename in the standalone renderer.
- Publish private HTML reports atomically, preserving existing reports on failure
  and replacing destination links without overwriting their targets. Validate
  renderer input with the existing ingestion schema and normalize historical null text.
- Classify account read/parse limits and SSH total-time-budget failures as audit
  coverage gaps. Terminal diagnostics now include module-reported failures,
  partial audits, and unavailable checks.
- Emit authentication coverage events instead of silently omitting the check when
  supported log files are absent or no anomalies meet the reporting criteria.
  Distinguish unavailable sources from read failures in dashboard and package checks.
- Validate module event fields before aggregation so a malformed JSON object cannot
  break rendering or invalidate ingestion of otherwise valid findings. Keep valid
  events and emit an audit failure for the first invalid event line per module.
- Convert excessively nested JSON and oversized integer decoding failures into
  audit events instead of aborting collection.

### Maintenance

- Add pinned Chromium/axe browser qualification for dashboard keyboard workflows,
  downloads, error states and narrow layouts, required by CI and release creation.
- Document and package native CLI backup/restore instructions. Extend disposable
  Debian lifecycle qualification with a real archive/restore cycle, metadata and
  link checks, scan-lock handoff and post-restore validation. Record xattrs/POSIX
  ACLs in private lifecycle manifests; install ACL tooling only in qualification.
- Audit resolved Python runtime/development dependencies in CI and release
  verification with pinned pip-audit tooling and strict failure handling. Install
  both API manifests in that environment and run frontend unit tests before the
  release dashboard build.
- Automate Debian upgrade/removal/reinstallation preservation checks in CI and
  release containers, including hashes, ownership, permissions and dpkg states.
  Require explicit disposable-container authorization for the lifecycle helper.
- Run installed-package smoke scans with `--no-delivery`.
- Record the maintainer's 2026-12-13 Kali package lifecycle validation, its coverage
  gaps and limits, and acceptance criteria for automated Debian preservation checks.
- Use a shared coverage registry for terminal diagnostics, dashboard classification,
  and package acceptance checks; ship the registry and classifier in native packages.
- Include the shared report validator in native package payloads.
- Document the architecture, incremental milestones, release gates, and limits of
  the first reliability milestone in `docs/DEVELOPMENT.md`.

The starting version for this log is `0.5.0-rc.1`. Earlier history remains available
in Git and the published release notes; this log does not reconstruct that history.
