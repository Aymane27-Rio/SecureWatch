# Development toward 1.0.0

## Current architecture and status

The version file remains `0.5.0-rc.1`. Work on main after that tag is development
work, not a declaration that the release candidate or 1.0.0 is stable.

| Component | Responsibility and boundary |
| --- | --- |
| `bin/securewatch` | CLI dispatch, configuration paths, doctor and integrity commands |
| `scripts/securewatch.sh` | Locking, private scan artifacts, HTML rendering and optional delivery |
| `python/scan_runner.py`, `modules/` | Run Linux host checks and aggregate NDJSON events |
| `python/log_parser.py` | Read current local SSH/sudo authentication logs |
| `python/report_io.py` | Validate event fields and bound imported report reads |
| `python/report_generator.py` | Escape event content and generate private HTML reports |
| `webapi/` | Authenticated API, atomic SQLite ingestion and scan history |
| `backend/` | Optional authenticated file-backed API |
| `frontend/src/` | Dashboard, coverage classification, comparison, CSV and advisory guidance |
| `packaging/`, `.github/workflows/` | Native packages, install checks, CI and draft releases |

Implemented capabilities include Linux CLI scans, private local reports, an opt-in
timer, integrity baselines, optional Compose services, dashboard filtering,
comparison and persona guidance, and Debian/RPM builds. Implementation alone is
not evidence that all deployment combinations or upgrades have been validated.

Auth/rkhunter dashboard guidance and module event validation have merged through
PRs #30 and #31. The maintainer reported passing CI for the module validation PR;
this does not replace the remaining release qualification gates.

## Milestones and acceptance criteria

| Order | Deliverable | Measurable acceptance criteria |
| --- | --- | --- |
| 1 | Reliable module event boundary | Malformed events become explicit failures; valid findings survive; HTML and ingestion accept the result; native payload includes validator; regression checks recorded |
| 2 | Coverage and error consistency | Inventory module outcomes; reconcile CLI/dashboard/package classification with fixtures for clean, finding, failed, partial and unavailable states; make silent skips visible |
| 3 | Installation and upgrade lifecycle | Validate fresh install, preserved configuration and state on upgrade, removal, opt-in timer startup/shutdown and package repeatability on the declared distro matrix |
| 4 | Operator usability and remediation | Verify report/export consistency, keyboard and narrow-screen use, persona guidance and actionable diagnostics; any future host mutation needs explicit authorization, verification and rollback design |
| 5 | Release qualification | Complete the mandatory gates below against one immutable candidate revision and retain results before tagging 1.0.0 |

Each row is a bounded milestone, not a single combined implementation. Security
defects and regressions take priority over advancing the plan. Windows/macOS and
additional cloud integrations need separate platform designs and validation;
current native support is Linux only.

## Milestone 1 implementation scope

Problem: the runner previously accepted any decoded JSON object. Invalid text or
severity fields could break downstream HTML generation or cause the API to reject
the full report. Reproduce with `{"category":123,"severity":true}` as module output.

Change: require the generated event contract documented in README, then reuse the
shared report validator for field ranges and JSON data checks. Invalid event data
is excluded; the failure event identifies the module and first affected line
without copying the rejected payload. Existing nonzero-exit and invalid-JSON
diagnostics remain in place. The package staging list includes `report_io.py`.

Compatibility: built-in modules already emit the required fields. Custom modules
emitting incomplete objects, coerced severities, non-object data, or nonfinite
numbers must correct their output. Import rules for historical reports and the
scan exit-code behavior are unchanged.

Verification required: runner unit tests, a real subprocess collection fixture,
HTML and ingestion round trips, orchestration regression tests, Python formatting
and lint, source package payload/import check, and repeatable Debian builds.
The implementation report records the commands actually run and their results;
requirements in this document are not claims of completed validation.

Limits: this change does not bound subprocess runtime/output, guarantee complete
host coverage, inspect every SSH context, or validate external tools' conclusions.
Empty output is valid for some checks. Coverage consumers share the registry
introduced in the second increment below.

## Milestone 2, first increment: authentication log coverage

Problem: absent log files and successful parsing without reportable anomalies
previously both emitted no events. Consumers could not distinguish those states.

Change: emit `Authentication log audit unavailable` when neither supported source
exists, and an informational `Authentication log audit completed` after parsing a
source. Keep existing SSH/sudo findings unchanged. Source lookup skips only
missing files; permission and read errors continue to become failed runner checks.
Dashboard coverage recognizes the unavailable event. Native package smoke checks
require the `auth` category while allowing explicitly unavailable sources.

Acceptance: missing, empty, below-threshold, finding-producing, unreadable, and
fallback-source fixtures have distinct expected outcomes; reports stay valid and
private; frontend classification and package validation cover the new outcome.

Compatibility: consumers see an additional informational auth event on successful
parses and a low-severity event for missing sources. Absence is a coverage gap, not
an authentication attack. No changes to finding thresholds, imported report rules,
scan exit codes, or log sources. Completion is limited to the supported patterns
in the current local file; journald and rotated logs remain outside coverage.

The second increment below addresses the shared classifications and terminal
diagnostics. Neither increment qualifies a stable release.

## Milestone 2, second increment: shared coverage classifications

Problem: duplicated summary lists drifted between consumers. Account read/parse
problems and SSH total-time-budget exhaustion were missing from classification,
and the terminal counted only generic runner failures.

Change: `frontend/src/coverage-rules.json` is the canonical registry, consumed by
the dashboard and `python/audit_coverage.py`. It stays inside the existing frontend
Docker build context. Native staging copies the same JSON beside the Python
classifier so installed scans need no frontend checkout or Node runtime. The
scanner/exporter and primary API Dockerfiles also copy the registry beside Python.
The package smoke helper imports the classifier from the checkout or installed package.
The shell orchestrator invokes it to report all three nonzero coverage counts.

| Category | Failed | Partial | Unavailable |
| --- | --- | --- | --- |
| Runner (`audit`) | Any `Audit check failed:` event | — | — |
| Accounts | Database read error | Size/entry limits or malformed entries | — |
| Authentication | Read failures become runner failures | — | Supported logs absent |
| SSH | Inspection error, timeout, total-time budget | Missing/invalid settings or ports, port audit limit | Server absent |
| Integrity | AIDE error, untrusted baseline | Host mismatch, tracked file unverifiable | AIDE absent, baseline absent |
| Network | Inspection errors become runner failures | — | Listener tools absent |
| Malware | rkhunter check error | — | rkhunter absent |
| Packages | Package-manager check error | — | No supported manager |
| Firewall | nftables/UFW inspection errors | — | No supported tool |

Acceptance: registry entries classify consistently in Python and JavaScript;
ordinary findings remain separate from coverage; terminal integration covers all
three statuses and preserves delivery controls; package checks reject failed
statuses while continuing to accept partial/unavailable ones; package payloads
include the classifier and registry. Record regression/build results per revision.

Compatibility: failed terminal counts now include module-reported failures;
partial/unavailable counts are new output. Counts represent events, not unique
checks. Event contents, severity, scan exit codes, and delivery policy do not
change. Historical reports gain classification for the newly recognized labels.
Node.js 24 matches the dashboard CI environment and supports the JSON import.

Limits: matching is based on explicit summary labels, with a prefix rule for
runner failures. New module outcomes must update the registry and tests. No gap
event is not proof of exhaustive coverage. General subprocess resource limits
and installation/upgrade qualification remain separate reliability work.

## Reliability follow-up: HTML report failures

Problem: the scan suppressed renderer errors and printed success even when HTML
generation failed. The renderer truncated its destination directly and only
restricted permissions after writing. A bare standalone output filename also
failed because its parent directory was an empty string.

Change: build HTML from events validated by the existing ingestion schema, then
write a mode-0600 temporary file beside the destination, flush and fsync it, and
publish with `os.replace`. Remove temporary files on failure. Normalize historical
null text for HTML escaping. The renderer returns a clear error and nonzero status
for malformed input and filesystem failures. Use `Path.parent` for bare filenames.

The orchestrator records rendering failure, retains JSON, continues coverage
diagnostics and configured alert/API delivery, and exits 1 after that work. It
preserves `--no-delivery` and does not emit the normal completion message on this
failure path. Rendering problems are operational errors, not security findings.

Acceptance: prior output survives validation, write, and replacement errors;
temporary files are private and cleaned after handled errors; symlink/hardlink
targets are not overwritten; escaped content and historical input remain supported;
public report CLI propagates errors; scan integration verifies JSON retention,
nonzero status, delivery controls, and lock release across subsequent runs.

Compatibility: HTML failure now makes `scan` exit 1. Successful scans retain their
existing behavior. The renderer applies ingestion's 100,000-event limit and field
validation. Atomic replacement creates a new inode owned by the rendering account,
not the old inode owner; scans restore report-directory ownership when root.
Destination links are replaced. Existing referenced files retain their content.

Limits: HTML generation still builds its content in memory, and input loading is
not byte-bounded here. Uncatchable termination can leave a private temporary file.
Atomic replacement is not a guarantee of directory durability across power loss.
Delivery failure handling, general module resource limits, and install/upgrade
qualification remain separate increments. Version remains `0.5.0-rc.1`.

## Mandatory release gates

- One candidate revision with no unresolved release-blocking defects and an
  explicit list of known limitations.
- Passing mandatory unit, integration, API authentication, dependency and security
  checks; production dashboard build and documented manual usability checks.
- Validated CLI and service startup/shutdown, failure reporting, delivery modes,
  configuration persistence, install/uninstall and upgrade behavior.
- Repeatable `.deb` and `.rpm` builds with recorded toolchains, checksums, supported
  distro/Python versions and install-test results. Same-environment repeatability
  does not establish reproducibility across different toolchains.
- Reviewed configuration, installation, recovery and feedback documentation;
  changelog and release notes matching the exact candidate.
- Tag matches `VERSION`. Validate prereleases before stable tags; do not label a
  version stable based solely on a green subset of CI.

Use Semantic Versioning. Before 1.0.0, scope each release deliberately, use
`-alpha.N`, `-beta.N` or `-rc.N` as appropriate, and document compatibility changes.
After 1.0.0, breaking public-interface changes require a major version increment.
Tagging and publishing require a separate release decision after evidence review.
