# Development toward 1.0.0

## Current architecture and status

The `0.5.0-rc.6` prerelease is published with native packages and public GHCR
images. Its tag, release workflow and public-image Docker Engine check passed.
`VERSION` is `0.5.0` for an untagged stable candidate; it has not been qualified
or published. The `0.5.0-rc.4` tag's GHCR job failed before image publication.
The broader `1.0.0` milestones remain longer-term goals. See
[the qualification checklist](RELEASE_QUALIFICATION.md)
for the remaining gates and [the roadmap](ROADMAP.md) for work after the first
stable Linux release.

| Component | Responsibility and boundary |
| --- | --- |
| `bin/securewatch` | CLI dispatch, configuration paths, doctor and integrity commands |
| `scripts/securewatch.sh` | Locking, private scan artifacts, HTML rendering and optional delivery |
| `python/scan_runner.py`, `modules/` | Run Linux host checks and aggregate NDJSON events |
| `python/log_parser.py` | Read current local SSH/sudo authentication logs or bounded system-journal entries |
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
| 5 | Release qualification | Complete the mandatory gates below against one immutable candidate revision and retain results before tagging stable 0.5.0 |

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
scan exit codes, or log sources. At this increment, completion was limited to
supported patterns in the current local file; journald and rotated logs were
outside its coverage.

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

## Milestone 3 evidence: Kali lifecycle validation, 2026-12-13

Provenance: the maintainer ran these checks on their Kali host and supplied the
terminal results during the guided validation. This record summarizes those
results; it is not a new automated test run. Private reports, configuration
contents, baseline contents and backup archives are not included here.

| Item | Observed value |
| --- | --- |
| Host | Kali GNU/Linux Rolling, systemd as PID 1 |
| Python | 3.14.10 |
| Tested source | `b09f5571360638d96edcea44c5dc16d6d76ee00f` (PR #34) |
| Initial installed package | `0.5.0~rc.1`; original build revision not recorded |
| Local validation packages | `0.5.0~rc.1.validation.1` and `0.5.0~rc.1.validation.2`, architecture `all` |

Both validation packages were built from the same tested source using the version
argument to `packaging/build-deb.sh`. Repository `VERSION` remained `0.5.0-rc.1`.
The second upgrade exercises a higher package version with unchanged application
code; it does not demonstrate a migration between different database schemas.
These are local validation artifacts, not published releases.

### Observed results

| Check | Evidence and result |
| --- | --- |
| Debian repeat build | Two builds of validation.1 compared byte-for-byte equal. SHA-256: `41e87291a5879c9b38268b18940cff5f2298ff8f5d0da02b53fedb992e590fa0` |
| First upgrade | Installed `0.5.0~rc.1` upgraded to validation.1. A custom configuration comment and all files recorded in the pre-upgrade checksum manifest survived unchanged |
| Second upgrade | validation.1 upgraded to validation.2; checksum verification included reports created after the first upgrade and passed |
| CLI readiness and integrity | Doctor reported READY. Strict built-in integrity verification reported six unchanged tracked files before and after the package lifecycle |
| Scan and report | `scan --no-delivery` completed with exit 0, JSON and HTML outputs, and explicit delivery suppression. Separate HTML regeneration retained the AIDE/auth coverage-gap messages |
| Manual systemd service | A temporary runtime ExecStart override selected `scan --no-delivery`. Service start returned 0, `Result=success`, `ExecMainStatus=0`; the oneshot returned to inactive/dead |
| Actual timer trigger | A temporary 10-second `OnActiveSec` schedule triggered the same service. Trigger and service start timestamps matched; the run completed successfully with delivery skipped |
| Runtime cleanup | Test overrides were removed. Service command returned to `securewatch scan`; timer calendar returned to `*-*-* *:00:00` with `Persistent=yes`. Both units were disabled/inactive, with no drop-ins |
| Package removal | `apt-get remove securewatch` removed the CLI and unit files. dpkg reported `deinstall ok config-files`; retained configuration/data checksums passed |
| Reinstallation | Reinstalled validation.2. dpkg reported `install ok installed`; readiness, strict integrity and the full pre-removal checksum manifest passed. Units were loaded but disabled/inactive |
| Permissions | Inspected JSON/HTML artifacts and the baseline were `0600`; data directories were `0700`; configuration was `0644`. Observed ownership was root:root, including after reinstallation for the configuration, directories and baseline |

The manual service run took about 5 minutes 9 seconds and the timer-triggered run
about 5 minutes 12 seconds, largely due to rkhunter. These are observations from
this host, not performance guarantees. The timer test used a single short trigger;
the restored hourly calendar was inspected but not observed firing at the hour.

### Coverage gaps and scope limits

- AIDE exited 18 because its configured input database `/var/lib/aide/aide.db`
  did not exist. The failed-audit classification was confirmed by running AIDE
  directly. AIDE's database was not initialized during validation.
- Neither supported authentication log was present. The scan reported
  `Authentication log audit unavailable`; journald parsing was outside that
  revision's scope.
- A successful scan exit demonstrated orchestration and HTML generation. The
  reported audit gaps remain unresolved host coverage, not clean audit results.
- This host began with an installed package. Reinstallation with retained state
  does not establish a pristine installation. No host reboot/boot-time enablement,
  purge, backup restoration, or RPM-host lifecycle test was performed here.
- Private backups were created and their archive listings checked. This is not a
  tested recovery procedure, and the checksum manifests check contents rather
  than every file's ownership, ACLs or extended attributes.

Final host state: validation.2 installed; the harmless configuration marker and
private backups retained; systemd units disabled/inactive with test drop-ins
removed. This evidence advances milestone 3 on Kali; it does not complete the
full distro matrix or declare any version stable.

### Automated Debian lifecycle preservation

The Debian CI job and Debian release-container test now call
`packaging/test-deb-lifecycle.sh` after the existing install and scan smoke test.
The implemented acceptance criteria are:

1. Create a configuration comment, fixture integrity baseline and scan/report
   artifacts in the disposable environment, using `--no-delivery` for scans.
2. Record content hashes, ownership and permissions before an upgrade to a
   distinctly higher local package version; assert version ordering explicitly.
3. Verify preservation after upgrade, removal and reinstallation, including the
   expected dpkg states and removal/restoration of CLI and unit files.
4. Fail the CI job on unexpected file changes, missing artifacts, permission or
   ownership changes, or incorrect installed versions. Retain useful diagnostics.
5. Keep systemd trigger testing as explicit host/VM evidence where systemd is PID 1;
   a standard package container cannot establish that behavior by itself.

The helper requires root, `SECUREWATCH_DISPOSABLE_TEST=1`, and a Docker/Podman
container marker. It requires the base package to be installed, with a baseline
and reports already created by the smoke test. It changes a configuration comment
and mode, creates a fixture with UID/GID 65534 and mode 0640, and uses
`packaging/lifecycle_state.py` to snapshot content hashes, file types, link targets,
ownership and modes. It verifies all recorded paths, allowing new artifacts.
The recovery increment below adds xattrs, including POSIX ACLs, to these snapshots.
Modification times and external symlink targets are not compared by the manifest.
Failures report affected paths/fields without file contents and keep the
private work directory until the disposable container is cleaned up.

The upgrade package uses the next patch number with a `-lifecycle.1` suffix so its
Debian version sorts higher for both stable and prerelease inputs. Version ordering
is asserted before installation. The target package is temporary and is not a
release artifact; repository `VERSION` is unchanged. This tests packaging behavior
with current source in both packages, not a historical application/schema migration.
The upgraded renderer creates an additional report before the removal snapshot.

Local verification includes a full cycle in the pinned Debian CI image, plus
regression cases for missing/modified files, permissions, ownership, link targets,
version ordering and the helper's authorization guard. Systemd trigger and hourly
schedule claims remain limited to the explicit host evidence above. Lifecycle
coverage is Debian-only in this increment; other distro lifecycles and the remaining
release gates still need review before a new release candidate is prepared.

## Reliability follow-up: delivery failure reporting

Problem: notification and API transport errors were ignored with `|| true`, so a
scan could print full success after delivery failed. A webhook set only in the
sourced configuration was not passed to the notification subprocess.

Change: the notification helper attempts available local mail and a configured
Slack webhook independently, reports channel-specific failures, and returns 1 if
either fails. The scan passes the configured webhook to that helper, continues to
the optional API ingestion request even after notification or HTML errors, and
returns 1 when any delivery attempt fails. Setting only one of the API URL/key
pair also produces a clear error. JSON and generated HTML are retained; successful
completion is printed only when rendering and delivery succeeded or were skipped.

Diagnostics omit raw transport output, remote response bodies, endpoint URLs and
API credentials. HTTP requests retain the 5-second connection and 15-second total
limits. `--no-delivery` bypasses alerting, ingestion and delivery configuration
checks. Mail/Slack still require severity 3 or higher; API ingestion is independent
of severity. Missing optional delivery configuration is not a scan error.

Acceptance: real orchestration and notification scripts with controlled transports
cover success, mail/webhook/API failures, payload-generation errors, incomplete API
configuration, combined render/delivery failures, low-severity scans, and delivery
suppression. Failed runs retain private JSON, release their lock and allow later
runs. Fixture responses containing sensitive text must not reach terminal output.
No external notifications are sent during these tests.

Compatibility: scripts and services consuming scan status now see 1 for delivery
errors. An HTTP request without a transport or HTTP error does not verify remote
persistence. Local mail submission does not establish recipient receipt. There is
no delivery queue or
automatic retry; rerunning a scan can duplicate notifications on channels that
already succeeded. General module and local-mail runtime limits remain separate
work. Version remains `0.5.0-rc.1`; this is not a release qualification claim.

## Release-readiness follow-up: API dependencies and verification gates

Review of main after the Debian lifecycle increment found two missing release
checks: Python dependency auditing and frontend unit tests in the tag workflow.
The existing frontend CI job already ran its unit tests; release verification only
built the dashboard. The resolved Python environment contained Starlette 0.48.0
under the FastAPI 0.118.0 pin.

A dependency audit on 2026-12-13 reported known Starlette advisories, including
[Range-header denial of service](https://github.com/Kludex/starlette/security/advisories/GHSA-7f5h-v6xp-fcq8)
and [Host-header URL reconstruction](https://github.com/Kludex/starlette/security/advisories/GHSA-86qp-5c8j-p5mr).
These findings establish an affected dependency version; affected features differ
by advisory and do not establish an exploit against SecureWatch's current routes.

Change: pin FastAPI 0.168.0 and Starlette 1.10.0 in both API manifests, keeping the
existing Uvicorn pin. Application routes and startup handlers require no rewrite.
The clean Python 3.11 check additionally found inherited setuptools 79.0.1 with
known advisories, including [GHSA-xmj3-9gf7-h52w](https://github.com/advisories/GHSA-xmj3-9gf7-h52w).
Require setuptools 84.1.0 or newer in development tooling and upgrade pip/setuptools
during source environment and Python image setup. Release verification upgrades
pip before installing requirements, matching CI's bootstrap behavior.
Add pip-audit 2.10.1 as development tooling and run it with strict error handling
in CI and release verification. The audit environment installs both API manifests,
the scanner/exporter dependencies and development requirements. Release
verification now runs the frontend unit tests before its dashboard build.

Acceptance: real application lifespans still reject invalid API keys and initialize
the private database and ingestion worker; authentication/report tests pass; both
API images build and serve authenticated endpoints on Python 3.11; the updated
resolved Python environment passes a strict dependency audit. No ignore list or
runtime route changes are introduced for the audit findings.

Revalidated on 2026-12-17 against the merged PR #37 base: 178 Python tests passed
on Kali with Python 3.14.10, and 12 API tests passed in the Python 3.11.18
verification image. Fresh strict advisory queries in both environments found no
known vulnerabilities. All four frontend test files and the production build
passed on Node 24.22.2; the locked frontend audit reported zero vulnerabilities.
All three Python images rebuilt; both APIs passed live 401/200 authentication,
invalid-key startup rejection and graceful shutdown checks. Formatting, lint,
shell syntax and workflow YAML checks passed. These results cover this
dependency/gate change and do not complete the mandatory release gates.

Compatibility: both APIs use the same explicit framework pins. Their declared
Python minimum remains 3.11, matching the project baseline. The native CLI does
not install these API frameworks. Transitive Python dependencies are still resolved
at install time; this change is not a complete dependency lock or container/OS
security attestation. Audits require network access and reflect the advisory
database at execution time. Failures block verification instead of being treated
as clean results. Delivery failure diagnostics are covered by the reliability
change above. General subprocess limits and remaining release gates still need
assessment before a candidate is published.

## Reliability follow-up: audit execution limits

Problem: the runner captured arbitrary amounts of stdout/stderr and waited without
a deadline. A stalled tool, or a descendant retaining a pipe after its parent
exited, could hold the scan lock indefinitely. Authentication parser output was
read from disk without a byte limit.

Change: run each check in its own session/process group, drain both pipes through
a selector with a monotonic deadline, and enforce a combined byte budget. Monitor
the authentication parser's output file against that same budget and bound its
final read. Defaults are 900 seconds and 4194304 bytes per check; source and native
configuration support `SCAN_CHECK_TIMEOUT_SECONDS` (1–86400) and
`SCAN_CHECK_MAX_OUTPUT_BYTES` (1–67108864). Shell fallbacks preserve these defaults
for retained older configuration files. Invalid settings fail before checks run.

On timeout or excess output, retain complete captured NDJSON lines and append a
normal runner failure with reason `timeout` or `output_limit_exceeded`, configured
limits and available command exit status. Consumers already classify the existing
`Audit check failed:` summary as failed coverage. Later checks, HTML generation and
configured delivery continue. Scan exit semantics for incomplete coverage remain
unchanged. Cleanup also stops background members after normal leader exit. TERM
and KILL are sent to the check's group, with at most one second per wait; a leader
still unreaped after both waits is reported with `termination_pending`.

Acceptance: real subprocess fixtures cover timeouts, ignored TERM, inherited and
closed pipes, stdout/stderr floods, combined byte accounting, file output, exact
boundaries and continued checks. End-to-end source scans exercise both configured
limits, coverage summaries, private JSON/HTML retention and lock release. Verify
the supported Python baseline and installed native package path before merging.

Limits: this does not bound total scan duration, process RSS/CPU, or arbitrary tool
temporary files. File growth is polled, so disk usage can exceed the byte budget
before interruption even though the final read is bounded. Escaped sessions and
processes outside the caller's signalling permissions cannot be guaranteed stopped;
kernel-blocked processes may remain pending. Large legitimate audits may require a
higher configured limit. General local-mail timeout/recovery qualification remain
separate work; this increment introduces no host remediation or version bump.
Checks now run without the parent's controlling terminal; source users should run
the scan with `sudo` for privileged checks rather than relying on interactive sudo
inside a module. Installed scans already require root.

## Reliability follow-up: local-mail submission timeout

Problem: mail submission could wait indefinitely after report generation even
though the HTTP delivery requests and audit checks had runtime limits.

Change: use GNU coreutils `timeout` for local mail with a 15-second default,
TERM at the deadline and KILL after one further second. Source/native config and
environment support `MAIL_TIMEOUT_SECONDS` as a decimal integer from 1 to 300.
The orchestrator passes a sourced, unexported setting to the notification helper;
both scripts fall back to 15 when retained older configuration lacks the setting.
Validate the setting and timeout availability only when mail is available and
alert delivery is needed. Invalid settings or missing timeout support fail mail
without starting it. Webhook/API attempts still run, artifacts remain available,
and any delivery error makes the scan return 1. Keep transport output private.

Acceptance: controlled mail fixtures exercise ordinary failure, a stalled command,
ignored TERM and child-process cleanup through real GNU timeout. Verify configured
values, missing dependencies, invalid input, optional absent mail, low-severity and
`--no-delivery` scans, continued HTTP attempts, retained artifacts and later lock
acquisition. All notification transports are stubs; tests send no external alerts.

Scope: coreutils is already a native/runtime dependency. This limits submission
and its signalable process group; escaped processes, downstream MTA services and
recipient receipt are outside that deadline. A timed-out invocation may already
have queued a message. Release recovery and usability qualification remain the
next gates; this increment does not change VERSION or publish a release.

CI follow-up: the original availability check accepted Ubuntu 26.04's uutils
`timeout` as though it were GNU. The
[upstream process-group bug](https://github.com/uutils/coreutils/issues/15768)
matches the observed surviving mail child and subsequent scan-lock exit 75.
Select `gnutimeout` first, then `timeout`, verifying the GNU coreutils banner for
either candidate. Fail mail without executing an unverified implementation if
neither is available. Regression fixtures cover both GNU command names alongside
a rejected alternative, as well as a non-GNU-only PATH. Keep the actual ignored-TERM
child cleanup and lock-release assertions. `ubuntu-latest` remains enabled; the
fix addresses the runtime selection rather than bypassing the affected platform.

## Qualification follow-up: native recovery procedure

The native package previously had preservation tests and private backups from the
Kali validation, but no tested restore procedure. `docs/RECOVERY.md` now documents
quiescence, private archive/checksum creation, same-version/same-host staged
restoration, quarantine of current data and post-restore checks. Native packages
include the guide under `/usr/share/doc/securewatch/docs/RECOVERY.md`.

The existing disposable Debian lifecycle helper now backs up configuration and
data after its upgrade/remove/reinstall cycle. It restores into empty destinations
and checks original hashes, ownership, modes, symlinks, hardlinks, user xattrs and
a numeric POSIX ACL. Lifecycle manifests record xattrs with private base64 values;
failure diagnostics name affected fields without disclosing attribute contents.
ACL tooling is a qualification dependency, not a new application dependency.

Keep both the original and staged scan locks held while publishing the restored
tree. Verify that a concurrent scan returns 75 until the restored lock is released,
then validate strict integrity, HTML regeneration and a fresh no-delivery scan.
Post-backup data remains in the private quarantine and is absent from restored
storage. CI and release verification invoke the same guarded helper; failed runs
retain private diagnostics until their disposable container is removed.

Scope: default native paths, trusted archives, same-host Debian recovery and the
container filesystem used for qualification. This does not establish actual
systemd quiescence, reboot/cross-host/SELinux recovery, or Compose/API/volume backup
consistency. Their qualification and the manual usability/release gates remain
separate. The earlier Kali evidence is unchanged; no new recovery commands have
been run on the maintainer's host. VERSION remains `0.5.0-rc.1`.

## Qualification follow-up: dashboard accessibility and browser workflows

The browser review of the merged recovery base found missing document language,
invalid report-list children, a collapsed navigation link without a name, a CSV
label that omitted its visible wording, and page-wide overflow on small screens.
Expanded guidance also exposed low-contrast labels. Fix the rendered semantics,
focus navigation, result announcements and contained scrolling. Keep unavailable
report data distinct from a valid zero-event scan. Preserve filtering, comparison,
persona advice and export behavior.

Add exact Playwright/axe development dependencies and locked Chromium browser
checks against the production build with synthetic API routes. Cover keyboard skip
navigation, disclosure relationships, focus after clearing/resetting search,
persona selection, pagination, report switching, filtered CSV contents, loading,
failure and empty states. Check 320/375/1280-pixel layouts and expanded guidance
with axe. Browser traces and screenshots are synthetic, local test artifacts.

The browser platform is Ubuntu 24.04 with Node 24 and the Playwright-specified
Chromium engine. CI's existing frontend job and a required release browser job run
the checks; native/API CI continues on its existing platforms. Release creation
depends on both the main verification and browser jobs. The test server binds
loopback, all report responses are fixtures, and no live API credentials are used.

Limits: these checks do not establish full WCAG conformance or cover every browser,
locale, report shape or assistive device. Human screen-reader, zoom and real-API
usability checks remain candidate gates, alongside the other deployment/recovery
limits already recorded. This is a usability/reliability fix; VERSION remains
`0.5.0-rc.1` and no release is published by this increment.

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
