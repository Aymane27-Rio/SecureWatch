# SecureWatch

SecureWatch audits Linux hosts, tracks scan coverage and finding changes, and provides private reports with advisory remediation guidance. It runs local checks, parses authentication logs, creates JSON and HTML reports, and can display scan data in a web dashboard with Prometheus and Grafana.

## Community

Try the [latest release](https://github.com/Aymane27-Rio/SecureWatch/releases/latest),
then use the [issue forms](https://github.com/Aymane27-Rio/SecureWatch/issues/new/choose)
to report a bug or suggest an improvement. [Support](SUPPORT.md) explains what
to include. Contributions are welcome through the [contributing guide](CONTRIBUTING.md)
and [pull request template](.github/PULL_REQUEST_TEMPLATE.md). Please follow the
[code of conduct](CODE_OF_CONDUCT.md). Report suspected vulnerabilities through
the private route in our [security policy](SECURITY.md). See
[accessibility](ACCESSIBILITY.md) for how to report a usability barrier.

## Dashboard preview

These screenshots show the actual React dashboard with synthetic scan data.

![SecureWatch dashboard with scan history, severity overview, coverage summary, and finding changes](docs/images/dashboard-overview.png)

**Coverage gaps:** the dashboard identifies checks that failed, ran partially, or were unavailable.

![Expanded audit coverage panel showing unavailable AIDE and authentication-log checks](docs/images/audit-coverage.png)

**Advisory guidance:** open a finding to review evidence and guidance for a selected persona. SecureWatch does not change the host.

![SSH finding details with developer guidance and observed and suggested settings](docs/images/remediation-guidance.png)

## Features

- Local checks for privileged accounts, SSH authentication settings, listening ports, firewall state, package updates, AIDE, and rkhunter.
- A built-in file-integrity baseline that hashes critical configuration files and checks their content, ownership, and permissions.
- Scan failures and malformed check output are recorded in reports and called out in the terminal, so incomplete coverage is visible.
- SSH and sudo anomaly parsing with structured JSON events.
- HTML reports and a FastAPI service that stores reports and events in SQLite.
- React dashboard for scan history, reported audit coverage gaps, scan-to-scan finding comparison, a severity distribution with one-click filters, severity/category filtering, event details, filtered CSV export, and advisory persona-aware guidance for SSH, authentication, rootkit-scanner, account, firewall, listening-port, package-update, and file-integrity findings. Guidance does not change the host. Includes a Prometheus exporter and starter Grafana dashboard.
- Optional AWS security group audit module.

See the [development and release plan](docs/DEVELOPMENT.md) for the current
architecture and milestones. The [release qualification checklist](docs/RELEASE_QUALIFICATION.md)
records the gates for stable `0.5.0`; `1.0.0` remains a later milestone.
The [roadmap](docs/ROADMAP.md) describes planned enterprise data, controlled
remediation and ongoing UI work beyond the first stable release.
Changes under development are recorded in [CHANGELOG.md](CHANGELOG.md).

Module output is validated before aggregation. Each generated event must include
string `ts`, `host`, `category`, and `summary` fields, a nonempty category, an integer
severity from 0 to 4, and a JSON object in `data` without nonfinite numbers.
Invalid events are excluded and recorded as `Audit check failed` events with the
module and first affected line number. Valid findings from that module are retained.
Historical report ingestion keeps its existing compatibility rules.

## Run with Docker Compose

Prerequisites: Docker Engine and the Docker Compose plugin.

```bash
install -d -m 700 data/logs data/reports data/state
chmod 700 data data/logs data/reports data/state
if [ ! -f .env ]; then
  (
    umask 077
    printf 'WEBAPI_API_KEY=%s\nSECUREWATCH_UID=%s\nSECUREWATCH_GID=%s\nGRAFANA_ADMIN_PASSWORD=%s\n' \
      "$(openssl rand -hex 32)" "$(id -u)" "$(id -g)" "$(openssl rand -hex 32)" > .env
  )
fi
chmod 600 .env
```

To use prebuilt images for a **published release** on Linux x86_64, set its
version tag and start the quickstart stack. The exporter, API and dashboard
images must all be public in GHCR before this command can pull them:

```bash
export SECUREWATCH_IMAGE_TAG='<published-release-tag>'
docker compose -f docker-compose.quickstart.yml pull
docker compose -f docker-compose.quickstart.yml up -d --wait
```

For example, a published `v0.5.0` release uses
`SECUREWATCH_IMAGE_TAG=v0.5.0`. The quickstart uses the same private data
directories, loopback ports, API key and monitoring images as the source-build
stack. It does not run host scans inside the containers; run the CLI on the host
to generate reports. Stop this stack with
`docker compose -f docker-compose.quickstart.yml down`.

To build the SecureWatch images from this checkout instead, run:

```bash
docker compose up --build -d
```

If `.env` already exists from an earlier setup, add `SECUREWATCH_UID`, `SECUREWATCH_GID`, and `GRAFANA_ADMIN_PASSWORD` once. Use the values from `id -u` and `id -g` for the UID/GID, and generate the Grafana password with `openssl rand -hex 32`. If earlier scans created root-owned files, restore ownership to your account and restrict the generated data with:

```bash
sudo chown -R "$(id -u):$(id -g)" data/logs data/reports data/state
chmod 700 data data/logs data/reports data/state
find data/logs data/reports data/state -type d -exec chmod 700 {} +
find data/logs data/reports data/state -type f -exec chmod 600 {} +
```

Grafana reads the configured password when its data volume is first initialized; an existing Grafana volume keeps its current login.

Host-published services bind only to loopback:

- Dashboard: <http://127.0.0.1:3000>
- API: <http://127.0.0.1:8000> (data routes require `X-API-Key`; `/hello` is public)
- Alternate file-backed API: <http://127.0.0.1:8001> (optional; data routes require `X-API-Key`)
- Prometheus: <http://127.0.0.1:9090>
- Grafana: <http://127.0.0.1:3001>
- Exporter metrics are available to Prometheus on the internal Compose network.

To start only the alternate API service, use its opt-in Compose profile:

```bash
docker compose --profile alternate-api up --build -d alternate-api
```

This starts only the alternate API service. It uses the same local API key, reads `data/logs` read-only, and binds to loopback on port 8001.

Run a scan from the repository root with `make run` or `python3 bin/securewatch scan`. Reports and logs appear under `data/`; the API imports new event files automatically. A few checks use `sudo` for full visibility. The API requires the configured `X-API-Key` for report and event routes, so keep the Compose ports loopback-only. For remote dashboard access, use a host-based reverse proxy with TLS and authentication, targeting `127.0.0.1:3000`; do not publish the API, Prometheus, Grafana, or exporter ports directly.

Both API images and the metrics exporter run as the configured host UID/GID without Linux capabilities. The primary API container has a read-only root filesystem and can only read `data/logs` and write its database under `data/state`; the optional alternate API also has a read-only root filesystem and only reads `data/logs`. The dashboard NGINX service runs unprivileged. Prometheus and Grafana also run with a read-only root filesystem and no Linux capabilities. Prometheus samples and Grafana configuration persist in named Docker volumes. Container base images and monitoring services use explicit upstream version tags; review vendor security updates and upgrade those tags deliberately.

Stop the stack with `docker compose down`. The SQLite database and reports remain in `data/`.

## Run locally without Docker

The source dependency installer supports APK on Alpine, APT on Debian, Ubuntu, Kali, and compatible derivatives; DNF on Fedora and compatible RHEL derivatives; Zypper on openSUSE; and Pacman on Arch-family systems. On minimal Alpine systems, bootstrap Bash and Make first with `doas apk add --no-cache bash make` (or run `apk add --no-cache bash make` as root), then use `make install-deps`. The native packages are currently built for Debian-family systems (`.deb`) and Fedora (`.rpm`); the `.deb` was also smoke-tested on Kali. CI runs a full local audit on Alpine, source setup plus package and firewall checks on openSUSE Tumbleweed and Arch, and package installation smoke tests on Kali, Debian, Ubuntu, and Fedora. On other Linux systems, the source CLI can be run manually if Bash, Python 3.11+, `flock` from util-linux, and the required utilities are available. Optional scanners that are missing or unavailable from a distribution's repositories are reported as unavailable rather than blocking installation. On Arch-family systems, update the system with `sudo pacman -Syu` before installing dependencies; SecureWatch avoids triggering a partial system upgrade.

Update checks cover APK, APT, DNF/DNF5, Zypper, and Pacman through `checkupdates` from `pacman-contrib`. The APK check refreshes repository indexes before counting available upgrades; it never upgrades installed packages. Firewall checks recognize an existing UFW, firewalld, or nftables setup; SecureWatch does not install or enable firewall software. nftables rules are reported for review and are not treated as proof of a safe policy. Install host packages and create the Python environment once:

```bash
make install-deps
make venv
python3 bin/securewatch --help
make run
make exporter
```

The source CLI supports `scan`, `report`, `--help`, and `--version`. `report` renders the latest scan as HTML; pass `--input PATH` or `--output PATH` to select files explicitly. Source runs store private reports under the repository's `data/` directory. The web dashboard remains optional and can still be run with Docker Compose.

HTML reports are written to a private temporary file in the destination directory
and published by atomic replacement. A failed render leaves an existing report
intact and returns a nonzero status. Destination symlinks are replaced rather than
followed, and other hard links to a previous report keep their old content. The new
file belongs to the rendering account with mode `0600`; scans restore configured
report-directory ownership when running as root. The renderer uses the same event
validation as ingestion, including its 100,000-event limit and compatibility for
numeric severity strings and null text fields.

If HTML generation fails during a scan, SecureWatch keeps the JSON results,
prints their location, continues coverage reporting and configured alert/API
delivery, and exits with status `1` instead of reporting full success. Delivery
remains suppressed with `--no-delivery`. Correct the reported problem and retry
with `sudo securewatch report --input /path/to/events.json` for an installed scan
or `python3 bin/securewatch report --input /path/to/events.json` for a source run.

Delivery failures also make `scan` exit with status `1`. Local mail is attempted
for findings with severity 3 or higher when `mail` is available; set
`SLACK_WEBHOOK_URL` in the scan environment or configuration to enable Slack alerts
for those findings. Configure both `WEBAPI_INGEST_URL` and `WEBAPI_API_KEY` to request
API ingestion after a scan, regardless of finding severity. Setting only one API
value is a configuration error. Delivery remains optional when neither API value
is set, and `--no-delivery` bypasses all delivery and its configuration checks.

Local mail submission has a 15-second deadline. Set `MAIL_TIMEOUT_SECONDS` in the
scan environment or configuration to a decimal integer from 1 to 300 seconds.
GNU coreutils' `timeout` sends TERM at the deadline and KILL after one further
second if needed. SecureWatch prefers `gnutimeout` where supplied, then checks
`timeout`; it verifies the GNU version banner before using either command.
Non-GNU implementations are not used for mail supervision. A timeout is a delivery failure:
reports remain available, webhook/API attempts continue, and the scan exits 1.
Missing timeout support or an invalid setting prevents the mail attempt and
reports an error instead of running unbounded. Mail remains optional when `mail`
is absent; its timeout setting is checked only when mail delivery is attempted.
If neither GNU command is available, install your distribution's GNU coreutils
compatibility tools to enable local mail submission.
This bounds local submission, not downstream MTA services or recipient receipt;
a timeout cannot recall a message already queued by the MTA.

A failed channel does not prevent the other channels from being attempted. JSON
and any successfully generated HTML remain available. Diagnostics name the failed
channel and command exit code without printing endpoint URLs, credentials or remote
response bodies. A successful API request means curl completed without a transport
or HTTP error; it does not verify that a remote service stored this report. Review
configuration and connectivity before retrying a scan; channels that already
succeeded may send duplicate notifications. There is no automatic delivery retry
or queue.

Run `securewatch doctor` before a scan to check the Python version, required commands, package-manager commands on `PATH`, optional audit tools, and whether the command has root visibility. It is read-only and does not install packages or contact repositories. Missing optional tools are reported as unavailable checks; the command exits nonzero when Python or a required runtime command is missing. Add `--json` for automation. Use `sudo securewatch scan --no-delivery` when you want a complete installed-package scan and private local reports without sending mail, Slack webhooks, or API ingestion requests. The checks still perform their normal work, which may include contacting package repositories on some distributions.

The account check treats the expected `root` account as normal and flags additional accounts assigned UID 0. Malformed or unreadable account data is reported as incomplete instead of being treated as a clean result.

Authentication parsing reads the first existing file among `/var/log/auth.log`
and `/var/log/secure`. If neither exists and `journalctl` is available, it reads
system journal entries for `sshd`, `sshd-session`, and `sudo` from the last 24
hours. The journal query examines at most the 2,000 newest matching entries and
4 MiB of command output, with a 15-second timeout. Reaching the entry limit
produces `Authentication journal audit partial` alongside findings; query errors
become failed checks. If neither file nor a populated system journal is
available, `Authentication log audit unavailable` marks the coverage gap.

A completed event names the selected source and SSH reporting threshold. It
means the supported patterns were checked in that source, not that all
authentication activity was safe. The journal fallback does not include other
identifiers, user journals, or centralized sources. Existing log files take
priority over the journal; rotated log files are not inspected separately.
Package smoke checks require an auth outcome but allow an explicitly
unavailable source.

AIDE exit codes 1 through 7 indicate file differences and are reported as
integrity findings. When AIDE explicitly reports that its configured input
database file is missing, SecureWatch reports unavailable coverage with the
AIDE exit code, without including the database path. Other scanner errors,
such as a configuration failure, remain failed audit coverage. SecureWatch
selects `/etc/aide/aide.conf` or `/etc/aide.conf` when present; set
`AIDE_CONFIG` in the scan environment for a custom path. AIDE needs a database
initialized from a trusted system state before it can check files. rkhunter
runs in warnings-only mode so its warnings can be counted without exposing its
full output in reports. During `--no-delivery` scans, SecureWatch also
suppresses mail configured in rkhunter itself.

When OpenSSH server is installed, scans inspect its effective configuration with `sshd -T -C` for four representative connection contexts: root and a regular account (`nobody`), each from loopback and a reserved external IPv4 address. The audit reads the configured listener ports and checks up to four of them, so `Match LocalPort` rules on nonstandard ports are included. If more than four ports are configured, the report marks the port audit incomplete. This check is read-only and does not open a network connection or modify SSH configuration. The samples do not exhaust every username, source or destination address, IPv6 route, or hostname that may match your rules; review context-specific rules for your environment. Findings identify the sample context and port. Missing OpenSSH is reported as an unavailable optional check.

## File integrity baseline

Initialize the built-in baseline once before relying on file-integrity findings. Use `--strict` when automation should fail on drift or incomplete verification:

```bash
sudo securewatch integrity init
sudo securewatch scan
sudo securewatch integrity verify --strict
```

The default baseline tracks existing files among `/etc/passwd`, `/etc/group`, `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, and `/etc/ssh/sshd_config`. To track a custom set instead, pass one or more `--path` options, for example `securewatch integrity init --path /etc/securewatch/securewatch.conf --path /etc/ssh/sshd_config`. An existing baseline is never replaced unless `--force` is supplied; use that only after reviewing the current changes. Scans report a missing baseline as incomplete instead of claiming file integrity is clean. Baselines are stored with owner-only permissions and contain hashes and metadata, not file contents. The baseline is local state and a privileged attacker can replace it, so keep a protected off-host copy if you need tamper evidence against root-level compromise.

## Finding guidance

Expand a supported SSH setting, authentication event, rkhunter warning, firewall finding, package update finding, root-equivalent account finding, listening socket, or file integrity finding in the dashboard to see its observed status and advisory next steps. UID 0 guidance explains that the account has root-equivalent privileges, while leaving authorization to the host owner. Authentication guidance describes counts from the current local log and does not treat failed attempts as proof of a successful login. Rootkit-scanner guidance explains that a warning count does not confirm an infection and directs operators to the detailed rkhunter log. File integrity guidance distinguishes tracked-file changes from AIDE output and advises verifying changes before refreshing a baseline. Package update guidance displays the package manager and count; it does not identify package names or determine whether updates contain security fixes. Listening-port events include the local bind address, protocol, port, and advisory investigation steps. Loopback listeners are informational; wildcard, specific-address, and unrecognized bindings are low-severity review items. Port number alone does not determine severity, and a local listener does not by itself show that a service is reachable remotely. The port audit uses `ss` when available and falls back to `netstat`; missing tools are reported as unavailable coverage. Choose Standard user, Developer, or Pentester to tailor next steps. Firewall guidance distinguishes detected rule presence from an effective policy and advises checking access and recovery before changes. SecureWatch does not apply these changes; review access requirements and validate a proposed change before deploying it.

The dashboard compares each selected report with the next older scan, labeling new and persistent findings and listing resolved findings. Informational events are excluded and changes in severity are counted separately. Changing counts in SSH/sudo authentication, package update, and rkhunter findings do not make a recurring finding appear new. Changes to the same tracked file remain persistent when the changed attributes vary; other event evidence continues to distinguish findings.

The dashboard also groups reported audit gaps into failed, partial, and unavailable checks. It uses explicit events emitted by the Linux audit modules; “no reported audit gaps” means none of those events were present in the selected report, not that every possible check ran or every host is secure.

Terminal summaries and the dashboard use the same coverage registry as package
acceptance checks. Scans print separate nonzero counts for failed, partial, and
unavailable outcomes and point to the JSON report. Counts represent reported gap
events, not distinct modules: one module may report multiple gaps. Account-database
read errors are failed audits; malformed entries and size/entry limits are partial
audits. SSH timeouts and total-time-budget exhaustion are failed audits. These
statuses describe coverage and do not replace a finding's severity. Package smoke
validation rejects failed audits while retaining its policy of allowing explicitly
partial or unavailable checks. Scan exit codes and delivery behavior are unchanged.

Each audit module and the authentication-log parser have configurable execution
and combined stdout/stderr/parser-output budgets:

| Configuration/environment variable | Default | Accepted whole-number range |
| --- | --- | --- |
| `SCAN_CHECK_TIMEOUT_SECONDS` | 900 seconds (15 minutes) | 1–86400 seconds |
| `SCAN_CHECK_MAX_OUTPUT_BYTES` | 4194304 bytes (4 MiB) | 1–67108864 bytes |

Set these in the scan configuration or environment. Retained older package
configuration files also receive the defaults when the variables are absent.
Increase the timeout for a large AIDE database if needed. A limit produces an
`Audit check failed:` event with reason `timeout` or `output_limit_exceeded`,
the configured limits and the command exit code when available. Complete
newline-terminated events captured before interruption survive; incomplete final
lines are discarded. Remaining checks still run, and reports and delivery use the
collected results. As with other failed audits, this alone does not make `scan`
exit nonzero; review the audit-gap summary or JSON rather than relying on exit 0.

Checks run in separate process groups. Cleanup sends TERM, then KILL to remaining
members, with bounded waits. `termination_pending` flags a leader that could not
be reaped within those waits. These are per-check limits, not a whole-scan deadline
or a process-memory/CPU sandbox. Parser-file growth is polled and can overshoot the
budget on disk before termination; reads into the report remain bounded. Processes
that escape the group or cannot be signalled with the caller's permissions are
outside this cleanup guarantee. Local mail and report generation are outside the
audit-check timeout.
Run source scans with `sudo` when a check needs root; checks use separate sessions
and should not depend on interactive sudo prompts inside a module.

## Installable packages

SecureWatch packages provide the local audit CLI and optional systemd timer; they do not install or start the web dashboard. Debian-family packages are built with `dpkg-deb`; RPM packages are built with `rpmbuild` and tested on Fedora and openSUSE Tumbleweed:

```bash
make package-deb VERSION=0.4.0 OUTPUT=dist
make package-rpm VERSION=0.4.0 OUTPUT=dist
```

For the stable `v0.4.0` release, install the downloaded asset with your system package manager: `sudo apt install ./securewatch_0.4.0_all.deb` on Debian-family systems, including Kali; `sudo dnf install ./securewatch-0.4.0-1.noarch.rpm` on Fedora; or `sudo zypper install ./securewatch-0.4.0-1.noarch.rpm` on openSUSE Tumbleweed. The Debian package requires Python 3.11 or later. Run `sudo securewatch scan` for a complete host audit. Reports and scan data are stored with owner-only permissions under `/var/lib/securewatch`. The hourly timer is opt-in: enable it with `sudo systemctl enable --now securewatch.timer`. Package upgrades preserve `/etc/securewatch/securewatch.conf` and generated reports. Package removal also leaves generated reports and scan data in place.

The Debian package recommends AIDE, rkhunter, Nmap, and network utilities for optional checks. Fedora's package recommends the equivalent Fedora packages. Missing optional tools are reported in scan output.

For native configuration/data backup and same-host restoration, follow
[the recovery procedure](docs/RECOVERY.md), also installed at
`/usr/share/doc/securewatch/docs/RECOVERY.md`. It uses a quiesced private archive,
staged restoration, preserved current storage and validation before scheduling
resumes. The disposable Debian qualification test covers metadata preservation and
scan-lock handoff; Compose/API/volume recovery and cross-host migration require
separate procedures.

To run the API locally, install its dependencies and start it from the repository root:

Use the same owner-only `.env` setup shown in the Docker Compose section first.

```bash
.venv/bin/pip install -r webapi/requirements.txt
WEBAPI_DB_PATH="$PWD/data/state/securewatch.db" \
WEBAPI_LOGS_DIR="$PWD/data/logs" \
WEBAPI_API_KEY="$(sed -n 's/^WEBAPI_API_KEY=//p' .env)" \
.venv/bin/uvicorn webapi.main:app --host 127.0.0.1 --port 8000
```

For dashboard development, use Node.js 24 to match CI:

```bash
cd frontend
npm ci
WEBAPI_API_KEY="$(sed -n 's/^WEBAPI_API_KEY=//p' ../.env)" npm run dev
```

The Vite development server runs at <http://127.0.0.1:5173> and adds the API key server-side when proxying requests to port 8000; the key is not included in browser JavaScript.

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

## Feedback and bug reports

Use the [GitHub Issues page](https://github.com/Aymane27-Rio/SecureWatch/issues/new/choose) and choose Bug report, Feature request, or General feedback. Include the SecureWatch version, Linux distribution, and installation method when relevant. Reports can contain hostnames, usernames, IP addresses, or configuration details, so share only short, redacted excerpts rather than full scan reports or credentials.

## Releases

[`v0.5.0`](https://github.com/Aymane27-Rio/SecureWatch/releases/tag/v0.5.0)
is the first published stable Linux release. It was qualified against the exact
tagged revision; later releases need their own checks.

Release versions use semantic version tags. Use a suffix for pre-releases, for example `v0.5.0-rc.6`; use `v0.5.0` for a stable release. Before tagging each candidate, require green `main` CI and the pre-tag human checks in the [qualification checklist](docs/RELEASE_QUALIFICATION.md) against its exact merged revision. Review the tag workflow and draft before publication.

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

## Project layout

- `bin/securewatch` — user-facing CLI for scans and HTML reports.
- `VERSION` — version embedded in package builds and checked against release tags.
- `scripts/securewatch.sh` — runs checks, aggregates events, and generates reports.
- `packaging/` — Debian/RPM build definitions and installed-package smoke checks.
- `modules/` — individual Linux checks.
- `python/log_parser.py` — parses authentication logs.
- `python/doctor.py` — checks host readiness and available audit checks.
- `python/report_generator.py` — creates the HTML report.
- `python/exporters/securewatch_exporter.py` — publishes Prometheus metrics.
- `webapi/` — FastAPI service, SQLite helpers, and report ingestion.
- `backend/` — alternate file-backed API; it uses the same API key and has CORS disabled unless explicit origins are configured.
- `frontend/` — React dashboard and Nginx configuration.
- `dashboards/grafana/` — starter Grafana dashboard.
- `systemd/` — optional scheduled scan and exporter units.

## Security notes

The Compose stack binds its host ports to loopback. Both API implementations require `WEBAPI_API_KEY` for data routes and refuse to start unless it is 64 lowercase hexadecimal characters. The setup command creates the key in an owner-only `.env`, and the file is ignored by Git. The dashboard proxy adds the key server-side so it is not shipped to the browser. Both APIs and the metrics exporter share a report reader that rejects symlinks, caps reports at 10 MiB and 100,000 events by default, and validates event fields; the primary API commits each report atomically, and the exporter maps unknown categories to `other` to limit metric cardinality. Set `WEBAPI_MAX_REPORT_BYTES` to a positive byte count if your generated reports need a different byte limit. The alternate `backend/` service does not enable CORS unless you set a specific comma-separated `SECUREWATCH_CORS_ORIGINS` allowlist. Reports can contain usernames, IP addresses, and other host details. File-integrity baselines are owner-only but remain writable by the same privileged account that runs SecureWatch; retain a protected external copy for tamper evidence against root-level compromise. For remote access, put the dashboard behind a TLS-enabled, authenticated reverse proxy and keep the API and monitoring ports private. Review checks and thresholds for your systems before relying on the results.
