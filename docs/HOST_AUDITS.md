# Host audits and report behavior

Commands below run from the repository root unless they use the installed `securewatch` command. Host scans may take several minutes when optional scanners are present.

## Event contract

Module output is validated before aggregation. Each event needs string `ts`,
`host`, `category`, and `summary` fields, a nonempty category, integer severity
from 0 to 4, and a JSON object in `data` without nonfinite numbers. Invalid
events are excluded and recorded as `Audit check failed` events with the module
and first affected line number. Valid findings from that module are retained.
Historical report ingestion keeps its existing compatibility rules.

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
The API key is supplied to curl as a header through standard input, not a
command-line argument or curl environment variable. Carriage returns and line
feeds are rejected because they cannot be part of one HTTP header value.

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
and should not depend on interactive sudo prompts inside a module. Privileged
scans require `LOG_DIR`, `REPORT_DIR`, and `STATE_DIR` and every parent directory
to be root-owned and not writable by other accounts. A source checkout under a
user-owned home directory does not meet that requirement. Use the installed
package or configure storage under a trusted root-owned path for privileged
scans. Non-root source scans can continue using private directories in the
checkout. This prevents a root scan from writing into paths another account can
replace; it also means root and non-root scans cannot both write the same
user-owned state directory. When they do use the same trusted state directory,
they still contend on the existing `scan.lock` file.
