# SecureWatch

SecureWatch audits Linux hosts and keeps private JSON and HTML reports. It
reports findings **and** checks that failed, ran partially, or were unavailable.

## Why SecureWatch?

- See audit coverage gaps beside findings instead of treating missing checks
  as a clean result.
- Compare scans to spot new, persistent, and resolved findings and severity
  changes.
- Run the CLI on demand without a resident host agent. The hourly timer,
  React dashboard, API, Prometheus, and Grafana are optional.
- Review advisory next steps for different users without changing the host.

SecureWatch does not prove a host is secure or replace a compliance program.
Its findings and remediation guidance need operator review.

## Start with the CLI

For Debian, Ubuntu, or Kali, download `securewatch_0.5.0_all.deb` and
`SHA256SUMS` from the [0.5.0 release](https://github.com/Aymane27-Rio/SecureWatch/releases/tag/v0.5.0)
into the same directory, then run:

```bash
grep -F '  securewatch_0.5.0_all.deb' SHA256SUMS | sha256sum --check
sudo apt install ./securewatch_0.5.0_all.deb
sudo securewatch doctor
sudo securewatch scan --no-delivery
```

Typical output (the run ID and coverage vary by host):

```text
SecureWatch preflight: READY
[*] Wrote events: /var/lib/securewatch/logs/events_<run-id>.json
Wrote HTML report to /var/lib/securewatch/reports/report_<run-id>.html
[*] SecureWatch run complete.
```

`doctor` reports readiness. The scan writes private JSON and HTML under
`/var/lib/securewatch` and prints any unavailable or failed audit checks.
A full scan can take several minutes when optional scanners run; some package
checks contact distribution repositories. `--no-delivery` skips mail, webhook,
and API delivery. Review the report before acting on a finding.

Fedora and openSUSE RPM installation, source setup, package checksums, and
upgrade behavior are in [deployment](docs/DEPLOYMENT.md). For more CLI options,
see [host audits](docs/HOST_AUDITS.md). The dashboard is optional.

## Dashboard preview

These screenshots show the actual React dashboard with synthetic scan data.

![SecureWatch dashboard with scan history, severity overview, coverage summary, and finding changes](docs/images/dashboard-overview.png)

**Coverage gaps:** the dashboard identifies checks that failed, ran partially, or were unavailable.

![Expanded audit coverage panel showing unavailable AIDE and authentication-log checks](docs/images/audit-coverage.png)

**Advisory guidance:** open a finding to review evidence and guidance for a selected persona. SecureWatch does not change the host.

![SSH finding details with developer guidance and observed and suggested settings](docs/images/remediation-guidance.png)

## What is included?

- Linux checks for accounts, authentication, SSH settings, listening ports,
  firewall state, package updates, AIDE, and rkhunter, plus a built-in
  file-integrity baseline.
- Private JSON and HTML reports with explicit failed, partial, and unavailable
  audit coverage.
- An optional dashboard for scan history, comparison, filtering, CSV export,
  and persona-aware guidance.
- Native `.deb` and `.rpm` packages; optional self-hosted Compose services.
- An optional AWS security group monitor in the source tree.

## Documentation

- [Native packages and optional dashboard](docs/DEPLOYMENT.md)
- [Host audits, integrity, reports, and delivery](docs/HOST_AUDITS.md)
- [Testing, CI, and release verification](docs/TESTING_AND_RELEASES.md)
- [Backup and recovery](docs/RECOVERY.md)
- [Architecture and development](docs/DEVELOPMENT.md) · [Roadmap](docs/ROADMAP.md)
- [Security policy](SECURITY.md) · [Accessibility](ACCESSIBILITY.md)

## Community

Try the [latest release](https://github.com/Aymane27-Rio/SecureWatch/releases/latest),
then use the [issue forms](https://github.com/Aymane27-Rio/SecureWatch/issues/new/choose)
for bugs, feature requests, or feedback. See [support](SUPPORT.md) for what to
include and [contributing](CONTRIBUTING.md) for a first change. Please follow
the [code of conduct](CODE_OF_CONDUCT.md). Report suspected vulnerabilities
privately through the [security policy](SECURITY.md).
