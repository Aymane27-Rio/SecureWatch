## SecureWatch @VERSION@

This @RELEASE_CHANNEL@ makes SecureWatch available as a native Linux package for Debian-family systems, Fedora, and openSUSE Tumbleweed. The packages provide the local audit CLI; the Docker Compose dashboard is optional and is not installed by them.

### Highlights

- On hosts without supported authentication log files, inspect recent
  `sshd`, `sshd-session`, and `sudo` system-journal entries within explicit
  time, entry, and output limits. Report entry-limit truncation as partial
  coverage. Publish authentication audit output privately and atomically.
- Use versioned prebuilt exporter, API, and dashboard images with
  `docker-compose.quickstart.yml` on Linux x86_64. The three GHCR packages must
  be public before anonymous pulls; follow the README quickstart instructions.
- Preview scan comparisons, coverage gaps, and persona guidance in the README
  using screenshots made with synthetic scan data.
- Compare scans to identify new, persistent, and resolved findings, with severity changes tracked separately.
- See reported failed, partial, and unavailable audit checks, and export filtered dashboard events to CSV.
- Distinguish a missing AIDE input database from other AIDE failures without
  putting its path in the report.
- Get advisory next steps tailored to standard users, developers, and pentesters
  for SSH, authentication, rootkit-scanner, account, firewall, listening-port,
  package-update, and file-integrity findings.
- Review listening socket addresses and bind scope; scanner failures are classified separately from security findings.
- Run a local scan with `--no-delivery` when mail, webhook, and API delivery are not wanted.
- Keep valid findings when a module emits malformed data, and report failed, partial,
  or unavailable audit coverage separately from security findings.
- Retain private JSON reports when HTML rendering or optional delivery fails.
  Apply configured runtime/output limits to audit checks and a timeout to local
  mail submission; report failures when these limits are reached.
- Use the documented native backup and same-host recovery procedure. Disposable
  Debian lifecycle checks exercise upgrades, removal, reinstallation, metadata
  preservation, and restoration with the scan lock held.
- Navigate the dashboard by keyboard, review labelled result counts and details,
  and use contained event scrolling on narrow screens. Browser qualification uses
  synthetic reports and a pinned Chromium engine.
- Match prerelease Debian download filenames in the install instructions and
  checksum manifest while retaining the internal version's upgrade ordering.

### Install

- Debian, Ubuntu, or Kali: `sudo apt install ./securewatch_@DEB_ASSET_VERSION@_all.deb`
- Fedora: `sudo dnf install ./securewatch-@RPM_VERSION@-@RPM_RELEASE@.noarch.rpm`
- openSUSE Tumbleweed: `sudo zypper install ./securewatch-@RPM_VERSION@-@RPM_RELEASE@.noarch.rpm`

### Run

Run a full host scan with `sudo securewatch scan`. Render the latest scan as HTML with `sudo securewatch report`. Use `securewatch --help` for command options.

Reports and scan state are stored under `/var/lib/securewatch` with owner-only permissions. The hourly systemd timer is optional and can be enabled with `sudo systemctl enable --now securewatch.timer`. Installing the package does not enable the timer or start a scan.

The packages recommend AIDE, rkhunter, and related utilities for optional checks. Missing optional tools are reported in scan output. SecureWatch reports findings; it does not automatically change firewall rules, install updates, or remediate the host.

SHA256 checksums for the downloadable packages are included in `SHA256SUMS`.

### Scope and known limitations

- Audit coverage depends on the host's tools and log sources. A scan can exit
  successfully while reporting failed, partial, or unavailable checks; review
  those events and the local report before relying on the result. The auth parser
  reads supported current files and a bounded system-journal fallback, not
  rotated logs or centralized sources. AIDE needs an initialized database for
  its optional check; a recognized missing database is reported as unavailable
  coverage.
- Guidance is advisory. SecureWatch does not automatically change firewall rules,
  accounts, SSH settings, or installed packages, and findings do not prove a host
  is compromised or secure.
- Native backup and recovery cover the default same-host CLI configuration and
  data. Compose secrets, API SQLite state, monitoring volumes, cross-host recovery,
  and customized paths need separate procedures. Windows and macOS packages are
  outside this Linux release.
- Automated browser checks use synthetic API responses. Real-API keyboard use,
  zoom, and screen-reader review remain manual release qualification steps.
