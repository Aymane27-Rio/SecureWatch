## SecureWatch @VERSION@

This @RELEASE_CHANNEL@ prepares SecureWatch 0.5.0 for Linux validation. Native packages provide the local audit CLI; the Docker Compose dashboard remains optional.

### Highlights

- Compare scans to identify new, persistent, and resolved findings, with severity changes tracked separately.
- See reported failed, partial, and unavailable audit checks, and export filtered dashboard events to CSV.
- Get advisory next steps tailored to standard users, developers, and pentesters for SSH, account, firewall, listening-port, package-update, and file-integrity findings.
- Review listening socket addresses and bind scope; scanner failures are classified separately from security findings.
- Run a local scan with `--no-delivery` when mail, webhook, and API delivery are not wanted.

### Release candidate

This pre-release is for installation and scan validation before the stable 0.5.0 release. Review findings and reports on your Linux systems, then send issues or feedback through the project's GitHub issue forms.

### Install

- Debian, Ubuntu, or Kali: `sudo apt install ./securewatch_@VERSION@_all.deb`
- Fedora: `sudo dnf install ./securewatch-@RPM_VERSION@-@RPM_RELEASE@.noarch.rpm`
- openSUSE Tumbleweed: `sudo zypper install ./securewatch-@RPM_VERSION@-@RPM_RELEASE@.noarch.rpm`

### Run

Run a full host scan with `sudo securewatch scan`. Render the latest scan as HTML with `sudo securewatch report`. Use `securewatch --help` for command options.

Reports and scan state are stored under `/var/lib/securewatch` with owner-only permissions. The hourly systemd timer is optional and can be enabled with `sudo systemctl enable --now securewatch.timer`. Installing the package does not enable the timer or start a scan.

The packages recommend AIDE, rkhunter, and related utilities for optional checks. Missing optional tools are reported in scan output. SecureWatch reports findings; it does not automatically change firewall rules, install updates, or remediate the host.

SHA256 checksums for the downloadable packages are included in `SHA256SUMS`.
