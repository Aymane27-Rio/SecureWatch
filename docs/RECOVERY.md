# Native CLI backup and recovery

This procedure covers the native package's default `/etc/securewatch` and
`/var/lib/securewatch` directories on the same Linux host. It preserves configuration,
JSON/HTML reports, and the existing integrity baseline. Use a maintenance window
with all SecureWatch writers stopped, including manual scans and any custom API
service sharing these directories. Check customized paths and external symlink
targets separately before using these commands.

Use GNU tar with ACL/xattr support, coreutils and util-linux. Restore only a trusted
backup created under your control. A checksum detects accidental corruption; a
checksum stored alongside an archive does not authenticate an untrusted archive.
Keep the archive and matching package artifact in protected storage, with an
off-host copy appropriate for your data. These archives contain private host data.

## Create a backup

On a systemd host, this records unit state and stops the timer/service. On another
init system, stop the relevant jobs with its supervisor and omit the two
`systemctl` commands. A failed backup leaves the units stopped; resume scheduling
only after checking the result. Do not run concurrent manual scans.

```bash
sudo bash -s <<'SH'
set -euo pipefail
umask 077
test -d /etc/securewatch
test ! -L /etc/securewatch
test -d /var/lib/securewatch/state
test ! -L /var/lib/securewatch

backup="$(mktemp -d /var/backups/securewatch-backup.XXXXXX)"
/usr/bin/securewatch --version > "$backup/version.txt"
systemctl show securewatch.timer securewatch.service --no-pager \
  -p Id -p UnitFileState -p ActiveState > "$backup/unit-state.txt"
systemctl stop securewatch.timer securewatch.service

exec 9>>/var/lib/securewatch/state/scan.lock
flock -n 9
tar --acls --xattrs --numeric-owner -C / -cpf "$backup/native-state.tar" \
  etc/securewatch var/lib/securewatch
(
  cd "$backup"
  sha256sum native-state.tar > native-state.sha256
  sha256sum --check --quiet native-state.sha256
)
tar -tf "$backup/native-state.tar" >/dev/null
stat -c '%a %U:%G %n' "$backup" "$backup/native-state.tar" "$backup/native-state.sha256"
printf 'Backup directory: %s\n' "$backup"
SH
```

Expect a root-owned `0700` backup directory and `0600` archive/checksum files.
The lock is released when the shell exits. Retain the printed path. Record the
installed package version and keep its matching `.deb`/`.rpm` plus its release
checksum; the state archive does not contain application binaries or dependencies.
The version-string check below is a basic guard. Retain the original package and
checksum because development builds can share a version string.

## Restore into empty destinations

Install the matching package first if necessary, and keep the jobs stopped.
The commands below assume its default directories exist and GNU `mv -T` is
available. Replace the example backup path with the actual trusted backup.
The timer/service remain stopped throughout validation. Do not initialize a new
baseline as part of recovery: the saved baseline is needed to check current files.
The strict-baseline acceptance check assumes a baseline was already initialized.
If it was not, record that coverage gap instead of creating one solely to pass
recovery verification.

The current directories move into private quarantine, preserving post-backup data
for inspection. The restored scan lock is acquired before publishing the staged
data. Both locks remain held until validation finishes. Publishing configuration
and data is not one atomic operation; if a command fails, retain staging,
quarantine and the archive, and resolve the failure before resuming writers.

```bash
sudo bash -s -- /var/backups/securewatch-backup.REPLACE_ME <<'SH'
set -euo pipefail
umask 077
backup="$(realpath -- "$1")"
test -O "$backup"
test "$(stat -c '%a' "$backup")" = 700
test ! -L "$backup/native-state.tar"
test ! -L "$backup/native-state.sha256"
test -s "$backup/native-state.tar"
(cd "$backup" && sha256sum --check --quiet native-state.sha256)
diff -u "$backup/version.txt" <(/usr/bin/securewatch --version)
systemctl stop securewatch.timer securewatch.service

test -d /etc/securewatch
test ! -L /etc/securewatch
test -d /var/lib/securewatch/state
test ! -L /var/lib/securewatch
exec 9>>/var/lib/securewatch/state/scan.lock
flock -n 9

stage="$(mktemp -d /var/lib/securewatch-restore.XXXXXX)"
old_config="$(mktemp -d /etc/securewatch-before-restore.XXXXXX)"
old_data="$(mktemp -d /var/lib/securewatch-before-restore.XXXXXX)"
printf 'Staging: %s\nOld configuration: %s\nOld data: %s\n' \
  "$stage" "$old_config" "$old_data"
tar --acls --xattrs --numeric-owner --same-owner --same-permissions \
  -xpf "$backup/native-state.tar" -C "$stage"
test -f "$stage/etc/securewatch/securewatch.conf"
test -d "$stage/var/lib/securewatch/state"
exec 8>>"$stage/var/lib/securewatch/state/scan.lock"
flock -n 8

mv -T /etc/securewatch "$old_config/config"
mv -T /var/lib/securewatch "$old_data/data"
mv -T "$stage/etc/securewatch" /etc/securewatch
mv -T "$stage/var/lib/securewatch" /var/lib/securewatch
tar --acls --xattrs --numeric-owner --compare -f "$backup/native-state.tar" -C /
/usr/bin/securewatch doctor
/usr/bin/securewatch integrity verify --strict
stat -c '%a %U:%G %n' /etc/securewatch/securewatch.conf \
  /var/lib/securewatch /var/lib/securewatch/logs \
  /var/lib/securewatch/reports /var/lib/securewatch/state \
  /var/lib/securewatch/state/integrity-baseline.json
printf 'Restored state verified; preserve the quarantine and backup until recovery is accepted.\n'
SH
```

Review the restored permissions against the saved policy. Default data directories
are `0700` and the baseline/reports are `0600`; configuration can have a deliberately
stricter mode than its packaged `0644`. Review any existing ACLs and extended
attributes relevant to the host's policy. Strict integrity verification can fail
because tracked host files changed after the backup; investigate that drift before
approving the restored baseline or resuming scheduling.

After the restore shell exits and releases both locks, validate the application:

```bash
sudo /usr/bin/securewatch report
sudo /usr/bin/securewatch scan --no-delivery
```

Review the audit-gap summary and artifacts; exit 0 does not establish complete
audit coverage. Resume the timer only if the saved unit state and operational
intent call for it. Do not enable it simply because recovery completed. Keep the
backup and quarantine until acceptance, then remove only the paths you recorded
under your retention policy.

## Qualification and scope

`packaging/test-deb-lifecycle.sh` tests the archive, checksum, staged extraction,
quarantine, restored-lock handoff, report rendering, strict baseline verification
and a subsequent scan in a disposable Debian container. It compares hashes, file
types, link targets, modes, numeric ownership and xattrs (including a POSIX ACL),
and checks a hardlink relationship. It checks that post-backup files stay in
quarantine instead of leaking into the restored tree. Container recovery does not
prove systemd quiescence, reboot recovery, cross-host/distro migration, every
filesystem/SELinux policy, disk failure handling or recovery from an untrusted
archive. Preserve necessary external link targets and custom unit drop-ins separately.

Default source checkout `data/`, Compose `.env`, the API's SQLite database and
Prometheus/Grafana named volumes are outside this native archive. Those deployments
need their own stopped-service, data-consistent recovery qualification before a
deployment-wide recovery claim is made. An integrity baseline is restored data,
not proof that the current machine is uncompromised.
