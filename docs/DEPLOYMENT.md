# Native packages and optional dashboard

Commands below run from the repository root unless they use an installed
package or downloaded release assets. The native packages provide the local
CLI; the Docker dashboard is optional.

## Installable packages

SecureWatch packages provide the local audit CLI and optional systemd timer; they
do not install or start the web dashboard. Download the published packages and
`SHA256SUMS` from the [0.5.0 release](https://github.com/Aymane27-Rio/SecureWatch/releases/tag/v0.5.0).
Verify the line for the package you downloaded before installing it:

```bash
grep -F '  securewatch_0.5.0_all.deb' SHA256SUMS | sha256sum --check
# Or, for the RPM:
grep -F '  securewatch-0.5.0-1.noarch.rpm' SHA256SUMS | sha256sum --check
```

Install the downloaded asset with the system package manager:

| Distribution | Command |
| --- | --- |
| Debian, Ubuntu, Kali | `sudo apt install ./securewatch_0.5.0_all.deb` |
| Fedora | `sudo dnf install ./securewatch-0.5.0-1.noarch.rpm` |
| openSUSE Tumbleweed | `sudo zypper install ./securewatch-0.5.0-1.noarch.rpm` |

The Debian package requires Python 3.11 or later. Run `sudo securewatch doctor`
before `sudo securewatch scan --no-delivery` to audit without alert or API
delivery. Reports and scan data are stored with owner-only permissions under
`/var/lib/securewatch`. The hourly timer is opt-in: enable it with
`sudo systemctl enable --now securewatch.timer`. Package upgrades preserve
`/etc/securewatch/securewatch.conf` and generated reports. Package removal also
leaves generated reports and scan data in place.

To build local test packages from the current checkout, use
`make package-deb OUTPUT=dist` or `make package-rpm OUTPUT=dist`.
These builds use the checkout's
`VERSION`; use published release assets for release installation.

The Debian package recommends AIDE, rkhunter, Nmap, and network utilities for optional checks. Fedora's package recommends the equivalent Fedora packages. Missing optional tools are reported in scan output.

For native configuration/data backup and same-host restoration, follow
[the recovery procedure](RECOVERY.md), also installed at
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

The exporter runs as `SECUREWATCH_UID:SECUREWATCH_GID` and reads the bind-mounted
`./data/logs` directory. Keep that directory owner-only (`0700`) and its reports
owner-only (`0600`), owned by the configured UID. The CI Compose smoke test
checks that this user can read a private synthetic report. Native package scans
instead write to root-owned `/var/lib/securewatch/logs`; the default Compose
mount does not include those reports. Transfer selected reports into `./data/logs`
through a controlled, private workflow if the dashboard needs them. Do not
relax report permissions to make the exporter work.

`securewatch_report_readable` is `1` only when the newest selected report can
be read and validated; `securewatch_report_timestamp_seconds` is that file's
modification time. Both are `0` when no valid report is available. Event counts
alone cannot distinguish an empty valid report from a missing or corrupt one.
Prometheus loads alerts for unreadable reports after two minutes and for
readable reports older than two hours (with a ten-minute hold). The rules appear
in Prometheus; external notifications require separate Alertmanager setup.

To start only the alternate API service, use its opt-in Compose profile:

```bash
docker compose --profile alternate-api up --build -d alternate-api
```

This starts only the alternate API service. It uses the same local API key, reads `data/logs` read-only, and binds to loopback on port 8001.

Run a scan from the repository root with `make run` or `python3 bin/securewatch scan`. Reports and logs appear under `data/`; the API imports new event files automatically. A few checks use `sudo` for full visibility. The API requires the configured `X-API-Key` for report and event routes, so keep the Compose ports loopback-only. For remote dashboard access, use a host-based reverse proxy with TLS and authentication, targeting `127.0.0.1:3000`; do not publish the API, Prometheus, Grafana, or exporter ports directly.

Both API images and the metrics exporter run as the configured host UID/GID without Linux capabilities. The primary API container has a read-only root filesystem and can only read `data/logs` and write its database under `data/state`; the optional alternate API also has a read-only root filesystem and only reads `data/logs`. The dashboard NGINX service runs unprivileged. Prometheus and Grafana also run with a read-only root filesystem and no Linux capabilities. Prometheus samples and Grafana configuration persist in named Docker volumes. Container base images and monitoring services use explicit upstream version tags; review vendor security updates and upgrade those tags deliberately.

Stop the stack with `docker compose down`. The SQLite database and reports remain in `data/`.

## Security notes

The Compose stack binds its host ports to loopback. Both API implementations require `WEBAPI_API_KEY` for data routes and refuse to start unless it is 64 lowercase hexadecimal characters. The setup command creates the key in an owner-only `.env`, and the file is ignored by Git. The dashboard proxy adds the key server-side so it is not shipped to the browser. Both APIs and the metrics exporter share a report reader that rejects symlinks, caps reports at 10 MiB and 100,000 events by default, and validates event fields; the primary API commits each report atomically, and the exporter maps unknown categories to `other` to limit metric cardinality. Set `WEBAPI_MAX_REPORT_BYTES` to a positive byte count if your generated reports need a different byte limit. The alternate `backend/` service does not enable CORS unless you set a specific comma-separated `SECUREWATCH_CORS_ORIGINS` allowlist. Reports can contain usernames, IP addresses, and other host details. File-integrity baselines are owner-only but remain writable by the same privileged account that runs SecureWatch; retain a protected external copy for tamper evidence against root-level compromise. For remote access, put the dashboard behind a TLS-enabled, authenticated reverse proxy and keep the API and monitoring ports private. Review checks and thresholds for your systems before relying on the results.
