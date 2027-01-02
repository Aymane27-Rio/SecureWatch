#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || ! "$1" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo 'Usage: smoke-test-public-quickstart.sh vX.Y.Z[-prerelease]' >&2
  exit 2
fi
tag="$1"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if ! git -C "$root" rev-parse --verify --quiet "refs/tags/$tag^{commit}" >/dev/null; then
  echo "Fetch the published $tag tag before running this check." >&2
  exit 2
fi

if [[ "$(docker --version 2>&1)" != Docker\ version* ]]; then
  echo 'This check requires Docker Engine and the Docker Compose plugin.' >&2
  exit 2
fi
docker compose version
test "$(docker info --format '{{.OSType}}')" = linux
test "$(uname -m)" = x86_64

python3 "$root/packaging/verify_published_release.py" "$tag"

umask 077
work="$(mktemp -d /tmp/securewatch-public-quickstart.XXXXXX)"
project="swpub$(basename "$work" | tr -cd '[:alnum:]' | tr '[:upper:]' '[:lower:]')"
compose=(docker compose --project-name "$project" \
  --env-file "$work/.env" -f "$work/docker-compose.quickstart.yml")
cleanup() {
  "${compose[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

git -C "$root" show "$tag:docker-compose.quickstart.yml" > "$work/docker-compose.quickstart.yml"
git -C "$root" show "$tag:prometheus.yml" > "$work/prometheus.yml"
chmod 0644 "$work/docker-compose.quickstart.yml" "$work/prometheus.yml"
if git -C "$root" cat-file -e "$tag:prometheus-alerts.yml" 2>/dev/null; then
  git -C "$root" show "$tag:prometheus-alerts.yml" > "$work/prometheus-alerts.yml"
  chmod 0644 "$work/prometheus-alerts.yml"
fi
install -d -m 0700 "$work/data" "$work/data/logs" "$work/data/reports" "$work/data/state"

api_key="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
grafana_password="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
printf 'SECUREWATCH_IMAGE_TAG=%s\nWEBAPI_API_KEY=%s\nGRAFANA_ADMIN_PASSWORD=%s\nSECUREWATCH_UID=%s\nSECUREWATCH_GID=%s\n' \
  "$tag" "$api_key" "$grafana_password" "$(id -u)" "$(id -g)" > "$work/.env"

"${compose[@]}" config --quiet
"${compose[@]}" pull
"${compose[@]}" up -d --no-build --pull never --wait --wait-timeout 180
"${compose[@]}" ps

curl --fail --silent --show-error --max-time 10 http://127.0.0.1:3000/ >/dev/null
curl --fail --silent --show-error --max-time 10 http://127.0.0.1:8000/hello >/dev/null
test "$(curl --silent --max-time 10 --output /dev/null --write-out '%{http_code}' \
  http://127.0.0.1:8000/reports)" = 401
test "$(curl --silent --max-time 10 --output /dev/null --write-out '%{http_code}' \
  --request POST --header "X-API-Key: $api_key" \
  http://127.0.0.1:8000/scan)" = 403
curl --fail --silent --show-error --max-time 10 \
  --header "X-API-Key: $api_key" http://127.0.0.1:8000/reports |
  python3 -c 'import json,sys; assert "reports" in json.load(sys.stdin)'
curl --fail --silent --show-error --max-time 10 \
  http://127.0.0.1:3000/api/reports |
  python3 -c 'import json,sys; assert "reports" in json.load(sys.stdin)'
curl --fail --silent --show-error --head --max-time 10 \
  http://127.0.0.1:3000/ | grep --ignore-case --quiet '^Content-Security-Policy:'
curl --fail --silent --show-error --max-time 10 \
  http://127.0.0.1:9090/-/healthy >/dev/null
curl --fail --silent --show-error --max-time 10 \
  http://127.0.0.1:3001/api/health >/dev/null
curl --fail --silent --show-error --max-time 10 \
  --user "admin:$grafana_password" http://127.0.0.1:3001/api/user >/dev/null

for service in exporter webapi frontend; do
  image="ghcr.io/aymane27-rio/securewatch-$service:$tag"
  digest="$(docker image inspect "$image" --format '{{index .RepoDigests 0}}')"
  printf 'Pulled image: %s -> %s\n' "$image" "$digest"
done
"${compose[@]}" down --volumes --remove-orphans
test -z "$("${compose[@]}" ps -q)"
rm -rf -- "$work"
trap - EXIT
printf 'Public image pull and isolated quickstart: PASS\n'
