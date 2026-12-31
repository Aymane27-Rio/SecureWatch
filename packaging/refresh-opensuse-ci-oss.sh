#!/usr/bin/env bash
# Recover disposable CI containers when MirrorCache routes repo-oss to a bad mirror.
set -euo pipefail

repo_file=/etc/zypp/repos.d/repo-oss.repo
default_url=http://download.opensuse.org/tumbleweed/repo/oss/
fallback_url=https://ftp.gwdg.de/pub/opensuse/tumbleweed/repo/oss/

if zypper --non-interactive refresh repo-oss; then
  exit 0
fi

if ! grep -Fxq "baseurl=$default_url" "$repo_file"; then
  echo "repo-oss refresh failed and its URL differs from the pinned CI image; refusing to rewrite it." >&2
  exit 1
fi

echo "repo-oss refresh failed; retrying through the openSUSE GWDG mirror." >&2
sed -i "s|^baseurl=.*$|baseurl=$fallback_url|" "$repo_file"
zypper --non-interactive refresh repo-oss
