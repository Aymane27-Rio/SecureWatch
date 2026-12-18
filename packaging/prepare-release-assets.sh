#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || ! -d "$1" ]]; then
  echo "Usage: $0 PACKAGE_DIRECTORY" >&2
  exit 2
fi

package_dir="$1"
shopt -s nullglob
deb_files=("$package_dir"/securewatch_*.deb)
rpm_files=("$package_dir"/securewatch-*.rpm)
if [[ ${#deb_files[@]} -ne 1 || ${#rpm_files[@]} -ne 1 ]]; then
  echo "Expected exactly one Debian package and one RPM." >&2
  exit 1
fi

deb_file="${deb_files[0]}"
deb_name="${deb_file##*/}"
asset_name="${deb_name//\~/.}"
if [[ "$asset_name" != "$deb_name" ]]; then
  if [[ -e "$package_dir/$asset_name" || -L "$package_dir/$asset_name" ]]; then
    echo "Debian release asset name already exists: $asset_name" >&2
    exit 1
  fi
  mv -- "$deb_file" "$package_dir/$asset_name"
fi

manifest="$(mktemp "$package_dir/.SHA256SUMS.XXXXXX")"
trap 'rm -f -- "$manifest"' EXIT
(
  cd "$package_dir"
  sha256sum -- "$asset_name" "${rpm_files[0]##*/}"
) > "$manifest"
mv -f -- "$manifest" "$package_dir/SHA256SUMS"
