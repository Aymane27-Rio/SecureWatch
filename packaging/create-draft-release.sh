#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "Usage: $0 TAG RELEASE_NOTES PACKAGE_DIRECTORY" >&2
  exit 2
fi

tag="$1"
notes="$2"
package_dir="$3"
repo="${GH_REPO:?GH_REPO is required}"
title="SecureWatch ${tag#v}"

shopt -s nullglob
deb_files=("$package_dir"/securewatch_*.deb)
rpm_files=("$package_dir"/securewatch-*.rpm)
if [[ ${#deb_files[@]} -ne 1 || ${#rpm_files[@]} -ne 1 || ! -s "$package_dir/SHA256SUMS" || ! -s "$notes" ]]; then
  echo "Expected one Debian package, one RPM, checksums, and release notes." >&2
  exit 1
fi

# GitHub gives draft release URLs an untagged-* slug, so find rerun drafts by
# their unique release title. A partial or duplicate draft needs human review.
releases="$(gh api --paginate "repos/$repo/releases?per_page=100" | jq -s 'add // []')"
published_count="$(jq --arg title "$title" '[.[] | select(.name == $title and .draft == false)] | length' <<< "$releases")"
if [[ "$published_count" -ne 0 ]]; then
  echo "A published release already has title $title; refusing to recreate it." >&2
  exit 1
fi

draft_ids="$(jq -r --arg title "$title" '.[] | select(.name == $title and .draft == true) | .id' <<< "$releases")"
if [[ -n "$draft_ids" ]]; then
  if [[ "$draft_ids" == *$'\n'* ]]; then
    echo "Multiple drafts have title $title; review them before rerunning." >&2
    exit 1
  fi
  expected_assets="$(printf '%s\n' "${deb_files[0]##*/}" "${rpm_files[0]##*/}" SHA256SUMS | sort)"
  actual_assets="$(jq -r --argjson id "$draft_ids" '.[] | select(.id == $id) | .assets[].name' <<< "$releases" | sort)"
  if [[ "$actual_assets" != "$expected_assets" ]]; then
    echo "Existing draft $draft_ids has missing or unexpected assets; review it before rerunning." >&2
    exit 1
  fi
  for asset in "${deb_files[0]}" "${rpm_files[0]}" "$package_dir/SHA256SUMS"; do
    asset_name="${asset##*/}"
    local_digest="sha256:$(sha256sum -- "$asset" | cut -d ' ' -f 1)"
    remote_digest="$(jq -r --argjson id "$draft_ids" --arg name "$asset_name" \
      '.[] | select(.id == $id) | .assets[] | select(.name == $name) | .digest // empty' \
      <<< "$releases")"
    if [[ "$remote_digest" != "$local_digest" ]]; then
      echo "Existing draft $draft_ids has a different or missing digest for $asset_name." >&2
      exit 1
    fi
  done
  echo "Existing complete draft $draft_ids found for $title; skipping creation."
  exit 0
fi

release_flags=(--draft --notes-file "$notes")
if [[ "$tag" == *-* ]]; then
  release_flags+=(--prerelease)
fi
gh release create "$tag" \
  --title "$title" \
  "${release_flags[@]}" \
  "${deb_files[0]}" \
  "${rpm_files[0]}" \
  "$package_dir/SHA256SUMS"
