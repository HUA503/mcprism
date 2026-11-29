#!/usr/bin/env bash
set -euo pipefail

tag="${1:?usage: update-scoop-manifest.sh vX.Y.Z}"
if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "expected a stable semantic version tag, got: $tag" >&2
  exit 2
fi

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
gh release download "$tag" \
  --pattern mcprism_windows_amd64.zip \
  --pattern mcprism_windows_arm64.zip \
  --dir "$tmpdir"

amd64_hash="$(sha256sum "$tmpdir/mcprism_windows_amd64.zip" | cut -d' ' -f1)"
arm64_hash="$(sha256sum "$tmpdir/mcprism_windows_arm64.zip" | cut -d' ' -f1)"
version="${tag#v}"
jq --indent 4 \
  --arg version "$version" \
  --arg tag "$tag" \
  --arg amd64_hash "$amd64_hash" \
  --arg arm64_hash "$arm64_hash" \
  '.version = $version
   | .architecture["64bit"].url = "https://github.com/HUA503/mcprism/releases/download/" + $tag + "/mcprism_windows_amd64.zip"
   | .architecture["64bit"].hash = $amd64_hash
   | .architecture.arm64.url = "https://github.com/HUA503/mcprism/releases/download/" + $tag + "/mcprism_windows_arm64.zip"
   | .architecture.arm64.hash = $arm64_hash' \
  mcprism.json > "$tmpdir/mcprism.json"
mv "$tmpdir/mcprism.json" mcprism.json
