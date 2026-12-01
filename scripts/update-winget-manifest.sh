#!/usr/bin/env bash
set -Eeuo pipefail

fail() {
  echo "WinGet manifest update: $*" >&2
  exit 1
}

tag="${1:-}"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
  fail "expected a stable release tag such as v0.43.61"

version="${tag#v}"
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "${script_dir}/.." && pwd)"
manifest_dir="${repo_root}/packaging/winget"
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

base_url="https://github.com/HUA503/mcprism/releases/download/${tag}"
curl --fail --location --silent --show-error --retry 3 \
  "${base_url}/checksums.txt" --output "${tmpdir}/checksums.txt"

get_verified_hash() {
  archive="$1"
  curl --fail --location --silent --show-error --retry 3 \
    "${base_url}/${archive}" --output "${tmpdir}/${archive}"
  expected="$(awk -v name="$archive" '$2 == name { print $1 }' "${tmpdir}/checksums.txt")"
  actual="$(sha256sum "${tmpdir}/${archive}" | cut -d ' ' -f1)"
  [[ "$expected" =~ ^[[:xdigit:]]{64}$ ]] || fail "${archive} is missing from checksums.txt"
  [[ "$actual" == "$expected" ]] || fail "checksum mismatch for ${archive}"
  printf '%s' "$actual"
}

amd64_hash="$(get_verified_hash mcprism_windows_amd64.zip)"
arm64_hash="$(get_verified_hash mcprism_windows_arm64.zip)"
mkdir -p "$manifest_dir"

cat > "${manifest_dir}/HUA503.mcprism.yaml" <<EOF
# yaml-language-server: \$schema=https://aka.ms/winget-manifest.version.1.9.0.schema.json
PackageIdentifier: HUA503.mcprism
PackageVersion: ${version}
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.9.0
EOF

cat > "${manifest_dir}/HUA503.mcprism.installer.yaml" <<EOF
# yaml-language-server: \$schema=https://aka.ms/winget-manifest.installer.1.9.0.schema.json
PackageIdentifier: HUA503.mcprism
PackageVersion: ${version}
Installers:
  - Architecture: x64
    InstallerType: zip
    NestedInstallerType: portable
    NestedInstallerFiles:
      - RelativeFilePath: mcprism.exe
        PortableCommandAlias: mcprism
    InstallerUrl: ${base_url}/mcprism_windows_amd64.zip
    InstallerSha256: ${amd64_hash}
  - Architecture: arm64
    InstallerType: zip
    NestedInstallerType: portable
    NestedInstallerFiles:
      - RelativeFilePath: mcprism.exe
        PortableCommandAlias: mcprism
    InstallerUrl: ${base_url}/mcprism_windows_arm64.zip
    InstallerSha256: ${arm64_hash}
ManifestType: installer
ManifestVersion: 1.9.0
EOF

cat > "${manifest_dir}/HUA503.mcprism.locale.en-US.yaml" <<EOF
# yaml-language-server: \$schema=https://aka.ms/winget-manifest.defaultLocale.1.9.0.schema.json
PackageIdentifier: HUA503.mcprism
PackageVersion: ${version}
PackageLocale: en-US
Publisher: HUA503
PackageName: mcprism
License: MIT
LicenseUrl: https://github.com/HUA503/mcprism/blob/main/LICENSE
ShortDescription: Security scanner for Model Context Protocol servers
Description: >-
  Review MCP server configuration, source code, and live metadata for security
  risks before connecting a server to an AI client.
PackageUrl: https://github.com/HUA503/mcprism
ReleaseNotesUrl: https://github.com/HUA503/mcprism/releases/tag/${tag}
Tags:
  - AI
  - MCP
  - security
  - scanner
ManifestType: defaultLocale
ManifestVersion: 1.9.0
EOF

echo "Updated WinGet manifests for ${tag} in ${manifest_dir}"
