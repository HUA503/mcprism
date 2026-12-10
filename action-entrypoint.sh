#!/usr/bin/env bash
set -Eeuo pipefail

fail() {
  echo "mcprism action: $*" >&2
  exit 2
}

case "$(uname -s)" in
  Linux) os="linux" ;;
  Darwin) os="darwin" ;;
  *) fail "unsupported runner OS: $(uname -s); use Linux or macOS" ;;
esac

version="${MC_PRISM_VERSION:-}"
if [[ -z "$version" ]]; then
  version="${MC_PRISM_ACTION_REF:-}"
  version="${version#refs/tags/}"
fi
if [[ ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
  fail "set version to a release tag such as v0.17.0, or pin this action to a release tag"
fi

inventory_target="${MC_PRISM_INVENTORY_TARGET:-}"
inventory_baseline="${MC_PRISM_INVENTORY_BASELINE:-}"
if [[ -n "$inventory_target" && -z "$inventory_baseline" ]]; then
  fail "inventory-target requires inventory-baseline"
fi
if [[ -z "$inventory_target" && -n "$inventory_baseline" ]]; then
  fail "inventory-baseline requires inventory-target"
fi

case "$(uname -m)" in
  x86_64|amd64) arch="amd64" ;;
  aarch64|arm64) arch="arm64" ;;
  *) fail "unsupported ${os} architecture: $(uname -m)" ;;
esac

archive="mcprism_${os}_${arch}.tar.gz"
base="https://github.com/HUA503/mcprism/releases/download/${version}"
tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

curl --fail --location --silent --show-error --retry 3 \
  "${base}/${archive}" --output "${tmp_dir}/${archive}"
curl --fail --location --silent --show-error --retry 3 \
  "${base}/checksums.txt" --output "${tmp_dir}/checksums.txt"

expected="$(awk -v name="$archive" '$2 == name || $2 == "*" name { print $1; exit }' "${tmp_dir}/checksums.txt")"
[[ "$expected" =~ ^[[:xdigit:]]{64}$ ]] || fail "no valid SHA-256 checksum found for ${archive} in release ${version}"
if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "${tmp_dir}/${archive}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  actual="$(shasum -a 256 "${tmp_dir}/${archive}" | awk '{print $1}')"
else
  fail "no SHA-256 utility found (need sha256sum or shasum)"
fi
[[ "$actual" == "$expected" ]] || fail "SHA-256 verification failed for ${archive}"

tar -xzf "${tmp_dir}/${archive}" -C "$tmp_dir"
binary="${tmp_dir}/mcprism"
[[ -x "$binary" ]] || fail "release archive does not contain an executable mcprism binary"

workspace="${GITHUB_WORKSPACE:-$PWD}"
scan_config="${MC_PRISM_SCAN_CONFIG:-true}"
case "$scan_config" in
  true|false) ;;
  *) fail "scan-config must be true or false" ;;
esac
fail_on_coverage_warning="${MC_PRISM_FAIL_ON_COVERAGE_WARNING:-false}"
case "$fail_on_coverage_warning" in
  true|false) ;;
  *) fail "fail-on-coverage-warning must be true or false" ;;
esac
annotations="${MC_PRISM_ANNOTATIONS:-true}"
case "$annotations" in
  true|false) ;;
  *) fail "annotations must be true or false" ;;
esac
target="${MC_PRISM_TARGET-.}"
source_target="${MC_PRISM_SOURCE_TARGET:-}"
[[ "$scan_config" == true || -n "$source_target" ]] || fail "set scan-config to true or provide source-target"

sarif_file=""
sarif_path=""
if [[ "$scan_config" == true ]]; then
  sarif_file="${MC_PRISM_SARIF_FILE:-mcprism.sarif}"
  [[ "$sarif_file" != /* ]] || fail "sarif-file must be a workspace-relative path"
  sarif_path="${workspace}/${sarif_file}"
  mkdir -p "$(dirname "$sarif_path")"
fi

source_sarif_file=""
source_sarif_path=""
if [[ -n "$source_target" ]]; then
  source_sarif_file="${MC_PRISM_SOURCE_SARIF_FILE:-mcprism-source.sarif}"
  [[ "$source_sarif_file" != /* ]] || fail "source-sarif-file must be a workspace-relative path"
  [[ "$scan_config" != true || "$source_sarif_file" != "$sarif_file" ]] || fail "source-sarif-file must differ from sarif-file"
  source_sarif_path="${workspace}/${source_sarif_file}"
  mkdir -p "$(dirname "$source_sarif_path")"
fi

args=()
if [[ "$scan_config" == true ]]; then
  args=(scan "$target" --format sarif --output "$sarif_path")
  [[ -z "${MC_PRISM_PROFILE:-}" ]] || args+=(--profile "$MC_PRISM_PROFILE")
  [[ -z "${MC_PRISM_POLICY:-}" ]] || args+=(--policy "$MC_PRISM_POLICY")
  [[ -z "${MC_PRISM_SUPPRESSIONS:-}" ]] || args+=(--suppressions "$MC_PRISM_SUPPRESSIONS")
  [[ -z "${MC_PRISM_BASELINE:-}" ]] || args+=(--baseline "$MC_PRISM_BASELINE")
  [[ -z "${MC_PRISM_FAIL_ON:-}" ]] || args+=(--fail-on "$MC_PRISM_FAIL_ON")
  [[ "$fail_on_coverage_warning" != true ]] || args+=(--fail-on-coverage-warning)
fi

echo "sarif-file=${sarif_file}" >> "$GITHUB_OUTPUT"
echo "source-sarif-file=${source_sarif_file}" >> "$GITHUB_OUTPUT"
echo "version=${version}" >> "$GITHUB_OUTPUT"

set +e
status=0
if [[ "$scan_config" == true ]]; then
  "$binary" "${args[@]}"
  status=$?
fi
source_status=0
if [[ -n "$source_target" ]]; then
  source_args=(vet "$source_target" --format sarif --output "$source_sarif_path")
  [[ -z "${MC_PRISM_PROFILE:-}" ]] || source_args+=(--profile "$MC_PRISM_PROFILE")
  [[ -z "${MC_PRISM_POLICY:-}" ]] || source_args+=(--policy "$MC_PRISM_POLICY")
  [[ -z "${MC_PRISM_SUPPRESSIONS:-}" ]] || source_args+=(--suppressions "$MC_PRISM_SUPPRESSIONS")
  [[ -z "${MC_PRISM_BASELINE:-}" ]] || source_args+=(--baseline "$MC_PRISM_BASELINE")
  [[ -z "${MC_PRISM_FAIL_ON:-}" ]] || source_args+=(--fail-on "$MC_PRISM_FAIL_ON")
  [[ "$fail_on_coverage_warning" != true ]] || source_args+=(--fail-on-coverage-warning)
  "$binary" "${source_args[@]}"
  source_status=$?
fi
inventory_status="skipped"
inventory_exit=0
if [[ -n "$inventory_baseline" && "$status" -ne 2 && "$source_status" -ne 2 ]]; then
  "$binary" inventory verify "$inventory_target" --baseline "$inventory_baseline"
  inventory_exit=$?
  case "$inventory_exit" in
    0) inventory_status="passed" ;;
    1) inventory_status="drift" ;;
    *) inventory_status="error" ;;
  esac
fi
set -e

echo "inventory-status=${inventory_status}" >> "$GITHUB_OUTPUT"

sarif_count() {
  local path="$1"
  if [[ -z "$path" || ! -f "$path" ]] || ! command -v jq >/dev/null 2>&1; then
    printf '\t\t\t'
    return
  fi
  jq -r '[.runs[]?.results[]?] as $r | [($r|length),([$r[]|select(.level=="error")]|length),([$r[]|select(.level=="warning")]|length),([$r[]|select(.level=="note")]|length)] | @tsv' "$path" 2>/dev/null || printf '\t\t\t'
}
sarif_coverage_count() {
  local path="$1"
  if [[ -z "$path" || ! -f "$path" ]] || ! command -v jq >/dev/null 2>&1; then
    printf '\n'
    return
  fi
  jq -r '[.runs[]?.invocations[]?.toolExecutionNotifications[]? | select(.level=="warning")] | length' "$path" 2>/dev/null || printf '\n'
}
sarif_coverage_messages() {
  local path="$1"
  if [[ -z "$path" || ! -f "$path" ]] || ! command -v jq >/dev/null 2>&1; then
    return
  fi
  jq -r '.runs[]?.invocations[]?.toolExecutionNotifications[]? | select(.level=="warning") | .message.text? // empty | @html' "$path" 2>/dev/null || true
}
sarif_summary_lines() {
  local label="$1" path="$2"
  if [[ -z "$path" || ! -f "$path" ]] || ! command -v jq >/dev/null 2>&1; then
    return
  fi
  jq -r --arg label "$label" '
    [.runs[]?.results[]?]
    | sort_by(if .level == "error" then 0 elif .level == "warning" then 1 else 2 end)
    | .[0:5][] as $result
    | ($result.locations[0].physicalLocation // {}) as $location
    | ($location.artifactLocation.uri // "") as $file
    | ($location.region.startLine // 0) as $line
    | "\($label) [\(($result.level // "warning") | ascii_upcase)] \($result.ruleId // "mcprism") \($file)\(if $line > 0 then ":\($line)" else "" end) \($result.message.text // "Finding detected")"
    | gsub("[\r\n\t]+"; " ")
    | @html
  ' "$path" 2>/dev/null || true
}
sarif_annotations() {
  local path="$1"
  if [[ "$annotations" != true || -z "$path" || ! -f "$path" ]] || ! command -v jq >/dev/null 2>&1; then
    return
  fi
  jq -r '
    def escape_data: gsub("%"; "%25") | gsub("\r"; "%0D") | gsub("\n"; "%0A");
    def escape_property: escape_data | gsub(":"; "%3A") | gsub(","; "%2C");
    [.runs[]?.results[]?] | .[0:25][] as $result
    | (if $result.level == "error" then "error" elif $result.level == "note" then "notice" else "warning" end) as $command
    | (($result.locations[0].physicalLocation.artifactLocation.uri // "") | escape_property) as $file
    | (($result.locations[0].physicalLocation.region.startLine // null) | if type == "number" and . > 0 then "line=\(.)" else "" end) as $line
    | (($result.ruleId // "mcprism") | escape_property) as $title
    | (($result.message.text // "Finding detected") | escape_data) as $message
    | ([if $file != "" then "file=\($file)" else empty end, if $line != "" then $line else empty end, "title=\($title)"] | join(",")) as $properties
    | "::\($command)\(if $properties != "" then " \($properties)" else "" end)::\($message)"
  ' "$path"
}

IFS=$'\t' read -r config_total config_errors config_warnings config_notes < <(sarif_count "$sarif_path")
IFS=$'\t' read -r source_total source_errors source_warnings source_notes < <(sarif_count "$source_sarif_path")
sarif_annotations "$sarif_path"
sarif_annotations "$source_sarif_path"
config_coverage_warnings="$(sarif_coverage_count "$sarif_path")"
source_coverage_warnings="$(sarif_coverage_count "$source_sarif_path")"
config_coverage_messages="$(sarif_coverage_messages "$sarif_path")"
source_coverage_messages="$(sarif_coverage_messages "$source_sarif_path")"
config_summary_lines="$(sarif_summary_lines 'MCP config' "$sarif_path")"
source_summary_lines="$(sarif_summary_lines 'Source code' "$source_sarif_path")"
coverage_warning_messages="${config_coverage_messages}"
if [[ -n "$source_coverage_messages" ]]; then
  if [[ -n "$coverage_warning_messages" ]]; then
    coverage_warning_messages+=$'\n'
  fi
  coverage_warning_messages+="${source_coverage_messages}"
fi
coverage_warning_count=""
if [[ -n "$config_coverage_warnings" && -n "$source_coverage_warnings" ]]; then
  coverage_warning_count=$((config_coverage_warnings + source_coverage_warnings))
elif [[ -n "$config_coverage_warnings" ]]; then
  coverage_warning_count="$config_coverage_warnings"
elif [[ -n "$source_coverage_warnings" ]]; then
  coverage_warning_count="$source_coverage_warnings"
fi
echo "findings-count=${config_total}" >> "$GITHUB_OUTPUT"
echo "source-findings-count=${source_total}" >> "$GITHUB_OUTPUT"
echo "coverage-warning-count=${coverage_warning_count}" >> "$GITHUB_OUTPUT"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo '## mcprism security scan'
    if [[ "$scan_config" == true ]]; then
      if [[ -n "$config_total" ]]; then
        echo "- MCP config: **${config_total}** findings (${config_errors} high/critical, ${config_warnings} medium, ${config_notes} low/info)"
      else
        echo '- MCP config: Finding counts are unavailable; see the action logs and SARIF report.'
      fi
    fi
    if [[ -n "$source_target" ]]; then
      if [[ -n "$source_total" ]]; then
        echo "- Source code: **${source_total}** findings (${source_errors} high/critical, ${source_warnings} medium, ${source_notes} low/info)"
      else
        echo '- Source code: Finding counts are unavailable; see the action logs and SARIF report.'
      fi
    fi
    if [[ -n "$config_summary_lines" || -n "$source_summary_lines" ]]; then
      echo
      echo '<details><summary>Top findings (up to 5 per report)</summary>'
      echo
      echo '<pre>'
      [[ -z "$config_summary_lines" ]] || printf '%s\n' "$config_summary_lines"
      [[ -z "$source_summary_lines" ]] || printf '%s\n' "$source_summary_lines"
      echo '</pre>'
      echo '</details>'
    fi
    if [[ -n "$coverage_warning_count" && "$coverage_warning_count" -gt 0 ]]; then
      echo "- **${coverage_warning_count} SAST coverage warning(s):** some source files or directories were skipped; review the SARIF invocation warnings."
      if [[ -n "$coverage_warning_messages" ]]; then
        echo
        echo '<details><summary>Skipped source paths</summary>'
        echo
        echo '<pre>'
        echo "$coverage_warning_messages"
        echo '</pre>'
        echo '</details>'
      fi
    fi
    echo
    if [[ "$annotations" == true ]]; then
      echo 'The action emits up to 25 inline workflow annotations per report. Upload SARIF with `github/codeql-action/upload-sarif` to retain findings in code scanning.'
    else
      echo 'Upload SARIF with `github/codeql-action/upload-sarif` to view findings inline in code scanning.'
    fi
  } >> "$GITHUB_STEP_SUMMARY"
fi
if [[ "$status" -eq 2 || "$source_status" -eq 2 || "$inventory_exit" -eq 2 ]]; then
  exit 2
fi
if [[ "$status" -ne 0 || "$source_status" -ne 0 || "$inventory_exit" -ne 0 ]]; then
  exit 1
fi
exit 0
