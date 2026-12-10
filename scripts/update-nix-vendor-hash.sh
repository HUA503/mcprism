#!/usr/bin/env bash
set -euo pipefail

log_file="$(mktemp)"
trap 'rm -f "$log_file"' EXIT

if nix build --no-link --print-build-logs .#mcprism >"$log_file" 2>&1; then
  cat "$log_file"
  exit 0
fi

new_hash="$(sed -nE 's/^[[:space:]]*got:[[:space:]]*(sha256-[A-Za-z0-9+/=]+)[[:space:]]*$/\1/p' "$log_file" | tail -n 1)"
if [[ -z "$new_hash" ]]; then
  cat "$log_file" >&2
  echo "Nix failed without reporting a replacement vendor hash." >&2
  exit 1
fi

python3 - "$new_hash" <<'PY'
from pathlib import Path
import re
import sys

path = Path("flake.nix")
content = path.read_text(encoding="utf-8")
updated, count = re.subn(
    r'(?m)^(\s*vendorHash = ")[^"]+(";)$',
    lambda match: f'{match.group(1)}{sys.argv[1]}{match.group(2)}',
    content,
)
if count != 1:
    raise SystemExit(f"Expected one vendorHash in flake.nix, found {count}.")
path.write_text(updated, encoding="utf-8", newline="\n")
print(f"Updated flake.nix vendorHash to {sys.argv[1]}.")
PY

nix build --no-link --print-build-logs .#mcprism
