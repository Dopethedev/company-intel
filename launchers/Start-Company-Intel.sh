#!/usr/bin/env bash
# Zero-terminal launcher for Company Intel (Linux / macOS).
# Starts the loopback-only local UI and opens your default browser automatically.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

find_intel_bin() {
  if [ -x "$SCRIPT_DIR/intel" ]; then
    printf '%s\n' "$SCRIPT_DIR/intel"
  elif [ -x "$SCRIPT_DIR/../target/release/intel" ]; then
    printf '%s\n' "$SCRIPT_DIR/../target/release/intel"
  elif command -v intel >/dev/null 2>&1; then
    command -v intel
  else
    return 1
  fi
}

BIN="$(find_intel_bin || true)"
if [ -z "$BIN" ]; then
  echo "Could not find the 'intel' binary next to this launcher or in target/release/intel." >&2
  echo "Build it first with: cargo build --release --offline --locked" >&2
  exit 1
fi

exec "$BIN" ui --open "$@"
