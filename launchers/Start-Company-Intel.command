#!/usr/bin/env bash
# macOS Finder double-click launcher for Company Intel.
# Opens the local browser UI (127.0.0.1 only) with zero configuration.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$SCRIPT_DIR/Start-Company-Intel.sh" "$@"
