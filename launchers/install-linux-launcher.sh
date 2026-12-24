#!/usr/bin/env bash
# Installs a zero-terminal desktop app shortcut for Company Intel on Linux
# (~/.local/share/applications/company-intel.desktop, plus ~/Desktop if present).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAUNCHER="$SCRIPT_DIR/Start-Company-Intel.sh"

if [ ! -x "$LAUNCHER" ]; then
  chmod +x "$LAUNCHER"
fi

# Resolve absolute binary path if available so the desktop entry works from any directory.
if [ -x "$SCRIPT_DIR/intel" ]; then
  EXEC_BIN="$SCRIPT_DIR/intel"
elif [ -x "$SCRIPT_DIR/../target/release/intel" ]; then
  EXEC_BIN="$(cd "$SCRIPT_DIR/../target/release" && pwd)/intel"
else
  EXEC_BIN="$LAUNCHER"
fi

# Escape spaces for freedesktop Exec= field using double quotes.
if [ "$EXEC_BIN" = "$LAUNCHER" ]; then
  EXEC_LINE="\"$LAUNCHER\""
else
  EXEC_LINE="\"$EXEC_BIN\" ui --open"
fi

APPS_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
mkdir -p "$APPS_DIR"
DESKTOP_FILE="$APPS_DIR/company-intel.desktop"

cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Type=Application
Version=1.0
Name=Company Intel
GenericName=Local Vendor Check
Comment=Check vendor CSV or Excel lists locally — your list never leaves this computer
Exec=$EXEC_LINE
Icon=office-spreadsheet
Terminal=false
Categories=Office;Utility;
StartupNotify=false
EOF

chmod +x "$DESKTOP_FILE"
echo "Installed app launcher: $DESKTOP_FILE"

if [ -d "$HOME/Desktop" ]; then
  cp "$DESKTOP_FILE" "$HOME/Desktop/Company-Intel.desktop"
  chmod +x "$HOME/Desktop/Company-Intel.desktop"
  echo "Copied desktop shortcut: $HOME/Desktop/Company-Intel.desktop"
fi

echo "You can now open 'Company Intel' from your application menu or Desktop with zero terminal."
echo "Click 'Quit' in the top-right of the browser page whenever you want to close it."
