#!/bin/sh
# Removes CyberChef SOC and its shortcuts.
set -eu

target=$(cd "$(dirname "$0")" && pwd)
[ -e "$target/.cyberchef-soc" ] || { echo "Error: $target is not an installation of CyberChef SOC." >&2; exit 1; }

desktop=$(xdg-user-dir DESKTOP 2> /dev/null || echo "$HOME/Desktop")
rm -f "${XDG_DATA_HOME:-$HOME/.local/share}/applications/cyberchef-soc.desktop" "$desktop/cyberchef-soc.desktop"
cd /
rm -rf "$target"
echo "CyberChef SOC was removed."
