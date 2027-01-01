#!/bin/sh
# Installs CyberChef SOC for the current user. No administrator rights are needed.
#
#   sh CyberChef-SOC-linux.sh               install or update, then open it
#   sh CyberChef-SOC-linux.sh --no-open     install or update only
#   sh ~/CyberChef-SOC/uninstall.sh         remove it
#
# The files of the app follow the last line of this script, as a tar.gz archive.
set -eu

PAYLOAD_SHA256="@SHA256@"
NAME="CyberChef SOC"
# Firefox and Chromium from the Snap store can't read hidden folders, so this one is not hidden
TARGET="$HOME/CyberChef-SOC"
MARKER=".cyberchef-soc"
MENU="${XDG_DATA_HOME:-$HOME/.local/share}/applications"

fail() {
    echo "Error: $1" >&2
    exit 1
}

[ -z "${SUDO_USER:-}" ] || fail "run this as your own user, without sudo."
if [ -e "$TARGET" ] && [ ! -e "$TARGET/$MARKER" ]; then
    fail "$TARGET already exists and was not made by this installer. Move it away and try again."
fi

work=$(mktemp -d "$HOME/.cyberchef-soc.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

echo "Installing $NAME in $TARGET"
start=$(awk '/^__PAYLOAD__$/ { print NR + 1; exit }' "$0")
tail -n "+$start" "$0" > "$work/app.tar.gz"
if command -v sha256sum > /dev/null 2>&1; then
    echo "$PAYLOAD_SHA256  $work/app.tar.gz" | sha256sum -c --status || fail "the file is damaged. Download it again."
fi
mkdir "$work/app"
tar -xzf "$work/app.tar.gz" -C "$work/app" || fail "could not unpack the files. Is the disk full?"

# The new version is complete at this point, so the old one can go
rm -rf "$TARGET"
mv "$work/app" "$TARGET"

# Inside quotes, the desktop entry format wants these characters escaped, and % doubled
quoted=$(printf '%s' "$TARGET/index.html" | sed -e 's/[\\"`$]/\\\\&/g' -e 's/%/%%/g')
mkdir -p "$MENU"
cat > "$MENU/cyberchef-soc.desktop" << EOF
[Desktop Entry]
Type=Application
Name=$NAME
Comment=Decode, defang and investigate
Exec=xdg-open "$quoted"
Icon=$TARGET/images/cyberchef-128x128.png
Terminal=false
Categories=Utility;Security;
EOF

desktop=$(xdg-user-dir DESKTOP 2> /dev/null || echo "$HOME/Desktop")
# Without a desktop folder, xdg-user-dir answers with the home folder
if [ -d "$desktop" ] && [ "${desktop%/}" != "${HOME%/}" ]; then
    cp "$MENU/cyberchef-soc.desktop" "$desktop/"
    chmod +x "$desktop/cyberchef-soc.desktop"
    # GNOME opens a desktop icon only after it is marked as trusted
    gio set "$desktop/cyberchef-soc.desktop" metadata::trusted true 2> /dev/null || true
fi

echo "Done. Open \"$NAME\" from the applications menu or the desktop."
if [ "${1:-}" != "--no-open" ] && command -v xdg-open > /dev/null 2>&1; then
    xdg-open "$TARGET/index.html" > /dev/null 2>&1 &
fi
exit 0
# shellcheck disable=SC2317
__PAYLOAD__
