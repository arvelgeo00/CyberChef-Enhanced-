#!/bin/sh
# Makes the installers for Linux and Windows from a finished production build.
#
#   npm run build && packaging/build.sh [output folder]
#
# Needs unzip and, for Windows, makensis (package nsis) and Python 3 with Pillow for the icon.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$root/build/installers}
version=$(sed -n 's/^  "version": "\(.*\)",$/\1/p' "$root/package.json")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out" "$work/app/licenses"
out=$(cd "$out" && pwd)

unzip -q "$root/build/prod/CyberChef_v$version.zip" -d "$work/app"
# A name that stays the same lets the shortcuts and the browser's saved settings survive an update
mv "$work/app/CyberChef_v$version.html" "$work/app/index.html"
rm -f "$work/app/index.html.br" "$work/app/index.html.gz"
# Compressed copies are only of use to a web server
find "$work/app" -name '*.gz' -o -name '*.br' | while read -r file; do
    if [ -e "${file%.*}" ]; then rm "$file"; fi
done
echo "$version" > "$work/app/.cyberchef-soc"
cp "$root/LICENSE" "$work/app/licenses/CyberChef.txt"
for font in archivo public-sans jetbrains-mono; do
    cp "$root/node_modules/@fontsource-variable/$font/LICENSE" "$work/app/licenses/$font.txt"
done
chmod -R u=rwX,go=rX "$work/app"

mkdir "$work/linux"
cp -R "$work/app/." "$work/linux"
cp "$root/packaging/linux/uninstall.sh" "$work/linux/"
tar -C "$work/linux" --owner=0 --group=0 -czf "$work/app.tar.gz" .
sum=$(sha256sum "$work/app.tar.gz" | cut -d ' ' -f 1)
sed "s/@SHA256@/$sum/" "$root/packaging/linux/install.sh" | cat - "$work/app.tar.gz" > "$out/CyberChef-SOC-linux.sh"
chmod +x "$out/CyberChef-SOC-linux.sh"

if command -v makensis > /dev/null; then
    python3 -c 'import sys; from PIL import Image
Image.open(sys.argv[1]).convert("RGBA").save(sys.argv[2], sizes=[(16, 16), (32, 32), (48, 48), (128, 128)])' \
        "$root/src/web/static/images/cyberchef-128x128.png" "$work/cyberchef.ico"
    makensis -V2 "-DAPP=$work/app" "-DICON=$work/cyberchef.ico" "-DVERSION=$version" \
        "-DOUTPUT=$out/CyberChef-SOC-windows.exe" "$root/packaging/windows/installer.nsi"
else
    echo "makensis was not found, so there is no Windows installer." >&2
fi
ls -lh "$out"
