#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
APPS="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
ICONS="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/256x256/apps"
FONT="${EGO_FONT_SIZE:-13}"

if [[ "${1:-}" == "--uninstall" ]]; then
    uv tool uninstall ego || true
    rm -f "$APPS/ego.desktop" "$ICONS/ego.png"
    echo "ego removed. Saved outputs stay in ~/ego/output"
    exit 0
fi

command -v uv >/dev/null || { echo "uv is required: https://docs.astral.sh/uv/" >&2; exit 1; }
uv tool install --force --editable "$HERE"
if [[ " $* " == *" --with-tools "* ]]; then
    ego install --all || echo "some outside programs could not be installed: see 'ego install'" >&2
fi
mkdir -p "$APPS" "$ICONS"
install -m 644 "$HERE/packaging/ego.png" "$ICONS/ego.png"

if command -v kitty >/dev/null; then
    EXEC="kitty --class ego --title ego -o font_size=$FONT -o initial_window_width=150c -o initial_window_height=44c -e ego"
    TERMINAL=false
else
    EXEC="ego"
    TERMINAL=true
fi

cat > "$APPS/ego.desktop" <<DESKTOP
[Desktop Entry]
Name=ego
GenericName=Inspection workshop
Comment=Look into your own files, data, domains and network
Exec=$EXEC
Icon=ego
Type=Application
Terminal=$TERMINAL
Categories=Utility;Development;Security;
Keywords=json;exif;dns;tls;ports;hash;
DESKTOP
update-desktop-database "$APPS" 2>/dev/null || true
[[ " $* " == *" --with-tools "* ]] || echo "outside programs for the security and media tools: 'ego install' shows them, ./install.sh --with-tools installs them"
echo "ego installed: run 'ego' in a terminal or open it from the app menu (font size $FONT, change with EGO_FONT_SIZE=16 ./install.sh)"
