#!/usr/bin/env bash
# Builds dist/Watchtower-mac.dmg: one universal app (Apple silicon + Intel), ad-hoc signed.
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf dist/mac* dist/dmg dist/Watchtower-mac.dmg
npx electron-builder --mac dir --universal --publish never
APP="$(find dist -maxdepth 2 -name 'Watchtower.app' -type d | head -1)"
[ -d "$APP" ] || { echo "Watchtower.app was not built"; exit 1; }
# Ad-hoc signature: Apple silicon will not start an unsigned app at all.
codesign --force --deep --sign - "$APP"
codesign --verify --deep --strict "$APP"
lipo -archs "$APP/Contents/MacOS/Watchtower"
mkdir -p dist/dmg
cp -R "$APP" dist/dmg/
ln -s /Applications dist/dmg/Applications
hdiutil create -volname "Watchtower" -srcfolder dist/dmg -ov -format UDZO dist/Watchtower-mac.dmg
rm -rf dist/dmg
ls -lh dist/Watchtower-mac.dmg
