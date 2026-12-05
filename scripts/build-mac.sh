#!/usr/bin/env bash
# Builds dist/Watchtower-mac.dmg: one universal app (Apple silicon + Intel).
# Signing: ad-hoc by default. If the MAC_CERT_P12 / MAC_CERT_PASSWORD secrets are set it signs with your
# Developer ID instead, and if APPLE_ID / APPLE_APP_PASSWORD / APPLE_TEAM_ID are set it also notarizes. See SIGNING.md.
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf dist/mac* dist/dmg dist/Watchtower-mac.dmg
CSC_IDENTITY_AUTO_DISCOVERY=false npx electron-builder --mac dir --universal --publish never
APP="$(find dist -maxdepth 2 -name 'Watchtower.app' -type d | head -1)"
[ -d "$APP" ] || { echo "Watchtower.app was not built"; exit 1; }

if [ -n "${MAC_CERT_P12:-}" ]; then
  echo "Signing with a Developer ID certificate"
  KC="$RUNNER_TEMP/watchtower.keychain-db"; KP="$(uuidgen)"
  echo "$MAC_CERT_P12" | base64 --decode > "$RUNNER_TEMP/cert.p12"
  security create-keychain -p "$KP" "$KC"
  security set-keychain-settings -lut 21600 "$KC"
  security unlock-keychain -p "$KP" "$KC"
  security import "$RUNNER_TEMP/cert.p12" -k "$KC" -P "${MAC_CERT_PASSWORD:-}" -T /usr/bin/codesign
  security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$KP" "$KC" >/dev/null
  security list-keychains -d user -s "$KC" $(security list-keychains -d user | tr -d '"')
  rm -f "$RUNNER_TEMP/cert.p12"
  ID="$(security find-identity -v -p codesigning "$KC" | grep 'Developer ID Application' | head -1 | sed -E 's/.*"(.*)"/\1/')"
  [ -n "$ID" ] || { echo "No 'Developer ID Application' certificate in MAC_CERT_P12"; exit 1; }
  codesign --force --deep --timestamp --options runtime --entitlements scripts/entitlements.mac.plist --sign "$ID" "$APP"
else
  # Ad-hoc signature: Apple silicon will not start an unsigned app at all.
  codesign --force --deep --sign - "$APP"
fi
codesign --verify --deep --strict "$APP"
lipo -archs "$APP/Contents/MacOS/Watchtower"

mkdir -p dist/dmg
cp -R "$APP" dist/dmg/
ln -s /Applications dist/dmg/Applications
hdiutil create -volname "Watchtower" -srcfolder dist/dmg -ov -format UDZO dist/Watchtower-mac.dmg
rm -rf dist/dmg

if [ -n "${MAC_CERT_P12:-}" ] && [ -n "${APPLE_ID:-}" ]; then
  echo "Notarizing (usually a few minutes)"
  codesign --timestamp --sign "$ID" dist/Watchtower-mac.dmg
  xcrun notarytool submit dist/Watchtower-mac.dmg --apple-id "$APPLE_ID" --password "$APPLE_APP_PASSWORD" --team-id "$APPLE_TEAM_ID" --wait
  xcrun stapler staple dist/Watchtower-mac.dmg
fi
ls -lh dist/Watchtower-mac.dmg
