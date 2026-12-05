'use strict';
// Update check against GitHub Releases. Only the public "latest release" page is requested; nothing about this computer is sent.
const { net } = require('electron');
const fs = require('fs');
const os = require('os');
const path = require('path');

const REPO = 'darkwinterr/watchtower';
const API = `https://api.github.com/repos/${REPO}/releases/latest`;
const ASSET = { win32: 'Watchtower-Setup.exe', darwin: 'Watchtower-mac.dmg' };

const parse = (v) => String(v || '').replace(/^v/, '').split('.').map((n) => parseInt(n, 10) || 0);
function newer(a, b) { const x = parse(a); const y = parse(b); for (let i = 0; i < 3; i++) { if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0); } return false; }

async function check(current) {
  const r = await net.fetch(API, { headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'Watchtower-updater' } });
  if (!r.ok) throw new Error(`GitHub answered ${r.status}.`);
  const j = await r.json();
  const version = String(j.tag_name || '').replace(/^v/, '');
  const asset = (j.assets || []).find((a) => a.name === ASSET[process.platform]);
  return {
    available: newer(version, current), version, current,
    notes: String(j.body || '').slice(0, 2000), page: j.html_url || `https://github.com/${REPO}/releases/latest`,
    url: asset ? asset.browser_download_url : null, size: asset ? asset.size : 0,
  };
}

// Downloads the installer for this platform. onProgress(pct)
async function download(info, onProgress = () => {}) {
  if (!info || !info.url) throw new Error('No download for this system in the latest release.');
  if (!/^https:\/\/github\.com\/darkwinterr\/watchtower\/releases\/download\//.test(info.url)) throw new Error('Unexpected download address.');
  const dir = path.join(os.tmpdir(), 'WatchtowerUpdate');
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, path.basename(new URL(info.url).pathname));
  const r = await net.fetch(info.url, { headers: { 'User-Agent': 'Watchtower-updater' } });
  if (!r.ok || !r.body) throw new Error(`Download failed (${r.status}).`);
  const total = Number(r.headers.get('content-length')) || info.size || 0;
  const tmp = file + '.part'; const out = fs.createWriteStream(tmp); let got = 0; let last = -1;
  const reader = r.body.getReader();
  for (;;) {
    const { done, value } = await reader.read(); if (done) break;
    got += value.length; if (!out.write(Buffer.from(value))) await new Promise((res) => out.once('drain', res));
    const pct = total ? Math.floor((got / total) * 100) : 0; if (pct !== last) { last = pct; onProgress(pct); }
  }
  await new Promise((res, rej) => out.end((e) => (e ? rej(e) : res())));
  if (total && got < total) throw new Error('The download was cut short. Try again.');
  fs.renameSync(tmp, file);
  return file;
}

// macOS: the .app bundle this copy runs from, or null when it can't replace itself (opened straight from the disk image).
function macBundle() {
  const m = process.execPath.match(/^(.+?\.app)\/Contents\/MacOS\//);
  if (!m || m[1].startsWith('/Volumes/')) return null;
  return m[1];
}

// macOS: once this app has quit, mount the downloaded disk image, put the new Watchtower.app in place of this one
// (keeping the old one until the new one is fully copied), and open it again if asked.
// Admin users can write to /Applications directly; anyone else gets the standard macOS password prompt.
const MAC_SWAP = String.raw`#!/bin/sh
PID="$1"; DMG="$2"; APP="$3"; RELAUNCH="$4"
i=0; while kill -0 "$PID" 2>/dev/null && [ $i -lt 120 ]; do sleep 0.5; i=$((i+1)); done
MNT=$(/usr/bin/mktemp -d /tmp/wtupdate.XXXXXX) || exit 1
/usr/bin/hdiutil attach -nobrowse -readonly -noautoopen -mountpoint "$MNT" "$DMG" >/dev/null || { /usr/bin/open "$DMG"; exit 1; }
SRC=$(ls -d "$MNT"/*.app 2>/dev/null | head -1)
SWAP="set -e; rm -rf '$APP.new' '$APP.old'; /usr/bin/ditto '$SRC' '$APP.new'; mv '$APP' '$APP.old'; mv '$APP.new' '$APP'; rm -rf '$APP.old'; /usr/bin/xattr -dr com.apple.quarantine '$APP' 2>/dev/null || true"
if [ -n "$SRC" ]; then
  if [ -w "$(dirname "$APP")" ] && [ -w "$APP" ]; then sh -c "$SWAP"
  else /usr/bin/osascript -e "do shell script \"$SWAP\" with prompt \"Watchtower wants to install its update.\" with administrator privileges"; fi
  [ -d "$APP" ] || { [ -d "$APP.old" ] && mv "$APP.old" "$APP"; }
fi
/usr/bin/hdiutil detach "$MNT" -quiet; rmdir "$MNT" 2>/dev/null; rm -f "$DMG"
[ "$RELAUNCH" = 1 ] && /usr/bin/open "$APP"
rm -f "$0"
`;
function macInstall(file, relaunch) {
  const app = macBundle(); if (!app) return false;
  const script = path.join(os.tmpdir(), 'WatchtowerUpdate', 'install.sh');
  fs.writeFileSync(script, MAC_SWAP, { mode: 0o755 });
  const { spawn } = require('child_process');
  spawn('/bin/sh', [script, String(process.pid), file, app, relaunch ? '1' : '0'], { detached: true, stdio: 'ignore' }).unref();
  return true;
}

module.exports = { check, download, newer, macBundle, macInstall };
