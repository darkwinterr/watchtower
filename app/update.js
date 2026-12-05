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
  const dir = process.platform === 'darwin' ? path.join(os.homedir(), 'Downloads') : path.join(os.tmpdir(), 'WatchtowerUpdate');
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

module.exports = { check, download, newer };
