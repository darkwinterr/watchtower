'use strict';
// The Watchtower Ad Blocker browser extension: finds the user's browsers, downloads the extension from the
// latest GitHub release, unpacks it into a folder that stays put (the browser runs it from there) and opens
// the browser's extensions page so the user only has to click "Load unpacked".
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { spawn } = require('child_process');

const MAC = process.platform === 'darwin';
const RELEASE = 'https://github.com/darkwinterr/watchtower/releases/latest/download/';
const zipName = (target) => `Watchtower-AdBlocker-${target}.zip`;

const env = (k) => process.env[k] || '';
const PF = [env('ProgramFiles'), env('ProgramFiles(x86)'), env('LOCALAPPDATA')].filter(Boolean);
const inPF = (...rel) => PF.map((b) => path.join(b, ...rel));
// [id, name, which package, extensions page, where the browser lives]
const BROWSERS = MAC ? [
  ['chrome', 'Google Chrome', 'chrome', 'chrome://extensions', ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome']],
  ['brave', 'Brave', 'chrome', 'brave://extensions', ['/Applications/Brave Browser.app/Contents/MacOS/Brave Browser']],
  ['edge', 'Microsoft Edge', 'chrome', 'edge://extensions', ['/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge']],
  ['opera', 'Opera', 'chrome', 'opera://extensions', ['/Applications/Opera.app/Contents/MacOS/Opera', '/Applications/Opera GX.app/Contents/MacOS/Opera']],
  ['vivaldi', 'Vivaldi', 'chrome', 'vivaldi://extensions', ['/Applications/Vivaldi.app/Contents/MacOS/Vivaldi']],
  ['arc', 'Arc', 'chrome', 'arc://extensions', ['/Applications/Arc.app/Contents/MacOS/Arc']],
  ['firefox', 'Firefox', 'firefox', 'about:debugging#/runtime/this-firefox', ['/Applications/Firefox.app/Contents/MacOS/firefox']],
] : [
  ['chrome', 'Google Chrome', 'chrome', 'chrome://extensions', inPF('Google', 'Chrome', 'Application', 'chrome.exe')],
  ['brave', 'Brave', 'chrome', 'brave://extensions', inPF('BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe')],
  ['edge', 'Microsoft Edge', 'chrome', 'edge://extensions', inPF('Microsoft', 'Edge', 'Application', 'msedge.exe')],
  ['opera', 'Opera', 'chrome', 'opera://extensions', [...inPF('Programs', 'Opera', 'opera.exe'), ...inPF('Programs', 'Opera GX', 'opera.exe'), ...inPF('Opera', 'opera.exe')]],
  ['vivaldi', 'Vivaldi', 'chrome', 'vivaldi://extensions', inPF('Vivaldi', 'Application', 'vivaldi.exe')],
  ['firefox', 'Firefox', 'firefox', 'about:debugging#/runtime/this-firefox', inPF('Mozilla Firefox', 'firefox.exe')],
];
const find = (b) => b[4].find((p) => { try { return fs.existsSync(p); } catch { return false; } }) || '';

function folder(base, target) { return path.join(base, 'Browser extension', target === 'firefox' ? 'firefox' : 'chrome'); }
function installed(base, target) {
  const dir = folder(base, target);
  try { const m = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8')); return { dir, version: m.version, at: fs.statSync(path.join(dir, 'manifest.json')).mtimeMs }; } catch { return { dir, version: '' }; }
}

function status(base) {
  return {
    ok: true,
    browsers: BROWSERS.map((b) => ({ id: b[0], name: b[1], target: b[2], page: b[3], found: !!find(b) })),
    chrome: installed(base, 'chrome'), firefox: installed(base, 'firefox'),
  };
}

// Reads a zip (stored or deflate, like the ones scripts/build-extension.js writes) into { name: Buffer }.
function unzip(buf) {
  let e = buf.length - 22; while (e >= 0 && buf.readUInt32LE(e) !== 0x06054b50) e--;
  if (e < 0) throw new Error('The download is not a zip file.');
  const n = buf.readUInt16LE(e + 10); let p = buf.readUInt32LE(e + 16); const out = {};
  for (let i = 0; i < n; i++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) throw new Error('The zip file is damaged.');
    const method = buf.readUInt16LE(p + 10), csize = buf.readUInt32LE(p + 20), nlen = buf.readUInt16LE(p + 28), xlen = buf.readUInt16LE(p + 30), clen = buf.readUInt16LE(p + 32), off = buf.readUInt32LE(p + 42);
    const name = buf.toString('utf8', p + 46, p + 46 + nlen); p += 46 + nlen + xlen + clen;
    if (name.endsWith('/')) continue;
    const start = off + 30 + buf.readUInt16LE(off + 26) + buf.readUInt16LE(off + 28); const data = buf.subarray(start, start + csize);
    out[name] = method === 0 ? Buffer.from(data) : method === 8 ? zlib.inflateRawSync(data) : null;
    if (!out[name]) throw new Error('The zip file uses a packing Watchtower cannot read.');
  }
  return out;
}

async function download(base, target, fetchImpl = fetch) {
  target = target === 'firefox' ? 'firefox' : 'chrome';
  let r;
  try { r = await fetchImpl(RELEASE + zipName(target), { redirect: 'follow' }); } catch { return { ok: false, msg: "Couldn't reach GitHub. Check your internet connection and try again." }; }
  if (!r.ok) return { ok: false, msg: r.status === 404 ? "The extension isn't on the download page yet. Update Watchtower and try again." : `The download failed (HTTP ${r.status}).` };
  const files = unzip(Buffer.from(await r.arrayBuffer()));
  if (!files['manifest.json']) return { ok: false, msg: 'The download is missing manifest.json.' };
  const dir = folder(base, target);
  // Unpack beside the old copy first, then swap, so a failed download never leaves a broken extension behind.
  const tmp = dir + '.new';
  fs.rmSync(tmp, { recursive: true, force: true });
  for (const [name, data] of Object.entries(files)) {
    const dest = path.join(tmp, name);
    if (!dest.startsWith(tmp + path.sep)) continue;   // never write outside the folder
    fs.mkdirSync(path.dirname(dest), { recursive: true }); fs.writeFileSync(dest, data);
  }
  try { fs.rmSync(dir, { recursive: true, force: true }); fs.renameSync(tmp, dir); }
  catch {
    // The browser may hold its own files in the folder (_metadata) while it's open: copy the new files over the old ones instead.
    fs.cpSync(tmp, dir, { recursive: true, force: true }); fs.rmSync(tmp, { recursive: true, force: true });
  }
  const m = JSON.parse(files['manifest.json'].toString('utf8'));
  return { ok: true, dir, version: m.version, msg: `Watchtower Ad Blocker ${m.version} is ready in ${dir}` };
}

// Opens the browser on its extensions page. Browsers hand a page given on the command line to the window
// that's already open, so this works whether or not the browser is running.
function openPage(id) {
  const b = BROWSERS.find((x) => x[0] === id); if (!b) return { ok: false, msg: 'Unknown browser.' };
  const exe = find(b); if (!exe) return { ok: false, msg: `${b[1]} isn't installed on this computer.` };
  try { spawn(exe, [b[3]], { detached: true, stdio: 'ignore' }).unref(); } catch (e) { return { ok: false, msg: e.message }; }
  return { ok: true, msg: `Opened ${b[1]}. If its extensions page didn't open, paste ${b[3]} into the address bar.` };
}

module.exports = { status, download, openPage, unzip, folder, BROWSERS };
