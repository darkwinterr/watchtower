'use strict';
// Apps with updates waiting, through Windows Package Manager (winget), which ships with Windows 10 and 11.
// Old versions of browsers, chat apps and runtimes are one of the most common ways a PC gets infected.
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');

function wingetPath() {
  const local = process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'Microsoft', 'WindowsApps', 'winget.exe');
  // winget.exe there is an app execution alias: existsSync() says no, lstat() sees it.
  try { if (local && fs.lstatSync(local)) return local; } catch {}
  return 'winget.exe';
}

function run(args, timeoutMs) {
  return new Promise((resolve) => {
    let out = ''; let done = false;
    let p;
    try { p = spawn(wingetPath(), args, { windowsHide: true, env: { ...process.env, WINGET_DISABLE_INTERACTIVITY: '1' } }); }
    catch (e) { resolve({ code: -1, out: '', err: e }); return; }
    const t = setTimeout(() => { if (!done) { try { p.kill(); } catch {} resolve({ code: -2, out }); done = true; } }, timeoutMs);
    p.stdout.on('data', (d) => { out += d.toString('utf8'); });
    p.stderr.on('data', (d) => { out += d.toString('utf8'); });
    p.on('error', (err) => { if (!done) { done = true; clearTimeout(t); resolve({ code: -1, out, err }); } });
    p.on('close', (code) => { if (!done) { done = true; clearTimeout(t); resolve({ code, out }); } });
  });
}

// winget prints a padded text table. Column starts come from the header line above the row of dashes,
// so this works whatever language Windows is in.
function parse(text) {
  const lines = text.split(/\r?\n/).map((l) => l.split('\r').pop());
  const rows = [];
  for (let i = 1; i < lines.length; i++) {
    if (!/^-{20,}\s*$/.test(lines[i])) continue;
    const head = lines[i - 1];
    const starts = []; const re = /\S+/g; let m;
    while ((m = re.exec(head))) starts.push(m.index);
    if (starts.length < 4) continue;
    for (let j = i + 1; j < lines.length; j++) {
      const l = lines[j];
      if (!l.trim() || /^-{20,}/.test(l) || l.length < starts[2]) break;
      const col = (k) => l.slice(starts[k], k + 1 < starts.length ? starts[k + 1] : undefined).trim();
      const r = { name: col(0), id: col(1), version: col(2), available: col(3), source: starts.length > 4 ? col(4) : '' };
      if (!r.id || !/^[\w.+-]+$/.test(r.id) || !r.available) continue;
      if (/^unknown$/i.test(r.version)) r.version = '';
      if (!rows.some((x) => x.id === r.id)) rows.push(r);
    }
  }
  return rows;
}

async function outdated() {
  if (process.platform !== 'win32') return { ok: false, msg: 'Checking for app updates works on Windows.' };
  const r = await run(['upgrade', '--include-unknown', '--accept-source-agreements', '--disable-interactivity'], 120e3);
  if (r.code === -1) return { ok: false, missing: true, msg: 'Windows Package Manager (winget) isn\'t installed. Get "App Installer" from the Microsoft Store to use this.' };
  if (r.code === -2) return { ok: false, msg: 'Checking for updates took too long. Check your internet connection and try again.' };
  const apps = parse(r.out);
  if (!apps.length && r.code !== 0 && !/no (installed package|available upgrade)/i.test(r.out)) return { ok: false, msg: `Couldn't check for updates (winget code ${r.code}).` };
  apps.sort((a, b) => a.name.localeCompare(b.name));
  return { ok: true, apps, at: Date.now() };
}

// Known winget result codes worth explaining in plain words.
const CODES = {
  0x8A150014: 'This app is no longer installed. Check again to refresh the list.',
  0x8A15002B: 'There is no newer version for this PC.',
  0x8A150101: 'The app is running. Close it and try again.',
  0x8A150102: 'Another installer is running. Wait for it to finish and try again.',
  0x8A150109: 'Restart the PC to finish updating.',
};

async function upgrade(id) {
  if (process.platform !== 'win32') return { ok: false, msg: 'Updating apps works on Windows.' };
  if (!/^[\w.+-]{2,128}$/.test(id || '')) return { ok: false, msg: 'Unknown app.' };
  const r = await run(['upgrade', '--id', id, '--exact', '--silent', '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity'], 15 * 60e3);
  if (r.code === 0) return { ok: true, msg: 'Updated.' };
  if (r.code === -1) return { ok: false, msg: 'Windows Package Manager (winget) isn\'t installed.' };
  if (r.code === -2) return { ok: false, msg: 'The update took longer than 15 minutes and was stopped.' };
  const u = r.code >>> 0;
  if (/restart|reboot/i.test(r.out) && u !== 0x8A15002B) return { ok: true, msg: 'Updated. Restart the PC to finish.' };
  return { ok: false, msg: CODES[u] || `The update didn't finish (code 0x${u.toString(16).toUpperCase()}). You can update it from the app itself instead.` };
}

module.exports = { outdated, upgrade, parse };
