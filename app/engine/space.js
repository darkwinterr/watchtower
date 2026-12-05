'use strict';
// What's using space in the user's home folder: folder sizes three levels deep, the biggest files, and the Trash / Recycle Bin.
// Windows uses space.ps1 (it can tell online-only OneDrive files apart); macOS uses du and find (see walkMac).
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile, spawn } = require('child_process');

const KEEP = 3; const TOPN = 12; const BIG = 200 * 1024 * 1024;

// Runs a command and keeps whatever it printed, even if it had to be stopped at the time limit.
function collect(bin, args, seconds) {
  return new Promise((res) => {
    let out = ''; let killed = false; let p;
    try { p = spawn(bin, args, { stdio: ['ignore', 'pipe', 'ignore'] }); } catch { return res({ out: '', killed: false }); }
    const t = setTimeout(() => { killed = true; try { p.kill(); } catch { /* gone */ } }, seconds * 1000);
    p.stdout.on('data', (d) => { if (out.length < 64e6) out += d; });
    p.on('error', () => { clearTimeout(t); res({ out, killed }); });
    p.on('close', () => { clearTimeout(t); res({ out, killed }); });
  });
}

// macOS: du (counts blocks actually on disk, so iCloud files moved to the cloud count as nothing) and find for big files.
// Both are native and far faster than walking the folders here; they run side by side.
async function walkMac(root, seconds, bin = { du: '/usr/bin/du', find: '/usr/bin/find' }) {
  root = root.replace(/\/+$/, '');
  const [du, fd, system] = await Promise.all([
    collect(bin.du, ['-k', '-x', '-d', String(KEEP), root], seconds),
    collect(bin.find, [root, '-xdev', '-type', 'f', '-size', '+200M'], seconds),
    bin.du === '/usr/bin/du' ? macSystem(seconds) : [],
  ]);
  const top = { name: path.basename(root), path: root, bytes: 0, cloud: 0, kids: [] };
  const nodes = new Map([['', top]]);
  const node = (rel) => {
    if (nodes.has(rel)) return nodes.get(rel);
    const i = rel.lastIndexOf('/'); const parent = node(i < 0 ? '' : rel.slice(0, i));
    const depth = rel.split('/').length;
    const n = { name: rel.slice(i + 1), path: root + '/' + rel, bytes: 0, cloud: 0, kids: depth < KEEP ? [] : undefined };
    parent.kids.push(n); nodes.set(rel, n); return n;
  };
  for (const line of du.out.split('\n')) {
    const m = line.match(/^(\d+)\t(.+)$/); if (!m) continue;
    const p = m[2].replace(/\/+$/, ''); const kb = +m[1] * 1024;
    if (p === root) { top.bytes = kb; continue; }
    if (!p.startsWith(root + '/')) continue;
    const rel = p.slice(root.length + 1); if (rel.split('/').length > KEEP) continue;
    node(rel).bytes = kb;
  }
  // Stopped early: folders du hadn't finished get at least the sum of what it measured inside them.
  const fill = (n) => { if (n.kids) { const sum = n.kids.reduce((t, k) => t + fill(k), 0); if (n.bytes < sum) n.bytes = sum; } return n.bytes; };
  fill(top);
  const big = [];
  for (const p of fd.out.split('\n')) {
    if (!p.startsWith(root + '/')) continue;
    try { const st = await fs.promises.lstat(p); const b = (st.blocks || 0) * 512; if (b >= BIG) big.push({ path: p, bytes: b }); } catch { /* gone or no access */ }
  }
  const trim = (n) => { if (n.kids) { n.kids.sort((a, b) => b.bytes - a.bytes); n.kids = n.kids.slice(0, TOPN); n.kids.forEach(trim); } return n; };
  big.sort((x, y) => y.bytes - x.bytes);
  const trash = top.kids.find((k) => k.name === '.Trash');
  const drive = await new Promise((res) => execFile('/bin/df', ['-k', root], (err, out) => {
    const l = !err && out.trim().split('\n').pop().split(/\s+/); res(l ? { name: 'Macintosh HD', size: +l[1] * 1024, free: +l[3] * 1024 } : null);
  }));
  return { root: trim(top), files: big.slice(0, 25), recycle: trash ? trash.bytes : 0, partial: du.killed, drive, system };
}

// macOS: what makes up "macOS, apps and system data" (everything on the disk outside the home folder).
// Folders other users' or root's permissions hide are left in "Other system data".
async function macSystem(seconds) {
  const size = async (p) => { const r = await collect('/usr/bin/du', ['-sk', '-x', p], seconds); const m = r.out.match(/^(\d+)/); return { bytes: m ? +m[1] * 1024 : 0, partial: r.killed }; };
  const parts = [['apps', '/Applications'], ['library', '/Library'], ['vm', '/private/var/vm'], ['brew', '/opt/homebrew'], ['shared', '/Users/Shared']];
  const [df, snaps, ...sizes] = await Promise.all([collect('/bin/df', ['-k', '/'], 10), collect('/usr/bin/tmutil', ['listlocalsnapshots', '/'], 10), ...parts.map(([, p]) => size(p))]);
  const l = df.out.trim().split('\n').pop().split(/\s+/);
  const out = [{ id: 'macos', bytes: +l[2] * 1024 || 0 }];
  parts.forEach(([id, p], i) => out.push({ id, path: p, ...sizes[i] }));
  const n = (snaps.out.match(/com\.apple\.TimeMachine\./g) || []).length;
  return out.filter((x) => x.bytes > 0).concat(n ? [{ id: 'snapshots', count: n }] : []);
}

async function measure(ps) {
  const root = os.homedir();
  if (process.platform === 'darwin') return { ok: true, ...(await walkMac(root, 150)) };
  const r = await ps('space.ps1', ['-Root', root, '-Seconds', '60'], { timeout: 240000 });
  const line = r.out.split(/\r?\n/).find((l) => l.startsWith('##S '));
  if (!line) return { ok: false, msg: 'Couldn\'t measure the folders. Try again.' };
  const res = JSON.parse(line.slice(4));
  const arr = (n) => { if (n.kids && !Array.isArray(n.kids)) n.kids = [n.kids]; (n.kids || []).forEach(arr); return n; };   // PowerShell turns 1-item lists into objects
  arr(res.root); for (const k of ['files', 'system']) if (res[k] && !Array.isArray(res[k])) res[k] = [res[k]];
  return { ok: true, ...res };
}

// Only files and folders inside the home folder can be moved to the Trash from here, never the home folder itself
// or system and app-data roots, so a slip can't remove something Windows or macOS needs.
function canTrash(p) {
  const home = os.homedir(); const rel = path.relative(home, p);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) return false;
  const first = rel.split(path.sep)[0].toLowerCase();
  if (rel.split(path.sep).length === 1 && ['appdata', 'library', 'desktop', 'documents', 'downloads', 'pictures', 'music', 'videos', 'movies', 'onedrive', 'applications', '.trash'].includes(first)) return false;
  // Inside AppData or Library, only single files (like a huge cache file), never whole folders: apps keep their settings there.
  if (first === 'appdata' || first === 'library') { try { if (!fs.lstatSync(p).isFile()) return false; } catch { return false; } }
  return true;
}

module.exports = { measure, canTrash, walkMac };
