'use strict';
// What's using space in the user's home folder: folder sizes three levels deep, the biggest files, and the Trash / Recycle Bin.
// Windows uses space.ps1 (it can tell online-only OneDrive files apart); macOS walks the folders here, counting blocks
// actually allocated on disk, so iCloud files that were moved to the cloud count as nothing.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');

const KEEP = 3; const TOPN = 12; const BIG = 200 * 1024 * 1024;

async function walkMac(root, seconds) {
  const until = Date.now() + seconds * 1000; let partial = false; const big = [];
  const rootDev = (await fs.promises.lstat(root)).dev;
  async function walk(dir, depth, node) {
    let total = 0; let entries;
    try { entries = await fs.promises.readdir(dir, { withFileTypes: true }); } catch { return 0; }
    for (const e of entries) {
      if (Date.now() > until) { partial = true; break; }
      if (e.isSymbolicLink()) continue;
      const p = path.join(dir, e.name);
      if (e.isDirectory()) {
        let st; try { st = await fs.promises.lstat(p); } catch { continue; }
        if (st.dev !== rootDev) continue;   // other disks and network mounts
        if (depth < KEEP && node) { const n = { name: e.name, path: p, bytes: 0, cloud: 0, kids: depth + 1 < KEEP ? [] : undefined }; n.bytes = await walk(p, depth + 1, n); node.kids.push(n); total += n.bytes; }
        else total += await walk(p, depth + 1, null);
      } else if (e.isFile()) {
        let st; try { st = await fs.promises.lstat(p); } catch { continue; }
        const b = (st.blocks || 0) * 512; total += b;
        if (b >= BIG) { big.push({ path: p, bytes: b }); if (big.length > 40) { big.sort((x, y) => y.bytes - x.bytes); big.length = 25; } }
      }
    }
    return total;
  }
  const top = { name: path.basename(root), path: root, bytes: 0, cloud: 0, kids: [] };
  top.bytes = await walk(root, 0, top);
  const trim = (n) => { if (n.kids) { n.kids.sort((a, b) => b.bytes - a.bytes); n.kids = n.kids.slice(0, TOPN); n.kids.forEach(trim); } return n; };
  big.sort((x, y) => y.bytes - x.bytes);
  const trash = top.kids.find((k) => k.name === '.Trash');
  const drive = await new Promise((res) => execFile('/bin/df', ['-k', root], (err, out) => {
    const l = !err && out.trim().split('\n').pop().split(/\s+/); res(l ? { name: 'Macintosh HD', size: +l[1] * 1024, free: +l[3] * 1024 } : null);
  }));
  return { root: trim(top), files: big.slice(0, 25), recycle: trash ? trash.bytes : 0, partial, drive };
}

async function measure(ps) {
  const root = os.homedir();
  if (process.platform === 'darwin') return { ok: true, ...(await walkMac(root, 60)) };
  const r = await ps('space.ps1', ['-Root', root, '-Seconds', '60'], { timeout: 150000 });
  const line = r.out.split(/\r?\n/).find((l) => l.startsWith('##S '));
  if (!line) return { ok: false, msg: 'Couldn\'t measure the folders. Try again.' };
  const res = JSON.parse(line.slice(4));
  const arr = (n) => { if (n.kids && !Array.isArray(n.kids)) n.kids = [n.kids]; (n.kids || []).forEach(arr); return n; };   // PowerShell turns 1-item lists into objects
  arr(res.root); if (res.files && !Array.isArray(res.files)) res.files = [res.files];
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

module.exports = { measure, canTrash };
