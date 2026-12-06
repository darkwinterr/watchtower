'use strict';
// Duplicate files: identical copies of the same file in your own folders (photos, videos, downloads, documents).
// Only reads: files are grouped by size, then by a hash of their start and end, then by a hash of the whole file,
// so only real byte-for-byte copies are listed. App data (AppData, Library), hidden folders, code folders and
// photo/music libraries are skipped, and so are files that live only in the cloud (reading them would download them).
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFile } = require('child_process');

const MAC = process.platform === 'darwin';
const MIN = 1024 * 1024;           // 1 MB: smaller copies don't free enough to be worth the clicks
const SKIP_DIR = /^(\..*|appdata|library|node_modules|__pycache__|\$recycle\.bin|application data|local settings|applications|venv|site-packages|bower_components|vendor|target|build|dist|obj|bin)$/i;
// Only your own kinds of files: photos, videos, music, documents, installers and archives. Program and game files
// (.jar, .dll, .pak...) are often identical on purpose, and removing one would break the app.
const KINDS = /\.(jpe?g|png|gif|heic|heif|webp|tiff?|bmp|cr2|cr3|nef|arw|dng|raf|orf|rw2|psd|mp4|mov|m4v|avi|mkv|wmv|webm|3gp|mts|m2ts|mp3|m4a|wav|flac|aac|ogg|aiff?|wma|pdf|docx?|xlsx?|pptx?|key|pages|numbers|rtf|epub|odt|ods|odp|zip|rar|7z|tar|gz|tgz|iso|dmg|pkg|exe|msi)$/i;
// Your own folders only, not the whole home folder: apps and games keep their files elsewhere in it.
function roots(home) {
  const names = ['Desktop', 'Documents', 'Downloads', 'Pictures', 'Videos', 'Movies', 'Music'];
  let extra = []; try { extra = fs.readdirSync(home, { withFileTypes: true }).filter((e) => e.isDirectory() && /^OneDrive( - .+)?$/i.test(e.name)).map((e) => e.name); } catch { /* none */ }
  return [...names, ...extra].map((n) => path.join(home, n)).filter((p) => { try { return fs.lstatSync(p).isDirectory(); } catch { return false; } });
}
// Folders inside them that belong to apps and games, not to you.
const SKIP_APPDIR = /^(my games|saved games|roblox|visual studio \d+|windowspowershell|powershell|sound recordings|custom office templates|adobe|zoom|discord|steam|epic games|rockstar games|electronic arts|ubisoft|battle\.net|minecraft|curseforge|overwolf|iisexpress|my web sites|github|source|repos|projects?)$/i;
const SKIP_BUNDLE = /\.(app|photoslibrary|musiclibrary|tvlibrary|photolibrary|aplibrary|imovielibrary|fcpbundle|logicx|band|bundle|framework|plugin|kext|xcodeproj|xcworkspace|lrdata|lrcat-data)$/i;

async function walk(root, deadline, out, stats) {
  const st = [root];
  while (st.length) {
    if (Date.now() > deadline || out.length > 400000) { stats.partial = true; return; }
    const d = st.pop(); let ents;
    try { ents = await fs.promises.readdir(d, { withFileTypes: true }); } catch { continue; }
    for (const e of ents) {
      if (e.isSymbolicLink()) continue;
      const p = path.join(d, e.name);
      if (e.isDirectory()) { if (!SKIP_DIR.test(e.name) && !SKIP_APPDIR.test(e.name) && !SKIP_BUNDLE.test(e.name)) st.push(p); continue; }
      if (!e.isFile() || !KINDS.test(e.name)) continue;
      out.push(p);
    }
  }
}

// Windows: OneDrive and other cloud placeholders look like normal files but reading one downloads it. Ask Windows
// for their attributes (Offline, RecallOnOpen, RecallOnDataAccess) and leave them out.
function localOnly(files) {
  if (MAC || !files.length) return Promise.resolve(files);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wt-dupes-'));
  const inF = path.join(dir, 'in.txt'); const outF = path.join(dir, 'out.txt');
  fs.writeFileSync(inF, '\ufeff' + files.join('\r\n'), 'utf8');
  const script = `$keep = foreach ($p in [IO.File]::ReadAllLines('${inF.replace(/'/g, "''")}')) { try { if (([int][IO.File]::GetAttributes($p) -band 0x441000) -eq 0) { $p } } catch { } }; [IO.File]::WriteAllLines('${outF.replace(/'/g, "''")}', [string[]]@($keep))`;
  const ps = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  return new Promise((res) => execFile(ps, ['-NoProfile', '-NonInteractive', '-Command', script], { windowsHide: true, timeout: 120e3 }, () => {
    let keep = null; try { keep = fs.readFileSync(outF, 'utf8').replace(/^\ufeff/, '').split(/\r?\n/).filter(Boolean); } catch { /* failed */ }
    fs.rmSync(dir, { recursive: true, force: true });
    // If Windows couldn't be asked, skip everything rather than risk downloading someone's whole OneDrive.
    res(keep || []);
  }));
}

async function hashPart(p, size) {
  const n = Math.min(size, 64 * 1024); const fh = await fs.promises.open(p, 'r');
  try {
    const a = Buffer.alloc(n); await fh.read(a, 0, n, 0);
    const h = crypto.createHash('sha1').update(a);
    if (size > n) { const b = Buffer.alloc(n); await fh.read(b, 0, n, size - n); h.update(b); }
    return h.digest('hex');
  } finally { await fh.close(); }
}
function hashFull(p) {
  return new Promise((res) => { const h = crypto.createHash('sha1'); const s = fs.createReadStream(p, { highWaterMark: 1 << 20 }); s.on('data', (d) => h.update(d)); s.on('error', () => res(null)); s.on('end', () => res(h.digest('hex'))); });
}
const groupBy = async (list, key) => { const m = new Map(); for (const x of list) { let k; try { k = await key(x); } catch { k = null; } if (k == null) continue; if (!m.has(k)) m.set(k, []); m.get(k).push(x); } return [...m.values()].filter((g) => g.length > 1); };

async function find(opts = {}) {
  const t0 = Date.now(); const deadline = t0 + (opts.seconds || 150) * 1000;
  const home = os.homedir(); const stats = { partial: false };
  const paths = []; const seen = new Set();
  // OneDrive can hold Documents or Desktop itself, so a folder reached twice is only walked once.
  for (const r of roots(home)) { let real = r; try { real = fs.realpathSync(r); } catch { /* keep */ } if (seen.has(real.toLowerCase())) continue; seen.add(real.toLowerCase()); await walk(r, t0 + 60e3, paths, stats); }
  const uniq = [...new Set(paths)]; paths.length = 0; paths.push(...uniq);

  // Sizes, and on a Mac, leave out iCloud files that are only in the cloud (no blocks on disk).
  const files = [];
  for (let i = 0; i < paths.length; i += 256) {
    await Promise.all(paths.slice(i, i + 256).map(async (p) => {
      try { const s = await fs.promises.lstat(p); if (s.size < MIN) return; if (MAC && s.blocks != null && s.blocks * 512 < s.size / 2) return; files.push({ path: p, size: s.size, mtime: s.mtimeMs }); } catch { /* gone */ }
    }));
  }
  let sameSize = await groupBy(files, (f) => f.size);
  const local = new Set(await localOnly(sameSize.flat().map((f) => f.path)));
  sameSize = sameSize.map((g) => g.filter((f) => local.has(f.path))).filter((g) => g.length > 1);

  const groups = [];
  for (const g of sameSize.sort((a, b) => b[0].size - a[0].size)) {
    if (Date.now() > deadline) { stats.partial = true; break; }
    for (const q of await groupBy(g, (f) => hashPart(f.path, f.size))) {
      const full = q[0].size <= 128 * 1024 ? [q] : await groupBy(q, (f) => hashFull(f.path));
      for (const same of full) {
        // Suggest keeping the oldest copy that isn't in Downloads: usually the one you filed away.
        same.sort((a, b) => (/[\\/]downloads[\\/]/i.test(a.path) ? 1 : 0) - (/[\\/]downloads[\\/]/i.test(b.path) ? 1 : 0) || a.mtime - b.mtime);
        groups.push({ size: same[0].size, wasted: same[0].size * (same.length - 1), files: same.map((f) => ({ path: f.path, mtime: new Date(f.mtime).toISOString() })) });
      }
    }
  }
  groups.sort((a, b) => b.wasted - a.wasted);
  return { ok: true, home, groups: groups.slice(0, 300), wasted: groups.reduce((t, g) => t + g.wasted, 0), count: groups.length, scanned: files.length, partial: stats.partial, seconds: Math.round((Date.now() - t0) / 1000) };
}

module.exports = { find, roots, KINDS, SKIP_DIR, SKIP_APPDIR, SKIP_BUNDLE };
