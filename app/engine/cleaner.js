'use strict';
// Clean up: a fixed list of places that only ever hold throw-away files (temp files, caches, logs, reports).
// The user picks what to clean. Nothing outside these folders is touched, files in use are skipped,
// and temp folders keep anything from the last day in case an installer still needs it.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');

const MAC = process.platform === 'darwin';
const HOME = os.homedir();
const DAY = 24 * 3600e3;

// A place can be one folder, or a folder pattern with * for browser profiles (one level, matched by name).
function expand(p) {
  if (!p.includes('*')) return [p];
  const parts = p.split(/[\\/]/); let bases = [parts[0] === '' ? '/' : parts[0] + (MAC ? '' : '\\')];
  for (const part of parts.slice(1)) {
    const next = [];
    for (const b of bases) {
      if (!part.includes('*')) { next.push(path.join(b, part)); continue; }
      const re = new RegExp('^' + part.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$', 'i');
      try { for (const e of fs.readdirSync(b, { withFileTypes: true })) if (e.isDirectory() && re.test(e.name)) next.push(path.join(b, e.name)); } catch { /* missing */ }
    }
    bases = next;
  }
  return bases;
}

// Watchtower's own downloaded update waits in the temp folder until it installs: never clean it away.
const KEEP_UPDATE = /^(?!WatchtowerUpdate$)/i;

// Old downloads: only installers, disk images and archives lying loose in Downloads (never folders, documents or photos),
// only when they're over a month old, and they go to the Recycle Bin / Trash instead of being deleted.
const DL_DAYS = 30;
const DL_MATCH = MAC ? /\.(dmg|pkg|mpkg|xip|zip|7z|rar|tar|gz|tgz|bz2|xz|iso|exe|msi)$/i : /\.(exe|msi|msix|msixbundle|appx|appxbundle|zip|7z|rar|tar|gz|tgz|iso|img|cab)$/i;
const oldDownloads = () => ({ id: 'olddl', group: 'downloads', name: 'Old installers and archives', desc: `Setup files, ${MAC ? 'disk images' : 'ISO images'} and zip files in your Downloads folder that are more than ${DL_DAYS} days old. You rarely need an installer again once the app is installed. Other files in Downloads are not touched.`, paths: [path.join(HOME, 'Downloads')], match: DL_MATCH, olderThan: DL_DAYS * DAY, filesOnly: true, toTrash: true });

function catalog() {
  if (MAC) {
    const L = path.join(HOME, 'Library'); const C = path.join(L, 'Caches');
    return [
      { id: 'mactemp', group: 'safe', name: 'Temporary files', desc: 'Files apps left in your temporary folder. Anything from the last day is kept, in case it\'s still needed.', paths: [os.tmpdir()], match: /^(?!(WatchtowerUpdate$|com\.apple\.))/i },
      { id: 'ipsw', group: 'safe', name: 'Old iPhone and iPad updates', desc: 'Software update files Finder downloaded when it updated a device. It downloads them again if needed.', paths: ['iPhone', 'iPad', 'iPod'].map((d) => path.join(L, 'iTunes', `${d} Software Updates`)), olderThan: 0 },
      { id: 'reports', group: 'safe', name: 'Crash and diagnostic reports', desc: 'Reports saved when an app crashed. Only useful to developers.', paths: [path.join(L, 'Logs', 'DiagnosticReports')] },
      { id: 'logs', group: 'safe', name: 'Old app logs', desc: 'Log files older than a week. Apps keep writing new ones.', paths: [path.join(L, 'Logs')], olderThan: 7 * DAY },
      { id: 'xcode', group: 'safe', name: 'Xcode build data', desc: 'Leftovers from building apps in Xcode. Xcode rebuilds them when needed.', paths: [path.join(L, 'Developer', 'Xcode', 'DerivedData')] },
      { id: 'chrome', group: 'browser', name: 'Chrome cache', desc: 'Saved copies of web pages and images. Sites load a little slower the first time after.', paths: [path.join(C, 'Google', 'Chrome')], app: ['Google Chrome'], olderThan: 0 },
      { id: 'firefox', group: 'browser', name: 'Firefox cache', desc: 'Saved copies of web pages and images.', paths: [path.join(C, 'Firefox')], app: ['firefox'], olderThan: 0 },
      { id: 'edge', group: 'browser', name: 'Edge cache', desc: 'Saved copies of web pages and images.', paths: [path.join(C, 'Microsoft Edge')], app: ['Microsoft Edge'], olderThan: 0 },
      { id: 'discord', group: 'apps', name: 'Discord cache', desc: 'Images and videos Discord saved from chats. They download again when you scroll back.', paths: ['Cache', 'Code Cache', 'GPUCache'].map((x) => path.join(L, 'Application Support', 'discord', x)), app: ['Discord'], olderThan: 0 },
      { id: 'spotify', group: 'apps', name: 'Spotify cache', desc: 'Songs Spotify streamed and saved. Downloaded playlists are kept.', paths: [path.join(C, 'com.spotify.client')], app: ['Spotify'], olderThan: 0 },
      { id: 'caches', group: 'apps', name: 'All other app caches', desc: 'Every app\'s cache folder. Apps rebuild them, so they run a little slower the first time after. Close your apps first.', paths: [C], olderThan: 0, match: /^(?!(Google|Firefox|Microsoft Edge|com\.spotify\.client)$)/i },
      { id: 'devicesupport', group: 'apps', name: 'Old iPhone debug files', desc: 'Xcode copies these from every iPhone you connected. Only needed for app development.', paths: [path.join(L, 'Developer', 'Xcode', 'iOS DeviceSupport')], olderThan: 0 },
      { id: 'devcaches', group: 'apps', name: 'Developer tool caches', desc: 'Downloaded packages kept by npm, Gradle and the iOS Simulator. They download again when a project needs them.', paths: [path.join(HOME, '.npm', '_cacache'), path.join(HOME, '.gradle', 'caches'), path.join(L, 'Developer', 'CoreSimulator', 'Caches')], olderThan: 0 },
      { id: 'snapshots', group: 'system', name: 'Local Time Machine snapshots', desc: 'Backups macOS keeps on this disk between Time Machine backups. Often the biggest part of "System Data". Your backups on the Time Machine drive are not touched. macOS asks for your password.', special: 'snapshots' },
      oldDownloads(),
      { id: 'trash', group: 'trash', name: 'Trash', desc: 'Everything in the Trash is deleted for good.', special: 'trash' },
    ];
  }
  const LA = process.env.LOCALAPPDATA || path.join(HOME, 'AppData', 'Local'); const RA = process.env.APPDATA || path.join(HOME, 'AppData', 'Roaming');
  const W = process.env.SystemRoot || 'C:\\Windows'; const PD = process.env.ProgramData || 'C:\\ProgramData';
  const chromium = (base) => ['Cache', 'Code Cache', 'GPUCache'].flatMap((x) => [path.join(base, 'User Data', 'Default', x), path.join(base, 'User Data', 'Profile *', x)]).concat([path.join(base, 'User Data', 'ShaderCache'), path.join(base, 'User Data', 'GrShaderCache')]);
  return [
    { id: 'temp', group: 'safe', name: 'Your temporary files', desc: 'Files apps and installers left behind. Anything from the last day is kept, in case it\'s still needed.', paths: [process.env.TEMP || path.join(LA, 'Temp')], match: KEEP_UPDATE },
    { id: 'wintemp', group: 'safe', name: 'Windows temporary files', desc: 'Windows\' own leftover files. Anything from the last day is kept.', paths: [path.join(W, 'Temp')] },
    { id: 'reports', group: 'safe', name: 'Crash dumps and error reports', desc: 'Saved when an app crashed. Only useful to developers.', paths: [path.join(LA, 'CrashDumps'), path.join(PD, 'Microsoft', 'Windows', 'WER', 'ReportArchive'), path.join(PD, 'Microsoft', 'Windows', 'WER', 'ReportQueue')] },
    { id: 'thumbs', group: 'safe', name: 'Thumbnail cache', desc: 'Small previews of pictures and videos. File Explorer makes new ones as you browse.', paths: [path.join(LA, 'Microsoft', 'Windows', 'Explorer')], match: /^(thumbcache|iconcache)_.*\.db$/i, olderThan: 0 },
    { id: 'wudl', group: 'safe', name: 'Old Windows Update downloads', desc: 'Update files Windows already installed. Skipped while an update is waiting for a restart.', paths: [path.join(W, 'SoftwareDistribution', 'Download')], notIfPendingReboot: true },
    { id: 'delivery', group: 'safe', name: 'Delivery Optimization files', desc: 'Copies of updates Windows keeps to share with other PCs. Safe to remove.', special: 'delivery' },
    { id: 'chrome', group: 'browser', name: 'Chrome cache', desc: 'Saved copies of web pages and images. Sites load a little slower the first time after. You stay signed in.', paths: chromium(path.join(LA, 'Google', 'Chrome')), app: ['chrome.exe'], olderThan: 0 },
    { id: 'edge', group: 'browser', name: 'Edge cache', desc: 'Saved copies of web pages and images. You stay signed in.', paths: chromium(path.join(LA, 'Microsoft', 'Edge')), app: ['msedge.exe'], olderThan: 0 },
    { id: 'brave', group: 'browser', name: 'Brave cache', desc: 'Saved copies of web pages and images. You stay signed in.', paths: chromium(path.join(LA, 'BraveSoftware', 'Brave-Browser')), app: ['brave.exe'], olderThan: 0 },
    { id: 'opera', group: 'browser', name: 'Opera / Opera GX cache', desc: 'Saved copies of web pages and images. You stay signed in.', paths: [path.join(LA, 'Opera Software', '*', 'Cache'), path.join(RA, 'Opera Software', '*', 'Code Cache'), path.join(RA, 'Opera Software', '*', 'GPUCache')], app: ['opera.exe'], olderThan: 0 },
    { id: 'firefox', group: 'browser', name: 'Firefox cache', desc: 'Saved copies of web pages and images. You stay signed in.', paths: [path.join(LA, 'Mozilla', 'Firefox', 'Profiles', '*', 'cache2')], app: ['firefox.exe'], olderThan: 0 },
    { id: 'discord', group: 'apps', name: 'Discord cache', desc: 'Images and videos Discord saved from chats. They download again when you scroll back.', paths: ['Cache', 'Code Cache', 'GPUCache'].map((x) => path.join(RA, 'discord', x)), app: ['Discord.exe'], olderThan: 0 },
    { id: 'spotify', group: 'apps', name: 'Spotify cache', desc: 'Songs Spotify streamed and saved. Downloaded playlists are kept.', paths: [path.join(LA, 'Spotify', 'Data')], app: ['Spotify.exe'], olderThan: 0 },
    { id: 'steam', group: 'apps', name: 'Steam web cache', desc: 'Store pages and images Steam saved. Your games are not touched.', paths: [path.join(LA, 'Steam', 'htmlcache')], app: ['steam.exe', 'steamwebhelper.exe'], olderThan: 0 },
    { id: 'roblox', group: 'apps', name: 'Roblox logs', desc: 'Log files Roblox writes every time you play.', paths: [path.join(LA, 'Roblox', 'logs')], olderThan: 0, app: ['RobloxPlayerBeta.exe'] },
    { id: 'shaders', group: 'apps', name: 'Graphics shader caches', desc: 'Saved game graphics. Clearing frees space but does NOT make games faster: the first load of each game after is slower while they rebuild. Only clear if you need the space.', paths: [path.join(LA, 'D3DSCache'), path.join(LA, 'NVIDIA', 'DXCache'), path.join(LA, 'NVIDIA', 'GLCache'), path.join(LA, 'AMD', 'DxCache'), path.join(LA, 'AMD', 'DxcCache'), path.join(LA, 'AMD', 'GLCache')], olderThan: 0 },
    oldDownloads(),
    { id: 'trash', group: 'trash', name: 'Recycle Bin', desc: 'Everything in the Recycle Bin is deleted for good.', special: 'trash' },
  ];
}

const DEFAULT_ON = new Set(['temp', 'wintemp', 'reports', 'thumbs', 'wudl', 'delivery', 'logs', 'xcode', 'mactemp', 'ipsw']);

// info (optional) learns whether the folder exists and whether macOS privacy protection blocked reading it.
async function sizeOf(dir, filter, olderThan, info, filesOnly) {
  let t = 0; const st = [dir]; const cut = Date.now() - olderThan;
  while (st.length) {
    const d = st.pop(); let ents;
    try { ents = await fs.promises.readdir(d, { withFileTypes: true }); if (info && d === dir) info.exists = true; } catch (e) {
      if (info && d === dir && (e.code === 'EPERM' || e.code === 'EACCES')) { info.exists = true; info.denied = true; }
      continue;
    }
    for (const e of ents) {
      if (e.isSymbolicLink()) continue;
      const f = path.join(d, e.name);
      if (filter && d === dir && !filter.test(e.name)) continue;
      if (e.isDirectory()) { if (!filesOnly) st.push(f); }
      else { try { const s = await fs.promises.lstat(f); if (!olderThan || s.mtimeMs < cut) t += s.size; } catch { /* gone */ } }
    }
  }
  return t;
}

function running() {
  return new Promise((resolve) => {
    if (MAC) execFile('/bin/ps', ['-axco', 'comm'], (e, out) => resolve(new Set((out || '').split('\n').map((s) => s.trim().toLowerCase()))));
    else execFile(path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'tasklist.exe'), ['/fo', 'csv', '/nh'], { windowsHide: true, maxBuffer: 8e6 }, (e, out) =>
      resolve(new Set((out || '').split(/\r?\n/).map((l) => (l.split('","')[0] || '').replace(/^"/, '').toLowerCase()).filter(Boolean))));
  });
}
function pendingReboot() {
  if (MAC) return false;
  return new Promise((resolve) => execFile(path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'reg.exe'),
    ['query', 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired'], { windowsHide: true }, (e) => resolve(!e)));
}

// Free space on the Mac's disk, to tell how much emptying the Trash or removing snapshots really freed.
function macFree() {
  return new Promise((res) => execFile('/bin/df', ['-k', HOME], (e, out) => { const l = !e && String(out).trim().split('\n').pop().split(/\s+/); res(l ? +l[3] * 1024 : 0); }));
}
function snapshotCount() {
  return new Promise((res) => execFile('/usr/bin/tmutil', ['listlocalsnapshots', '/'], { timeout: 20e3 }, (e, out) => res((String(out || '').match(/com\.apple\.TimeMachine\./g) || []).length)));
}

async function special(kind, act, ps, info) {
  if (kind === 'snapshots') {
    if (!act) { const n = await snapshotCount(); if (info) { info.exists = n > 0; info.count = n; } return 0; }
    // Local Time Machine snapshots belong to the system, so macOS asks for the password. Backups on the Time Machine disk are not touched.
    return new Promise((res) => execFile('/usr/bin/osascript', ['-e', 'do shell script "/usr/bin/tmutil deletelocalsnapshots /" with prompt "Watchtower wants to remove local Time Machine snapshots." with administrator privileges'], { timeout: 300e3 }, (e) => res(!e)));
  }
  if (kind === 'trash') {
    if (MAC) {
      const t = path.join(HOME, '.Trash');
      if (!act) { const i = info || {}; const b = await sizeOf(t, null, 0, i); i.exists = true; return b; }
      return new Promise((res) => execFile('/usr/bin/osascript', ['-e', 'tell application "Finder" to empty trash'], { timeout: 120e3 }, (e) => res(!e)));
    }
    const script = act ? 'Clear-RecycleBin -Force -ErrorAction SilentlyContinue; "ok"'
      : '$s=0; foreach ($i in (New-Object -ComObject Shell.Application).NameSpace(10).Items()) { $s += [long]$i.ExtendedProperty("Size") }; $s';
    const r = await psCmd(ps, script); return act ? /ok/.test(r) : (+r.trim() || 0);
  }
  if (kind === 'delivery') {
    if (!act) return sizeOf(path.join(process.env.SystemRoot || 'C:\\Windows', 'ServiceProfiles', 'NetworkService', 'AppData', 'Local', 'Microsoft', 'Windows', 'DeliveryOptimization', 'Cache'), null, 0);
    const r = await psCmd(ps, 'Delete-DeliveryOptimizationCache -Force -ErrorAction SilentlyContinue; "ok"'); return /ok/.test(r);
  }
  return 0;
}
function psCmd(ps, script) {
  return new Promise((resolve) => execFile(ps, ['-NoProfile', '-NonInteractive', '-Command', script], { windowsHide: true, timeout: 120e3, maxBuffer: 4e6 }, (e, out) => resolve(String(out || ''))));
}

// List every item with how much it would free right now, and whether it can be cleaned at the moment.
async function list(ps) {
  const [procs, reboot] = await Promise.all([running(), pendingReboot()]);
  const items = await Promise.all(catalog().map(async (c) => {
    const older = c.olderThan != null ? c.olderThan : DAY;
    let bytes = 0; const info = { exists: false, denied: false };
    if (c.special) { if (c.special !== 'snapshots') info.exists = true; bytes = await special(c.special, false, ps, info); }
    else for (const p of c.paths) for (const d of expand(p)) bytes += await sizeOf(d, c.match, older, info, c.filesOnly);
    const openApp = (c.app || []).find((a) => procs.has(a.toLowerCase()));
    const blocked = openApp ? `Close ${c.name.replace(/ (cache|logs)$/i, '')} first` : c.notIfPendingReboot && reboot ? 'Restart your PC first: an update is waiting' : '';
    // denied: macOS privacy protection hid the folder, so its size is unknown until Watchtower has Full Disk Access.
    return { id: c.id, group: c.group, name: c.name, desc: c.desc, bytes, toTrash: !!c.toTrash, blocked, denied: info.denied, count: info.count, exists: info.exists,
      on: DEFAULT_ON.has(c.id) && !blocked && bytes > 0 };
  }));
  // Apps that aren't installed are left out; everything else is listed, even when empty, so nothing looks missing.
  return { ok: true, items: items.filter((i) => i.exists || i.bytes > 0 || i.group === 'safe') };
}

async function cleanDir(dir, filter, olderThan, filesOnly, trash) {
  let freed = 0; let skipped = 0; let moved = 0; let movedN = 0; const cut = Date.now() - olderThan;
  async function rm(f, isDir) {   // delete what's old enough; folders only once they're empty
    if (isDir) {
      let ents; try { ents = await fs.promises.readdir(f, { withFileTypes: true }); } catch { skipped++; return; }
      for (const e of ents) { if (e.isSymbolicLink()) { try { await fs.promises.unlink(path.join(f, e.name)); } catch { skipped++; } continue; } await rm(path.join(f, e.name), e.isDirectory()); }
      try { await fs.promises.rmdir(f); } catch { /* not empty: something was kept */ }
      return;
    }
    // Only ordinary files: sockets and pipes belong to programs that are running right now.
    try { const s = await fs.promises.lstat(f); if (!s.isFile()) return; if (olderThan && s.mtimeMs >= cut) { skipped++; return; } await fs.promises.unlink(f); freed += s.size; } catch { skipped++; }
  }
  let ents; try { ents = await fs.promises.readdir(dir, { withFileTypes: true }); } catch (e) { return { freed, skipped, moved, movedN, denied: e.code === 'EPERM' || e.code === 'EACCES' }; }
  for (const e of ents) {
    if (filter && !filter.test(e.name)) continue;
    if (e.isSymbolicLink()) continue;
    if (filesOnly) {
      if (!e.isFile()) continue;
      const p = path.join(dir, e.name);
      try { const st = await fs.promises.lstat(p); if (olderThan && st.mtimeMs >= cut) continue; await trash(p); moved += st.size; movedN++; } catch { skipped++; }
      continue;
    }
    await rm(path.join(dir, e.name), e.isDirectory());
  }
  return { freed, skipped, moved, movedN };
}

async function clean(ids, ps, opts = {}) {
  const want = new Set(ids || []);
  const [procs, reboot] = await Promise.all([running(), pendingReboot()]);
  const results = [];
  for (const c of catalog().filter((x) => want.has(x.id))) {
    const openApp = (c.app || []).find((a) => procs.has(a.toLowerCase()));
    if (openApp) { results.push({ id: c.id, name: c.name, freed: 0, note: `Skipped: close ${c.name.replace(/ (cache|logs)$/i, '')} first.` }); continue; }
    if (c.notIfPendingReboot && reboot) { results.push({ id: c.id, name: c.name, freed: 0, note: 'Skipped: restart first, an update is waiting.' }); continue; }
    if (c.special) {
      // On a Mac the Trash may be hidden from Watchtower and snapshots have no size, so measure the disk's free space instead.
      const useDf = MAC; const free0 = useDf ? await macFree() : 0;
      const before = useDf ? 0 : await special(c.special, false, ps); const ok = await special(c.special, true, ps);
      const freed = useDf ? Math.max(0, (await macFree()) - free0) : Math.max(0, before - (ok ? await special(c.special, false, ps) : before));
      results.push({ id: c.id, name: c.name, freed, note: ok ? (useDf && c.special === 'snapshots' ? 'macOS can take a few minutes to show the freed space.' : '') : (c.special === 'snapshots' ? 'Cancelled, or macOS didn\'t allow it.' : 'Couldn\'t clean this one.') }); continue;
    }
    if (c.toTrash) {
      const TR = MAC ? 'Trash' : 'Recycle Bin';
      if (typeof opts.trash !== 'function') { results.push({ id: c.id, name: c.name, freed: 0, note: 'Skipped: the ' + TR + ' isn\'t available.' }); continue; }
      let moved = 0; let movedN = 0; let skipped = 0; let denied = false;
      for (const p of c.paths) for (const d of expand(p)) { const r = await cleanDir(d, c.match, c.olderThan, true, opts.trash); moved += r.moved; movedN += r.movedN; skipped += r.skipped; denied = denied || r.denied; }
      results.push({ id: c.id, name: c.name, freed: 0, moved, note: denied ? 'macOS blocked access. Give Watchtower Full Disk Access to clean this.'
        : movedN ? `Moved ${movedN} file${movedN === 1 ? '' : 's'} to the ${TR}. Empty it to free the space, or put a file back from there.` + (skipped ? ` ${skipped} couldn't be moved.` : '') : 'Nothing to move.' });
      continue;
    }
    let freed = 0; let skipped = 0; let denied = false;
    for (const p of c.paths) for (const d of expand(p)) { const r = await cleanDir(d, c.match, c.olderThan != null ? c.olderThan : DAY); freed += r.freed; skipped += r.skipped; denied = denied || r.denied; }
    const old = c.olderThan == null ? 'a day' : c.olderThan >= 7 * DAY ? 'a week' : '';
    results.push({ id: c.id, name: c.name, freed, note: denied ? 'macOS blocked access. Give Watchtower Full Disk Access to clean this.'
      : skipped ? `${skipped} file${skipped === 1 ? ' was' : 's were'} kept: ${old ? `newer than ${old}, or ` : ''}still in use.` : freed ? '' : 'Nothing to remove.' });
  }
  const total = results.reduce((t, r) => t + r.freed, 0);
  return { ok: true, results, freed: total, moved: results.reduce((t, r) => t + (r.moved || 0), 0) };
}

module.exports = { list, clean, catalog, expand, cleanDir };
