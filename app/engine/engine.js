'use strict';
// Watchtower engine: runs the collector, analyses it, and performs every fix.
// PowerShell is always started by its FULL path. Nothing here depends on PATH, so stale
// entries (like folders that no longer exist, which caused "code 101") can't break a scan.
const { spawn, execFile } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const os = require('os');
const { analyze } = require('./analyze');
const MAC = process.platform === 'darwin';
const macEngine = MAC ? require('./mac/collect') : null;
const { scanExtensions } = require('./extensions');

const WINDIR = process.env.SystemRoot || process.env.windir || 'C:\\Windows';
const SYS32 = path.join(WINDIR, 'System32');
const PS = path.join(SYS32, 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const DATA = process.env.WT_DATA ? path.resolve(process.env.WT_DATA) : MAC ? path.join(os.homedir(), 'Library', 'Application Support', 'Watchtower', 'Data') : path.join(process.env.ProgramData || 'C:\\ProgramData', 'Watchtower');
const QDIR = path.join(DATA, 'Quarantine');
const DDIR = path.join(DATA, 'Disabled');
const HERE = __dirname;
const XOR = 0xa5; // quarantined bytes are scrambled so the file can't be run or re-detected by accident

const CRITICAL = new Set(['system', 'smss.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe', 'services.exe', 'lsass.exe', 'lsaiso.exe',
  'svchost.exe', 'dwm.exe', 'fontdrvhost.exe', 'memory compression', 'registry', 'secure system', 'msmpeng.exe', 'mssense.exe',
  'kernel_task', 'launchd', 'windowserver', 'loginwindow', 'logd', 'opendirectoryd', 'securityd', 'trustd', 'syspolicyd', 'xprotectservice']);

// ------------------------------------------------------------------------------------------------ helpers
const lc = (s) => (s || '').toLowerCase();
const exists = (p) => { try { fs.accessSync(p); return true; } catch { return false; } };
function readJson(p, def) { try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch { return def; } }
function writeJson(p, v) { fs.mkdirSync(path.dirname(p), { recursive: true }); const t = p + '.tmp'; fs.writeFileSync(t, JSON.stringify(v)); fs.renameSync(t, p); }
const newId = () => Date.now().toString(36) + crypto.randomBytes(3).toString('hex');

// A PATH made only of folders that exist, with System32 first.
function cleanEnv() {
  const env = { ...process.env };
  const key = Object.keys(env).find((k) => k.toUpperCase() === 'PATH') || 'Path';
  const parts = (env[key] || '').split(';').filter((p) => p && exists(p));
  const first = [SYS32, WINDIR, path.join(SYS32, 'Wbem'), path.join(SYS32, 'WindowsPowerShell', 'v1.0')];
  env[key] = [...first, ...parts.filter((p) => !first.some((f) => lc(f) === lc(p.replace(/\\$/, ''))))].join(';');
  return env;
}
const ENV = cleanEnv();

function ps(file, args = [], { onLine, timeout = 0 } = {}) {
  return new Promise((resolve) => {
    const child = spawn(PS, ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(HERE, file), ...args],
      { cwd: HERE, env: ENV, windowsHide: true });
    let out = ''; let err = ''; let buf = ''; let timer = null;
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (d) => {
      out += d;
      if (!onLine) return;
      buf += d; let i;
      while ((i = buf.indexOf('\n')) >= 0) { const line = buf.slice(0, i).replace(/\r$/, ''); buf = buf.slice(i + 1); if (line) onLine(line); }
    });
    child.stderr.on('data', (d) => { err += d; });
    if (timeout) timer = setTimeout(() => { try { child.kill(); } catch { /* gone */ } }, timeout);
    child.on('error', (e) => { clearTimeout(timer); resolve({ code: -1, out, err: e.message, child }); });
    child.on('close', (code) => { clearTimeout(timer); if (onLine && buf.trim()) onLine(buf.trim()); resolve({ code, out, err, child }); });
    ps.last = child;
  });
}

async function act(name, arg) {
  const b64 = Buffer.from(JSON.stringify(arg || {}), 'utf8').toString('base64');
  const r = await ps('actions.ps1', ['-Action', name, '-Arg', b64], { timeout: name === 'mp-scan' ? 0 : 180000 });
  const line = r.out.split(/\r?\n/).find((l) => l.startsWith('##R '));
  if (!line) return { ok: false, msg: (r.err || `PowerShell exited with code ${r.code}`).trim().slice(0, 400) };
  return JSON.parse(line.slice(4));
}

function run(exe, args, timeout = 30000) {
  return new Promise((resolve) => execFile(exe, args, { windowsHide: true, env: ENV, timeout }, (err, stdout, stderr) =>
    resolve({ code: err ? (typeof err.code === 'number' ? err.code : -1) : 0, out: String(stdout || ''), err: String(stderr || '') })));
}

// ------------------------------------------------------------------------------------------------ scan
const STEP_COUNT = (() => { try { return (fs.readFileSync(path.join(HERE, 'collect.ps1'), 'utf8').match(/^\s*P ['"]/gm) || []).length || 30; } catch { return 30; } })();
let scanChild = null;
let last = readJson(path.join(DATA, 'last-scan.json'), null);
const extra = require('./extra');
const HFILE = path.join(DATA, 'history.json');
const SEVS = { threat: 0, high: 1, medium: 2, low: 3, info: 4 };
// Extra checks + the change timeline, run after either platform's scanner. Updates scores.
async function enrich(res, trusted, onProgress) {
  const prev = readJson(path.join(DATA, 'last-scan.json'), null);
  let more = []; try { more = await extra.collect(onProgress); } catch { /* best effort */ }
  let d = { changes: [], findings: [] }; try { d = extra.diff(prev, res); } catch { /* old format */ }
  const have = new Set(res.findings.map((f) => f.id));
  for (const f of [...more, ...d.findings]) if (!have.has(f.id)) { have.add(f.id); res.findings.push(f); }
  rescore(res, trusted);
  res.findings.sort((a, b) => SEVS[a.sev] - SEVS[b.sev] || a.title.localeCompare(b.title));
  res.changes = d.changes;
  try { res.watch = extra.watchSummary(res); } catch { /* optional */ }
  if (prev && d.changes.length) {
    const h = readJson(HFILE, []); h.unshift({ time: new Date().toISOString(), since: prev.meta && prev.meta.time, changes: d.changes.slice(0, 300) });
    try { writeJson(HFILE, h.slice(0, 60)); } catch { /* read-only */ }
  }
  return res;
}
const getHistory = () => readJson(HFILE, []);
let lastRaw = null;

async function scan({ deep = true, trusted = [] } = {}, onProgress = () => {}) {
  if (MAC) {
    if (scanChild) throw new Error('A scan is already running.');
    scanChild = { mac: true }; const t0 = Date.now();
    try {
      const res = await macEngine.collect({ trusted }, onProgress);
      if (scanChild.cancelled) throw new Error('Scan cancelled.');
      onProgress({ msg: 'Checking for account stealers and pasted-command attacks', pct: 96 });
      await enrich(res, trusted, (p) => onProgress({ ...p, pct: 97 }));
      res.meta = { time: new Date().toISOString(), deep: true, seconds: Math.round((Date.now() - t0) / 1000) };
      last = res; try { writeJson(path.join(DATA, 'last-scan.json'), res); } catch { /* read-only */ }
      onProgress({ msg: 'Done', pct: 100 });
      return res;
    } finally { scanChild = null; }
  }
  if (scanChild) throw new Error('A scan is already running.');
  const t0 = Date.now(); let step = 0; let json = null;
  onProgress({ msg: 'Starting the scanner', pct: 1 });
  const p = ps('collect.ps1', deep ? ['-Deep'] : [], {
    onLine: (l) => {
      if (l.startsWith('##P ')) { step++; onProgress({ msg: l.slice(4), pct: Math.min(94, Math.round((step / STEP_COUNT) * 92) + 2) }); }
      else if (l.startsWith('##J ')) json = l.slice(4);
    },
  });
  scanChild = ps.last;
  const r = await p;
  const cancelled = scanChild && scanChild.cancelled;
  scanChild = null;
  if (cancelled) throw new Error('Scan cancelled.');
  if (!json) throw new Error(`The collector stopped without a result (code ${r.code}). ${r.err.trim().slice(-500)}`);
  onProgress({ msg: 'Checking browser extensions', pct: 95 });
  const raw = JSON.parse(json);
  let extensions = [];
  try { extensions = scanExtensions(); } catch { /* unreadable profiles */ }
  raw.__extensions = extensions;
  onProgress({ msg: 'Analysing what was found', pct: 97 });
  const res = analyze(raw, { extensions: raw.__extensions || [], trusted });
  onProgress({ msg: 'Checking for account stealers and pasted-command attacks', pct: 98 });
  await enrich(res, trusted, (p) => onProgress({ ...p, pct: 98 }));
  finish(raw, res, { deep, seconds: Math.round((Date.now() - t0) / 1000) });
  onProgress({ msg: 'Done', pct: 100 });
  return res;
}
function finish(raw, res, meta) {
  res.meta = { time: new Date().toISOString(), ...meta };
  lastRaw = raw; last = res;
  try { writeJson(path.join(DATA, 'last-raw.json'), raw); writeJson(path.join(DATA, 'last-scan.json'), res); } catch { /* read-only */ }
  return res;
}
function cancelScan() { if (scanChild && scanChild.mac) { scanChild.cancelled = true; return; } if (scanChild) { scanChild.cancelled = true; run(path.join(SYS32, 'taskkill.exe'), ['/PID', String(scanChild.pid), '/T', '/F']); } }
// Re-run the analyser on the saved raw data (used after "trust" so the scores update without rescanning).
function rescore(res, trusted) {
  const t = new Set(trusted);
  res.findings = res.findings.map((f) => ({ ...f, trusted: t.has(f.id) }));
  const vis = res.findings.filter((f) => !f.trusted); const sec = vis.filter((f) => f.cat !== 'speed'); const spd = vis.filter((f) => f.cat === 'speed');
  const n = (l, s) => l.filter((f) => f.sev === s).length;
  res.score = Math.max(0, 100 - 40 * n(sec, 'threat') - Math.min(54, 18 * n(sec, 'high')) - Math.min(30, 6 * n(sec, 'medium')) - Math.min(8, n(sec, 'low')));
  res.speedScore = Math.max(0, 100 - Math.min(54, 18 * n(spd, 'high')) - Math.min(40, 8 * n(spd, 'medium')) - Math.min(12, 2 * n(spd, 'low')));
  return res;
}
function reanalyze(trusted) {
  // Trust only changes flags and scores, so re-score the saved result (keeps the extra checks and timeline).
  if (!last) return last;
  rescore(last, trusted);
  try { last.watch = extra.watchSummary(last); } catch { /* optional */ }
  try { writeJson(path.join(DATA, 'last-scan.json'), last); } catch { /* read-only */ }
  return last;
}
const getLast = () => last;
const findById = (id) => (last && last.findings.find((f) => f.id === id)) || null;

// ------------------------------------------------------------------------------------------------ live performance
let perfChild = null;
let macPerfStop = null;
function startPerf(onSample) {
  if (MAC) { if (!macPerfStop) macPerfStop = macEngine.startPerf(onSample); return; }
  if (perfChild) return;
  ps('perf_live.ps1', [], { onLine: (l) => { if (l[0] === '{') { try { onSample(JSON.parse(l)); } catch { /* partial */ } } } })
    .then(() => { perfChild = null; });
  perfChild = ps.last;
}
function stopPerf() { if (macPerfStop) { macPerfStop(); macPerfStop = null; } if (perfChild) { try { perfChild.kill(); } catch { /* gone */ } perfChild = null; } }

// ------------------------------------------------------------------------------------------------ Microsoft Defender
function mpCmdRun() {
  const plat = path.join(process.env.ProgramData || 'C:\\ProgramData', 'Microsoft', 'Windows Defender', 'Platform');
  try {
    const v = fs.readdirSync(plat).filter((d) => /^\d+\.\d+/.test(d) && exists(path.join(plat, d, 'MpCmdRun.exe')))
      .sort((a, b) => b.localeCompare(a, undefined, { numeric: true }));
    if (v.length) return path.join(plat, v[0], 'MpCmdRun.exe');
  } catch { /* no platform folder */ }
  const pf = path.join(process.env.ProgramFiles || 'C:\\Program Files', 'Windows Defender', 'MpCmdRun.exe');
  return exists(pf) ? pf : null;
}
// Second opinion from Defender's signature engine. Exit code 2 = threat found, 0 = clean.
const mpQueue = []; let mpActive = 0; const MP_MAX = 4;
function defenderCheck(file) {
  return new Promise((resolve) => { mpQueue.push({ file, resolve }); pumpMp(); });
}
function pumpMp() {
  while (mpActive < MP_MAX && mpQueue.length) {
    const { file, resolve } = mpQueue.shift(); mpActive++;
    checkOne(file).then((r) => { mpActive--; resolve(r); pumpMp(); });
  }
}
async function checkOne(file) {
  if (MAC) return { file, status: 'error', msg: 'Microsoft Defender is only on Windows.' };
  if (!file || !exists(file)) return { file, status: 'missing' };
  const exe = mpCmdRun();
  if (!exe) return { file, status: 'error', msg: 'Microsoft Defender command line was not found.' };
  const r = await run(exe, ['-Scan', '-ScanType', '3', '-File', file, '-DisableRemediation'], 180000);
  if (r.code === 2) {
    const m = r.out.match(/Threat\s*:\s*(.+)/i);
    return { file, status: 'threat', threat: m ? m[1].trim() : 'Threat found' };
  }
  if (r.code === 0) return { file, status: 'clean' };
  return { file, status: 'error', msg: (r.out.split(/\r?\n/).filter(Boolean).pop() || `MpCmdRun exit code ${r.code}`).slice(0, 200) };
}

function sha256(file) {
  return new Promise((resolve, reject) => {
    const h = crypto.createHash('sha256');
    fs.createReadStream(file).on('error', reject).on('data', (d) => h.update(d)).on('end', () => resolve(h.digest('hex')));
  });
}

// ------------------------------------------------------------------------------------------------ processes
async function kill(pid) {
  pid = Number(pid);
  if (!Number.isInteger(pid) || pid <= 4 || pid === process.pid) return { ok: false, msg: 'That process can\'t be ended.' };
  const p = last && last.processes.find((x) => x.pid === pid);
  if (p && CRITICAL.has(lc(p.name))) return { ok: false, msg: `${p.name} is a core part of Windows; ending it would crash the PC.` };
  if (MAC) { try { process.kill(pid, 'SIGTERM'); setTimeout(() => { try { process.kill(pid, 0); process.kill(pid, 'SIGKILL'); } catch { /* gone */ } }, 1500); return { ok: true, msg: `Ended process ${pid}.` }; } catch (e) { return { ok: false, msg: e.code === 'EPERM' ? 'That process belongs to macOS or another user, so it can\'t be ended from here.' : e.message }; } }
  const r = await run(path.join(SYS32, 'taskkill.exe'), ['/PID', String(pid), '/F']);
  return r.code === 0 ? { ok: true, msg: `Ended process ${pid}.` } : { ok: false, msg: (r.err || r.out).trim() || 'Could not end the process.' };
}
async function killPath(file) {
  if (MAC) { const r = await macEngine.sh('/bin/ps', ['-axo', 'pid=,comm=']); const pids = r.out.split('\n').map((l) => /^\s*(\d+)\s+(.*)$/.exec(l)).filter((m) => m && m[2].trim() === file).map((m) => +m[1]); for (const p of pids) await kill(p); return pids.length; }
  const r = await act('pids-for-path', { path: file });
  for (const pid of r.pids || []) await kill(pid);
  return (r.pids || []).length;
}

// ------------------------------------------------------------------------------------------------ quarantine
async function protectDir(dir) {
  if (exists(dir)) return;
  fs.mkdirSync(dir, { recursive: true });
  if (MAC) { fs.chmodSync(dir, 0o700); return; }
  // Only Administrators and SYSTEM can read the vault.
  await run(path.join(SYS32, 'icacls.exe'), [dir, '/inheritance:r', '/grant:r', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F']);
}
function refuseReason(file) {
  if (MAC) {
    if (/^\/(System|usr|bin|sbin|Library\/Apple)\//.test(file)) return 'Watchtower won\'t move macOS system files.';
    if (file.startsWith(path.dirname(process.execPath).replace(/\/Contents\/MacOS$/, ''))) return 'That is part of Watchtower itself.';
    if (file.startsWith(DATA + '/')) return 'That file is already inside Watchtower\'s data folder.';
    return null;
  }
  const l = lc(path.resolve(file));
  if (l.startsWith(lc(WINDIR) + '\\')) return 'Watchtower won\'t move files out of the Windows folder. Use "Remove active threats" or a Defender scan for those.';
  if (l.startsWith(lc(path.dirname(process.execPath)) + '\\')) return 'That is part of Watchtower itself.';
  if (l.startsWith(lc(DATA) + '\\')) return 'That file is already inside Watchtower\'s data folder.';
  return null;
}
function xorCopy(src, dst) {
  return new Promise((resolve, reject) => {
    const { Transform } = require('stream');
    const t = new Transform({ transform(chunk, _e, cb) { for (let i = 0; i < chunk.length; i++) chunk[i] ^= XOR; cb(null, chunk); } });
    fs.createReadStream(src).on('error', reject).pipe(t).pipe(fs.createWriteStream(dst)).on('error', reject).on('finish', resolve);
  });
}
async function quarantine(file, why = '') {
  if (typeof file !== 'string' || !path.isAbsolute(file)) return { ok: false, msg: 'No file to quarantine.' };
  const st = (() => { try { return fs.statSync(file); } catch { return null; } })();
  if (!st || !st.isFile()) return { ok: false, msg: 'The file is no longer there.' };
  const refuse = refuseReason(file); if (refuse) return { ok: false, msg: refuse };
  await protectDir(QDIR);
  const id = newId();
  const bin = path.join(QDIR, id + '.bin');
  const hash = await sha256(file).catch(() => '');
  await xorCopy(file, bin);
  if (fs.statSync(bin).size !== st.size) { fs.rmSync(bin, { force: true }); return { ok: false, msg: 'Copying into quarantine failed, so nothing was moved.' }; }
  let killed = 0;
  try { fs.unlinkSync(file); } catch {
    killed = await killPath(file);
    await new Promise((r) => setTimeout(r, 600));
    try { fs.unlinkSync(file); } catch (e) { fs.rmSync(bin, { force: true }); return { ok: false, msg: `The file is locked and could not be moved (${e.code}). Restart and try again, or run a Defender offline scan.` }; }
  }
  writeJson(path.join(QDIR, id + '.json'), { id, original: file, size: st.size, sha256: hash, date: new Date().toISOString(), why });
  return { ok: true, msg: `Moved ${path.basename(file)} into quarantine${killed ? ` (ended ${killed} running copy)` : ''}. You can restore it from More › Quarantine.` };
}
function quarantineList() {
  if (!exists(QDIR)) return [];
  return fs.readdirSync(QDIR).filter((f) => f.endsWith('.json')).map((f) => readJson(path.join(QDIR, f), null)).filter(Boolean)
    .sort((a, b) => b.date.localeCompare(a.date));
}
async function restore(id) {
  if (!/^[a-z0-9]+$/.test(id || '')) return { ok: false, msg: 'Bad id.' };
  const meta = readJson(path.join(QDIR, id + '.json'), null);
  if (!meta) return { ok: false, msg: 'That item is no longer in quarantine.' };
  if (exists(meta.original)) return { ok: false, msg: 'A file already exists at the original location.' };
  fs.mkdirSync(path.dirname(meta.original), { recursive: true });
  await xorCopy(path.join(QDIR, id + '.bin'), meta.original);
  fs.rmSync(path.join(QDIR, id + '.bin'), { force: true }); fs.rmSync(path.join(QDIR, id + '.json'), { force: true });
  return { ok: true, msg: `Restored ${path.basename(meta.original)}.` };
}
function deleteQuarantined(id) {
  if (!/^[a-z0-9]+$/.test(id || '')) return { ok: false, msg: 'Bad id.' };
  fs.rmSync(path.join(QDIR, id + '.bin'), { force: true }); fs.rmSync(path.join(QDIR, id + '.json'), { force: true });
  return { ok: true, msg: 'Deleted permanently.' };
}

// ------------------------------------------------------------------------------------------------ disabled items (undo list)
const DFILE = path.join(DATA, 'disabled.json');
const disabledList = () => readJson(DFILE, []);
function remember(entry) { const l = disabledList(); l.unshift({ id: newId(), date: new Date().toISOString(), ...entry }); writeJson(DFILE, l); }

// macOS: run a shell command as admin through the standard macOS password dialog.
function macAdmin(cmd) {
  const esc = cmd.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  return macEngine.sh('/usr/bin/osascript', ['-e', `do shell script "${esc}" with administrator privileges`], 120000);
}
const q = (p) => "'" + String(p).replace(/'/g, "'\\''") + "'";
async function macDisable(a) {
  if (!a.file) return { ok: false, msg: `${a.kind}s are managed in System Settings › General › Login Items & Extensions.` };
  const id = newId(); const dst = path.join(DDIR, id, path.basename(a.file));
  await protectDir(DDIR); fs.mkdirSync(path.dirname(dst), { recursive: true });
  const mine = a.file.startsWith(os.homedir() + '/');
  const domain = a.kind === 'Launch daemon' ? 'system' : `gui/${process.getuid()}`;
  if (mine) {
    await macEngine.sh('/bin/launchctl', ['bootout', domain, a.file]);
    fs.renameSync(a.file, dst);
  } else {
    const r = await macAdmin(`/bin/launchctl bootout ${domain} ${q(a.file)} 2>/dev/null; /bin/mv ${q(a.file)} ${q(dst)} && /usr/sbin/chown ${process.getuid()} ${q(dst)}`);
    if (r.code !== 0) return { ok: false, msg: /cancel/i.test(r.err) ? 'Cancelled.' : r.err.trim() || 'macOS refused the change.' };
  }
  remember({ type: 'launchd', label: a.display || a.name, detail: a.file, data: { from: a.file, to: dst, domain, mine } });
  return { ok: true, msg: `Stopped ${a.display || a.name} and moved its launch file aside. Undo it from More › Quarantine.` };
}
async function disableAutorun(a) {
  if (!a) return { ok: false, msg: 'That startup item is not in the last scan.' };
  if (MAC) return macDisable(a);
  const label = a.display || a.name;
  if (a.kind === 'Run key') {
    const r = await act('runkey-read', { key: a.location, name: a.regValue || a.name });
    if (!r.ok) return r;
    const d = await act('runkey-delete', { key: a.location, name: a.regValue || a.name });
    if (d.ok) remember({ type: 'runkey', label, detail: `${a.location}\\${a.regValue || a.name}`, data: { key: a.location, name: a.regValue || a.name, kind: r.kind, data: r.data } });
    return d;
  }
  if (a.kind === 'Startup folder') {
    if (!a.file || !exists(a.file)) return { ok: false, msg: 'The shortcut is already gone.' };
    const id = newId(); const dst = path.join(DDIR, id, path.basename(a.file));
    await protectDir(DDIR); fs.mkdirSync(path.dirname(dst), { recursive: true });
    try { fs.renameSync(a.file, dst); } catch { fs.copyFileSync(a.file, dst); fs.unlinkSync(a.file); }
    remember({ type: 'startup', label, detail: a.file, data: { from: a.file, to: dst } });
    return { ok: true, msg: `Moved ${path.basename(a.file)} out of the Startup folder.` };
  }
  if (a.kind === 'Scheduled task') {
    const r = await act('task-disable', { taskPath: a.taskPath || '\\', name: a.name });
    if (r.ok) remember({ type: 'task', label, detail: (a.taskPath || '\\') + a.name, data: { taskPath: a.taskPath || '\\', name: a.name } });
    return r;
  }
  if (a.kind === 'Service') {
    const name = a.location.split('\\').pop();
    const r = await act('service-disable', { name });
    if (r.ok) remember({ type: 'service', label, detail: name, data: { name, prevStart: r.prevStart } });
    return r;
  }
  return { ok: false, msg: `${a.kind} entries can't be disabled from Watchtower. Use "Open in Registry Editor".` };
}
async function undoDisabled(id) {
  const l = disabledList(); const e = l.find((x) => x.id === id);
  if (!e) return { ok: false, msg: 'That item is not in the list.' };
  let r;
  const d = e.data;
  if (e.type === 'runkey') r = await act('runkey-restore', d);
  else if (e.type === 'startup') {
    if (exists(d.from)) r = { ok: false, msg: 'A shortcut with that name is already in the Startup folder.' };
    else { fs.mkdirSync(path.dirname(d.from), { recursive: true }); fs.renameSync(d.to, d.from); try { fs.rmdirSync(path.dirname(d.to)); } catch { /* not empty */ } r = { ok: true, msg: 'Put the shortcut back in the Startup folder.' }; }
  } else if (e.type === 'launchd') {
    if (exists(d.from)) r = { ok: false, msg: 'A launch file with that name already exists.' };
    else if (d.mine) { fs.renameSync(d.to, d.from); await macEngine.sh('/bin/launchctl', ['bootstrap', d.domain, d.from]); r = { ok: true, msg: 'Put the launch agent back and started it.' }; }
    else { const x = await macAdmin(`/bin/mv ${q(d.to)} ${q(d.from)} && /usr/sbin/chown root:wheel ${q(d.from)} && /bin/launchctl bootstrap ${d.domain} ${q(d.from)}`); r = x.code === 0 ? { ok: true, msg: 'Put it back and started it.' } : { ok: false, msg: x.err.trim() || 'macOS refused the change.' }; }
  } else if (e.type === 'task') r = await act('task-enable', d);
  else if (e.type === 'service') r = await act('service-restore', d);
  else if (e.type === 'fw') r = await act('fw-enable', d);
  else if (e.type === 'account') r = await act('account-enable', d);
  else r = { ok: false, msg: 'Unknown item.' };
  if (r.ok) writeJson(DFILE, l.filter((x) => x.id !== id));
  return r;
}

// ------------------------------------------------------------------------------------------------ junk
const JUNK_OK = MAC ? [/\/Library\/Logs\/DiagnosticReports$/, /\/Library\/Developer\/Xcode\/DerivedData$/] : [/\\appdata\\local\\temp$/i, /\\appdata\\local\\crashdumps$/i, /\\programdata\\microsoft\\windows\\wer$/i, /^[a-z]:\\windows\\temp$/i];
function dirSize(p) {
  let t = 0; const st = [p];
  while (st.length) {
    const d = st.pop(); let ents = [];
    try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch { continue; }
    for (const e of ents) {
      const f = path.join(d, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) st.push(f); else { try { t += fs.lstatSync(f).size; } catch { /* gone */ } }
    }
  }
  return t;
}
async function cleanJunk() {
  const items = ((last && last.perf && last.perf.junk) || []).filter((j) => j.cleanable && JUNK_OK.some((re) => re.test(j.path.replace(/[\\/]$/, ''))));
  if (!items.length) return { ok: false, msg: 'Run a scan first so Watchtower knows what is safe to clean.' };
  const cutoff = Date.now() - 24 * 3600 * 1000; // leave anything touched today: an installer may still need it
  let freed = 0; let skipped = 0;
  for (const j of items) {
    const before = dirSize(j.path);
    let ents = []; try { ents = fs.readdirSync(j.path, { withFileTypes: true }); } catch { continue; }
    for (const e of ents) {
      const f = path.join(j.path, e.name);
      try {
        const st = fs.lstatSync(f);
        if (st.mtimeMs > cutoff) { skipped++; continue; }
        fs.rmSync(f, { recursive: true, force: true, maxRetries: 0 });
      } catch { skipped++; }
    }
    freed += Math.max(0, before - dirSize(j.path));
  }
  const mb = Math.round(freed / 1048576);
  return { ok: true, msg: `Freed ${mb >= 1024 ? (mb / 1024).toFixed(1) + ' GB' : mb + ' MB'}. ${skipped ? `${skipped} item(s) were in use or from today and were left alone.` : ''}`.trim(), freedMB: mb };
}

// ------------------------------------------------------------------------------------------------ regedit
async function regeditJump(key) {
  if (MAC) return { ok: false, msg: 'There is no registry on macOS.' };
  if (!/^HKEY_[A-Z_]+(\\|$)/.test(key || '')) return { ok: false, msg: 'No registry key for this item.' };
  await run(path.join(SYS32, 'reg.exe'), ['add', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Applets\\Regedit', '/v', 'LastKey', '/t', 'REG_SZ', '/d', 'Computer\\' + key, '/f']);
  spawn(path.join(WINDIR, 'regedit.exe'), ['-m'], { detached: true, stdio: 'ignore', windowsHide: false }).unref();
  return { ok: true, msg: 'Opened Registry Editor at the key.' };
}

// ------------------------------------------------------------------------------------------------ installed apps
function uninstall(name) {
  const a = last && last.installed.find((x) => x.name === name);
  if (!a || !a.uninstall) return { ok: false, msg: 'No uninstaller is registered for that app.' };
  spawn(path.join(SYS32, 'cmd.exe'), ['/d', '/s', '/c', `"${a.uninstall}"`], { detached: true, stdio: 'ignore', windowsVerbatimArguments: true, env: ENV }).unref();
  return { ok: true, msg: `Started the ${a.name} uninstaller.` };
}

// ------------------------------------------------------------------------------------------------ fix dispatcher (by finding id)
async function fix(action, findingId) {
  const f = findById(findingId);
  if (!f) return { ok: false, msg: 'Run a new scan: this finding is not in the latest results.' };
  switch (action) {
    case 'quarantine': return quarantine(f.file, f.title);
    case 'disableAutorun': return disableAutorun(last.autoruns.find((a) => a.id === f.autorun));
    case 'removeWmi': return act('wmi-remove', { consumer: f.wmi.consumer, cls: f.wmi.cls });
    case 'resetHijack': return act('hijack-reset', f.hijack);
    case 'removeExclusion': return act('excl-remove', f.excl);
    case 'disableFwRule': {
      const r = await act('fw-disable', f.fw);
      if (r.ok) remember({ type: 'fw', label: `Firewall rule: ${f.fw.name}`, detail: f.file || '', data: f.fw });
      return r;
    }
    case 'disableAccount': {
      const r = await act('account-disable', { name: f.account });
      if (r.ok) remember({ type: 'account', label: `Account: ${f.account}`, detail: 'Local user account', data: { name: f.account } });
      return r;
    }
    case 'regedit': return regeditJump((f.location && f.location.key) || (f.hijack && f.hijack.location));
    case 'kill': return kill(f.pid);
    default: return { ok: false, msg: `Unknown fix ${action}.` };
  }
}

module.exports = {
  MAC, PS, DATA, scan, getHistory, cancelScan, reanalyze, getLast, findById, startPerf, stopPerf, defenderCheck, sha256, kill, quarantine, quarantineList, restore,
  deleteQuarantined, disabledList, undoDisabled, disableAutorun, cleanJunk, regeditJump, uninstall, fix, act, mpCmdRun, ps,
};
