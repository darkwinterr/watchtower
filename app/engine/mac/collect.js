'use strict';
// Watchtower for macOS: gathers facts with built-in macOS tools (no admin needed) and turns them into
// findings in the same shape analyze.js produces on Windows, so the same UI renders both.
const { execFile } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { scanExtensions } = require('../extensions');
const wifi = require('../wifi');

const HOME = os.homedir();
const SEV = { threat: 0, high: 1, medium: 2, low: 3, info: 4 };
const lc = (s) => String(s || '').toLowerCase();
const hashId = (s) => crypto.createHash('sha1').update(lc(s)).digest('hex').slice(0, 12);
const exists = (p) => { try { fs.accessSync(p); return true; } catch { return false; } };

function sh(cmd, args = [], timeout = 20000) {
  return new Promise((resolve) => execFile(cmd, args, { timeout, maxBuffer: 64 * 1024 * 1024, env: { ...process.env, PATH: '/usr/bin:/bin:/usr/sbin:/sbin:/usr/libexec' } },
    (err, stdout, stderr) => resolve({ code: err ? (typeof err.code === 'number' ? err.code : -1) : 0, out: String(stdout || ''), err: String(stderr || '') })));
}
async function plist(file) { const r = await sh('/usr/bin/plutil', ['-convert', 'json', '-o', '-', file]); try { return JSON.parse(r.out); } catch { return null; } }

const SPY = ['mspy', 'flexispy', 'spyrix', 'refog', 'kidlogger', 'hoverwatch', 'webwatcher', 'realtime-spy', 'spyagent', 'cocospy', 'xnspy', 'eyezy', 'umobix',
  'shlayer', 'adload', 'pirrit', 'genieo', 'vsearch', 'bundlore', 'mackeeper', 'searchmine', 'crossrider', 'mughthesec', 'tarmac', 'xcsset', 'silver sparrow',
  'cloudmensis', 'eleanor', 'fruitfly', 'mokes', 'coldroot', 'windtail', 'evilquest', 'thiefquest', 'atomic stealer', 'amos', 'realst', 'metastealer'];
const REMOTE = [['teamviewer', 'TeamViewer'], ['anydesk', 'AnyDesk'], ['rustdesk', 'RustDesk'], ['splashtop', 'Splashtop'], ['logmein', 'LogMeIn'], ['screenconnect', 'ScreenConnect'],
  ['connectwise', 'ConnectWise'], ['remotepc', 'RemotePC'], ['chrome remote desktop', 'Chrome Remote Desktop'], ['meshagent', 'MeshCentral'], ['dwagent', 'DWService']];
const EVIL = [[/curl\s.+\|\s*(ba|z)?sh/i, 'downloads a script and runs it straight away'], [/base64\s+(-d|--decode|-D)/i, 'decodes hidden (Base64) data'],
  [/osascript\s+-e/i, 'runs inline AppleScript'], [/python[0-9.]*\s+-c/i, 'runs inline Python code'], [/\/tmp\/|\/private\/var\/tmp\//i, 'runs something from a temporary folder'],
  [/nohup|disown/i, 'detaches itself to keep running in the background']];
const HEAVY = [['zoom.us', 'Zoom'], ['microsoft teams', 'Microsoft Teams'], ['discord', 'Discord'], ['spotify', 'Spotify'], ['steam', 'Steam'], ['onedrive', 'OneDrive'],
  ['dropbox', 'Dropbox'], ['google drive', 'Google Drive'], ['creative cloud', 'Adobe Creative Cloud'], ['docker', 'Docker'], ['logi options', 'Logitech Options']];

const userWritable = (p) => /^\/(Users|tmp|private\/tmp|private\/var\/tmp|private\/var\/folders)\//.test(p || '');

// ------------------------------------------------------------------------------------------------ code signatures
const sigCache = new Map();
async function sig(file) {
  if (!file) return { status: '', signer: '' };
  if (sigCache.has(file)) return sigCache.get(file);
  let res;
  if (!exists(file)) res = { status: 'missing', signer: '', exists: false };
  else if (/^\/(System|usr\/(bin|sbin|libexec|lib)|bin|sbin)\//.test(file)) res = { status: 'Valid', signer: 'Apple', os: true };
  else {
    const r = await sh('/usr/bin/codesign', ['-dv', '--verbose=2', file], 8000);
    const t = r.err;
    const auth = (t.match(/Authority=(.+)/) || [])[1] || '';
    const team = (t.match(/TeamIdentifier=(.+)/) || [])[1] || '';
    if (/not signed/i.test(t)) res = { status: 'NotSigned', signer: '' };
    else if (/Signature=adhoc/i.test(t)) res = { status: 'AdHoc', signer: '' };
    else if (auth) {
      const v = await sh('/usr/bin/codesign', ['--verify', '--deep', '--strict', file], 15000);
      res = { status: v.code === 0 ? 'Valid' : 'Invalid', signer: auth.replace(/^(Developer ID Application|Apple Mac OS Application Signing|Apple Development):\s*/, '').replace(/\s*\([A-Z0-9]+\)$/, ''), team, os: /^Software Signing$/.test(auth) };
      if (/^Apple Mac OS Application Signing/.test(auth)) res.signer = 'App Store';
    } else res = { status: 'Unknown', signer: '' };
  }
  sigCache.set(file, res);
  return res;
}
const sigLabel = (s) => (s.os ? 'Apple system file' : s.status === 'Valid' ? `signed by ${s.signer}` : s.status === 'NotSigned' ? 'not signed' : s.status === 'AdHoc' ? 'ad-hoc signed (no developer identity)' : s.status === 'missing' ? 'file missing' : s.status === 'Invalid' ? 'signature broken' : 'unknown');
// For an executable inside a .app bundle, check the bundle.
const bundleOf = (p) => { const m = /^(.+?\.app)\//.exec(p || ''); return m ? m[1] : p; };

// ------------------------------------------------------------------------------------------------ collectors
async function processes() {
  const r = await sh('/bin/ps', ['-axww', '-o', 'pid=,ppid=,%cpu=,rss=,user=,comm=']);
  const a = await sh('/bin/ps', ['-axww', '-o', 'pid=,args=']);
  const args = new Map(a.out.split('\n').map((l) => { const m = /^\s*(\d+)\s+(.*)$/.exec(l); return m ? [+m[1], m[2]] : null; }).filter(Boolean));
  const ncpu = os.cpus().length || 1;
  return r.out.split('\n').map((l) => {
    const m = /^\s*(\d+)\s+(\d+)\s+([\d.]+)\s+(\d+)\s+(\S+)\s+(.*)$/.exec(l); if (!m) return null;
    const p = m[6].trim();
    return { pid: +m[1], ppid: +m[2], cpu: Math.round((+m[3] / ncpu) * 10) / 10, memMB: Math.round(+m[4] / 102.4) / 10, owner: m[5], path: p.startsWith('/') ? p : null, name: path.basename(p), cmd: args.get(+m[1]) || p };
  }).filter(Boolean);
}

async function launchItems() {
  const dirs = [[path.join(HOME, 'Library', 'LaunchAgents'), 'Launch agent (you)'], ['/Library/LaunchAgents', 'Launch agent (all users)'], ['/Library/LaunchDaemons', 'Launch daemon']];
  const out = [];
  for (const [dir, kind] of dirs) {
    let files = []; try { files = fs.readdirSync(dir).filter((f) => f.endsWith('.plist')); } catch { continue; }
    for (const f of files) {
      const file = path.join(dir, f); const j = (await plist(file)) || {};
      const argv = j.ProgramArguments || (j.Program ? [j.Program] : []);
      const exe = j.Program || argv[0] || '';
      out.push({ kind, location: dir, file, name: j.Label || f.replace(/\.plist$/, ''), display: j.Label || f, exe, command: argv.join(' '), runAtLoad: !!j.RunAtLoad, keepAlive: !!j.KeepAlive, enabled: !j.Disabled, hidden: f.startsWith('.') });
    }
  }
  return out;
}
async function kexts() {
  const r = await sh('/usr/bin/kmutil', ['showloaded', '--list-only'], 15000);
  return r.out.split('\n').map((l) => (l.match(/\s([a-z0-9-]+(\.[\w-]+)+)\s+\(/i) || [])[1]).filter((b) => b && !b.startsWith('com.apple.'))
    .map((b) => ({ kind: 'Kernel extension', name: b, display: b, location: 'Loaded kernel extensions', exe: '', command: b, enabled: true }));
}
async function sysExts() {
  const r = await sh('/usr/bin/systemextensionsctl', ['list'], 10000);
  return r.out.split('\n').filter((l) => /\[activated/.test(l)).map((l) => {
    const c = l.split('\t').map((x) => x.trim()).filter(Boolean);
    const id = c.find((x) => /^[a-z0-9-]+(\.[\w-]+)+$/i.test(x)) || c[2] || l;
    return { kind: 'System extension', name: id, display: (l.match(/\(([^)]+)\)\s+(.+?)\s+\[/) || [])[2] || id, location: 'System Settings › General › Login Items & Extensions', exe: '', command: id, enabled: true, team: c[1] || '' };
  });
}
async function protection() {
  const [gk, sip, fv, fw, fwStealth, xp, au] = await Promise.all([
    sh('/usr/sbin/spctl', ['--status']), sh('/usr/bin/csrutil', ['status']), sh('/usr/bin/fdesetup', ['status']),
    sh('/usr/libexec/ApplicationFirewall/socketfilterfw', ['--getglobalstate']), sh('/usr/libexec/ApplicationFirewall/socketfilterfw', ['--getstealthmode']),
    sh('/usr/bin/defaults', ['read', '/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info', 'CFBundleShortVersionString']),
    sh('/usr/bin/defaults', ['read', '/Library/Preferences/com.apple.SoftwareUpdate', 'AutomaticallyInstallMacOSUpdates']),
  ]);
  const tm = await timeMachine();
  return {
    gatekeeper: /enabled/.test(gk.out + gk.err), sip: /enabled/.test(sip.out), filevault: /On/.test(fv.out), firewall: /enabled|State = [12]/i.test(fw.out),
    stealth: /enabled|on/i.test(fwStealth.out), xprotect: xp.out.trim(), autoUpdate: au.code === 0 ? au.out.trim() === '1' : null, tm,
  };
}
// Time Machine: is a backup disk set up, does it back up by itself, and when did the last backup finish.
// The settings file is readable without admin rights; tmutil fills in the date when the file doesn't have it.
// Wi-Fi: the security mode and signal of the network the Mac is on. macOS hides the network's name from apps without
// Location access, so the name may be missing; the security mode is always there.
async function macWifi() {
  const r = await sh('/usr/sbin/system_profiler', ['SPAirPortDataType', '-json'], 20000);
  return parseWifi(r.out);
}
function parseWifi(out) {
  let j; try { j = JSON.parse(out); } catch { return null; }
  const ifs = ((j.SPAirPortDataType || [])[0] || {}).spairport_airport_interfaces || [];
  for (const i of ifs) {
    const c = i.spairport_current_network_information; if (!c) continue;
    const dbm = +((String(c.spairport_signal_noise || '').match(/(-\d+)\s*dBm/) || [])[1] || NaN);
    const name = c._name && !/redacted/i.test(c._name) ? c._name : '';
    return { connected: true, ssid: name, mode: c.spairport_security_mode || '', signal: Number.isNaN(dbm) ? null : Math.max(0, Math.min(100, 2 * (dbm + 100))) };
  }
  return { connected: false };
}
async function timeMachine() {
  const x = (await sh('/usr/bin/plutil', ['-convert', 'xml1', '-o', '-', '/Library/Preferences/com.apple.TimeMachine.plist'])).out;
  const configured = /<key>Destinations<\/key>\s*<array>\s*<dict>/.test(x);
  const auto = /<key>AutoBackup<\/key>\s*<true\/>/.test(x);
  let last = 0;
  for (const m of x.matchAll(/<key>SnapshotDates<\/key>\s*<array>([\s\S]*?)<\/array>/g)) for (const d of m[1].matchAll(/<date>([^<]+)<\/date>/g)) last = Math.max(last, Date.parse(d[1]) || 0);
  if (configured && !last) {
    const lb = (await sh('/usr/bin/tmutil', ['latestbackup'], 10000)).out;
    const m = lb.match(/(\d{4})-(\d{2})-(\d{2})-(\d{2})(\d{2})(\d{2})/); if (m) last = new Date(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]).getTime();
  }
  return { configured, auto, last: last ? new Date(last).toISOString() : null };
}
async function network() {
  const r = await sh('/usr/sbin/lsof', ['-nP', '-iTCP', '-iUDP'], 20000);
  const conns = [];
  for (const l of r.out.split('\n').slice(1)) {
    const c = l.trim().split(/\s+/); if (c.length < 9) continue;
    const name = c.slice(8).join(' '); const st = (name.match(/\((\w+)\)/) || [])[1] || (c[7] === 'UDP' ? 'UDP' : '');
    const [loc, rem] = name.replace(/\s*\(.+\)/, '').split('->');
    const port = (s) => +((s || '').match(/:(\d+)$/) || [])[1] || 0; const host = (s) => (s || '').replace(/:(\d+|\*)$/, '').replace(/^\[|\]$/g, '');
    conns.push({ proc: c[0].replace(/\\x20/g, ' '), pid: +c[1], local: host(loc), lport: port(loc), remote: host(rem), rport: port(rem), state: st === 'ESTABLISHED' ? 'Established' : st === 'LISTEN' ? 'Listen' : st || 'Other' });
  }
  const seen = new Set();
  return conns.filter((c) => { const k = `${c.pid}|${c.local}|${c.lport}|${c.remote}|${c.rport}|${c.state}`; if (seen.has(k)) return false; seen.add(k); return c.state !== 'UDP'; });
}
async function listeningPorts() {
  const r = await sh('/usr/sbin/netstat', ['-an', '-p', 'tcp']);
  return new Set(r.out.split('\n').filter((l) => /LISTEN/.test(l)).map((l) => +((l.trim().split(/\s+/)[3] || '').match(/\.(\d+)$/) || [])[1]).filter(Boolean));
}
async function dns() {
  const r = await sh('/usr/sbin/scutil', ['--dns']);
  return [{ iface: 'System', servers: [...new Set((r.out.match(/nameserver\[\d+\]\s*:\s*(\S+)/g) || []).map((x) => x.split(':').slice(1).join(':').trim()))].slice(0, 6) }];
}
async function users() {
  const r = await sh('/usr/bin/dscl', ['.', 'list', '/Users', 'UniqueID']);
  const list = r.out.split('\n').map((l) => l.trim().split(/\s+/)).filter((c) => c.length === 2 && +c[1] >= 500 && !c[0].startsWith('_')).map((c) => ({ name: c[0], uid: +c[1], enabled: true }));
  const g = await sh('/usr/bin/dscl', ['.', 'read', '/Groups/admin', 'GroupMembership']);
  const admins = g.out.replace(/^GroupMembership:\s*/, '').trim().split(/\s+/).filter((a) => a && a !== 'root');
  return { users: list, admins };
}
async function profiles() {
  const [p, e] = await Promise.all([sh('/usr/bin/profiles', ['list']), sh('/usr/bin/profiles', ['status', '-type', 'enrollment'])]);
  const names = (p.out.match(/profileIdentifier:\s*(\S+)/g) || []).map((x) => x.split(':')[1].trim());
  return { profiles: names, mdm: /MDM enrollment:\s*Yes/i.test(e.out), mdmServer: (e.out.match(/MDM server:\s*(.+)/) || [])[1] || '' };
}
async function certs() {
  const out = [];
  for (const [flag, store] of [[[], 'Your keychain'], [['-d'], 'System (admin)']]) {
    const r = await sh('/usr/bin/security', ['dump-trust-settings', ...flag]);
    for (const m of r.out.matchAll(/Cert \d+:\s*(.+)/g)) out.push({ subject: m[1].trim(), store });
  }
  return out;
}
async function installed() {
  const out = [];
  for (const dir of ['/Applications', path.join(HOME, 'Applications')]) {
    let apps = []; try { apps = fs.readdirSync(dir).filter((a) => a.endsWith('.app')); } catch { continue; }
    for (const a of apps) {
      const p = path.join(dir, a); const info = (await plist(path.join(p, 'Contents', 'Info.plist'))) || {};
      let st = null; try { st = fs.statSync(p); } catch { /* gone */ }
      const t = st ? st.birthtimeMs || st.mtimeMs : null; const days = t ? Math.floor((Date.now() - t) / 86400000) : null;
      out.push({ name: info.CFBundleDisplayName || info.CFBundleName || a.replace(/\.app$/, ''), publisher: (info.CFBundleIdentifier || '').split('.').slice(0, 2).join('.'), version: info.CFBundleShortVersionString || '',
        installed: t ? new Date(t).toISOString().slice(0, 10) : '', days, recent: days != null && days <= 14, location: p, scope: dir.startsWith(HOME) ? 'Just you' : 'Everyone', uninstall: null, sizeMB: null });
    }
  }
  return out.sort((a, b) => (a.days ?? 1e9) - (b.days ?? 1e9));
}
async function droppedFiles() {
  const roots = ['/Users/Shared', '/tmp', '/private/var/tmp', HOME, path.join(HOME, 'Library')];
  const since = Date.now() - 30 * 86400000; const out = [];
  for (const root of roots) {
    let ents = []; try { ents = fs.readdirSync(root, { withFileTypes: true }); } catch { continue; }
    for (const e of ents) {
      if (!e.isFile()) continue;
      const f = path.join(root, e.name);
      try {
        const st = fs.statSync(f);
        if (!(st.mode & 0o111) || st.mtimeMs < since || st.size > 200 * 1024 * 1024) continue;
        const head = Buffer.alloc(4); const fd = fs.openSync(f, 'r'); fs.readSync(fd, head, 0, 4, 0); fs.closeSync(fd);
        const macho = ['feedfacf', 'cffaedfe', 'cafebabe', 'feedface', 'cefaedfe'].includes(head.toString('hex'));
        const script = head.slice(0, 2).toString() === '#!';
        if (macho || script) out.push({ path: f, size: st.size, created: new Date(st.birthtimeMs).toISOString().slice(0, 19), hidden: e.name.startsWith('.'), kind: macho ? 'program' : 'script' });
      } catch { /* unreadable */ }
    }
  }
  return out;
}
async function system() {
  const g = async (k) => (await sh('/usr/sbin/sysctl', ['-n', k])).out.trim();
  const [brand, cores, threads, mem, model, prodName, prodVer, build, disp, pm, batt, df, du] = await Promise.all([
    g('machdep.cpu.brand_string'), g('hw.physicalcpu'), g('hw.logicalcpu'), g('hw.memsize'), g('hw.model'),
    sh('/usr/bin/sw_vers', ['-productName']), sh('/usr/bin/sw_vers', ['-productVersion']), sh('/usr/bin/sw_vers', ['-buildVersion']),
    sh('/usr/sbin/system_profiler', ['SPDisplaysDataType', '-json'], 20000), sh('/usr/bin/pmset', ['-g']), sh('/usr/bin/pmset', ['-g', 'batt']),
    sh('/bin/df', ['-kP', '/System/Volumes/Data']), sh('/usr/sbin/diskutil', ['info', '-plist', '/']),
  ]);
  let gpus = []; try { gpus = (JSON.parse(disp.out).SPDisplaysDataType || []).map((d) => ({ name: d.sppci_model || d._name, res: ((d.spdisplays_ndrvs || [])[0] || {})._spdisplays_resolution || '' })); } catch { /* none */ }
  const dfl = df.out.trim().split('\n')[1]; const dc = dfl ? dfl.split(/\s+/) : [];
  const disks = dc.length > 3 ? [{ drive: 'Macintosh HD', label: '', sizeGB: Math.round(+dc[1] / 1048576 * 10) / 10, freeGB: Math.round(+dc[3] / 1048576 * 10) / 10, fs: 'APFS' }] : [];
  let physical = [];
  try { const tmp = path.join(os.tmpdir(), 'wt-du.plist'); fs.writeFileSync(tmp, du.out); const j = await plist(tmp); fs.rmSync(tmp, { force: true }); if (j) physical = [{ name: j.MediaName || j.IORegistryEntryName || 'Internal disk', media: j.SolidState ? 'SSD' : 'Disk', bus: j.BusProtocol || '', health: j.SMARTStatus || 'Verified', sizeGB: Math.round((j.TotalSize || 0) / 1e9) }]; } catch { /* none */ }
  const lowPower = /lowpowermode\s+1/.test(pm.out);
  const onAC = /AC Power/.test(batt.out); const charge = +((batt.out.match(/(\d+)%/) || [])[1] || NaN);
  const bh = Number.isNaN(charge) ? {} : await macBattery();
  return {
    system: { manufacturer: 'Apple', model, osName: `${prodName.out.trim()} ${prodVer.out.trim()}`, displayVersion: build.out.trim(), cpu: brand, cores: +cores, threads: +threads, ramTotalMB: Math.round(+mem / 1048576),
      gpus, uptimeDays: Math.round((os.uptime() / 86400) * 10) / 10 },
    disks, physical, power: { plan: lowPower ? 'Low Power Mode' : 'Automatic', battery: !Number.isNaN(charge), onAC, charge: Number.isNaN(charge) ? null : charge, lowPower, ...bh },
  };
}
// Battery health the way System Settings › Battery shows it: Maximum Capacity, cycle count and Apple's condition
// ("Normal" or "Service Recommended"). The raw battery readings fill in when macOS leaves something out (older Macs).
async function macBattery() {
  const out = {};
  const sp = await sh('/usr/sbin/system_profiler', ['SPPowerDataType', '-json'], 20000);
  try {
    const info = (JSON.parse(sp.out).SPPowerDataType || []).map((x) => x.sppower_battery_health_info).find(Boolean) || {};
    const max = parseInt(info.sppower_battery_health_maximum_capacity, 10); if (max > 0) out.health = Math.min(100, max);
    if (+info.sppower_battery_cycle_count > 0) out.cycles = +info.sppower_battery_cycle_count;
    if (info.sppower_battery_health) out.condition = String(info.sppower_battery_health);
  } catch { /* no battery info */ }
  if (out.health == null || out.cycles == null) {
    const io = (await sh('/usr/sbin/ioreg', ['-rn', 'AppleSmartBattery'])).out;
    const num = (k) => { const m = io.match(new RegExp(`"${k}" = (\\d+)`)); return m ? +m[1] : 0; };
    const design = num('DesignCapacity'); const full = num('AppleRawMaxCapacity') || (num('MaxCapacity') > 100 ? num('MaxCapacity') : 0);
    if (out.health == null && design > 0 && full > 0) out.health = Math.min(100, Math.round((full * 100) / design));
    if (out.cycles == null && num('CycleCount') > 0) out.cycles = num('CycleCount');
  }
  return out;
}
function dirMB(p) {
  let t = 0; const st = [p]; let n = 0;
  while (st.length && n < 200000) {
    const d = st.pop(); let ents = []; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch { continue; }
    for (const e of ents) { n++; const f = path.join(d, e.name); if (e.isSymbolicLink()) continue; if (e.isDirectory()) st.push(f); else { try { t += fs.lstatSync(f).size; } catch { /* gone */ } } }
  }
  return Math.round(t / 1048576);
}
function junk() {
  const L = path.join(HOME, 'Library');
  return [['Crash and diagnostic reports', path.join(L, 'Logs', 'DiagnosticReports'), true], ['App logs', path.join(L, 'Logs'), false], ['App caches', path.join(L, 'Caches'), false],
    ['Trash', path.join(HOME, '.Trash'), false], ['Xcode build data', path.join(L, 'Developer', 'Xcode', 'DerivedData'), true]]
    .filter(([, p]) => exists(p)).map(([name, p, cleanable]) => ({ name, path: p, mb: dirMB(p), cleanable }));
}

// ------------------------------------------------------------------------------------------------ analysis
async function collect(opts = {}, onProgress = () => {}) {
  const t0 = Date.now(); const F = [];
  const add = (f) => { f.id = f.id || hashId(f.cat + '|' + (f.key || f.title)); if (F.some((x) => x.id === f.id)) return; f.reasons = f.reasons || []; f.actions = f.actions || []; F.push(f); };
  const step = (pct, msg) => onProgress({ pct, msg });

  step(5, 'Reading running processes'); const procs = await processes();
  step(15, 'Checking launch agents and daemons'); const items = [...(await launchItems())];
  step(25, 'Checking kernel and system extensions'); items.push(...(await kexts()), ...(await sysExts()));
  step(35, 'Checking Gatekeeper, SIP, FileVault and the firewall'); const prot = await protection();
  step(45, 'Checking network connections'); const [conns, wifiRaw] = await Promise.all([network(), macWifi()]); const wf = wifi.check(wifiRaw, true); const listen = await listeningPorts(); const dnsList = await dns();
  step(55, 'Checking accounts, profiles and certificates'); const acc = await users(); const prof = await profiles(); const certList = await certs();
  step(62, 'Checking browser extensions'); let extensions = []; try { extensions = scanExtensions(); } catch { /* unreadable */ }
  step(68, 'Looking for recently dropped programs'); const dropped = await droppedFiles();
  step(74, 'Listing installed apps'); const inst = await installed();
  step(80, 'Measuring system performance'); const sys = await system(); const jk = junk();

  // ---- verify signatures of everything that starts by itself or is running from a user folder
  step(86, 'Verifying code signatures');
  const toSign = new Set();
  for (const a of items) if (a.exe && a.exe.startsWith('/')) toSign.add(bundleOf(a.exe));
  for (const p of procs) if (p.path && !/^\/(System|usr|bin|sbin)\//.test(p.path)) toSign.add(bundleOf(p.path));
  for (const f of dropped) toSign.add(f.path);
  const files = [...toSign].slice(0, 400);
  for (let i = 0; i < files.length; i += 8) await Promise.all(files.slice(i, i + 8).map(sig));

  // ---- protection
  const protectionList = [
    { name: 'Gatekeeper', ok: prot.gatekeeper, detail: prot.gatekeeper ? 'On' : 'Off' }, { name: 'System Integrity Protection', ok: prot.sip, detail: prot.sip ? 'On' : 'Off' },
    { name: 'FileVault disk encryption', ok: prot.filevault, detail: prot.filevault ? 'On' : 'Off' }, { name: 'Firewall', ok: prot.firewall, detail: prot.firewall ? (prot.stealth ? 'On · stealth' : 'On') : 'Off' },
    { name: 'XProtect (built-in antivirus)', ok: !!prot.xprotect, detail: prot.xprotect ? `Version ${prot.xprotect}` : 'Unknown' },
    { name: 'Automatic security updates', ok: prot.autoUpdate !== false, detail: prot.autoUpdate == null ? 'Default' : prot.autoUpdate ? 'On' : 'Off' },
  ];
  const tm = prot.tm || {}; const tmAge = tm.last ? Math.floor((Date.now() - new Date(tm.last).getTime()) / 864e5) : null;
  const tmAgo = (n) => (n === 0 ? 'today' : n === 1 ? 'yesterday' : n + ' days ago');
  protectionList.push({ name: 'Time Machine backups', ok: tm.configured && tmAge != null && tmAge <= 14, soft: !(tm.configured && tmAge != null && tmAge <= 14),
    detail: !tm.configured ? 'Not set up' : tmAge != null ? 'Last backup ' + tmAgo(tmAge) : tm.auto ? 'Set up' : 'Set up · manual only' });
  if (wifiRaw) protectionList.push(wifi.protectionRow(wf));
  const set = (path2) => ({ type: 'setting', path: path2 });
  if (!prot.gatekeeper) add({ cat: 'system', key: 'gk', sev: 'high', title: 'Gatekeeper is turned off', summary: 'Your Mac will open apps from anyone without checking them.', why: 'Malware installers often tell you to switch Gatekeeper off. Turn it back on with "sudo spctl --master-enable" in Terminal.', location: set('System Settings › Privacy & Security'), actions: ['openSecurity'] });
  if (!prot.sip) add({ cat: 'system', key: 'sip', sev: 'high', title: 'System Integrity Protection is off', summary: 'Programs can change protected parts of macOS.', why: 'SIP stops malware from modifying the system. It can only be turned off from Recovery mode, so if you did not do that yourself, take it seriously.', location: set('Recovery › Terminal › csrutil enable'), actions: [] });
  if (!prot.filevault) add({ cat: 'system', key: 'fv', sev: 'medium', title: 'FileVault is off', summary: 'Anyone with your Mac can read the disk without your password.', why: 'FileVault encrypts everything on the disk. Turn it on in Privacy & Security.', location: set('System Settings › Privacy & Security › FileVault'), actions: ['openFileVault'] });
  if (!prot.firewall) add({ cat: 'system', key: 'fw', sev: 'low', title: 'The firewall is off', summary: 'Incoming connections are not filtered.', why: 'Remote-access tools rely on reachable ports. The macOS firewall is off by default; turning it on is a cheap extra layer.', location: set('System Settings › Network › Firewall'), actions: ['openFirewall'] });
  const tmLoc = set('System Settings › General › Time Machine');
  if (!tm.configured) add({ cat: 'system', key: 'tm-none', sev: 'low', title: 'Time Machine isn\'t set up', summary: 'If your Mac is lost, stolen or its disk fails, there is no copy of your files to get back.', why: 'Time Machine backs up everything by itself, every hour, to an external drive or a network disk. If you back up another way (another backup app, or all your files are in iCloud Drive), you can hide this.', location: tmLoc, actions: ['openBackup'] });
  else if (tmAge != null && tmAge > 14) add({ cat: 'system', key: 'tm-old', sev: tmAge > 30 ? 'medium' : 'low', title: `Last Time Machine backup was ${tmAge} days ago`, summary: 'Anything you changed since then has no backup.', why: 'Time Machine only backs up while its drive is connected (or the network disk is reachable). Plug it in and leave it connected for a while.', location: tmLoc, actions: ['openBackup'] });
  else if (!tm.auto) add({ cat: 'system', key: 'tm-auto', sev: 'low', title: 'Time Machine only backs up when you ask it to', summary: 'Automatic backups are turned off.', why: 'Turn on "Back up automatically" so a fresh backup happens every hour while the drive is connected.', location: tmLoc, actions: ['openBackup'] });
  if (prot.autoUpdate === false) add({ cat: 'system', key: 'au', sev: 'low', title: 'Automatic macOS updates are off', summary: 'Security fixes are not installed automatically.', why: 'Most Mac malware relies on holes that updates already closed.', location: set('System Settings › General › Software Update'), actions: ['openUpdates'] });

  // ---- autoruns
  const autoruns = [];
  for (const a of items) {
    const s = a.exe ? sigCache.get(bundleOf(a.exe)) || { status: '' } : { status: a.kind.includes('extension') ? 'Valid' : '' };
    const reasons = [];
    const missing = s.status === 'missing';
    if (missing) reasons.push(['low', 'Points to a program that no longer exists (left over from an uninstall).']);
    if (!missing && a.exe && ['NotSigned', 'AdHoc', 'Invalid'].includes(s.status)) reasons.push([userWritable(a.exe) ? 'medium' : 'low', `Starts automatically and is ${sigLabel(s)}${userWritable(a.exe) ? ', from a folder any program can write to' : ''}.`]);
    if (a.hidden) reasons.push(['high', 'The launch file is hidden (its name starts with a dot).']);
    const ev = EVIL.find(([re]) => re.test(a.command)); if (ev) reasons.push(['high', `Its command ${ev[1]}.`]);
    const blob = lc(`${a.name} ${a.exe}`).replace(/[\s_.-]+/g, '');
    const spy = SPY.find((n) => blob.includes(n.replace(/[\s_.-]+/g, ''))); if (spy) reasons.push(['high', `Matches the known spyware/adware name "${spy}".`]);
    const rt = REMOTE.find(([k]) => lc(`${a.name} ${a.exe}`).includes(k)); if (rt) reasons.push(['medium', `${rt[1]} (remote-control software) starts automatically.`]);
    const sev = reasons.length ? reasons.map((r) => r[0]).sort((x, y) => SEV[x] - SEV[y])[0] : null;
    const item = { ...a, sev, reasons: reasons.map((r) => r[1]), signer: s.signer || '', sigStatus: s.status, os: !!s.os, trusted: s.status === 'Valid', id: hashId('auto|' + a.kind + '|' + (a.file || a.name)), memMB: 0 };
    if (a.kind.startsWith('Launch') && a.name.startsWith('com.apple.') && !sev) continue;
    autoruns.push(item);
    if (sev) add({ cat: 'autorun', key: item.id, sev, title: `${a.kind}: ${a.display}`, summary: reasons[0][1], reasons: item.reasons,
      why: 'Anything that starts by itself is how Mac malware and adware survive a restart, so every launch agent, daemon and extension is checked.',
      location: { type: 'file', path: a.file || a.location }, evidence: [['Where', a.file || a.location], ['Command', a.command], ['Signature', sigLabel(s)], ['Runs at login', a.runAtLoad ? 'Yes' : 'No'], ['Keeps itself alive', a.keepAlive ? 'Yes' : 'No']],
      file: missing ? null : a.exe, autorun: item.id, actions: [...(a.file ? ['revealPlist'] : []), ...(a.exe && !missing ? ['reveal', 'vt'] : []), ...(a.file ? ['disableAutorun'] : []), ...(a.exe && !missing && userWritable(a.exe) ? ['quarantine'] : []), 'trust'] });
  }

  // ---- processes
  const procOut = procs.map((p) => {
    const s = p.path ? sigCache.get(bundleOf(p.path)) || (/^\/(System|usr|bin|sbin)\//.test(p.path) ? { status: 'Valid', signer: 'Apple', os: true } : { status: '' }) : { status: 'protected' };
    const reasons = [];
    if (p.path && userWritable(p.path) && ['NotSigned', 'AdHoc', 'Invalid'].includes(s.status) && !/\.app\//.test(p.path)) reasons.push(['medium', `Runs from ${path.dirname(p.path)} and is ${sigLabel(s)}.`]);
    if (p.path && /^\/(tmp|private\/tmp|private\/var\/tmp)\//.test(p.path)) reasons.push(['high', 'Runs from a temporary folder.']);
    if (p.name.startsWith('.')) reasons.push(['high', 'Its program name is hidden (starts with a dot).']);
    const spy = SPY.find((n) => lc(p.cmd).replace(/[\s_.-]+/g, '').includes(n.replace(/[\s_.-]+/g, ''))); if (spy) reasons.push(['high', `Matches the known spyware/adware name "${spy}".`]);
    const sev = reasons.length ? reasons.map((r) => r[0]).sort((x, y) => SEV[x] - SEV[y])[0] : null;
    const pr = { ...p, hidden: false, kind: s.os ? 'system' : p.path ? 'app' : 'protected', sev, reasons: reasons.map((r) => r[1]), signer: s.signer || '', sigStatus: s.status, os: !!s.os, conns: conns.filter((c) => c.pid === p.pid && c.state === 'Established').length };
    if (sev) add({ cat: 'process', key: 'proc|' + lc(p.path || p.name), sev, title: `Suspicious process: ${p.name}`, summary: reasons[0][1], reasons: pr.reasons, why: 'Programs running from temporary or shared folders without a developer signature are how most Mac droppers and stealers run.',
      location: { type: 'file', path: p.path }, evidence: [['Program', p.path || p.name], ['PID', String(p.pid)], ['Command line', p.cmd], ['Signature', sigLabel(s)]], file: p.path, pid: p.pid, actions: ['reveal', 'vt', 'kill', 'quarantine', 'trust'] });
    return pr;
  });

  // ---- dropped files
  for (const f of dropped) {
    const s = sigCache.get(f.path) || { status: '' };
    if (s.status === 'Valid') continue;
    const sev = f.hidden || /^\/(tmp|private)/.test(f.path) ? 'medium' : 'low';
    add({ cat: 'file', key: 'file|' + lc(f.path), sev, title: `New ${f.kind}: ${path.basename(f.path)}`, summary: `An executable ${f.kind} created in the last 30 days in ${path.dirname(f.path)}, ${sigLabel(s)}.`, why: 'Installers for Mac stealers drop their payload in your home folder, /Users/Shared or /tmp. Fine if you made or downloaded it on purpose.',
      location: { type: 'file', path: f.path }, evidence: [['File', f.path], ['Created', f.created.replace('T', ' ')], ['Size', `${Math.round(f.size / 1024)} KB`], ['Signature', sigLabel(s)]], file: f.path, actions: ['reveal', 'vt', 'quarantine', 'trust'] });
  }

  // ---- network & remote access
  const remote = { rdp: listen.has(5900), assistance: listen.has(3283), services: { 'Remote Login (SSH)': listen.has(22) ? 'Running' : 'Stopped', 'Screen Sharing': listen.has(5900) ? 'Running' : 'Stopped', 'Remote Management': listen.has(3283) ? 'Running' : 'Stopped' } };
  if (listen.has(22)) add({ cat: 'network', key: 'ssh', sev: 'low', title: 'Remote Login (SSH) is on', summary: 'Other computers can log in to this Mac over SSH.', why: 'Fine if you use it; otherwise turn it off in Sharing settings.', location: set('System Settings › General › Sharing › Remote Login'), actions: ['openSharing', 'trust'] });
  if (listen.has(5900)) add({ cat: 'network', key: 'vnc', sev: 'medium', title: 'Screen Sharing is on', summary: 'Other computers can see and control this screen.', why: 'Attackers use Screen Sharing to control a Mac remotely. Turn it off unless you use it.', location: set('System Settings › General › Sharing › Screen Sharing'), actions: ['openSharing', 'trust'] });
  const procByPid = new Map(procOut.map((p) => [p.pid, p]));
  const netOut = conns.map((c) => { const p = procByPid.get(c.pid); return { ...c, path: p ? p.path : null, flag: null }; });

  // ---- accounts, profiles, certificates
  const me = os.userInfo().username;
  for (const a of acc.admins) if (a !== me && acc.users.some((u) => u.name === a)) add({ cat: 'account', key: 'admin|' + a, sev: 'low', title: `Another administrator account: ${a}`, summary: `"${a}" has full control of this Mac.`, why: 'Fine if you or someone you trust made it. Attackers add admin accounts to get back in later.', location: set('System Settings › Users & Groups'), actions: ['openUsers', 'trust'] });
  if (prof.mdm) add({ cat: 'system', key: 'mdm', sev: 'medium', title: 'This Mac is managed by an organisation (MDM)', summary: prof.mdmServer ? `Enrolled with ${prof.mdmServer}.` : 'Device management is switched on.', why: 'Normal for a work or school Mac. On a personal Mac, management can install apps and read settings.', location: set('System Settings › General › Device Management'), actions: ['openProfiles', 'trust'] });
  for (const p of prof.profiles) add({ cat: 'system', key: 'prof|' + p, sev: 'medium', title: `Configuration profile installed: ${p}`, summary: 'Profiles can change network, VPN, certificate and browser settings.', why: 'Adware installs profiles to force a search engine or proxy. Remove it if you don\'t know where it came from.', location: set('System Settings › General › Device Management'), actions: ['openProfiles', 'trust'] });
  const MITM = /(fiddler|charles|mitmproxy|portswigger|burp|superfish|proxyman)/i;
  for (const c of certList) add({ cat: 'cert', key: 'cert|' + c.subject, sev: MITM.test(c.subject) ? 'high' : 'low', title: `Extra trusted certificate: ${c.subject}`, summary: `Trusted in ${c.store}. Whoever holds its key can impersonate secure websites.`, why: 'Developer proxies install these on purpose. Spyware installs them to read HTTPS traffic.', location: set('Keychain Access'), actions: ['openKeychain', 'trust'] });

  // ---- browser extensions
  for (const e of extensions) if (e.sev) add({ cat: 'browser', key: 'ext|' + e.browser + '|' + e.id, sev: e.sev, title: `${e.browser} extension: ${e.name}`, summary: e.why, why: 'Browser extensions can read every page you visit, including passwords you type.', location: { type: 'file', path: e.dir }, evidence: [['Extension ID', e.id], ['Profile', e.profile], ['Source', e.source], ['Permissions', e.perms.join(', ') || 'none']], revealDir: e.dir, actions: ['revealDir', 'trust'] });

  // ---- apps & speed
  const groups = new Map();
  for (const p of procOut) {
    const key = lc(bundleOf(p.path || p.name)); let g = groups.get(key);
    if (!g) { g = { key, name: path.basename(bundleOf(p.path || p.name)).replace(/\.app$/, ''), exe: p.name, path: bundleOf(p.path || ''), company: p.signer, kind: p.kind, count: 0, memMB: 0, cpu: 0, windows: 0, conns: 0, threads: 0, ioMB: 0, sev: null, pids: [] }; groups.set(key, g); }
    g.count++; g.memMB = Math.round((g.memMB + p.memMB) * 10) / 10; g.cpu = Math.round((g.cpu + p.cpu) * 10) / 10; g.conns += p.conns; g.pids.push(p.pid);
    if (p.sev && (!g.sev || SEV[p.sev] < SEV[g.sev])) g.sev = p.sev;
  }
  const apps = [...groups.values()].map((a) => ({ ...a, background: !/\.app$/.test(a.path) })).sort((x, y) => y.memMB - x.memMB);
  const sp = (sev, key, title, summary, fix, extra = {}) => add({ cat: 'speed', key, sev, title, summary, why: fix, fix, location: extra.location || { type: 'other', path: '' }, actions: extra.actions || [], ...extra });
  const ramTotal = sys.system.ramTotalMB; const used = procOut.reduce((t, p) => t + p.memMB, 0); const ramPct = Math.min(100, Math.round((used / ramTotal) * 100));
  for (const p of procOut.filter((x) => x.cpu >= 15 && x.kind !== 'system').sort((a, b) => b.cpu - a.cpu).slice(0, 4))
    sp(p.cpu >= 40 ? 'high' : 'medium', 'cpu|' + lc(p.path || p.name), `${p.name} is using ${Math.round(p.cpu)}% CPU`, `PID ${p.pid}.`, 'Quit it if you don\'t need it right now. Activity Monitor shows what it\'s doing.', { pid: p.pid, file: p.path, location: { type: 'file', path: p.path }, actions: ['kill', 'openActivity', 'reveal'] });
  for (const g of apps.filter((a) => a.memMB >= 1500 && a.kind !== 'system').slice(0, 4))
    sp(g.memMB >= 3000 ? 'medium' : 'low', 'mem|' + g.key, `${g.name} is using ${(g.memMB / 1024).toFixed(1)} GB of RAM`, `${g.count} process(es).`, 'Close windows or tabs you are not using, or restart the app.', { file: g.path, location: { type: 'file', path: g.path }, actions: ['openActivity', 'reveal'] });
  if (ramPct >= 92) sp('medium', 'ram', `Memory is ${ramPct}% full`, `Apps are using ${(used / 1024).toFixed(1)} of ${(ramTotal / 1024).toFixed(1)} GB, so macOS is compressing memory and swapping to disk.`, 'Quit apps you aren\'t using. Activity Monitor › Memory shows which use the most.', { actions: ['openActivity'] });
  for (const [k, label] of HEAVY) { const hit = apps.find((a) => lc(a.name).includes(k)); if (hit && hit.memMB > 300) sp('info', 'heavy|' + label, `${label} is running in the background`, `Using ${Math.round(hit.memMB)} MB right now.`, 'Quit it from the menu bar when you don\'t need it, or stop it opening at login in Login Items.', { file: hit.path, location: { type: 'file', path: hit.path }, actions: ['openLoginItems', 'reveal'] }); }
  const login = autoruns.filter((a) => a.kind.startsWith('Launch agent') && a.runAtLoad);
  // Memory each startup item uses right now, for the Startup page.
  const runMem = {}; for (const p of procOut) if (p.path) runMem[p.path] = (runMem[p.path] || 0) + (p.memMB || 0);
  const HOST = /^\/(bin|usr\/bin|usr\/sbin|sbin|usr\/libexec)\/(sh|bash|zsh|env|python3?|osascript|open|launchctl|ruby|perl)$/;
  for (const a of autoruns) a.memMB = HOST.test(a.exe || '') ? 0 : Math.round(runMem[a.exe] || 0);
  if (login.length > 12) sp('medium', 'startupcount', `${login.length} launch agents start when you log in`, 'Each one slows login and sits in memory.', 'Turn off the ones you don\'t need in Login Items & Extensions.', { actions: ['openLoginItems'] });
  for (const d of sys.disks) if (d.sizeGB && d.freeGB / d.sizeGB < 0.1) sp(d.freeGB / d.sizeGB < 0.05 ? 'high' : 'medium', 'disk', `Only ${d.freeGB} GB free on ${d.drive}`, 'macOS slows down badly when the disk is nearly full.', 'See what\'s using space to find the biggest folders and files, then empty the Trash.', { actions: ['space', 'openStorage'] });
  const pw = sys.power;
  const service = /service|replace/i.test(pw.condition || '');
  if (pw.battery && (service || (pw.health > 0 && pw.health < 80))) sp(service || pw.health < 60 ? 'medium' : 'low', 'battery', service ? `macOS recommends servicing the battery${pw.health ? ` (${pw.health}% capacity)` : ''}` : `Battery holds ${pw.health}% of its original charge`, 'A worn battery runs out sooner, and macOS may slow the Mac down to stop it shutting off.' + (pw.cycles ? ` It has been through ${pw.cycles} charge cycles.` : ''), 'Apple suggests a new battery below 80%. Optimized Battery Charging slows further wear.', { actions: ['openBattery'] });
  if (sys.power.lowPower) sp(sys.power.onAC ? 'medium' : 'low', 'power', 'Low Power Mode is on', 'macOS is limiting performance to save energy.', 'Turn it off in System Settings › Battery.', { actions: ['openPower'] });
  if (sys.system.uptimeDays > 14) sp('low', 'uptime', `Your Mac hasn't restarted in ${Math.round(sys.system.uptimeDays)} days`, 'Updates wait for a restart, and memory leaks pile up.', 'Restart when it suits you.');
  wifi.findings(wf, add, sp, true);
  const junkMB = jk.reduce((t, j) => t + j.mb, 0);
  if (junkMB > 5000) sp('low', 'junk', `${(junkMB / 1024).toFixed(1)} GB of caches, logs and trash`, 'Mostly harmless, but it takes up disk space.', 'Press Clean up to pick what to clean, or see what\'s using space.', { actions: ['clean', 'space'] });

  // ---- finish
  const trusted = new Set(opts.trusted || []);
  const all = F.map((f) => ({ ...f, trusted: trusted.has(f.id) })).sort((a, b) => SEV[a.sev] - SEV[b.sev] || a.title.localeCompare(b.title));
  const vis = all.filter((f) => !f.trusted); const sec = vis.filter((f) => f.cat !== 'speed'); const spd = vis.filter((f) => f.cat === 'speed');
  const n = (l, s) => l.filter((f) => f.sev === s).length;
  const score = Math.max(0, 100 - 40 * n(sec, 'threat') - Math.min(54, 18 * n(sec, 'high')) - Math.min(30, 6 * n(sec, 'medium')) - Math.min(8, n(sec, 'low')));
  const speedScore = Math.max(0, 100 - Math.min(54, 18 * n(spd, 'high')) - Math.min(40, 8 * n(spd, 'medium')) - Math.min(12, 2 * n(spd, 'low')));
  return {
    platform: 'darwin', host: { name: os.hostname().replace(/\.local$/, ''), user: me, admin: acc.admins.includes(me), os: sys.system.osName },
    findings: all, score, speedScore, protection: protectionList, threats: [], processes: procOut, autoruns, hijacks: [], dlls: [], files: dropped, privacy: [],
    network: netOut, udp: [], dns: dnsList, fwRules: [], remote, users: acc.users, admins: acc.admins, certs: certList, wmi: {}, defender: null, defenderPrefs: {}, extensions, apps, installed: inst,
    perf: { ...sys, junk: jk, junkMB, ramPct, loginItems: login.length, wifi: wf, tweaks: {}, pendingReboot: false, processCount: procOut.length },
    coverage: { processes: procOut.length, autoruns: items.length, tasks: items.filter((a) => a.kind.startsWith('Launch daemon')).length, services: items.filter((a) => a.kind.startsWith('Launch agent')).length,
      drivers: items.filter((a) => /extension/.test(a.kind)).length, hijackPoints: prof.profiles.length, dlls: 0, files: dropped.length, signatures: sigCache.size, connections: conns.length, fwRules: 0, certs: certList.length, extensions: extensions.length, accounts: acc.users.length, deep: true },
    collectSeconds: Math.round((Date.now() - t0) / 1000), mac: { profiles: prof, protection: prot },
  };
}

// ------------------------------------------------------------------------------------------------ live performance
function startPerf(onSample) {
  const ncpu = os.cpus().length || 1;
  let prevCpu = os.cpus(); let prevNet = null; let diskMBs = 0; let stopped = false;
  const io = require('child_process').spawn('/usr/sbin/iostat', ['-d', '-w', '1'], { stdio: ['ignore', 'pipe', 'ignore'] });
  io.stdout.on('data', (d) => {
    const line = String(d).trim().split('\n').pop().trim();
    if (/^[\d.\s]+$/.test(line)) { const c = line.split(/\s+/).map(Number); let t = 0; for (let i = 2; i < c.length; i += 3) t += c[i]; diskMBs = Math.round(t * 10) / 10; }
  });
  const pageSize = 16384;
  const tick = async () => {
    if (stopped) return;
    const cur = os.cpus(); let idle = 0; let total = 0;
    cur.forEach((c, i) => { const p = prevCpu[i] || c; const t = (k) => c.times[k] - p.times[k]; const tt = t('user') + t('nice') + t('sys') + t('idle') + t('irq'); total += tt; idle += t('idle'); });
    prevCpu = cur;
    const vm = (await sh('/usr/bin/vm_stat', [], 3000)).out;
    const pg = (k) => +((vm.match(new RegExp(k + ':\\s+(\\d+)')) || [])[1] || 0);
    const ps = (vm.match(/page size of (\d+)/) || [])[1] || pageSize;
    const usedMB = Math.round(((pg('Pages active') + pg('Pages wired down') + pg('Pages occupied by compressor')) * ps) / 1048576);
    const nb = (await sh('/usr/sbin/netstat', ['-ib'], 3000)).out; let bytes = 0;
    for (const l of nb.split('\n')) { const c = l.trim().split(/\s+/); if (/^en\d/.test(c[0] || '') && /Link/.test(c[2] || '')) bytes += (+c[c.length - 5] || 0) + (+c[c.length - 2] || 0); }
    const now = Date.now(); const netKBs = prevNet ? Math.max(0, Math.round((bytes - prevNet.b) / 1024 / ((now - prevNet.t) / 1000))) : 0; prevNet = { b: bytes, t: now };
    const pr = (await sh('/bin/ps', ['-axo', 'pid=,%cpu=,rss=,comm='], 3000)).out.split('\n').map((l) => { const m = /^\s*(\d+)\s+([\d.]+)\s+(\d+)\s+(.*)$/.exec(l); return m ? { p: +m[1], n: path.basename(m[4]), c: Math.round((+m[2] / ncpu) * 10) / 10, m: Math.round(+m[3] / 102.4) / 10, io: 0, g: 0 } : null; }).filter(Boolean);
    onSample({ t: now, cpu: total ? Math.round((1 - idle / total) * 1000) / 10 : 0, ramUsedMB: usedMB, ramTotalMB: Math.round(os.totalmem() / 1048576), disk: null, diskMBs, netKBs, gpu: null, procs: pr });
    if (!stopped) setTimeout(tick, 1000);
  };
  setTimeout(tick, 1000);
  return () => { stopped = true; try { io.kill(); } catch { /* gone */ } };
}

module.exports = { collect, startPerf, sh };
