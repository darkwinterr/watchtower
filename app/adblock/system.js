'use strict';
// Turns the ad blocker on and off for the whole computer:
//  1. starts dnsd.js in the background (Windows: a SYSTEM scheduled task; macOS: a launch daemon),
//  2. checks it answers, then 3. points every network adapter's DNS at 127.0.0.1 / ::1.
// The original DNS settings are saved first and put back exactly when it is turned off.
const { execFile } = require('child_process');
const dgram = require('dgram');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { DEFAULT_CONFIG } = require('./lists');

const MAC = process.platform === 'darwin';
const SYS32 = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32');
const PS = path.join(SYS32, 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const TASK = { path: '\\Watchtower\\', name: 'Ad blocker' };
const LABEL = 'com.darkwinterr.watchtower.adblock';
const PLIST = `/Library/LaunchDaemons/${LABEL}.plist`;

const dataDir = () => (process.env.WT_DATA ? path.resolve(process.env.WT_DATA) : MAC ? path.join(os.homedir(), 'Library', 'Application Support', 'Watchtower', 'Data') : path.join(process.env.ProgramData || 'C:\\ProgramData', 'Watchtower'));
const AD = () => path.join(dataDir(), 'adblock');
const file = (n) => path.join(AD(), n);
const readJson = (f, d) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return d; } };
const writeJson = (f, v) => { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, JSON.stringify(v, null, 1)); };
const run = (exe, args, timeout = 60000) => new Promise((resolve) => execFile(exe, args, { windowsHide: true, timeout, maxBuffer: 8 << 20 }, (e, out, err) => resolve({ ok: !e, out: String(out || ''), err: String(err || (e && e.message) || '') })));
const ps = (script) => run(PS, ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script]);
const psq = (s) => "'" + String(s).replace(/'/g, "''") + "'";
const shq = (s) => "'" + String(s).replace(/'/g, "'\\''") + "'";
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

function getConfig() { return { ...DEFAULT_CONFIG, ...readJson(file('config.json'), {}) }; }
function setConfig(patch) { const c = { ...getConfig(), ...patch }; writeJson(file('config.json'), c); return c; }

// Asks 127.0.0.1:53 for use-application-dns.net, a name the blocker answers itself (no internet
// round trip), so this checks the blocker and not how fast the upstream DNS happens to be.
// True if anything answers within the time limit.
const PROBE_Q = (() => {
  const labels = ['use-application-dns', 'net'];
  return Buffer.concat([Buffer.from('abcd01000001000000000000', 'hex'), ...labels.map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)])), Buffer.from('0000010001', 'hex')]);
})();
function probe(port = 53, timeout = 2500) {
  return new Promise((resolve) => {
    const q = PROBE_Q;
    const s = dgram.createSocket('udp4'); const t = setTimeout(() => { s.close(); resolve(false); }, timeout);
    s.on('message', () => { clearTimeout(t); s.close(); resolve(true); });
    s.on('error', () => { clearTimeout(t); try { s.close(); } catch { /* closed */ } resolve(false); });
    s.send(q, port, '127.0.0.1');
  });
}

// ------------------------------------------------------------------------------------------------ Windows
const WIN_LIST = `
$ads = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Disabled' })
if (-not $ads.Count) { $ads = @(Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway } | ForEach-Object { Get-NetAdapter -InterfaceIndex $_.InterfaceIndex }) }
$out = foreach ($a in $ads) {
  $g = $a.InterfaceGuid
  $s4 = (Get-ItemProperty "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\$g" -ErrorAction SilentlyContinue).NameServer
  $s6 = (Get-ItemProperty "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters\\Interfaces\\$g" -ErrorAction SilentlyContinue).NameServer
  $cur = @(Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses })
  [pscustomobject]@{ index = $a.ifIndex; name = $a.Name; static4 = "$s4"; static6 = "$s6"; current = $cur }
}
ConvertTo-Json -InputObject @($out) -Depth 3 -Compress`;
const LOOP = /^(127\.|::1$)/;

async function winBackup() {
  const r = await ps(WIN_LIST); if (!r.ok) throw new Error('Could not read the network settings: ' + r.err.trim());
  let list = []; try { list = JSON.parse(r.out.trim() || '[]'); } catch { throw new Error('Could not read the network settings.'); }
  list = (Array.isArray(list) ? list : [list]).map((a) => ({ ...a, current: [].concat(a.current || []).filter(Boolean) }));
  if (!list.length) throw new Error('No network adapter found.');
  const old = readJson(file('dns-backup.json'), null);
  // Already pointing at us (turned on twice, or after a crash): keep the backup that has the real settings.
  const pointsHere = list.every((a) => a.current.length && a.current.every((s) => LOOP.test(s)));
  if (pointsHere && old) return old;
  const servers = [...new Set(list.flatMap((a) => a.current).filter((s) => !LOOP.test(s)))];
  const b = { at: new Date().toISOString(), os: 'win', adapters: list.map((a) => ({ index: a.index, name: a.name, static4: (a.static4 || '').trim(), static6: (a.static6 || '').trim() })), servers };
  writeJson(file('dns-backup.json'), b); return b;
}
async function winPointDns(b) {
  const idx = b.adapters.map((a) => a.index).join(',');
  const r = await ps(`foreach ($i in @(${idx})) { Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses ('127.0.0.1','::1') -ErrorAction SilentlyContinue }; Clear-DnsClientCache`);
  if (!r.ok) throw new Error('Windows refused the DNS change: ' + r.err.trim());
}
async function winRestoreDns() {
  const b = readJson(file('dns-backup.json'), null); if (!b || b.os !== 'win') return { ok: true };
  const lines = b.adapters.map((a) => {
    const fixed = `${a.static4} ${a.static6}`.split(/[\s,]+/).filter((s) => s && !LOOP.test(s));
    return fixed.length
      ? `Set-DnsClientServerAddress -InterfaceIndex ${+a.index} -ServerAddresses (${fixed.map(psq).join(',')}) -ErrorAction SilentlyContinue`
      : `Set-DnsClientServerAddress -InterfaceIndex ${+a.index} -ResetServerAddresses -ErrorAction SilentlyContinue`;
  });
  const r = await ps(lines.join('; ') + '; Clear-DnsClientCache');
  return r.ok ? { ok: true } : { ok: false, msg: 'Could not put the DNS settings back: ' + r.err.trim() };
}
async function winStartService(exe, script) {
  // The launcher lives in the admin-only data folder, so other accounts can't change what runs as SYSTEM.
  const launcher = file('run-blocker.cmd');
  const env = process.env.WT_DATA ? `set "WT_DATA=${dataDir()}"\r\n` : '';
  // If the blocker ever stops, start it again within 2 seconds (Task Scheduler alone waits a whole minute,
  // and every lookup fails meanwhile). ping is the wait: "timeout" needs a console, which a SYSTEM task has none of.
  fs.writeFileSync(launcher, `@echo off\r\nset ELECTRON_RUN_AS_NODE=1\r\n${env}:run\r\n"${exe}" "${script}"\r\nping -n 3 127.0.0.1 >nul\r\ngoto run\r\n`);
  const r = await ps(`
$a = New-ScheduledTaskAction -Execute (Join-Path $env:SystemRoot 'System32\\cmd.exe') -Argument ('/d /c "' + ${psq(launcher)} + '"')
$t = New-ScheduledTaskTrigger -AtStartup
$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -Priority 4
Register-ScheduledTask -TaskPath ${psq(TASK.path)} -TaskName ${psq(TASK.name)} -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null
Start-ScheduledTask -TaskPath ${psq(TASK.path)} -TaskName ${psq(TASK.name)}`);
  if (!r.ok) throw new Error('Could not start the blocker service: ' + r.err.trim());
}
async function winStopService() {
  await ps(`Stop-ScheduledTask -TaskPath ${psq(TASK.path)} -TaskName ${psq(TASK.name)} -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskPath ${psq(TASK.path)} -TaskName ${psq(TASK.name)} -Confirm:$false -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*adblock*dnsd.js*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`);
}

// ------------------------------------------------------------------------------------------------ macOS
// One admin prompt per change. In CI (no one to type a password) WT_SUDO=1 uses sudo instead.
function macAdmin(script) {
  if (process.env.WT_SUDO) return run('/usr/bin/sudo', ['-n', '/bin/sh', '-c', script], 120000);
  const esc = script.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  return run('/usr/bin/osascript', ['-e', `do shell script "${esc}" with administrator privileges`], 180000);
}
async function macServices() {
  const r = await run('/usr/sbin/networksetup', ['-listallnetworkservices']);
  return r.out.split('\n').slice(1).map((s) => s.trim()).filter((s) => s && !s.startsWith('*'));
}
async function macBackup() {
  const old = readJson(file('dns-backup.json'), null);
  const svcs = await macServices(); const list = [];
  for (const s of svcs) {
    const r = await run('/usr/sbin/networksetup', ['-getdnsservers', s]);
    const servers = /There aren't any/i.test(r.out) ? [] : r.out.split('\n').map((x) => x.trim()).filter((x) => /^[0-9a-f.:]+$/i.test(x));
    list.push({ name: s, servers });
  }
  if (old && list.length && list.every((a) => a.servers.length && a.servers.every((x) => LOOP.test(x)))) return old;
  const cur = await run('/usr/sbin/scutil', ['--dns']);
  const active = [...new Set((cur.out.match(/nameserver\[\d+\]\s*:\s*(\S+)/g) || []).map((l) => l.split(':').slice(1).join(':').trim()))].filter((s) => !LOOP.test(s));
  const b = { at: new Date().toISOString(), os: 'mac', services: list, servers: [...new Set([...list.flatMap((a) => a.servers.filter((x) => !LOOP.test(x))), ...active])] };
  writeJson(file('dns-backup.json'), b); return b;
}
function macRestoreScript() {
  const b = readJson(file('dns-backup.json'), null); if (!b || b.os !== 'mac') return '';
  return b.services.map((s) => `/usr/sbin/networksetup -setdnsservers ${shq(s.name)} ${s.servers.filter((x) => !LOOP.test(x)).map(shq).join(' ') || 'Empty'}`).join('; ') + '; /usr/bin/dscacheutil -flushcache; /usr/bin/killall -HUP mDNSResponder 2>/dev/null; true';
}
function macPlist(exe, script) {
  const x = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;');
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>${LABEL}</string>
  <key>ProgramArguments</key><array><string>${x(exe)}</string><string>${x(script)}</string></array>
  <key>EnvironmentVariables</key><dict><key>ELECTRON_RUN_AS_NODE</key><string>1</string><key>WT_DATA</key><string>${x(dataDir())}</string></dict>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>${x(file('dnsd.log'))}</string>
</dict></plist>
`;
}

// ------------------------------------------------------------------------------------------------ public
// exe + script: what to run in the background (Watchtower itself in node mode + dnsd.js).
let switching = false;   // turning on or off right now: don't report "not answering" halfway through
async function enable(opts) {
  switching = true;
  try { return await enableNow(opts); } finally { switching = false; misses = 0; }
}
async function enableNow({ exe, script }) {
  fs.mkdirSync(AD(), { recursive: true });
  setConfig({ enabled: true, pausedUntil: 0 });
  if (MAC) {
    const b = await macBackup();
    const tmp = path.join(os.tmpdir(), `${LABEL}.plist`); fs.writeFileSync(tmp, macPlist(exe, script));
    const svcs = b.services.map((s) => `/usr/sbin/networksetup -setdnsservers ${shq(s.name)} 127.0.0.1 ::1`).join('; ');
    const r = await macAdmin([
      `/bin/launchctl bootout system/${LABEL} 2>/dev/null; /bin/cp ${shq(tmp)} ${PLIST} && /usr/sbin/chown root:wheel ${PLIST} && /bin/chmod 644 ${PLIST}`,
      `/bin/launchctl bootstrap system ${PLIST}`,
      // only switch DNS over once the blocker really answers
      'ok=0; for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do /usr/bin/dig @127.0.0.1 example.com +time=1 +tries=1 >/dev/null 2>&1 && { ok=1; break; }; sleep 1; done',
      `[ $ok = 1 ] || { /bin/launchctl bootout system/${LABEL}; /bin/rm -f ${PLIST}; echo 'The blocker did not start (is something else using port 53?)' >&2; exit 1; }`,
      svcs, '/usr/bin/dscacheutil -flushcache; /usr/bin/killall -HUP mDNSResponder 2>/dev/null; true',
    ].join('\n'));
    try { fs.unlinkSync(tmp); } catch { /* gone */ }
    if (!r.ok) { setConfig({ enabled: false }); return { ok: false, msg: /cancel/i.test(r.err) ? 'Cancelled.' : r.err.trim() || 'macOS refused the change.' }; }
    return { ok: true, msg: 'Ad blocker is on for every app and browser.' };
  }
  try {
    // Only administrators and SYSTEM may change this folder: the launcher in it runs as SYSTEM.
    await run(path.join(SYS32, 'icacls.exe'), [AD(), '/inheritance:r', '/grant:r', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-545:(OI)(CI)RX']);
    const b = await winBackup();
    await winStartService(exe, script);
    let up = false; for (let i = 0; i < 40 && !up; i++) { await wait(500); up = await probe(53, 800); }
    if (!up) {
      const st = readJson(file('status.json'), {}); await winStopService(); setConfig({ enabled: false });
      return { ok: false, msg: st.error && /port/i.test(st.error) ? 'Port 53 is used by another program (another ad blocker, a VPN, or Windows Internet Connection Sharing). Turn that off and try again.' : 'The blocker service did not start.' };
    }
    await winPointDns(b);
    return { ok: true, msg: 'Ad blocker is on for every app and browser.' };
  } catch (e) { await winRestoreDns(); await winStopService(); setConfig({ enabled: false }); return { ok: false, msg: e.message }; }
}

async function disable() {
  switching = true;
  try { return await disableNow(); } finally { switching = false; misses = 0; }
}
async function disableNow() {
  setConfig({ enabled: false });
  if (MAC) {
    const restore = macRestoreScript();
    const r = await macAdmin(`${restore ? restore + '; ' : ''}/bin/launchctl bootout system/${LABEL} 2>/dev/null; /bin/rm -f ${PLIST}; true`);
    if (!r.ok) { setConfig({ enabled: true }); return { ok: false, msg: /cancel/i.test(r.err) ? 'Cancelled.' : r.err.trim() || 'macOS refused the change.' }; }
    return { ok: true, msg: 'Ad blocker is off. Your previous DNS settings are back.' };
  }
  const r = await winRestoreDns();   // DNS first, so the internet keeps working while the service stops
  await winStopService();
  return r.ok ? { ok: true, msg: 'Ad blocker is off. Your previous DNS settings are back.' } : r;
}

// Installing an update on Windows: the blocker runs from the install folder, so it must stop while the files are
// replaced. Put the normal DNS back first so the internet (and any VPN) keeps working during the update, then switch
// back once the new blocker answers. If it doesn't, DNS stays normal: the internet works and the app shows the problem.
async function pauseForUpdate() {
  if (MAC || !getConfig().enabled) return false;
  await winRestoreDns();
  await ps(`Stop-ScheduledTask -TaskPath ${psq(TASK.path)} -TaskName ${psq(TASK.name)} -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*adblock*dnsd.js*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`);
  return true;
}
async function resumeAfterUpdate({ exe, script }) {
  await winStartService(exe, script);   // also rewrites the launcher in the newest form
  let up = false; for (let i = 0; i < 40 && !up; i++) { await wait(500); up = await probe(53, 800); }
  const b = readJson(file('dns-backup.json'), null);
  if (up && b) await winPointDns(b);
  return up;
}

// What the app shows: on/off, paused, whether the service is alive, list sizes, errors.
// One missed answer (a busy moment, the computer waking up) used to flip the page to "isn't answering"
// and back every few seconds. Now it takes 3 misses in a row (about 6 seconds) to call it broken.
let misses = 0;
async function status() {
  const cfg = getConfig(); const st = readJson(file('status.json'), null);
  const alive = !!(st && Date.now() - st.beat < 15000);
  let answering = false;
  if (cfg.enabled && switching) answering = true;
  else if (cfg.enabled) {
    if (await probe(53, 2000)) misses = 0; else misses++;
    answering = misses < 3;
  } else misses = 0;
  return { enabled: !!cfg.enabled, paused: cfg.pausedUntil > Date.now() ? cfg.pausedUntil : 0, alive, answering, switching, service: st, config: cfg };
}
const stats = () => readJson(file('stats.json'), null);
const log = () => readJson(file('log.json'), []);
const resetStats = () => setConfig({ resetAt: Date.now() });   // the service clears its counters when it sees this

module.exports = { enable, disable, status, stats, log, resetStats, getConfig, setConfig, probe, dataDir, AD, pauseForUpdate, resumeAfterUpdate };
