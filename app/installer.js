'use strict';
// Windows install / uninstall, run by Watchtower.exe itself in --installer / --uninstall mode (always elevated).
// Setup.exe only unpacks the app to a temp folder and starts it with --installer.
const { execFile, spawn } = require('child_process');
const fs = require('fs');
const path = require('path');

const VERSION = require('./package.json').version;
const WINDIR = process.env.SystemRoot || 'C:\\Windows';
const SYS32 = path.join(WINDIR, 'System32');
const PS = path.join(SYS32, 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const REG = path.join(SYS32, 'reg.exe');
const TARGET = path.join(process.env.ProgramW6432 || process.env.ProgramFiles || 'C:\\Program Files', 'Watchtower');
const OLD_USER = path.join(process.env.LOCALAPPDATA || '', 'Programs', 'Watchtower');
const START_LNK = path.join(process.env.ProgramData || 'C:\\ProgramData', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Watchtower.lnk');
const OLD_START_LNK = path.join(process.env.APPDATA || '', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Watchtower.lnk');
const DATA = path.join(process.env.ProgramData || 'C:\\ProgramData', 'Watchtower');
const KEY = 'HKLM\\SOFTWARE\\Watchtower';
const UKEY = 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Watchtower';

const run = (exe, args, timeout = 60000) => new Promise((resolve) => execFile(exe, args, { windowsHide: true, timeout }, (err, out, e) => resolve({ code: err ? (err.code || -1) : 0, out: String(out || ''), err: String(e || '') })));
const ps = (script) => run(PS, ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script], 120000);
const psq = (s) => "'" + String(s).replace(/'/g, "''") + "'";
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const exists = (p) => { try { fs.accessSync(p); return true; } catch { return false; } };

async function regGet(key, name) {
  const r = await run(REG, ['query', key, '/v', name, '/reg:64']);
  const m = r.out.match(new RegExp(name + '\\s+REG_\\w+\\s+(.+)'));
  return m ? m[1].trim() : null;
}
const regSet = (key, name, val, type = 'REG_SZ') => run(REG, ['add', key, '/v', name, '/t', type, '/d', String(val), '/f', '/reg:64']);

async function info(desktopDir) {
  const installed = await regGet(KEY, 'Version');
  return { version: VERSION, target: TARGET, installed, desktop: exists(path.join(desktopDir, 'Watchtower.lnk')) || !installed, oldUser: exists(OLD_USER) };
}

// End everything running from (or running scripts from) these folders, except us and our parent (Setup).
async function stopIn(dirs) {
  const conds = dirs.map((d) => `($_.ExecutablePath -like ${psq(d + '\\*')} -or $_.CommandLine -like ${psq('*' + d + '\\*')})`).join(' -or ');
  await ps(`Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne ${process.pid} -and $_.ProcessId -ne ${process.ppid} -and (${conds}) } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`);
  await wait(700);
}
async function rmrf(dir) {
  for (let i = 0; i < 6; i++) {
    try { fs.rmSync(dir, { recursive: true, force: true }); if (!exists(dir)) return; } catch { /* locked */ }
    await wait(800);
  }
  if (exists(dir)) throw new Error(`Could not remove ${dir}. Close any window that has it open and try again.`);
}
// Empties a folder. If only the empty folder itself stays (some program has it as its current folder),
// that's fine: the new files go into it.
async function emptyDir(dir) {
  for (let i = 0; i < 6; i++) {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* the folder itself may be held open */ }
    let left = []; try { left = fs.readdirSync(dir); } catch { return; }   // gone completely
    if (!left.length) return;
    for (const n of left) { try { fs.rmSync(path.join(dir, n), { recursive: true, force: true }); } catch { /* locked */ } }
    await wait(800);
  }
  if (exists(dir) && fs.readdirSync(dir).length) throw new Error(`Could not remove the old files in ${dir}. Close any window that has it open and try again.`);
}
function listFiles(dir) {
  const out = []; const st = [dir];
  while (st.length) { const d = st.pop(); for (const e of fs.readdirSync(d, { withFileTypes: true })) { const f = path.join(d, e.name); if (e.isDirectory()) st.push(f); else out.push(f); } }
  return out;
}
// Electron writes the shortcut with Watchtower's app ID, which Windows needs before it shows Watchtower's alerts.
async function shortcut(lnk, target) {
  fs.mkdirSync(path.dirname(lnk), { recursive: true });
  const ok = require('electron').shell.writeShortcutLink(lnk, exists(lnk) ? 'replace' : 'create', { target, cwd: path.dirname(target), icon: target, iconIndex: 0, description: 'Security and speed scanner', appUserModelId: 'Watchtower.App' });
  if (!ok) throw new Error('Could not create the shortcut ' + lnk);
}

async function install({ desktop = true, desktopDir }, say) {
  const src = path.dirname(process.execPath);
  if (path.resolve(src).toLowerCase() === path.resolve(TARGET).toLowerCase()) throw new Error('Run Watchtower Setup to install or update.');
  // The ad blocker runs from the install folder. Hand DNS back to Windows first, so the internet and any VPN
  // keep working while the files are replaced, instead of every lookup failing until the new blocker starts.
  let abWasOn = false;
  say(2, 'Pausing the ad blocker');
  try { abWasOn = await require('./adblock/system').pauseForUpdate(); } catch { /* not set up */ }
  say(4, 'Closing Watchtower if it is open');
  await stopIn([TARGET, OLD_USER]);

  say(10, 'Removing the previous version');
  if (exists(TARGET)) await emptyDir(TARGET);

  const files = listFiles(src); let done = 0; let last = 0;
  for (const f of files) {
    const dst = path.join(TARGET, path.relative(src, f));
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    await fs.promises.copyFile(f, dst);
    done++;
    const pct = 12 + Math.round((done / files.length) * 70);
    if (pct !== last) { last = pct; say(pct, `Copying files (${done} of ${files.length})`); }
  }

  say(84, 'Registering with Windows');
  const exe = path.join(TARGET, 'Watchtower.exe');
  let size = 0; for (const f of listFiles(TARGET)) { try { size += fs.statSync(f).size; } catch { /* gone */ } }
  await regSet(KEY, 'InstallPath', TARGET); await regSet(KEY, 'Version', VERSION);
  for (const [n, v, t] of [['DisplayName', 'Watchtower'], ['DisplayVersion', VERSION], ['Publisher', 'darkwinterr'], ['DisplayIcon', exe], ['InstallLocation', TARGET],
    ['UninstallString', `"${exe}" --uninstall`], ['QuietUninstallString', `"${exe}" --uninstall --quiet`], ['URLInfoAbout', 'https://github.com/darkwinterr/watchtower'],
    ['NoModify', 1, 'REG_DWORD'], ['NoRepair', 1, 'REG_DWORD'], ['EstimatedSize', Math.round(size / 1024), 'REG_DWORD']]) await regSet(UKEY, n, v, t);

  say(90, 'Adding shortcuts');
  await shortcut(START_LNK, exe);
  const deskLnk = path.join(desktopDir, 'Watchtower.lnk');
  if (desktop) await shortcut(deskLnk, exe); else fs.rmSync(deskLnk, { force: true });

  // The ad blocker's background service was stopped with the old files; start it again from the new ones,
  // and only point DNS back at it once it answers.
  if (abWasOn) {
    say(92, 'Turning the ad blocker back on');
    try { await require('./adblock/system').resumeAfterUpdate({ exe, script: path.join(TARGET, 'resources', 'app', 'adblock', 'dnsd.js') }); } catch { /* the app shows it isn't answering */ }
  }

  say(95, 'Cleaning up older versions');
  fs.rmSync(OLD_START_LNK, { force: true });
  if (exists(OLD_USER)) { try { await rmrf(OLD_USER); } catch { /* not important */ } }
  say(100, 'Done');
  return { ok: true, exe };
}

async function uninstall({ removeData = false, desktopDir }, say) {
  const here = path.dirname(process.execPath);
  const ip = await regGet(KEY, 'InstallPath');
  const target = ip || here;
  if (!/\\Watchtower$/i.test(target)) throw new Error('Unexpected install folder: ' + target);
  say(5, 'Turning off the ad blocker and restoring DNS settings');
  try { if (require('./adblock/system').getConfig().enabled) await require('./adblock/system').disable(); } catch { /* not set up */ }
  say(10, 'Closing Watchtower');
  await stopIn([target]);
  say(35, 'Removing shortcuts');
  fs.rmSync(START_LNK, { force: true }); fs.rmSync(path.join(desktopDir, 'Watchtower.lnk'), { force: true }); fs.rmSync(OLD_START_LNK, { force: true });
  say(45, 'Removing scheduled scans');
  for (const t of ['Watchtower\\Scheduled scan', 'Watchtower\\After restart check']) await run(path.join(SYS32, 'schtasks.exe'), ['/Delete', '/TN', t, '/F']);
  say(55, 'Removing registry entries');
  await run(REG, ['delete', KEY, '/f', '/reg:64']); await run(REG, ['delete', UKEY, '/f', '/reg:64']);
  if (removeData) { say(70, 'Deleting scan history and quarantine'); try { fs.rmSync(DATA, { recursive: true, force: true }); } catch { /* in use */ } }
  say(85, 'Removing files');
  // We are running from the folder, so a detached cmd deletes it a moment after we quit.
  const cmd = `ping -n 4 127.0.0.1 >nul & rmdir /s /q "${target}" & if exist "${target}" (ping -n 4 127.0.0.1 >nul & rmdir /s /q "${target}")`;
  spawn(path.join(SYS32, 'cmd.exe'), ['/d', '/c', cmd], { detached: true, stdio: 'ignore', windowsHide: true, cwd: SYS32 }).unref();
  say(100, 'Done');
  return { ok: true };
}

module.exports = { info, install, uninstall, TARGET };
