'use strict';
const { app, BrowserWindow, ipcMain, nativeTheme, shell, screen, Notification, Menu, dialog, clipboard } = require('electron');
const { execFileSync, execFile, spawn } = require('child_process');
const path = require('path');
const fs = require('fs');

const VERSION = require('./package.json').version;
const MAC = process.platform === 'darwin';
const WIN = process.platform === 'win32';
const DEV = process.argv.includes('--dev');
const MODE = process.argv.includes('--installer') ? 'installer' : process.argv.includes('--uninstall') ? 'uninstall' : 'app';
const QUIET = process.argv.includes('--quiet');
const BG = process.argv.includes('--background-scan');   // started by the scheduled scan task / launch agent
const AFTER = process.argv.includes('--after-restart');  // started at sign-in while a "try without it" test is running
const WINDIR = process.env.SystemRoot || 'C:\\Windows';
const SYS32 = path.join(WINDIR, 'System32');
// Portable copy (Watchtower-portable.zip): runs from any folder or USB stick, keeps its data beside it, installs nothing.
const PORTABLE = WIN && !DEV && fs.existsSync(path.join(path.dirname(process.execPath), 'portable.txt'));
if (PORTABLE && !process.env.WT_DATA) process.env.WT_DATA = path.join(path.dirname(process.execPath), 'Data');

app.setAppUserModelId('Watchtower.App');
if (DEV) app.setPath('userData', path.join(app.getPath('temp'), 'watchtower-dev'));
else if (PORTABLE) app.setPath('userData', path.join(path.dirname(process.execPath), 'Data', 'electron'));
if (MODE === 'app' && !app.requestSingleInstanceLock()) { app.quit(); process.exit(0); }
const engine = require('./engine/engine');
const updates = require('./engine/updates');
const space = require('./engine/space');
const dupes = require('./engine/dupes');
const browserext = require('./engine/browserext');
const cleaner = require('./engine/cleaner');
const bg = require('./background');
const update = require('./update');
const installer = WIN && MODE !== 'app' ? require('./installer') : null;
let win = null;

// ------------------------------------------------------------------------------------------------ gates (Windows only)
function isAdmin() {
  if (!WIN) return typeof process.getuid === 'function' && process.getuid() === 0;
  try { execFileSync(path.join(SYS32, 'fltmc.exe'), [], { windowsHide: true, stdio: 'ignore' }); return true; } catch { return false; }
}
function installPath() {
  try {
    const out = execFileSync(path.join(SYS32, 'reg.exe'), ['query', 'HKLM\\SOFTWARE\\Watchtower', '/v', 'InstallPath', '/reg:64'], { windowsHide: true, encoding: 'utf8' });
    const m = out.match(/InstallPath\s+REG_\w+\s+(.+)/); return m ? m[1].trim() : null;
  } catch { return null; }
}
function gate() {
  if (DEV || !WIN || MODE !== 'app') return null;
  if (PORTABLE) return isAdmin() ? null : { kind: 'admin', msg: 'Watchtower needs administrator rights to read services, drivers, Defender settings and other users\' startup items, and to fix what it finds.' };
  const ip = installPath();
  const here = path.dirname(process.execPath);
  if (!ip || !fs.existsSync(path.join(ip, 'Watchtower.exe'))) return { kind: 'setup', msg: 'Watchtower needs to be installed before it can run. Open "Watchtower Setup.exe" and click Install.' };
  if (path.resolve(ip).toLowerCase() !== path.resolve(here).toLowerCase()) return { kind: 'setup', msg: `This copy isn't the installed one. Open Watchtower from the Start menu (installed in ${ip}).`, open: path.join(ip, 'Watchtower.exe') };
  if (!isAdmin()) return { kind: 'admin', msg: 'Watchtower needs administrator rights to read services, drivers, Defender settings and other users\' startup items, and to fix what it finds.' };
  return null;
}

// ------------------------------------------------------------------------------------------------ settings
const SFILE = path.join(engine.DATA, 'settings.json');
const DEFAULTS = {
  deep: true, autoDefender: true, scanOnStart: false, liveOnStart: true, reduceMotion: false, glow: true, notify: true, trusted: [], seenVersion: '',
  theme: 'dark', checkUpdates: true, autoUpdate: true, autoScan: 'off', autoScanTime: '12:00', lastAutoScan: '', tourDone: false,
};
const THEMES = ['dark', 'light', 'system'];
let settings = { ...DEFAULTS };
try { settings = { ...DEFAULTS, ...JSON.parse(fs.readFileSync(SFILE, 'utf8')) }; } catch { /* first run */ }
if (!THEMES.includes(settings.theme)) settings.theme = 'dark';
nativeTheme.themeSource = settings.theme;
function saveSettings() { try { fs.mkdirSync(engine.DATA, { recursive: true }); fs.writeFileSync(SFILE, JSON.stringify(settings, null, 1)); } catch { /* no access */ } }
// Scheduled tasks need a fixed path, so they are only offered in the installed app (and on the Mac).
const CAN_SCHEDULE = !DEV && !PORTABLE;

// ------------------------------------------------------------------------------------------------ "try without it for one restart"
const TFILE = path.join(engine.DATA, 'trials.json');
const trials = () => { try { return JSON.parse(fs.readFileSync(TFILE, 'utf8')); } catch { return []; } };
const saveTrials = (l) => { fs.mkdirSync(engine.DATA, { recursive: true }); fs.writeFileSync(TFILE, JSON.stringify(l, null, 1)); };
// A restart happened if the computer started more than a couple of minutes after the test began.
const restarted = (t) => bg.bootTime() > t.boot + 120000;

// ------------------------------------------------------------------------------------------------ window (glass)
function createWindow(page, query, size) {
  const { width, height } = screen.getPrimaryDisplay().workAreaSize;
  if (!size && DEV && process.env.WT_SIZE) size = process.env.WT_SIZE.split(',').map(Number).concat('dev');   // dev: test a window size
  const w = size ? size[0] : Math.min(1420, width - 60); const h = size ? size[1] : Math.min(900, height - 60);
  const glass = MAC
    // macOS: native vibrancy behind a transparent page, with the real traffic-light buttons.
    ? { titleBarStyle: 'hiddenInset', trafficLightPosition: { x: 16, y: 17 }, vibrancy: 'under-window', visualEffectState: 'active', backgroundColor: '#00000000' }
    // Windows: frameless + transparent is the only acrylic mode that renders on every Windows 11 build
    // (the hidden-titlebar variant turns solid black when focused).
    : { frame: false, transparent: true, backgroundMaterial: 'acrylic', roundedCorners: true };
  win = new BrowserWindow({
    width: w, height: h, minWidth: size ? w : 1040, minHeight: size ? h : 660, resizable: !size, maximizable: !size, show: false,
    title: MODE === 'app' ? 'Watchtower' : MODE === 'uninstall' ? 'Uninstall Watchtower' : 'Watchtower Setup', icon: path.join(__dirname, 'icon.ico'), ...glass,
    webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, sandbox: true, spellcheck: false },
  });
  if (!MAC) win.removeMenu();
  win.webContents.setWindowOpenHandler(({ url }) => { if (/^https:\/\//.test(url)) shell.openExternal(url); return { action: 'deny' }; });
  win.webContents.on('will-navigate', (e) => e.preventDefault());
  win.once('ready-to-show', () => win.show());
  if (WIN) {
    // A real maximize drops the acrylic backdrop, so "maximize" = fill the work area minus 6px.
    win.on('maximize', () => { win.unmaximize(); toggleMax(); });
    win.on('restore', reglass); win.on('show', reglass); win.on('resized', reglass);
  }
  win.on('closed', () => { win = null; engine.stopPerf(); });
  win.loadFile(path.join(__dirname, 'ui', page), { query: { ...query, platform: process.platform } });
  if (DEV && process.env.WT_SHOT) devShots(process.env.WT_SHOT);
}
function reglass() { setTimeout(() => { if (win && !win.isDestroyed()) { win.setBackgroundMaterial('none'); win.setBackgroundMaterial('acrylic'); } }, 120); }
let restoreBounds = null;
function toggleMax() {
  if (!win) return;
  if (MAC) { if (win.isMaximized()) win.unmaximize(); else win.maximize(); return; }
  if (restoreBounds) { win.setBounds(restoreBounds); restoreBounds = null; } else {
    restoreBounds = win.getBounds();
    const wa = screen.getDisplayMatching(restoreBounds).workArea; const m = 6;
    win.setBounds({ x: wa.x + m, y: wa.y + m, width: wa.width - 2 * m, height: wa.height - 2 * m });
  }
  win.webContents.send('wt:max', !!restoreBounds);
  reglass();
}
// Dev only: save a PNG of each page (WT_SHOT=<folder>, WT_PAGES=a,b,c), then quit.
function devShots(dir) {
  win.webContents.once('did-finish-load', async () => {
    const wait = (ms) => new Promise((r) => setTimeout(r, ms));
    fs.mkdirSync(dir, { recursive: true }); await wait(3500);
    const pages = (process.env.WT_PAGES || 'dashboard').split(',');
    for (const p of pages) {
      if (MODE === 'app') await win.webContents.executeJavaScript(`(S.page='${p}', render(), $('#main').scrollTop=${+process.env.WT_SCROLL || 0})`).catch(() => {});
      else { await win.webContents.executeJavaScript("document.body.classList.add('shot')").catch(() => {}); if (p !== 'welcome') await win.webContents.executeJavaScript(`window.__shot && window.__shot('${p}')`).catch(() => {}); }
      await wait(1800);
      fs.writeFileSync(path.join(dir, p + '.png'), (await win.webContents.capturePage()).toPNG());
    }
    app.quit();
  });
}

// ------------------------------------------------------------------------------------------------ IPC
const send = (ch, v) => { if (win && !win.isDestroyed()) win.webContents.send(ch, v); };
const handle = (ch, fn) => ipcMain.handle(ch, async (_e, ...a) => { try { return await fn(...a); } catch (e) { return { ok: false, msg: e.message }; } });
const str = (v) => (typeof v === 'string' ? v : '');

ipcMain.on('wt:win', (_e, cmd) => {
  if (!win) return;
  if (cmd === 'min') win.minimize(); else if (cmd === 'max') toggleMax(); else if (cmd === 'close') win.close();
});
const DEMO = DEV && process.env.WT_DEMO ? JSON.parse(fs.readFileSync(process.env.WT_DEMO, 'utf8')) : null;
handle('wt:info', () => ({ version: VERSION, dev: DEV, portable: PORTABLE, canSchedule: CAN_SCHEDULE || !!DEMO, demoUpdate: DEMO && DEMO.__update, demoTrials: DEMO && DEMO.__trials, demo: !!DEMO, admin: DEMO ? true : isAdmin(), electron: process.versions.electron, data: DEMO ? (MAC ? '~/Library/Application Support/Watchtower' : 'C:\\ProgramData\\Watchtower') : engine.DATA, platform: (DEV && process.env.WT_PLATFORM) || process.platform }));
handle('wt:settings', () => settings);
handle('wt:setSettings', (patch) => {
  const fixed = ['trusted', 'autoScan', 'autoScanTime', 'lastAutoScan'];   // changed through their own calls
  for (const k of Object.keys(DEFAULTS)) if (!fixed.includes(k) && patch && k in patch && typeof patch[k] === typeof DEFAULTS[k]) settings[k] = patch[k];
  if (!THEMES.includes(settings.theme)) settings.theme = 'dark';
  nativeTheme.themeSource = settings.theme;
  saveSettings(); return settings;
});
handle('wt:schedule', async (freq, time) => {
  if (!CAN_SCHEDULE) return { ok: false, msg: PORTABLE ? 'Scheduled scans need the installed version; the portable copy can move, so it never sets anything up on the computer.' : 'Not available in development builds.' };
  freq = ['off', 'daily', 'weekly'].includes(freq) ? freq : 'off';
  time = /^([01]\d|2[0-3]):[0-5]\d$/.test(str(time)) ? time : '12:00';
  const r = await bg.setSchedule(process.execPath, freq, time);
  if (!r.ok) return r;
  settings.autoScan = freq; settings.autoScanTime = time; saveSettings();
  return { ok: true, msg: freq === 'off' ? 'Scheduled scans turned off.' : `Watchtower will scan ${freq === 'daily' ? 'every day' : 'every Monday'} at ${time} and alert you if something new turns up.`, settings };
});

// updates
let updateInfo = null;
async function checkUpdate() {
  const u = await update.check(VERSION);
  if (updateFile && updateFileVersion !== u.version) updateFile = null;   // an even newer version came out: download that one instead
  updateInfo = { ...u, ready: !!haveUpdateFile(), auto: canSelfUpdate() };
  if (updateInfo.available) { send('wt:update', updateInfo); if (settings.autoUpdate) prepareUpdate(); }
  return updateInfo;
}
// The update downloads quietly as soon as it's found, so installing it later takes seconds.
let updateFile = null; let updateFileVersion = ''; let downloading = null; let installing = false;
const canSelfUpdate = () => !PORTABLE && !DEV && (WIN || !!update.macBundle());
// The download sits in the temp folder, which Clean up (or the system) may empty: check it's still there.
const haveUpdateFile = () => { if (updateFile && !fs.existsSync(updateFile)) updateFile = null; return updateFile; };
function prepareUpdate() {
  const u = updateInfo;
  if (!u || !u.available || !u.url || !canSelfUpdate()) return Promise.resolve(null);
  if (haveUpdateFile()) return Promise.resolve(updateFile);
  if (!downloading) {
    downloading = update.download(u, (pct) => send('wt:updateProgress', pct))
      .then((file) => { updateFile = file; updateFileVersion = u.version; updateInfo = { ...updateInfo, ready: true }; send('wt:update', updateInfo); return file; })
      .catch(() => null).finally(() => { downloading = null; });
  }
  return downloading;
}
// Starts the installer. relaunch: open Watchtower again afterwards.
function installNow(file, relaunch) {
  if (installing) return true;
  if (MAC) { installing = update.macInstall(file, relaunch); return installing; }
  // Setup.exe /quiet replaces the installed copy and /relaunch opens it again afterwards.
  // cwd: never the install folder, or Setup can't replace it (Windows won't delete a folder a program stands in).
  const p = spawn(file, relaunch ? ['/quiet', '/relaunch'] : ['/quiet'], { detached: true, stdio: 'ignore', windowsHide: true, cwd: path.dirname(file) });
  p.on('error', () => {}); p.unref(); installing = true; return true;
}
// Closing Watchtower with an update downloaded installs it, so the next start is already the new version.
app.on('before-quit', () => { if (MODE === 'app' && !BG && haveUpdateFile() && settings.autoUpdate && !installing) { try { installNow(updateFile, false); } catch { /* next time */ } } });
setInterval(() => { if (MODE === 'app' && !BG && settings.checkUpdates && !gateInfo && !DEV) checkUpdate().catch(() => {}); }, 6 * 3600e3).unref();
handle('wt:updateInfo', () => updateInfo);
handle('wt:checkUpdate', async () => { const u = await checkUpdate(); return { ok: true, ...u, msg: u.available ? `Watchtower ${u.version} is available.` : `You have the newest version (${VERSION}).` }; });
handle('wt:installUpdate', async () => {
  const u = updateInfo && updateInfo.available ? updateInfo : await checkUpdate();
  if (!u.available) return { ok: false, msg: 'You already have the newest version.' };
  if (PORTABLE || !u.url) { shell.openExternal(u.page); return { ok: true, msg: 'Opened the download page. Replace this folder with the new portable zip.' }; }
  if (!canSelfUpdate()) {   // opened from the disk image, or the portable copy: hand over the file instead
    const file = await update.download(u, (pct) => send('wt:updateProgress', pct));
    await shell.openPath(file); return { ok: true, msg: MAC ? 'Move Watchtower into Applications first, then updates install by themselves. For now, drag the new version into Applications.' : 'Opened the new installer.' };
  }
  const file = haveUpdateFile() || (await prepareUpdate());
  if (!file) return { ok: false, msg: 'The download failed. Check your internet connection and try again.' };
  try { if (!installNow(file, true)) throw new Error('no'); } catch { shell.openPath(file); return { ok: true, msg: MAC ? 'Opened the new version. Drag it into Applications and choose Replace.' : 'Opened the new installer. Click Update to finish.' }; }
  updateFile = null;   // handled: don't run it again on quit
  setTimeout(() => app.quit(), 300);
  return { ok: true, msg: 'Updating. Watchtower reopens in a few seconds.' };
});

// ad blocker (app/adblock): a DNS filter for the whole computer, run in the background by the system
const adblock = require('./adblock/system');
const { CATEGORIES: AB_CATS, UPSTREAMS: AB_UP } = require('./adblock/lists');
function abBlocker() {
  if (PORTABLE) return 'The ad blocker needs the installed version: it keeps running in the background, so it can\'t live on a USB stick.';
  if (DEV && !DEMO) return 'Not available in development builds.';
  if (MAC && !process.execPath.startsWith('/Applications/')) return 'Move Watchtower into your Applications folder first, then open it from there.';
  return '';
}
const domainOk = (d) => /^(\*\.)?([a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}$/i.test(d) && d.length <= 253;
handle('wt:ab:status', async () => {
  if (DEMO && DEMO.__adblock) return { ...DEMO.__adblock.status, blocker: '', cats: AB_CATS.map(({ id, name, desc }) => ({ id, name, desc })), ups: AB_UP.map(({ id, name, desc }) => ({ id, name, desc })) };
  const s = await adblock.status();
  return { ...s, blocker: abBlocker(), cats: AB_CATS.map(({ id, name, desc }) => ({ id, name, desc })), ups: AB_UP.map(({ id, name, desc }) => ({ id, name, desc })) };
});
handle('wt:ab:data', () => {
  if (DEMO && DEMO.__adblock) return { stats: DEMO.__adblock.stats, log: DEMO.__adblock.log };
  return { stats: adblock.stats(), log: adblock.log().slice(-150) };
});
handle('wt:ab:enable', async () => {
  const why = abBlocker(); if (why) return { ok: false, msg: why };
  return adblock.enable({ exe: process.execPath, script: path.join(__dirname, 'adblock', 'dnsd.js') });
});
handle('wt:ab:disable', () => adblock.disable());
handle('wt:ab:reset', () => { adblock.resetStats(); return { ok: true, msg: 'Counters cleared.' }; });
handle('wt:ab:config', (patch = {}) => {
  const c = adblock.getConfig(); const out = {};
  if (patch.categories && typeof patch.categories === 'object') out.categories = { ...c.categories, ...Object.fromEntries(Object.entries(patch.categories).filter(([k, v]) => AB_CATS.some((x) => x.id === k) && typeof v === 'boolean')) };
  if (['strict', 'balanced'].includes(patch.level)) out.level = patch.level;
  if (AB_UP.some((u) => u.id === patch.upstream)) out.upstream = patch.upstream;
  if (typeof patch.pausedUntil === 'number') out.pausedUntil = Math.max(0, Math.min(patch.pausedUntil, Date.now() + 24 * 3600e3));
  for (const k of ['allow', 'block']) if (Array.isArray(patch[k])) out[k] = [...new Set(patch[k].map((d) => String(d).trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '')).filter(domainOk))].slice(0, 2000);
  return { ok: true, config: adblock.setConfig(out) };
});

// "try without it for one restart"
handle('wt:trials', () => {
  // A test whose item was already turned back on from Quarantine is over.
  const live = new Set(engine.disabledList().map((d) => d.id));
  const t = trials().filter((x) => live.has(x.id)); saveTrials(t);
  return t.map((x) => ({ ...x, restarted: restarted(x) }));
});
handle('wt:trial', async (autorunId) => {
  const l = engine.getLast(); const a = l && l.autoruns.find((x) => x.id === str(autorunId));
  if (!a) return { ok: false, msg: 'That startup item is not in the last scan.' };
  const r = await engine.disableAutorun(a);
  if (!r.ok) return r;
  const entry = engine.disabledList()[0];
  saveTrials([{ id: entry.id, label: entry.label, at: new Date().toISOString(), boot: bg.bootTime() }, ...trials()]);
  if (CAN_SCHEDULE) await bg.setAfterRestart(process.execPath, true);
  return { ok: true, msg: `Turned off ${entry.label} for a test. Restart and use your computer as usual; Watchtower will ask afterwards whether everything still works.` };
});
handle('wt:trialDone', async (id, keepOff) => {
  const t = trials().find((x) => x.id === str(id)); if (!t) return { ok: false, msg: 'That test is already finished.' };
  let r = { ok: true, msg: `${t.label} stays off. You can still turn it back on from More › Quarantine.` };
  if (!keepOff) r = await engine.undoDisabled(t.id);
  if (!r.ok) return r;
  if (!keepOff) r.msg = `Turned ${t.label} back on.`;
  const rest = trials().filter((x) => x.id !== t.id); saveTrials(rest);
  if (!rest.length && CAN_SCHEDULE) await bg.setAfterRestart(process.execPath, false);
  return r;
});
handle('wt:last', () => DEMO || engine.getLast());
handle('wt:report', async () => {
  const res = DEMO || engine.getLast(); if (!res) return { ok: false, msg: 'Run a scan first.' };
  const html = require('./engine/report').build(res, { version: VERSION });
  const stamp = new Date().toISOString().slice(0, 10);
  const r = await dialog.showSaveDialog(win, { title: 'Save a private report', defaultPath: path.join(app.getPath('desktop'), `Watchtower report ${stamp}.html`), filters: [{ name: 'Web page', extensions: ['html'] }] });
  if (r.canceled || !r.filePath) return { ok: false, cancelled: true };
  fs.writeFileSync(r.filePath, html, 'utf8'); shell.showItemInFolder(r.filePath);
  return { ok: true, msg: 'Report saved. Personal details were removed; check it before you share it.' };
});
handle('wt:history', () => (DEMO ? DEMO.__history || [] : engine.getHistory()));
handle('wt:scan', async (opts = {}) => {
  const deep = typeof opts.deep === 'boolean' ? opts.deep : settings.deep;
  const res = await engine.scan({ deep, trusted: settings.trusted }, (p) => send('wt:progress', p));
  const bad = res.findings.filter((f) => !f.trusted && (f.sev === 'threat' || f.sev === 'high')).length;
  if (settings.notify && win && !win.isFocused() && Notification.isSupported()) {
    new Notification({ title: 'Watchtower scan finished', body: bad ? `${bad} item(s) need your attention.` : 'Nothing serious found.' }).show();
  }
  return { ok: true, result: res };
});
handle('wt:cancel', () => { engine.cancelScan(); return { ok: true }; });
handle('wt:trust', (id, on) => {
  const s = new Set(settings.trusted); if (on) s.add(str(id)); else s.delete(str(id));
  settings.trusted = [...s]; saveSettings();
  return { ok: true, result: engine.reanalyze(settings.trusted) };
});
handle('wt:fix', (action, id) => engine.fix(str(action), str(id)));
handle('wt:kill', (pid) => engine.kill(pid));
handle('wt:disableAuto', (id) => { const l = engine.getLast(); return engine.disableAutorun(l && l.autoruns.find((a) => a.id === str(id))); });
handle('wt:quarantineFile', (file) => engine.quarantine(str(file), 'Quarantined by hand'));
handle('wt:defender', async (files) => {
  const list = [...new Set((Array.isArray(files) ? files : [files]).filter((f) => typeof f === 'string' && f))].slice(0, 300);
  await Promise.all(list.map((f) => engine.defenderCheck(f).then((r) => send('wt:defenderResult', r))));
  return { ok: true };
});
handle('wt:vt', async (file) => {
  const h = await engine.sha256(str(file));
  shell.openExternal(`https://www.virustotal.com/gui/file/${h}`);
  return { ok: true, msg: `Opened VirusTotal for SHA-256 ${h.slice(0, 16)}…`, sha256: h };
});
handle('wt:reveal', (file) => {
  file = str(file);
  if (fs.existsSync(file)) { shell.showItemInFolder(file); return { ok: true }; }
  const dir = path.dirname(file);
  if (fs.existsSync(dir)) { shell.openPath(dir); return { ok: true, msg: 'The file is gone; opened its folder.' }; }
  return { ok: false, msg: 'Neither the file nor its folder exists any more.' };
});
handle('wt:openDir', (dir) => { dir = str(dir); if (!fs.existsSync(dir)) return { ok: false, msg: 'Folder not found.' }; shell.openPath(dir); return { ok: true }; });
handle('wt:regedit', (key) => engine.regeditJump(str(key)));
const XS = 'x-apple.systempreferences:';
const OPENERS = MAC ? {
  openSecurity: ['uri', XS + 'com.apple.preference.security'], openFileVault: ['uri', XS + 'com.apple.preference.security?FDE'], openFirewall: ['uri', XS + 'com.apple.preference.security?Firewall'],
  openUpdates: ['uri', XS + 'com.apple.preferences.softwareupdate'], openSharing: ['uri', XS + 'com.apple.preferences.sharing'], openUsers: ['uri', XS + 'com.apple.preferences.users'],
  openProfiles: ['uri', XS + 'com.apple.preferences.configurationprofiles'], openLoginItems: ['uri', XS + 'com.apple.LoginItems-Settings.extension'], openStartupApps: ['uri', XS + 'com.apple.LoginItems-Settings.extension'],
  openStorage: ['uri', XS + 'com.apple.settings.Storage'], openWifi: ['uri', XS + 'com.apple.wifi-settings-extension'], openFDA: ['uri', XS + 'com.apple.preference.security?Privacy_AllFiles'], openBackup: ['uri', XS + 'com.apple.Time-Machine-Settings.extension'], openBattery: ['uri', XS + 'com.apple.Battery-Settings.extension'], openPower: ['uri', XS + 'com.apple.preference.battery'],
  openPrivacyCam: ['uri', XS + 'com.apple.preference.security?Privacy_Camera'], openPrivacyMic: ['uri', XS + 'com.apple.preference.security?Privacy_Microphone'], openPrivacyLoc: ['uri', XS + 'com.apple.preference.security?Privacy_LocationServices'],
  openActivity: ['path', ['/System/Applications/Utilities/Activity Monitor.app', '/Applications/Utilities/Activity Monitor.app']],
  openKeychain: ['path', ['/System/Applications/Utilities/Keychain Access.app', '/System/Library/CoreServices/Applications/Keychain Access.app']], openApps: ['path', ['/Applications']],
} : {
  openSecurity: ['uri', 'windowsdefender:'], openFirewall: ['mmc', 'wf.msc'], openServices: ['mmc', 'services.msc'], openTasks: ['mmc', 'taskschd.msc'],
  openUsers: ['uri', 'ms-settings:otherusers'], openWifi: ['uri', 'ms-settings:network-wifi'], openCerts: ['mmc', 'certlm.msc'], openPower: ['uri', 'ms-settings:powersleep'], openBackup: ['uri', 'ms-settings:backup'], openBattery: ['uri', 'ms-settings:batterysaver'], openStartupApps: ['uri', 'ms-settings:startupapps'],
  openPrivacyCam: ['uri', 'ms-settings:privacy-webcam'], openPrivacyMic: ['uri', 'ms-settings:privacy-microphone'], openPrivacyLoc: ['uri', 'ms-settings:privacy-location'], openStorage: ['uri', 'ms-settings:storagesense'],
  openGaming: ['uri', 'ms-settings:gaming-gamemode'], openGraphics: ['uri', 'ms-settings:display-advancedgraphics'], openApps: ['uri', 'ms-settings:appsfeatures'],
  openUpdates: ['uri', 'ms-settings:windowsupdate'], openActivity: ['path', [path.join(SYS32, 'Taskmgr.exe')]], openUAC: ['path', [path.join(SYS32, 'UserAccountControlSettings.exe')]],
};
handle('wt:open', (what) => {
  const o = OPENERS[str(what)]; if (!o) return { ok: false, msg: 'Not available on this system.' };
  if (o[0] === 'uri') shell.openExternal(o[1]);
  else if (o[0] === 'path') { const p = o[1].find((x) => fs.existsSync(x)); if (!p) return { ok: false, msg: 'Not found.' }; shell.openPath(p); }
  else spawn(path.join(SYS32, 'mmc.exe'), [path.join(SYS32, o[1])], { detached: true, stdio: 'ignore' }).unref();
  return { ok: true };
});
handle('wt:mp', async (kind, type) => {
  if (!WIN) return { ok: false, msg: 'Microsoft Defender is only on Windows.' };
  if (kind === 'scan') { if (!['quick', 'full', 'offline'].includes(type)) return { ok: false, msg: 'Bad scan type.' }; return engine.act('mp-scan', { type }); }
  if (kind === 'update') return engine.act('sig-update', {});
  if (kind === 'remove') return engine.act('threats-remove', {});
  if (kind === 'status') return engine.act('mp-status', {});
  return { ok: false, msg: 'Unknown Defender action.' };
});
handle('wt:clean', () => engine.cleanJunk());
handle('wt:cleanList', () => (DEMO ? DEMO.__cleanList || { ok: true, items: [] } : cleaner.list(engine.PS)));
let cleaning = false;
handle('wt:cleanRun', async (ids) => {
  if (DEMO) return { ok: true, results: [], freed: 0 };
  if (cleaning) return { ok: false, msg: 'Already cleaning.' };
  cleaning = true; try { return await cleaner.clean(Array.isArray(ids) ? ids.map(String) : [], engine.PS, { trash: (p) => shell.trashItem(p) }); } finally { cleaning = false; }
});
handle('wt:quarantine', () => ({ items: engine.quarantineList(), disabled: engine.disabledList() }));
handle('wt:restore', (id) => engine.restore(str(id)));
handle('wt:deleteQ', (id) => engine.deleteQuarantined(str(id)));
handle('wt:undo', (id) => engine.undoDisabled(str(id)));
handle('wt:uninstall', async (name) => {
  if (MAC) {
    const a = engine.getLast() && engine.getLast().installed.find((x) => x.name === str(name));
    if (!a || !/\.app$/.test(a.location)) return { ok: false, msg: 'App not found.' };
    await shell.trashItem(a.location); return { ok: true, msg: `Moved ${a.name} to the Trash.` };
  }
  return engine.uninstall(str(name));
});
let measuring = null;
handle('wt:space', () => {
  if (DEMO) return DEMO.__space || { ok: false, msg: 'Not in demo mode.' };
  if (!measuring) measuring = space.measure(engine.ps).finally(() => { measuring = null; });
  return measuring;
});
let findingDupes = null;
// Browser extension: download it from the latest release, keep it in a folder that stays put, open the browser's extensions page.
const EXT_BASE = () => app.getPath('userData');
handle('wt:ext:status', () => browserext.status(EXT_BASE()));
handle('wt:ext:get', (target) => browserext.download(EXT_BASE(), str(target)));
handle('wt:ext:open', (id) => browserext.openPage(str(id)));
handle('wt:ext:folder', (target) => { const d = browserext.folder(EXT_BASE(), str(target)); if (!fs.existsSync(d)) return { ok: false, msg: 'Get the extension first.' }; shell.openPath(d); return { ok: true }; });
handle('wt:copy', (text) => { clipboard.writeText(str(text).slice(0, 4000)); return { ok: true, msg: 'Copied.' }; });
handle('wt:dupes', () => {
  if (DEMO) return DEMO.__dupes || { ok: true, groups: [], wasted: 0, count: 0, scanned: 0 };
  if (!findingDupes) findingDupes = dupes.find().catch((e) => ({ ok: false, msg: 'Could not look for duplicates: ' + e.message })).finally(() => { findingDupes = null; });
  return findingDupes;
});
handle('wt:trashItem', async (p) => {
  p = str(p); if (!space.canTrash(p)) return { ok: false, msg: 'Watchtower only moves your own files and folders to the ' + (MAC ? 'Trash' : 'Recycle Bin') + '.' };
  if (!fs.existsSync(p)) return { ok: false, msg: 'It\'s already gone.' };
  await shell.trashItem(p); return { ok: true, msg: 'Moved to the ' + (MAC ? 'Trash' : 'Recycle Bin') + '. You can put it back from there until you empty it.' };
});
handle('wt:emptyTrash', () => new Promise((resolve) => {
  const done = (err) => resolve(err ? { ok: false, msg: 'Couldn\'t empty the ' + (MAC ? 'Trash' : 'Recycle Bin') + '. Try from ' + (MAC ? 'Finder' : 'its icon on the desktop') + '.' } : { ok: true, msg: (MAC ? 'Trash' : 'Recycle Bin') + ' emptied.' });
  if (MAC) execFile('/usr/bin/osascript', ['-e', 'tell application "Finder" to empty trash'], { timeout: 120000 }, done);
  else execFile(engine.PS, ['-NoProfile', '-NonInteractive', '-Command', 'Clear-RecycleBin -Force -ErrorAction SilentlyContinue'], { windowsHide: true, timeout: 120000 }, () => done(null));
}));
let upgrading = false;
handle('wt:outdated', () => (DEMO ? { ok: true, apps: DEMO.__outdated || [], at: Date.now() } : updates.outdated()));
handle('wt:upgrade', async (id) => {
  if (DEMO) return { ok: true, msg: 'Updated.' };
  if (upgrading) return { ok: false, msg: 'Another app is still updating. Wait for it to finish.' };
  upgrading = true; try { return await updates.upgrade(str(id)); } finally { upgrading = false; }
});
handle('wt:icon', async (p) => {
  p = str(p);
  if (!(MAC ? /\.app$|^\//.test(p) : /\.(exe|dll|lnk)$/i.test(p)) || !fs.existsSync(p)) return null;
  try { return (await app.getFileIcon(p, { size: 'normal' })).toDataURL(); } catch { return null; }
});
handle('wt:perf', (on) => { if (on) engine.startPerf((s) => send('wt:perfSample', s)); else engine.stopPerf(); return { ok: true }; });
handle('wt:gate', () => gateInfo);
handle('wt:elevate', () => {
  const args = DEV ? ['--dev'] : [];
  const cmd = `Start-Process -FilePath '${process.execPath.replace(/'/g, "''")}'${args.length ? ` -ArgumentList '${args.join(' ')}'` : ''} -Verb RunAs`;
  try {
    execFileSync(engine.PS, ['-NoProfile', '-Command', cmd], { windowsHide: true, stdio: 'ignore' });
    app.releaseSingleInstanceLock(); setTimeout(() => app.quit(), 200); return { ok: true };
  } catch { return { ok: false, msg: 'Administrator rights were not granted.' }; }
});
handle('wt:launch', (p) => { if (gateInfo && gateInfo.open && str(p) === gateInfo.open) { spawn(p, [], { detached: true, stdio: 'ignore' }).unref(); setTimeout(() => app.quit(), 200); } return { ok: true }; });

// installer / uninstaller (Windows)
let installedExe = null;
handle('wt:instInfo', async () => { const i = installer ? await installer.info(app.getPath('desktop')) : { version: VERSION, target: '', installed: null }; if (DEV && process.env.WT_FRESH) { i.installed = null; i.desktop = true; } return i; });
handle('wt:instRun', async (mode, opts = {}) => {
  if (!installer) return { ok: false, msg: 'Setup only runs on Windows.' };
  const say = (pct, msg) => send('wt:instProgress', { pct, msg });
  const o = { desktop: !!opts.desktop, removeData: !!opts.removeData, desktopDir: app.getPath('desktop') };
  const r = mode === 'uninstall' ? await installer.uninstall(o, say) : await installer.install(o, say);
  if (r.exe) installedExe = r.exe;
  return r;
});
handle('wt:instLaunch', () => {
  if (!installedExe) return { ok: false };
  spawn(installedExe, [], { detached: true, stdio: 'ignore', cwd: path.dirname(installedExe) }).unref();
  setTimeout(() => app.quit(), 300); return { ok: true };
});

// ------------------------------------------------------------------------------------------------ start
let gateInfo = null;
app.on('second-instance', (_e, argv) => {
  if (argv.includes('--background-scan')) { send('wt:autoScan'); return; }   // already open: scan in the open window, don't pop it up
  if (win) { if (win.isMinimized()) win.restore(); win.show(); win.focus(); } else if (app.isReady() && MODE === 'app') openMain();
});
function openMain() {
  if (MAC && app.dock) app.dock.show();
  if (win) { win.show(); win.focus(); return; }
  gateInfo = gate();
  createWindow(gateInfo ? 'gate.html' : 'index.html', gateInfo ? { kind: gateInfo.kind } : {});
  if (!gateInfo && !DEV && settings.checkUpdates) setTimeout(() => checkUpdate().catch(() => {}), 6000);
}

// Scheduled scan: no window. Scans, compares with the previous scan and only speaks up when something new and worth a look turned up.
async function backgroundScan() {
  if (MAC && app.dock) app.dock.hide();
  if (gate()) { app.quit(); return; }
  const prev = engine.getLast(); const known = new Set(((prev && prev.findings) || []).map((f) => f.id));
  let res;
  try { res = await engine.scan({ deep: settings.deep, trusted: settings.trusted }, () => {}); } catch { app.quit(); return; }
  settings.lastAutoScan = new Date().toISOString(); saveSettings();
  const fresh = res.findings.filter((f) => !f.trusted && !known.has(f.id) && ['threat', 'high', 'medium'].includes(f.sev));
  const worst = fresh.find((f) => f.sev === 'threat') || fresh.find((f) => f.sev === 'high') || fresh[0];
  const added = (res.changes || []).filter((c) => c.type === 'added' && ['Admin account', 'Root certificate', 'Startup', 'Extension'].includes(c.area));
  // Only a warning sign that wasn't there last time; a known one would otherwise alert on every scan.
  const badChecks = (w) => new Set(((w && w.checks) || []).filter((c) => c.level === 'bad').map((c) => c.name));
  const before = badChecks(prev && prev.watch);
  const spy = [...badChecks(res.watch)].some((n) => !before.has(n));
  if (DEV) console.log('[background scan]', JSON.stringify({ fresh: fresh.map((f) => f.key || f.title), added: added.map((c) => c.area + ': ' + c.name), spy }));
  if ((!fresh.length && !added.length && !spy) || !settings.notify || !Notification.isSupported()) { app.quit(); return; }
  const title = worst && (worst.sev === 'threat' || worst.sev === 'high') ? 'Watchtower found something that needs a look' : spy ? 'Watchtower: signs that someone may be watching' : 'Watchtower: something changed on this computer';
  const parts = [];
  if (fresh.length) parts.push(fresh.length === 1 ? worst.title : `${fresh.length} new findings, including: ${worst.title}`);
  if (added.length) parts.push(`New since the last scan: ${added.slice(0, 3).map((c) => `${c.area.toLowerCase()} "${c.name}"`).join(', ')}${added.length > 3 ? '…' : ''}`);
  if (spy && !fresh.length) parts.push('Open "Am I being watched?" for details.');
  const n = new Notification({ title, body: parts.join('\n').slice(0, 250) });
  n.on('click', () => openMain());
  n.show();
  // Keep running a while so the alert can still be clicked, then leave quietly if it wasn't.
  setTimeout(() => { if (!win) app.quit(); }, 15 * 60 * 1000);
}

// At sign-in while a "try without it" test is running: open only once the computer really has restarted.
async function afterRestart() {
  const live = new Set(engine.disabledList().map((d) => d.id));
  const t = trials().filter((x) => live.has(x.id)); saveTrials(t);
  if (!t.length) { await bg.setAfterRestart(process.execPath, false); app.quit(); return; }
  if (!t.some(restarted)) { app.quit(); return; }
  openMain();
}

app.whenReady().then(async () => {
  if (MAC) Menu.setApplicationMenu(Menu.buildFromTemplate([{ role: 'appMenu' }, { role: 'editMenu' }, { role: 'viewMenu' }, { role: 'windowMenu' }]));
  if (MODE !== 'app') {
    if (QUIET && installer) {
      const o = { desktop: true, removeData: false, desktopDir: app.getPath('desktop') };
      try {
        if (MODE === 'uninstall') await installer.uninstall(o, () => {});
        else {
          const r = await installer.install(o, () => {});
          // An update started from inside Watchtower asks to be reopened when it's done.
          if (process.argv.includes('--relaunch') && r.exe) spawn(r.exe, [], { detached: true, stdio: 'ignore', cwd: path.dirname(r.exe) }).unref();
        }
        app.exit(0);
      } catch (e) {
        console.error(e.message);
        let dnsNote = '';
        if (MODE === 'installer') {
          // The ad blocker ran from the files that were just removed. Put the normal DNS back so the internet keeps working.
          try { if (adblock.getConfig().enabled) { await adblock.disable(); dnsNote = '\n\nThe ad blocker was turned off and your normal internet settings were put back. Turn it on again after installing.'; } } catch { /* not set up */ }
          dialog.showErrorBox('Watchtower could not finish updating', `${e.message}\n\nRun Watchtower-Setup.exe again from the Releases page on GitHub.${dnsNote}`);
        }
        app.exit(1);
      }
      return;
    }
    createWindow('installer.html', { mode: MODE }, [720, 500]);
    return;
  }
  if (BG) return backgroundScan();
  if (AFTER) return afterRestart();
  openMain();
});
app.on('window-all-closed', () => app.quit());
app.on('will-quit', () => { engine.stopPerf(); engine.cancelScan(); });
