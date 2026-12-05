'use strict';
const { app, BrowserWindow, ipcMain, nativeTheme, shell, screen, Notification, Menu, dialog } = require('electron');
const { execFileSync, spawn } = require('child_process');
const path = require('path');
const fs = require('fs');

const VERSION = require('./package.json').version;
const MAC = process.platform === 'darwin';
const WIN = process.platform === 'win32';
const DEV = process.argv.includes('--dev');
const MODE = process.argv.includes('--installer') ? 'installer' : process.argv.includes('--uninstall') ? 'uninstall' : 'app';
const QUIET = process.argv.includes('--quiet');
const WINDIR = process.env.SystemRoot || 'C:\\Windows';
const SYS32 = path.join(WINDIR, 'System32');
// Portable copy (Watchtower-portable.zip): runs from any folder or USB stick, keeps its data beside it, installs nothing.
const PORTABLE = WIN && !DEV && fs.existsSync(path.join(path.dirname(process.execPath), 'portable.txt'));
if (PORTABLE && !process.env.WT_DATA) process.env.WT_DATA = path.join(path.dirname(process.execPath), 'Data');

app.setAppUserModelId('Watchtower.App');
if (DEV) app.setPath('userData', path.join(app.getPath('temp'), 'watchtower-dev'));
else if (PORTABLE) app.setPath('userData', path.join(path.dirname(process.execPath), 'Data', 'electron'));
if (MODE === 'app' && !app.requestSingleInstanceLock()) { app.quit(); process.exit(0); }
nativeTheme.themeSource = 'dark';

const engine = require('./engine/engine');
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
const DEFAULTS = { deep: true, autoDefender: true, scanOnStart: false, liveOnStart: true, reduceMotion: false, glow: true, notify: true, trusted: [], seenVersion: '' };
let settings = { ...DEFAULTS };
try { settings = { ...DEFAULTS, ...JSON.parse(fs.readFileSync(SFILE, 'utf8')) }; } catch { /* first run */ }
function saveSettings() { try { fs.mkdirSync(engine.DATA, { recursive: true }); fs.writeFileSync(SFILE, JSON.stringify(settings, null, 1)); } catch { /* no access */ } }

// ------------------------------------------------------------------------------------------------ window (glass)
function createWindow(page, query, size) {
  const { width, height } = screen.getPrimaryDisplay().workAreaSize;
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
      if (MODE === 'app') await win.webContents.executeJavaScript(`(S.page='${p}', render(), $('#main').scrollTop=0)`).catch(() => {});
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
handle('wt:info', () => ({ version: VERSION, dev: DEV, portable: PORTABLE, demo: !!DEMO, admin: isAdmin(), electron: process.versions.electron, data: engine.DATA, platform: (DEV && process.env.WT_PLATFORM) || process.platform }));
handle('wt:settings', () => settings);
handle('wt:setSettings', (patch) => {
  for (const k of Object.keys(DEFAULTS)) if (k !== 'trusted' && patch && k in patch && typeof patch[k] === typeof DEFAULTS[k]) settings[k] = patch[k];
  saveSettings(); return settings;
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
  openStorage: ['uri', XS + 'com.apple.settings.Storage'], openPower: ['uri', XS + 'com.apple.preference.battery'],
  openPrivacyCam: ['uri', XS + 'com.apple.preference.security?Privacy_Camera'], openPrivacyMic: ['uri', XS + 'com.apple.preference.security?Privacy_Microphone'], openPrivacyLoc: ['uri', XS + 'com.apple.preference.security?Privacy_LocationServices'],
  openKeychain: ['path', ['/System/Applications/Utilities/Keychain Access.app', '/System/Library/CoreServices/Applications/Keychain Access.app']], openApps: ['path', ['/Applications']],
} : {
  openSecurity: ['uri', 'windowsdefender:'], openFirewall: ['mmc', 'wf.msc'], openServices: ['mmc', 'services.msc'], openTasks: ['mmc', 'taskschd.msc'],
  openUsers: ['uri', 'ms-settings:otherusers'], openCerts: ['mmc', 'certlm.msc'], openPower: ['uri', 'ms-settings:powersleep'], openStartupApps: ['uri', 'ms-settings:startupapps'],
  openPrivacyCam: ['uri', 'ms-settings:privacy-webcam'], openPrivacyMic: ['uri', 'ms-settings:privacy-microphone'], openPrivacyLoc: ['uri', 'ms-settings:privacy-location'], openStorage: ['uri', 'ms-settings:storagesense'],
  openGaming: ['uri', 'ms-settings:gaming-gamemode'], openGraphics: ['uri', 'ms-settings:display-advancedgraphics'], openApps: ['uri', 'ms-settings:appsfeatures'],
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
app.on('second-instance', () => { if (win) { if (win.isMinimized()) win.restore(); win.focus(); } });
app.whenReady().then(async () => {
  if (MAC) Menu.setApplicationMenu(Menu.buildFromTemplate([{ role: 'appMenu' }, { role: 'editMenu' }, { role: 'viewMenu' }, { role: 'windowMenu' }]));
  if (MODE !== 'app') {
    if (QUIET && installer) {
      const o = { desktop: true, removeData: false, desktopDir: app.getPath('desktop') };
      try { if (MODE === 'uninstall') await installer.uninstall(o, () => {}); else await installer.install(o, () => {}); app.exit(0); } catch (e) { console.error(e.message); app.exit(1); }
      return;
    }
    createWindow('installer.html', { mode: MODE }, [720, 500]);
    return;
  }
  gateInfo = gate();
  createWindow(gateInfo ? 'gate.html' : 'index.html', gateInfo ? { kind: gateInfo.kind } : {});
});
app.on('window-all-closed', () => app.quit());
app.on('will-quit', () => { engine.stopPerf(); engine.cancelScan(); });
