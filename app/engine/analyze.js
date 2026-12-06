'use strict';
// Turns the raw facts from collect.ps1 into findings. Every rule states *why* it fired,
// and the severity reflects how strong the evidence is, not how scary the topic sounds.
const crypto = require('crypto');
const path = require('path');
const wifi = require('./wifi');

const SEV_ORDER = { threat: 0, high: 1, medium: 2, low: 3, info: 4 };

// Commercial stalkerware / well-known remote-access trojans that usually keep their own names.
const SPY_NAMES = ['mspy', 'flexispy', 'spyrix', 'refog', 'kidlogger', 'ardamax', 'hoverwatch', 'spytech', 'webwatcher',
  'realtime-spy', 'spyagent', 'spyera', 'cocospy', 'spyzie', 'xnspy', 'thetruthspy', 'kidsguard', 'clevguard', 'eyezy', 'umobix',
  'netbus', 'darkcomet', 'njrat', 'remcos', 'nanocore', 'asyncrat', 'dcrat', 'xworm', 'quasarrat', 'orcusrat', 'venomrat',
  'warzonerat', 'netwire', 'poisonivy', 'blackshades', 'bifrost', 'gh0st', 'agenttesla', 'revengerat', 'limerat', 'bitrat'];
const REMOTE_TOOLS = [['anydesk', 'AnyDesk'], ['teamviewer', 'TeamViewer'], ['rustdesk', 'RustDesk'], ['ultraviewer', 'UltraViewer'],
  ['screenconnect', 'ScreenConnect'], ['connectwise', 'ConnectWise Control'], ['splashtop', 'Splashtop'], ['logmein', 'LogMeIn'],
  ['ammyy', 'Ammyy Admin'], ['supremo', 'Supremo'], ['radmin', 'Radmin'], ['tvnserver', 'TightVNC'], ['winvnc', 'VNC server'],
  ['vncserver', 'VNC server'], ['ultravnc', 'UltraVNC'], ['dwagent', 'DWService'], ['rutserv', 'Remote Utilities'],
  ['rfusclient', 'Remote Utilities'], ['meshagent', 'MeshCentral agent'], ['client32.exe', 'NetSupport Manager'],
  ['ateraagent', 'Atera'], ['remoting_host', 'Chrome Remote Desktop'], ['zohoassist', 'Zoho Assist'], ['getscreen', 'Getscreen.me'],
  ['action1', 'Action1'], ['level.exe', 'Level RMM'], ['simplehelp', 'SimpleHelp'], ['remotepc', 'RemotePC']];
const EVIL_CMD = [
  [/\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{24,}/i, 'runs a scrambled (Base64-encoded) PowerShell command'],
  [/downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\s|start-bitstransfer|net\.webclient/i, 'downloads code from the internet'],
  [/\biex\b|invoke-expression/i, 'runs code that is built at runtime'],
  [/frombase64string/i, 'decodes hidden (Base64) data'],
  [/certutil(\.exe)?\s.*(-urlcache|-decode)/i, 'abuses certutil to download or decode files'],
  [/bitsadmin(\.exe)?\s+\/transfer/i, 'abuses bitsadmin to download files'],
  [/mshta(\.exe)?\s+["']?(https?:|vbscript:|javascript:)/i, 'runs a remote or inline script through mshta'],
  [/regsvr32(\.exe)?\s.*\/i:https?:/i, 'loads code from the web through regsvr32'],
  [/rundll32(\.exe)?\s.*javascript:/i, 'runs JavaScript through rundll32'],
];
// Weak signals: many legitimate installers and admin tools use these, so they never raise a finding on their own.
const WEAK_CMD = /-ep\s+bypass|-executionpolicy\s+bypass|-w(indowstyle)?\s+h(idden)?\b/i;
const ODD_PORTS = { 4444: 'Metasploit default', 1337: 'common backdoor port', 31337: 'common backdoor port', 6667: 'IRC (old botnet channel)',
  1604: 'DarkComet default', 8808: 'AsyncRAT default', 2404: 'Remcos default', 5552: 'njRAT default', 7707: 'common RAT port', 3460: 'common RAT port' };
const WIN_SYS = ['svchost.exe', 'lsass.exe', 'csrss.exe', 'winlogon.exe', 'services.exe', 'smss.exe', 'wininit.exe', 'spoolsv.exe',
  'taskhostw.exe', 'dllhost.exe', 'conhost.exe', 'rundll32.exe', 'explorer.exe', 'dwm.exe', 'sihost.exe', 'ctfmon.exe',
  'runtimebroker.exe', 'searchindexer.exe', 'fontdrvhost.exe', 'taskmgr.exe', 'regsvr32.exe', 'msiexec.exe', 'lsaiso.exe', 'audiodg.exe'];
const SCRIPT_ENGINES = ['powershell.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'certutil.exe', 'bitsadmin.exe'];
const OFFICE = ['winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'onenote.exe', 'msaccess.exe', 'mspub.exe', 'visio.exe', 'acrord32.exe', 'acrobat.exe', 'foxitpdfreader.exe', 'foxitreader.exe'];
const ACCESS_ALIASES = { 'sethc.exe': ['sethc'], 'utilman.exe': ['utilman', 'utilman2'], 'osk.exe': ['osk'], 'magnify.exe': ['magnify', 'screenmagnifier'],
  'narrator.exe': ['narrator', 'sr'], 'displayswitch.exe': ['displayswitch'], 'atbroker.exe': ['atbroker'] };

const lc = (s) => (s || '').toLowerCase();
const base = (p) => lc(path.win32.basename(p || ''));
const hashId = (s) => crypto.createHash('sha1').update(lc(s)).digest('hex').slice(0, 12);

// Windows sometimes reports a program's path with a "\\?\" or "\??\" prefix (for example
// \\?\C:\WINDOWS\system32\conhost.exe). It's the same file, so strip the prefix before comparing
// folders: otherwise the real conhost.exe looked like it was running "from the wrong folder".
function winPath(p) { return typeof p === 'string' ? p.replace(/^\\\\\?\\(?!UNC\\)|^\\\?\?\\/, '') : p; }
function makeCtx(raw) {
  const fi = {};
  for (const [k, v] of Object.entries(raw.files_info || {})) fi[lc(winPath(k))] = v;
  const windir = lc(raw.windir || 'C:\\Windows');
  const info = (p) => (p ? fi[lc(winPath(p))] : null) || null;
  const isOS = (i) => !!(i && i.os);
  const valid = (i) => !!(i && i.status === 'Valid');
  const msSigned = (i) => valid(i) && /microsoft/i.test(i.signer || '');
  const trustedSys = (i) => isOS(i) || msSigned(i);

  function where(p) {
    const l = lc(p);
    if (!l) return null;
    if (/\\\$recycle\.bin\\/.test(l)) return { sev: 'high', tag: 'Recycle Bin', why: 'runs from inside the Recycle Bin' };
    if (/\\appdata\\local\\temp\\/.test(l) || l.startsWith(windir + '\\temp\\')) return { sev: 'medium', tag: 'Temp', why: 'lives in a Temp folder, where installers unpack but normal apps never stay' };
    if (/^[a-z]:\\users\\public\\/.test(l)) return { sev: 'medium', tag: 'Public', why: 'lives in the shared Public folder, a classic malware hiding spot' };
    if (/^[a-z]:\\programdata\\[^\\]+$/.test(l)) return { sev: 'medium', tag: 'ProgramData', why: 'was dropped loose in the root of ProgramData' };
    if (/\\appdata\\roaming\\[^\\]+$/.test(l)) return { sev: 'medium', tag: 'AppData', why: 'was dropped loose in AppData\\Roaming (apps normally use their own sub-folder)' };
    if (/\\appdata\\local\\[^\\]+$/.test(l)) return { sev: 'medium', tag: 'AppData', why: 'was dropped loose in AppData\\Local (apps normally use their own sub-folder)' };
    if (/^[a-z]:\\users\\[^\\]+\\[^\\]+$/.test(l)) return { sev: 'medium', tag: 'User folder', why: 'was dropped loose in the root of your user folder' };
    if (/^[a-z]:\\[^\\]+$/.test(l)) return { sev: 'medium', tag: 'Drive root', why: 'sits loose in the root of a drive' };
    if (/\\downloads\\/.test(l)) return { sev: 'low', tag: 'Downloads', why: 'runs straight from your Downloads folder' };
    return null;
  }
  const userWritable = (p) => { const l = lc(p); return !!l && (/^[a-z]:\\users\\/.test(l) || /^[a-z]:\\programdata\\/.test(l) || l.startsWith(windir + '\\temp\\') || /\\\$recycle\.bin\\/.test(l)); };
  const inSystemDirs = (p) => { const l = lc(p); return l.startsWith(windir + '\\'); };
  return { raw, fi, info, isOS, valid, msSigned, trustedSys, where, userWritable, inSystemDirs, windir };
}

function sigLabel(i) {
  if (!i) return 'not checked';
  if (i.exists === false) return 'file missing';
  if (i.os) return 'Windows system file';
  if (i.status === 'Valid') return `signed by ${i.signer}`;
  if (i.status === 'NotSigned') return 'not signed';
  if (i.status === 'Script') return 'script file (not code-signed)';
  return `signature problem (${i.status})`;
}
function evidenceFor(ctx, p) {
  const i = ctx.info(p);
  const ev = [['Location', p]];
  if (!i) return ev;
  if (i.exists === false) { ev.push(['File', 'does not exist on disk']); return ev; }
  ev.push(['Signature', sigLabel(i)]);
  if (i.company) ev.push(['Company', i.company]);
  if (i.desc) ev.push(['Description', i.desc]);
  if (i.orig) ev.push(['Original name', i.orig]);
  if (i.version) ev.push(['Version', i.version]);
  if (i.size != null) ev.push(['Size', fmtBytes(i.size)]);
  if (i.created) ev.push(['Created', i.created.replace('T', ' ')]);
  if (i.modified) ev.push(['Modified', i.modified.replace('T', ' ')]);
  if (i.hidden) ev.push(['Attributes', 'hidden file']);
  return ev;
}
function fmtBytes(n) { if (n == null) return ''; if (n < 1024) return n + ' B'; if (n < 1048576) return (n / 1024).toFixed(1) + ' KB'; if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB'; return (n / 1073741824).toFixed(2) + ' GB'; }
const worst = (list) => list.reduce((a, b) => (SEV_ORDER[b] < SEV_ORDER[a] ? b : a), 'info');
const bump = (s) => ({ low: 'medium', medium: 'high', high: 'high', info: 'low', threat: 'threat' }[s]);

function spyMatch(...strs) {
  const blob = strs.filter(Boolean).join(' ').toLowerCase().replace(/[\s_.-]+/g, '');
  return SPY_NAMES.find((n) => blob.includes(n.replace(/[\s_.-]+/g, '')));
}
function remoteMatch(...strs) {
  const blob = strs.filter(Boolean).join(' ').toLowerCase();
  const m = REMOTE_TOOLS.find(([k]) => blob.includes(k));
  return m ? m[1] : null;
}
function evilCmd(cmd) { if (!cmd) return null; const m = EVIL_CMD.find(([re]) => re.test(cmd)); return m ? m[1] : null; }

// ------------------------------------------------------------------------------------------------
function analyze(raw, opts = {}) {
  const ctx = makeCtx(raw);
  const F = [];
  const add = (f) => {
    f.id = f.id || hashId(f.cat + '|' + (f.key || f.title));
    const ex = F.find((x) => x.id === f.id);
    if (ex) {
      for (const r of f.reasons || []) if (!ex.reasons.includes(r)) ex.reasons.push(r);
      if (SEV_ORDER[f.sev] < SEV_ORDER[ex.sev]) ex.sev = f.sev;
      return ex;
    }
    f.reasons = f.reasons || [];
    f.actions = f.actions || [];
    F.push(f);
    return f;
  };

  // -------------------------------------------------- Defender & protection
  const d = raw.defender;
  const others = (raw.avProducts || []).filter((a) => !/defender/i.test(a.name || '') && a.enabled);
  const protection = [];
  if (d) {
    protection.push({ name: 'Microsoft Defender', ok: d.av || others.length > 0, detail: d.av ? `Engine ${d.engine}` : others.length ? `Replaced by ${others.map((a) => a.name).join(', ')}` : 'Turned off' });
    protection.push({ name: 'Real-time protection', ok: d.realtime || others.length > 0, detail: d.realtime ? 'On' : others.length ? 'Handled by ' + others[0].name : 'Off' });
    protection.push({ name: 'Tamper protection', ok: d.tamper, detail: d.tamper ? 'On' : 'Off' });
    protection.push({ name: 'Virus definitions', ok: d.sigAgeDays != null && d.sigAgeDays <= 3, detail: d.sigAgeDays != null ? `${d.sigVersion} · ${d.sigAgeDays} day(s) old` : 'Unknown' });
    protection.push({ name: 'Behaviour monitoring', ok: d.behavior, detail: d.behavior ? 'On' : 'Off' });
    if (!d.realtime && !others.length) add({ cat: 'defender', key: 'realtime', sev: 'high', title: 'Real-time virus protection is off', summary: 'Microsoft Defender is not watching files as they open, and no other antivirus is active.', why: 'Some malware switches real-time protection off as soon as it runs. If you did not turn it off yourself, treat this as a warning sign.', location: { type: 'setting', path: 'Windows Security › Virus & threat protection › Manage settings' }, actions: ['openSecurity'] });
    if (!d.tamper && d.av) add({ cat: 'defender', key: 'tamper', sev: 'medium', title: 'Tamper protection is off', summary: 'Programs can change or disable Defender\'s settings.', why: 'Tamper protection stops malware from quietly disabling your antivirus.', location: { type: 'setting', path: 'Windows Security › Virus & threat protection › Manage settings › Tamper protection' }, actions: ['openSecurity'] });
    if (d.sigAgeDays != null && d.sigAgeDays > 7) add({ cat: 'defender', key: 'sigs', sev: 'medium', title: `Virus definitions are ${d.sigAgeDays} days old`, summary: 'Defender cannot recognise malware released since then.', why: 'Definitions normally update several times a day. Blocked updates can be a sign of tampering, or just a long time offline.', location: { type: 'setting', path: 'Windows Security › Virus & threat protection › Protection updates' }, actions: ['updateSigs'] });
  }
  for (const fw of raw.firewall || []) {
    protection.push({ name: `Firewall · ${fw.name}`, ok: fw.enabled, detail: fw.enabled ? 'On' : 'Off' });
    if (!fw.enabled) add({ cat: 'system', key: 'fw' + fw.name, sev: 'medium', title: `Firewall is off for ${fw.name} networks`, summary: 'Incoming connections are not filtered on these networks.', why: 'Remote-access trojans rely on reachable ports. Keep the firewall on unless another security product manages it.', location: { type: 'setting', path: 'Windows Security › Firewall & network protection' }, actions: ['openSecurity'] });
  }
  // -------------------------------------------------- Windows Update, UAC, Secure Boot, drive encryption
  if (raw.windir) {
    const now = Date.now(); const days = (iso) => (iso ? Math.floor((now - new Date(iso).getTime()) / 864e5) : null);
    const wu = raw.winUpdate;
    if (wu) {
      const age = days(wu.last); const pausedTo = wu.pausedUntil && new Date(wu.pausedUntil); const paused = pausedTo && !isNaN(pausedTo) && pausedTo.getTime() > now;
      const off = /disabled/i.test(wu.service || '');
      protection.push({ name: 'Windows Update', ok: !off && !wu.noAuto && !paused && (age == null || age <= 45), soft: paused && !off && !wu.noAuto && (age == null || age <= 45),
        detail: off ? 'Turned off' : paused ? 'Paused until ' + pausedTo.toLocaleDateString() : age == null ? 'On' : age === 0 ? 'Updated today' : 'Last update ' + age + ' day' + (age === 1 ? '' : 's') + ' ago' });
      const loc = { type: 'setting', path: 'Settings › Windows Update' };
      if (off) add({ cat: 'system', key: 'wu-off', sev: 'high', title: 'Windows Update is turned off', summary: 'The Windows Update service is disabled, so Windows gets no security fixes.', why: 'Some malware and "Windows debloat" tools disable Windows Update so security holes stay open. If you did not do this on purpose, set the "Windows Update" service back to Manual in Services.', location: { type: 'setting', path: 'Services › Windows Update' }, actions: ['openServices', 'openUpdates'] });
      else if (wu.noAuto) add({ cat: 'system', key: 'wu-policy', sev: 'medium', title: 'Automatic updates are switched off by a policy', summary: 'A Group Policy setting stops Windows from installing updates on its own.', why: 'Home PCs normally have no update policies. Tweaking tools and some malware set this. Without automatic updates, security fixes only arrive when you install them by hand.', location: loc, actions: ['openUpdates'] });
      if (!off && age != null && age > 45) add({ cat: 'system', key: 'wu-old', sev: age > 90 ? 'high' : 'medium', title: 'Windows hasn\'t installed an update in ' + age + ' days', summary: 'Microsoft releases security fixes every month, and this PC is missing at least one.', why: 'Unpatched Windows is one of the most common ways attackers get in. Open Windows Update and select "Check for updates". If it keeps failing, the troubleshooter in Settings › System › Troubleshoot can usually fix it.', location: loc, actions: ['openUpdates'] });
      else if (paused) add({ cat: 'system', key: 'wu-paused', sev: 'low', title: 'Windows updates are paused until ' + pausedTo.toLocaleDateString(), summary: 'Security fixes won\'t install until then.', why: 'Pausing is fine for a short time, for example before a deadline. Resume updates when you can, so security fixes aren\'t left waiting.', location: loc, actions: ['openUpdates'] });
    }
    const u = raw.uac;
    if (u) {
      const never = u.enabled && u.consent === 0;
      protection.push({ name: 'User Account Control', ok: u.enabled && !never, detail: !u.enabled ? 'Off' : never ? 'Never asks' : 'On' });
      if (!u.enabled || never) add({ cat: 'system', key: 'uac', sev: 'high', title: !u.enabled ? 'User Account Control (UAC) is off' : 'User Account Control never asks before changes', summary: 'Programs can make changes to Windows without the "Do you want to allow this app…" prompt.', why: 'That prompt is what stops a program from quietly getting full control of the PC. Malware and some tweaking tools switch it off. Set the slider back to the default (second from the top).' + (!u.enabled ? ' Windows needs a restart after turning UAC back on.' : ''), location: { type: 'setting', path: 'Control Panel › User Accounts › Change User Account Control settings' }, actions: ['openUAC'] });
      else if (!u.secureDesktop) add({ cat: 'system', key: 'uac-dim', sev: 'low', title: 'UAC prompts don\'t dim the screen', summary: 'The "Do you want to allow…" prompt shows on the normal desktop, where other programs can reach it.', why: 'The dimmed screen is a separate, protected desktop that other programs can\'t click on or fake. Setting the UAC slider to the default turns it back on.', location: { type: 'setting', path: 'Control Panel › User Accounts › Change User Account Control settings' }, actions: ['openUAC'] });
    }
    const sys = raw.system || {};
    if (sys.secureBoot === true || sys.secureBoot === false) {
      protection.push({ name: 'Secure Boot', ok: sys.secureBoot, soft: !sys.secureBoot, detail: sys.secureBoot ? 'On' : 'Off' });
      if (!sys.secureBoot) add({ cat: 'system', key: 'secureboot', sev: 'low', title: 'Secure Boot is off', summary: 'The PC will start any boot loader, signed or not.', why: 'Secure Boot stops rare but very hard-to-remove malware (bootkits) that loads before Windows. It\'s switched off in the PC\'s firmware (BIOS/UEFI) settings, sometimes on purpose for Linux or older graphics cards. If you didn\'t turn it off, you can turn it back on there.', location: { type: 'setting', path: 'PC firmware (BIOS/UEFI) settings › Boot › Secure Boot' }, actions: [] });
    }
    if (sys.bitlocker) {
      const on = /^on$/i.test(sys.bitlocker);
      protection.push({ name: 'Drive encryption', ok: on, soft: !on, detail: on ? 'On' : 'Off' });
    }
    // Backups: File History, or Desktop/Documents kept in OneDrive. Other backup apps can't be seen, so this is never
    // worse than "low", and the finding says to hide it if you back up another way.
    const bk = raw.backup;
    if (bk) {
      const od = [].concat(bk.oneDrive || []).filter(Boolean); const fhAge = days(bk.fhLast);
      const odOk = od.includes('Documents') || od.includes('Desktop');
      const fhOk = bk.fileHistory && fhAge != null && fhAge <= 14;
      const ago = (n) => (n === 0 ? 'today' : n === 1 ? 'yesterday' : n + ' days ago');
      protection.push({ name: 'Backups', ok: fhOk || odOk, soft: !(fhOk || odOk),
        detail: fhOk ? 'File History · ' + ago(fhAge) : odOk ? 'OneDrive · ' + od.join(', ') : bk.fileHistory ? (fhAge == null ? 'File History has not run yet' : 'File History · ' + ago(fhAge)) : 'None found' });
      const loc = { type: 'setting', path: 'Settings › Accounts › Windows backup' };
      if (!bk.fileHistory && !odOk) add({ cat: 'system', key: 'backup-none', sev: 'low', title: 'No backup of your files found', summary: 'If the drive fails, the PC is stolen or ransomware locks your files, there is no copy to get them back from.', why: 'Watchtower looks for File History and OneDrive folder backup. If you back up another way (another backup app, Google Drive, an external drive you copy to), you can hide this.', location: loc, actions: ['openBackup'] });
      else if (bk.fileHistory && !odOk && (fhAge == null || fhAge > 14)) add({ cat: 'system', key: 'backup-old', sev: fhAge == null || fhAge > 30 ? 'medium' : 'low', title: fhAge == null ? 'File History is set up but has never finished a backup' : 'Last File History backup was ' + fhAge + ' days ago', summary: 'Anything you changed since then has no backup.', why: 'File History only runs while its drive is connected' + (bk.fhTarget ? ' (' + bk.fhTarget + ')' : '') + '. Plug it in, or choose a drive that stays connected.', location: { type: 'setting', path: 'Control Panel › File History' }, actions: ['openBackup'] });
    }
  }

  const wf = wifi.check(raw.wifi, false);
  if (raw.wifi) protection.push(wifi.protectionRow(wf));

  const prefs = raw.defenderPrefs || {};
  const realList = (a) => (a || []).filter((x) => x && !/^N\/A/i.test(x));
  const exclHidden = (prefs.exclPath || []).some((x) => /^N\/A/i.test(x));
  for (const p of realList(prefs.exclPath)) {
    const l = lc(p);
    const broad = /^[a-z]:\\?$/.test(l) || ctx.userWritable(p) || /\\temp\\?$/.test(l) || /\\appdata\\?/.test(l);
    add({ cat: 'defender', key: 'excl-path|' + l, sev: broad ? 'high' : 'medium', title: `Defender ignores a folder: ${p}`, summary: 'Files in this folder are never scanned by Microsoft Defender.', why: broad ? 'Malware often adds exclusions for the folder it lives in so the antivirus can never see it. This exclusion covers a place where users and programs can write files.' : 'Exclusions are sometimes added by games or developer tools, but malware also uses them to hide. Make sure you or a program you trust added it.', location: { type: 'setting', path: 'Windows Security › Virus & threat protection › Exclusions', value: p }, evidence: [['Exclusion', p]], actions: ['removeExclusion', 'openSecurity'], excl: { type: 'Path', value: p } });
  }
  for (const p of realList(prefs.exclProcess)) add({ cat: 'defender', key: 'excl-proc|' + lc(p), sev: ctx.userWritable(p) ? 'high' : 'medium', title: `Defender ignores a program: ${p}`, summary: 'Whatever this program opens is not scanned.', why: 'Process exclusions blind the antivirus to everything that program does. Check you recognise it.', location: { type: 'setting', path: 'Windows Security › Virus & threat protection › Exclusions', value: p }, evidence: [['Exclusion', p]], actions: ['removeExclusion', 'openSecurity'], excl: { type: 'Process', value: p } });
  for (const p of realList(prefs.exclExt)) {
    const risky = /^\.?(exe|dll|scr|ps1|vbs|js|bat|cmd|hta|com|msi|jar)$/i.test(p);
    add({ cat: 'defender', key: 'excl-ext|' + lc(p), sev: risky ? 'high' : 'low', title: `Defender ignores all .${p.replace(/^\./, '')} files`, summary: 'Every file with this extension skips virus scanning.', why: risky ? 'This extension is used by programs and scripts, so excluding it lets malware run unchecked.' : 'Usually harmless, but worth knowing about.', location: { type: 'setting', path: 'Windows Security › Virus & threat protection › Exclusions', value: p }, evidence: [['Exclusion', p]], actions: ['removeExclusion', 'openSecurity'], excl: { type: 'Extension', value: p } });
  }
  for (const p of raw.defenderPolicies || []) {
    if (/^Disable/i.test(p.name) && p.value === '1') add({ cat: 'defender', key: 'pol|' + p.name, sev: 'high', title: `Defender is disabled by policy (${p.name})`, summary: 'A Group Policy registry value is switching off part of Microsoft Defender.', why: 'Home PCs normally have no Defender policies. Malware and "Defender disabler" tools write these values to keep the antivirus off.', location: { type: 'registry', key: p.key, value: p.name }, evidence: [['Registry key', p.key], ['Value', `${p.name} = ${p.value}`]], actions: ['regedit'] });
  }
  if (prefs.pua === 0) add({ cat: 'defender', key: 'pua', sev: 'low', title: 'Potentially unwanted app (PUA) blocking is off', summary: 'Defender will not block adware, bundleware and crypto-miners.', why: 'PUA protection catches the grey-area software that often arrives alongside spyware.', location: { type: 'setting', path: 'Windows Security › App & browser control › Reputation-based protection' }, actions: ['openSecurity'] });
  if (prefs.cloud === 0) add({ cat: 'defender', key: 'cloud', sev: 'low', title: 'Cloud-delivered protection is off', summary: 'Defender cannot ask Microsoft\'s cloud about brand-new files.', why: 'Most new malware is first caught by cloud lookups, minutes after it appears.', location: { type: 'setting', path: 'Windows Security › Virus & threat protection › Manage settings' }, actions: ['openSecurity'] });

  const THREAT_STATUS = { 0: 'Unknown', 1: 'Detected', 2: 'Cleaned', 3: 'Quarantined', 4: 'Removed', 5: 'Allowed by you', 6: 'Blocked', 102: 'Quarantine failed', 103: 'Removal failed', 104: 'Allow failed', 105: 'Abandoned', 106: 'Resolved (no longer active)', 107: 'Block failed' };
  const SEVN = { 0: 'Unknown', 1: 'Low', 2: 'Moderate', 4: 'High', 5: 'Severe' };
  const threats = (raw.threats || []).map((t) => ({
    ...t, statusText: THREAT_STATUS[t.status] || `Status code ${t.status}`, severityText: SEVN[t.severity] || 'Unknown',
    paths: (t.resources || []).map((r) => r.replace(/^(file|containerfile|process|regkey|regkeyvalue|behavior|webfile|amsi_script):_/i, '')),
    kinds: (t.resources || []).map((r) => (r.match(/^([a-z_]+):_/i) || [, 'item'])[1]),
  }));
  for (const t of threats.filter((x) => x.active)) {
    add({ cat: 'defender', key: 'threat|' + t.id, sev: 'threat', title: t.name || 'Threat detected by Microsoft Defender', summary: `Microsoft Defender detected this (${t.severityText} severity) and it is still active. Status: ${t.statusText}.`, why: 'This is a confirmed detection from Microsoft Defender\'s signature engine, not a guess. Remove it with "Remove active threats".', location: { type: 'file', path: t.paths[0] }, evidence: [['Detected', (t.time || '').replace('T', ' ')], ['Severity', t.severityText], ['Status', t.statusText], ['Ran on this PC', t.executed ? 'Yes' : 'No / unknown'], ...t.paths.map((p, i) => [t.kinds[i] === 'file' ? 'File' : t.kinds[i], p])], file: t.paths.find((p, i) => t.kinds[i] === 'file'), actions: ['removeThreats', 'reveal'] });
  }

  // -------------------------------------------------- processes
  const procs = (raw.processes || []).map((p) => (p.path ? { ...p, path: winPath(p.path) } : p));
  const byPid = new Map(procs.map((p) => [p.pid, p]));
  const conns = raw.connections || [];
  const remoteByPid = {};
  for (const c of conns) {
    if (c.state !== 'Established') continue;
    if (/^(127\.|::1$|0\.0\.0\.0|::$|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fe80|169\.254\.)/.test(c.remote)) continue;
    (remoteByPid[c.pid] = remoteByPid[c.pid] || []).push(c);
  }
  const listenByPid = {};
  for (const c of conns) if (c.state === 'Listen' && !/^(127\.|::1$)/.test(c.local)) (listenByPid[c.pid] = listenByPid[c.pid] || []).push(c.lport);
  const activeCap = {};
  for (const e of raw.privacy || []) if (e.active) (activeCap[lc(e.app)] = activeCap[lc(e.app)] || []).push(e.cap);

  const processes = procs.map((p) => {
    const i = ctx.info(p.path);
    const name = lc(p.name);
    const parent = byPid.get(p.ppid);
    const pname = lc(parent && parent.name);
    const reasons = [];
    const w = ctx.where(p.path);
    const unsigned = i && i.exists !== false && i.status === 'NotSigned';
    if (w) reasons.push([w.sev, `Program ${w.why}.`]);
    if (w && unsigned && w.sev !== 'low') reasons.push(['high', 'It is also unsigned, so there is no verified publisher. This combination is typical of droppers and RATs.']);
    if (i && i.status === 'HashMismatch') reasons.push(['high', 'Its digital signature is broken: the file was changed after it was signed.']);
    else if (i && i.exists !== false && !['Valid', 'NotSigned', ''].includes(i.status) && i.status) reasons.push(['medium', `Its digital signature is not trusted (${i.status}).`]);
    if (unsigned && p.path && lc(p.path).startsWith(ctx.windir + '\\system32\\')) reasons.push(['medium', 'Unsigned program inside Windows\\System32, where almost everything is signed by Microsoft.']);
    if (p.path && i && i.exists === false) reasons.push(['medium', 'Its program file no longer exists on disk. Malware sometimes deletes itself after starting (updaters can do this too).']);
    if (p.path && /^[a-z]:\\.*:/i.test(p.path)) reasons.push(['high', 'It runs from a hidden alternate data stream, a technique used to hide malware.']);
    if (WIN_SYS.includes(name) && p.path) {
      const dir = lc(path.win32.dirname(p.path));
      if (![ctx.windir + '\\system32', ctx.windir + '\\syswow64', ctx.windir].includes(dir) && !dir.startsWith(ctx.windir + '\\winsxs')) reasons.push(['high', `It uses the name of a Windows system process (${p.name}) but runs from the wrong folder. Malware disguises itself this way.`]);
    } else if (name.length > 6) {
      const look = WIN_SYS.find((s) => s !== name && editDistance(name, s) === 1);
      if (look) reasons.push(['high', `Its name "${p.name}" is one letter away from the Windows process "${look}".`]);
    }
    if (name === 'svchost.exe' && parent && pname !== 'services.exe') reasons.push(['high', `svchost.exe should always be started by services.exe, but this one was started by ${parent.name}.`]);
    if (name === 'lsass.exe' && parent && pname !== 'wininit.exe') reasons.push(['high', `lsass.exe should be started by wininit.exe, but its parent is ${parent.name}.`]);
    if (SCRIPT_ENGINES.includes(name) && OFFICE.includes(pname)) reasons.push(['high', `${parent.name} (an Office/PDF app) started ${p.name}. Documents that launch command shells are a common infection route.`]);
    const ev = evilCmd(p.cmd);
    if (ev && SCRIPT_ENGINES.includes(name)) reasons.push(['high', `Its command line ${ev}${WEAK_CMD.test(p.cmd) ? ', with a hidden window or script safety turned off' : ''}.`]);
    else if (ev && /scrambled|downloads code/.test(ev)) reasons.push(['medium', `Its command line ${ev}.`]);
    const spy = spyMatch(p.name, i && i.product, i && i.desc, i && i.company);
    if (spy) reasons.push(['high', `It matches the known spyware / remote-access trojan name "${spy}".`]);
    const rt = remoteMatch(p.name, p.path, i && i.product);
    if (rt) reasons.push(['medium', `${rt} is remote-control software: someone could see or control this PC through it. Fine if you installed it; remove it if you didn't.`]);
    const remote = remoteByPid[p.pid] || [];
    const odd = remote.find((c) => ODD_PORTS[c.rport]);
    if (odd) reasons.push(['medium', `Connected to ${odd.remote}:${odd.rport} (${ODD_PORTS[odd.rport]}).`]);
    if (!p.window && remote.length && unsigned && !ctx.inSystemDirs(p.path)) reasons.push(['medium', `Unsigned, has no window, and is talking to ${remote.length} internet address(es).`]);
    const caps = activeCap[lc(p.path)];
    if (caps && !p.window) reasons.push(['medium', `Is using your ${caps.map((c) => (c === 'webcam' ? 'camera' : c)).join(' and ')} right now with no visible window.`]);
    const sev = reasons.length ? worst(reasons.map((r) => r[0])) : null;
    const kind = ctx.trustedSys(i) ? 'system' : !p.path ? 'protected' : 'app';
    const out = {
      pid: p.pid, ppid: p.ppid, name: p.name, path: p.path, cmd: p.cmd, started: p.started, hidden: !p.window, title: p.title || '',
      owner: p.owner || '', session: p.session, memMB: p.memMB, privMB: p.privMB, cpu: p.cpu || 0, threads: p.threads, handles: p.handles,
      ioMB: p.ioMB, priority: p.priority, kind, sev, reasons: reasons.map((r) => r[1]),
      signer: (i && i.signer) || '', sigStatus: !p.path ? 'protected' : (i && i.exists === false ? 'missing' : (i && i.status) || ''), os: !!(i && i.os),
      company: (i && i.company) || '', desc: (i && i.desc) || '', version: (i && i.version) || '', fileSize: i && i.size, created: i && i.created,
      conns: remote.length, remotes: [...new Set(remote.map((c) => `${c.remote}:${c.rport}`))].slice(0, 25), listens: [...new Set(listenByPid[p.pid] || [])],
      parentName: parent ? parent.name : null,
    };
    if (sev) {
      add({ cat: 'process', key: 'proc|' + lc(p.path || p.name) + '|' + p.pid, sev, title: `${p.name} (PID ${p.pid})`, summary: reasons[0][1], reasons: reasons.map((r) => r[1]),
        why: 'Running programs are checked for where they live, who signed them, who started them, what they run and who they talk to.',
        location: { type: 'file', path: p.path }, evidence: [...evidenceFor(ctx, p.path || ''), ['Command line', p.cmd || '—'], ['Started by', parent ? `${parent.name} (PID ${parent.pid})` : 'process has exited'], ['Running as', p.owner || '—']],
        file: p.path, pid: p.pid, actions: ['reveal', 'scanfile', 'vt', 'kill', 'quarantine', 'trust'] });
    }
    return out;
  });

  // -------------------------------------------------- autoruns
  const autoruns = [];
  for (const a of raw.autoruns || []) {
    const i = ctx.info(a.exe);
    const ti = a.target ? ctx.info(a.target) : null;
    const reasons = [];
    const ex = lc(a.exe);
    const isTask = a.kind === 'Scheduled task';
    const msTask = isTask && /^\\microsoft\\/i.test(a.taskPath || '');
    const svc = a.kind === 'Service';
    const drv = a.kind === 'Driver';
    const payload = a.target || a.exe;
    const pi = a.target ? ti : i;
    const missing = pi && pi.exists === false;

    if (missing && !msTask && /^[a-z]:\\/i.test(payload || '')) reasons.push(['low', 'Points to a file that no longer exists (left over from an uninstall or a removed infection).']);
    const w = ctx.where(payload);
    if (w && !missing) reasons.push([w.sev, `Starts a file that ${w.why}.`]);
    if (pi && pi.status === 'NotSigned' && !missing) {
      if (w && w.sev !== 'low') reasons.push(['high', 'The file is unsigned and starts automatically from a typical malware location.']);
      else if (ctx.userWritable(payload)) reasons.push(['medium', 'It starts automatically, is not digitally signed, and lives in a folder any program can write to. Many small apps are like this, but so are most RATs, so check you recognise it.']);
      else if (drv) reasons.push(['high', 'Unsigned kernel driver. Windows 11 only loads unsigned drivers in test mode or through exploits; rootkits use this.']);
      else if (svc) reasons.push(['low', 'The service program is not digitally signed.']);
    }
    if (pi && pi.status === 'HashMismatch') reasons.push(['high', 'Its signature is broken: the file was modified after signing.']);
    if (drv && pi && !missing && pi.status && !['Valid', 'NotSigned'].includes(pi.status) && !pi.os) reasons.push(['medium', `Driver signature could not be verified (${pi.status}).`]);
    const exb = base(a.exe);
    if (['wscript.exe', 'cscript.exe', 'mshta.exe'].includes(exb)) reasons.push(['medium', `Starts a script through ${exb} at every logon. Legitimate software almost never does this.`]);
    if (['rundll32.exe', 'regsvr32.exe'].includes(exb) && a.target && ctx.userWritable(a.target)) reasons.push([ti && ti.status === 'Valid' ? 'low' : 'high', `Loads ${path.win32.basename(a.target)} through ${exb} from a user-writable folder.`]);
    const ev = evilCmd(a.command);
    if (ev) reasons.push([msTask && ctx.trustedSys(i) && !/scrambled|downloads code/.test(ev) ? 'low' : 'high', `Its command ${ev}.`]);
    else if (WEAK_CMD.test(a.command || '') && /^(powershell|pwsh)\.exe$/.test(exb) && !(msTask && ctx.trustedSys(i)) && a.target && ctx.userWritable(a.target)) reasons.push(['medium', 'Runs a PowerShell script from a user folder with a hidden window or script safety turned off.']);
    const spy = spyMatch(a.name, a.exe, i && i.product, i && i.desc);
    if (spy) reasons.push(['high', `Matches the known spyware / RAT name "${spy}".`]);
    const rt = remoteMatch(a.name, a.exe, i && i.product);
    if (rt) reasons.push(['medium', `${rt} (remote-control software) starts automatically.`]);
    if (isTask) {
      if (msTask && i && !i.os && !ctx.msSigned(i) && !missing && i.exists !== false) reasons.push([ctx.valid(i) ? 'medium' : 'high', `This task hides among Windows' own tasks (${a.taskPath}) but runs a non-Microsoft program.`]);
      // Updaters (Google, Microsoft Edge, Adobe...) hide their tasks on purpose. A hidden task is only worth a
      // warning when what it runs isn't a properly signed program in a folder ordinary programs can't change.
      const signedApp = ctx.valid(pi) && !missing && !ctx.userWritable(payload) && !SCRIPT_ENGINES.includes(exb);
      if (a.hiddenTask && !msTask && !ctx.trustedSys(i) && !signedApp) reasons.push(['medium', 'The task is marked hidden, so it does not show in Task Scheduler by default.']);
      if (/system/i.test(a.runAs || '') && ctx.userWritable(payload) && !missing && !ctx.valid(pi)) reasons.push(['high', 'Runs as SYSTEM (full control of the PC) from a folder ordinary programs can modify.']);
    }
    if (svc && a.serviceDll) {
      const di = ctx.info(a.serviceDll);
      if (di && di.exists !== false && !di.os && !ctx.valid(di)) reasons.push(['high', `This svchost service loads an unsigned DLL: ${a.serviceDll}.`]);
      else if (di && ctx.userWritable(a.serviceDll)) reasons.push(['high', `This svchost service loads a DLL from a user-writable folder: ${a.serviceDll}.`]);
    }
    if (svc && i && !i.os && ctx.userWritable(a.exe) && !missing) reasons.push([ctx.valid(i) ? 'low' : 'high', 'A Windows service whose program lives in a user-writable folder.']);
    let sev = reasons.length ? worst(reasons.map((r) => r[0])) : null;
    if (sev && a.enabled === false) sev = sev === 'high' ? 'medium' : 'low';
    const trusted = ctx.trustedSys(pi || i);
    const item = { ...a, sev, reasons: reasons.map((r) => r[1]), signer: (pi && pi.signer) || '', sigStatus: missing ? 'missing' : (pi && pi.status) || '', os: !!(pi && pi.os), trusted, company: (pi && pi.company) || '', desc: (pi && pi.desc) || '', id: hashId('auto|' + a.kind + '|' + a.location + '|' + a.name + '|' + (a.command || '')) };
    if (svc || drv) { if (!sev && trusted) continue; }
    if (isTask && msTask && !sev && trusted) continue;
    autoruns.push(item);
    if (sev) {
      const loc = a.kind === 'Run key' ? { type: 'registry', key: a.location, value: a.name } : a.kind === 'Startup folder' ? { type: 'file', path: a.file } : isTask ? { type: 'task', path: (a.taskPath || '') + a.name } : { type: 'registry', key: a.location };
      const acts = ['reveal', 'scanfile', 'vt'];
      if (a.kind === 'Run key') acts.push('regedit', 'disableAutorun');
      if (a.kind === 'Startup folder') acts.push('disableAutorun');
      if (isTask) acts.push('openTasks', 'disableAutorun');
      if (svc) acts.push('regedit', 'disableAutorun');
      if (drv) acts.push('regedit');
      acts.push('quarantine', 'trust');
      add({ cat: 'autorun', key: item.id, sev, title: `${a.kind}: ${a.display || a.name}`, summary: reasons[0][1], reasons: reasons.map((r) => r[1]),
        why: 'Anything that starts by itself is how spyware survives a restart, so every auto-start point is checked.',
        location: loc, evidence: [[a.kind === 'Run key' ? 'Registry' : 'Where', a.kind === 'Run key' ? `${a.location}\\${a.name}` : isTask ? `${a.taskPath}${a.name}` : a.location], ['Command', a.command], ...evidenceFor(ctx, payload || '').slice(1),
          ...(isTask ? [['Runs as', a.runAs || '—'], ['Triggers', a.triggers || '—'], ['Author', a.author || '—']] : []), ...(svc ? [['Account', a.account || '—'], ['State', `${a.state} (${a.startMode})`]] : [])],
        file: missing ? null : payload, autorun: item.id, actions: acts });
    }
  }

  // -------------------------------------------------- hijack points
  const hijacks = [];
  for (const h of raw.hijacks || []) {
    const i = ctx.info(h.file);
    let sev = null; let why = ''; let title = '';
    const v = (h.value || '').trim();
    switch (h.kind) {
      case 'Winlogon':
        if (h.name === 'Shell' && h.hive === 'HKLM:' && lc(v).replace(/"/g, '') !== 'explorer.exe') { sev = 'high'; title = 'Windows shell has been replaced'; why = `Winlogon starts "${v}" as your desktop instead of explorer.exe. RATs use this to start before anything else.`; }
        else if (h.name === 'Shell' && h.hive === 'HKCU:') { sev = 'high'; title = 'Per-user shell override'; why = `Your account starts "${v}" as its shell. This key is normally empty.`; }
        else if (h.name === 'Userinit' && !/^c:\\windows\\system32\\userinit\.exe,?$/i.test(v)) { sev = 'high'; title = 'Userinit has extra programs'; why = `The logon program list is "${v}". It should only contain userinit.exe; anything appended here runs at every logon.`; }
        else if (['Taskman', 'AppSetup', 'GinaDLL'].includes(h.name)) { sev = 'medium'; title = `Winlogon ${h.name} is set`; why = `Winlogon\\${h.name} = "${v}". This value is normally absent.`; }
        break;
      case 'IFEO debugger': sev = ctx.valid(i) ? 'medium' : 'high'; title = `${h.name} is hijacked (IFEO debugger)`; why = `Every time ${h.name} starts, Windows runs "${v}" instead. Some tools (e.g. Process Explorer) do this for Task Manager on purpose; malware uses it to block antivirus or create backdoors.`; break;
      case 'IFEO verifier DLL': sev = 'high'; title = `Verifier DLL injected into ${h.name}`; why = `"${v}" is loaded into ${h.name} via Application Verifier, an injection technique.`; break;
      case 'Silent process exit': sev = 'high'; title = `Program launched when ${h.name} exits`; why = `When ${h.name} closes, Windows starts "${v}". A stealthy persistence trick.`; break;
      case 'AppInit DLL': sev = h.loadEnabled ? 'high' : 'medium'; title = 'AppInit DLL is registered'; why = `"${v}" is set to load into every program that uses user32.dll${h.loadEnabled ? '' : ' (currently switched off by LoadAppInit_DLLs = 0)'}. Legacy injection technique used by spyware.`; break;
      case 'AppCert DLL': sev = 'high'; title = 'AppCert DLL is registered'; why = `"${v}" is loaded into every process that creates processes. Almost never legitimate.`; break;
      case 'LSA package': if (i && i.exists !== false && !i.os) { sev = 'high'; title = `Unknown LSA package: ${v}`; why = 'Security packages run inside lsass.exe, which holds your passwords. A non-Windows package here can steal credentials.'; } break;
      case 'Print monitor': if (i && i.exists !== false && !i.os && !ctx.valid(i)) { sev = 'high'; title = `Unsigned print monitor: ${h.name}`; why = 'Print monitors load into the Print Spooler as SYSTEM, a known persistence point.'; } break;
      case 'Netsh helper': if (i && i.exists !== false && !i.os) { sev = ctx.valid(i) ? 'low' : 'high'; title = `Non-Windows netsh helper: ${h.name}`; why = 'Netsh helper DLLs run whenever netsh is used. Rarely needed by third-party software.'; } break;
      case 'Accessibility binary': {
        const n = lc(h.name); const okNames = ACCESS_ALIASES[n] || [n.replace('.exe', '')];
        const orig = lc(i && i.orig).replace(/\.mui$/, '').replace(/\.exe$/, '');
        if (i && i.exists !== false && (!i.os || (orig && !okNames.includes(orig)))) { sev = 'high'; title = `${h.name} has been replaced`; why = `Accessibility tools can be launched from the sign-in screen without a password. ${h.name} is not the genuine Windows file (it reports itself as "${i.orig || 'unknown'}"), a classic backdoor.`; }
        break;
      }
      case 'COM object (per-user)':
        if (i && i.exists !== false && h.overridesSystem && !i.os && !ctx.valid(i)) { sev = 'high'; title = 'COM hijack of a Windows component'; why = `Your account overrides system COM object ${h.name} with unsigned "${v}". Every program that uses that object loads this file.`; }
        else if (i && i.exists !== false && !ctx.valid(i) && !i.os && ctx.where(h.file) && ctx.where(h.file).sev !== 'low') { sev = 'medium'; title = 'Unsigned COM object in a risky folder'; why = `COM object ${h.name} points to "${v}".`; }
        break;
      default: break;
    }
    hijacks.push({ ...h, sev, why, signer: (i && i.signer) || '', sigStatus: i ? (i.exists === false ? 'missing' : i.status) : '', os: !!(i && i.os) });
    if (sev) {
      add({ cat: 'hijack', key: 'hj|' + h.kind + '|' + h.location + '|' + h.name + '|' + v, sev, title, summary: why, why: 'These are rarely-used Windows mechanisms that make a program start automatically or load into other programs. Remote-access trojans hide here because most people never look.',
        location: { type: 'registry', key: h.location, value: h.name }, evidence: [['Registry key', h.location], ['Value', `${h.name} = ${v}`], ...evidenceFor(ctx, h.file || '').slice(h.file ? 0 : 1)], file: h.file,
        hijack: { kind: h.kind, location: h.location, name: h.name, value: v, hive: h.hive }, actions: ['regedit', 'reveal', 'scanfile', 'vt', ...(['IFEO debugger', 'Silent process exit', 'Winlogon', 'AppInit DLL', 'IFEO verifier DLL'].includes(h.kind) ? ['resetHijack'] : []), 'trust'] });
    }
  }

  // WMI
  const wmi = raw.wmi || { filters: [], consumers: [], bindings: [] };
  for (const c of wmi.consumers || []) {
    const bound = (wmi.bindings || []).filter((b) => b.consumer === c.name).map((b) => b.filter);
    const filt = (wmi.filters || []).filter((f) => bound.includes(f.name));
    if (/CommandLineEventConsumer|ActiveScriptEventConsumer/.test(c.cls)) {
      add({ cat: 'wmi', key: 'wmi|' + c.name, sev: 'high', title: `WMI persistence: ${c.name}`, summary: `A WMI event consumer runs ${c.cls.startsWith('Command') ? 'a command' : 'a script'} automatically${filt.length ? ' when: ' + filt.map((f) => f.query).join('; ') : ''}.`, why: 'WMI subscriptions are "fileless" persistence: nothing appears in Startup or Task Scheduler. They are a hallmark of advanced RATs and crypto-miners. A few corporate tools use them; home PCs almost never do.',
        location: { type: 'wmi', path: `root\\subscription › ${c.cls} › ${c.name}` }, evidence: [['Consumer', `${c.cls} "${c.name}"`], ...(c.command ? [['Command', c.command]] : []), ...(c.exe ? [['Program', c.exe]] : []), ...(c.script ? [['Script', c.script]] : []), ...(c.scriptFile ? [['Script file', c.scriptFile]] : []), ...filt.map((f) => ['Trigger', f.query])],
        wmi: { consumer: c.name, cls: c.cls, filters: bound }, actions: ['removeWmi', 'trust'] });
    }
  }

  // PowerShell profiles & BITS
  for (const p of raw.psProfiles || []) {
    const ev = evilCmd(p.content);
    add({ cat: 'hijack', key: 'psprofile|' + lc(p.path), sev: ev ? 'high' : 'low', title: 'PowerShell profile script exists', summary: ev ? `The profile ${ev}.` : 'This script runs every time PowerShell starts.', why: 'Profiles are a quiet persistence spot. Most people never create one.', location: { type: 'file', path: p.path }, evidence: [['File', p.path], ['Content (start)', p.content.slice(0, 600)]], file: p.path, actions: ['reveal', 'quarantine', 'trust'] });
  }
  for (const b of raw.bits || []) {
    const exeLocal = (b.files || []).find((f) => /\.(exe|dll|scr|ps1|vbs|js|bat)$/i.test(f.local || ''));
    add({ cat: 'hijack', key: 'bits|' + b.name, sev: exeLocal && ctx.userWritable(exeLocal.local) ? 'medium' : 'info', title: `Background download job: ${b.name}`, summary: `BITS job (${b.state}) owned by ${b.owner}.`, why: 'BITS downloads keep going in the background and survive restarts; malware uses them to fetch payloads.', location: { type: 'other', path: 'Background Intelligent Transfer Service' }, evidence: (b.files || []).map((f) => ['File', `${f.remote} → ${f.local}`]), actions: ['trust'] });
  }

  // -------------------------------------------------- DLLs
  const dlls = [];
  for (const m of raw.modules || []) {
    const i = ctx.info(m.path);
    if (!i || i.exists === false) continue;
    const w = ctx.where(m.path);
    const hosts = m.procs.map((p) => byPid.get(p.pid)).filter(Boolean);
    const osHost = hosts.find((h) => { const hi = ctx.info(h.path); return hi && hi.os; });
    let sev = null; let why = '';
    if (w && w.sev !== 'low') { sev = i.status === 'Valid' ? 'low' : 'high'; why = `A DLL that ${w.why} is loaded into ${m.procs.map((p) => p.name).join(', ')}.${i.status === 'Valid' ? '' : ' It is unsigned. DLL side-loading from these folders is a favourite RAT technique.'}`; }
    else if (osHost && ctx.userWritable(m.path) && i.status !== 'Valid' && !i.os) { sev = 'high'; why = `Windows process ${osHost.name} has loaded an unsigned DLL from your user folder. This is how code injection and DLL hijacking look.`; }
    dlls.push({ path: m.path, procs: m.procs, sev, why, signer: i.signer || '', sigStatus: i.status, company: i.company || '', desc: i.desc || '' });
    if (sev) add({ cat: 'dll', key: 'dll|' + lc(m.path), sev, title: `Suspicious DLL: ${path.win32.basename(m.path)}`, summary: why, why: 'DLLs are code that runs inside another program, so a malicious DLL inherits that program\'s trust and network access.', location: { type: 'file', path: m.path }, evidence: [...evidenceFor(ctx, m.path), ['Loaded by', m.procs.map((p) => `${p.name} (${p.pid})`).join(', ')]], file: m.path, actions: ['reveal', 'scanfile', 'vt', 'quarantine', 'trust'] });
  }

  // -------------------------------------------------- dropped files
  const files = [];
  for (const f of raw.files || []) {
    const i = ctx.info(f.path);
    if (!i || i.exists === false) continue;
    if (/\\\$recycle\.bin\\.*\\\$i[^\\]*$/i.test(f.path)) continue; // $I… files are deletion records written by Windows, not programs
    const ext = lc(path.win32.extname(f.path)).slice(1);
    const isExe = ['exe', 'dll', 'scr', 'com', 'pif', 'cpl', 'msi'].includes(ext);
    const isScript = ['bat', 'cmd', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'hta', 'ps1', 'jar'].includes(ext);
    let sev = null; let why = '';
    if (f.where === 'Double extension') { sev = 'high'; why = `"${path.win32.basename(f.path)}" pretends to be a document or picture but is actually a .${ext} program. This trick is used to get people to run malware.`; }
    else if (['Recycle Bin'].includes(f.where) && isExe && i.status !== 'Valid') { sev = 'low'; why = 'Unsigned program you deleted, still sitting in the Recycle Bin. Harmless unless something is still running it; emptying the bin removes it.'; }
    else if (['AppData\\Roaming (top level)', 'AppData\\Local (top level)', 'Public folder', 'ProgramData (top level)', 'User folder (top level)', 'Windows Temp'].includes(f.where)) {
      if (isExe && i.status !== 'Valid') { sev = 'medium'; why = `Unsigned ${ext.toUpperCase()} dropped in ${f.where}. Installed programs normally live in their own sub-folder; droppers leave payloads loose like this.`; }
      else if (isScript && f.where !== 'Windows Temp') { sev = 'low'; why = `Script file loose in ${f.where}.`; }
    } else if (f.where === 'Temp folder' && isExe && i.status !== 'Valid' && i.hidden) { sev = 'medium'; why = 'Hidden, unsigned program in your Temp folder.'; }
    if (sev && i.hidden && sev === 'low') sev = 'medium';
    const item = { ...f, sev, why, ext, signer: i.signer || '', sigStatus: i.status, size: i.size, created: i.created, modified: i.modified, hidden: i.hidden, company: i.company || '', desc: i.desc || '' };
    files.push(item);
    if (sev) add({ cat: 'file', key: 'file|' + lc(f.path), sev, title: `Suspicious file: ${path.win32.basename(f.path)}`, summary: why, why: 'Recently created programs and scripts in hiding places are checked, because that is where droppers and RAT installers leave their payloads.', location: { type: 'file', path: f.path }, evidence: [...evidenceFor(ctx, f.path), ...(f.zone && f.zone.host ? [['Downloaded from', f.zone.host]] : []), ...(f.zone && f.zone.referrer ? [['Referring page', f.zone.referrer]] : [])], file: f.path, actions: ['reveal', 'scanfile', 'vt', 'quarantine', 'trust'] });
  }

  // -------------------------------------------------- network exposure
  for (const r of raw.fwRules || []) {
    const i = ctx.info(r.program);
    const w = ctx.where(r.program);
    if ((w && w.sev !== 'low') || (i && i.exists !== false && i.status === 'NotSigned' && ctx.userWritable(r.program))) {
      add({ cat: 'network', key: 'fw|' + r.id, sev: 'medium', title: `Firewall lets the internet reach ${path.win32.basename(r.program)}`, summary: `Inbound rule "${r.name}" allows connections to a program in ${w ? w.tag : 'your user folder'} that is ${i && i.status === 'Valid' ? 'signed' : 'not signed'}.`, why: 'RAT servers add firewall exceptions so their operator can connect in.', location: { type: 'setting', path: 'Windows Defender Firewall › Inbound rules', value: r.name }, evidence: [['Rule', r.name], ['Profiles', r.profile], ...evidenceFor(ctx, r.program)], file: r.program, fw: { id: r.id, name: r.name }, actions: ['disableFwRule', 'openFirewall', 'reveal', 'scanfile', 'trust'] });
    }
  }
  const remoteCfg = raw.remote || {};
  if (remoteCfg.rdp) add({ cat: 'network', key: 'rdp', sev: 'low', title: 'Remote Desktop is turned on', summary: 'Other computers can sign in to this PC remotely.', why: 'Fine if you use it. Exposed Remote Desktop is a common way in for attackers.', location: { type: 'setting', path: 'Settings › System › Remote Desktop' }, actions: ['trust'] });
  if (remoteCfg.services && remoteCfg.services.RemoteRegistry === 'Running') add({ cat: 'network', key: 'remreg', sev: 'medium', title: 'Remote Registry service is running', summary: 'Other computers on the network can read and change this PC\'s registry.', why: 'It is off by default on Windows 11. Attackers switch it on for remote control.', location: { type: 'setting', path: 'services.msc › Remote Registry' }, actions: ['openServices', 'trust'] });
  if (remoteCfg.services && remoteCfg.services.sshd === 'Running') add({ cat: 'network', key: 'sshd', sev: 'low', title: 'OpenSSH server is running', summary: 'This PC accepts SSH logins.', why: 'Fine if you set it up; otherwise turn it off.', location: { type: 'setting', path: 'services.msc › OpenSSH SSH Server' }, actions: ['openServices', 'trust'] });
  const proxy = raw.proxy || {};
  if (proxy.enabled || proxy.autoconfig) add({ cat: 'network', key: 'proxy', sev: 'medium', title: 'Your web traffic goes through a proxy', summary: `Proxy: ${proxy.server || proxy.autoconfig}`, why: 'Fine if work/school set it up. Spyware uses proxies to read and change your browsing.', location: { type: 'registry', key: 'HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings', value: proxy.server ? 'ProxyServer' : 'AutoConfigURL' }, actions: ['regedit', 'trust'] });
  const hosts = [].concat(raw.hosts || []).map((h) => String(h && typeof h === 'object' ? h.value ?? '' : h ?? '').trim()).filter(Boolean);
  const riskyHosts = hosts.filter((h) => /(microsoft|windowsupdate|google|bank|paypal|apple|defender|avast|norton|kaspersky|malwarebytes|eset|bitdefender|virustotal|webroot|steam|discord)/i.test(h));
  if (riskyHosts.length) add({ cat: 'network', key: 'hosts', sev: 'high', title: 'Hosts file redirects important websites', summary: riskyHosts.slice(0, 4).join(' · '), why: 'Malware edits the hosts file to block antivirus updates or send you to fake login pages.', location: { type: 'file', path: 'C:\\Windows\\System32\\drivers\\etc\\hosts' }, evidence: riskyHosts.map((h) => ['Entry', h]), file: 'C:\\Windows\\System32\\drivers\\etc\\hosts', actions: ['reveal', 'trust'] });

  // -------------------------------------------------- accounts & certificates
  const me = lc((raw.user || '').split('\\').pop());
  for (const u of raw.users || []) {
    if (!u.enabled) continue;
    if (/\$$/.test(u.name)) add({ cat: 'account', key: 'user|' + u.name, sev: 'high', title: `Hidden user account: ${u.name}`, summary: 'An enabled account whose name ends in "$" is hidden from the sign-in screen.', why: 'Attackers create hidden accounts to keep access.', location: { type: 'setting', path: 'Computer Management › Local Users and Groups' }, account: u.name, actions: ['disableAccount', 'openUsers', 'trust'] });
    if (/^guest$/i.test(u.name)) add({ cat: 'account', key: 'guest', sev: 'medium', title: 'Guest account is enabled', summary: 'Anyone can sign in without a password.', why: 'The Guest account is off by default.', location: { type: 'setting', path: 'Computer Management › Local Users and Groups' }, actions: ['openUsers', 'trust'] });
  }
  const adminNames = (raw.admins || []).map((a) => a.split('\\').pop());
  for (const a of adminNames) {
    const u = (raw.users || []).find((x) => lc(x.name) === lc(a));
    if (!u || !u.enabled || lc(a) === me || lc(a) === 'administrator') continue;
    add({ cat: 'account', key: 'admin|' + lc(a), sev: 'low', title: `Another administrator account: ${a}`, summary: `"${a}" has full control of this PC${u.lastLogon ? `, last signed in ${u.lastLogon.replace('T', ' ')}` : ''}.`, why: 'Fine if you or someone you trust made it. Attackers add admin accounts to get back in later.', location: { type: 'setting', path: 'Settings › Accounts › Other users' }, evidence: [['Account', a], ['Last sign-in', (u.lastLogon || 'never').replace('T', ' ')], ['Password set', (u.pwdSet || '—').replace('T', ' ')]], account: a, actions: ['disableAccount', 'openUsers', 'trust'] });
  }
  const MITM = /(fiddler|charles proxy|mitmproxy|portswigger|burp|superfish|edellroot|komodia|privdog|netfilter|eset ssl filter|avast.*web|kaspersky anti-virus personal root)/i;
  for (const c of raw.certs || []) {
    const isUser = c.store === 'CurrentUser';
    if (MITM.test(c.subject) || isUser) add({ cat: 'cert', key: 'cert|' + c.thumb, sev: MITM.test(c.subject) && !/eset|avast|kaspersky/i.test(c.subject) ? 'high' : 'medium', title: `Extra trusted root certificate: ${(c.subject.match(/CN=([^,]+)/) || [, c.subject])[1]}`, summary: `Installed in the ${c.store} trusted root store. Whoever holds its private key can impersonate any secure website on this PC.`, why: 'Antivirus web shields and developer proxies install these on purpose. Spyware installs them to read your HTTPS traffic.', location: { type: 'setting', path: `certmgr › Trusted Root Certification Authorities (${c.store})`, value: c.thumb }, evidence: [['Subject', c.subject], ['Issuer', c.issuer], ['Valid', `${(c.from || '').slice(0, 10)} → ${(c.to || '').slice(0, 10)}`], ['Thumbprint', c.thumb]], actions: ['openCerts', 'trust'] });
  }
  for (const bp of raw.browserPolicies || []) {
    add({ cat: 'browser', key: 'bpol|' + bp.browser + bp.value, sev: 'medium', title: `${bp.browser} is forced to install an extension`, summary: `Policy installs "${bp.value.split(';')[0]}" and stops you removing it.`, why: 'Home PCs have no browser policies. Adware and spyware add force-install policies so their extension cannot be removed.', location: { type: 'registry', key: bp.key }, evidence: [['Registry', bp.key], ['Value', bp.value]], actions: ['regedit', 'trust'] });
  }
  for (const ext of opts.extensions || []) {
    if (ext.sev) add({ cat: 'browser', key: 'ext|' + ext.browser + '|' + ext.id, sev: ext.sev, title: `${ext.browser} extension: ${ext.name}`, summary: ext.why, why: 'Browser extensions can read every page you visit, including passwords you type. Extensions from outside the official store skip Google/Mozilla review.', location: { type: 'file', path: ext.dir }, evidence: [['Extension ID', ext.id], ['Profile', ext.profile], ['Source', ext.source], ['Permissions', ext.perms.join(', ') || 'none']], file: null, revealDir: ext.dir, actions: ['revealDir', 'trust'] });
  }

  // -------------------------------------------------- privacy
  const privacy = (raw.privacy || []).map((e) => ({ ...e, capName: { webcam: 'Camera', microphone: 'Microphone', location: 'Location' }[e.cap] || e.cap }));

  // -------------------------------------------------- performance
  const perf = analyzePerf(raw, processes, autoruns, add);

  // -------------------------------------------------- finish
  const trusted = new Set(opts.trusted || []);
  const all = F.map((f) => ({ ...f, trusted: trusted.has(f.id) }));
  all.sort((a, b) => SEV_ORDER[a.sev] - SEV_ORDER[b.sev] || a.title.localeCompare(b.title));
  const visible = all.filter((f) => !f.trusted);
  const sec = visible.filter((f) => f.cat !== 'speed');
  const spd = visible.filter((f) => f.cat === 'speed');
  const n = (list, s) => list.filter((f) => f.sev === s).length;
  const secScore = Math.max(0, 100 - 40 * n(sec, 'threat') - Math.min(54, 18 * n(sec, 'high')) - Math.min(30, 6 * n(sec, 'medium')) - Math.min(8, n(sec, 'low')));
  const spdScore = Math.max(0, 100 - Math.min(54, 18 * n(spd, 'high')) - Math.min(40, 8 * n(spd, 'medium')) - Math.min(12, 2 * n(spd, 'low')));

  const coverage = {
    processes: procs.length, autoruns: (raw.autoruns || []).length, tasks: (raw.autoruns || []).filter((a) => a.kind === 'Scheduled task').length,
    services: (raw.autoruns || []).filter((a) => a.kind === 'Service').length, drivers: (raw.autoruns || []).filter((a) => a.kind === 'Driver').length,
    hijackPoints: (raw.hijacks || []).length + (wmi.consumers || []).length, dlls: raw.moduleCount || (raw.modules || []).length, files: (raw.files || []).length,
    signatures: Object.keys(raw.files_info || {}).length, connections: conns.length, fwRules: (raw.fwRules || []).length, certs: (raw.certs || []).length,
    extensions: (opts.extensions || []).length, accounts: (raw.users || []).length, deep: !!raw.deep,
  };

  return {
    host: { name: raw.computer, user: raw.user, admin: raw.isAdmin, os: raw.system && raw.system.osName },
    findings: all, score: secScore, speedScore: spdScore, protection, threats, processes, autoruns, hijacks, dlls, files, privacy,
    network: conns.map((c) => { const p = byPid.get(c.pid); return { ...c, proc: p ? p.name : '?', path: p ? p.path : null, flag: c.state === 'Established' ? ODD_PORTS[c.rport] || null : null }; }),
    udp: raw.udp || [], dns: raw.dns || [], fwRules: raw.fwRules || [], remote: remoteCfg, users: raw.users || [], admins: raw.admins || [], certs: raw.certs || [],
    wmi, defender: d || null, defenderPrefs: { ...prefs, exclHidden }, extensions: opts.extensions || [], apps: groupApps(processes),
    installed: installedList(raw.installed || []), perf, coverage, collectSeconds: raw.collectSeconds, lsaProtection: raw.lsaProtection,
  };
}

function editDistance(a, b) {
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) cur.push(Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] !== b[j - 1] ? 1 : 0)));
    prev = cur;
  }
  return prev[b.length];
}

function groupApps(procs) {
  const g = new Map();
  for (const p of procs) {
    const key = lc(p.path || p.name);
    let a = g.get(key);
    if (!a) { a = { key, name: p.desc || p.name.replace(/\.exe$/i, ''), exe: p.name, path: p.path, company: p.company || p.signer, kind: p.kind, count: 0, memMB: 0, cpu: 0, windows: 0, conns: 0, threads: 0, ioMB: 0, sev: null, pids: [] }; g.set(key, a); }
    a.count++; a.memMB = Math.round((a.memMB + (p.memMB || 0)) * 10) / 10; a.cpu = Math.round((a.cpu + (p.cpu || 0)) * 10) / 10;
    a.windows += p.hidden ? 0 : 1; a.conns += p.conns; a.threads += p.threads || 0; a.ioMB += p.ioMB || 0; a.pids.push(p.pid);
    if (p.sev && (!a.sev || SEV_ORDER[p.sev] < SEV_ORDER[a.sev])) a.sev = p.sev;
  }
  return [...g.values()].map((a) => ({ ...a, background: a.windows === 0 })).sort((x, y) => y.memMB - x.memMB);
}

function installedList(items) {
  const seen = new Set(); const out = []; const now = Date.now();
  for (const a of items) {
    const k = lc(a.name); if (seen.has(k)) continue; seen.add(k);
    let days = null; let date = a.installed || '';
    const m = /^(\d{4})(\d{2})(\d{2})$/.exec(date);
    if (m && +m[2] >= 1 && +m[2] <= 12 && +m[3] >= 1 && +m[3] <= 31) { const t = new Date(+m[1], +m[2] - 1, +m[3]).getTime(); days = Math.floor((now - t) / 86400000); date = `${m[1]}-${m[2]}-${m[3]}`; }
    out.push({ ...a, installed: date, days, recent: days != null && days <= 14 });
  }
  return out.sort((a, b) => (a.days ?? 1e9) - (b.days ?? 1e9));
}

const HEAVY = [
  ['overwolf', 'Overwolf', 'Game overlay platform; adds CPU load and can cause input lag.'],
  ['medal', 'Medal.tv', 'Records gameplay constantly in the background (CPU, GPU and disk).'],
  ['nvidia overlay', 'NVIDIA overlay / Instant Replay', 'Instant Replay records constantly; turn it off if you don\'t use it.'],
  ['gamebar', 'Xbox Game Bar', 'Background recording can cost FPS (Settings › Gaming › Captures).'],
  ['wallpaper32', 'Wallpaper Engine', 'Animated wallpapers use the GPU all the time.'], ['wallpaper64', 'Wallpaper Engine', 'Animated wallpapers use the GPU all the time.'],
  ['onedrive', 'OneDrive', 'Syncing large folders uses a lot of disk.'], ['googledrivefs', 'Google Drive', 'Syncing uses disk and network.'], ['dropbox', 'Dropbox', 'Syncing uses disk and network.'],
  ['steamwebhelper', 'Steam web helper', 'Steam\'s built-in browser; uses a lot of RAM while Steam is open.'],
  ['discord', 'Discord', 'Uses a lot of RAM; turn off Hardware Acceleration and the overlay if games stutter.'],
  ['razer', 'Razer Synapse', 'Peripheral/RGB software with several background services.'], ['icue', 'Corsair iCUE', 'RGB software known for high CPU use.'],
  ['armourycrate', 'ASUS Armoury Crate', 'A heavy bundle of background services.'], ['lightingservice', 'ASUS Aura lighting', 'RGB service known for CPU use.'],
  ['lghub', 'Logitech G HUB', 'Peripheral software that can use a lot of RAM.'], ['steelseriesgg', 'SteelSeries GG', 'Peripheral software with background services.'],
  ['ccxprocess', 'Adobe Creative Cloud', 'Several background processes even with Adobe apps closed.'],
  ['mcshield', 'McAfee', 'Third-party antivirus, much heavier than Defender.'], ['nortonsecurity', 'Norton', 'Third-party antivirus, heavier than Defender.'],
  ['avastsvc', 'Avast', 'Third-party antivirus, heavier than Defender.'], ['epicgameslauncher', 'Epic Games Launcher', 'Keeps running in the tray after closing.'],
  ['eadesktop', 'EA app', 'Keeps running in the tray after closing.'], ['battle.net', 'Battle.net', 'Keeps running in the tray after closing.'],
  ['spotify', 'Spotify', 'Moderate RAM use in the background.'], ['ms-teams', 'Microsoft Teams', 'Heavy on RAM in the background.'],
];

function analyzePerf(raw, procs, autoruns, add) {
  const s = raw.system || {};
  const sp = (sev, key, title, summary, fix, extra = {}) => add({ cat: 'speed', key, sev, title, summary, why: fix, fix, location: extra.location || { type: 'other', path: '' }, actions: extra.actions || [], ...extra });
  const total = s.ramTotalMB || 1; const used = total - (s.ramFreeMB || 0); const ramPct = Math.round((100 * used) / total);
  if (ramPct >= 90) sp('high', 'ram', `Memory is ${ramPct}% full`, `${(used / 1024).toFixed(1)} of ${(total / 1024).toFixed(1)} GB in use. Windows is swapping to disk, which makes everything stutter.`, 'Close the biggest apps (Apps page, sorted by memory) or add more RAM.', { actions: ['openActivity'] });
  else if (ramPct >= 80) sp('medium', 'ram', `Memory is ${ramPct}% full`, `${(used / 1024).toFixed(1)} of ${(total / 1024).toFixed(1)} GB in use.`, 'Close apps you are not using.', { actions: ['openActivity'] });
  if (total < 7800) sp('medium', 'ramsize', `Only ${(total / 1024).toFixed(0)} GB of RAM`, '8 GB is the practical minimum for Windows 11 with a browser open; 16 GB is comfortable.', 'A RAM upgrade is the biggest speed boost for this PC.');
  if (s.commitTotalMB && (s.commitTotalMB - s.commitFreeMB) / s.commitTotalMB > 0.9) sp('high', 'commit', 'Virtual memory is almost used up', `${((s.commitTotalMB - s.commitFreeMB) / 1024).toFixed(1)} of ${(s.commitTotalMB / 1024).toFixed(1)} GB committed. Apps may freeze or crash.`, 'Close programs, or let Windows manage the page file size.');
  for (const d of raw.disks || []) {
    if (!d.sizeGB) continue;
    const pct = (100 * d.freeGB) / d.sizeGB;
    if (d.drive.toUpperCase() === 'C:' && (d.freeGB < 10 || pct < 5)) sp('high', 'disk' + d.drive, `Drive C: is almost full (${d.freeGB} GB free)`, 'Windows needs free space for updates, the page file and temp files.', 'See what\'s using space to find the biggest folders and files, empty the Recycle Bin, and uninstall big apps you don\'t use.', { actions: ['space', 'openStorage'] });
    else if (d.freeGB < 20 || pct < 12) sp('medium', 'disk' + d.drive, `Drive ${d.drive} is getting full (${d.freeGB} GB free)`, 'Low free space slows SSDs down.', 'See what\'s using space to find the biggest folders and files.', { actions: ['space', 'openStorage'] });
  }
  for (const pd of raw.physical || []) {
    if (pd.system && pd.media === 'HDD') sp('high', 'hdd', 'Windows is installed on a hard drive (HDD)', `${pd.name}: hard drives are 20–50× slower than SSDs at random reads. This is the #1 cause of a slow PC.`, 'Moving Windows to an SSD is the biggest upgrade possible.');
    if (pd.health && pd.health !== 'Healthy') sp('high', 'health' + pd.name, `Disk health warning: ${pd.name}`, `Windows reports this disk as ${pd.health}. A failing disk causes freezes and can lose data.`, 'Back up your files now.');
    const rel = pd.rel || {};
    if (rel.wear >= 80) sp('medium', 'wear' + pd.name, `SSD is ${rel.wear}% worn: ${pd.name}`, 'Worn SSDs slow down and eventually fail.', 'Plan a replacement and keep backups.');
    if (rel.temp >= 70) sp('medium', 'temp' + pd.name, `Disk is hot (${rel.temp} °C): ${pd.name}`, 'Hot SSDs throttle their speed.', 'Improve airflow or add a heatsink.');
  }
  let upDays = null;
  if (s.boot) { upDays = (Date.now() - new Date(s.boot).getTime()) / 86400000; s.uptimeDays = Math.round(upDays * 10) / 10;
    if (upDays > 14) sp('medium', 'uptime', `Not restarted in ${Math.floor(upDays)} days`, 'Leaked memory and half-finished updates build up. (Shut down with Fast Startup does not reset this; Restart does.)', 'Restart your PC.');
    else if (upDays > 5) sp('low', 'uptime', `Not restarted in ${Math.floor(upDays)} days`, 'A restart clears leaked memory and finishes updates.', 'Restart when convenient.'); }
  if (raw.pendingReboot) sp('low', 'reboot', 'Windows is waiting for a restart', 'Updates are half-installed and may be working in the background.', 'Restart your PC.');
  const pw = raw.power || {};
  if (/saver/i.test(pw.plan || '') || /961cc777/i.test(pw.overlay || '')) sp(pw.onAC ? 'medium' : 'low', 'power', 'Power mode is set to save energy', 'Windows is limiting CPU speed.', 'Settings › System › Power › Power mode: Balanced or Best performance.', { actions: ['openPower'] });
  if (pw.battery && pw.health > 0 && pw.health < 80) sp(pw.health < 60 ? 'medium' : 'low', 'battery', `Battery holds ${pw.health}% of its original charge`, 'A worn battery runs out sooner, and Windows may slow the laptop down to stop it shutting off.' + (pw.cycles ? ` It has been through ${pw.cycles} charge cycles.` : ''), 'Normal after a few years. When it no longer lasts the day, have the battery replaced.', { actions: ['openBattery'] });
  if (s.perfPct && s.perfPct < 50 && pw.onAC) sp('low', 'throttle', `CPU running at ${s.perfPct}% of its rated speed`, 'Usually idle power saving; if it stays low under load, the CPU may be overheating.', 'Check fans and dust; set Power mode to Best performance.');
  for (const p of procs.filter((x) => x.cpu >= 8 && x.name !== 'System Idle Process').sort((a, b) => b.cpu - a.cpu).slice(0, 6)) {
    sp(p.cpu >= 40 ? 'high' : p.cpu >= 15 ? 'medium' : 'low', 'cpu|' + lc(p.path || p.name), `${p.desc || p.name} is using ${Math.round(p.cpu)}% CPU`, `${p.name} (PID ${p.pid})${p.hidden ? ', running hidden in the background' : ''}. Measured over 2 seconds at the start of the scan.`, 'If you don\'t need it right now, close or end it.', { pid: p.pid, file: p.path, location: { type: 'file', path: p.path }, actions: ['reveal', 'kill'] });
  }
  const apps = groupApps(procs);
  for (const g of apps.slice(0, 8)) {
    if (g.memMB >= 1500 && g.kind !== 'system') sp(g.memMB >= 2500 ? 'medium' : 'low', 'mem|' + g.key, `${g.name} is using ${(g.memMB / 1024).toFixed(1)} GB of RAM`, `${g.count} process(es)${g.background ? ', all in the background' : ''}.`, 'Close tabs/windows you are not using, or restart the app.', { file: g.path, location: { type: 'file', path: g.path }, actions: ['openActivity', 'reveal'] });
  }
  const seen = new Set();
  for (const [k, label, why] of HEAVY) {
    const hit = procs.filter((p) => lc(p.name + ' ' + (p.path || '')).includes(k));
    if (!hit.length || seen.has(label)) continue; seen.add(label);
    const mem = hit.reduce((a, p) => a + (p.memMB || 0), 0);
    sp(mem > 300 ? 'low' : 'info', 'heavy|' + label, `${label} is running in the background`, `${why} Using ${Math.round(mem)} MB right now.`, 'Close it from the tray, or stop it starting with Windows.', { file: hit[0].path, location: { type: 'file', path: hit[0].path }, actions: ['openStartupApps', 'reveal'] });
  }
  const runMem = {};
  for (const p of procs) if (p.path) runMem[lc(p.path)] = (runMem[lc(p.path)] || 0) + (p.memMB || 0);
  const login = autoruns.filter((a) => ['Run key', 'Startup folder'].includes(a.kind) && a.enabled !== false);
  // Shared hosts (PowerShell, cmd, svchost...) run many things, so their memory can't be pinned on one startup item.
  const HOST = /[\\/](powershell|pwsh|cmd|svchost|rundll32|wscript|cscript|conhost|taskhostw|mshta|msiexec|dllhost|regsvr32|explorer|wmic|schtasks|sc|reg).exe$/i;
  for (const a of autoruns) a.memMB = HOST.test(a.exe || '') ? 0 : Math.round(runMem[lc(a.exe)] || 0);
  if (login.length > 12) sp('medium', 'startupcount', `${login.length} programs start with Windows`, 'Each one slows boot and sits in memory afterwards.', 'Task Manager › Startup apps: disable the ones you don\'t need right away.', { actions: ['openStartupApps'] });
  else if (login.length > 7) sp('low', 'startupcount', `${login.length} programs start with Windows`, 'Each one slows boot a little.', 'Disable the ones you don\'t need in Task Manager › Startup apps.', { actions: ['openStartupApps'] });
  wifi.findings(wifi.check(raw.wifi, false), add, sp, false);
  // Startup speed: Windows' own timing of recent full starts, and what it says slowed them down.
  const bp = raw.bootPerf || null;
  if (bp) {
    bp.boots = [].concat(bp.boots || []).filter((b) => b && b.ms > 0); bp.slow = [].concat(bp.slow || []).filter(Boolean);
    const byExe = new Map(); for (const a of autoruns) if (a.exe) byExe.set(lc(path.basename(a.exe)), a);
    for (const x of bp.slow) { const a = byExe.get(lc(path.basename(x.file || ''))); if (a) x.autorun = a.id; }
    const last = bp.boots[0];
    if (last && last.ms > 90000) {
      const names = bp.slow.filter((x) => x.kind === 'app' || x.kind === 'service').slice(0, 3).map((x) => x.name);
      sp(last.ms > 150000 ? 'medium' : 'low', 'boottime', `Your PC took ${Math.round(last.ms / 1000)} seconds to start`,
        `Windows timed its last full start: ${Math.round(last.mainMs / 1000)} s until the desktop appeared, then ${Math.round(last.postMs / 1000)} s more for startup apps to settle.` + (names.length ? ` Slowing it down most: ${names.join(', ')}.` : ''),
        'Turn off startup apps you don\'t need. The Startup page shows which ones slow the start down most.', { actions: ['startup', 'openStartupApps'] });
    }
  }
  const junk = raw.junk || []; const junkMB = junk.reduce((a, j) => a + j.mb, 0);
  if (junkMB > 5000) sp('low', 'junk', `${(junkMB / 1024).toFixed(1)} GB of temporary and cache files`, 'Mostly harmless, but it takes up disk space.', 'Press Clean up to pick what to clean, or see what\'s using space.', { actions: ['clean', 'space'] });
  if (procs.length > 320) sp('low', 'proccount', `${procs.length} processes running`, 'A clean Windows 11 runs about 120–180. Background apps add up.', 'Look through the Apps page for things you don\'t need.');
  for (const g of s.gpus || []) {
    if (!g.driverDate || /microsoft|basic/i.test(g.name || '')) continue;
    const age = (Date.now() - new Date(g.driverDate).getTime()) / 86400000; g.driverAgeDays = Math.round(age);
    if (age > 365) sp('low', 'gpu|' + g.name, `Graphics driver is ${(age / 365).toFixed(1)} years old`, `${g.name}, driver ${g.driver}.`, 'Update it from NVIDIA, AMD or Intel for better game performance.');
  }
  return { system: s, disks: raw.disks || [], physical: raw.physical || [], power: pw, junk, junkMB, ramPct, loginItems: login.length, bootPerf: bp, wifi: wifi.check(raw.wifi, false), tweaks: raw.tweaks || {}, pendingReboot: !!raw.pendingReboot, processCount: procs.length };
}

module.exports = { analyze, SEV_ORDER, fmtBytes };
