'use strict';
// Checks most antivirus apps don't show you. Runs in Node on both Windows and macOS.
//  1. Pasted-command attacks ("ClickFix"): the Run box and shell history.
//  2. Account stealers: a modified Discord client, and scripts that send browser/Discord/Roblox/Steam data to a webhook.
//  3. Secrets left lying around: password and recovery files on the Desktop, Documents and Downloads (names only, never contents).
//  4. What changed since the last scan (timeline), with alerts for new admins, new root certificates and extensions that gained access.
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFile } = require('child_process');

const MAC = process.platform === 'darwin';
const HOME = os.homedir();
const hashId = (s) => crypto.createHash('sha1').update(String(s).toLowerCase()).digest('hex').slice(0, 12);
const exists = (p) => { try { fs.accessSync(p); return true; } catch { return false; } };
const short = (s, n = 180) => (s.length > n ? s.slice(0, n - 1) + '…' : s);
const readTail = (p, maxBytes = 256 * 1024) => {
  try {
    const st = fs.statSync(p); const fd = fs.openSync(p, 'r'); const len = Math.min(st.size, maxBytes);
    const buf = Buffer.alloc(len); fs.readSync(fd, buf, 0, len, st.size - len); fs.closeSync(fd);
    return { text: buf.toString('utf8'), mtime: st.mtimeMs };
  } catch { return null; }
};
const sh = (exe, args, timeout = 15000) => new Promise((resolve) => execFile(exe, args, { windowsHide: true, timeout, maxBuffer: 4 << 20 }, (e, out) => resolve(String(out || ''))));

// Home folders to look in. Elevated on Windows we can read every profile, which also catches a second account.
function homes() {
  if (MAC) return [HOME];
  const root = path.join(process.env.SystemDrive || 'C:', 'Users');
  const out = new Set([HOME]);
  try { for (const n of fs.readdirSync(root)) if (!/^(public|default|default user|all users|defaultapppool)$/i.test(n)) { const h = path.join(root, n); if (exists(path.join(h, 'AppData'))) out.add(h); } } catch { /* no access */ }
  return [...out];
}

// ------------------------------------------------------------------------------------------------ 1. pasted commands
// Installers people really do paste. Piping these to a shell is normal.
const KNOWN_INSTALL = /(brew\.sh|raw\.githubusercontent\.com\/homebrew|sh\.rustup\.rs|rustup\.rs|get\.docker\.com|deno\.land|bun\.sh|nvm-sh|ollama\.com|get\.scoop\.sh|astral\.sh|python-poetry\.org|claude\.ai\/install|chocolatey\.org\/install|spicetify|tailscale\.com\/install|get\.pnpm\.io|starship\.rs|ohmyz\.sh|community\.chocolatey|vencord|github\.com\/[\w.-]+\/[\w.-]+\/releases)/i;
const PASTE_RULES = [
  [/\b(powershell|pwsh)(\.exe)?\b[^\n]*\s-(e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\s+[a-z0-9+/=]{16,}/i, 'high', 'runs a hidden (Base64-encoded) PowerShell command'],
  [/\bmshta(\.exe)?\s+["']?(https?:|\\\\|javascript:|vbscript:)/i, 'high', 'uses mshta to run code from the internet'],
  [/\b(rundll32|regsvr32)(\.exe)?\b[^\n]*(https?:|\\\\[\d.]+|@ssl\\|scrobj)/i, 'high', 'loads code from a remote address'],
  [/\b(certutil)(\.exe)?\b[^\n]*-urlcache/i, 'high', 'uses certutil to download a file'],
  [/\b(powershell|pwsh)(\.exe)?\b[^\n]*-w(indowstyle)?\s+h(idden)?/i, 'high', 'starts PowerShell in a hidden window'],
  [/(downloadstring|downloadfile|net\.webclient|start-bitstransfer)/i, 'medium', 'downloads something from the internet'],
  [/\b(iex|invoke-expression)\b/i, 'medium', 'runs whatever text it downloads (Invoke-Expression)'],
  [/base64\s+(-d|--decode|-D)[^\n]*\|\s*(ba|z)?sh\b/i, 'high', 'decodes hidden text and runs it as a script'],
  [/osascript\s+-e[^\n]*(do shell script|curl|password)/i, 'high', 'uses AppleScript to run commands or ask for your password'],
  [/xattr\s+-[a-z]*d[a-z]*\s+com\.apple\.quarantine/i, 'medium', 'removes macOS\'s download safety check from a file'],
  [/curl[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b|(ba|z)?sh\s+-c\s+["']?\$\(\s*curl/i, 'medium', 'downloads a script and runs it straight away'],
  [/\b(irm|iwr|invoke-restmethod|invoke-webrequest)\b[^\n]*\|\s*(iex|invoke-expression)/i, 'medium', 'downloads a script and runs it straight away'],
];
function judgeCommand(cmd) {
  const hits = PASTE_RULES.filter(([re]) => re.test(cmd));
  if (!hits.length) return null;
  const worst = hits.some((h) => h[1] === 'high') ? 'high' : 'medium';
  // A plain "download and run" from a well-known installer is normal.
  if (worst === 'medium' && KNOWN_INSTALL.test(cmd) && !/-enc|hidden|base64|mshta/i.test(cmd)) return null;
  const rawIp = /https?:\/\/\d{1,3}(\.\d{1,3}){3}/.test(cmd);
  return { sev: rawIp ? 'high' : worst, why: [...new Set(hits.map((h) => h[2]))], rawIp };
}
async function runBoxHistory() {
  if (MAC) return [];
  const out = await sh(path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'reg.exe'), ['query', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU']);
  const cmds = [];
  for (const line of out.split(/\r?\n/)) { const m = line.match(/^\s+([a-z])\s+REG_SZ\s+(.+)$/i); if (m) cmds.push(m[2].replace(/\\1$/, '').trim()); }
  return cmds.map((c) => ({ cmd: c, where: { type: 'registry', key: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU' }, source: 'the Windows Run box (Win+R)' }));
}
function shellHistories() {
  const files = [];
  for (const h of homes()) {
    if (MAC) for (const n of ['.zsh_history', '.bash_history']) files.push(path.join(h, n));
    else files.push(path.join(h, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'PowerShell', 'PSReadLine', 'ConsoleHost_history.txt'));
  }
  const out = [];
  for (const f of files) {
    const t = readTail(f); if (!t) continue;
    const lines = t.text.split(/\r?\n/).slice(-600).map((l) => l.replace(/^: \d+:\d+;/, '').trim()).filter(Boolean);
    for (const l of lines) out.push({ cmd: l, where: { type: 'file', path: f }, source: MAC ? 'your Terminal history' : 'your PowerShell history', file: f });
  }
  return out;
}
async function pastedCommands() {
  const all = [...await runBoxHistory(), ...shellHistories()];
  const F = []; const seen = new Set();
  for (const c of all) {
    const v = judgeCommand(c.cmd); if (!v) continue;
    const key = c.cmd.toLowerCase(); if (seen.has(key)) continue; seen.add(key);
    F.push({
      cat: 'paste', key: 'paste|' + hashId(key), sev: v.sev,
      title: `Risky command found in ${c.source}`,
      summary: short(c.cmd, 150),
      reasons: v.why.map((w) => `The command ${w}.`).concat(v.rawIp ? ['It talks to a bare IP address instead of a website name.'] : []),
      why: 'A common trick right now is a fake "verify you are human" or "fix this error" page that tells you to paste a command into Win+R, PowerShell or Terminal. The command installs a password stealer. If you did not type this yourself for a reason you understand, assume your saved passwords and logins were taken: change your important passwords from another device, sign out of all sessions, and run a full antivirus scan.',
      location: c.where, evidence: [['Command', short(c.cmd, 400)]],
      actions: c.where.type === 'registry' ? ['regedit'] : ['reveal'],
    });
    if (F.length >= 6) break;
  }
  return F;
}

// ------------------------------------------------------------------------------------------------ 2. account stealers
const CLEAN_CORE = /^\s*module\.exports\s*=\s*require\(\s*['"]\.\/core\.asar['"]\s*\)\s*;?\s*$/;
const KNOWN_MODS = /(betterdiscord|vencord|equicord|r9inycord|openasar|replugged|powercord|shelter|moonlight)/i;
function findFiles(root, name, depth = 6, out = []) {
  if (depth < 0) return out;
  let ents; try { ents = fs.readdirSync(root, { withFileTypes: true }); } catch { return out; }
  for (const e of ents) {
    const p = path.join(root, e.name);
    if (e.isDirectory()) { if (!/^(node_modules|cache|code cache|gpucache|crashpad|blob_storage|logs?)$/i.test(e.name)) findFiles(p, name, depth - 1, out); }
    else if (e.name === name && /discord_desktop_core/i.test(root)) out.push(p);
  }
  return out;
}
function discordRoots() {
  const roots = [];
  for (const h of homes()) {
    if (MAC) { const as = path.join(h, 'Library', 'Application Support'); for (const n of ['discord', 'discordcanary', 'discordptb', 'Lightcord']) roots.push(path.join(as, n)); }
    else {
      for (const n of ['Discord', 'DiscordCanary', 'DiscordPTB', 'DiscordDevelopment', 'Lightcord']) roots.push(path.join(h, 'AppData', 'Local', n));
      for (const n of ['discord', 'discordcanary', 'discordptb']) roots.push(path.join(h, 'AppData', 'Roaming', n));
    }
  }
  return roots.filter(exists);
}
function discordInjection() {
  const F = [];
  for (const root of discordRoots()) {
    for (const f of findFiles(root, 'index.js')) {
      let txt; try { const st = fs.statSync(f); if (st.size > 4 << 20) continue; txt = fs.readFileSync(f, 'utf8'); } catch { continue; }
      if (CLEAN_CORE.test(txt)) continue;
      const webhook = /discord(app)?\.com\/api\/webhooks\/|api\.telegram\.org\/bot/i.test(txt);
      const mod = KNOWN_MODS.test(txt) && !webhook;
      if (mod) continue; // a client mod the user installed on purpose
      const app = path.basename(root);
      F.push({
        cat: 'stealer', key: 'discord|' + f, sev: webhook ? 'threat' : 'high', file: f,
        title: `${app} has been modified${webhook ? ' to send your login to someone' : ''}`,
        summary: webhook ? 'Code was added to Discord that sends your account token to a webhook. Whoever owns it can log in as you.' : 'Discord\'s core start-up file was changed. Token stealers do this so they can grab your login every time Discord opens.',
        reasons: [webhook ? 'The file contains a Discord webhook or Telegram bot address.' : 'The file should contain one line that loads core.asar, but it contains other code.'],
        why: 'Fix it: quit Discord, delete this Discord folder and its folder in Roaming/Application Support, reinstall Discord from discord.com, then change your Discord password (that logs everyone else out) and turn on two-factor login. Also check for the program that did this: look at Threats and Startup for anything you don\'t recognise.',
        location: { type: 'file', path: f }, actions: ['reveal', 'vt'],
      });
    }
  }
  return F;
}
// Scripts in places malware drops them, that collect logins and send them to a webhook or Telegram bot.
const SEND = /(discord(app)?\.com\/api\/webhooks\/|api\.telegram\.org\/bot|ngrok\.io|pastebin\.com\/api|anonfiles|gofile\.io\/uploadfile)/i;
const LOOT = [[/\.roblosecurity/i, 'Roblox login cookie'], [/local storage[\\/]+leveldb|discord_desktop_core|tokens?\s*=\s*\[/i, 'Discord token'], [/login data|cookies(?!\w)|web data/i, 'saved browser passwords and cookies'],
  [/loginusers\.vdf|ssfn/i, 'Steam login'], [/wallet\.dat|exodus|metamask|electrum|atomic[\\/ ]wallet|phantom/i, 'crypto wallets'], [/keychain|login\.keychain/i, 'macOS Keychain']];
function scriptDirs() {
  const d = [];
  for (const h of homes()) {
    if (MAC) d.push(path.join(h, 'Library', 'LaunchAgents'), path.join(h, 'Library', 'Application Support'), path.join(h, 'Downloads'), path.join(h, 'Desktop'), '/tmp', '/Users/Shared');
    else d.push(path.join(h, 'AppData', 'Roaming'), path.join(h, 'AppData', 'Local', 'Temp'), path.join(h, 'Downloads'), path.join(h, 'Desktop'), path.join(h, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'));
  }
  if (!MAC) d.push(path.join(process.env.ProgramData || 'C:\\ProgramData'), path.join(process.env.SystemDrive || 'C:', 'Users', 'Public'));
  return d.filter(exists);
}
function stealerScripts() {
  const F = []; const EXT = /\.(py|pyw|js|cjs|ps1|bat|cmd|vbs|sh|command|applescript)$/i;
  const cutoff = Date.now() - 120 * 864e5; let budget = 4000;
  const walk = (dir, depth) => {
    if (depth < 0 || budget <= 0 || F.length >= 6) return;
    let ents; try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of ents) {
      if (budget <= 0) return;
      const p = path.join(dir, e.name);
      if (e.isDirectory()) { if (!/^(node_modules|\.git|cache|caches|code cache|gpucache|site-packages|lib|google|microsoft|mozilla|discord|slack|code|npm|npm-cache|pip|jetbrains|adobe|steam|epic.*|nvidia.*)$/i.test(e.name)) walk(p, depth - 1); continue; }
      if (!EXT.test(e.name)) continue;
      budget--;
      let st; try { st = fs.statSync(p); } catch { continue; }
      if (st.size > 2 << 20 || st.mtimeMs < cutoff) continue;
      let txt; try { txt = fs.readFileSync(p, 'utf8'); } catch { continue; }
      if (!SEND.test(txt)) continue;
      const loot = LOOT.filter(([re]) => re.test(txt)).map((l) => l[1]);
      if (!loot.length) continue;
      F.push({
        cat: 'stealer', key: 'script|' + p, sev: loot.length >= 2 ? 'threat' : 'high', file: p,
        title: `Login stealer script: ${e.name}`,
        summary: `This script reads your ${loot.join(', ')} and sends it to an online drop box.`,
        reasons: [`It looks for: ${loot.join(', ')}.`, 'It contains an address used to send stolen data (a webhook, Telegram bot or file-upload site).'],
        why: 'Quarantine it, then from another device change the passwords for anything it lists, sign out of all sessions (Discord, Roblox and Steam all have this), and turn on two-factor login. Check Startup for whatever runs it.',
        location: { type: 'file', path: p }, actions: ['quarantine', 'reveal', 'vt'],
      });
    }
  };
  for (const d of scriptDirs()) walk(d, /Temp$|tmp$/i.test(d) ? 2 : 3);
  return F;
}

// ------------------------------------------------------------------------------------------------ 3. secrets lying around
const SECRET_NAME = /(passwords?|passwd|logins?|credentials|seed[ _-]?phrase|recovery[ _-]?(phrase|codes?|key)|backup[ _-]?codes?|2fa|mnemonic|private[ _-]?key|secret[ _-]?key|wallet[ _-]?(backup|seed|keys?))/i;
const SECRET_EXT = /\.(txt|rtf|docx?|xlsx?|csv|json|md|pages|numbers|odt|ods)$/i;
function secretFiles() {
  const F = [];
  const dirs = [];
  for (const h of homes()) for (const n of ['Desktop', 'Documents', 'Downloads', path.join('OneDrive', 'Desktop'), path.join('OneDrive', 'Documents')]) dirs.push(path.join(h, n));
  const seen = new Set();
  const look = (dir, depth) => {
    let ents; try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of ents) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) { if (depth > 0 && !/^(node_modules|\.git|\$recycle\.bin)$/i.test(e.name)) look(p, depth - 1); continue; }
      let kind = null;
      if (SECRET_EXT.test(e.name) && SECRET_NAME.test(e.name)) kind = /seed|mnemonic|wallet/i.test(e.name) ? 'wallet recovery phrase' : /backup[ _-]?codes?|recovery[ _-]?codes?|2fa/i.test(e.name) ? '2FA backup codes' : /private|secret/i.test(e.name) ? 'private key' : 'password list';
      else if (/^(id_rsa|id_ed25519|id_ecdsa)$/.test(e.name)) kind = 'SSH private key';
      else if (/\.(pem|ppk|p12|pfx)$/i.test(e.name) && /key|private|cert/i.test(e.name)) kind = 'private key';
      else if (/^wallet\.dat$/i.test(e.name)) kind = 'crypto wallet';
      else if (/^\.env(\.local|\.production)?$/.test(e.name) && /desktop|downloads/i.test(dir)) kind = 'app secrets (.env)';
      if (!kind || seen.has(p.toLowerCase())) continue; seen.add(p.toLowerCase());
      F.push({
        cat: 'secret', key: 'secret|' + p, sev: /wallet|private|ssh|password/i.test(kind) ? 'medium' : 'low', file: p,
        title: `Unprotected ${kind}: ${e.name}`,
        summary: `A file that looks like ${/codes|key|phrase/.test(kind) ? '' : 'a '}${kind} is sitting in ${path.basename(dir)}, where any program you run can read it.`,
        reasons: ['Watchtower only looked at the file name. It did not open the file.'],
        why: 'Password stealers grab files with names like this first. Move the contents into a password manager (Bitwarden, 1Password, iCloud Keychain, or your browser\'s built-in one), then delete the file and empty the Recycle Bin/Trash. Keep wallet recovery phrases on paper, not on the computer.',
        location: { type: 'file', path: p }, actions: ['reveal'],
      });
      if (F.length >= 10) return;
    }
  };
  for (const d of dirs) { if (exists(d)) look(d, 2); if (F.length >= 10) break; }
  return F;
}

async function collect(onProgress = () => {}) {
  const safe = async (fn) => { try { return await fn(); } catch { return []; } };
  onProgress({ msg: 'Checking for pasted-command attacks' });
  const a = await safe(pastedCommands);
  onProgress({ msg: 'Checking Discord, Roblox and Steam for account stealers' });
  const b = await safe(discordInjection); const c = await safe(stealerScripts);
  onProgress({ msg: 'Looking for passwords and keys left in files' });
  const d = await safe(secretFiles);
  return [...a, ...b, ...c, ...d].map((f) => ({ ...f, id: hashId(f.cat + '|' + f.key), reasons: f.reasons || [], actions: f.actions || [] }));
}

// ------------------------------------------------------------------------------------------------ 4. what changed
const nameOf = (x) => (typeof x === 'string' ? x : x && (x.display || x.name || x.subject || x.id)) || '';
// Which apps talk to the internet, and on which remote ports. Browsers and the system are left out (they talk to everything).
const NOISY = /^(msedge|chrome|firefox|brave|opera|vivaldi|arc|safari|com\.apple\.webkit.*|svchost|system|lsass|services|searchhost|msedgewebview2|backgroundtaskhost|smartscreen|onedrive|teams|ms-teams|mdnsresponder|apsd|rapportd|nsurlsessiond|trustd|cloudd|identityservicesd|syncdefaultsd|akd|parsecd|chrome_crashpad_handler)(\.exe)?$/i;
const PRIVATE = /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|::1$|fe80:|fc|fd|0\.0\.0\.0|::$)/i;
function netSnap(list) {
  const o = {};
  for (const c of list || []) {
    const app = (c.proc || '').trim(); if (!app || app === '?' || NOISY.test(app) || c.state !== 'Established' || !c.remote || PRIVATE.test(c.remote)) continue;
    const k = app.toLowerCase(); (o[k] = o[k] || { name: app, ports: [] });
    if (!o[k].ports.includes(c.rport)) o[k].ports.push(c.rport);
  }
  return o;
}
function snapshot(res) {
  if (!res) return null;
  const m = (list, key, val) => { const o = {}; for (const x of list || []) { const k = key(x); if (k) o[k] = val(x); } return o; };
  return {
    autoruns: m(res.autoruns, (a) => `${a.kind}|${a.name}`, (a) => ({ name: a.display || a.name, kind: a.kind, cmd: a.command || a.exe || '' })),
    extensions: m(res.extensions, (e) => `${e.browser}|${e.profile || ''}|${e.id}`, (e) => ({ name: e.name, browser: e.browser, access: [...new Set([...(e.perms || []), ...(e.hosts || [])])].sort(), version: e.version || '' })),
    admins: (res.admins || []).map(nameOf).filter(Boolean).sort(),
    users: (res.users || []).map(nameOf).filter(Boolean).sort(),
    certs: m(res.certs, (c) => c.thumbprint || c.sha1 || c.subject || c.name, (c) => ({ name: c.subject || c.name || c.thumbprint })),
    installed: m(res.installed, (a) => a.name, (a) => ({ name: a.name, version: a.version || '' })),
    net: netSnap(res.network),
  };
}
const RISKY_ACCESS = /<all_urls>|^\*:\/\/\*\/\*$|^https?:\/\/\*\/\*$|cookies|webRequest|debugger|nativeMessaging|clipboardRead|history|management|proxy|tabCapture|desktopCapture/;
function diff(prevRes, curRes) {
  const a = snapshot(prevRes); const b = snapshot(curRes);
  if (!a || !b) return { changes: [], findings: [] };
  const changes = []; const findings = [];
  const objDiff = (area, A, B, label) => {
    for (const k of Object.keys(B)) if (!A[k]) changes.push({ type: 'added', area, name: label(B[k]), detail: B[k].cmd || B[k].browser || B[k].version || '' });
    for (const k of Object.keys(A)) if (!B[k]) changes.push({ type: 'removed', area, name: label(A[k]), detail: A[k].cmd || A[k].browser || '' });
  };
  objDiff('Startup', a.autoruns, b.autoruns, (x) => `${x.name} (${x.kind})`);
  for (const k of Object.keys(b.autoruns)) if (a.autoruns[k] && a.autoruns[k].cmd !== b.autoruns[k].cmd) changes.push({ type: 'changed', area: 'Startup', name: b.autoruns[k].name, detail: `Now runs: ${short(b.autoruns[k].cmd, 160)}` });
  objDiff('Extension', a.extensions, b.extensions, (x) => `${x.name} (${x.browser})`);
  for (const k of Object.keys(b.extensions)) {
    const A = a.extensions[k]; const B = b.extensions[k]; if (!A) continue;
    const gained = B.access.filter((p) => !A.access.includes(p));
    if (gained.length) {
      changes.push({ type: 'changed', area: 'Extension', name: `${B.name} (${B.browser})`, detail: `Gained: ${gained.join(', ')}` });
      const risky = gained.filter((p) => RISKY_ACCESS.test(p));
      if (risky.length) findings.push({ cat: 'browser', key: 'extgain|' + k + '|' + B.version, sev: 'medium', title: `Extension gained new powers: ${B.name}`, summary: `After an update, "${B.name}" in ${B.browser} can now use: ${risky.join(', ')}.`, why: 'Popular extensions are sometimes sold and then updated to track or rob their users. If you did not expect this, remove the extension.', reasons: [`Before the last update it could not use ${risky.join(', ')}.`], location: { type: 'setting', path: `${B.browser} › Extensions` }, actions: [] });
    }
  }
  for (const u of b.admins) if (!a.admins.includes(u)) { changes.push({ type: 'added', area: 'Admin account', name: u }); findings.push({ cat: 'account', key: 'newadmin|' + u, sev: 'high', title: `New administrator since the last scan: ${u}`, summary: `"${u}" became an administrator after your previous scan.`, why: 'Attackers add an admin account so they can get back in. If you or someone you trust did not do this, remove the account.', location: { type: 'setting', path: MAC ? 'System Settings › Users & Groups' : 'Settings › Accounts › Other users' }, actions: ['openUsers'] }); }
  for (const u of a.admins) if (!b.admins.includes(u)) changes.push({ type: 'removed', area: 'Admin account', name: u });
  for (const u of b.users) if (!a.users.includes(u)) changes.push({ type: 'added', area: 'User account', name: u });
  for (const u of a.users) if (!b.users.includes(u)) changes.push({ type: 'removed', area: 'User account', name: u });
  for (const k of Object.keys(b.certs)) if (!a.certs[k]) { changes.push({ type: 'added', area: 'Root certificate', name: b.certs[k].name }); findings.push({ cat: 'cert', key: 'newcert|' + k, sev: 'medium', title: 'New trusted root certificate since the last scan', summary: short(b.certs[k].name, 140), why: 'A new root certificate lets whoever owns it read your encrypted web traffic. Fine if you just installed a VPN, antivirus or work software; otherwise remove it.', location: { type: 'setting', path: MAC ? 'Keychain Access › System Roots' : 'certlm.msc › Trusted Root Certification Authorities' }, actions: ['openCerts'] }); }
  if (a.net && b.net) for (const k of Object.keys(b.net)) {
    const B = b.net[k]; const A = a.net[k];
    if (!A) { changes.push({ type: 'added', area: 'Internet use', name: B.name, detail: `Started connecting to the internet (port${B.ports.length > 1 ? 's' : ''} ${B.ports.slice(0, 5).join(', ')})` }); continue; }
    const odd = B.ports.filter((p) => !A.ports.includes(p) && ![80, 443, 53, 853].includes(p));
    if (odd.length) changes.push({ type: 'changed', area: 'Internet use', name: B.name, detail: `New remote port${odd.length > 1 ? 's' : ''}: ${odd.slice(0, 5).join(', ')}` });
  }
  objDiff('App', a.installed, b.installed, (x) => `${x.name}${x.version ? ' ' + x.version : ''}`);
  return { changes, findings: findings.map((f) => ({ ...f, id: hashId(f.cat + '|' + f.key), reasons: f.reasons || [] })) };
}

// ------------------------------------------------------------------------------------------------ 5. "Am I being watched?"
const RC = [['anydesk', 'AnyDesk'], ['teamviewer', 'TeamViewer'], ['rustdesk', 'RustDesk'], ['ultraviewer', 'UltraViewer'], ['splashtop', 'Splashtop'], ['logmein', 'LogMeIn'], ['screenconnect', 'ScreenConnect'], ['connectwise', 'ConnectWise'], ['parsec', 'Parsec'], ['chrome remote desktop', 'Chrome Remote Desktop'], ['remoting_host', 'Chrome Remote Desktop'], ['supremo', 'Supremo'], ['ammyy', 'Ammyy Admin'], ['radmin', 'Radmin'], ['dameware', 'DameWare'], ['tightvnc', 'TightVNC'], ['realvnc', 'RealVNC'], ['vncserver', 'VNC'], ['ultravnc', 'UltraVNC'], ['netsupport', 'NetSupport'], ['atera', 'Atera'], ['kaseya', 'Kaseya'], ['meshagent', 'MeshCentral'], ['zoho assist', 'Zoho Assist'], ['getscreen', 'Getscreen'], ['hoptodesk', 'HopToDesk'], ['action1', 'Action1']];
function watchSummary(res) {
  const F = (res.findings || []).filter((f) => !f.trusted);
  const txt = (f) => `${f.title} ${f.summary || ''} ${(f.reasons || []).join(' ')}`;
  const checks = [];
  const push = (id, name, bad, warn, detail, items = [], page = 'threats') => checks.push({ id, name, level: bad ? 'bad' : warn ? 'warn' : 'ok', detail, items: items.slice(0, 8), page });
  const spy = F.filter((f) => /spyware|stalkerware|keylog|spy app|monitoring software/i.test(txt(f)));
  push('spy', 'Known spyware and stalkerware', spy.length, false, spy.length ? `${spy.length} item${spy.length > 1 ? 's' : ''} match known spying apps.` : 'No known spying apps found.', spy.map((f) => f.title));
  const seen = new Map();
  const look = (s, where) => { const l = String(s || '').toLowerCase(); for (const [k, n] of RC) if (l.includes(k) && !seen.has(n)) seen.set(n, where); };
  for (const p of res.processes || []) look(`${p.name} ${p.path || ''}`, 'running now');
  for (const a of res.autoruns || []) look(`${a.name} ${a.command || ''}`, 'starts automatically');
  for (const a of res.installed || []) look(a.name, 'installed');
  const rc = [...seen].map(([n, w]) => `${n} (${w})`);
  const rcRunning = [...seen.values()].some((w) => w !== 'installed');
  push('remote', 'Remote-control apps', false, rc.length, rc.length ? `Someone with the password could see and control this ${MAC ? 'Mac' : 'PC'} through ${rc.length > 1 ? 'these apps' : 'this app'}. Fine if you set ${rc.length > 1 ? 'them' : 'it'} up yourself.` : 'No remote-control apps found.', rc, 'apps');
  if (rcRunning) checks[checks.length - 1].level = 'warn';
  const r = res.remote || {}; const on = [];
  if (r.rdp) on.push(MAC ? 'Screen Sharing' : 'Remote Desktop'); if (r.assistance) on.push(MAC ? 'Remote Management' : 'Remote Assistance');
  for (const [k, v] of Object.entries(r.services || {})) if (v === 'Running' && !/TermService/.test(k)) on.push(k);
  push('access', 'Remote access switched on', false, on.length, on.length ? `On: ${on.join(', ')}.` : 'Built-in remote access is off.', [], 'network');
  const me = String((res.host && res.host.user) || '').split(/[\\/]/).pop().toLowerCase();
  const others = (res.admins || []).map((a) => (typeof a === 'string' ? a : a.name)).filter((a) => a && a.split(/[\\/]/).pop().toLowerCase() !== me && !/^(administrator|root|_)/i.test(a.split(/[\\/]/).pop()));
  push('admins', 'Other administrator accounts', false, others.length, others.length ? `These accounts have full control: ${others.join(', ')}.` : 'You are the only administrator.', [], 'threats');
  const week = Date.now() - 7 * 864e5;
  const cams = (res.privacy || []).filter((p) => p.start && new Date(p.start).getTime() > week);
  const camApps = [...new Set(cams.map((p) => `${String(p.app).replace(/_[a-z0-9]{13}$/i, '')} (${(p.capName || p.cap || '').toLowerCase()})`))];
  push('cam', 'Camera and microphone in the last 7 days', false, false, MAC ? 'macOS keeps this private. The coloured dot in the menu bar shows when they are on.' : camApps.length ? `Used by: ${camApps.slice(0, 6).join(', ')}. Check you recognise them.` : 'Nothing used them this week.', [], 'privacy');
  const steal = F.filter((f) => f.cat === 'stealer' || f.cat === 'paste');
  push('steal', 'Account stealers and pasted-command attacks', steal.length, false, steal.length ? `${steal.length} found. Change your passwords from another device.` : 'None found.', steal.map((f) => f.title));
  const intercept = F.filter((f) => f.cat === 'cert' || f.cat === 'profile' || /proxy|dns server|hosts file|root certificate|configuration profile/i.test(f.title));
  push('intercept', 'Something reading your web traffic', intercept.some((f) => /high|threat/.test(f.sev)), intercept.length, intercept.length ? 'A proxy, DNS change, profile or extra certificate could let someone see your browsing.' : 'No proxy, DNS hijack, profile or extra certificate found.', intercept.map((f) => f.title));
  const allSites = (res.extensions || []).filter((e) => e.enabled !== false && [...(e.hosts || []), ...(e.perms || [])].some((p) => /<all_urls>|^\*:\/\/\*\/\*$|^https?:\/\/\*\/\*$/.test(p)));
  push('ext', 'Browser extensions that can read every site', false, allSites.length > 0, allSites.length ? `${allSites.length} extension${allSites.length > 1 ? 's' : ''} can read and change every page you visit.` : 'None of your extensions can read every site.', allSites.map((e) => `${e.name} (${e.browser})`), 'threats');
  const bad = checks.filter((c) => c.level === 'bad').length; const warn = checks.filter((c) => c.level === 'warn').length;
  return { verdict: bad ? 'bad' : warn ? 'warn' : 'ok', checks };
}

module.exports = { collect, diff, judgeCommand, watchSummary };
