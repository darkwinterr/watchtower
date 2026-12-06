'use strict';
/* Watchtower v3 UI. Everything renders from `S.res` (the last scan) plus live samples. */

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const SEV = { threat: 0, high: 1, medium: 2, low: 3, info: 4 };
const SEVNAME = { threat: 'Threat', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
const CATNAME = { defender: 'Defender', process: 'Process', autorun: 'Startup', hijack: 'Hijack', wmi: 'WMI', dll: 'DLL', file: 'File', network: 'Network', account: 'Account', cert: 'Certificate', browser: 'Browser', system: 'System', speed: 'Speed', extension: 'Extension', launch: 'Startup', profile: 'Profile', paste: 'Pasted command', stealer: 'Account stealer', secret: 'Exposed secret' };
const fmtMB = (mb) => (mb == null ? '—' : mb >= 1024 ? (mb / 1024).toFixed(1) + ' GB' : Math.round(mb) + ' MB');
const ago = (iso) => { if (!iso) return 'never'; const s = (Date.now() - new Date(iso).getTime()) / 1000; if (s < 90) return 'just now'; if (s < 3600) return Math.round(s / 60) + ' min ago'; if (s < 86400) return Math.round(s / 3600) + ' h ago'; const d = Math.round(s / 86400); return d === 1 ? '1 day ago' : d + ' days ago'; };
const base = (p) => String(p || '').split('\\').pop();
const appName = (a) => { const s = String(a || '').replace(/#/g, '\\'); return s.includes('\\') ? base(s).replace(/\.exe$/i, '') : s.replace(/_[a-z0-9]{13}$/, '').replace(/^Microsoft(Windows)?\./, ''); };

const I = {
  shield: '<path d="M12 2.8l7.2 3v5.4c0 4.6-3 8.5-7.2 10-4.2-1.5-7.2-5.4-7.2-10V5.8l7.2-3z"/>',
  dash: '<rect x="3" y="3" width="7" height="9" rx="2"/><rect x="14" y="3" width="7" height="5" rx="2"/><rect x="14" y="12" width="7" height="9" rx="2"/><rect x="3" y="16" width="7" height="5" rx="2"/>',
  bug: '<path d="M8 9a4 4 0 0 1 8 0v5a4 4 0 0 1-8 0z"/><path d="M12 9v9M4 13h4M16 13h4M5 8l3 2M19 8l-3 2M5 19l3-2M19 19l-3-2M9 5l1.5 1.5M15 5l-1.5 1.5"/>',
  speed: '<path d="M12 14l4-6"/><path d="M3.5 18a9 9 0 1 1 17 0"/>',
  apps: '<rect x="3" y="3" width="7" height="7" rx="2"/><rect x="14" y="3" width="7" height="7" rx="2"/><rect x="3" y="14" width="7" height="7" rx="2"/><rect x="14" y="14" width="7" height="7" rx="2"/>',
  cpu: '<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
  net: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.7 3.7 5.7 3.7 9s-1.2 6.3-3.7 9c-2.5-2.7-3.7-5.7-3.7-9S9.5 5.7 12 3z"/>',
  rocket: '<path d="M5 15c-1.5 1.5-2 5-2 5s3.5-.5 5-2"/><path d="M9 15l-3-3c1-4 4.5-8.5 12-9-.5 7.5-5 11-9 12z"/><circle cx="14.5" cy="9.5" r="1.5"/>',
  eye: '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
  more: '<circle cx="5" cy="12" r="1.2"/><circle cx="12" cy="12" r="1.2"/><circle cx="19" cy="12" r="1.2"/>',
  box: '<path d="M21 8l-9-5-9 5 9 5 9-5z"/><path d="M3 8v8l9 5 9-5V8M12 13v8"/>',
  lock: '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
  phone: '<rect x="6" y="2" width="12" height="20" rx="3"/><path d="M11 18h2"/>',
  puzzle: '<path d="M10 4.5a2 2 0 1 1 4 0V6h4v4h-1.5a2 2 0 1 0 0 4H18v4h-4v-1.5a2 2 0 1 0-4 0V18H6v-4h1.5a2 2 0 1 0 0-4H6V6h4z"/>',
  block: '<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  star: '<path d="M12 3l2.7 5.6 6.1.9-4.4 4.3 1 6.1L12 17l-5.4 2.9 1-6.1L3.2 9.5l6.1-.9z"/>',
  gear: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-2.8 1.2V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-2.8-1.2l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0-1.2-2.8H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.2-2.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 2.8-1.2V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 2.8 1.2l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0 1.2 2.8H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
  scan: '<path d="M3 7V5a2 2 0 0 1 2-2h2M17 3h2a2 2 0 0 1 2 2v2M21 17v2a2 2 0 0 1-2 2h-2M7 21H5a2 2 0 0 1-2-2v-2M7 12h10"/>',
  chev: '<path d="M9 6l6 6-6 6"/>', check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>', x: '<path d="M6 6l12 12M18 6L6 18"/>',
  folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>', sweep: '<path d="M3 6h18M8 6V4a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v2M6 6l1 14a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1l1-14M10 11v6M14 11v6"/>', list: '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>', copy: '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/>', wifi: '<path d="M2 9a15 15 0 0 1 20 0M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0M12 19.5h.01"/>',
};
const ico = (n, cls = 'i') => `<svg class="${cls}" viewBox="0 0 24 24">${I[n] || ''}</svg>`;
const LOGO = '<img class="logo" src="icon.png" alt="">';

// ------------------------------------------------------------------------------------------------ state
const S = {
  res: null, settings: {}, info: {}, page: 'dashboard', scanning: false, prog: { pct: 0, msg: '' },
  perf: null, hist: { cpu: [], ram: [], disk: [], gpu: [], net: [] }, def: new Map(), open: new Set(), busy: new Set(),
  f: { sev: 'all', cat: 'all', q: '', procSort: ['cpu', -1], procQ: '', appQ: '', appBg: false, netQ: '', netEst: true, startKind: 'all', instQ: '' },
  q: null,
};
const isMac = () => S.info.platform === 'darwin';
const PCNAME = () => (isMac() ? 'Mac' : 'PC');
const TABS = [['dashboard', 'Dashboard', 'dash'], ['threats', 'Threats', 'bug'], ['speed', 'Speed', 'speed'], ['apps', 'Apps', 'apps'], ['processes', 'Processes', 'cpu'],
  ['network', 'Network', 'net'], ['startup', 'Startup', 'rocket'], ['privacy', 'Privacy', 'eye'], ['adblock', 'Ad blocker', 'block']];
const MORE = [['clean', 'Clean up', 'sweep'], ['dupes', 'Duplicate files', 'copy'], ['extension', 'Browser extension', 'puzzle'], ['watched', 'Am I being watched?', 'eye'], ['installed', 'Installed', 'box'], ['space', "What's using space", 'folder'], ['quarantine', 'Quarantine', 'lock'], ['changes', 'Changes', 'clock'], ['phone', 'Phone', 'phone'], '-',
  ['whatsnew', "What's new", 'star'], ['settings', 'Settings', 'gear']];

// ------------------------------------------------------------------------------------------------ small UI helpers
function toast(msg, kind = 'ok') {
  if (!msg) return;
  const t = document.createElement('div');
  t.className = 'toast';
  t.innerHTML = `<span class="dot d-${kind === 'ok' ? 'ok' : kind === 'err' ? 'high' : 'low'}"></span><div>${esc(msg)}</div>`;
  $('#toasts').appendChild(t);
  setTimeout(() => { t.classList.add('out'); setTimeout(() => t.remove(), 260); }, kind === 'err' ? 7000 : 4200);
}
function confirmBox(title, body, ok = 'Continue', danger = true) {
  return new Promise((resolve) => {
    const s = document.createElement('div'); s.className = 'scrim';
    s.innerHTML = `<div class="modal"><h3>${esc(title)}</h3><p>${esc(body)}</p><div class="row"><button class="btn" data-r="0">Cancel</button><button class="btn ${danger ? 'primary' : 'primary'}" data-r="1">${esc(ok)}</button></div></div>`;
    const done = (v) => { s.remove(); document.removeEventListener('keydown', key); resolve(v); };
    const key = (e) => { if (e.key === 'Escape') done(false); if (e.key === 'Enter') done(true); };
    s.addEventListener('click', (e) => { const b = e.target.closest('[data-r]'); if (b) done(b.dataset.r === '1'); else if (e.target === s) done(false); });
    document.addEventListener('keydown', key);
    document.body.appendChild(s); $('[data-r="1"]', s).focus();
  });
}
async function busy(btn, fn) {
  if (btn) btn.classList.add('busy');
  try { return await fn(); } finally { if (btn && btn.isConnected) btn.classList.remove('busy'); }
}
const report = (r, okMsg) => { if (!r) return r; if (r.ok) toast(r.msg || okMsg || 'Done.'); else toast(r.msg || 'That did not work.', 'err'); return r; };
const sevDot = (s) => `<span class="dot d-${s || 'ok'}"></span>`;
const sevTag = (s) => (s ? `<span class="tag ${s}">${SEVNAME[s]}</span>` : '');
const icons = new Map();
function iconImg(p) {
  if (!p) return '<span class="ph-ico"></span>';
  const k = p.toLowerCase();
  if (icons.has(k) && icons.get(k)) return `<img src="${icons.get(k)}" alt="">`;
  return `<span class="ph-ico" data-icon="${esc(p)}"></span>`;
}
async function hydrateIcons() {
  for (const el of $$('[data-icon]').slice(0, 120)) {
    const p = el.dataset.icon; const k = p.toLowerCase();
    if (!icons.has(k)) icons.set(k, await wt.icon(p));
    const src = icons.get(k);
    if (src && el.isConnected) { const img = document.createElement('img'); img.src = src; img.alt = ''; el.replaceWith(img); } else el.removeAttribute('data-icon');
  }
}

// ------------------------------------------------------------------------------------------------ top bar
function counts() {
  const fs = S.res ? S.res.findings.filter((f) => !f.trusted) : [];
  const sec = fs.filter((f) => f.cat !== 'speed');
  const worst = (l) => (l.some((f) => f.sev === 'threat' || f.sev === 'high') ? 'high' : l.some((f) => f.sev === 'medium') ? 'medium' : '');
  const auto = sec.filter((f) => f.cat === 'autorun' || f.cat === 'hijack' || f.cat === 'wmi');
  const net = sec.filter((f) => f.cat === 'network');
  const spd = fs.filter((f) => f.cat === 'speed' && SEV[f.sev] <= 2);
  return { threats: [sec.length, worst(sec)], speed: [spd.length, worst(spd)], startup: [auto.length, worst(auto)], network: [net.length, worst(net)] };
}
function drawTabs() {
  const c = counts(); const moreOn = MORE.some((m) => m[0] === S.page);
  $('#tabs').innerHTML = TABS.map(([id, label, ic]) => {
    const n = c[id]; return `<button class="tab ${S.page === id ? 'on' : ''}" data-page="${id}" title="${label}">${ico(ic)}<span class="tl">${label}</span>${n && n[0] ? `<span class="n ${n[1]}">${n[0]}</span>` : ''}</button>`;
  }).join('') + `<button class="tab ${moreOn ? 'on' : ''}" id="moreBtn" title="More">${ico('more')}<span class="tl">${moreOn ? esc(MORE.find((m) => m[0] === S.page)[1]) : 'More'}</span></button><span class="tab-ink" id="ink"></span>`;
  requestAnimationFrame(moveInk);
  const tb = $('#topScan');
  if (S.scanning) { tb.innerHTML = `${ico('x')} Cancel scan · ${S.prog.pct}%`; tb.className = 'btn sm scanbtn'; }
  else { tb.innerHTML = `${ico('scan')} ${S.res ? 'Scan again' : 'Scan now'}`; tb.className = 'btn sm scanbtn primary'; }
  $('#topProg').style.width = S.scanning ? S.prog.pct + '%' : '0';
  drawUpdBtn();
}
// The update button in the top bar: shows on every page as soon as a new version is out.
function updLabel() {
  const u = S.update;
  if (u.ready) return 'Restart to update';
  if (S.upPct != null) return S.upPct >= 100 ? 'Almost ready…' : `Downloading ${S.upPct}%`;
  return S.info.portable ? `Get ${u.version}` : `Update to ${u.version}`;
}
function drawUpdBtn() {
  const b = $('#topUpd'); if (!b) return;
  const u = S.update; b.hidden = !(u && u.available);
  if (b.hidden) { fitTop(); return; }
  b.innerHTML = `${ico('star')}<span class="ul">${esc(updLabel())}</span>`;
  b.title = u.ready ? `Watchtower ${u.version} is downloaded. Restarting installs it in a few seconds.` : `Watchtower ${u.version} is available. You have ${S.info.version}.`;
  b.classList.toggle('ready', !!u.ready);
  fitTop();
}
// The top bar never runs off the window: hide the labels of other tabs, then the rest, until everything fits.
function fitTop() {
  const t = $('.top'); if (!t) return;
  t.classList.remove('c1', 'c2');
  if (t.scrollWidth > t.clientWidth + 1) t.classList.add('c1');
  if (t.scrollWidth > t.clientWidth + 1) t.classList.add('c2');
  requestAnimationFrame(moveInk);
}
window.addEventListener('resize', () => fitTop());
function moveInk() {
  const on = $('#tabs .tab.on'); const ink = $('#ink'); if (!ink) return;
  if (!on) { ink.style.width = '0'; return; }
  ink.style.left = on.offsetLeft + 12 + 'px'; ink.style.width = on.offsetWidth - 24 + 'px';
}
function openMore() {
  const old = $('.menu'); if (old) { old.remove(); return; }
  const b = $('#moreBtn').getBoundingClientRect();
  const m = document.createElement('div'); m.className = 'menu';
  m.style.left = Math.max(8, b.left) + 'px';
  m.innerHTML = MORE.map((x) => (x === '-' ? '<hr>' : `<button data-page="${x[0]}" class="${S.page === x[0] ? 'on' : ''}">${ico(x[2])}${x[1]}${x[3] ? '<span class="soon">Soon</span>' : ''}</button>`)).join('');
  document.body.appendChild(m);
  setTimeout(() => document.addEventListener('click', function close(e) { if (!m.contains(e.target)) { m.remove(); document.removeEventListener('click', close, true); } }, true));
}
function go(page) {
  const m = $('.menu'); if (m) m.remove();
  if (S.page === page) return;
  S.page = page; $('#main').classList.remove('still'); render(); $('#main').scrollTop = 0;
}

// ------------------------------------------------------------------------------------------------ render
const PAGES = {};
function render() {
  drawTabs();
  const fn = PAGES[S.page] || PAGES.dashboard;
  $('#main').innerHTML = `<div class="page">${fn()}</div>`;
  afterRender();
}
function afterRender() { hydrateIcons(); drawCharts(); }
// Keeps scroll position and open details. It redraws the page you're already on, so the page and cards
// must not play their "fade in" again: on the ad blocker page that ran every few seconds and looked like flicker.
function softRender() {
  const m = $('#main'); const y = m.scrollTop; m.classList.add('still'); render(); m.scrollTop = y;
}
const head = (title, sub, right = '') => `<div class="ph"><div><h1>${title}</h1>${sub ? `<p>${sub}</p>` : ''}</div><div class="grow"></div>${right}</div>`;
const needScan = (what) => `<div class="card"><div class="empty"><div class="big">No scan yet</div>Run a scan to see ${what}.<div style="margin-top:14px"><button class="btn primary" data-act="scan">${ico('scan')} Scan now</button></div></div></div>`;

const ringSeen = new Set();
function ring(val, label, sub) {
  const r = 58; const c = 2 * Math.PI * r; const v = val == null ? 0 : val;
  const seen = ringSeen.has(label + v); ringSeen.add(label + v);
  const col = val == null ? 'var(--faint)' : v >= 85 ? '#5fe0a6' : v >= 60 ? '#ffbe55' : '#ff6b6b';
  return `<div class="ring"><svg width="138" height="138" viewBox="0 0 138 138"><circle cx="69" cy="69" r="${r}" fill="none" style="stroke:var(--line)" stroke-width="9"/>
    <circle class="arc" cx="69" cy="69" r="${r}" fill="none" stroke="${col}" style="color:${col}" stroke-width="9" stroke-linecap="round" stroke-dasharray="${c}" stroke-dashoffset="${seen ? c * (1 - v / 100) : c}" data-off="${c * (1 - v / 100)}"/></svg>
    <div class="v"><b>${val == null ? '—' : v}</b><span>${esc(label)}</span></div></div>${sub || ''}`;
}
function animateRings() { requestAnimationFrame(() => requestAnimationFrame(() => $$('.ring .arc').forEach((a) => { a.style.strokeDashoffset = a.dataset.off; }))); }

// ------------------------------------------------------------------------------------------------ findings component
const ACT = {
  reveal: ['Show in folder', 'folder'], revealDir: ['Open folder', 'folder'], scanfile: ['Check with Defender', 'shield'], vt: ['VirusTotal', 'net'], kill: ['End process', 'x'],
  quarantine: ['Quarantine', 'lock'], regedit: ['Open in Registry Editor', 'list'], disableAutorun: ['Disable startup', 'block'], removeWmi: ['Remove WMI subscription', 'block'],
  resetHijack: ['Reset to Windows default', 'check'], removeExclusion: ['Remove exclusion', 'shield'], removeThreats: ['Remove active threats', 'shield'], updateSigs: ['Update definitions', 'shield'],
  disableFwRule: ['Turn off this rule', 'block'], disableAccount: ['Disable account', 'block'],
  openSecurity: ['Open Windows Security', 'shield'], openFirewall: ['Open Firewall rules', 'net'], openServices: ['Open Services', 'gear'], openTasks: ['Open Task Scheduler', 'list'],
  openUsers: ['Open Accounts', 'gear'], revealPlist: ['Show launch file', 'folder'], openFileVault: ['Open FileVault', 'lock'], openUpdates: ['Open Software Update', 'gear'], openUAC: ['Open UAC settings', 'shield'], openBackup: ['Open backup settings', 'shield'], openBattery: ['Open Battery settings', 'gear'], openWifi: ['Open Wi-Fi settings', 'wifi'], startup: ['See startup items', 'rocket'], space: ['See what\'s using space', 'folder'], clean: ['Clean up…', 'check'], openActivity: ['Open Task Manager', 'cpu'],
  openSharing: ['Open Sharing', 'net'], openProfiles: ['Open Device Management', 'gear'], openKeychain: ['Open Keychain Access', 'lock'], openLoginItems: ['Open Login Items', 'rocket'], openCerts: ['Open Certificates', 'lock'], openPower: ['Open Power settings', 'gear'], openStorage: ['Open Storage settings', 'gear'], openStartupApps: ['Open Startup apps', 'rocket'],
};
const CONFIRM = {
  quarantine: (f) => ['Quarantine this file?', `${f.file}\n\nThe file is moved into Watchtower's locked quarantine folder${f.pid ? ' and any running copy is ended' : ''}. You can restore it later from More › Quarantine.`, 'Quarantine'],
  kill: (f) => ['End this process?', `${f.title}\n\nUnsaved work in it will be lost.`, 'End process'],
  disableAutorun: (f) => [isMac() ? 'Stop this starting by itself?' : 'Stop this starting with Windows?', `${f.title}\n\nWatchtower keeps a backup, so you can undo this from More › Quarantine › Disabled items.`, 'Disable'],
  removeWmi: () => ['Remove this WMI subscription?', 'The event consumer and its filter/binding are deleted from root\\subscription. This can\'t be undone, so only do it if you don\'t recognise it.', 'Remove'],
  resetHijack: (f) => ['Reset this to the Windows default?', `${f.title}\n\nThe registry value is put back the way Windows ships it.`, 'Reset'],
  removeExclusion: (f) => ['Remove this Defender exclusion?', `${f.excl && f.excl.value}\n\nDefender will scan it again from now on.`, 'Remove'],
  removeThreats: () => ['Remove active threats?', 'Microsoft Defender will clean or quarantine everything it currently has flagged.', 'Remove'],
  disableFwRule: (f) => ['Turn off this firewall rule?', `${f.fw && f.fw.name}\n\nThe program can no longer accept connections from the internet. You can turn it back on from More › Quarantine.`, 'Turn off'],
  disableAccount: (f) => ['Disable this account?', `"${f.account}" won't be able to sign in. Its files are kept, and you can re-enable it from More › Quarantine.`, 'Disable'],
};
// Plain-language help on every finding: when it's usually harmless (with something specific to check,
// never a blanket "probably fine") and what to press. The first rule that matches wins.
const ADVICE = [
  [/hasn't installed an update/i, 'Not really. It may just be that the PC was off for a while, or an update keeps failing.', 'Open Windows Update and select Check for updates, then restart when it asks. If an update fails again and again, run Settings › System › Troubleshoot › Windows Update.'],
  [/updates are paused/i, 'Yes, if you paused them yourself.', 'Resume updates in Windows Update when you can, so security fixes aren\'t left waiting.'],
  [/windows update is turned off|automatic updates are switched off/i, 'Only if you or a tweaking tool did it on purpose, and even then it leaves the PC unpatched.', 'Turn it back on with the button below. If it turns itself off again, something on the PC is changing it: run a full Defender scan.'],
  [/user account control|uac prompts/i, 'Only if you turned it off yourself. Some games and tweak guides tell people to do this.', 'Open UAC settings and move the slider back to the default, second from the top.'],
  [/secure boot is off/i, 'Often. People turn it off for Linux, older graphics cards or some game mods.', 'If you didn\'t turn it off on purpose, turn it back on in the PC\'s BIOS/UEFI settings. Look up your PC model plus \"enable Secure Boot\".'],
  [/wrong folder|one letter away/i, 'Only if the Where line shows C:\\Windows\\System32 or C:\\Windows\\SysWOW64. Then it\'s the real Windows program: press I trust this.', 'Anywhere else, treat it as malware: click Check with Defender, then Quarantine.'],
  [/marked hidden/i, 'Often. Updaters from Google, Microsoft, Adobe and others hide their tasks on purpose. It\'s probably fine if the Signature line names a company you know and the file is in Program Files.', 'If you recognise the company, press I trust this. If not, use Disable startup: nothing is deleted and you can undo it.'],
  [/hides among windows' own tasks/i, 'Rarely. Some drivers and older apps put tasks there, but malware does it to blend in.', 'Check the Signature line. If it isn\'t a company you know, use Disable startup and scan with Defender.'],
  [/remote-control software|remote control/i, 'Yes, if you or someone you trust installed it on purpose (TeamViewer, AnyDesk, Chrome Remote Desktop, Parsec).', 'If you didn\'t install it, end it, uninstall it from More › Installed, and change your passwords from another device.'],
  [/spyware|trojan|\bRAT\b/i, 'Very rarely. Sometimes a harmless app shares a name with known spyware.', 'Check with Defender and VirusTotal. If either finds something, Quarantine it and change your passwords from another device.'],
  [/no longer exists|left over/i, 'Usually. It points to a file that\'s gone, most often left behind by an app you uninstalled.', 'Use Disable startup to clean it up. It can be undone.'],
  [/process has exited|deletes itself/i, 'Often. Updaters and installers delete themselves when they finish.', 'Run a new scan. If it\'s gone, you don\'t need to do anything.'],
  [/signature is broken|modified after signing/i, 'Rarely. A few apps patch themselves after an update, but malware also does this.', 'Check with Defender and VirusTotal. If you didn\'t just update the app, Quarantine it.'],
  [/unsigned|not digitally signed|no verified publisher/i, 'Often. Many free tools, game mods and small apps aren\'t signed. It\'s fine if you recognise the name and installed it yourself.', 'Not sure? Click Check with Defender and VirusTotal. If both are clean and you know the app, press I trust this.'],
  [/temp folder|downloads folder|appdata|public folder|root of/i, 'Sometimes. Installers and updaters run from these folders for a moment, and some apps live there.', 'If it keeps showing up or starts with your computer, Check with Defender. If you don\'t recognise it, Quarantine it.'],
  [/internet address|connected to/i, 'Often. Games, chat apps, torrent clients and VPNs use unusual ports.', 'If you recognise the app, press I trust this. If not, end it and Check with Defender.'],
];
const CAT_ADVICE = {
  paste: ['Yes, if you remember running it yourself, for example an install command from a project\'s official website (Spicetify, Scoop, Homebrew).', 'If a website or a message told you to paste it, for example to "verify you\'re human", treat it as an attack: run a Defender full scan and change your passwords from another device. Otherwise press I trust this.'],
  stealer: ['Only if it\'s a Discord client mod you installed on purpose, like BetterDiscord or Vencord.', 'Otherwise Quarantine it, reinstall the app, change that account\'s password, and sign out of all other sessions.'],
  secret: ['This only means a file\'s name looks like it holds passwords, codes or keys. Watchtower never opens it.', 'Move what\'s in it into a password manager, then delete the file. Anyone who gets into your computer would look there first.'],
  browser: ['Often. Ad blockers, password managers and translation extensions need to read every site to work.', 'Remove any extension you don\'t use or don\'t recognise from your browser\'s extensions page.'],
  extension: ['Often. Ad blockers, password managers and translation extensions need to read every site to work.', 'Remove any extension you don\'t use or don\'t recognise from your browser\'s extensions page.'],
  cert: ['Sometimes. Antivirus, VPN, parental-control and work software add their own certificates.', 'If you don\'t recognise the name, remove it: it can let someone read your encrypted traffic.'],
  account: ['Yes, if it\'s an account you or someone in your home created.', 'If you don\'t know who made it, use Disable account. It can be undone from More › Quarantine.'],
  defender: ['Only if you turned this off on purpose, for example because you use another antivirus.', 'Otherwise open Windows Security and turn it back on.'],
  system: ['Only if you changed this setting on purpose.', 'Otherwise open the setting with the button below and turn the protection back on.'],
  hijack: ['Rarely. Some security, VPN or work-management software changes these settings.', 'If you don\'t recognise the change, use the reset button. It can be undone.'],
  wmi: ['Rarely. A few management tools use this, but it\'s a favourite hiding place for malware.', 'If you don\'t recognise it, remove it and run a Defender full scan.'],
  speed: ['This isn\'t a security problem, just something that slows your computer down.', 'Fix it if you want more speed. It\'s safe to leave it as it is.'],
  network: ['Often. Games, chat apps and file sharing open ports and make connections.', 'If you recognise the app, press I trust this. If not, turn off the rule or end the app.'],
};
// Help picked by the finding's key, before anything else: for findings whose wording alone can't pick the right help.
const KEY_ADVICE = [
  [/^backup-none|^tm-none/, 'Yes, if you already back up another way, like another backup app or a cloud drive that holds all your files. Then press Hide this.', 'Otherwise set one up: it takes a few minutes and runs by itself after that.'],
  [/^backup-old|^tm-old/, 'Yes, if the backup drive is only unplugged for a while.', 'Connect the backup drive and leave it connected until the backup finishes.'],
  [/^tm-auto/, 'Yes, if you start backups yourself and remember to.', 'Turn on "Back up automatically" in Time Machine settings.'],
  [/^wifi-open/, 'Partly. Sites with HTTPS (a lock in the address bar) still keep your passwords and messages private, but anyone nearby can see which sites you visit.', 'On someone else\'s network, use a VPN or your phone\'s hotspot for anything private. If it\'s your own Wi-Fi, give it a WPA2 or WPA3 password on the router\'s settings page.'],
  [/^wifi-wep/, 'No. WEP can be broken in a few minutes with free tools.', 'If it\'s your router, switch it to WPA2 or WPA3 on its settings page. If it can\'t do that, it\'s time for a new router.'],
  [/^wifi-old/, 'Mostly. Old WPA and TKIP are rarely attacked at home, but they are weak and also cap your Wi-Fi speed.', 'On the router\'s settings page, choose WPA2 (AES) or WPA3. Newer devices connect faster too.'],
];
// Kinds of finding where the kind itself says more than any word in the text.
const CAT_FIRST = ['paste', 'stealer', 'secret', 'browser', 'extension', 'cert', 'account', 'defender', 'system', 'speed'];
const SPEED_ADVICE = [
  [/^boottime/, 'Partly. Updates sometimes make one start slow, so look at the trend on the Startup page.', 'Open the Startup page. "What slowed it down" lists what Windows blamed. Press "Try without it" on apps you don\'t need straight away.'],
  [/^wifisignal/, 'Sometimes. The signal goes up and down as you move around.', 'Move closer to the router or away from walls and metal, use the 5 GHz network if it\'s close, or plug in a network cable.'],
  [/^disk/, "Yes. A nearly full disk slows everything down, and Windows and macOS need free space for updates and memory.", "Press \"See what's using space\" to find the biggest folders and files. Usually the quickest wins are emptying the Trash or Recycle Bin, clearing old Downloads, moving big videos to a USB drive or the cloud, and uninstalling big games or apps you no longer use."],
  [/^junk/, "No. It's only space, and most of it refills as you use your apps.", "Press \"Clean up\" to pick what to clean, like temp files, browser caches and the Recycle Bin. \"See what's using space\" shows exactly where it is."],
  [/^ram$/, "Only a little. Lots of open apps and browser tabs fill memory, and that is normal.", "Close apps and tabs you aren't using. The Apps page shows which use the most memory."],
  [/^ramsize/, "It's not a fault, the PC just has little memory for today's apps and browsers.", "Keep fewer apps and tabs open. If the PC lets you add RAM, going to 16 GB is the biggest speed upgrade."],
  [/^commit/, "Yes. When virtual memory runs out, apps freeze or close without warning.", "Close some programs now. Then make sure the page file is set to \"Automatically manage\" in System › Advanced system settings › Performance › Advanced."],
  [/^hdd/, "Yes, it's the main reason this PC feels slow. Hard drives are many times slower than SSDs.", "Moving Windows to an SSD is the single biggest speed upgrade. A repair shop can clone your drive so nothing is lost."],
  [/^health/, "Yes. The disk itself is reporting a problem, and a failing disk can lose your files.", "Back up your important files today, to a USB drive or the cloud, then plan to replace the disk."],
  [/^wear/, "Not yet. SSDs wear out slowly with use, and a worn one can slow down or fail.", "Keep backups and plan a replacement. It will usually keep working for a while."],
  [/^temp/, "Not if it's brief, like during a big download or game update. If it stays hot, the disk slows itself down.", "Make sure the vents aren't blocked. If it stays hot, clean the dust out or add an SSD heatsink."],
  [/^uptime|^reboot/, "Not a problem, just a reminder.", "Save your work and restart (not Shut down) when it suits you."],
  [/^power/, "Only if you want full speed. Power saving is fine on battery.", "Press \"Open Power settings\" and choose Balanced or Best performance while plugged in."],
  [/^battery/, "No, batteries wear out with use. It just won't last as long between charges.", "Keep an eye on it. When it no longer gets you through the day, have the battery replaced by the maker or a repair shop. Heat and sitting at 100% all day wear it faster."],
  [/^throttle/, "Usually not: the CPU slows down on purpose when it's idle.", "If games or apps feel slow while it's busy, set Power mode to Best performance and check the fans aren't clogged with dust."],
  [/^cpu\|/, "Usually not. Apps are busy for a while when they start, update or sync.", "If it stays high and you don't need the app right now, close it or press End process. If you don't recognise it, look at the Threats page too."],
  [/^mem\|/, "Not really. Browsers and chat apps grow big over time, and it isn't harmful.", "Close tabs or windows you don't need, or restart the app to get the memory back."],
  [/^heavy\|/, "No, it just uses some memory in the background.", "Quit it when you aren't using it, or stop it from starting by itself on the Startup page."],
  [/^startupcount/, "Not a big one. Apps add themselves to startup over time, and each one makes startup a little slower.", "Turn off the ones you don't need right when the PC starts. They still work when you open them yourself."],
  [/^proccount/, "Partly. Lots of background apps add up.", "Look through the Apps page and quit or uninstall what you don't use."],
  [/^gpu\|/, "Not a problem, just an old driver.", "Get the latest driver from NVIDIA, AMD or Intel (or the PC maker\\'s website) for better game performance and fixes."],
];
function adviceFor(f) {
  if (f.cat === 'speed') { const h = SPEED_ADVICE.find(([re]) => re.test(f.key || '')); if (h) { const m = (x) => (isMac() ? x.replace(/Windows and macOS need/g, 'macOS needs').replace(/ or Recycle Bin/g, '').replace(/the Recycle Bin/g, 'the Trash').replace(/press End process/g, 'press End process or quit it from the Dock').replace(/Open Power settings/g, 'Open Power settings (Battery)').replace(/The Apps page/g, 'The Apps page').replace(/Startup page/g, 'Startup page') : x.replace(/Trash or Recycle Bin/g, 'Recycle Bin').replace(/Windows and macOS need/g, 'Windows needs')); return { fine: m(h[1]), todo: m(h[2]), speed: true }; } }
  const text = [f.title, f.summary, ...(f.reasons || [])].join(' ');
  // The first five ADVICE rules are written for system findings (Windows Update, UAC, Secure Boot), which CAT_FIRST would skip.
  const hit = KEY_ADVICE.find(([re]) => re.test(f.key || '')) || (f.cat === 'system' ? ADVICE.slice(0, 5).find(([re]) => re.test(text)) : CAT_FIRST.includes(f.cat) ? null : ADVICE.find(([re]) => re.test(text)));
  let [fine, todo] = hit ? hit.slice(1) : CAT_ADVICE[f.cat] || ['Sometimes. Watchtower shows everything unusual, not only viruses.', 'Read why it was flagged above. If you recognise it, press I trust this. If not, Check with Defender before removing anything.'];
  if (isMac()) {   // no Defender on a Mac
    const m = (s) => s.replace(/Click Check with Defender and VirusTotal/g, 'Click VirusTotal').replace(/Check with Defender and VirusTotal/g, 'VirusTotal').replace(/(click )?Check with Defender/gi, 'check it on VirusTotal').replace(/run a Defender full scan/g, 'check the file on VirusTotal').replace(/Windows Security/g, 'System Settings').replace(/Disable startup/g, 'Disable startup').replace(/Windows/g, 'macOS');
    fine = m(fine); todo = m(todo);
  }
  return { fine, todo };
}
function adviceHtml(f) {
  const d = f.file && S.def.get(f.file.toLowerCase());
  const { fine, todo, speed } = adviceFor(f);
  const clean = d && d.status === 'clean' ? '<p class="ok">Microsoft Defender checked this file and found nothing, which makes a false alarm more likely.</p>' : '';
  const bad = d && d.status === 'threat' ? '<p class="bad">Microsoft Defender says this file is a threat. It\'s not a false alarm: Quarantine it.</p>' : '';
  return `<div class="advice"><div><b>${ico('check')}${speed ? 'Is this a problem?' : 'Could this be a false alarm?'}</b>${bad || `<p>${esc(fine)}</p>${clean}`}</div><div><b>${ico('shield')}What should I do?</b><p>${esc(bad ? 'Quarantine it, then run a Defender quick scan.' : todo)}</p></div></div>`;
}
function locText(l) {
  if (!l) return '';
  if (l.type === 'registry') return `${l.key}${l.value ? `  ›  ${l.value}` : ''}`;
  return `${l.path || ''}${l.value ? `  ›  ${l.value}` : ''}`;
}
function defChip(file) {
  const d = file && S.def.get(file.toLowerCase()); if (!d) return '';
  if (d.status === 'pending') return '<div class="dres"><span class="dot d-info"></span><span class="faint">Microsoft Defender is checking this file…</span></div>';
  if (d.status === 'threat') return `<div class="dres"><span class="dot d-threat"></span><b style="color:#ffb3b3">Microsoft Defender: ${esc(d.threat)}</b></div>`;
  if (d.status === 'clean') return '<div class="dres"><span class="dot d-ok"></span><span class="sub">Microsoft Defender found nothing in this file.</span></div>';
  if (d.status === 'missing') return '<div class="dres"><span class="dot d-info"></span><span class="faint">The file no longer exists.</span></div>';
  return `<div class="dres"><span class="dot d-info"></span><span class="faint">Defender couldn't check it: ${esc(d.msg || '')}</span></div>`;
}
function findingHtml(f, compact = false) {
  const open = S.open.has(f.id); const d = f.file && S.def.get(f.file.toLowerCase());
  const sev = d && d.status === 'threat' ? 'threat' : f.sev;
  const acts = (f.actions || []).filter((a) => a !== 'trust' && (a !== 'kill' || f.pid));
  return `<div class="find ${open ? 'open' : ''} ${f.trusted ? 'trusted' : ''}" data-fid="${f.id}">
    <div class="head" data-act="toggle">${sevDot(sev)}<div style="min-width:0;flex:1">
      <div class="t">${esc(f.title)} ${compact ? '' : `<span class="tag">${CATNAME[f.cat] || f.cat}</span>`}${d && d.status === 'threat' ? '<span class="tag threat">Defender: threat</span>' : ''}${f.trusted ? '<span class="tag ok">Trusted</span>' : ''}</div>
      <div class="s">${esc(f.summary || '')}</div></div>${ico('chev', 'i chev')}</div>
    <div class="body"><div><div class="inner">
      ${defChip(f.file)}
      ${f.reasons && f.reasons.length > 1 ? `<ul class="reasons">${f.reasons.map((r) => `<li>${esc(r)}</li>`).join('')}</ul>` : ''}
      <p class="why">${esc(f.fix && f.fix !== f.why ? f.fix : f.why || '')}</p>
      ${adviceHtml(f)}
      ${f.location && locText(f.location) ? `<div class="ev"><span>Where</span><span>${esc(locText(f.location))}</span>${(f.evidence || []).map(([k, v]) => `<span>${esc(k)}</span><span>${esc(v)}</span>`).join('')}</div>` : (f.evidence || []).length ? `<div class="ev">${f.evidence.map(([k, v]) => `<span>${esc(k)}</span><span>${esc(v)}</span>`).join('')}</div>` : ''}
      <div class="acts">${acts.map((a) => (ACT[a] ? `<button class="btn sm ${['quarantine', 'kill', 'disableAutorun', 'removeWmi', 'removeExclusion', 'disableFwRule', 'disableAccount'].includes(a) ? 'danger' : ''}" data-act="f" data-a="${a}">${ico(ACT[a][1])}${a === 'openUpdates' && !isMac() ? 'Open Windows Update' : a === 'openActivity' && isMac() ? 'Open Activity Monitor' : a === 'openBackup' && isMac() ? 'Open Time Machine' : ACT[a][0]}</button>` : '')).join('')}
        <button class="btn sm" data-act="trust">${f.cat === 'speed' ? (f.trusted ? 'Show this tip again' : `${ico('check')}Hide this tip`) : f.trusted ? 'Stop trusting' : `${ico('check')}I trust this`}</button></div>
    </div></div></div></div>`;
}
async function runFinding(a, f, btn) {
  if (CONFIRM[a]) { const [t, b, ok] = CONFIRM[a](f); if (!(await confirmBox(t, b, ok))) return; }
  if (a === 'revealPlist') return report(await wt.reveal(f.location && f.location.path));
  if (a === 'reveal') return report(await wt.reveal(f.file || (f.location && f.location.path)));
  if (a === 'revealDir') return report(await wt.openDir(f.revealDir));
  if (a === 'scanfile') return checkDefender([f.file], true);
  if (a === 'vt') return busy(btn, async () => report(await wt.vt(f.file)));
  if (a === 'removeThreats') return busy(btn, async () => report(await wt.mp('remove')));
  if (a === 'updateSigs') return busy(btn, async () => report(await wt.mp('update')));
  if (a === 'space') return go('space');
  if (a === 'clean') return go('clean');
  if (a === 'startup') return go('startup');
  if (a.startsWith('open')) return report(await wt.open(a), 'Opened.');
  const r = await busy(btn, () => wt.fix(a, f.id));
  report(r);
  if (r && r.ok && ['quarantine', 'disableAutorun', 'removeWmi', 'resetHijack', 'removeExclusion', 'disableFwRule', 'disableAccount', 'kill'].includes(a)) {
    S.fixed = S.fixed || new Set(); S.fixed.add(f.id);
    const el = $(`[data-fid="${f.id}"]`);
    if (el) { el.style.transition = 'opacity .35s, transform .35s'; el.style.opacity = '.35'; el.querySelector('.t').insertAdjacentHTML('beforeend', '<span class="tag ok">Fixed</span>'); }
  }
}

// ------------------------------------------------------------------------------------------------ Defender double-check
function checkDefender(files, loud = false) {
  const list = [...new Set(files.filter(Boolean))].filter((p) => { const d = S.def.get(p.toLowerCase()); return !d || d.status !== 'pending'; });
  if (!list.length) return;
  for (const p of list) S.def.set(p.toLowerCase(), { status: 'pending' });
  if (loud) toast(`Asking Microsoft Defender to check ${list.length} file(s)…`, 'info');
  softRender();
  wt.defender(list).then(() => {
    const hits = list.filter((p) => (S.def.get(p.toLowerCase()) || {}).status === 'threat');
    if (hits.length) toast(`Microsoft Defender confirmed ${hits.length} threat(s). Quarantine them from the Threats page.`, 'err');
    else if (loud) toast('Microsoft Defender found nothing in the checked file(s).');
  });
}
let defTimer = null;
wt.onDefender((r) => { S.def.set(String(r.file).toLowerCase(), r); clearTimeout(defTimer); defTimer = setTimeout(softRender, 250); });

// ------------------------------------------------------------------------------------------------ scanning
async function startScan(deep) {
  if (S.scanning) { await wt.cancel(); return; }
  S.scanning = true; S.prog = { pct: 1, msg: 'Starting the scanner' }; S.def.clear(); S.fixed = new Set();
  if (S.page !== 'dashboard') S.page = 'dashboard';
  render();
  const r = await wt.scan({ deep: deep ?? S.settings.deep });
  S.scanning = false;
  if (!r.ok) { toast(r.msg, r.msg === 'Scan cancelled.' ? 'info' : 'err'); render(); return; }
  S.res = r.result; S.timeline = null; render();
  const sec = S.res.findings.filter((f) => !f.trusted && f.cat !== 'speed');
  toast(sec.length ? `Scan finished: ${sec.length} security item(s) to look at.` : 'Scan finished: nothing suspicious found.');
  if (S.settings.autoDefender) checkDefender(sec.filter((f) => f.file && SEV[f.sev] <= 2).map((f) => f.file));
}
wt.onProgress((p) => {
  S.prog = p; drawTabs();
  const el = $('#scanMsg'); if (el) { el.textContent = p.msg; $('#scanPct').textContent = p.pct + '%'; $('#scanBar').style.width = p.pct + '%'; }
});
function scanCard() {
  return `<div class="card pad s12"><div class="scanning"><div class="radar"></div><div style="flex:1;min-width:0">
    <h2 style="margin:0 0 4px">Scanning ${S.settings.deep ? '(deep)' : '(quick)'} <span class="grow"></span><span class="num" id="scanPct">${S.prog.pct}%</span></h2>
    <div style="font-size:16px;font-weight:600" id="scanMsg">${esc(S.prog.msg)}</div>
    <div class="pbar"><i id="scanBar" style="width:${S.prog.pct}%"></i></div>
    <div class="sub">Reading processes, auto-starts, services, drivers, hijack points, WMI, Defender, firewall, certificates, DLLs and recently dropped files. A deep scan takes about two minutes. Nothing is changed.</div>
  </div><button class="btn" data-act="scan">Cancel</button></div></div>`;
}

// ------------------------------------------------------------------------------------------------ live performance
const COLORS = { cpu: '#8fb8ff', ram: '#c39bff', disk: '#ffbe55', gpu: '#5fe0a6', net: '#7fe3ff' };
wt.onPerf((s) => {
  S.perf = s;
  const h = S.hist; const push = (k, v) => { h[k].push(v); if (h[k].length > 90) h[k].shift(); };
  push('cpu', s.cpu); push('ram', (s.ramUsedMB / s.ramTotalMB) * 100); push('disk', s.disk); push('gpu', s.gpu); push('net', s.netKBs);
  updateLive();
});
function liveVals() {
  const s = S.perf; if (!s) return null;
  return {
    cpu: [Math.round(s.cpu), '%', topBy('c', '%')], ram: [Math.round((s.ramUsedMB / s.ramTotalMB) * 100), '%', `${fmtMB(s.ramUsedMB)} of ${fmtMB(s.ramTotalMB)}`],
    disk: s.disk == null ? [s.diskMBs, 'MB/s', 'read + write'] : [Math.round(s.disk), '%', `${s.diskMBs} MB/s`], gpu: s.gpu == null ? ['—', '', 'not available on Mac'] : [Math.round(s.gpu), '%', topBy('g', '%')], net: [s.netKBs >= 1024 ? (s.netKBs / 1024).toFixed(1) : s.netKBs, s.netKBs >= 1024 ? 'MB/s' : 'KB/s', 'all adapters'],
  };
}
function topBy(k, unit) { const p = (S.perf.procs || []).filter((x) => x.n !== 'Idle').sort((a, b) => b[k] - a[k])[0]; return p && p[k] > 0.5 ? `${p.n} ${p[k]}${unit}` : ''; }
function updateLive() {
  const v = liveVals(); if (!v) return;
  for (const k of Object.keys(v)) {
    const m = $(`[data-meter="${k}"]`);
    if (m) { $('.val', m).innerHTML = `${v[k][0]}<small>${v[k][1]}</small>`; $('.x', m).textContent = v[k][2]; }
    const mini = $(`[data-mini="${k}"]`);
    if (mini) { const pct = k === 'net' ? Math.min(100, (S.perf.netKBs / 12800) * 100) : v[k][1] === 'MB/s' ? Math.min(100, v[k][0] / 5) : v[k][0] === '—' ? 0 : v[k][0]; $('i', mini).style.width = pct + '%'; $('b', mini).textContent = `${v[k][0]}${v[k][1] === '%' ? '%' : ' ' + v[k][1]}`; mini.querySelector('.bar').className = 'bar' + (pct > 90 ? ' bad' : pct > 70 ? ' warn' : ''); }
  }
  drawCharts();
  if (S.page === 'processes' || S.page === 'apps') liveCells();
  const top = $('#liveTop'); if (top) top.innerHTML = liveTopRows();
}
function drawCharts() {
  for (const c of $$('canvas[data-chart]')) {
    const k = c.dataset.chart; const data = S.hist[k]; const w = c.clientWidth; const hgt = c.clientHeight; if (!w) continue;
    const dpr = devicePixelRatio || 1; if (c.width !== w * dpr) { c.width = w * dpr; c.height = hgt * dpr; }
    const g = c.getContext('2d'); g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, w, hgt);
    if (data.length < 2) continue;
    const max = k === 'net' ? Math.max(64, ...data) * 1.15 : 100; const n = 90; const step = w / (n - 1); const x0 = w - (data.length - 1) * step;
    const pts = data.map((v, i) => [x0 + i * step, hgt - 2 - (Math.min(v, max) / max) * (hgt - 4)]);
    const grad = g.createLinearGradient(0, 0, 0, hgt); grad.addColorStop(0, COLORS[k] + '55'); grad.addColorStop(1, COLORS[k] + '00');
    g.beginPath(); g.moveTo(pts[0][0], hgt); pts.forEach(([x, y]) => g.lineTo(x, y)); g.lineTo(pts[pts.length - 1][0], hgt); g.fillStyle = grad; g.fill();
    g.beginPath(); pts.forEach(([x, y], i) => (i ? g.lineTo(x, y) : g.moveTo(x, y))); g.strokeStyle = COLORS[k]; g.lineWidth = 1.6;
    if (!document.body.classList.contains('noglow')) { g.shadowColor = COLORS[k]; g.shadowBlur = 8; }
    g.stroke(); g.shadowBlur = 0;
  }
}
const meter = (k, label) => { const v = liveVals(); return `<div class="card meter s2" data-meter="${k}" style="grid-column:span 1"><div class="lab"><span class="dot" style="background:${COLORS[k]};box-shadow:0 0 8px ${COLORS[k]}"></span>${label}</div>
  <div class="val">${v ? `${v[k][0]}<small>${v[k][1]}</small>` : '—'}</div><div class="x">${v ? esc(v[k][2]) : 'waiting for data'}</div><canvas data-chart="${k}"></canvas></div>`; };
const mini = (k, label) => `<div class="mini" data-mini="${k}"><span class="lab">${label}</span><div class="bar"><i style="width:0"></i></div><b>—</b></div>`;
function liveTopRows() {
  if (!S.perf) return '<tr><td class="faint" colspan="4">Waiting for live data…</td></tr>';
  const nCores = 1;
  return (S.perf.procs || []).filter((p) => p.n !== 'Idle').sort((a, b) => b.c - a.c || b.m - a.m).slice(0, 8).map((p) =>
    `<tr><td><div class="nm"><span class="ell">${esc(p.n)}</span><span class="faint num">${p.p}</span></div></td><td class="r num">${(p.c * nCores).toFixed(1)}%</td><td class="r num">${fmtMB(p.m)}</td><td class="r num">${p.g ? p.g + '%' : '—'}</td></tr>`).join('');
}
function liveCells() {
  if (!S.perf) return; const by = new Map(S.perf.procs.map((p) => [p.p, p]));
  for (const td of $$('[data-lc]')) {
    const pids = td.dataset.pids.split(',').map(Number); let c = 0; let m = 0; let any = false;
    for (const pid of pids) { const p = by.get(pid); if (p) { any = true; c += p.c; m += p.m; } }
    if (!any) continue;
    td.textContent = td.dataset.lc === 'c' ? c.toFixed(1) + '%' : fmtMB(m);
  }
}

// ------------------------------------------------------------------------------------------------ pages
// Banners at the top of the dashboard: a new version, and "try without it" tests waiting for an answer.
function banners() {
  let h = '';
  const u = S.update;
  if (u && u.available) {
    const how = S.info.portable ? 'Opens the download page for the new portable zip.' : isMac() && u.auto === false ? 'Move Watchtower into your Applications folder and updates will install by themselves.'
      : u.ready ? 'It\'s downloaded. Restarting installs it in a few seconds' + (S.settings && S.settings.autoUpdate ? ', or it installs by itself next time you close Watchtower.' : '.') : S.upPct != null ? 'Downloading in the background. You can keep using Watchtower.' : 'Installs in a few seconds and reopens Watchtower.';
    h += `<div class="card banner"><div class="bi">${ico('star')}</div><div class="grow"><b>Watchtower ${esc(u.version)} is available</b><span>You have ${esc(S.info.version)}. ${how}</span></div>
      <div class="acts"><a class="btn" href="${esc(u.page)}" target="_blank">What changed</a><button class="btn primary" data-act="updateNow">${u.ready ? 'Restart to update' : S.upPct != null ? `Downloading ${S.upPct}%` : 'Update now'}</button></div></div>`;
  }
  for (const t of S.trials || []) {
    h += t.restarted
      ? `<div class="card banner warm"><div class="bi">${ico('rocket')}</div><div class="grow"><b>Did everything work without ${esc(t.label)}?</b><span>You restarted after turning it off ${esc(ago(t.at))}. If nothing you use broke, keep it off for a quicker start.</span></div>
        <div class="acts"><button class="btn" data-act="trialUndo" data-id="${esc(t.id)}">Something broke, turn it back on</button><button class="btn primary" data-act="trialKeep" data-id="${esc(t.id)}">Keep it off</button></div></div>`
      : `<div class="card banner"><div class="bi">${ico('clock')}</div><div class="grow"><b>Testing without ${esc(t.label)}</b><span>Restart your ${PCNAME()} whenever it suits you and use it as usual. Watchtower will ask afterwards whether everything still works.</span></div>
        <div class="acts"><button class="btn" data-act="trialUndo" data-id="${esc(t.id)}">Turn it back on now</button></div></div>`;
  }
  return h ? `<div class="banners">${h}</div>` : '';
}

PAGES.dashboard = () => {
  if (S.scanning) return head('Dashboard', `Watchtower is looking through this ${PCNAME()}.`) + `<div class="grid">${scanCard()}</div>` + dashLive();
  return banners() + dashMain();
};
const dashMain = () => {
  if (S.scanning) return head('Dashboard', `Watchtower is looking through this ${PCNAME()}.`) + `<div class="grid">${scanCard()}</div>` + dashLive();
  if (!S.res) {
    return `<div class="grid"><div class="card s12 hero">${LOGO}<div><h1>Let's check this ${PCNAME()}</h1><p>Watchtower looks for spyware, remote-access trojans, hidden startup tricks and anything slowing your ${PCNAME()} down, then shows exactly where each thing lives and how to fix it. Nothing is changed unless you click a fix.</p>
      <div class="split"><button class="btn primary" data-act="scan">${ico('scan')} Run a deep scan</button><button class="btn" data-act="scanQuick">Quick scan</button></div></div></div></div>` + dashLive();
  }
  const r = S.res; const fs = r.findings.filter((f) => !f.trusted);
  const sec = fs.filter((f) => f.cat !== 'speed'); const n = (s) => sec.filter((f) => f.sev === s).length;
  const verdict = n('threat') ? 'Threat found' : n('high') ? 'Needs attention' : n('medium') ? 'Worth a look' : 'Looking clean';
  const spdN = fs.filter((f) => f.cat === 'speed' && SEV[f.sev] <= 2).length;
  const sys = r.perf.system || {};
  const top = sec.slice(0, 6);
  const cov = r.coverage || {};
  return head('Dashboard', `Last scan ${ago(r.meta && r.meta.time)} · ${r.meta && r.meta.deep ? 'deep' : 'quick'} · took ${(r.meta && r.meta.seconds) || r.collectSeconds || '?'}s${r.changes && r.changes.length ? ` · <a href="#" class="lnk" data-page="changes">${r.changes.length} change${r.changes.length === 1 ? '' : 's'} since the last scan</a>` : ''}`,
    `<div class="acts" style="gap:8px"><button class="btn" data-act="report" title="Save a report with your names, paths and IP addresses removed">${ico('list')} Share a private report</button>${isMac() ? '' : `<button class="btn" data-act="mp" data-k="scan" data-t="quick">${ico('shield')} Defender quick scan</button>`}</div>`) +
  `<div class="grid row-eq">
    <div class="card pad s3 score">${ring(r.score, 'security')}<div class="verdict">${verdict}</div><div class="pills">${['threat', 'high', 'medium', 'low'].filter((s) => n(s)).map((s) => `<span class="tag ${s}">${n(s)} ${SEVNAME[s].toLowerCase()}</span>`).join('') || '<span class="tag ok">No issues</span>'}</div>
      <div class="foot"><button class="btn sm" data-page="threats">See details ${ico('chev')}</button></div></div>
    <div class="card pad s3 score">${ring(r.speedScore, 'speed')}<div class="verdict">${r.speedScore >= 85 ? 'Running well' : r.speedScore >= 60 ? 'Some slowdowns' : 'Slowed down'}</div><div class="pills"><span class="tag">${r.perf.processCount} processes</span><span class="tag">${r.perf.loginItems} start ${isMac() ? 'at login' : 'with Windows'}</span></div>
      <div class="foot"><button class="btn sm" data-page="speed">${spdN ? `${spdN} tip(s)` : 'Speed'} ${ico('chev')}</button></div></div>
    <div class="card pad s3"><h2>${ico('shield')} Protection</h2><div class="fill">${(r.protection || []).map((p) => `<div class="chk">${sevDot(p.ok ? 'ok' : p.soft ? 'low' : 'high')}<span>${esc(p.name)}</span><span class="d">${esc(p.detail)}</span></div>`).join('')}</div>
      <div class="foot split">${isMac() ? '<button class="btn sm" data-act="open" data-w="openSecurity">Privacy &amp; Security</button><button class="btn sm" data-act="open" data-w="openUpdates">Software Update</button>' : '<button class="btn sm" data-act="mp" data-k="update">Update definitions</button><button class="btn sm" data-act="open" data-w="openSecurity">Windows Security</button>'}</div></div>
    <div class="card pad s3"><h2>${ico('cpu')} This ${PCNAME()}</h2><div class="kv fill">
      <span>Computer</span><span>${esc(r.host.name)}</span><span>${isMac() ? 'macOS' : 'Windows'}</span><span>${esc((sys.osName || '').replace('Microsoft ', ''))} ${esc(isMac() ? '' : sys.displayVersion || '')}</span>
      <span>Processor</span><span title="${esc(sys.cpu)}">${esc((sys.cpu || '').replace(/\(R\)|\(TM\)|Processor|CPU/g, '').replace(/\s+/g, ' '))}</span>
      <span>Memory</span><span>${fmtMB(sys.ramTotalMB)}${sys.ramSpeed ? ` · ${sys.ramSpeed} MHz` : ''}</span><span>Graphics</span><span>${esc(((sys.gpus || []).find((g) => !/basic|microsoft|trigger/i.test(g.name)) || (sys.gpus || [])[0] || {}).name || '—')}</span>
      <span>Up for</span><span>${sys.uptimeDays != null ? sys.uptimeDays + ' days' : '—'}</span></div></div>
  </div>
  <div class="grid row-eq">
    <div class="card s8"><div class="pad" style="padding-bottom:6px"><h2>Needs your attention<span class="grow"></span>${sec.length > 6 ? `<button class="btn sm" data-page="threats">All ${sec.length}</button>` : ''}</h2></div>
      <div class="list fill">${top.length ? top.map((f) => findingHtml(f)).join('') : `<div class="empty"><div class="okmark">${ico('check')}</div><div class="big">Nothing suspicious</div>Every check came back clean.</div>`}</div></div>
    <div class="card pad s4"><h2>Live <span class="live">now</span></h2><div class="fill">${mini('cpu', 'CPU')}${mini('ram', 'Memory')}${mini('disk', 'Disk')}${mini('gpu', 'GPU')}${mini('net', 'Network')}</div>
      <div class="foot"><button class="btn sm" data-page="speed">Open Speed ${ico('chev')}</button></div></div>
  </div>
  <div class="grid"><div class="card pad s12"><h2>What was checked</h2><div class="tiles">
    ${[['processes', 'processes'], ['autoruns', 'auto-start entries'], ['tasks', 'scheduled tasks'], ['services', 'services'], ['drivers', 'drivers'], ['hijackPoints', 'hijack points'], ['dlls', 'loaded DLLs'], ['files', 'recent files'], ['signatures', 'signatures verified'], ['connections', 'connections'], ['fwRules', 'firewall rules'], ['extensions', 'browser extensions']]
      .map(([k, l]) => `<div class="tile"><b>${cov[k] ?? '—'}</b><span>${l}</span></div>`).join('')}</div></div></div>`;
};
const dashLive = () => `<div class="grid" style="grid-template-columns:repeat(5,minmax(0,1fr))">${meter('cpu', 'CPU')}${meter('ram', 'Memory')}${meter('disk', 'Disk')}${meter('gpu', 'GPU')}${meter('net', 'Network')}</div>`;

PAGES.threats = () => {
  if (!S.res) return head('Threats', 'Spyware, RATs, hijacks and risky settings.') + needScan('security findings');
  const all = S.res.findings.filter((f) => f.cat !== 'speed');
  const cats = {}; for (const f of all) if (!f.trusted) cats[f.cat] = (cats[f.cat] || 0) + 1;
  let list = all.filter((f) => (S.f.sev === 'trusted' ? f.trusted : !f.trusted));
  if (S.f.sev === 'high') list = list.filter((f) => SEV[f.sev] <= 1); else if (S.f.sev === 'medium') list = list.filter((f) => f.sev === 'medium'); else if (S.f.sev === 'low') list = list.filter((f) => SEV[f.sev] >= 3);
  if (S.f.cat !== 'all') list = list.filter((f) => f.cat === S.f.cat);
  const files = all.filter((f) => !f.trusted && f.file).map((f) => f.file);
  const d = S.res.defender || {};
  return head('Threats', 'Every finding says why it was flagged and exactly where it lives.',
    isMac() ? '' : `<button class="btn" data-act="defAll" ${files.length ? '' : 'disabled'}>${ico('shield')} Double-check ${files.length} file(s) with Defender</button>`) +
  `<div class="tools"><div class="seg">${[['all', 'All'], ['high', 'Threat & high'], ['medium', 'Medium'], ['low', 'Low'], ['trusted', 'Trusted']].map(([k, l]) => `<button class="${S.f.sev === k ? 'on' : ''}" data-fsev="${k}">${l}</button>`).join('')}</div>
    <span class="chip ${S.f.cat === 'all' ? 'on' : ''}" data-fcat="all">All areas</span>${Object.entries(cats).map(([c, n]) => `<span class="chip ${S.f.cat === c ? 'on' : ''}" data-fcat="${c}">${CATNAME[c] || c} <span class="c">${n}</span></span>`).join('')}</div>
  <div class="grid"><div class="card s8"><div class="list">${list.length ? list.map((f) => findingHtml(f)).join('') : `<div class="empty"><div class="okmark">${ico('check')}</div><div class="big">Nothing here</div>No findings match this filter.</div>`}</div></div>
    <div class="s4" style="display:flex;flex-direction:column;gap:14px">${isMac() ? macSide() : `
      <div class="card pad"><h2>${ico('shield')} Microsoft Defender</h2>
        <div class="kv"><span>Definitions</span><span>${esc(d.sigVersion || '—')} (${d.sigAgeDays ?? '?'} d)</span><span>Last quick scan</span><span>${esc(ago(d.quickScan))}</span><span>Last full scan</span><span>${esc(ago(d.fullScan))}</span></div>
        <div class="acts" style="margin-top:14px"><button class="btn sm" data-act="mp" data-k="scan" data-t="quick">Quick scan</button><button class="btn sm" data-act="mp" data-k="scan" data-t="full">Full scan</button>
          <button class="btn sm" data-act="mp" data-k="scan" data-t="offline">Offline scan</button><button class="btn sm" data-act="mp" data-k="update">Update definitions</button><button class="btn sm" data-act="mp" data-k="remove">Remove active threats</button></div></div>
      <div class="card pad"><h2>Defender history</h2>${(S.res.threats || []).length ? S.res.threats.map((t) => `<div class="chk">${sevDot(t.active ? 'threat' : 'ok')}<div style="min-width:0"><div class="ell"><b>${esc(t.name)}</b></div><div class="path ell">${esc(t.paths[0] || '')}</div></div><span class="d">${esc(t.statusText)}<br>${esc((t.time || '').slice(0, 10))}</span></div>`).join('') : '<div class="sub">Defender has no detections on record.</div>'}</div>
      <div class="card pad"><h2>Accounts & certificates</h2><div class="kv"><span>Admins</span><span>${esc((S.res.admins || []).map((a) => a.split('\\').pop()).join(', '))}</span><span>Enabled accounts</span><span>${(S.res.users || []).filter((u) => u.enabled).length}</span><span>Root certificates checked</span><span>${(S.res.certs || []).length}</span></div>
        <div class="acts" style="margin-top:12px"><button class="btn sm" data-act="open" data-w="openUsers">Accounts</button><button class="btn sm" data-act="open" data-w="openCerts">Certificates</button></div></div>`}
    </div></div>`;
};
const macSide = () => {
  const r = S.res;
  return `<div class="card pad"><h2>${ico('shield')} macOS protection</h2>${(r.protection || []).map((p) => `<div class="chk">${sevDot(p.ok ? 'ok' : p.soft ? 'low' : 'high')}<span>${esc(p.name)}</span><span class="d">${esc(p.detail)}</span></div>`).join('')}
      <p class="sub" style="margin:12px 0 0">XProtect is the antivirus built into macOS. It updates itself and removes known malware automatically.</p>
      <div class="acts" style="margin-top:12px"><button class="btn sm" data-act="open" data-w="openSecurity">Privacy &amp; Security</button><button class="btn sm" data-act="open" data-w="openUpdates">Software Update</button></div></div>
    <div class="card pad"><h2>Accounts &amp; profiles</h2><div class="kv"><span>Admins</span><span>${esc((r.admins || []).join(', '))}</span><span>User accounts</span><span>${(r.users || []).length}</span><span>Configuration profiles</span><span>${((r.mac && r.mac.profiles.profiles) || []).length}</span><span>Extra trusted certificates</span><span>${(r.certs || []).length}</span></div>
      <div class="acts" style="margin-top:12px"><button class="btn sm" data-act="open" data-w="openUsers">Users &amp; Groups</button><button class="btn sm" data-act="open" data-w="openProfiles">Device Management</button></div></div>`;
};

PAGES.speed = () => {
  const r = S.res; const sp = r ? r.findings.filter((f) => f.cat === 'speed' && !f.trusted) : [];
  const p = r && r.perf;
  return head('Speed', `What is slowing this ${PCNAME()} down right now, and what to do about it.`, r ? `<button class="btn" data-act="open" data-w="openStartupApps">${ico('rocket')} ${isMac() ? 'Login Items' : 'Startup apps'}</button>` : '') + dashLive() +
  `<div class="grid row-eq"><div class="card s7"><div class="pad" style="padding-bottom:6px"><h2>Tips for this PC</h2></div><div class="list fill">${!r ? '<div class="empty">Run a scan to get tips.</div>' : sp.length ? sp.map((f) => findingHtml(f, true)).join('') : `<div class="empty"><div class="okmark">${ico('check')}</div><div class="big">No slowdowns found</div></div>`}</div></div>
    <div class="card s5"><div class="pad" style="padding-bottom:4px"><h2>Busiest right now <span class="live">live</span></h2></div><div class="fill"><table class="tbl"><thead><tr><th>Process</th><th class="r">CPU</th><th class="r">Memory</th><th class="r">GPU</th></tr></thead><tbody id="liveTop">${liveTopRows()}</tbody></table></div></div></div>` +
  (p ? `<div class="grid row-eq"><div class="card pad s6"><h2>Space you can free<span class="grow"></span><button class="btn sm primary" data-act="clean">Clean up…</button></h2><div class="fill">
      ${(p.junk || []).filter((j) => j.mb > 0).sort((a, b) => b.mb - a.mb).map((j) => `<div class="chk">${sevDot(j.cleanable ? 'ok' : 'info')}<div style="min-width:0"><div>${esc(j.name)}</div><div class="path ell">${esc(j.path)}</div></div><span class="d num">${fmtMB(j.mb)}<br><span class="faint">${j.cleanable ? 'safe to clean' : 'managed by its app'}</span></span></div>`).join('')}
      </div><div class="foot sub">"Clean up" lets you pick what to clean: temp files, caches, logs, the ${isMac() ? 'Trash' : 'Recycle Bin'} and more. Your own files are never touched.</div></div>
    <div class="card pad s6"><h2>Drives & settings</h2><div class="fill">
      ${(p.disks || []).map((d) => { const used = 100 - (d.freeGB / d.sizeGB) * 100; return `<div style="margin-bottom:12px"><div class="split"><b>${esc(d.drive)} ${esc(d.label)}</b><span class="right sub num">${d.freeGB} GB free of ${d.sizeGB} GB</span></div><div class="bar ${used > 92 ? 'bad' : used > 80 ? 'warn' : ''}" style="margin-top:6px"><i style="width:${used}%"></i></div></div>`; }).join('')}
      <div class="kv" style="margin-top:6px">${(p.physical || []).map((d) => `<span>${esc(d.media)} · ${esc(d.bus)}</span><span>${esc(d.name)} · ${esc(d.health)}</span>`).join('')}
        <span>${isMac() ? 'Power mode' : 'Power plan'}</span><span>${esc(p.power.plan || '—')}</span>${p.power.battery ? `<span>Battery</span><span>${p.power.charge != null ? `${p.power.charge}% · ${p.power.onAC ? 'charging' : 'on battery'}` : '—'}</span>${p.power.health ? `<span>Battery health</span><span>${p.power.health}% of original${p.power.cycles ? ` · ${p.power.cycles} cycles` : ''}${p.power.condition && !/normal|good/i.test(p.power.condition) ? ` · ${esc(p.power.condition)}` : ''}</span>` : ''}` : ''}${isMac() ? '' : `<span>Game Mode</span><span>${p.tweaks.gameMode ? 'On' : 'Off'}</span><span>GPU scheduling</span><span>${p.tweaks.hags ? 'On' : 'Off'}</span>`}
        ${isMac() ? '' : `<span>Pending restart</span><span>${p.pendingReboot ? 'Yes' : 'No'}</span>`}<span>RAM in use at scan</span><span>${p.ramPct}%</span></div></div>
      <div class="foot split">${isMac() ? '<button class="btn sm" data-page="space">What&#39;s using space</button><button class="btn sm" data-act="open" data-w="openPower">Battery</button><button class="btn sm" data-act="open" data-w="openStorage">Storage</button>' : '<button class="btn sm" data-page="space">What&#39;s using space</button><button class="btn sm" data-act="open" data-w="openPower">Power</button><button class="btn sm" data-act="open" data-w="openGaming">Game Mode</button><button class="btn sm" data-act="open" data-w="openGraphics">Graphics</button>'}</div></div></div>` : '');
};

PAGES.apps = () => {
  if (!S.res) return head('Apps', 'Everything running, grouped by program.') + needScan('running apps');
  let list = S.res.apps.filter((a) => a.kind !== 'protected');
  if (S.f.appBg) list = list.filter((a) => a.background);
  const q = S.f.appQ.toLowerCase(); if (q) list = list.filter((a) => (a.name + ' ' + a.exe + ' ' + (a.company || '')).toLowerCase().includes(q));
  return head('Apps', `${S.res.apps.length} programs running when the scan ran; CPU and memory update live.`) +
  `<div class="tools"><input class="input" placeholder="Search apps" data-in="appQ" value="${esc(S.f.appQ)}"><div class="seg"><button class="${!S.f.appBg ? 'on' : ''}" data-appbg="0">All</button><button class="${S.f.appBg ? 'on' : ''}" data-appbg="1">Background only</button></div></div>
  <div class="card"><div class="scroll"><table class="tbl"><thead><tr><th>App</th><th>Publisher</th><th class="r">Processes</th><th class="r">CPU</th><th class="r">Memory</th><th class="r">Connections</th><th></th><th></th></tr></thead><tbody>
  ${list.map((a) => `<tr><td><div class="nm">${iconImg(a.path)}<span class="ell" title="${esc(a.path || '')}">${esc(a.name)}</span>${a.background ? '<span class="tag">background</span>' : ''}</div></td>
    <td class="faint ell" style="max-width:200px">${esc(a.company || (a.kind === 'system' ? 'Windows' : '—'))}</td><td class="r num">${a.count}</td>
    <td class="r num" data-lc="c" data-pids="${a.pids.join(',')}">${a.cpu}%</td><td class="r num" data-lc="m" data-pids="${a.pids.join(',')}">${fmtMB(a.memMB)}</td><td class="r num">${a.conns || '—'}</td><td>${sevTag(a.sev)}</td>
    <td><div class="rowacts">${a.path ? `<button class="btn sm" data-act="reveal" data-p="${esc(a.path)}">${ico('folder')}</button>` : ''}${a.kind !== 'system' ? `<button class="btn sm danger" data-act="killApp" data-pids="${a.pids.join(',')}" data-n="${esc(a.name)}">End</button>` : ''}</div></td></tr>`).join('')}
  </tbody></table></div></div>`;
};

PAGES.processes = () => {
  if (!S.res) return head('Processes', 'Every process with its signature and location.') + needScan('processes');
  const [key, dir] = S.f.procSort;
  const q = S.f.procQ.toLowerCase();
  let list = S.res.processes.filter((p) => p.pid > 4);
  if (q) list = list.filter((p) => `${p.name} ${p.pid} ${p.path || ''} ${p.signer || ''} ${p.cmd || ''}`.toLowerCase().includes(q));
  const live = S.perf ? new Map(S.perf.procs.map((p) => [p.p, p])) : new Map();
  const val = (p) => key === 'cpu' ? (live.get(p.pid) || {}).c ?? p.cpu : key === 'mem' ? (live.get(p.pid) || {}).m ?? p.memMB : key === 'name' ? p.name.toLowerCase() : key === 'pid' ? p.pid : key === 'sev' ? SEV[p.sev] ?? 9 : (p.signer || '~').toLowerCase();
  list.sort((a, b) => (val(a) > val(b) ? 1 : val(a) < val(b) ? -1 : 0) * dir);
  const th = (k, l, r) => `<th class="${r ? 'r' : ''} ${key === k ? 'sorted' : ''}" data-sort="${k}">${l}${key === k ? (dir > 0 ? ' ↑' : ' ↓') : ''}</th>`;
  return head('Processes', `${list.length} processes · click a column to sort`) +
  `<div class="tools"><input class="input" placeholder="Search name, PID, path, signer, command line" data-in="procQ" value="${esc(S.f.procQ)}" style="min-width:340px"></div>
  <div class="card"><div class="scroll"><table class="tbl"><thead><tr>${th('name', 'Name')}${th('pid', 'PID', 1)}${th('cpu', 'CPU', 1)}${th('mem', 'Memory', 1)}${th('signer', 'Signed by')}<th>Location</th>${th('sev', 'Flag')}<th></th></tr></thead><tbody>
  ${list.slice(0, 400).map((p) => `<tr title="${esc(p.cmd || '')}"><td><div class="nm">${iconImg(p.path)}<span class="ell">${esc(p.name)}</span>${p.hidden ? '<span class="tag">no window</span>' : ''}</div></td><td class="r num faint">${p.pid}</td>
    <td class="r num" data-lc="c" data-pids="${p.pid}">${p.cpu}%</td><td class="r num" data-lc="m" data-pids="${p.pid}">${fmtMB(p.memMB)}</td>
    <td class="ell" style="max-width:170px">${p.os ? `<span class="faint">${isMac() ? 'Apple' : 'Windows'}</span>` : p.sigStatus === 'Valid' ? esc(p.signer) : `<span style="color:var(--medium)">${p.sigStatus === 'NotSigned' ? 'Not signed' : esc(p.sigStatus || '—')}</span>`}</td>
    <td class="path ell" style="max-width:320px">${esc(p.path || '')}</td><td>${sevTag(p.sev)}</td>
    <td><div class="rowacts">${p.path ? `<button class="btn sm" data-act="reveal" data-p="${esc(p.path)}" title="Show in folder">${ico('folder')}</button><button class="btn sm" data-act="defOne" data-p="${esc(p.path)}" title="Check with Defender">${ico('shield')}</button>` : ''}<button class="btn sm danger" data-act="kill" data-pid="${p.pid}" data-n="${esc(p.name)}">End</button></div></td></tr>`).join('')}
  </tbody></table></div></div>`;
};

PAGES.network = () => {
  if (!S.res) return head('Network', 'Who your PC is talking to.') + needScan('network connections');
  const r = S.res; const q = S.f.netQ.toLowerCase();
  let list = r.network.filter((c) => !S.f.netEst || c.state === 'Established');
  if (q) list = list.filter((c) => `${c.proc} ${c.remote} ${c.rport} ${c.lport}`.toLowerCase().includes(q));
  list.sort((a, b) => (b.flag ? 1 : 0) - (a.flag ? 1 : 0) || a.proc.localeCompare(b.proc));
  const nf = r.findings.filter((f) => f.cat === 'network' && !f.trusted);
  const listen = r.network.filter((c) => c.state === 'Listen');
  return head('Network', `${r.network.filter((c) => c.state === 'Established').length} open connections · ${listen.length} listening ports${isMac() ? ' (your apps)' : ` · ${r.fwRules.length} inbound firewall allow-rules`}`) +
  (nf.length ? `<div class="grid"><div class="card s12"><div class="list">${nf.map((f) => findingHtml(f, true)).join('')}</div></div></div><div style="height:14px"></div>` : '') +
  `<div class="tools"><input class="input" placeholder="Search process, address or port" data-in="netQ" value="${esc(S.f.netQ)}"><div class="seg"><button class="${S.f.netEst ? 'on' : ''}" data-netest="1">Established</button><button class="${!S.f.netEst ? 'on' : ''}" data-netest="0">All states</button></div></div>
  <div class="grid"><div class="card s8"><div class="scroll"><table class="tbl"><thead><tr><th>Process</th><th>Remote address</th><th class="r">Port</th><th>State</th><th></th></tr></thead><tbody>
    ${list.slice(0, 500).map((c) => `<tr><td><div class="nm">${iconImg(c.path)}<span class="ell">${esc(c.proc)}</span><span class="faint num">${c.pid}</span></div></td><td class="mono ell" style="max-width:300px">${esc(c.remote)}</td><td class="r num">${c.rport || c.lport}</td><td class="faint">${esc(c.state)}</td><td>${c.flag ? `<span class="tag high">${esc(c.flag)}</span>` : ''}</td></tr>`).join('') || '<tr><td colspan="5" class="faint">No connections.</td></tr>'}
  </tbody></table></div></div>
  <div class="s4" style="display:flex;flex-direction:column;gap:14px">${wifiCard(r)}<div class="card pad"><h2>Remote access</h2>
      ${isMac() ? '' : `<div class="chk">${sevDot(r.remote.rdp ? 'medium' : 'ok')}<span>Remote Desktop</span><span class="d">${r.remote.rdp ? 'On' : 'Off'}</span></div>
      <div class="chk">${sevDot(r.remote.assistance ? 'low' : 'ok')}<span>Remote Assistance</span><span class="d">${r.remote.assistance ? 'Allowed' : 'Off'}</span></div>`}
      ${Object.entries(r.remote.services || {}).map(([k, v]) => `<div class="chk">${sevDot(v === 'Running' ? 'medium' : 'ok')}<span>${esc(k)}</span><span class="d">${esc(v)}</span></div>`).join('')}</div>
    <div class="card pad"><h2>Listening ports</h2><div style="max-height:260px;overflow:auto">${listen.slice(0, 60).map((c) => `<div class="chk"><span class="num" style="width:56px">${c.lport}</span><span class="ell">${esc(c.proc)}</span><span class="d mono">${esc(c.local)}</span></div>`).join('')}</div></div>
    <div class="card pad"><h2>DNS servers</h2>${(r.dns || []).map((d) => `<div class="chk"><span>${esc(d.iface)}</span><span class="d mono">${esc((d.servers || []).join(', '))}</span></div>`).join('') || '<div class="sub">—</div>'}
      <div class="foot"><button class="btn sm" data-act="open" data-w="openFirewall">Firewall rules</button></div></div></div></div>`;
};

function wifiCard(r) {
  const w = (r.perf || {}).wifi; if (!w) return '';
  if (w.level === 'none') return `<div class="card pad"><h2>${ico('wifi')} Wi-Fi</h2><div class="chk">${sevDot('ok')}<span>Not using Wi-Fi</span></div></div>`;
  const sev = { open: 'medium', wep: 'medium', old: 'low', ok: 'ok', unknown: 'info' }[w.level] || 'info';
  return `<div class="card pad"><h2>${ico('wifi')} Wi-Fi${w.ssid ? ` · ${esc(w.ssid)}` : ''}</h2>
    <div class="chk">${sevDot(sev)}<span>Security</span><span class="d">${esc(w.label || 'Unknown')}</span></div>
    ${w.signal != null ? `<div class="chk">${sevDot(w.signal < 20 ? 'medium' : w.signal < 35 ? 'low' : 'ok')}<span>Signal</span><span class="d num">${w.signal}%</span></div>` : ''}
    ${w.level === 'open' ? '<p class="faint" style="font-size:12.5px;margin:6px 0 0">No password on this network. Use a VPN or your phone\'s hotspot for anything private.</p>' : ''}
    <div class="foot"><button class="btn sm" data-act="open" data-w="openWifi">Wi-Fi settings</button></div></div>`;
}

PAGES.startup = () => {
  if (!S.res) return head('Startup', 'Everything that starts by itself.') + needScan('startup items');
  const kinds = isMac() ? [...new Set(S.res.autoruns.map((a) => a.kind))] : ['Run key', 'Startup folder', 'Scheduled task', 'Service', 'Driver'];
  const all = S.res.autoruns;
  const list = (S.f.startKind === 'all' ? all : all.filter((a) => a.kind === S.f.startKind)).slice().sort((a, b) => (SEV[a.sev] ?? 9) - (SEV[b.sev] ?? 9) || (a.display || a.name).localeCompare(b.display || b.name));
  const fids = new Map(S.res.findings.map((f) => [f.autorun, f]));
  const hj = S.res.findings.filter((f) => (f.cat === 'hijack' || f.cat === 'wmi') && !f.trusted);
  const canDisable = (a) => (isMac() ? !!a.file : ['Run key', 'Startup folder', 'Scheduled task', 'Service'].includes(a.kind)) && a.enabled !== false;
  return head('Startup', `${all.length} auto-start entries shown (${isMac() ? 'Apple\'s own launch agents are hidden' : 'trusted Windows services and drivers are hidden'})`, `<button class="btn" data-act="open" data-w="openStartupApps">${ico('rocket')} ${isMac() ? 'Login Items' : 'Windows Startup apps'}</button>`) +
  startupSpeed(canDisable) +
  (hj.length ? `<div class="card" style="margin-bottom:14px"><div class="pad" style="padding-bottom:4px"><h2>Hijack points & WMI</h2></div><div class="list">${hj.map((f) => findingHtml(f, true)).join('')}</div></div>` : '') +
  `<div class="tools"><span class="chip ${S.f.startKind === 'all' ? 'on' : ''}" data-skind="all">All <span class="c">${all.length}</span></span>${kinds.map((k) => `<span class="chip ${S.f.startKind === k ? 'on' : ''}" data-skind="${k}">${k.replace(/ \(.+\)$/, '')}s${/\(/.test(k) ? ' ' + k.match(/\(.+\)/)[0] : ''} <span class="c">${all.filter((a) => a.kind === k).length}</span></span>`).join('')}</div>
  <div class="card"><div class="scroll"><table class="tbl"><thead><tr><th>Name</th><th>Type</th><th>Command</th><th>Signed by</th><th class="r">RAM</th><th>Flag</th><th></th></tr></thead><tbody>
  ${list.map((a) => { const f = fids.get(a.id); return `<tr title="${esc((a.reasons || []).join('\n'))}"><td><div class="nm">${iconImg(a.exe)}<span class="ell">${esc(a.display || a.name)}</span>${a.enabled === false ? '<span class="tag">disabled</span>' : ''}</div></td>
    <td class="faint">${esc(a.kind)}</td><td class="path ell" style="max-width:260px">${esc(a.command || '')}</td>
    <td class="ell" style="max-width:150px">${a.sigStatus === 'missing' ? '<span style="color:var(--medium)">file missing</span>' : a.os ? `<span class="faint">${isMac() ? 'Apple' : 'Windows'}</span>` : a.sigStatus === 'Valid' ? esc(a.signer) : '<span style="color:var(--medium)">Not signed</span>'}</td>
    <td class="r num">${a.memMB ? fmtMB(a.memMB) : '—'}</td><td>${sevTag(a.sev)}</td>
    <td><div class="rowacts">${a.exe && a.sigStatus !== 'missing' ? `<button class="btn sm" data-act="reveal" data-p="${esc(a.target || a.exe)}">${ico('folder')}</button>` : ''}${!isMac() && (a.kind === 'Run key' || a.kind === 'Service' || a.kind === 'Driver') ? `<button class="btn sm" data-act="regedit" data-k="${esc(a.location)}">${ico('list')}</button>` : ''}
      ${canDisable(a) ? `<button class="btn sm" data-act="trialAuto" data-id="${a.id}" data-n="${esc(a.display || a.name)}" title="Turn it off until you've restarted and checked that nothing broke">Try without it</button>` : ''}
      ${canDisable(a) ? `<button class="btn sm danger" data-act="disableAuto" data-id="${a.id}" data-fid="${f ? f.id : ''}" data-n="${esc(a.display || a.name)}">Disable</button>` : ''}</div></td></tr>`; }).join('')}
  </tbody></table></div></div>`;
};

PAGES.privacy = () => {
  if (!S.res) return head('Privacy', 'Camera, microphone, location and browser extensions.') + needScan('privacy information');
  const pv = S.res.privacy.slice().sort((a, b) => (b.active ? 1 : 0) - (a.active ? 1 : 0) || String(b.start || '').localeCompare(String(a.start || '')));
  const ex = S.res.extensions || [];
  const byCap = (c) => pv.filter((p) => p.cap === c);
  const capCard = (c, label, w) => { const l = byCap(c); return `<div class="card pad s4"><h2>${label}${l.some((p) => p.active) ? '<span class="live">in use now</span>' : ''}</h2><div class="fill">${l.slice(0, 8).map((p) => `<div class="chk">${sevDot(p.active ? 'medium' : 'ok')}<span class="ell" style="max-width:220px" title="${esc(p.app.replace(/#/g, '\\'))}">${esc(appName(p.app))}</span><span class="d">${p.active ? 'now' : esc(ago(p.stop || p.start))}</span></div>`).join('') || '<div class="sub">No app has used it.</div>'}</div><div class="foot"><button class="btn sm" data-act="open" data-w="${w}">Privacy settings</button></div></div>`; };
  return head('Privacy', 'Which apps used your camera, microphone and location, and what your browser extensions can see.') +
  (isMac() ? `<div class="grid"><div class="card pad s12"><h2>${ico('eye')} Camera, microphone and location</h2><p class="sub" style="margin:0 0 14px">macOS keeps the history of which app used your camera or microphone private, even from Watchtower. You can see and change which apps are allowed in System Settings. The green or orange dot in the menu bar shows when the camera or microphone is on right now.</p>
    <div class="acts"><button class="btn sm" data-act="open" data-w="openPrivacyCam">Camera</button><button class="btn sm" data-act="open" data-w="openPrivacyMic">Microphone</button><button class="btn sm" data-act="open" data-w="openPrivacyLoc">Location</button></div></div></div>` : `<div class="grid row-eq">${capCard('webcam', 'Camera', 'openPrivacyCam')}${capCard('microphone', 'Microphone', 'openPrivacyMic')}${capCard('location', 'Location', 'openPrivacyLoc')}</div>`) + `
  <div class="grid"><div class="card s12"><div class="pad" style="padding-bottom:4px"><h2>Browser extensions<span class="grow"></span><span class="sub" style="text-transform:none;letter-spacing:0">${ex.length} found in Chrome, Edge, Brave, Vivaldi, Opera and Firefox</span></h2></div>
    <table class="tbl"><thead><tr><th>Extension</th><th>Browser</th><th>Source</th><th>Can access</th><th>Flag</th><th></th></tr></thead><tbody>
    ${ex.map((e) => `<tr title="${esc(e.why || e.desc || '')}"><td><div><b>${esc(e.name)}</b> <span class="faint">${esc(e.version)}</span>${e.enabled === false ? ' <span class="tag">off</span>' : ''}</div><div class="faint ell" style="max-width:360px">${esc(e.desc || '')}</div></td>
      <td>${esc(e.browser)}<div class="faint">${esc(e.profile)}</div></td><td class="faint">${esc(e.source)}</td><td class="ell" style="max-width:260px">${e.broad ? '<span style="color:var(--medium)">every website</span>' : esc((e.hosts || []).slice(0, 2).join(', ') || '—')}${(e.sensitive || []).length ? `<div class="faint">${esc(e.sensitive.join(', '))}</div>` : ''}</td>
      <td>${sevTag(e.sev)}</td><td><div class="rowacts"><button class="btn sm" data-act="openDir" data-p="${esc(e.dir)}">${ico('folder')}</button></div></td></tr>`).join('')}
    </tbody></table></div></div>`;
};

// Apps with updates waiting (Windows, through winget). Checked once per session when the page opens.
function updCheck() {
  if (S.upd && S.upd.checking) return;
  S.upd = { checking: true, apps: (S.upd && S.upd.apps) || [], state: {} };
  wt.outdated().then((r) => { S.upd = { checking: false, apps: r && r.ok ? r.apps : [], err: r && !r.ok ? r.msg : '', at: Date.now(), state: {} }; if (S.page === 'installed') softRender(); });
}
async function updRun(ids) {
  for (const id of ids) {
    if (!S.upd || S.upd.state[id] === 'ok') continue;
    S.upd.state[id] = 'busy'; softRender();
    const r = await wt.upgrade(id);
    S.upd.state[id] = r && r.ok ? 'ok' : 'err'; if (!r || !r.ok) S.upd.errs = { ...(S.upd.errs || {}), [id]: (r && r.msg) || 'That did not work.' };
    const a = S.upd.apps.find((x) => x.id === id);
    if (ids.length === 1 || !(r && r.ok)) report(r, a ? a.name + ' updated.' : '');
    softRender();
  }
  if (ids.length > 1) { const ok = ids.filter((id) => S.upd.state[id] === 'ok').length; toast(ok === ids.length ? 'All apps updated.' : `${ok} of ${ids.length} apps updated.`, ok === ids.length ? 'ok' : 'info'); }
}
function updCard() {
  if (isMac()) return '';
  if (!S.upd) updCheck();
  const U = S.upd || { checking: true, apps: [], state: {} };
  const why = 'Old versions of apps are one of the most common ways malware gets onto a PC, so keep them up to date.';
  if (U.checking) return `<div class="card pad upd"><h2>${ico('rocket')} App updates</h2><div class="faint">Checking which apps have updates waiting…</div></div>`;
  if (U.err) return `<div class="card pad upd"><h2>${ico('rocket')} App updates<span class="grow"></span><button class="btn sm" data-act="updCheck">Try again</button></h2><div class="faint">${esc(U.err)}</div></div>`;
  const left = U.apps.filter((a) => U.state[a.id] !== 'ok');
  if (!left.length) return `<div class="card pad upd"><h2>${ico('rocket')} App updates<span class="grow"></span><button class="btn sm ghost" data-act="updCheck">Check again</button></h2><div class="okline">${U.apps.length ? 'Done. Everything that was waiting is updated.' : 'All your apps are up to date.'}</div></div>`;
  const working = U.apps.some((a) => U.state[a.id] === 'busy');
  const rows = U.apps.map((a) => {
    const st = U.state[a.id];
    const btn = st === 'busy' ? '<span class="faint">Updating…</span>' : st === 'ok' ? '<span class="tag ok">updated</span>'
      : `<button class="btn sm" data-act="updOne" data-id="${esc(a.id)}"${working ? ' disabled' : ''}>${st === 'err' ? 'Try again' : 'Update'}</button>`;
    const err = st === 'err' && U.errs && U.errs[a.id] ? `<div class="faint" style="font-size:12px;margin-top:2px;color:var(--medium)">${esc(U.errs[a.id])}</div>` : '';
    return `<tr><td><b>${esc(a.name)}</b>${err}</td><td class="faint num">${esc(a.version || 'unknown')}</td><td class="num">${esc(a.available)}</td><td class="r">${btn}</td></tr>`;
  }).join('');
  return `<div class="card upd"><div class="pad" style="padding-bottom:6px"><h2>${ico('rocket')} ${left.length} app${left.length === 1 ? ' has an update' : 's have updates'} waiting<span class="grow"></span>
    <button class="btn sm ghost" data-act="updCheck"${working ? ' disabled' : ''}>Check again</button><button class="btn sm primary" data-act="updAll"${working ? ' disabled' : ''}>Update all</button></h2>
    <p class="faint" style="margin:2px 0 0;font-size:12.5px">${why} Updates install quietly; Windows may ask for permission for some. Close an app before updating it.</p></div>
    <div class="scroll"><table class="tbl"><thead><tr><th>App</th><th>You have</th><th>Newest</th><th></th></tr></thead><tbody>${rows}</tbody></table></div></div>`;
}

PAGES.installed = () => {
  if (!S.res) return head('Installed', 'Programs installed on this PC.') + updCard() + needScan('installed programs');
  const q = S.f.instQ.toLowerCase();
  const list = S.res.installed.filter((a) => !q || `${a.name} ${a.publisher}`.toLowerCase().includes(q));
  return head('Installed', `${S.res.installed.length} programs · newest first. Anything installed in the last 14 days is marked.`, `<button class="btn" data-act="open" data-w="openApps">Windows Apps settings</button>`) +
  `${updCard()}
  <div class="tools"><input class="input" placeholder="Search programs" data-in="instQ" value="${esc(S.f.instQ)}"></div>
  <div class="card"><div class="scroll"><table class="tbl"><thead><tr><th>Program</th><th>Publisher</th><th>Version</th><th>Installed</th><th class="r">Size</th><th>For</th><th></th></tr></thead><tbody>
  ${list.map((a) => `<tr><td><b>${esc(a.name)}</b> ${a.recent ? '<span class="tag medium">new</span>' : ''}</td><td class="faint ell" style="max-width:220px">${esc(a.publisher || '—')}</td><td class="faint">${esc(a.version || '')}</td>
    <td class="num">${esc(a.installed || '—')}</td><td class="r num">${a.sizeMB ? fmtMB(a.sizeMB) : '—'}</td><td class="faint">${esc(a.scope || '')}</td>
    <td><div class="rowacts">${a.location ? `<button class="btn sm" data-act="openDir" data-p="${esc(a.location)}">${ico('folder')}</button>` : ''}${a.uninstall || (isMac() && /\.app$/.test(a.location || '')) ? `<button class="btn sm danger" data-act="uninstall" data-n="${esc(a.name)}">${isMac() ? 'Move to Trash' : 'Uninstall'}</button>` : ''}</div></td></tr>`).join('')}
  </tbody></table></div></div>`;
};

// ------------------------------------------------------------------ What's using space
const GB = (b) => (b >= 1073741824 ? (b / 1073741824).toFixed(b >= 10737418240 ? 0 : 1) + ' GB' : !b ? '0 MB' : b < 524288 ? 'under 1 MB' : Math.round(b / 1048576) + ' MB');
const TRASHNAME = () => (isMac() ? 'Trash' : 'Recycle Bin');
// Plain-words notes for folders people find and wonder about.
const SPACE_HINTS = [
  [/[\\/]AppData$/i, 'Settings and caches of your apps. Don\'t delete folders in here by hand: uninstall the app, or use Clean.'],
  [/[\\/]AppData[\\/]Local[\\/]Temp$/i, 'Temporary files. "Clean up" empties the old ones.'],
  [/[\\/]NVIDIA([\\/]DXCache|[\\/]GLCache)?$|[\\/]D3DSCache$|[\\/]AMD[\\/]DxCache$/i, 'Graphics shader cache. Safe to clear: games rebuild it, so the first load after may be slower.'],
  [/[\\/]Packages$/i, 'Data of Microsoft Store apps. Remove the app itself to free this.'],
  [/[\\/]Roblox$/i, 'Roblox, its recordings or its cache.'],
  [/[\\/]Downloads$/i, 'Things you downloaded, like installers you no longer need. Often the easiest place to free space.'],
  [/[\\/]Library$/i, 'Settings and caches of your apps. Don\'t delete folders in here by hand: delete the app, or use Clean.'],
  [/[\\/]Library[\\/]Caches$/i, 'App caches. Apps rebuild them, but it\'s safest to let each app or "Clean" manage them.'],
  [/[\\/]Library[\\/]Developer$/i, 'Xcode and simulator files. Xcode › Settings › Platforms can remove old simulators.'],
  [/MobileSync([\\/]Backup)?$/i, 'iPhone and iPad backups. Old ones can be deleted in Finder › your device › Manage Backups.'],
  [/[\\/]\.Trash$/i, 'Your Trash. It isn\'t really free until you empty it.'],
  [/[\\/](Videos|Movies)$/i, 'Videos and screen recordings.'],
  [/[\\/]OneDrive$/i, 'OneDrive files kept on this PC. Right-click › Free up space keeps them online only.'],
  [/node_modules$|[\\/]\.(gradle|cache|npm|nuget|cargo)$/i, 'Developer caches. Tools download these again when needed.'],
];
const spaceHint = (p) => { const h = SPACE_HINTS.find(([re]) => re.test(p)); return h ? h[1] : ''; };
const relHome = (p) => { const h = S.space && S.space.data && S.space.data.root.path; return h && p.toLowerCase().startsWith(h.toLowerCase()) ? '~' + p.slice(h.length) : p; };
// Same rule as the app's main process: never whole folders inside AppData or Library, nor the standard top folders.
const trashable = (p, isFile) => {
  const rel = relHome(p); if (!rel.startsWith('~')) return false;
  const parts = rel.slice(2).split(/[\\/]/); const first = (parts[0] || '').toLowerCase();
  if (!parts[0]) return false;
  if (/^(appdata|library)$/.test(first)) return !!isFile;
  return !(parts.length === 1 && /^(desktop|documents|downloads|pictures|music|videos|movies|onedrive|applications|\.trash)$/.test(first));
};
// What makes up the "system" part of the drive bar: label, what it is, and what (if anything) can be done about it.
const SYSPARTS = {
  mac: {
    macos: ['macOS itself', 'The operating system. It\'s sealed and protected, so it can\'t be made smaller.'],
    apps: ['Apps', 'Everything in your Applications folder. Remove apps you don\'t use from the Installed page.', 'installed'],
    library: ['Shared app data', 'Support files, plug-ins, fonts and drivers that apps put in /Library for everyone on this Mac. Removing an app with its own uninstaller removes its part.', 'reveal'],
    vm: ['Memory swap and sleep image', 'macOS moves memory here when the RAM is full. It shrinks again after a restart.'],
    brew: ['Homebrew', 'Command-line tools you installed. Running "brew cleanup" in Terminal removes old versions.'],
    shared: ['Shared folder', 'Files in /Users/Shared, used by every account on this Mac.', 'reveal'],
    other: ['Other system data', 'Caches, logs, Time Machine snapshots, other users\' files and space macOS keeps for itself. A lot of it is "purgeable": macOS frees it on its own when the disk gets full. Clean up can remove local Time Machine snapshots and caches; restarting also helps.', 'clean'],
  },
  win: {
    windows: ['Windows itself', 'Includes old update files Windows keeps so updates can be undone. Storage settings › Cleanup recommendations can remove them.', 'storage'],
    programs: ['Programs', 'Everything in Program Files, including games installed there. Uninstall what you don\'t use from the Installed page.', 'installed'],
    programdata: ['Shared app data (ProgramData)', 'Data programs keep for every user: game launchers, antivirus updates, drivers. Uninstalling a program removes its part.', 'reveal'],
    winold: ['Previous Windows (Windows.old)', 'Kept after a big Windows update so you can go back. Once everything works, remove it in Storage settings › Temporary files.', 'storage'],
    pagefile: ['Page file', 'Windows moves memory here when the RAM is full and sizes it by itself. Best left alone.'],
    hiberfil: ['Hibernation file', 'Holds memory for hibernation and Fast Startup. If you never hibernate, running "powercfg /h off" in an admin terminal removes it.'],
    other: ['Other', 'System Restore points, other user accounts, and files programs keep outside these folders.', 'storage'],
  },
};
function sysBreakdown(D, rest) {
  const list = (D.system || []).filter((x) => x.bytes > 0);
  if (!list.length) return '';
  const defs = isMac() ? SYSPARTS.mac : SYSPARTS.win;
  const known = list.reduce((t, x) => t + x.bytes, 0);
  const rows = list.filter((x) => defs[x.id]).map((x) => ({ ...x, def: defs[x.id] }));
  if (rest - known > 1073741824) rows.push({ id: 'other', bytes: rest - known, def: list.some((x) => x.partial) ? [defs.other[0], defs.other[1] + ' Also includes the part of the folders marked "at least" that took too long to measure.', defs.other[2]] : defs.other });
  rows.sort((a, b) => b.bytes - a.bytes);
  const max = Math.max(...rows.map((r) => r.bytes), 1);
  const snaps = (D.system || []).find((x) => x.id === 'snapshots');
  const btn = (r) => {
    const k = r.def[2];
    if (k === 'installed') return '<button class="btn sm" data-page="installed">Installed apps</button>';
    if (k === 'reveal' && r.path) return `<button class="btn sm" data-act="spReveal" data-p="${esc(r.path)}">Show</button>`;
    if (k === 'clean') return '<button class="btn sm" data-act="clean">Clean up…</button>';
    if (k === 'storage' || (k === 'clean' && !isMac())) return `<button class="btn sm" data-act="open" data-w="openStorage">Storage settings</button>`;
    return '';
  };
  return `<div class="grid"><div class="card pad s12"><h2>${ico('apps')} What's in ${isMac() ? 'macOS, apps and system data' : 'Windows, programs and system files'}<span class="grow"></span><span class="sub num">${GB(rest)}</span></h2>
    ${rows.map((r) => `<div class="sysrow"><div class="grow"><div class="sysname"><b>${esc(r.def[0])}</b><span class="num">${r.partial ? 'at least ' : ''}${GB(r.bytes)}</span></div>
      <div class="spbar"><i style="width:${Math.max(1, (r.bytes / max) * 100)}%"></i></div><div class="faint" style="font-size:12.5px">${esc(r.def[1])}${r.id === 'other' && snaps ? ` Right now there ${snaps.count === 1 ? 'is 1 Time Machine snapshot' : `are ${snaps.count} Time Machine snapshots`}.` : ''}</div></div><div class="sysacts">${btn(r)}</div></div>`).join('')}
    <p class="faint" style="margin:10px 0 0;font-size:12.5px">Sizes are measured the way ${isMac() ? 'Finder' : 'File Explorer'} does. Files shared between folders can be counted twice, so the rows can add up to a little more than the total.</p></div></div>`;
}
function spaceLoad() {
  if (S.space && S.space.loading) return;
  S.space = { loading: true, open: (S.space && S.space.open) || new Set(), started: Date.now() };
  wt.space().then((r) => { S.space = { ...S.space, loading: false, data: r && r.ok ? r : null, err: r && !r.ok ? r.msg : '' }; if (S.page === 'space') softRender(); });
}
function spaceRows(n, depth, max) {
  return (n.kids || []).filter((k) => k.bytes > 0).map((k) => {
    const open = S.space.open.has(k.path); const can = (k.kids || []).some((c) => c.bytes > 0);
    const hint = spaceHint(k.path);
    return `<div class="sprow" style="--d:${depth}"><button class="spname ${can ? '' : 'leaf'}" ${can ? `data-act="spToggle" data-p="${esc(k.path)}"` : ''}>${can ? ico('chev', 'i chev' + (open ? ' up' : '')) : '<i class="i"></i>'}<span class="ell">${esc(k.name)}</span></button>
      <div class="spbar"><i style="width:${Math.max(1, (k.bytes / max) * 100)}%"></i></div><b class="num">${GB(k.bytes)}</b>
      <div class="rowacts"><button class="btn sm ghost" data-act="openDir" data-p="${esc(k.path)}" title="Open">${ico('folder')}</button>${trashable(k.path, false) ? `<button class="btn sm ghost" data-act="spTrash" data-p="${esc(k.path)}" title="Move to the ${TRASHNAME()}">${ico('x')}</button>` : ''}</div>
      ${hint ? `<div class="sphint">${esc(hint)}</div>` : ''}</div>${open ? spaceRows(k, depth + 1, max) : ''}`;
  }).join('');
}
PAGES.space = () => {
  if (!S.space) spaceLoad();
  const P = S.space; const D = P.data;
  const right = `<button class="btn" data-act="open" data-w="openStorage">${isMac() ? 'Storage settings' : 'Windows Storage settings'}</button><button class="btn" data-act="spRefresh"${P.loading ? ' disabled' : ''}>Measure again</button>`;
  const top = head("What's using space", `Where the space on ${isMac() ? 'your Mac' : 'this PC'} goes, biggest first. Open any folder to look inside, and move what you don't need to the ${TRASHNAME()}.`, right);
  if (P.loading) return top + `<div class="card pad"><div class="empty"><div class="big">Measuring your folders…</div>This takes a minute or two. Nothing is changed or deleted.<div class="bar" style="margin:16px auto 0;max-width:320px"><i class="indet"></i></div></div></div>`;
  if (!D) return top + `<div class="card pad"><div class="empty">${esc(P.err || 'Couldn\'t measure the folders.')}<div style="margin-top:14px"><button class="btn primary" data-act="spRefresh">Try again</button></div></div></div>`;
  const dv = D.drive || {}; const used = dv.size ? dv.size - dv.free : 0; const mine = D.root.bytes; const rest = Math.max(0, used - mine);
  const pct = (b) => (dv.size ? (b / dv.size) * 100 : 0);
  const max = Math.max(...(D.root.kids || []).map((k) => k.bytes), 1);
  const apps = S.res ? (S.res.installed || []).filter((a) => a.sizeMB > 300).sort((a, b) => b.sizeMB - a.sizeMB).slice(0, 10) : [];
  const junkMB = S.res && S.res.perf ? S.res.perf.junkMB || 0 : 0;
  return top + `<div class="grid"><div class="card pad s12"><h2>${ico('folder')} ${esc(dv.name || 'Disk')}<span class="grow"></span><span class="sub num">${GB(dv.free || 0)} free of ${GB(dv.size || 0)}</span></h2>
      <div class="spdrive"><i class="mine" style="width:${pct(mine)}%"></i><i class="rest" style="width:${pct(rest)}%"></i></div>
      <div class="legend splegend"><i class="mine"></i>Your files ${GB(mine)} <i class="rest"></i>${isMac() ? 'macOS, apps and system data' : 'Windows, programs and system files'} ${GB(rest)} <i class="free"></i>Free ${GB(dv.free || 0)}</div>
      ${D.partial ? '<p class="faint" style="margin:8px 0 0;font-size:12.5px">Some folders took too long to measure, so a few sizes are lower than they really are.</p>' : ''}
      ${D.root.cloud > 1073741824 ? `<p class="faint" style="margin:8px 0 0;font-size:12.5px">${GB(D.root.cloud)} of online-only files aren't counted: they're in the cloud and take no space here.</p>` : ''}</div></div>
  ${sysBreakdown(D, rest)}
  <div class="grid row-eq"><div class="card s7"><div class="pad" style="padding-bottom:6px"><h2>${ico('folder')} Biggest folders in your home folder</h2></div><div class="sptree">${spaceRows(D.root, 0, max)}</div></div>
    <div class="card pad s5"><h2>${ico('check')} Quick wins</h2>
      <div class="chk">${sevDot(D.recycle > 1073741824 ? 'low' : 'ok')}<div class="grow"><div>${TRASHNAME()}</div><div class="faint" style="font-size:12.5px">Deleted files still use space until it's emptied.</div></div><span class="d num">${GB(D.recycle || 0)}</span>${D.recycle > 0 ? `<button class="btn sm" data-act="spEmpty">Empty</button>` : ''}</div>
      <div class="chk">${sevDot(junkMB > 2000 ? 'low' : 'ok')}<div class="grow"><div>Old temporary files</div><div class="faint" style="font-size:12.5px">Temp files, crash dumps and error reports older than a day.</div></div><span class="d num">${junkMB ? fmtMB(junkMB) : '—'}</span><button class="btn sm" data-act="clean">Clean up…</button></div>
      <div class="chk">${sevDot('info')}<div class="grow"><div>Duplicate files</div><div class="faint" style="font-size:12.5px">Identical copies of photos, videos and downloads.</div></div><button class="btn sm" data-page="dupes">Find</button></div>
      <div class="chk">${sevDot('info')}<div class="grow"><div>${isMac() ? 'Storage recommendations' : 'Storage Sense'}</div><div class="faint" style="font-size:12.5px">${isMac() ? 'macOS can store files in iCloud and empty the Trash automatically.' : 'Windows can clear temp files and old downloads automatically.'}</div></div><button class="btn sm" data-act="open" data-w="openStorage">Open</button></div></div></div>
  <div class="grid row-eq"><div class="card s7"><div class="pad" style="padding-bottom:6px"><h2>${ico('list')} Biggest files</h2></div>
      ${(D.files || []).length ? `<div class="scroll"><table class="tbl"><tbody>${D.files.map((f) => `<tr><td class="ell" style="max-width:420px" title="${esc(f.path)}"><b>${esc(f.path.split(/[\\/]/).pop())}</b><div class="path ell">${esc(relHome(f.path))}</div>${spaceHint(f.path.replace(/[\\/][^\\/]+$/, '')) ? `<div class="sphint" style="padding:2px 0 0">${esc(spaceHint(f.path.replace(/[\\/][^\\/]+$/, '')))}</div>` : ''}</td><td class="r num">${GB(f.bytes)}</td>
        <td><div class="rowacts"><button class="btn sm ghost" data-act="spReveal" data-p="${esc(f.path)}" title="Show in ${isMac() ? 'Finder' : 'File Explorer'}">${ico('folder')}</button>${trashable(f.path, true) ? `<button class="btn sm ghost" data-act="spTrash" data-p="${esc(f.path)}" data-file="1" title="Move to the ${TRASHNAME()}">${ico('x')}</button>` : ''}</div></td></tr>`).join('')}</tbody></table></div>` : '<div class="empty">No single file over 200 MB in your home folder.</div>'}</div>
    <div class="card s5"><div class="pad" style="padding-bottom:6px"><h2>${ico('box')} Biggest apps</h2></div>
      ${!S.res ? needScanInline() : apps.length ? `<div class="scroll"><table class="tbl"><tbody>${apps.map((a) => `<tr><td class="ell" style="max-width:220px"><b>${esc(a.name)}</b><div class="faint" style="font-size:12px">${esc(a.publisher || '')}</div></td><td class="r num">${fmtMB(a.sizeMB)}</td><td>${a.uninstall || (isMac() && /\.app$/.test(a.location || '')) ? `<button class="btn sm danger" data-act="uninstall" data-n="${esc(a.name)}">${isMac() ? 'Trash' : 'Uninstall'}</button>` : ''}</td></tr>`).join('')}</tbody></table></div>` : '<div class="empty">No app over 300 MB.</div>'}</div></div>`;
};
const needScanInline = () => '<div class="empty">Run a scan to see app sizes.<div style="margin-top:12px"><button class="btn sm primary" data-act="scan">Scan now</button></div></div>';

// ------------------------------------------------------------------ Startup speed (top of the Startup page)
function startupSpeed(canDisable) {
  const P = S.res.perf || {}; const bp = P.bootPerf; const all = S.res.autoruns || [];
  const secs = (ms) => Math.round(ms / 1000);
  let left = '';
  if (!isMac() && bp && (bp.boots || []).length) {
    const boots = bp.boots.slice(0, 6); const last = boots[0]; const maxB = Math.max(...boots.map((b) => b.ms), 1);
    const sev = last.ms > 150000 ? 'medium' : last.ms > 90000 ? 'low' : 'ok';
    const slow = (bp.slow || []).slice(0, 6);
    const KIND = { app: 'App', service: 'Service', driver: 'Driver', device: 'Device', other: 'Windows' };
    left = `<div class="bootbig">${sevDot(sev)}<b class="num">${secs(last.ms)} s</b><span class="faint">last full start, ${esc(ago(last.at))}</span></div>
      <div class="faint" style="font-size:12.5px;margin:2px 0 10px">${secs(last.mainMs)} s until the desktop appeared, then ${secs(last.postMs)} s more for startup apps to settle. Under a minute is good for an SSD.</div>
      ${boots.length > 1 ? `<div class="boots">${boots.slice().reverse().map((b) => `<div class="bootbar" title="${esc(new Date(b.at).toLocaleString())}: ${secs(b.ms)} s"><i style="height:${Math.max(4, Math.round((b.ms / maxB) * 54))}px"></i><span class="num">${secs(b.ms)}</span></div>`).join('')}</div>` : ''}
      ${slow.length ? `<h3 class="subh">What slowed it down</h3>${slow.map((x) => { const a = x.autorun && all.find((y) => y.id === x.autorun);
        return `<div class="chk">${sevDot(x.ms > 5000 ? 'medium' : 'low')}<div class="grow"><div class="ell">${esc(x.name)}</div><div class="faint" style="font-size:12px">${KIND[x.kind] || 'Windows'}${x.times > 1 ? ` · ${x.times} times in the last 2 months` : ''}</div></div><span class="d num">+${Math.max(1, secs(x.ms))} s</span>${a && canDisable(a) ? `<button class="btn sm" data-act="trialAuto" data-id="${a.id}" data-n="${esc(a.display || a.name)}">Try without it</button>` : ''}</div>`; }).join('')}` : '<p class="faint" style="font-size:12.5px;margin:8px 0 0">Windows didn\'t name anything that slowed your recent starts.</p>'}
      ${bp.fastStartup ? '<p class="faint" style="font-size:12px;margin:10px 0 0">Fast Startup is on, so Shut down and turn on skips a full start. Windows only times starts after a Restart.</p>' : ''}`;
  } else if (!isMac()) {
    left = `<div class="empty" style="padding:18px 6px">${bp && bp.readable === false ? 'Windows keeps its start-up timing where only administrators can read it. Run Watchtower as administrator and scan again.' : 'Windows hasn\'t timed a full start yet. Restart your PC (not Shut down) and scan again.'}</div>`;
  } else {
    const up = (P.system || {}).uptimeDays;
    left = `<p class="faint" style="font-size:12.5px;margin:0 0 10px">macOS doesn't keep a record of how long it takes to start. What slows login down is the number of apps that open with it, listed on the right.</p>
      <div class="chk">${sevDot((P.loginItems || 0) > 12 ? 'medium' : (P.loginItems || 0) > 7 ? 'low' : 'ok')}<div class="grow"><div>Launch agents that start at login</div></div><span class="d num">${P.loginItems || 0}</span></div>
      ${up != null ? `<div class="chk">${sevDot(up > 14 ? 'low' : 'ok')}<div class="grow"><div>Last restart</div></div><span class="d">${up < 1 ? 'today' : Math.round(up) + ' days ago'}</span></div>` : ''}`;
  }
  const heavy = all.filter((a) => a.memMB > 0 && a.enabled !== false && !a.os).sort((a, b) => b.memMB - a.memMB).slice(0, 7);
  const right = heavy.length ? heavy.map((a) => `<div class="chk"><div class="nm grow" style="min-width:0">${iconImg(a.exe)}<span class="ell">${esc(a.display || a.name)}</span></div><span class="d num">${fmtMB(a.memMB)}</span>${canDisable(a) ? `<button class="btn sm" data-act="trialAuto" data-id="${a.id}" data-n="${esc(a.display || a.name)}" title="Turn it off until you've restarted and checked that nothing broke">Try without it</button>` : ''}</div>`).join('')
    : '<div class="empty" style="padding:18px 6px">None of your startup items is running right now.</div>';
  return `<div class="grid row-eq"><div class="card pad s7"><h2>${ico('rocket')} Startup speed</h2>${left}</div>
    <div class="card pad s5"><h2>${ico('cpu')} Heaviest startup items</h2><p class="faint" style="font-size:12.5px;margin:0 0 8px">Memory each one is using right now. Fewer of these means a faster start and more free memory.</p>${right}</div></div>`;
}

// ------------------------------------------------------------------ Duplicate files: identical copies in your own folders
function dpLoad() {
  if (S.dp && S.dp.loading) return;
  S.dp = { loading: true, gone: new Set() };
  wt.dupes().then((r) => { S.dp = { ...S.dp, loading: false, data: r && r.ok ? r : null, err: r && !r.ok ? r.msg : '' }; if (S.page === 'dupes') softRender(); });
}
const dpRel = (p) => { const h = S.dp && S.dp.data && S.dp.data.home; return h && p.toLowerCase().startsWith(h.toLowerCase()) ? '~' + p.slice(h.length) : p; };
const dpLeft = (g) => g.files.filter((f) => !S.dp.gone.has(f.path));
PAGES.dupes = () => {
  if (!S.dp) dpLoad();
  const P = S.dp; const D = P.data;
  const top = head('Duplicate files', `Identical copies of photos, videos, music, documents and installers in your own folders. Watchtower compares what's inside the files, so it finds copies even when the names differ. Copies go to the ${TRASHNAME()}, so you can get them back.`,
    `<button class="btn" data-page="space">What's using space</button><button class="btn" data-act="dpRefresh"${P.loading ? ' disabled' : ''}>Look again</button>`);
  if (P.loading) return top + `<div class="card pad"><div class="empty"><div class="big">Looking for duplicates…</div>This usually takes under a minute. Nothing is changed or deleted.<div class="bar" style="margin:16px auto 0;max-width:320px"><i class="indet"></i></div></div></div>`;
  if (!D) return top + `<div class="card pad"><div class="empty">${esc(P.err || 'Couldn\'t look for duplicates.')}<div style="margin-top:14px"><button class="btn primary" data-act="dpRefresh">Try again</button></div></div></div>`;
  const groups = D.groups.map((g, i) => ({ ...g, i, left: dpLeft(g) })).filter((g) => g.left.length > 1);
  const wasted = groups.reduce((t, g) => t + g.size * (g.left.length - 1), 0);
  const where = isMac() ? 'Desktop, Documents, Downloads, Pictures, Movies and Music' : 'Desktop, Documents, Downloads, Pictures, Videos, Music and OneDrive';
  const sum = `<div class="card pad clbar"><div class="grow"><b>${groups.length ? `${groups.length} file${groups.length === 1 ? ' has' : 's have'} copies · ${GB(wasted)} can be freed` : 'No duplicates found'}</b><span class="faint">Checked ${D.scanned} files over 1 MB in ${where}. App and game folders are left out.${D.partial ? ' It stopped early, so a few copies may be missing.' : ''}</span></div></div>`;
  if (!groups.length) return top + sum + `<div class="card pad"><div class="empty"><div class="big">Nothing to tidy up</div>None of your files has an identical copy.</div></div>`;
  const name = (p) => p.split(/[\\/]/).pop();
  const shown = groups.slice(0, 120);
  return top + sum + shown.map((g) => `<div class="card dpgroup"><div class="dphead"><div class="grow" style="min-width:0"><b class="ell">${esc(name(g.left[0].path))}</b><span class="faint">${GB(g.size)} each · ${g.left.length} copies</span></div><b class="num">${GB(g.size * (g.left.length - 1))}</b><button class="btn sm" data-act="dpKeep" data-g="${g.i}">Keep one, move ${g.left.length - 1} to ${TRASHNAME()}</button></div>
    <table class="tbl"><tbody>${g.left.map((f, k) => `<tr><td class="ell" style="max-width:560px" title="${esc(f.path)}"><div class="path ell">${esc(dpRel(f.path))}</div></td><td class="faint nowrap">${esc(new Date(f.mtime).toLocaleDateString())}</td><td>${k === 0 ? '<span class="tag ok">Keep</span>' : ''}</td>
      <td><div class="rowacts"><button class="btn sm ghost" data-act="spReveal" data-p="${esc(f.path)}" title="Show in ${isMac() ? 'Finder' : 'File Explorer'}">${ico('folder')}</button><button class="btn sm ghost" data-act="dpTrash" data-p="${esc(f.path)}" title="Move to the ${TRASHNAME()}">${ico('x')}</button></div></td></tr>`).join('')}</tbody></table></div>`).join('')
    + (groups.length > shown.length ? `<p class="faint" style="text-align:center">And ${groups.length - shown.length} more. Tidy up these first, then click Look again.</p>` : '');
};

// ------------------------------------------------------------------ Browser extension: download it and walk the user through adding it
function exLoad() {
  if (S.ex && S.ex.loading) return;
  S.ex = { ...(S.ex || {}), loading: true };
  wt.ext.status().then((r) => {
    const st = r && r.ok ? r : null; const sel = (S.ex && S.ex.sel) || (st && (st.browsers.find((b) => b.found) || st.browsers[0]).id) || 'chrome';
    S.ex = { loading: false, st, sel, err: r && !r.ok ? r.msg : '' }; if (S.page === 'extension') softRender();
  });
}
const EX_DEV = { edge: 'in the menu on the left (at the bottom; click the ☰ button first if you don\'t see the menu)' };
PAGES.extension = () => {
  if (!S.ex) exLoad();
  const E = S.ex || {}; const st = E.st;
  const top = head('Browser extension', 'Watchtower Ad Blocker for Chrome, Brave, Edge, Opera, Vivaldi and Firefox. It stops what the system ad blocker can\'t reach from outside the browser: pop-up tabs when you click on streaming sites, invisible layers over video players and the empty boxes ads leave behind.',
    `<button class="btn" data-page="adblock">${ico('block')} Ad blocker</button>`);
  if (!st) return top + `<div class="card pad"><div class="empty">${E.loading ? 'Looking for your browsers…' : esc(E.err || 'Couldn\'t look for your browsers.')}</div></div>`;
  const b = st.browsers.find((x) => x.id === E.sel) || st.browsers[0]; const fx = b.target === 'firefox'; const have = fx ? st.firefox : st.chrome;
  const ready = !!have.version; const step = (n, title, body, done) => `<li class="${done ? 'done' : ''}"><span class="n">${done ? ico('check') : n}</span><div class="grow"><b>${title}</b>${body}</div></li>`;
  const pathRow = (p, copy) => `<div class="excode"><span class="mono ell" title="${esc(p)}">${esc(p)}</span><button class="btn sm ghost" data-act="exCopy" data-t="${esc(copy || p)}" title="Copy">${ico('copy')}</button></div>`;
  const picker = `<div class="seg exseg">${st.browsers.map((x) => `<button class="${x.id === b.id ? 'on' : ''}" data-act="exPick" data-id="${x.id}">${esc(x.name)}${x.found ? '' : ' <span class="faint">· not installed</span>'}</button>`).join('')}</div>`;
  const getBtn = `<button class="btn ${ready ? '' : 'primary'}" data-act="exGet" data-t="${b.target}"${E.busy ? ' disabled' : ''}>${ready ? 'Download again' : 'Download'}</button>`;
  const s1 = step(1, 'Get the extension', `<span>Watchtower downloads it and keeps it in a folder of its own. Leave the folder where it is: ${esc(b.name)} runs the extension from there.</span>
    ${ready ? pathRow(have.dir) + `<div class="split"><span class="tag ok">${ico('check')} Version ${esc(have.version)}</span><button class="btn sm" data-act="exFolder" data-t="${b.target}">${ico('folder')} Open folder</button>${getBtn.replace('class="btn ', 'class="btn sm ')}</div>` : `<div class="split">${getBtn}${E.busy ? '<span class="faint">Downloading…</span>' : ''}</div>`}`, ready);
  const s2 = step(2, `Open ${esc(b.name)}'s ${fx ? 'debugging' : 'extensions'} page`, `<span>${b.found ? 'This opens it for you.' : `${esc(b.name)} isn't installed here. Paste this address into its address bar.`}</span>
    ${pathRow(b.page)}${b.found ? `<div class="split"><button class="btn sm" data-act="exOpen" data-id="${b.id}">${ico('net')} Open ${fx ? 'debugging' : 'extensions'} page</button></div>` : ''}`);
  const how = isMac() ? 'In the window that opens, press Cmd+Shift+G, paste and press Return, then click Select.' : 'In the window that opens, click the address bar at the top, paste, press Enter, then click Select Folder.';
  const steps = fx ? [s1, s2,
    step(3, 'Click "Load Temporary Add-on…"', `<span>Then choose <b>manifest.json</b> inside the extension's folder. ${isMac() ? 'Press Cmd+Shift+G and paste this:' : 'Paste this into the File name box and press Enter:'}</span>${ready ? pathRow(have.dir + (isMac() ? '/' : '\\') + 'manifest.json') : ''}`),
    step(4, 'Pin it to the toolbar', '<span>Click the puzzle piece next to the address bar, then the gear beside Watchtower Ad Blocker and choose Pin to Toolbar.</span>')]
    : [s1, s2,
    step(3, 'Turn on Developer mode', `<span>It's the switch ${EX_DEV[b.id] || 'in the top right corner of the page'}. ${esc(b.name)} needs it to add an extension from a folder.</span>`),
    step(4, 'Click "Load unpacked" and choose the folder', `<span>${how}</span>${ready ? pathRow(have.dir) : ''}`),
    step(5, 'Pin it to the toolbar', `<span>Click the puzzle piece next to the address bar, then the pin next to Watchtower Ad Blocker. Click its icon on any site to see what it blocked, or to pause it there.</span>`)];
  const after = fx ? `<div class="abnote">${ico('clock')}<div class="grow"><b>Firefox removes it when you close Firefox.</b> Firefox only keeps extensions that Mozilla has signed, so repeat steps 2 and 3 after you restart Firefox. Chrome, Brave, Edge, Opera and Vivaldi keep it.</div></div>`
    : `<div class="abnote">${ico('check')}<div class="grow"><b>That's it.</b> Reload any tab that was already open. ${esc(b.name)} may remind you that developer-mode extensions are on; that's normal, keep it. To update later, click Download again here, then the reload arrow on the extension's card.</div></div>`;
  const side = `<div class="card pad s4 prose"><h2>${ico('block')} What it adds</h2><div class="fill">
    <h3>Pop-ups and pop-unders</h3><p>The new tabs streaming and download sites open when you click anywhere on the page. Links you really click still open.</p>
    <h3>Fake layers over videos</h3><p>Invisible ads sitting on top of the play button. Your first click goes to the video.</p>
    <h3>Ads and trackers</h3><p>The same 160,000+ ad and tracker sites as Watchtower's ad blocker, plus the empty boxes ads leave.</p>
    <h3>Use both</h3><p>The system ad blocker covers every app on this ${PCNAME()}; the extension adds what only works inside a page.${isMac() ? ' Safari isn\'t supported yet, but the system ad blocker still covers it.' : ''}</p></div></div>`;
  return top + `<div class="grid row-eq"><div class="card pad s8"><h2>${ico('puzzle')} Add it to your browser</h2>${picker}<ol class="exsteps">${steps.join('')}</ol>${after}</div>${side}</div>`;
};

// ------------------------------------------------------------------ Clean up: the user picks what to clean
const CLGROUPS = [['safe', 'Safe to clean', 'Leftovers nothing needs. Recommended.'], ['browser', 'Browser caches', 'Saved copies of websites. You stay signed in; sites load a little slower the first time after.'],
  ['apps', 'App caches and logs', 'Apps download or rebuild these as needed.'], ['system', 'System data', 'Kept by macOS itself. Removing it asks for your password.'], ['downloads', 'Old downloads', () => `Moved to the ${TRASHNAME()}, not deleted, so you can still get a file back. Empty the ${TRASHNAME()} afterwards to free the space.`], ['trash', () => TRASHNAME(), 'Deleted files still take up space until it\'s emptied.']];
function clLoad() {
  if (S.cl && S.cl.loading) return;
  S.cl = { loading: true, sel: new Set(), items: [] };
  wt.cleanList().then((r) => { const items = (r && r.items) || []; S.cl = { loading: false, items, sel: new Set(items.filter((i) => i.on).map((i) => i.id)), err: r && !r.ok ? r.msg : '' }; if (S.page === 'clean') softRender(); });
}
PAGES.clean = () => {
  if (!S.cl) clLoad();
  const C = S.cl;
  const top = head('Clean up', `Pick what to clean. Everything here is safe to remove: temporary files, caches, logs and reports. Your own files, settings and passwords are never touched.`,
    `<button class="btn" data-page="space">What's using space</button><button class="btn" data-act="clRefresh"${C.loading || C.running ? ' disabled' : ''}>Measure again</button>`);
  if (C.loading) return top + `<div class="card pad"><div class="empty"><div class="big">Measuring what can be cleaned…</div>This takes a few seconds. Nothing is deleted yet.<div class="bar" style="margin:16px auto 0;max-width:320px"><i class="indet"></i></div></div></div>`;
  if (C.result) {
    const R = C.result;
    return top + `<div class="grid"><div class="card pad s12 clresult"><div class="okmark">${ico('check')}</div><h1>${R.freed > 0 ? `Freed ${GB(R.freed)}` : R.moved > 0 ? `Moved ${GB(R.moved)} to the ${TRASHNAME()}` : 'Nothing needed cleaning'}</h1>${R.freed > 0 || R.moved > 0 ? '' : '<p class="faint" style="margin:6px 0 0">Everything you picked was already empty, too new or in use. Pick more items, or see What&#39;s using space for where the space really goes.</p>'}
      <div class="clres">${(R.results || []).map((r) => `<div class="chk">${sevDot(r.freed > 0 || r.moved > 0 ? 'ok' : 'info')}<div class="grow"><div>${esc(r.name)}</div>${r.note ? `<div class="faint" style="font-size:12.5px">${esc(r.note)}</div>` : ''}</div><span class="d num">${r.freed ? GB(r.freed) : r.moved ? GB(r.moved) : '—'}</span></div>`).join('')}</div>
      <p class="faint" style="font-size:12.5px;margin:12px 0 0">Caches fill up again as you use your apps. That's normal and nothing to worry about.</p>
      <div class="split" style="margin-top:14px;justify-content:center"><button class="btn primary" data-act="clRefresh">Done</button></div></div></div>`;
  }
  const sel = C.items.filter((i) => C.sel.has(i.id) && !i.blocked && !(i.denied && i.id !== 'trash')); const total = sel.reduce((t, i) => t + i.bytes, 0);
  const canTrashBlind = (i) => i.id === 'trash' && i.denied;   // Finder can empty the Trash even when macOS hides it from Watchtower
  const empty = (i) => !i.bytes && !i.count && !canTrashBlind(i);
  const off = (i) => i.blocked || (i.denied && !canTrashBlind(i)) || empty(i);
  const sizeTxt = (i) => (i.count ? `${i.count} snapshot${i.count === 1 ? '' : 's'}` : i.denied ? (isMac() ? 'Hidden' : 'Admin only') : i.bytes ? GB(i.bytes) : 'Empty');
  const row = (i) => `<label class="clrow ${off(i) ? 'off' : ''}"><input type="checkbox" data-act="clPick" data-id="${esc(i.id)}"${C.sel.has(i.id) && !off(i) ? ' checked' : ''}${off(i) || C.running ? ' disabled' : ''}>
    <div class="grow"><b>${esc(i.name)}</b><span>${esc(i.desc)}</span>${i.blocked ? `<span class="warnline">${esc(i.blocked)}</span>` : i.denied && !isMac() ? '<span class="warnline">Windows only lets administrators clean this folder.</span>' : i.denied ? `<span class="warnline">macOS hides this folder from Watchtower${canTrashBlind(i) ? ', so the size is unknown. Emptying still works' : ''}. Give Watchtower Full Disk Access to ${canTrashBlind(i) ? 'see the size' : 'clean it'}.</span>` : ''}</div><b class="num">${sizeTxt(i)}</b></label>`;
  const groups = CLGROUPS.map(([g, title, sub]) => { const items = C.items.filter((i) => i.group === g); if (!items.length) return '';
    return `<div class="clgroup"><div class="clhead"><h2>${typeof title === 'function' ? title() : title}</h2><span class="faint">${esc(typeof sub === 'function' ? sub() : sub)}</span>${items.filter((i) => !off(i)).length > 1 ? `<button class="btn sm ghost" data-act="clAll" data-g="${g}"${C.running ? ' disabled' : ''}>${items.filter((i) => !off(i)).every((i) => C.sel.has(i.id)) ? 'None' : 'All'}</button>` : ''}</div>${items.map(row).join('')}</div>`; }).join('');
  return top + `<div class="card pad clbar"><div class="grow"><b>${sel.length ? `${sel.length} selected · ${GB(total)}` : 'Nothing selected'}</b><span class="faint">Cleaning frees disk space. It makes the biggest difference when your disk is nearly full.</span></div>
      <button class="btn primary" data-act="clRun"${!sel.length || C.running ? ' disabled' : ''}>${C.running ? 'Cleaning…' : 'Clean selected'}</button></div>
    ${isMac() && C.items.some((i) => i.denied) ? `<div class="card pad abnote"><div class="grow"><b>macOS is hiding some folders from Watchtower</b><span class="faint">Turn on Watchtower in Full Disk Access, then come back and click Measure again. Watchtower only reads and cleans the items listed here.</span></div><button class="btn sm primary" data-act="open" data-w="openFDA">Open Full Disk Access</button></div>` : ''}
    <div class="card pad">${groups}</div>`;
};

PAGES.quarantine = () => {
  const q = S.q || { items: [], disabled: [] };
  if (!S.q) wt.quarantine().then((r) => { S.q = r; if (S.page === 'quarantine') softRender(); });
  return head('Quarantine', 'Files Watchtower moved into its locked vault, and startup items, rules and accounts it turned off. Everything here can be undone.') +
  `<div class="grid row-eq"><div class="card s6"><div class="pad" style="padding-bottom:4px"><h2>${ico('lock')} Quarantined files</h2></div><div class="list fill">
    ${q.items.length ? q.items.map((x) => `<div class="find"><div class="head" style="cursor:default">${sevDot('info')}<div style="min-width:0;flex:1"><div class="t">${esc(base(x.original))}</div><div class="path">${esc(x.original)}</div><div class="faint" style="font-size:12px">${esc(ago(x.date))} · ${fmtMB(x.size / 1048576)} · ${esc(x.why || '')}</div></div>
      <div class="acts"><button class="btn sm" data-act="restore" data-id="${x.id}">Restore</button><button class="btn sm danger" data-act="deleteQ" data-id="${x.id}" data-n="${esc(base(x.original))}">Delete</button></div></div></div>`).join('') : '<div class="empty"><div class="big">Empty</div>Nothing has been quarantined.</div>'}</div></div>
  <div class="card s6"><div class="pad" style="padding-bottom:4px"><h2>${ico('block')} Disabled items</h2></div><div class="list fill">
    ${q.disabled.length ? q.disabled.map((x) => `<div class="find"><div class="head" style="cursor:default">${sevDot('info')}<div style="min-width:0;flex:1"><div class="t">${esc(x.label)}</div><div class="path">${esc(x.detail)}</div><div class="faint" style="font-size:12px">${esc(ago(x.date))}</div></div>
      <div class="acts"><button class="btn sm" data-act="undo" data-id="${x.id}">Undo</button></div></div></div>`).join('') : '<div class="empty"><div class="big">Nothing disabled</div>Startup items, firewall rules and accounts you turn off appear here.</div>'}</div></div></div>`;
};

const CHG = { added: ['+', 'ok', 'New'], removed: ['−', 'medium', 'Removed'], changed: ['~', 'low', 'Changed'] };
const changeList = (list) => {
  const by = {}; for (const c of list) (by[c.area] = by[c.area] || []).push(c);
  return Object.entries(by).map(([area, items]) => `<div class="chg-area"><h3>${esc(area)} <span class="faint">${items.length}</span></h3>${items.slice(0, 40).map((c) => `<div class="chg ${c.type}"><span class="chg-ic">${CHG[c.type][0]}</span><div style="min-width:0"><div class="t">${esc(c.name)}</div>${c.detail ? `<div class="path">${esc(c.detail)}</div>` : ''}</div><span class="tag">${CHG[c.type][2]}</span></div>`).join('')}${items.length > 40 ? `<div class="faint" style="padding:6px 0">and ${items.length - 40} more</div>` : ''}</div>`).join('');
};
PAGES.watched = () => {
  if (!S.res) return head('Am I being watched?', 'One check for the signs of stalkerware and remote spying.') + needScan('this check');
  const w = S.res.watch;
  if (!w) return head('Am I being watched?', '') + `<div class="card"><div class="empty"><div class="big">Scan again to see this</div>This check is new in this version.<div style="margin-top:14px"><button class="btn primary" data-act="scan">Scan now</button></div></div></div>`;
  const V = { ok: ['No signs of spying found', 'Nothing Watchtower checks points to someone watching this ' + PCNAME() + '.'], warn: ['A few things to check', 'Nothing here proves you are being watched, but these could be used to watch you. Make sure you recognise each one.'], bad: ['Signs of spying found', 'Something on this ' + PCNAME() + ' can be used to watch you or steal your accounts. Read the safety tips below before you remove anything.'] }[w.verdict];
  const dot = { ok: 'ok', warn: 'medium', bad: 'high' };
  return head('Am I being watched?', 'One check for the signs of stalkerware and remote spying.') +
  `<div class="grid"><div class="card s12 pad watch-hero ${w.verdict}"><div class="watch-ic">${ico(w.verdict === 'ok' ? 'check' : 'eye')}</div><div><h1 style="font-size:22px;margin:0 0 4px">${V[0]}</h1><p style="margin:0" class="sub">${V[1]}</p></div></div>
  <div class="card s8"><div class="list">${w.checks.map((c) => `<div class="find"><div class="head" style="cursor:default">${sevDot(dot[c.level])}<div style="min-width:0;flex:1"><div class="t">${esc(c.name)}</div><div class="s">${esc(c.detail)}</div>${c.items.length ? `<div class="path" style="margin-top:4px">${c.items.map(esc).join(' · ')}</div>` : ''}</div>${c.level !== 'ok' ? `<button class="btn sm" data-page="${c.page}">Look ${ico('chev')}</button>` : ''}</div></div>`).join('')}</div></div>
  <div class="card pad s4 prose"><h2>${ico('shield')} Safety first</h2><p>If you think a partner, ex or family member is watching you, <b>removing the spyware can alert them</b>.</p><ul><li>Use a device they have never touched to change your passwords and to look for help.</li><li>Turn on two-factor login and sign out of all other sessions.</li><li>Domestic-abuse services can help you plan, for example <b>stopstalkerware.org</b> lists helplines in many countries.</li><li>If you are in danger, call your local emergency number.</li></ul><div class="acts" style="margin-top:10px"><button class="btn sm" data-page="phone">Check your phone too</button></div></div></div>`;
};
PAGES.changes = () => {
  if (!S.timeline) wt.history().then((h) => { S.timeline = Array.isArray(h) ? h : []; if (S.page === 'changes') softRender(); });
  const h = S.timeline || [];
  const when = (t) => (t ? new Date(t).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '');
  return head('Changes', 'What changed on this ' + PCNAME() + ' between scans: new startup items, extensions, accounts, certificates and apps.') +
  (!h.length ? `<div class="card"><div class="empty"><div class="big">Nothing to compare yet</div>Watchtower remembers each scan. From your next scan on, anything new or changed shows up here, with an alert when an extension gains new access or a new administrator appears.</div></div>`
    : h.map((e, i) => `<div class="card pad chg-card" style="margin-bottom:14px"><h2>${ico('clock')} ${i === 0 ? 'Latest scan' : 'Scan'} · ${esc(when(e.time))}<span class="grow"></span><span class="faint" style="font-weight:450;text-transform:none;letter-spacing:0">${e.changes.length} change${e.changes.length === 1 ? '' : 's'}${e.since ? ' since ' + esc(when(e.since)) : ''}</span></h2>${changeList(e.changes)}</div>`).join(''));
};
PAGES.phone = () => head('Phone', 'Watchtower for Android and iPhone is coming soon. Until then, these checks find almost all phone spyware (stalkerware).') +
  `<div class="grid"><div class="card s12 pad" style="display:flex;align-items:center;gap:22px;padding:22px 28px">${LOGO.replace('class="logo"', 'class="logo" style="width:58px;height:58px"')}<div><h1 style="font-size:21px">Watchtower mobile <span class="tag" style="vertical-align:middle">Coming soon</span></h1><p style="margin:0">A phone app that checks Android and iPhone for stalkerware, risky profiles and apps that track you is on the way. Follow the GitHub page to hear when it ships.</p></div></div></div>` +
  `<div class="grid row-eq"><div class="card pad s6 prose"><h2>${ico('phone')} Android</h2><div class="fill">
    <h3>1. Play Protect</h3><p>Play Store › your profile picture › Play Protect › Scan. Make sure "Scan apps with Play Protect" is on.</p>
    <h3>2. Device admin apps</h3><p>Settings › Security (or Biometrics and security) › Device admin apps. Anything you don't recognise there can stop itself being uninstalled.</p>
    <h3>3. Accessibility</h3><p>Settings › Accessibility › Installed apps. Stalkerware uses accessibility to read your screen and messages.</p>
    <h3>4. Unknown sources</h3><p>Settings › Apps › Special app access › Install unknown apps. Nothing should be allowed unless you meant it.</p>
    <h3>5. Hidden apps & battery</h3><p>Settings › Apps › show system apps. Look for generic names like "System Service", "Sync Services" or "Device Health" with no icon, and for apps with unrestricted battery use you don't use.</p></div></div>
  <div class="card pad s6 prose"><h2>${ico('phone')} iPhone</h2><div class="fill">
    <h3>1. Safety Check</h3><p>Settings › Privacy & Security › Safety Check › Manage Sharing & Access. It shows who you share location and data with and lets you stop it.</p>
    <h3>2. Profiles</h3><p>Settings › General › VPN & Device Management. A configuration profile you didn't install can route your traffic or control the phone.</p>
    <h3>3. Your Apple Account</h3><p>Settings › your name › Devices. Remove any device that isn't yours, then change your Apple Account password and turn on two-factor authentication.</p>
    <h3>4. Lockdown Mode</h3><p>If you think you are targeted by advanced spyware: Settings › Privacy & Security › Lockdown Mode.</p>
    <h3>5. Keep it updated</h3><p>Settings › General › Software Update. Updates close the holes commercial spyware uses.</p></div></div></div>
  <div class="grid"><div class="card pad s12 prose"><h3>If you think someone is tracking you</h3><p>Removing stalkerware can alert the person who installed it. If your safety could be at risk, talk to a domestic-abuse support service first (for example the Coalition Against Stalkerware lists helplines at stopstalkerware.org), and keep evidence such as screenshots before deleting anything.</p></div></div>`;

// ------------------------------------------------------------------------------------------------ ad blocker
// Loaded when the page opens and refreshed every 2 seconds while it's on screen.
async function abLoad() {
  const [st, data] = await Promise.all([wt.ab.status(), wt.ab.data()]);
  S.ab = { ...(S.ab || {}), st, data, at: Date.now() };
}
// The page used to be rebuilt every 2 seconds no matter what. A click that landed while it was being
// rebuilt (mouse down on the old button, mouse up on the new one) did nothing, and a busy spinner
// vanished halfway through turning the blocker on. Now it only redraws when something on it changed,
// never while a button is held down, a dialog is open or an ad-blocker action is still running.
let abTimer = null; let abPolling = false; let pointerDown = false; let abLastHtml = '';
document.addEventListener('pointerdown', () => { pointerDown = true; }, true);
document.addEventListener('pointerup', () => { setTimeout(() => { pointerDown = false; }, 0); }, true);
document.addEventListener('pointercancel', () => { pointerDown = false; }, true);
const abHold = () => S.abBusy || pointerDown || !!document.querySelector('.scrim') || !!(document.activeElement && document.activeElement.matches('input'));
function abWatch() {
  if (abTimer || S.page !== 'adblock') return;
  abTimer = setInterval(async () => {
    if (S.page !== 'adblock') { clearInterval(abTimer); abTimer = null; return; }
    if (abPolling || abHold()) return;
    abPolling = true;
    try { await abLoad(); } finally { abPolling = false; }
    if (S.page !== 'adblock' || abHold()) return;
    const html = PAGES.adblock();
    if (html !== abLastHtml) { abLastHtml = html; softRender(); }
  }, 2000);
}
// Runs one ad-blocker action with the page held still until it finishes.
async function abAct(fn) {
  S.abBusy = true;
  try { return await fn(); } finally { S.abBusy = false; await abLoad(); softRender(); }
}
const nfmt = (n) => (n == null ? '—' : n >= 1e6 ? (n / 1e6).toFixed(1) + 'M' : n >= 1e4 ? Math.round(n / 1e3) + 'k' : n.toLocaleString());
const CATCOL = { ads: 'var(--low)', threats: 'var(--high)', telemetry: 'var(--c-ram)', gambling: 'var(--medium)', adult: 'var(--c-net)', user: 'var(--dim)' };
const CATSHORT = { ads: 'Ad / tracker', threats: 'Malware / scam', telemetry: 'Telemetry', gambling: 'Gambling', adult: 'Adult', user: 'Your block list' };

function abToday(stats) {
  const day = new Date(); day.setHours(0, 0, 0, 0);
  let t = 0; let b = 0; for (const [h, v] of Object.entries((stats && stats.hours) || {})) if (+h >= day.getTime()) { t += v[0]; b += v[1]; }
  return { t, b };
}
function abChart(stats) {
  const now = Math.floor(Date.now() / 3600e3) * 3600e3; const hrs = [];
  for (let i = 23; i >= 0; i--) { const h = now - i * 3600e3; const v = ((stats && stats.hours) || {})[h] || [0, 0]; hrs.push([h, v[0], v[1]]); }
  const max = Math.max(1, ...hrs.map((x) => x[1]));
  return `<div class="abchart">${hrs.map(([h, t, b]) => `<div class="col" title="${new Date(h).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}: ${b} blocked of ${t}"><i class="all" style="height:${(t / max) * 100}%"></i><i class="blk" style="height:${(b / max) * 100}%"></i></div>`).join('')}</div>
    <div class="abaxis"><span>24 h ago</span><span>12 h</span><span>now</span></div>`;
}

// Shown before it's turned on: an honest comparison with browser ad-block extensions.
function abCompare() {
  const Y = '<span class="yes">✓</span>'; const N = '<span class="no">✕</span>'; const P = '<span class="part">some</span>';
  const rows = [['Every browser at once', Y, 'one browser'], ['Apps and games (Discord, Spotify, Windows, game launchers)', Y, N], ['Malware, phishing and scam sites', Y, P],
    ['Spyware calling home', Y, N], ['Encrypted DNS, so your internet provider cannot see which sites you visit', Y, N], ['Slows pages or the browser down', N, 'can'],
    ['Allow a broken site in one click, from a live list', Y, P], ['YouTube video ads and the empty boxes ads leave', N, Y]];
  return `<div class="card pad s8"><h2>${ico('star')} Compared with a browser ad-block extension</h2><table class="abcmp"><thead><tr><th></th><th>Watchtower</th><th>Browser extension</th></tr></thead>
    <tbody>${rows.map(([a, w, b]) => `<tr><td>${a}</td><td>${w}</td><td>${b}</td></tr>`).join('')}</tbody></table>
    <p class="faint" style="margin:12px 0 0;font-size:12.5px">They work well together: for YouTube, keep uBlock Origin in your browser and let Watchtower handle everything else.</p></div>`;
}

PAGES.adblock = () => {
  const A = S.ab; if (!A) { abLoad().then(() => { if (S.page === 'adblock') softRender(); }); return head('Ad blocker', '') + '<div class="card pad"><div class="empty">Loading…</div></div>'; }
  abWatch();
  const { st, data } = A; const cfg = st.config || {}; const stats = data.stats || {}; const today = abToday(stats);
  const paused = st.paused && st.paused > Date.now();
  const broken = st.enabled && !st.answering && !st.blocker;
  const sw = (on, attrs) => `<div class="sw ${on ? 'on' : ''}" ${attrs}></div>`;
  const seg = (act, cur, opts) => `<div class="seg">${opts.map(([v, l]) => `<button class="${cur === v ? 'on' : ''}" data-act="${act}" data-v="${v}">${l}</button>`).join('')}</div>`;

  let hero;
  if (!st.enabled) {
    hero = `<div class="card s12 abhero">${ico('block', 'i big')}<div class="grow"><h1>Block ads, trackers and scams on this whole ${PCNAME()}</h1>
      <p>Works in every browser and every app at once: Chrome, Edge, Firefox, Safari, Discord, Spotify, games and ${isMac() ? 'macOS' : 'Windows'} itself. It also stops fake login pages, scam shops and malware sites before they load. Nothing to install in your browser, and pages get faster instead of slower.</p>
      ${st.blocker ? `<p class="warnline">${esc(st.blocker)}</p>` : ''}
      <div class="split"><button class="btn primary" data-act="abOn"${st.blocker ? ' disabled' : ''}>${ico('shield')} Turn on</button><span class="faint">${isMac() ? 'macOS will ask for your password once.' : 'Takes about 10 seconds the first time while the block lists download.'}</span></div></div></div>`;
  } else if (broken) {
    hero = `<div class="card s12 abhero bad">${ico('x', 'i big')}<div class="grow"><h1>The ad blocker isn't answering</h1><p>Websites may not load until it's fixed. Repair turns the blocker off and puts your normal DNS settings back; you can turn it on again afterwards.</p>
      ${st.service && st.service.error ? `<p class="mono faint">${esc(st.service.error)}</p>` : ''}<div class="split"><button class="btn primary" data-act="abOff">Repair internet</button></div></div></div>`;
  } else {
    const pct = today.t ? Math.round((today.b / today.t) * 100) : 0;
    hero = `<div class="card s12 abhero ${paused ? 'paused' : 'on'}">${ico(paused ? 'clock' : 'shield', 'i big')}<div class="grow"><h1>${paused ? `Paused until ${new Date(st.paused).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}` : 'Ad blocker is on'}</h1>
      <p>${paused ? 'Everything loads normally until then.' : `Protecting every browser and app on this ${PCNAME()}. ${nfmt((st.service && st.service.domains) || 0)} ad, tracker and scam domains on the block list.`}</p>
      <div class="split">${paused ? '<button class="btn primary" data-act="abResume">Resume now</button>' : '<button class="btn" data-act="abPause" data-m="5">Pause 5 min</button><button class="btn" data-act="abPause" data-m="60">Pause 1 hour</button>'}<button class="btn danger" data-act="abOff">Turn off</button></div></div>
      <div class="abkpis"><div><b>${nfmt(today.b)}</b><span>blocked today</span></div><div><b>${pct}%</b><span>of all requests</span></div><div><b>${nfmt(stats.blocked || 0)}</b><span>blocked in total</span></div></div></div>`;
  }

  const cats = st.cats.map((c) => `<div class="set"><div class="grow"><b>${esc(c.name)}</b><span>${esc(c.desc)}</span>${c.id === 'ads' && cfg.categories && cfg.categories.ads ? `<div style="margin-top:8px">${seg('abLevel', cfg.level || 'strict', [['strict', 'Strict'], ['balanced', 'Balanced']])}</div><span class="lvlhint">${(cfg.level || 'strict') === 'strict' ? 'Strict blocks the most. If a shopping link, email link or app sign-in stops working, try Balanced or allow that site.' : 'Balanced lets links in ads and marketing emails work. Strict blocks more.'}</span>` : ''}</div>${sw(cfg.categories && cfg.categories[c.id], `data-act="abCat" data-id="${c.id}"`)}</div>`).join('');
  const log = (data.log || []).slice().reverse().filter((x) => (S.abAll ? true : x[2]));
  const allow = new Set(cfg.allow || []);
  const logHtml = log.length ? log.slice(0, 80).map(([t, d, c]) => `<div class="abrow"><span class="t faint">${new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}</span>
      <span class="d mono ell" title="${esc(d)}">${esc(d)}</span>${c ? `<span class="tag" style="color:${CATCOL[c] || 'var(--dim)'}">${CATSHORT[c] || esc(c)}</span>` : '<span class="tag ok">allowed</span>'}
      ${c && c !== 'user' && !allow.has(d) ? `<button class="btn sm" data-act="abAllow" data-d="${esc(d)}" title="Let this domain through from now on">Allow</button>` : c === '' ? `<button class="btn sm ghost" data-act="abBlock" data-d="${esc(d)}" title="Block this domain from now on">Block</button>` : ''}</div>`).join('')
    : `<div class="empty">${st.enabled ? (S.abAll ? 'No requests yet.' : 'Nothing blocked yet. Open a website and watch this list.') : 'Turn the blocker on to see what gets blocked, live.'}</div>`;
  const top = Object.entries(stats.top || {}).sort((a, b) => b[1] - a[1]).slice(0, 8);
  const maxTop = top.length ? top[0][1] : 1;
  const listEdit = (k, title, hint) => `<div class="pad" style="padding-bottom:4px"><h2>${title}</h2><div class="split" style="margin-bottom:8px"><input class="input" style="flex:1;min-width:0" data-abadd="${k}" placeholder="${hint}"><button class="btn sm" data-act="abAdd" data-k="${k}">Add</button></div>
    ${(cfg[k] || []).length ? `<div class="chips">${cfg[k].map((d) => `<span class="chip">${esc(d)}<button class="x" data-act="abRemove" data-k="${k}" data-d="${esc(d)}" title="Remove">×</button></span>`).join('')}</div>` : `<div class="faint" style="font-size:12.5px">${k === 'allow' ? 'Sites you allow are never blocked. Use "Allow" in the live list if a site breaks.' : 'Add any site you want blocked everywhere, like a distracting game or social site.'}</div>`}</div>`;

  return head('Ad blocker', 'Blocks ads, trackers and dangerous sites for every app on this computer, before they load.', `<button class="btn" data-page="extension">${ico('puzzle')} Browser extension</button>`) + `<div class="grid">${hero}</div>
  <div class="grid row-eq">
    ${!stats.total && !st.enabled ? abCompare() : `<div class="card pad s8"><h2>${ico('clock')} Last 24 hours<span class="grow"></span><span class="legend"><i class="all"></i>requests <i class="blk"></i>blocked</span></h2>${abChart(stats)}
      <div class="abtop">${top.length ? top.map(([d, n]) => `<div class="r"><span class="mono ell">${esc(d)}</span><div class="bar"><i style="width:${(n / maxTop) * 100}%"></i></div><b>${nfmt(n)}</b></div>`).join('') : '<div class="faint">The most-blocked domains show here.</div>'}</div></div>`}
    <div class="card pad s4"><h2>${ico('shield')} What to block</h2>${!st.enabled ? `<div class="abnote">${ico('block')}<div class="grow"><b>The ad blocker is off.</b> Your choices here are saved, but nothing is blocked until you turn it on.</div><button class="btn sm primary" data-act="abOn"${st.blocker ? ' disabled' : ''}>Turn on</button></div>` : paused ? `<div class="abnote">${ico('clock')}<div class="grow"><b>Paused.</b> Nothing is blocked until ${new Date(st.paused).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}.</div><button class="btn sm" data-act="abResume">Resume</button></div>` : ''}${cats}
      <div class="set"><div class="grow"><b>Encrypted DNS</b><span>Everything that isn't blocked is looked up over HTTPS, so your internet provider can't see or change which sites you visit.</span>
        <div style="margin-top:8px">${seg('abUp', cfg.upstream || 'quad9', st.ups.map((u) => [u.id, u.name]))}</div></div></div></div>
  </div>
  <div class="grid row-eq">
    <div class="card s7"><div class="pad" style="padding-bottom:6px"><h2>${ico('list')} Live<span class="grow"></span>${seg('abShow', S.abAll ? 'all' : 'blocked', [['blocked', 'Blocked'], ['all', 'Everything']])}</h2></div><div class="ablog">${logHtml}</div></div>
    <div class="card s5">${listEdit('allow', 'Always allow', 'example.com')}${listEdit('block', 'Always block', 'example.com')}
      <div class="pad faint" style="font-size:12.5px;border-top:1px solid var(--line)"><b style="color:var(--text)">Good to know.</b> It can't remove ads that come from the same server as the video, like YouTube's, or hide the empty boxes ads leave behind; for those, also use uBlock Origin in your browser. Firefox's and iCloud Private Relay's own encrypted DNS are switched off automatically so nothing slips past. A VPN may use its own DNS and skip the blocker while it's connected.
      ${st.enabled ? `<div style="margin-top:10px"><button class="btn sm" data-act="abReset">Clear counters</button></div>` : ''}</div></div>
  </div>`;
};

PAGES.whatsnew = () => head("What's new", `Watchtower ${esc(S.info.version || '')}`) +
  `<div class="grid"><div class="card pad s8 prose"><h3>Version 3.4</h3><ul>
    <li><b>Ad blocker for the whole computer.</b> Blocks ads, trackers, malware, phishing and scam sites in every browser and app at once, including Discord, Spotify, games and the system itself. Strict or Balanced, optional telemetry, gambling and adult blocking, encrypted DNS, a live list with one-click Allow, and your own allow and block lists.</li>
    <li>3.4.1: websites load fast with the ad blocker on (Quad9's encrypted DNS works now), the page no longer flickers to "isn't answering", and its buttons always respond.</li>
    <li>3.4.2: updating from inside Watchtower finishes and reopens it again (it could stop half way and leave the ad blocker off). Fewer false alarms: the real conhost.exe and signed updater tasks such as Google's are no longer flagged.</li>
    <li>3.4.3: the Ad blocker page no longer blinks every few seconds while its live list updates.</li>
    <li>3.4.4: every finding now says whether it could be a false alarm, what to check, and what to do. A one-minute tour shows what each part of Watchtower does (Settings › Tour replays it).</li>
    <li>3.4.5: the ad blocker rides out short internet drops: sites you visited in the last day keep loading from their last good answer until the connection is back.</li>
    <li>3.4.6: the Installed page shows which apps have updates waiting and updates them for you, one at a time or all at once. The Ad blocker page now says clearly when the blocker is off or paused, and explains Strict vs Balanced.</li>
    <li>3.4.7: scans also check Windows Update (paused, switched off or out of date), User Account Control, Secure Boot and drive encryption, and show them in the Protection list.</li>
    <li>3.4.8: a new What's using space page shows your biggest folders, files and apps, with quick ways to free space. Every speed tip now explains whether it's a problem and what to do.</li>
    <li>3.4.9: Clean up lets you pick what to clean: temp files, browser and app caches, old update files, the Recycle Bin or Trash and more. Every speed tip, on Mac too, now has help and a button that does something.</li>
    <li>3.4.10: Updates download in the background and install in a few seconds, or by themselves when you close Watchtower. Macs now update themselves too, with no dragging into Applications.</li>
    <li>3.4.11: Clean up is now in the More menu, so it's one click away.</li>
    <li>3.4.12: What's using space shows what makes up the system part: the operating system, apps, swap and more, with what you can do about each. Macs measure big home folders much faster.</li>
    <li>3.4.13: Clean up on Mac can remove local Time Machine snapshots, temporary files and old iPhone updates, and tells you when macOS needs Full Disk Access. Empty items now say so instead of looking missing.</li>
    <li>3.4.14: Fixes: updates always install the newest version, Clean up no longer removes a downloaded update, and on Mac it leaves files that running programs need alone.</li>
    <li>3.4.15: The ad blocker no longer cuts the internet (or your VPN) during updates, answers faster when encrypted DNS is slow, and restarts within seconds if it ever stops.</li>
    <li>3.4.16: An Update button in the top bar on every page, so updating is one click. The top bar also fits better in smaller windows.</li>
    <li>3.4.17: Battery health on laptops and MacBooks (how much charge it still holds and how many cycles), and a check that your files are backed up with File History, OneDrive or Time Machine. Security advice now shows the right help for Windows Update, UAC and Secure Boot.</li>
    <li>3.4.18: Duplicate files finds identical copies of your photos, videos and downloads. Clean up can move old installers out of Downloads. The Startup page shows how long your PC takes to start and what slows it down, and Watchtower now checks that your Wi-Fi is safe.</li>
    <li>3.4.19: New Browser extension page (under More, and on the Ad blocker page). It downloads Watchtower Ad Blocker for Chrome, Brave, Edge, Opera, Vivaldi or Firefox and walks you through adding it. The extension stops the pop-up tabs and fake video overlays streaming sites use.</li>
  </ul><h3>Version 3.3</h3><ul>
    <li><b>Scheduled scans.</b> Settings › Automatic: Watchtower scans daily or weekly in the background, even when it's closed, and only alerts you when something new turns up.</li>
    <li><b>Try without it for one restart.</b> On the Startup page, turn something off as a test. After you restart, Watchtower asks whether everything still worked and puts it back with one click if not.</li>
    <li><b>Updates in one click.</b> Watchtower tells you when a new version is out and installs it for you.</li>
    <li><b>Light theme.</b> Dark, light, or follow your system, in Settings.</li>
    <li>3.3.1: the top bar fits in small windows and on small screens (inactive tabs show just their icon).</li>
  </ul><h3>Version 3.2</h3><ul>
    <li><b>Am I being watched?</b> One page (More › Am I being watched?) that checks for spyware, remote-control apps, remote access, other admins, camera and mic use, account stealers, traffic interception and extensions that can read every site, with safety tips.</li>
    <li><b>Share a private report.</b> Save an HTML report with your names, computer name, home folders, emails and IP addresses removed, to ask a friend or a forum for help.</li>
    <li><b>Portable version.</b> Watchtower-portable.zip runs from a folder or USB stick without installing, so you can check a friend's PC.</li>
    <li>The Changes timeline now also shows apps that start talking to the internet, or use a new unusual port.</li>
  </ul><h3>Version 3.1</h3><ul>
    <li><b>Pasted-command check.</b> Finds the "paste this into Win+R / Terminal to verify you're human" attack in your Run box and shell history.</li>
    <li><b>Account-stealer check.</b> Spots a Discord client that was modified to steal your login, and scripts that send Discord, Roblox, Steam, browser or wallet logins to a webhook or Telegram bot.</li>
    <li><b>Exposed secrets.</b> Finds password lists, recovery phrases, backup codes and private keys left in Desktop, Documents and Downloads (by file name only).</li>
    <li><b>Changes timeline.</b> More › Changes shows what changed between scans, and warns when an extension gains new access or a new admin or root certificate appears.</li>
  </ul><h3>Version 3.0</h3><ul>
    <li>Watchtower now runs on macOS too: launch agents and daemons, kernel and system extensions, Gatekeeper, SIP, FileVault, firewall, profiles, code signatures and browser extensions.</li>
    <li>A new glass installer with update and repair, and a proper uninstaller in Windows Settings.</li>
    <li>A new engine written in JavaScript and PowerShell. Python is no longer needed, and the scanner always starts Windows PowerShell by its full path, so stale PATH entries can't break it.</li>
    <li>Deep scan: processes, every auto-start point, scheduled tasks, services, drivers, hijack points, WMI subscriptions, COM, loaded DLLs, recently dropped files, firewall rules, certificates, accounts and browser extensions, with every file's signature verified.</li>
    <li>Every finding shows why it was flagged, the exact registry key or file, and the evidence.</li>
    <li>Microsoft Defender double-check of flagged files, plus quick, full and offline scans and definition updates.</li>
    <li>One-click fixes with undo: quarantine and restore, disable startup items, turn off firewall rules and accounts, remove Defender exclusions, WMI subscriptions and hijacks.</li>
    <li>Live CPU, memory, disk, GPU and network graphs, junk cleaning, and per-app usage.</li>
    <li>New top-bar layout, a proper installer, and it runs as administrator.</li></ul></div>
  <div class="card pad s4 prose"><h3>Earlier</h3><p>Version 2 added the glass window and the first Electron shell. Version 1 was the original Python scanner.</p></div></div>`;

PAGES.settings = () => {
  const st = S.settings;
  const sw = (k, label, desc) => `<div class="set"><div class="grow"><b>${label}</b><span>${desc}</span></div><div class="sw ${st[k] ? 'on' : ''}" data-set="${k}"></div></div>`;
  const trusted = S.res ? S.res.findings.filter((f) => f.trusted) : [];
  const seg = (act, cur, opts, off) => `<div class="seg${off ? ' off' : ''}">${opts.map(([v, l]) => `<button class="${cur === v ? 'on' : ''}" data-act="${act}" data-v="${v}"${off ? ' disabled' : ''}>${l}</button>`).join('')}</div>`;
  const canS = S.info.canSchedule;
  return head('Settings', '') + `<div class="grid row-eq"><div class="card pad s6"><h2>Automatic</h2>
    <div class="set"><div class="grow"><b>Scheduled scans</b><span>${canS ? `Scans in the background, even when Watchtower is closed, and alerts you only if something new turns up.${st.lastAutoScan ? ` Last one: ${esc(ago(st.lastAutoScan))}.` : ''}` : S.info.portable ? 'Only in the installed version. The portable copy never sets anything up on the computer.' : 'Not available in this build.'}</span></div>
      ${seg('sched', st.autoScan, [['off', 'Off'], ['daily', 'Daily'], ['weekly', 'Weekly']], !canS)}<input type="time" class="input timein" data-schedtime value="${esc(st.autoScanTime)}"${!canS || st.autoScan === 'off' ? ' disabled' : ''}></div>
    <div class="set"><div class="grow"><b>Check for updates</b><span>When Watchtower opens, ask GitHub whether a newer version is out. Nothing about your ${PCNAME()} is sent.</span></div>${S.update && S.update.available ? `<button class="btn sm primary" data-act="updateNow">${esc(updLabel())}</button>` : '<button class="btn sm" data-act="checkUpdate">Check now</button>'}<div class="sw ${st.checkUpdates ? 'on' : ''}" data-set="checkUpdates"></div></div>
    <div class="set"><div class="grow"><b>Install updates automatically</b><span>Downloads new versions in the background and installs them when you close Watchtower, so it's always up to date. ${isMac() ? 'Watchtower needs to be in your Applications folder.' : ''}</span></div><div class="sw ${st.autoUpdate ? 'on' : ''}" data-set="autoUpdate"></div></div>
    <div class="set"><div class="grow"><b>Tour</b><span>A one-minute walk through what each part of Watchtower does.</span></div><button class="btn sm" data-act="tour">Show the tour</button></div>
    <div class="set"><div class="grow"><b>Theme</b><span>Dark, light, or follow ${isMac() ? 'macOS' : 'Windows'}.</span></div>${seg('theme', st.theme, [['dark', 'Dark'], ['light', 'Light'], ['system', 'System']])}</div></div>
  <div class="card pad s6"><h2>Scanning</h2>
    ${sw('deep', 'Deep scan', 'Also checks loaded DLLs, recently dropped files and every signature. Takes about two minutes.')}
    ${sw('autoDefender', 'Double-check with Defender', 'After each scan, ask Microsoft Defender to scan every flagged file.')}
    ${sw('scanOnStart', 'Scan when Watchtower opens', 'Start a scan automatically each time you open the app.')}
    ${sw('notify', 'Notifications', `Tell you when a scan finishes in the background, and when a scheduled scan finds something new.`)}</div></div>
  <div class="grid row-eq"><div class="card pad s6"><h2>Look & feel</h2>
    ${sw('liveOnStart', 'Live performance graphs', 'Sample CPU, memory, disk, GPU and network once a second.')}
    ${sw('glow', 'Glows', 'Soft light around scores, graphs and highlighted cards.')}
    ${sw('reduceMotion', 'Reduce motion', 'Turn off animations.')}
    <div class="foot kv"><span>Version</span><span>${esc(S.info.version)} · Electron ${esc(S.info.electron)}</span><span>Running as admin</span><span>${S.info.admin ? 'Yes' : 'No'}</span><span>Data folder</span><span class="mono">${esc(S.info.data)}</span></div></div>
  <div class="card s6"><div class="pad" style="padding-bottom:4px"><h2>Trusted items (${trusted.length})</h2></div><div class="list">${trusted.length ? trusted.map((f) => findingHtml(f)).join('') : '<div class="empty">Nothing trusted yet. Use "I trust this" on a finding to hide it from the scores.</div>'}</div></div></div>`;
};

// ------------------------------------------------------------------------------------------------ events
document.addEventListener('click', async (e) => {
  const w = e.target.closest('[data-win]'); if (w) return wt.win(w.dataset.win);
  if (e.target.closest('#moreBtn')) return openMore();
  if (e.target.closest('#topScan')) return startScan();
  const pg = e.target.closest('[data-page]'); if (pg) return go(pg.dataset.page);
  const t = e.target.closest('[data-fsev],[data-fcat],[data-skind],[data-appbg],[data-netest],[data-sort],[data-set]');
  if (t) {
    const d = t.dataset;
    if (d.fsev) S.f.sev = d.fsev; if (d.fcat) S.f.cat = d.fcat; if (d.skind) S.f.startKind = d.skind; if (d.appbg) S.f.appBg = d.appbg === '1'; if (d.netest) S.f.netEst = d.netest === '1';
    if (d.sort) S.f.procSort = S.f.procSort[0] === d.sort ? [d.sort, -S.f.procSort[1]] : [d.sort, ['name', 'signer'].includes(d.sort) ? 1 : -1];
    if (d.set) { S.settings = await wt.setSettings({ [d.set]: !S.settings[d.set] }); applySettings(); }
    return softRender();
  }
  const a = e.target.closest('[data-act]'); if (!a) return;
  const d = a.dataset; const fEl = a.closest('[data-fid]'); const f = fEl && S.res && S.res.findings.find((x) => x.id === fEl.dataset.fid);
  switch (d.act) {
    case 'toggle': { const id = fEl.dataset.fid; if (S.open.has(id)) S.open.delete(id); else S.open.add(id); fEl.classList.toggle('open'); break; }
    case 'f': if (f) await runFinding(d.a, f, a); break;
    case 'trust': if (f) { const r = await wt.trust(f.id, !f.trusted); if (r.ok) { S.res = r.result; softRender(); toast(f.trusted ? 'No longer trusted.' : 'Trusted. It won\'t count against your score.'); } break; }
    case 'scan': return startScan();
    case 'report': { const r = await wt.report(); if (!r.cancelled) report(r); return; }
    case 'scanQuick': return startScan(false);
    case 'defAll': checkDefender(S.res.findings.filter((x) => !x.trusted && x.file && x.cat !== 'speed').map((x) => x.file), true); break;
    case 'defOne': checkDefender([d.p], true); break;
    case 'reveal': report(await wt.reveal(d.p), ''); break;
    case 'openDir': report(await wt.openDir(d.p), ''); break;
    case 'regedit': report(await wt.regedit(d.k)); break;
    case 'open': report(await wt.open(d.w), 'Opened.'); break;
    case 'mp': {
      if (d.k === 'scan' && d.t === 'offline' && !(await confirmBox('Restart and run an offline scan?', 'Windows will restart straight away and Microsoft Defender will scan before Windows loads (about 15 minutes). Save your work first.', 'Restart and scan'))) break;
      if (d.k === 'remove' && !(await confirmBox(...CONFIRM.removeThreats()))) break;
      if (d.k === 'scan') toast(d.t === 'full' ? 'Full Defender scan started. It can take an hour; you can keep using Watchtower.' : d.t === 'quick' ? 'Defender quick scan started…' : 'Preparing the offline scan…', 'info');
      await busy(a, async () => report(await wt.mp(d.k, d.t)));
      break;
    }
    case 'clean': go('clean'); break;
    case 'clRefresh': S.cl = null; clLoad(); softRender(); break;
    case 'clPick': if (a.checked) S.cl.sel.add(d.id); else S.cl.sel.delete(d.id); softRender(); break;
    case 'clAll': { const items = S.cl.items.filter((i) => i.group === d.g && !i.blocked && (i.bytes || i.count) && !i.denied); const all = items.every((i) => S.cl.sel.has(i.id)); for (const i of items) { if (all) S.cl.sel.delete(i.id); else S.cl.sel.add(i.id); } softRender(); break; }
    case 'clRun': {
      const C = S.cl; const ids = C.items.filter((i) => C.sel.has(i.id) && !i.blocked).map((i) => i.id); if (!ids.length) break;
      if (ids.includes('trash') && !(await confirmBox(`Empty the ${TRASHNAME()} too?`, `Everything in the ${TRASHNAME()} is deleted for good. This can't be undone.`, 'Clean and empty'))) break;
      if (ids.includes('snapshots') && !(await confirmBox('Remove local Time Machine snapshots?', 'macOS asks for your password. Backups on your Time Machine drive are kept; only the copies on this Mac are removed, and Time Machine makes new ones over time.', 'Remove snapshots', false))) break;
      C.running = true; softRender();
      const r = await wt.cleanRun(ids); C.running = false;
      if (r && r.ok) { C.result = r; if (S.res && S.res.perf) S.res.perf.junkMB = 0; } else report(r);
      softRender(); break;
    }
    case 'kill': if (await confirmBox(`End ${d.n}?`, `Process ${d.pid} will be closed. Unsaved work in it will be lost.`, 'End process')) report(await wt.kill(+d.pid)); break;
    case 'killApp': {
      if (!(await confirmBox(`End ${d.n}?`, 'All of its processes will be closed. Unsaved work will be lost.', 'End app'))) break;
      const pids = d.pids.split(',').map(Number); let ok = 0; for (const p of pids) { const r = await wt.kill(p); if (r.ok) ok++; }
      toast(`Ended ${ok} of ${pids.length} process(es) of ${d.n}.`, ok ? 'ok' : 'err'); break;
    }
    case 'disableAuto': {
      if (!(await confirmBox(`Stop ${d.n} starting ${isMac() ? "at login" : "with Windows"}?`, 'Watchtower keeps a backup, so you can undo this from More › Quarantine.', 'Disable'))) break;
      const r = report(await busy(a, () => wt.disableAuto(d.id)));
      if (r && r.ok) { const row = a.closest('tr'); if (row) { row.style.opacity = '.4'; a.remove(); } }
      break;
    }
    case 'trialAuto': {
      if (!(await confirmBox(`Try ${isMac() ? 'your Mac' : 'Windows'} without ${d.n}?`, `It's turned off now. Restart whenever it suits you and use your ${PCNAME()} as usual; afterwards Watchtower asks whether everything still worked, and puts it back with one click if not.`, 'Turn it off for a test', false))) break;
      const r = report(await busy(a, () => wt.trial(d.id)));
      if (r && r.ok) { S.trials = await wt.trials(); const row = a.closest('tr'); if (row) { row.style.opacity = '.4'; row.querySelectorAll('[data-act=trialAuto],[data-act=disableAuto]').forEach((x) => x.remove()); } }
      break;
    }
    case 'trialKeep': case 'trialUndo': {
      const r = report(await busy(a, () => wt.trialDone(d.id, d.act === 'trialKeep')));
      if (r && r.ok) { S.trials = await wt.trials(); S.q = null; softRender(); }
      break;
    }
    case 'updateNow': {
      if (S.upPct != null && !(S.update && S.update.ready)) break;
      if (!(S.update && S.update.ready)) { S.upPct = 0; drawUpdBtn(); softRender(); } else { for (const b of document.querySelectorAll('[data-act=updateNow]')) b.textContent = 'Restarting…'; }
      const r = report(await wt.installUpdate());
      S.upPct = null; drawUpdBtn(); if (!r || !r.ok || isMac() || S.info.portable) softRender();
      break;
    }
    case 'checkUpdate': {
      const r = await busy(a, () => wt.checkUpdate());
      if (r.available) { S.update = r; drawUpdBtn(); softRender(); toast(r.msg + ' Click Update to install it.', 'info'); } else report(r);
      break;
    }
    case 'sched': return setSchedule(d.v, S.settings.autoScanTime);
    case 'tour': return startTour();
    case 'theme': S.settings = await wt.setSettings({ theme: d.v }); applySettings(); return softRender();
    case 'abOn': { if (S.abBusy) break; await abAct(async () => report(await busy(a, () => wt.ab.enable()))); abWatch(); break; }
    case 'abOff': {
      if (S.abBusy) break;
      if (S.ab && S.ab.st.answering && !(await confirmBox('Turn off the ad blocker?', 'Ads, trackers and scam sites will load again everywhere. Your previous DNS settings are put back.', 'Turn off'))) break;
      await abAct(async () => report(await busy(a, () => wt.ab.disable()))); break;
    }
    case 'abPause': await wt.ab.config({ pausedUntil: Date.now() + +d.m * 60e3 }); toast(`Paused for ${+d.m >= 60 ? '1 hour' : d.m + ' minutes'}. Ads load normally until then.`, 'info'); await abLoad(); softRender(); break;
    case 'abResume': await wt.ab.config({ pausedUntil: 0 }); toast('Blocking again.'); await abLoad(); softRender(); break;
    case 'abCat': { const c = S.ab.st.config; const on = !(c.categories && c.categories[d.id]); await wt.ab.config({ categories: { [d.id]: on } }); if (on && S.ab.st.enabled) toast('Downloading that list. It takes effect in a few seconds.', 'info'); await abLoad(); softRender(); break; }
    case 'abLevel': await wt.ab.config({ level: d.v }); toast(d.v === 'strict' ? "Strict: Google's own ad servers are blocked too." : 'Balanced: links in ads and marketing emails keep working.', 'info'); await abLoad(); softRender(); break;
    case 'abUp': await wt.ab.config({ upstream: d.v }); await abLoad(); softRender(); break;
    case 'abShow': S.abAll = d.v === 'all'; softRender(); break;
    case 'abAllow': case 'abBlock': {
      const k = d.act === 'abAllow' ? 'allow' : 'block'; const other = k === 'allow' ? 'block' : 'allow'; const c = S.ab.st.config;
      await wt.ab.config({ [k]: [...(c[k] || []), d.d], [other]: (c[other] || []).filter((x) => x !== d.d) });
      toast(k === 'allow' ? `${d.d} is allowed now. Reload the page that was broken.` : `${d.d} is blocked everywhere now.`); await abLoad(); softRender(); break;
    }
    case 'abAdd': {
      const inp = $(`[data-abadd="${d.k}"]`); const v = ((inp && inp.value) || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, ''); if (!v) break;
      const r = await wt.ab.config({ [d.k]: [...(S.ab.st.config[d.k] || []), v] });
      if (r.ok && !(r.config[d.k] || []).includes(v)) toast("That doesn't look like a website address, like example.com.", 'err');
      await abLoad(); softRender(); break;
    }
    case 'abRemove': { const c = S.ab.st.config; await wt.ab.config({ [d.k]: (c[d.k] || []).filter((x) => x !== d.d) }); await abLoad(); softRender(); break; }
    case 'abReset': report(await wt.ab.reset()); await abLoad(); softRender(); break;
    case 'restore': report(await wt.restore(d.id)); S.q = null; softRender(); break;
    case 'deleteQ': if (await confirmBox(`Delete ${d.n} permanently?`, 'This can\'t be undone.', 'Delete')) { report(await wt.deleteQ(d.id)); S.q = null; softRender(); } break;
    case 'undo': report(await wt.undo(d.id)); S.q = null; softRender(); break;
    case 'updCheck': updCheck(); softRender(); break;
    case 'updOne': await updRun([d.id]); break;
    case 'updAll': if (S.upd && await confirmBox(`Update ${S.upd.apps.filter((a) => S.upd.state[a.id] !== 'ok').length} apps?`, 'They update one after another, quietly in the background. Save your work in any app on the list first, because it may close while it updates.', 'Update all', false)) await updRun(S.upd.apps.filter((a) => S.upd.state[a.id] !== 'ok').map((a) => a.id)); break;
    case 'exPick': S.ex.sel = d.id; softRender(); break;
    case 'exGet': S.ex.busy = true; softRender(); { const r = report(await wt.ext.get(d.t), 'Downloaded.'); S.ex.busy = false; S.ex.loading = false; if (r && r.ok) { S.ex = { sel: S.ex.sel }; exLoad(); } else softRender(); } break;
    case 'exOpen': report(await wt.ext.open(d.id)); break;
    case 'exFolder': report(await wt.ext.folder(d.t), 'Opened.'); break;
    case 'exCopy': report(await wt.copy(d.t), 'Copied.'); break;
    case 'dpRefresh': S.dp = null; dpLoad(); softRender(); break;
    case 'dpTrash': if (await confirmBox(`Move ${d.p.split(/[\\/]/).pop()} to the ${TRASHNAME()}?`, `${dpRel(d.p)}\n\nThe other copies are kept. You can put this one back from the ${TRASHNAME()} until you empty it.`, 'Move to ' + TRASHNAME(), false)) { const r = report(await wt.trashItem(d.p)); if (r && (r.ok || /already gone/i.test(r.msg || ''))) { S.dp.gone.add(d.p); softRender(); } } break;
    case 'dpKeep': {
      const g = S.dp && S.dp.data && S.dp.data.groups[+d.g]; if (!g) break;
      const left = dpLeft(g); const keep = left[0]; const go2 = left.slice(1);
      if (!(await confirmBox(`Move ${go2.length} cop${go2.length === 1 ? 'y' : 'ies'} to the ${TRASHNAME()}?`, `Keeping:\n${dpRel(keep.path)}\n\nMoving:\n${go2.map((f) => dpRel(f.path)).join('\n')}\n\nYou can put them back from the ${TRASHNAME()} until you empty it.`, 'Move to ' + TRASHNAME(), false))) break;
      let ok = 0; for (const f of go2) { const r = await wt.trashItem(f.path); if (r && (r.ok || /already gone/i.test(r.msg || ''))) { ok++; S.dp.gone.add(f.path); } }
      toast(ok === go2.length ? `Moved ${ok} cop${ok === 1 ? 'y' : 'ies'} to the ${TRASHNAME()}.` : `Moved ${ok} of ${go2.length}. The rest couldn't be moved.`, ok ? 'ok' : 'err'); softRender(); break;
    }
    case 'spRefresh': S.space = null; spaceLoad(); softRender(); break;
    case 'spToggle': { const o = S.space.open; if (o.has(d.p)) o.delete(d.p); else o.add(d.p); softRender(); break; }
    case 'spReveal': report(await wt.reveal(d.p), 'Opened.'); break;
    case 'spTrash': if (await confirmBox(`Move ${d.p.split(/[\\/]/).pop()} to the ${TRASHNAME()}?`, `${relHome(d.p)}\n\nYou can put it back from the ${TRASHNAME()} until you empty it.`, 'Move to ' + TRASHNAME(), false)) { const r = report(await wt.trashItem(d.p)); if (r && r.ok) { S.space = null; spaceLoad(); softRender(); } } break;
    case 'spEmpty': if (await confirmBox(`Empty the ${TRASHNAME()}?`, `Everything in it (${GB(S.space.data.recycle)}) is deleted for good. This can't be undone.`, 'Empty ' + TRASHNAME())) { const r = report(await wt.emptyTrash()); if (r && r.ok) { S.space.data.recycle = 0; softRender(); } } break;
    case 'uninstall': if (await confirmBox(isMac() ? `Move ${d.n} to the Trash?` : `Uninstall ${d.n}?`, isMac() ? 'You can put it back from the Trash until you empty it.' : 'Its own uninstaller will open.', isMac() ? 'Move to Trash' : 'Uninstall', false)) report(await wt.uninstall(d.n)); break;
    default: break;
  }
});
let inTimer = null;
document.addEventListener('input', (e) => {
  const k = e.target.dataset && e.target.dataset.in; if (!k) return;
  S.f[k] = e.target.value; clearTimeout(inTimer);
  inTimer = setTimeout(() => { const pos = e.target.selectionStart; softRender(); const el = $(`[data-in="${k}"]`); if (el) { el.focus(); el.setSelectionRange(pos, pos); } }, 160);
});
async function setSchedule(freq, time) {
  const r = report(await wt.schedule(freq, time));
  if (r && r.ok) S.settings = r.settings;
  softRender();
}
document.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.matches('[data-abadd]')) { const btn = e.target.parentElement.querySelector('[data-act=abAdd]'); if (btn) btn.click(); } });
document.addEventListener('change', (e) => { if (e.target.matches('[data-schedtime]') && e.target.value) setSchedule(S.settings.autoScan, e.target.value); });
wt.onUpdate((u) => { const first = !S.update; S.update = u; if (u.ready) S.upPct = null; drawUpdBtn(); if (['dashboard', 'settings'].includes(S.page) && !S.scanning) softRender(); if (first) toast(`Watchtower ${u.version} is available. Click ${u.ready ? 'Restart to update' : 'Update'} at the top.`, 'info'); });
wt.onUpdateProgress((p) => { if (S.update && S.update.ready) return; S.upPct = p; for (const b of document.querySelectorAll('main [data-act=updateNow]')) b.textContent = updLabel(); drawUpdBtn(); });
// A scheduled scan fired while Watchtower was open: run it here instead.
wt.onAutoScan(() => { if (!S.scanning) startScan(); });
const lightQ = matchMedia('(prefers-color-scheme: light)');
lightQ.addEventListener('change', () => applySettings(true));
wt.onMax((m) => document.body.classList.toggle('max', m));
window.addEventListener('resize', () => { moveInk(); drawCharts(); });
document.addEventListener('keydown', (e) => { if (e.key === 'F5') { e.preventDefault(); startScan(); } });

function applySettings(themeOnly) {
  // main.js sets the system theme source from Settings, so this media query already reflects Dark / Light / System.
  document.body.classList.toggle('light', lightQ.matches);
  if (themeOnly) { drawCharts(); return; }
  document.body.classList.toggle('mac', isMac());
  document.body.classList.toggle('shot', !!S.info.demo);
  document.body.classList.toggle('noglow', !S.settings.glow);
  document.body.classList.toggle('calm', !!S.settings.reduceMotion);
  wt.perf(!!S.settings.liveOnStart);
}

// ------------------------------------------------------------------------------------------------ tour
// Shown once on first launch (and from Settings › Show the tour): a spotlight on each part of the app.
const TOUR = () => [
  [null, 'Welcome to Watchtower', `A one-minute tour of what's where. Watchtower finds spyware, hidden startup programs and slowdowns that ${isMac() ? 'macOS' : 'Windows'}' own protection doesn't show you, and tells you how to fix each one.`],
  ['#topScan', 'Start with a scan', 'Click here to scan. It takes 1 to 3 minutes and only looks: nothing on your computer changes until you press a button yourself.'],
  ['[data-page="dashboard"]', 'Dashboard', 'Your security and speed scores out of 100, whether your antivirus and firewall are on, and the most important findings first.'],
  ['[data-page="threats"]', 'Threats', 'Everything unusual the scan found. Red means look at it now, orange means worth a look, blue is usually harmless. Click one to see why it was flagged, whether it could be a false alarm, and what to do.'],
  ['[data-page="startup"]', 'Startup', 'Everything that starts by itself with your computer. Turning off what you don\'t need makes start-up faster, and you can undo every change.'],
  ['[data-page="speed"]', 'Speed', 'What\'s using your CPU, memory, disk and network right now, and junk files you can clean.'],
  ['[data-page="adblock"]', 'Ad blocker', 'One switch blocks ads, trackers and scam sites in every browser and app on this computer. If a site breaks, allow it with one click from the live list.'],
  [null, 'The buttons on a finding', `<b>End process</b> stops it for now. <b>Quarantine</b> removes it to a locked folder, and you can restore it. <b>Disable startup</b> is the safe choice when you're not sure: nothing is deleted. <b>I trust this</b> hides something you know is fine.`],
  ['#moreBtn', 'More', 'Am I being watched?, Quarantine (bring back anything you removed), what changed since your last scan, and Settings, where you can replay this tour.'],
];
let tourStep = -1;
function startTour() { tourStep = 0; drawTour(); }
async function endTour() {
  tourStep = -1; const t = $('.tour'); if (t) t.remove();
  window.removeEventListener('resize', drawTour);
  if (!S.settings.tourDone) S.settings = await wt.setSettings({ tourDone: true });
}
function drawTour() {
  const steps = TOUR(); if (tourStep < 0) return;
  let t = $('.tour');
  if (!t) { t = document.createElement('div'); t.className = 'tour'; document.body.appendChild(t); window.addEventListener('resize', drawTour); }
  const [sel, title, body] = steps[tourStep];
  const el = sel && $(sel); const r = el && el.getBoundingClientRect();
  const has = r && r.width > 0;
  const last = tourStep === steps.length - 1;
  t.innerHTML = `${has ? `<div class="spot" style="left:${r.left - 6}px;top:${r.top - 6}px;width:${r.width + 12}px;height:${r.height + 12}px"></div>` : '<div class="dim"></div>'}
    <div class="tcard" role="dialog" aria-label="${esc(title)}"><div class="tstep">${tourStep + 1} of ${steps.length}</div><h3>${esc(title)}</h3><p>${body}</p>
    <div class="row"><button class="btn sm ghost" data-tour="skip">${last ? '' : 'Skip tour'}</button><span class="grow"></span>${tourStep ? '<button class="btn sm" data-tour="back">Back</button>' : ''}<button class="btn sm primary" data-tour="next">${last ? 'Done' : 'Next'}</button></div></div>`;
  const c = $('.tcard', t); const cw = c.offsetWidth; const ch = c.offsetHeight;
  if (has) {
    const left = Math.max(12, Math.min(innerWidth - cw - 12, r.left + r.width / 2 - cw / 2));
    const below = r.bottom + 16 + ch < innerHeight;
    c.style.left = left + 'px'; c.style.top = (below ? r.bottom + 16 : Math.max(12, r.top - ch - 16)) + 'px';
  } else { c.style.left = (innerWidth - cw) / 2 + 'px'; c.style.top = Math.max(60, (innerHeight - ch) / 2) + 'px'; }
  const nb = $('[data-tour="next"]', t); if (nb) nb.focus();
}
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-tour]'); if (!b) return;
  e.stopPropagation();
  const steps = TOUR().length;
  if (b.dataset.tour === 'skip') return endTour();
  if (b.dataset.tour === 'back') tourStep = Math.max(0, tourStep - 1);
  else if (tourStep >= steps - 1) return endTour();
  else tourStep++;
  drawTour();
}, true);
document.addEventListener('keydown', (e) => {
  if (tourStep < 0) return;
  if (e.key === 'Escape') { e.preventDefault(); endTour(); }
  else if (e.key === 'ArrowRight') { e.preventDefault(); const b = $('[data-tour="next"]'); if (b) b.click(); }
  else if (e.key === 'ArrowLeft') { e.preventDefault(); const b = $('[data-tour="back"]'); if (b) b.click(); }
}, true);

// ------------------------------------------------------------------------------------------------ boot
(async () => {
  [S.info, S.settings, S.res, S.trials, S.update] = await Promise.all([wt.info(), wt.settings(), wt.last(), wt.trials(), wt.updateInfo()]);
  if (S.info.demo && S.info.demoUpdate) S.update = S.info.demoUpdate;
  if (S.info.demo && S.info.demoTrials) S.trials = S.info.demoTrials;
  applySettings();
  render(); animateRings();
  const mo = new MutationObserver(() => animateRings()); mo.observe($('#main'), { childList: true });
  if (S.settings.seenVersion !== S.info.version) { S.settings = await wt.setSettings({ seenVersion: S.info.version }); if (S.res) toast(`Watchtower ${S.info.version} is installed. See More › What's new.`, 'info'); }
  if (S.settings.scanOnStart) startScan();
  if (!S.settings.tourDone && !S.info.demo) setTimeout(startTour, 600);   // after the first page has animated in
})();
