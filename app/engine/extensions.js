'use strict';
// Reads installed browser extensions straight from each browser profile on disk (Chromium family + Firefox).
const fs = require('fs');
const path = require('path');

const os = require('os');
const MAC = process.platform === 'darwin';
const AS = path.join(os.homedir(), 'Library', 'Application Support');
const L = process.env.LOCALAPPDATA || '';
const R = process.env.APPDATA || '';
const CHROMIUM = MAC ? [
  ['Chrome', path.join(AS, 'Google', 'Chrome')],
  ['Edge', path.join(AS, 'Microsoft Edge')],
  ['Brave', path.join(AS, 'BraveSoftware', 'Brave-Browser')],
  ['Vivaldi', path.join(AS, 'Vivaldi')],
  ['Opera', path.join(AS, 'com.operasoftware.Opera'), true],
  ['Opera GX', path.join(AS, 'com.operasoftware.OperaGX'), true],
  ['Arc', path.join(AS, 'Arc', 'User Data')],
] : [
  ['Chrome', path.join(L, 'Google', 'Chrome', 'User Data')],
  ['Edge', path.join(L, 'Microsoft', 'Edge', 'User Data')],
  ['Brave', path.join(L, 'BraveSoftware', 'Brave-Browser', 'User Data')],
  ['Vivaldi', path.join(L, 'Vivaldi', 'User Data')],
  ['Opera', path.join(R, 'Opera Software', 'Opera Stable'), true],
  ['Opera GX', path.join(R, 'Opera Software', 'Opera GX Stable'), true],
];
// Chromium Manifest::Location values
const LOC = { 1: 'Official extension store', 2: 'Installed by another program (preferences file)', 3: 'Installed by another program (registry)', 4: 'Loaded unpacked (developer mode)', 5: 'Built into the browser', 6: 'Installed by another program (download)', 7: 'Installed by policy', 8: 'Loaded from the command line', 9: 'Installed by policy', 10: 'Built into the browser' };
const BROAD = /^(<all_urls>|\*:\/\/\*\/\*|https?:\/\/\*\/\*|\*:\/\/\*\/|https?:\/\/\*\/)$/;
const SENSITIVE = ['webRequest', 'webRequestBlocking', 'declarativeNetRequestWithHostAccess', 'debugger', 'nativeMessaging', 'proxy', 'cookies', 'history', 'clipboardRead', 'management', 'desktopCapture', 'tabCapture', 'privacy', 'downloads', 'scripting', 'webNavigation'];
const SPY = /keylog|spy|stealer|grabber|inject|hijack|monitor ?(all|keys)/i;

const readJson = (p) => { try { return JSON.parse(fs.readFileSync(p, 'utf8').replace(/^﻿/, '')); } catch { return null; } };
const dirs = (p) => { try { return fs.readdirSync(p, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name); } catch { return []; } };

function msg(name, dir, manifest) {
  if (!name || !/^__MSG_.+__$/.test(name)) return name;
  const key = name.slice(6, -2);
  for (const loc of [manifest.default_locale, 'en', 'en_US'].filter(Boolean)) {
    const m = readJson(path.join(dir, '_locales', loc, 'messages.json'));
    if (m) { const k = Object.keys(m).find((x) => x.toLowerCase() === key.toLowerCase()); if (k && m[k].message) return m[k].message; }
  }
  return name;
}

function judge(e) {
  const broad = e.hosts.some((h) => BROAD.test(h));
  const sens = e.perms.filter((p) => SENSITIVE.includes(p));
  e.broad = broad;
  e.sensitive = sens;
  let sev = null; let why = '';
  if (SPY.test(e.name + ' ' + (e.desc || ''))) { sev = 'high'; why = 'Its name or description matches spyware wording.'; }
  else if (e.unpacked) { sev = broad ? 'high' : 'medium'; why = `Loaded unpacked in developer mode, so it skipped store review${broad ? ' and it can read and change every website you visit' : ''}. Remove it unless you are developing it yourself.`; }
  else if (e.sideloaded) { sev = broad || sens.length ? 'high' : 'medium'; why = `Installed by another program instead of from the official store${broad ? ', and it can read and change every website you visit' : ''}. Adware and spyware arrive this way.`; }
  else if (e.unsigned) { sev = 'medium'; why = 'This Firefox add-on is not signed by Mozilla, so it never went through review.'; }
  else if (e.foreign) { sev = 'medium'; why = 'Firefox reports this add-on was installed by another program, not by you from the add-ons site.'; }
  if (sev && e.enabled === false) { sev = sev === 'high' ? 'medium' : 'low'; why += ' It is currently switched off.'; }
  e.sev = sev; e.why = why;
  return e;
}

function scanChromium() {
  const out = [];
  for (const [browser, root, single] of CHROMIUM) {
    if (!fs.existsSync(root)) continue;
    const profiles = single ? [''] : dirs(root).filter((d) => d === 'Default' || /^Profile \d+$/.test(d));
    for (const prof of profiles) {
      const pdir = path.join(root, prof);
      const settings = Object.assign({}, (readJson(path.join(pdir, 'Preferences')) || {}).extensions?.settings || {}, (readJson(path.join(pdir, 'Secure Preferences')) || {}).extensions?.settings || {});
      const profName = (readJson(path.join(pdir, 'Preferences')) || {}).profile?.name || prof || 'Default';
      for (const [id, s] of Object.entries(settings)) {
        if (!s || s.location === 5 || s.location === 10) continue;
        let dir = s.path || '';
        if (dir && !path.isAbsolute(dir)) dir = path.join(pdir, 'Extensions', dir);
        if (!dir) { const vs = dirs(path.join(pdir, 'Extensions', id)).sort(); if (vs.length) dir = path.join(pdir, 'Extensions', id, vs[vs.length - 1]); }
        const man = s.manifest || readJson(path.join(dir, 'manifest.json'));
        if (!man) continue;
        if (man.theme && !man.permissions && !man.content_scripts) continue;
        const perms = (man.permissions || []).filter((p) => typeof p === 'string' && !p.includes('://') && p !== '<all_urls>');
        const hosts = [...(man.host_permissions || []), ...(man.permissions || []).filter((p) => typeof p === 'string' && (p.includes('://') || p === '<all_urls>')), ...(man.content_scripts || []).flatMap((c) => c.matches || [])];
        const enabled = s.state === undefined ? !(s.disable_reasons && (Array.isArray(s.disable_reasons) ? s.disable_reasons.length : s.disable_reasons)) : s.state === 1;
        out.push(judge({
          browser, profile: profName, id, name: msg(man.name, dir, man) || id, desc: msg(man.description, dir, man) || '', version: man.version || '',
          enabled, source: LOC[s.location] || `Location ${s.location}`, fromStore: !!s.from_webstore, unpacked: s.location === 4 || s.location === 8,
          sideloaded: [2, 3, 6].includes(s.location) && !s.from_webstore, policy: [7, 9].includes(s.location),
          installed: s.install_time ? new Date(Number(BigInt(s.install_time) / 1000n - 11644473600000n)).toISOString().slice(0, 10) : '',
          perms, hosts: [...new Set(hosts)], dir, mv: man.manifest_version,
        }));
      }
    }
  }
  return out;
}

function scanFirefox() {
  const out = [];
  const root = MAC ? path.join(AS, 'Firefox', 'Profiles') : path.join(R, 'Mozilla', 'Firefox', 'Profiles');
  for (const prof of dirs(root)) {
    const j = readJson(path.join(root, prof, 'extensions.json'));
    for (const a of (j && j.addons) || []) {
      if (a.type !== 'extension' || /^app-(builtin|system)/.test(a.location || '') || a.isSystem || a.isBuiltin) continue;
      const up = a.userPermissions || {};
      out.push(judge({
        browser: 'Firefox', profile: prof.replace(/^[^.]+\./, ''), id: a.id, name: (a.defaultLocale && a.defaultLocale.name) || a.id, desc: (a.defaultLocale && a.defaultLocale.description) || '',
        version: a.version || '', enabled: !!a.active, source: a.foreignInstall ? 'Installed by another program' : 'Firefox Add-ons / manual', fromStore: !a.foreignInstall,
        unpacked: a.location === 'app-temporary', sideloaded: false, unsigned: typeof a.signedState === 'number' && a.signedState <= 0, foreign: !!a.foreignInstall, policy: false,
        installed: a.installDate ? new Date(a.installDate).toISOString().slice(0, 10) : '', perms: up.permissions || [], hosts: up.origins || [], dir: a.path || path.join(root, prof, 'extensions'),
      }));
    }
  }
  return out;
}

function scanExtensions() {
  let list = [];
  try { list = list.concat(scanChromium()); } catch (e) { /* unreadable profile */ }
  try { list = list.concat(scanFirefox()); } catch (e) { /* none */ }
  return list.sort((a, b) => (a.sev ? 0 : 1) - (b.sev ? 0 : 1) || a.browser.localeCompare(b.browser) || a.name.localeCompare(b.name));
}
module.exports = { scanExtensions };
