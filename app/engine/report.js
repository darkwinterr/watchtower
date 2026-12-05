'use strict';
// A shareable scan report with personal details removed: user and computer names, account names,
// home-folder paths and IP addresses. Running apps and network connections are left out entirely.
const os = require('os');

const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function redactor(res) {
  const names = new Set();
  const add = (n) => { n = String(n || '').split(/[\\/]/).pop().trim(); if (n.length >= 2 && !/^(administrator|admin|root|guest|system|default|public|wdagutilityaccount|defaultaccount)$/i.test(n)) names.add(n); };
  try { add(os.userInfo().username); } catch { /* no user */ }
  add(res.host && res.host.user);
  for (const u of res.users || []) add(typeof u === 'string' ? u : u.name);
  for (const a of res.admins || []) add(typeof a === 'string' ? a : a.name);
  const hosts = [os.hostname(), res.host && res.host.name].filter(Boolean).map((h) => h.replace(/\.local$/, ''));
  const rules = [];
  for (const h of new Set(hosts)) rules.push([new RegExp(reEsc(h), 'gi'), 'MY-COMPUTER']);
  // home folders first, so "C:\Users\Name\..." becomes "C:\Users\<you>\..."
  rules.push([/([a-z]:\\users\\|\/users\/|\/home\/)([^\\/]+)/gi, (m, p) => `${p}<you>`]);
  for (const n of [...names].sort((a, b) => b.length - a.length)) rules.push([new RegExp(`\\b${reEsc(n)}\\b`, 'gi'), '<you>']);
  rules.push([/\b\d{1,3}(\.\d{1,3}){3}\b/g, '<ip>']);
  rules.push([/\b([0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b/gi, '<ip>']);
  rules.push([/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi, '<email>']);
  return (s) => { let t = String(s ?? ''); for (const [re, to] of rules) t = t.replace(re, to); return t; };
}

function build(res, info = {}) {
  const R = redactor(res);
  const SEV = { threat: 'Threat', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
  const COL = { threat: '#ff4d6d', high: '#ff6b6b', medium: '#ffbe55', low: '#8fb8ff', info: '#a9b3bf', ok: '#5fe0a6', warn: '#ffbe55', bad: '#ff6b6b' };
  const F = (res.findings || []).filter((f) => !f.trusted);
  const when = res.meta && res.meta.time ? new Date(res.meta.time).toLocaleString() : '';
  const loc = (l) => (!l ? '' : l.type === 'registry' ? `${l.key}${l.value ? ' › ' + l.value : ''}` : `${l.path || ''}${l.value ? ' › ' + l.value : ''}`);
  const sys = (res.perf && res.perf.system) || {};
  const finding = (f) => `<div class="f"><div class="h"><span class="d" style="background:${COL[f.sev]}"></span><b>${esc(R(f.title))}</b><span class="t">${SEV[f.sev] || f.sev}</span></div>
    <p>${esc(R(f.summary || ''))}</p>${(f.reasons || []).length ? `<ul>${f.reasons.map((r) => `<li>${esc(R(r))}</li>`).join('')}</ul>` : ''}
    ${f.location && loc(f.location) ? `<div class="w">${esc(R(loc(f.location)))}</div>` : ''}${(f.evidence || []).map(([k, v]) => `<div class="w">${esc(k)}: ${esc(R(v))}</div>`).join('')}</div>`;
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Watchtower report</title>
<style>body{margin:0;background:#0b0e14;color:#eef2f7;font:15px/1.55 -apple-system,"Segoe UI",system-ui,sans-serif}main{max-width:860px;margin:0 auto;padding:36px 22px 60px}
h1{font-size:28px;margin:0 0 4px;letter-spacing:-.5px}h2{font-size:13px;letter-spacing:.8px;text-transform:uppercase;color:#aab4c2;margin:34px 0 10px}.sub{color:#9aa5b4;margin:0}
.card{background:#141923;border:1px solid #232b38;border-radius:14px;padding:16px 18px;margin-bottom:10px}.row{display:flex;gap:12px;flex-wrap:wrap}.kpi{flex:1;min-width:150px}.kpi b{font-size:30px;display:block}
.f{background:#141923;border:1px solid #232b38;border-radius:12px;padding:12px 16px;margin-bottom:8px}.h{display:flex;align-items:center;gap:10px}.d{width:9px;height:9px;border-radius:50%;flex:none}
.t{margin-left:auto;font-size:12px;color:#9aa5b4}.f p{margin:4px 0;color:#c6cfdb}.f ul{margin:4px 0 4px 18px;padding:0;color:#aab4c2;font-size:14px}.w{font:12px ui-monospace,Consolas,monospace;color:#8a95a5;word-break:break-all;margin-top:4px}
.c{display:flex;gap:10px;align-items:baseline;padding:6px 0;border-top:1px solid #232b38}.c:first-child{border:0}.note{color:#8a95a5;font-size:13px;margin-top:30px}</style></head><body><main>
<h1>Watchtower scan report</h1><p class="sub">${esc(when)} · ${esc(R(sys.osName || (res.host && res.host.os) || ''))} · Watchtower ${esc(info.version || '')}</p>
<h2>Summary</h2><div class="row"><div class="card kpi">Security<b>${res.score}</b></div><div class="card kpi">Speed<b>${res.speedScore}</b></div><div class="card kpi">Findings<b>${F.length}</b></div></div>
${res.watch ? `<h2>Signs of spying</h2><div class="card">${res.watch.checks.map((c) => `<div class="c"><span class="d" style="background:${COL[c.level]};width:9px;height:9px;border-radius:50%;flex:none;display:inline-block"></span><div><b>${esc(c.name)}</b><br><span style="color:#aab4c2">${esc(R(c.detail))}</span></div></div>`).join('')}</div>` : ''}
<h2>Protection</h2><div class="card">${(res.protection || []).map((p) => `<div class="c"><span class="d" style="background:${p.ok ? COL.ok : COL.high};width:9px;height:9px;border-radius:50%;flex:none;display:inline-block"></span><span>${esc(p.name)}</span><span style="margin-left:auto;color:#9aa5b4">${esc(R(p.detail))}</span></div>`).join('')}</div>
<h2>Findings</h2>${F.length ? F.map(finding).join('') : '<div class="card">Nothing found.</div>'}
${(res.changes || []).length ? `<h2>Changed since the previous scan</h2><div class="card">${res.changes.slice(0, 60).map((c) => `<div class="c"><b>${c.type === 'added' ? '+' : c.type === 'removed' ? '−' : '~'}</b><span>${esc(c.area)}: ${esc(R(c.name))}</span></div>`).join('')}</div>` : ''}
<p class="note">Made with Watchtower (github.com/darkwinterr/watchtower). Names, computer names, home-folder paths, emails and IP addresses were replaced with &lt;you&gt;, MY-COMPUTER, &lt;email&gt; and &lt;ip&gt;. Running apps and network connections are not included. Check it before you share it.</p>
</main></body></html>`;
}

module.exports = { build, redactor };
