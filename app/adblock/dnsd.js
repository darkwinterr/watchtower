'use strict';
// Watchtower ad blocker: a small DNS server on 127.0.0.1 / ::1 port 53.
// Blocked names get 0.0.0.0 / ::, everything else goes to an encrypted (DNS-over-HTTPS) resolver.
// Runs as plain Node (Watchtower.exe with ELECTRON_RUN_AS_NODE=1), started by Task Scheduler (Windows, as SYSTEM)
// or launchd (macOS, as root). It is controlled only through files in <data>/adblock:
//   config.json (written by the app)  ->  status.json, stats.json, log.json (written here)
const dgram = require('dgram');
const net = require('net');
const https = require('https');
const http2 = require('http2');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { listsFor, CATEGORIES, UPSTREAMS, NEVER_BLOCK, CANARY, DEFAULT_CONFIG } = require('./lists');

const MAC = process.platform === 'darwin';
const DATA = process.env.WT_DATA ? path.resolve(process.env.WT_DATA) : MAC ? path.join(os.homedir(), 'Library', 'Application Support', 'Watchtower', 'Data') : path.join(process.env.ProgramData || 'C:\\ProgramData', 'Watchtower');
const AD = path.join(DATA, 'adblock');
const LISTS = path.join(AD, 'lists');
const F = { config: path.join(AD, 'config.json'), status: path.join(AD, 'status.json'), stats: path.join(AD, 'stats.json'), log: path.join(AD, 'log.json'), backup: path.join(AD, 'dns-backup.json') };
const PORT = +process.env.WT_DNS_PORT || 53;
const LIST_MAX_AGE = 24 * 3600e3;

fs.mkdirSync(LISTS, { recursive: true });
const readJson = (f, d) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return d; } };
const writeJson = (f, v) => { try { fs.writeFileSync(f + '.tmp', JSON.stringify(v)); fs.renameSync(f + '.tmp', f); } catch { /* disk busy; next time */ } };
let lastError = '';
const note = (m) => { lastError = `${new Date().toISOString()} ${m}`; };

// ------------------------------------------------------------------------------------------------ config + lists
let cfg = { ...DEFAULT_CONFIG };
let blocked = new Map();            // domain -> category id
let listInfo = {};                  // category -> { count, updated }
let allow = new Set(); let deny = new Set();
const never = new Set(NEVER_BLOCK); const canary = new Set(CANARY);

function loadConfig() {
  const c = readJson(F.config, {});
  cfg = { ...DEFAULT_CONFIG, ...c, categories: { ...DEFAULT_CONFIG.categories, ...(c.categories || {}) } };
  allow = new Set((cfg.allow || []).map(clean).filter(Boolean)); deny = new Set((cfg.block || []).map(clean).filter(Boolean));
}
const clean = (d) => String(d || '').trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
// A name matches a set if it, or any parent domain, is in it: ads.example.com matches example.com.
function match(set, name) {
  let n = name;
  for (;;) { if (set.has(n)) return n; const i = n.indexOf('.'); if (i < 0) return null; n = n.slice(i + 1); }
}
function matchMap(map, name) {
  let n = name;
  for (;;) { const v = map.get(n); if (v) return v; const i = n.indexOf('.'); if (i < 0) return null; n = n.slice(i + 1); }
}

// Cached under the list's own file name, so switching lists never reuses the wrong file.
const listFile = (c, url) => path.join(LISTS, `${c.id}-${path.basename(new URL(url).pathname)}`);
async function refreshLists(force) {
  for (const c of CATEGORIES) {
    if (!cfg.categories[c.id]) continue;
    const urls = listsFor(c, cfg);
    for (let i = 0; i < urls.length; i++) {
      const f = listFile(c, urls[i]);
      let age = Infinity; try { age = Date.now() - fs.statSync(f).mtimeMs; } catch { /* missing */ }
      if (!force && age < LIST_MAX_AGE) continue;
      try {
        const text = await fetchText(urls[i]);
        const n = text.split('\n').filter((l) => l && l[0] !== '#').length;
        if (n < 20) throw new Error('list looks empty');
        fs.writeFileSync(f + '.tmp', text); fs.renameSync(f + '.tmp', f);
      } catch (e) { note(`Could not update ${c.name}: ${e.message}`); }
    }
  }
  buildIndex();
}
function buildIndex() {
  setTimeout(flush, 0);
  const m = new Map(); const info = {};
  for (const c of CATEGORIES) {
    if (!cfg.categories[c.id]) continue;
    let count = 0; let updated = 0;
    for (const url of listsFor(c, cfg)) {
      const f = listFile(c, url);
      let text = ''; try { text = fs.readFileSync(f, 'utf8'); updated = Math.max(updated, fs.statSync(f).mtimeMs); } catch { continue; }
      for (let line of text.split('\n')) {
        line = line.trim().toLowerCase(); if (!line || line[0] === '#') continue;
        if (!m.has(line)) { m.set(line, c.id); count++; }
      }
    }
    info[c.id] = { count, updated };
  }
  blocked = m; listInfo = info; cache.clear();
}

// ------------------------------------------------------------------------------------------------ DNS wire format
function parseQuery(buf) {
  if (buf.length < 17) return null;
  const qd = buf.readUInt16BE(4); if (qd !== 1) return null;
  let o = 12; const labels = [];
  while (o < buf.length) {
    const len = buf[o]; if (len === 0) { o++; break; }
    if (len > 63 || o + 1 + len > buf.length) return null;
    labels.push(buf.toString('latin1', o + 1, o + 1 + len)); o += 1 + len;
  }
  if (o + 4 > buf.length) return null;
  return { id: buf.readUInt16BE(0), name: labels.join('.').toLowerCase(), type: buf.readUInt16BE(o), qEnd: o + 4, ar: buf.readUInt16BE(10) };
}
// Header + the original question, with answer count and response code set.
function reply(q, buf, rcode, answers = 0) {
  const out = Buffer.alloc(q.qEnd); buf.copy(out, 0, 0, q.qEnd);
  out[2] = 0x80 | (buf[2] & 0x79);        // QR=1, keep opcode and RD
  out[3] = 0x80 | (rcode & 0x0f);          // RA=1
  out.writeUInt16BE(1, 4); out.writeUInt16BE(answers, 6); out.writeUInt16BE(0, 8); out.writeUInt16BE(0, 10);
  return out;
}
function blockedReply(q, buf) {
  if (q.type !== 1 && q.type !== 28) return reply(q, buf, 0, 0);       // other types: "no data"
  const head = reply(q, buf, 0, 1);
  const ip = q.type === 1 ? Buffer.alloc(4) : Buffer.alloc(16);         // 0.0.0.0 or ::
  const rr = Buffer.alloc(12); rr.writeUInt16BE(0xc00c, 0); rr.writeUInt16BE(q.type, 2); rr.writeUInt16BE(1, 4);
  rr.writeUInt32BE(10, 6);                 // short TTL, so "Allow" works within seconds
  rr.writeUInt16BE(ip.length, 10);
  return Buffer.concat([head, rr, ip]);
}
function minTtl(buf) {
  try {
    const q = parseQuery(buf); if (!q) return 60;
    const an = buf.readUInt16BE(6); let o = q.qEnd; let ttl = 3600;
    if ((buf[3] & 0x0f) !== 0 || !an) return 30;
    for (let i = 0; i < an; i++) {
      while (o < buf.length) { const l = buf[o]; if (l === 0) { o++; break; } if ((l & 0xc0) === 0xc0) { o += 2; break; } o += 1 + l; }
      ttl = Math.min(ttl, buf.readUInt32BE(o + 4)); o += 10 + buf.readUInt16BE(o + 8);
    }
    return Math.max(10, Math.min(ttl, 3600));
  } catch { return 60; }
}

// ------------------------------------------------------------------------------------------------ upstream
const upstream = () => UPSTREAMS.find((u) => u.id === cfg.upstream) || UPSTREAMS[0];
// DoH goes to the provider's fixed IP (with its name for TLS), so it never needs DNS itself.
// HTTP/2: Quad9 answers HTTP/1.1 DNS requests with "505 HTTP Version Not Supported", so every
// lookup used to fall through to slow plain-DNS fallbacks. One shared connection per server.
const sessions = new Map();
function h2session(host, ip) {
  const key = host + '@' + ip; const old = sessions.get(key);
  if (old && !old.closed && !old.destroyed) return old;
  const s = http2.connect(`https://${ip}`, { servername: host });
  const forget = () => { if (sessions.get(key) === s) sessions.delete(key); };
  s.on('error', forget); s.on('close', forget); s.on('goaway', forget);
  s.setTimeout(120000, () => s.close());   // drop idle connections
  sessions.set(key, s); return s;
}
// A connection that stopped answering (Wi-Fi changed, the server dropped it) gets no new lookups, but the ones
// already on it may still finish: close it gently instead of destroying it, which used to cancel every lookup in flight.
function retire(host, ip, s) {
  const key = host + '@' + ip; if (sessions.get(key) === s) sessions.delete(key);
  try { s.close(); } catch { /* gone */ }
  setTimeout(() => { try { s.destroy(); } catch { /* gone */ } }, 5000).unref();
}
function doh(buf, u = upstream(), ip = u.ip[0]) {
  const url = new URL(u.url);
  return new Promise((resolve, reject) => {
    let s; try { s = h2session(url.hostname, ip); } catch (e) { reject(e); return; }
    let req; try { req = s.request({ ':method': 'POST', ':path': url.pathname, ':authority': url.hostname, 'content-type': 'application/dns-message', accept: 'application/dns-message', 'content-length': buf.length }); } catch (e) { retire(url.hostname, ip, s); reject(e); return; }
    let status = 0; const parts = [];
    const t = setTimeout(() => { try { req.close(http2.constants.NGHTTP2_CANCEL); } catch { /* closed */ } retire(url.hostname, ip, s); reject(new Error('DoH timeout')); }, 2500);
    req.on('response', (h) => { status = h[':status']; });
    req.on('data', (d) => parts.push(d));
    req.on('end', () => { clearTimeout(t); if (status === 200) resolve(Buffer.concat(parts)); else reject(new Error('DoH ' + status)); });
    req.on('error', (e) => { clearTimeout(t); reject(e); });
    req.end(buf);
  });
}
function udp(buf, server, timeout = 1500) {
  return new Promise((resolve, reject) => {
    const s = dgram.createSocket(net.isIPv6(server) ? 'udp6' : 'udp4');
    const t = setTimeout(() => { s.close(); reject(new Error('UDP timeout')); }, timeout);
    s.on('message', (m) => { clearTimeout(t); s.close(); resolve(m); });
    s.on('error', (e) => { clearTimeout(t); try { s.close(); } catch { /* closed */ } reject(e); });
    s.send(buf, 53, server);
  });
}
// The DNS servers this computer used before the blocker (router, work network): for local names and as a fallback.
// fec0:: are old "site-local" IPv6 placeholders Windows lists when there is no real IPv6 DNS: they never answer.
const original = () => ((readJson(F.backup, {}).servers) || []).filter((s) => !/^(127\.|::1$|0\.|fec0:)/i.test(s));
// Ask several plain DNS servers at once and take the first answer, instead of waiting for each to time out.
function udpAny(buf, servers) {
  if (!servers.length) return Promise.reject(new Error('no servers'));
  return Promise.any(servers.map((s) => udp(buf, s)));
}
let dohDownUntil = 0;   // encrypted DNS failed recently: skip straight to plain DNS for a minute
const LOCAL = /(^[^.]+$)|\.(local|lan|home|internal|localdomain|corp|home\.arpa)$|^(10|127|192\.168|172\.(1[6-9]|2\d|3[01]))\.|\.(10|127)\.in-addr\.arpa$|\.168\.192\.in-addr\.arpa$|\.(1[6-9]|2\d|3[01])\.172\.in-addr\.arpa$|\.ip6\.arpa$/;
// Queries without EDNS would get answers cut to 512 bytes, even over DoH; add an OPT record asking for 4096.
function withEdns(buf) {
  if (buf.readUInt16BE(10) !== 0) return buf;
  const opt = Buffer.from([0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
  const out = Buffer.concat([buf, opt]); out.writeUInt16BE(1, 10); return out;
}
async function forward(buf, name) {
  buf = withEdns(buf);
  if (LOCAL.test(name)) {
    try { return await udpAny(buf, original()); } catch { /* fall through */ }
  }
  const u = upstream();
  // Encrypted DNS first. If it is slow, don't wait for it to fail: every 700 ms another way starts (the second
  // server, then plain DNS through the router), and the first answer wins. Pages used to wait up to 5 seconds here.
  const tries = []; let dohFails = 0;
  if (Date.now() > dohDownUntil) {
    for (const ip of u.ip) tries.push(() => doh(buf, u, ip).catch((e) => {
      note(`Encrypted DNS (${u.name} ${ip}): ${e.message}`);
      if (++dohFails === u.ip.length) dohDownUntil = Date.now() + 60e3;   // blocked on this network (hotel Wi-Fi): plain DNS for a minute
      throw e;
    }));
  }
  tries.push(() => udpAny(buf, [...original(), ...u.ip]));
  try { return await staged(tries, 700); } catch { throw new Error('no resolver answered'); }
}
// Starts fns one after another, the next one after gap ms or as soon as the previous one fails; first success wins.
function staged(fns, gap) {
  return new Promise((resolve, reject) => {
    let next = 0; let failed = 0; let done = false; let timer = null;
    const start = () => {
      clearTimeout(timer); if (done || next >= fns.length) return;
      fns[next++]().then((v) => { if (!done) { done = true; clearTimeout(timer); resolve(v); } },
        (e) => { if (done) return; if (++failed === fns.length) { done = true; reject(e); } else if (failed === next) start(); });
      timer = setTimeout(start, gap);
    };
    start();
  });
}
// For our own list downloads: resolve through the upstream directly (the system resolver may be us).
async function lookup(host, opts, cb) {
  try {
    const qb = Buffer.alloc(12 + host.length + 6); qb.writeUInt16BE(Math.floor(Math.random() * 65535), 0); qb.writeUInt16BE(0x0100, 2); qb.writeUInt16BE(1, 4);
    let o = 12; for (const l of host.split('.')) { qb[o++] = l.length; qb.write(l, o, 'latin1'); o += l.length; } qb[o++] = 0; qb.writeUInt16BE(1, o); qb.writeUInt16BE(1, o + 2);
    const r = await forward(qb, host); const q = parseQuery(r); let p = q.qEnd; const an = r.readUInt16BE(6);
    for (let i = 0; i < an; i++) {
      while (p < r.length) { const l = r[p]; if (l === 0) { p++; break; } if ((l & 0xc0) === 0xc0) { p += 2; break; } p += 1 + l; }
      const type = r.readUInt16BE(p); const len = r.readUInt16BE(p + 8);
      if (type === 1 && len === 4) { const ip = [...r.subarray(p + 10, p + 14)].join('.'); return opts && opts.all ? cb(null, [{ address: ip, family: 4 }]) : cb(null, ip, 4); }
      p += 10 + len;
    }
    cb(new Error('no address for ' + host));
  } catch (e) { cb(e); }
}
function fetchText(url, hops = 0) {
  return new Promise((resolve, reject) => {
    https.get(url, { lookup, timeout: 60000, headers: { 'User-Agent': 'Watchtower-adblock' } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && hops < 4) { res.resume(); resolve(fetchText(new URL(res.headers.location, url).href, hops + 1)); return; }
      if (res.statusCode !== 200) { res.resume(); reject(new Error('HTTP ' + res.statusCode)); return; }
      const parts = []; res.on('data', (d) => parts.push(d)); res.on('end', () => resolve(Buffer.concat(parts).toString('utf8')));
    }).on('timeout', function onTimeout() { this.destroy(new Error('timeout')); }).on('error', reject);
  });
}

// ------------------------------------------------------------------------------------------------ stats
const saved = readJson(F.stats, {});
const stats = { total: saved.total || 0, blocked: saved.blocked || 0, byCat: saved.byCat || {}, top: saved.top || {}, hours: saved.hours || {}, since: saved.since || Date.now() };
let log = readJson(F.log, []); let dirty = false;
function maybeReset() {
  if (!(cfg.resetAt > stats.since)) return;
  Object.assign(stats, { total: 0, blocked: 0, byCat: {}, top: {}, hours: {}, since: Date.now() }); log = []; dirty = true;
}
function count(name, cat) {
  const h = Math.floor(Date.now() / 3600e3) * 3600e3; const b = stats.hours[h] || (stats.hours[h] = [0, 0]);
  stats.total++; b[0]++;
  if (cat) { stats.blocked++; b[1]++; stats.byCat[cat] = (stats.byCat[cat] || 0) + 1; stats.top[name] = (stats.top[name] || 0) + 1; }
  log.push([Date.now(), name, cat || '']); if (log.length > 400) log = log.slice(-300);
  dirty = true;
}
function flush() {
  const cut = Date.now() - 48 * 3600e3; for (const h of Object.keys(stats.hours)) if (+h < cut) delete stats.hours[h];
  const top = Object.entries(stats.top); if (top.length > 3000) stats.top = Object.fromEntries(top.sort((a, b) => b[1] - a[1]).slice(0, 2000));
  writeJson(F.stats, stats); if (dirty) { writeJson(F.log, log); dirty = false; }
  writeJson(F.status, { pid: process.pid, port: PORT, startedAt, beat: Date.now(), domains: blocked.size, lists: listInfo, error: lastError, version: 1 });
}

// ------------------------------------------------------------------------------------------------ server
const cache = new Map();
async function answer(buf) {
  const q = parseQuery(buf); if (!q) return null;
  const name = q.name.replace(/\.$/, '');
  if (canary.has(name)) { count(name, ''); return reply(q, buf, 3); }   // NXDOMAIN: "don't bypass the network's DNS"
  const active = cfg.enabled && !(cfg.pausedUntil > Date.now());
  if (active && !match(allow, name) && !never.has(name)) {
    const cat = match(deny, name) ? 'user' : matchMap(blocked, name);
    if (cat) { count(name, cat); return blockedReply(q, buf); }
  }
  count(name, '');
  const key = name + '|' + q.type; const hit = cache.get(key);
  if (hit && hit.exp > Date.now()) { const r = Buffer.from(hit.buf); r.writeUInt16BE(q.id, 0); return r; }
  let old = stale.get(key);
  if (old && Date.now() - old.at > 24 * 3600e3) { stale.delete(key); old = null; }
  const withId = (b) => { const r = Buffer.from(b); r.writeUInt16BE(q.id, 0); return r; };
  // The internet just dropped (Wi-Fi hiccup): answer from the last good reply straight away, and try to refresh it quietly.
  if (old && Date.now() < netDownUntil) { lookupFresh(buf, name, key).catch(() => {}); return withId(staleCopy(old)); }
  const fresh = lookupFresh(buf, name, key);
  try {
    // Don't make a site wait for a slow or dropped connection when there's a recent answer to give.
    const r = old ? await Promise.race([fresh, new Promise((res) => setTimeout(() => res(null), 1500))]) : await fresh;
    if (r) return withId(r);
    netDownUntil = Date.now() + 15e3; fresh.catch(() => {}); return withId(staleCopy(old));
  } catch (e) {
    if (old) return withId(staleCopy(old));
    note('Lookup failed: ' + e.message); return reply(q, buf, 2);   // SERVFAIL: nothing to fall back on
  }
}
// Last good answers, kept for a day so sites you've visited keep working through short internet drops.
// Separate from the cache above, which is emptied whenever settings change.
const stale = new Map(); let netDownUntil = 0;
const STALE_TTL = 30;   // seconds: reused answers are handed out briefly, so real ones replace them soon
async function lookupFresh(buf, name, key) {
  try {
    const r = await forward(buf, name);
    if (cache.size > 8000) cache.clear();
    cache.set(key, { buf: Buffer.from(r), exp: Date.now() + minTtl(r) * 1000 });
    if ((r[3] & 0x0f) === 0) {   // only successful answers are worth keeping
      if (stale.size > 5000) { const cut = Date.now() - 24 * 3600e3; for (const [k, v] of stale) if (v.at < cut || stale.size > 4000) stale.delete(k); }
      stale.set(key, { buf: Buffer.from(r), at: Date.now() });
    }
    netDownUntil = 0;
    return r;
  } catch (e) { netDownUntil = Date.now() + 15e3; throw e; }
}
// A copy of a kept answer with every TTL set short, so the computer asks again once the connection is back.
function staleCopy(entry) {
  const b = Buffer.from(entry.buf);
  try {
    const q = parseQuery(b); let o = q.qEnd;
    const n = b.readUInt16BE(6) + b.readUInt16BE(8) + b.readUInt16BE(10);
    for (let i = 0; i < n && o < b.length; i++) {
      while (o < b.length) { const l = b[o]; if (l === 0) { o++; break; } if ((l & 0xc0) === 0xc0) { o += 2; break; } o += 1 + l; }
      const type = b.readUInt16BE(o);
      if (type !== 41) b.writeUInt32BE(STALE_TTL, o + 4);   // 41 = EDNS options record: its "TTL" field means something else
      o += 10 + b.readUInt16BE(o + 8);
    }
  } catch { /* odd packet: hand it out as it is */ }
  return b;
}
function truncateForUdp(r, query) {
  if (r.length <= (query.readUInt16BE(10) ? 1232 : 512)) return r;
  const q = parseQuery(query); const t = reply(q, query, r[3] & 0x0f); t[2] |= 0x02; return t;   // TC: ask the client to retry over TCP
}

const startedAt = Date.now(); let bound = 0;
for (const [type, host] of [['udp4', '127.0.0.1'], ['udp6', '::1']]) {
  const s = dgram.createSocket({ type, reuseAddr: false });
  s.on('message', (m, rinfo) => { answer(m).then((r) => { if (r) s.send(truncateForUdp(r, m), rinfo.port, rinfo.address); }).catch(() => {}); });
  s.on('error', (e) => note(`${host} UDP: ${e.message}`));
  s.bind(PORT, host, () => { bound++; });
}
for (const host of ['127.0.0.1', '::1']) {
  const srv = net.createServer((sock) => {
    let acc = Buffer.alloc(0); sock.setTimeout(10000, () => sock.destroy());
    sock.on('data', async (d) => {
      acc = Buffer.concat([acc, d]);
      while (acc.length >= 2 && acc.length >= 2 + acc.readUInt16BE(0)) {
        const m = acc.subarray(2, 2 + acc.readUInt16BE(0)); acc = acc.subarray(2 + m.length);
        const r = await answer(Buffer.from(m)).catch(() => null);
        if (r) { const len = Buffer.alloc(2); len.writeUInt16BE(r.length); sock.write(Buffer.concat([len, r])); }
      }
    });
    sock.on('error', () => {});
  });
  srv.on('error', (e) => note(`${host} TCP: ${e.message}`));
  srv.listen(PORT, host);
}

// After a settings change, make the computer forget answers it cached from us (we run as SYSTEM / root, so we can).
function flushSystemCache() {
  const { execFile } = require('child_process');
  if (MAC) execFile('/bin/sh', ['-c', '/usr/bin/dscacheutil -flushcache; /usr/bin/killall -HUP mDNSResponder'], () => {});
  else execFile(path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'ipconfig.exe'), ['/flushdns'], { windowsHide: true }, () => {});
}

loadConfig(); maybeReset(); buildIndex(); flush();
fs.watchFile(F.config, { interval: 1500 }, () => {
  const sig = () => JSON.stringify([cfg.categories, cfg.level]); const before = sig(); loadConfig(); maybeReset();
  if (sig() !== before) refreshLists(false).then(flushSystemCache); else { cache.clear(); flushSystemCache(); }
});
refreshLists(false);
setInterval(() => refreshLists(false), 3 * 3600e3).unref();
setInterval(flush, 3000);
setTimeout(() => { if (!bound) { note(`Port ${PORT} is in use by another program.`); flush(); process.exit(3); } }, 4000);
process.on('uncaughtException', (e) => note('Error: ' + (e && e.message)));
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => { flush(); process.exit(0); });
