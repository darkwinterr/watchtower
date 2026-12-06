// Builds the Watchtower Ad Blocker browser extension.
//   node scripts/build-extension.js
// Downloads HaGeZi's lists, turns them into the browser's own blocking rules, and writes
//   dist/extension/chrome/   (Chrome, Edge, Brave, Opera, Vivaldi: load this folder unpacked)
//   dist/extension/firefox/
//   dist/Watchtower-AdBlocker-chrome.zip    (for the Chrome Web Store / Edge Add-ons)
//   dist/Watchtower-AdBlocker-firefox.zip   (for addons.mozilla.org)
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const ROOT = path.join(__dirname, '..');
const SRC = path.join(ROOT, 'extension');
const OUT = path.join(ROOT, 'dist', 'extension');
const H = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/';
const LISTS = { ads: H + 'pro-onlydomains.txt', popups: H + 'popupads-onlydomains.txt' };
const CHUNK = +process.env.WT_CHUNK || 1000;   // domains per rule: one rule can list many sites, which keeps the rule count tiny
const SUB = ['sub_frame', 'script', 'xmlhttprequest', 'image', 'media', 'font', 'object', 'ping', 'websocket', 'stylesheet', 'other'];

async function list(url) {
  const r = await fetch(url); if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return [...new Set((await r.text()).split(/\r?\n/).map((l) => l.trim().toLowerCase()).filter((l) => l && !l.startsWith('#') && /^[a-z0-9.-]+$/.test(l)))];
}
// A domain already covered by a parent in the same list needs no rule of its own.
function prune(domains) {
  const set = new Set(domains);
  return domains.filter((d) => { for (let i = d.indexOf('.'); i >= 0; i = d.indexOf('.', i + 1)) if (set.has(d.slice(i + 1))) return false; return true; }).sort();
}
function rules(domains, types, firstId) {
  const out = [];
  for (let i = 0; i < domains.length; i += CHUNK) out.push({ id: firstId + out.length, priority: 1, action: { type: 'block' }, condition: { requestDomains: domains.slice(i, i + CHUNK), resourceTypes: types } });
  return out;
}

// ---- a small zip writer (deflate), so the build needs nothing installed
const CRC = new Int32Array(256).map((_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c; });
const crc32 = (b) => { let c = -1; for (let i = 0; i < b.length; i++) c = CRC[(c ^ b[i]) & 0xff] ^ (c >>> 8); return (c ^ -1) >>> 0; };
function zip(dir, file) {
  const files = []; const walk = (d) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else files.push(p); } }; walk(dir);
  const parts = []; const central = []; let off = 0;
  for (const f of files.sort()) {
    const name = Buffer.from(path.relative(dir, f).split(path.sep).join('/')); const data = fs.readFileSync(f); const z = zlib.deflateRawSync(data, { level: 9 }); const crc = crc32(data);
    const h = Buffer.alloc(30); h.writeUInt32LE(0x04034b50, 0); h.writeUInt16LE(20, 4); h.writeUInt16LE(0x0800, 6); h.writeUInt16LE(8, 8); h.writeUInt32LE(0x00210000, 10);
    h.writeUInt32LE(crc, 14); h.writeUInt32LE(z.length, 18); h.writeUInt32LE(data.length, 22); h.writeUInt16LE(name.length, 26);
    const c = Buffer.alloc(46); c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 4); c.writeUInt16LE(20, 6); c.writeUInt16LE(0x0800, 8); c.writeUInt16LE(8, 10); c.writeUInt32LE(0x00210000, 12);
    c.writeUInt32LE(crc, 16); c.writeUInt32LE(z.length, 20); c.writeUInt32LE(data.length, 24); c.writeUInt16LE(name.length, 28); c.writeUInt32LE(off, 42);
    parts.push(h, name, z); central.push(c, name); off += 30 + name.length + z.length;
  }
  const cd = Buffer.concat(central); const end = Buffer.alloc(22); end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(files.length, 8); end.writeUInt16LE(files.length, 10); end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(off, 16);
  fs.writeFileSync(file, Buffer.concat([...parts, cd, end]));
}

(async () => {
  const [ads0, pop0] = await Promise.all([list(LISTS.ads), list(LISTS.popups)]);
  const popups = prune(pop0);
  const popSet = new Set(popups);
  const covered = (d) => { for (let x = d; x; ) { if (popSet.has(x)) return true; const i = x.indexOf('.'); if (i < 0) return false; x = x.slice(i + 1); } return false; };
  // Pop-up ad sites are blocked even as a whole page (that's what a pop-up tab is); other ad and tracker
  // domains only inside pages, so a link in an email or search result still opens.
  const ads = prune(ads0).filter((d) => !covered(d));
  const manifest = JSON.parse(fs.readFileSync(path.join(SRC, 'manifest.json'), 'utf8'));
  const notice = `Watchtower Ad Blocker ${manifest.version}\n\nThe blocking rules in rules/ are built from HaGeZi's DNS Blocklists (https://github.com/hagezi/dns-blocklists),\nused under the GNU General Public License v3.0 (https://www.gnu.org/licenses/gpl-3.0.html).\n  rules/ads.json     ${LISTS.ads}\n  rules/popups.json  ${LISTS.popups}\nBuilt ${new Date().toISOString().slice(0, 10)}.\n`;

  fs.rmSync(OUT, { recursive: true, force: true });
  for (const target of ['chrome', 'firefox']) {
    const dir = path.join(OUT, target);
    fs.mkdirSync(path.join(dir, 'rules'), { recursive: true });
    for (const e of fs.readdirSync(SRC, { withFileTypes: true })) {
      if (e.name === 'manifest.json') continue;
      fs.cpSync(path.join(SRC, e.name), path.join(dir, e.name), { recursive: true });
    }
    const m = JSON.parse(JSON.stringify(manifest));
    if (target === 'chrome') { delete m.browser_specific_settings; m.background = { service_worker: 'background.js' }; m.minimum_chrome_version = '121'; }
    else { m.background = { scripts: ['background.js'] }; }
    fs.writeFileSync(path.join(dir, 'manifest.json'), JSON.stringify(m, null, 2) + '\n');
    fs.writeFileSync(path.join(dir, 'rules', 'ads.json'), JSON.stringify(rules(ads, SUB, 1)));
    fs.writeFileSync(path.join(dir, 'rules', 'popups.json'), JSON.stringify(rules(popups, ['main_frame', ...SUB], 1)));
    fs.writeFileSync(path.join(dir, 'rules', 'popup-domains.json'), JSON.stringify(popups));
    fs.writeFileSync(path.join(dir, 'NOTICE.txt'), notice);
    zip(dir, path.join(ROOT, 'dist', `Watchtower-AdBlocker-${target}.zip`));
  }
  const mb = (f) => (fs.statSync(path.join(ROOT, 'dist', f)).size / 1048576).toFixed(1) + ' MB';
  console.log(`Watchtower Ad Blocker ${manifest.version}: ${ads.length} ad and tracker domains, ${popups.length} pop-up domains`);
  console.log(`dist/Watchtower-AdBlocker-chrome.zip ${mb('Watchtower-AdBlocker-chrome.zip')} · dist/Watchtower-AdBlocker-firefox.zip ${mb('Watchtower-AdBlocker-firefox.zip')}`);
})().catch((e) => { console.error(e); process.exit(1); });
