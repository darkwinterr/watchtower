// End-to-end test of the ad blocker on a real machine (CI runners have admin rights; on macOS set WT_SUDO=1).
// Turns it on, checks blocking through the normal system resolver, checks the allow list, turns it off and
// checks the original DNS settings came back. Changes this computer's DNS while it runs: don't run it on your own PC.
const path = require('path');
const os = require('os');
const dns = require('dns').promises;
const { execFileSync } = require('child_process');
process.env.WT_DATA = process.env.WT_DATA || path.join(os.tmpdir(), 'watchtower-adblock-e2e');
const sys = require('../app/adblock/system');

const MAC = process.platform === 'darwin';
const ROOT = path.join(__dirname, '..');
// WT_E2E_APP: test a built app instead (Watchtower.exe, or Watchtower.app on macOS).
const APP = process.env.WT_E2E_APP && path.resolve(process.env.WT_E2E_APP);
const exe = APP ? (MAC ? path.join(APP, 'Contents/MacOS/Watchtower') : APP) : MAC ? path.join(ROOT, 'node_modules/electron/dist/Electron.app/Contents/MacOS/Electron') : path.join(ROOT, 'node_modules', 'electron', 'dist', 'electron.exe');
const script = APP ? (MAC ? path.join(APP, 'Contents/Resources/app/adblock/dnsd.js') : path.join(path.dirname(APP), 'resources', 'app', 'adblock', 'dnsd.js')) : path.join(ROOT, 'app', 'adblock', 'dnsd.js');
console.log('testing', exe);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = 0;
const check = (ok, what) => { console.log(`${ok ? 'PASS' : 'FAIL'}  ${what}`); if (!ok) failed++; };
const flush = () => { try { if (MAC) execFileSync('/usr/bin/sudo', ['-n', '/bin/sh', '-c', '/usr/bin/dscacheutil -flushcache; /usr/bin/killall -HUP mDNSResponder']); else execFileSync('powershell', ['-NoProfile', '-Command', 'Clear-DnsClientCache']); } catch { /* best effort */ } };
const systemDns = () => { try { return MAC ? execFileSync('/usr/sbin/scutil', ['--dns']).toString().match(/nameserver\[0\] : \S+/g).slice(0, 3).join(' ') : execFileSync('powershell', ['-NoProfile', '-Command', "(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object ServerAddresses | ForEach-Object { $_.InterfaceAlias + '=' + ($_.ServerAddresses -join ',') }) -join '; '"]).toString().trim(); } catch (e) { return e.message; } };
async function resolves(name, want, tries = 15) {
  let last = '';
  for (let i = 0; i < tries; i++) {
    flush();
    try { const r = await dns.lookup(name, { family: 4 }); last = r.address; if (want(r.address)) return last; } catch (e) { last = e.code; }
    await sleep(1000);
  }
  return 'FAILED (' + last + ')';
}

(async () => {
  console.log('DNS before:', systemDns());
  const on = await sys.enable({ exe, script });
  check(on.ok, 'turn on: ' + on.msg);
  console.log('DNS while on:', systemDns());
  await sleep(1500); const st = await sys.status();
  check(st.alive && st.answering, `service alive (${st.service && st.service.domains} domains blocked)`);
  // Blocked = 0.0.0.0, or "not found" (Windows hides 0.0.0.0 answers from programs).
  const isBlocked = (a) => a === '0.0.0.0' || /ENOTFOUND|ENOENT|ENODATA/.test(a);
  const ad = await resolves('googleads.g.doubleclick.net', (a) => a === '0.0.0.0', 4);
  check(isBlocked(ad.replace(/^FAILED \((.*)\)$/, '$1')), `ad server blocked through the system resolver -> ${ad}`);
  const ok = await resolves('example.com', (a) => a !== '0.0.0.0');
  check(!/FAILED/.test(ok) && ok !== '0.0.0.0', `normal site resolves -> ${ok}`);

  sys.setConfig({ allow: ['googleads.g.doubleclick.net'] }); await sleep(3500);
  const allowed = await resolves('googleads.g.doubleclick.net', (a) => a !== '0.0.0.0');
  check(!/FAILED/.test(allowed) && allowed !== '0.0.0.0', `allow list lets it through -> ${allowed}`);
  sys.setConfig({ allow: [] });

  const s = sys.stats(); console.log('stats:', s && `${s.blocked} blocked of ${s.total}`);
  const off = await sys.disable();
  check(off.ok, 'turn off: ' + off.msg);
  const after = systemDns(); console.log('DNS after:', after);
  check(!/127\.0\.0\.1|::1/.test(after), 'original DNS settings are back');
  const back = await resolves('example.com', (a) => a !== '0.0.0.0');
  check(!/FAILED/.test(back), `internet still works after turning off -> ${back}`);
  console.log(failed ? `${failed} check(s) failed` : 'all ad blocker checks passed');
  process.exit(failed ? 1 : 0);
})().catch(async (e) => { console.error(e); await sys.disable().catch(() => {}); process.exit(1); });
