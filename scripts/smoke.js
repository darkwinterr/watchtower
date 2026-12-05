// Runs a quick scan with the real engine and checks the result has the right shape.
// Used by CI on Windows and macOS; safe to run locally (it only reads).
const path = require('path');
const os = require('os');
// Keep smoke-test results out of the real data folder.
process.env.WT_DATA = process.env.WT_DATA || path.join(os.tmpdir(), 'watchtower-smoke');
const engine = require(path.join(__dirname, '..', 'app', 'engine', 'engine.js'));

const fail = (m) => { console.error('SMOKE FAIL: ' + m); process.exit(1); };
const timer = setTimeout(() => fail('scan took longer than 12 minutes'), 12 * 60 * 1000);

(async () => {
  const t0 = Date.now(); let last = -1;
  const r = await engine.scan({ deep: false }, (p) => { if (p && p.pct !== last && p.pct % 10 === 0) { last = p.pct; console.log(`${String(p.pct).padStart(3)}%  ${p.msg || ''}`); } });
  clearTimeout(timer);
  if (!r || typeof r !== 'object') fail('no result');
  if (r.ok === false) fail(r.msg || 'scan returned ok:false');
  for (const k of ['findings', 'processes', 'autoruns', 'network', 'installed', 'protection']) if (!Array.isArray(r[k])) fail(`"${k}" is not a list`);
  if (typeof r.score !== 'number' || typeof r.speedScore !== 'number') fail('scores missing');
  if (!r.processes.length) fail('no processes found');
  console.log(`platform ${process.platform} · ${r.processes.length} processes · ${r.autoruns.length} startup items · ${r.findings.length} findings · security ${r.score} · speed ${r.speedScore} · ${Math.round((Date.now() - t0) / 1000)}s`);
  if (engine.stopPerf) try { engine.stopPerf(); } catch { /* not started */ }
  process.exit(0);
})().catch((e) => fail(e.stack || e.message));
