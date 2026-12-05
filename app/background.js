'use strict';
// Scheduled background scans and the "after restart" check, registered with the operating system:
// Windows Task Scheduler (runs elevated without a UAC prompt) or a macOS launch agent.
const { execFile } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const MAC = process.platform === 'darwin';
const SYS32 = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32');
const SCHTASKS = path.join(SYS32, 'schtasks.exe');
const run = (exe, args) => new Promise((resolve) => execFile(exe, args, { windowsHide: true, timeout: 20000 }, (e, out, err) => resolve({ ok: !e, out: String(out || ''), err: String(err || e?.message || '') })));

const TASK_SCAN = 'Watchtower\\Scheduled scan';
const TASK_TRIAL = 'Watchtower\\After restart check';
const LA = path.join(os.homedir(), 'Library', 'LaunchAgents');
const PL_SCAN = path.join(LA, 'com.darkwinterr.watchtower.scan.plist');
const PL_TRIAL = path.join(LA, 'com.darkwinterr.watchtower.after-restart.plist');
const uid = () => (typeof process.getuid === 'function' ? process.getuid() : 0);
const xml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

function plist(label, args, extra) {
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>${label}</string>
  <key>ProgramArguments</key><array>${args.map((a) => `<string>${xml(a)}</string>`).join('')}</array>
  ${extra}
</dict></plist>
`;
}
async function macLoad(file, body) {
  fs.mkdirSync(LA, { recursive: true });
  await run('/bin/launchctl', ['bootout', `gui/${uid()}`, file]);
  fs.writeFileSync(file, body);
  const r = await run('/bin/launchctl', ['bootstrap', `gui/${uid()}`, file]);
  return r.ok ? { ok: true } : { ok: false, msg: 'macOS refused the schedule: ' + r.err.trim() };
}
async function macUnload(file) { await run('/bin/launchctl', ['bootout', `gui/${uid()}`, file]); try { fs.unlinkSync(file); } catch { /* not there */ } return { ok: true }; }

// freq: 'off' | 'daily' | 'weekly'; time: 'HH:MM'
async function setSchedule(exe, freq, time) {
  const m = /^([01]\d|2[0-3]):([0-5]\d)$/.exec(time || '') || [null, '12', '00'];
  if (freq !== 'daily' && freq !== 'weekly') return MAC ? macUnload(PL_SCAN) : run(SCHTASKS, ['/Delete', '/TN', TASK_SCAN, '/F']).then(() => ({ ok: true }));
  if (MAC) {
    const cal = `<key>StartCalendarInterval</key><dict><key>Hour</key><integer>${+m[1]}</integer><key>Minute</key><integer>${+m[2]}</integer>${freq === 'weekly' ? '<key>Weekday</key><integer>1</integer>' : ''}</dict>`;
    return macLoad(PL_SCAN, plist('com.darkwinterr.watchtower.scan', [exe, '--background-scan'], cal));
  }
  const args = ['/Create', '/TN', TASK_SCAN, '/TR', `"${exe}" --background-scan`, '/SC', freq === 'weekly' ? 'WEEKLY' : 'DAILY', '/ST', `${m[1]}:${m[2]}`, '/RL', 'HIGHEST', '/F'];
  if (freq === 'weekly') args.push('/D', 'MON');
  const r = await run(SCHTASKS, args);
  return r.ok ? { ok: true } : { ok: false, msg: 'Task Scheduler refused the schedule: ' + (r.err || r.out).trim() };
}

// Runs Watchtower once at the next sign-in, so it can ask whether things still work after a test restart.
async function setAfterRestart(exe, on) {
  if (MAC) return on ? macLoad(PL_TRIAL, plist('com.darkwinterr.watchtower.after-restart', [exe, '--after-restart'], '<key>RunAtLoad</key><true/>')) : macUnload(PL_TRIAL);
  if (!on) { await run(SCHTASKS, ['/Delete', '/TN', TASK_TRIAL, '/F']); return { ok: true }; }
  // No /RU: the task runs as whoever creates it (the signed-in user, elevated), only while they are signed in.
  const r = await run(SCHTASKS, ['/Create', '/TN', TASK_TRIAL, '/TR', `"${exe}" --after-restart`, '/SC', 'ONLOGON', '/RL', 'HIGHEST', '/F']);
  return r.ok ? { ok: true } : { ok: false, msg: 'Task Scheduler refused the sign-in check: ' + (r.err || r.out).trim() };
}

const bootTime = () => Math.round((Date.now() - os.uptime() * 1000) / 60000) * 60000;

module.exports = { setSchedule, setAfterRestart, bootTime };
