'use strict';
// Wi-Fi safety, shared by the Windows and Mac scans: how well the network you're connected to is protected,
// and whether the signal is weak enough to slow the internet down.
//   level: 'none' (not on Wi-Fi), 'open' (no password), 'wep' (broken in minutes), 'old' (WPA or TKIP), 'ok', 'unknown'

// Windows: netsh prints the English names on English Windows and numeric suite codes on every language.
function rateWindows(w) {
  const auth = String(w.auth || ''); const cipher = String(w.cipher || '');
  const akm = String(w.akm || '').toLowerCase(); const cc = String(w.cipherCode || '').toLowerCase();
  if (/^open$/i.test(auth)) return /wep/i.test(cipher) ? ['wep', 'WEP'] : ['open', 'Open, no password'];
  if (/^(wep|shared)$/i.test(auth) || /^wep/i.test(cipher)) return ['wep', 'WEP'];
  if (/tkip/i.test(cipher)) return ['old', `${auth || 'WPA'} with TKIP`];
  if (/^wpa-/i.test(auth)) return ['old', auth];
  if (/^wpa[23]/i.test(auth) || /owe/i.test(auth)) return ['ok', auth];
  // Not English: read the suite codes (IEEE 802.11 AKM and cipher suite numbers).
  if (!akm) return ['unknown', ''];
  if (/^00-50-f2/.test(akm)) return ['old', 'WPA'];
  if (/:0?[15]$/.test(cc)) return ['wep', 'WEP'];
  if (/:0?2$/.test(cc)) return ['old', 'TKIP'];
  const n = parseInt(akm.split(':')[1], 16);
  if ([8, 9, 24, 25].includes(n)) return ['ok', 'WPA3'];
  if (n === 18) return ['ok', 'Enhanced Open'];
  if ([1, 3, 5, 11, 12, 13].includes(n)) return ['ok', 'WPA2/WPA3-Enterprise'];
  if ([2, 4, 6].includes(n)) return ['ok', 'WPA2'];
  return ['unknown', ''];
}

// macOS: system_profiler names the security mode, e.g. spairport_security_mode_wpa2_personal.
function rateMac(mode) {
  const m = String(mode || '').replace(/^spairport_security_mode_/, '').toLowerCase();
  if (!m) return ['unknown', ''];
  if (m === 'none') return ['open', 'Open, no password'];
  if (/wep/.test(m)) return ['wep', 'WEP'];
  if (/owe/.test(m)) return ['ok', 'Enhanced Open'];
  const nice = m.replace(/_/g, ' ').replace(/\bwpa(\d?)/g, (x, d) => 'WPA' + d).replace(/\b(personal|enterprise|mixed|transition)\b/g, (x) => x[0].toUpperCase() + x.slice(1));
  if (/^wpa_(personal|enterprise)$/.test(m)) return ['old', nice];
  return ['ok', nice];
}

// Turns what the scan read into one rating, plus the finding and speed tip to show.
function check(w, mac) {
  if (!w || !w.connected) return { level: 'none', label: '', ssid: '', signal: null };
  const [level, label] = mac ? rateMac(w.mode) : rateWindows(w);
  return { level, label, ssid: w.ssid || '', signal: w.signal == null ? null : w.signal };
}

function findings(r, add, sp, mac) {
  const name = r.ssid ? ` (${r.ssid})` : '';
  const loc = { type: 'setting', path: mac ? 'System Settings › Wi-Fi' : 'Settings › Network & internet › Wi-Fi' };
  const own = mac ? 'If it\'s your own router, open its settings page and choose WPA2 or WPA3 with a password.' : 'If it\'s your own router, open its settings page and choose WPA2 or WPA3 with a password. On someone else\'s network, set it to Public in Wi-Fi settings.';
  if (r.level === 'open') add({ cat: 'network', key: 'wifi-open', sev: 'medium', title: `You're on an open Wi-Fi network${name}`, summary: 'It has no password, so what you send over the air isn\'t encrypted by the network.', why: 'Websites with HTTPS still protect your passwords and messages, but anyone nearby can see which sites you visit, and fake networks with the same name are easy to set up. On open Wi-Fi, use a VPN or your phone\'s hotspot. ' + own, location: loc, actions: ['openWifi'] });
  else if (r.level === 'wep') add({ cat: 'network', key: 'wifi-wep', sev: 'medium', title: `Your Wi-Fi uses WEP, which can be broken in minutes${name}`, summary: 'Anyone nearby can get onto the network and see its traffic.', why: 'WEP was replaced in 2004. ' + own, location: loc, actions: ['openWifi'] });
  else if (r.level === 'old') add({ cat: 'network', key: 'wifi-old', sev: 'low', title: `Your Wi-Fi uses old security (${r.label})${name}`, summary: 'Old WPA and TKIP can be attacked, and they also limit Wi-Fi speed.', why: own, location: loc, actions: ['openWifi'] });
  if (r.signal != null && r.signal < 35) sp(r.signal < 20 ? 'medium' : 'low', 'wifisignal', `Weak Wi-Fi signal (${r.signal}%)`, 'A weak signal makes the internet slow and makes calls and games drop out.', 'Move closer to the router or away from walls and metal, use the 5 GHz network if it\'s close, or plug in a network cable.', { actions: ['openWifi'] });
}

function protectionRow(r) {
  if (r.level === 'none') return { name: 'Wi-Fi security', ok: true, detail: 'Not using Wi-Fi' };
  if (r.level === 'unknown') return { name: 'Wi-Fi security', ok: true, soft: true, detail: 'Connected' + (r.ssid ? ' · ' + r.ssid : '') };
  return { name: 'Wi-Fi security', ok: r.level === 'ok', soft: r.level === 'old', detail: r.label + (r.ssid ? ' · ' + r.ssid : '') };
}

module.exports = { check, findings, protectionRow, rateWindows, rateMac };
