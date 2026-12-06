// Watchtower Ad Blocker: background.
//  - Ads and trackers are blocked by the browser itself (declarativeNetRequest, rules/*.json built from HaGeZi's lists).
//  - guard.js runs inside every page and stops pop-ups, pop-unders and fake "click anywhere" overlays.
//  - Pop-up tabs that still open (from a link the page didn't control) are closed when they head to a known ad site.
//  - Blocking can be paused for one site, or turned off everywhere, from the popup.
const api = globalThis.browser || globalThis.chrome;
const DEFAULTS = { on: true, paused: [] };

// Registrable part of a host name ("www.aniwave.to" -> "aniwave.to", "news.bbc.co.uk" -> "bbc.co.uk"). Close enough
// for deciding which site a pop-up belongs to without shipping the whole public-suffix list.
function siteOf(host) {
  host = String(host || '').toLowerCase().replace(/\.$/, '');
  if (/^[\d.]+$/.test(host) || host.includes(':')) return host;
  const p = host.split('.');
  if (p.length <= 2) return host;
  const two = p.slice(-2).join('.');
  return /^(co|com|net|org|gov|edu|ac|or|ne|go|gob|nic|ltd|plc|sch)\.[a-z]{2}$/.test(two) ? p.slice(-3).join('.') : two;
}
const hostOf = (url) => { try { return new URL(url).hostname.toLowerCase(); } catch { return ''; } };

async function state() { const s = await api.storage.local.get(DEFAULTS); return { on: s.on !== false, paused: Array.isArray(s.paused) ? s.paused : [] }; }

// ---------------------------------------------------------------- apply settings
async function apply() {
  const s = await state();
  // Rule sets on or off.
  try { await api.declarativeNetRequest.updateEnabledRulesets(s.on ? { enableRulesetIds: ['ads', 'popups'] } : { disableRulesetIds: ['ads', 'popups'] }); } catch (e) { console.warn('rulesets', e); }
  // Paused sites: let everything through on pages of that site.
  try {
    const old = await api.declarativeNetRequest.getDynamicRules();
    const add = s.paused.map((site, i) => ({ id: i + 1, priority: 100, action: { type: 'allowAllRequests' }, condition: { requestDomains: [site], resourceTypes: ['main_frame', 'sub_frame'] } }));
    await api.declarativeNetRequest.updateDynamicRules({ removeRuleIds: old.map((r) => r.id), addRules: add });
  } catch (e) { console.warn('dynamic rules', e); }
  // The pop-up guard and ad hiding run on every page except paused sites.
  try {
    const have = await api.scripting.getRegisteredContentScripts();
    if (have.length) await api.scripting.unregisterContentScripts({ ids: have.map((c) => c.id) });
    if (s.on) {
      const excludeMatches = s.paused.flatMap((d) => [`*://${d}/*`, `*://*.${d}/*`]);
      const base = { matches: ['<all_urls>'], runAt: 'document_start', allFrames: true, persistAcrossSessions: true };
      if (excludeMatches.length) base.excludeMatches = excludeMatches;
      await api.scripting.registerContentScripts([
        { ...base, id: 'guard', js: ['guard.js'], world: 'MAIN' },
        { ...base, id: 'page', js: ['page.js'], css: ['hide.css'] },
      ]);
    }
  } catch (e) { console.warn('content scripts', e); }
  try { await api.declarativeNetRequest.setExtensionActionOptions({ displayActionCountAsBadgeText: s.on }); } catch { /* not in this browser */ }
  try { await api.action.setBadgeBackgroundColor({ color: '#3a4250' }); } catch { /* ignore */ }
}
api.runtime.onInstalled.addListener(() => apply());
api.runtime.onStartup.addListener(() => apply());

// ---------------------------------------------------------------- per-tab counts (pop-ups and overlays stopped)
const counts = new Map();   // tabId -> { popups, overlays }
const bump = (tabId, kind) => { if (tabId == null || tabId < 0) return; const c = counts.get(tabId) || { popups: 0, overlays: 0 }; c[kind === 'overlay' ? 'overlays' : 'popups']++; counts.set(tabId, c); };
api.webNavigation.onCommitted.addListener((d) => { if (d.frameId === 0 && d.transitionType !== 'reload') counts.delete(d.tabId); });
api.tabs.onRemoved.addListener((id) => { counts.delete(id); fresh.delete(id); });

// ---------------------------------------------------------------- pop-up tabs heading to ad sites
let popupSet = null;
async function popupDomains() {
  if (!popupSet) { try { popupSet = new Set(await (await fetch(api.runtime.getURL('rules/popup-domains.json'))).json()); } catch { popupSet = new Set(); } }
  return popupSet;
}
async function isPopupAd(url) {
  const set = await popupDomains(); let h = hostOf(url);
  while (h) { if (set.has(h)) return true; const i = h.indexOf('.'); if (i < 0) break; h = h.slice(i + 1); }
  return false;
}
const fresh = new Map();   // tabs opened by a page in the last few seconds -> the tab that opened them
async function checkFresh(tabId, url, blocked) {
  const f = fresh.get(tabId); if (!f || Date.now() - f.t > 10000) return;
  const s = await state(); if (!s.on || s.paused.includes(f.site)) return;
  if (blocked || await isPopupAd(url)) { fresh.delete(tabId); bump(f.src, 'popup'); try { await api.tabs.remove(tabId); } catch { /* already gone */ } }
}
api.webNavigation.onCreatedNavigationTarget.addListener(async (d) => {
  let site = ''; try { site = siteOf(hostOf((await api.tabs.get(d.sourceTabId)).url)); } catch { /* source gone */ }
  fresh.set(d.tabId, { src: d.sourceTabId, site, t: Date.now() });
  if (d.url && d.url !== 'about:blank') checkFresh(d.tabId, d.url);
});
api.webNavigation.onBeforeNavigate.addListener((d) => { if (d.frameId === 0) checkFresh(d.tabId, d.url); });
api.webNavigation.onErrorOccurred.addListener((d) => { if (d.frameId === 0 && /BLOCKED_BY_CLIENT/i.test(d.error || '')) checkFresh(d.tabId, d.url, true); });

// ---------------------------------------------------------------- messages from pages and the popup
api.runtime.onMessage.addListener((msg, sender, reply) => {
  if (!msg || typeof msg !== 'object') return;
  if (msg.type === 'blocked') { bump(sender.tab && sender.tab.id, msg.kind); return; }
  if (msg.type === 'status') {
    (async () => {
      const s = await state(); const tab = msg.tabId != null ? await api.tabs.get(msg.tabId).catch(() => null) : null;
      const host = tab ? hostOf(tab.url) : ''; const site = siteOf(host);
      let ads = 0; try { ads = (await api.declarativeNetRequest.getMatchedRules({ tabId: msg.tabId })).rulesMatchedInfo.length; } catch { /* no feedback here */ }
      const c = counts.get(msg.tabId) || { popups: 0, overlays: 0 };
      reply({ on: s.on, site, web: /^https?:/.test(tab ? tab.url : ''), paused: s.paused.includes(site), ads, popups: c.popups, overlays: c.overlays, pausedList: s.paused });
    })();
    return true;
  }
  if (msg.type === 'setOn' || msg.type === 'pause' || msg.type === 'unpause') {
    (async () => {
      const s = await state();
      if (msg.type === 'setOn') s.on = !!msg.on;
      if (msg.type === 'pause' && msg.site && !s.paused.includes(msg.site)) s.paused.push(msg.site);
      if (msg.type === 'unpause') s.paused = s.paused.filter((x) => x !== msg.site);
      await api.storage.local.set(s); await apply(); reply({ ok: true });
    })();
    return true;
  }
});
