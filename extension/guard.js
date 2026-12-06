// Watchtower Ad Blocker: runs inside each page (main world), before the page's own scripts.
// Stops the tricks streaming and download sites use to open ads when you click anywhere:
//   - window.open to another site that you didn't click a link for (pop-ups and pop-unders)
//   - blank pop-up windows the page fills in or redirects afterwards
//   - links and forms the page clicks or submits by itself to open an ad tab
//   - invisible "click anywhere" layers over the video that send your first click to an ad
// Sign-in and payment windows (Google, Apple, Microsoft, PayPal...) and links you really click are left alone.
(() => {
  if (window.__wtGuard) return;
  try { Object.defineProperty(window, '__wtGuard', { value: true }); } catch { return; }

  const SAFE = /(^|\.)(google\.[a-z.]+|youtube\.com|apple\.com|icloud\.com|microsoft\.com|microsoftonline\.com|live\.com|office\.com|facebook\.com|instagram\.com|paypal\.com|stripe\.com|klarna\.com|github\.com|gitlab\.com|discord\.com|twitter\.com|x\.com|twitch\.tv|reddit\.com|spotify\.com|amazon\.[a-z.]+|okta\.com|auth0\.com|steampowered\.com|steamcommunity\.com|linkedin\.com|zoom\.us|dropbox\.com|wikipedia\.org|whatsapp\.com|telegram\.org|t\.me|patreon\.com|ko-fi\.com|roblox\.com|epicgames\.com)$/i;
  const siteOf = (host) => {
    host = String(host || '').toLowerCase();
    if (/^[\d.]+$/.test(host) || host.includes(':')) return host;
    const p = host.split('.'); if (p.length <= 2) return host;
    const two = p.slice(-2).join('.');
    return /^(co|com|net|org|gov|edu|ac|or|ne|go|gob|nic|ltd|plc|sch)\.[a-z]{2}$/.test(two) ? p.slice(-3).join('.') : two;
  };
  const here = () => siteOf(location.hostname);
  const parse = (url) => { try { return new URL(String(url), location.href); } catch { return null; } };
  // A page on another site, that isn't a sign-in or payment window.
  const foreign = (url) => { const u = parse(url); return !!u && /^https?:$/.test(u.protocol) && siteOf(u.hostname) !== here() && !SAFE.test(u.hostname); };
  const report = (kind) => { try { window.postMessage({ __wt: 'blocked', kind }, '*'); } catch { /* ignore */ } };

  // The link you last really clicked: a pop-up to that address is what you asked for.
  let last = { t: -1e9, link: '' };
  const note = (e) => { if (!e.isTrusted) return; const a = e.composedPath().find((n) => n && n.tagName === 'A' && n.href); last = { t: performance.now(), link: a ? a.href : '' }; };
  const meant = (url) => { const u = parse(url); return !!(u && last.link && performance.now() - last.t < 2000 && u.href === last.link); };

  // A stand-in window, so the page thinks its pop-up opened and doesn't keep trying.
  function fakeWindow(onNavigate) {
    const loc = { href: 'about:blank', assign: (v) => onNavigate(v), replace: (v) => onNavigate(v), reload() {}, toString: () => 'about:blank' };
    const w = { closed: false, opener: window, name: '', close() { w.closed = true; }, focus() {}, blur() {}, postMessage() {}, moveTo() {}, resizeTo() {}, print() {},
      document: { write() {}, writeln() {}, open() {}, close() {}, body: null, documentElement: null } };
    Object.defineProperty(w, 'location', { get: () => loc, set: (v) => onNavigate(v) });
    Object.defineProperty(loc, 'href', { get: () => 'about:blank', set: (v) => onNavigate(v) });
    w.window = w; w.self = w;
    return w;
  }

  const realOpen = window.open;
  function guardedOpen(url, name, features) {
    const target = url == null ? '' : String(url);
    if (!target || target === 'about:blank') {
      // A blank window the page fills in later: only let it go somewhere on this site (or a sign-in page).
      if (last.link && performance.now() - last.t < 2000) return realOpen.apply(window, arguments);
      return fakeWindow((dest) => { if (foreign(dest)) report('popup'); else realOpen.call(window, String(dest), name, features); });
    }
    if (foreign(target) && !meant(target)) { report('popup'); return fakeWindow(() => {}); }
    return realOpen.apply(window, arguments);
  }
  const wrapped = new Proxy(realOpen, { apply: (t, self, args) => guardedOpen.apply(self, args) });
  try { Object.defineProperty(window, 'open', { value: wrapped, writable: true, configurable: true }); } catch { window.open = wrapped; }

  // Ad scripts grab a clean window.open from a fresh iframe: give those the guarded one too.
  try {
    const cw = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentWindow');
    Object.defineProperty(HTMLIFrameElement.prototype, 'contentWindow', { configurable: true, enumerable: cw.enumerable, get() {
      const w = cw.get.call(this);
      try { if (w && w.open && w.open !== wrapped) Object.defineProperty(w, 'open', { value: wrapped, writable: true, configurable: true }); } catch { /* other site's frame */ }
      return w;
    } });
  } catch { /* ignore */ }

  // Links and forms the page clicks or submits by itself to open an ad in a new tab.
  const newTab = (el) => { const t = (el.getAttribute('target') || '').toLowerCase(); return t && t !== '_self' && t !== '_parent' && t !== '_top'; };
  const aClick = HTMLAnchorElement.prototype.click;
  HTMLAnchorElement.prototype.click = function () { if (this.href && newTab(this) && foreign(this.href) && !meant(this.href)) { report('popup'); return; } return aClick.apply(this, arguments); };
  const dispatch = EventTarget.prototype.dispatchEvent;
  EventTarget.prototype.dispatchEvent = function (ev) {
    if (ev && !ev.isTrusted && /^(click|mouseup)$/.test(ev.type) && this instanceof HTMLAnchorElement && this.href && newTab(this) && foreign(this.href)) { report('popup'); return false; }
    return dispatch.apply(this, arguments);
  };
  for (const m of ['submit', 'requestSubmit']) {
    const orig = HTMLFormElement.prototype[m]; if (!orig) continue;
    HTMLFormElement.prototype[m] = function () { if (newTab(this) && foreign(this.action)) { report('popup'); return; } return orig.apply(this, arguments); };
  }

  // Invisible layers over the page: a big see-through link to another site, or one with nothing to see in it.
  function isOverlay(el) {
    const r = el.getBoundingClientRect(); const vw = innerWidth || 1; const vh = innerHeight || 1;
    const big = r.width * r.height > vw * vh * 0.3 || (r.width >= vw * 0.9 && r.height >= 150);
    let op = 1; let fixed = false;
    for (let n = el, i = 0; n && n.nodeType === 1 && i < 6; n = n.parentElement, i++) {
      const cs = getComputedStyle(n); op *= +cs.opacity; if (cs.position === 'fixed' || cs.position === 'absolute') fixed = true;
    }
    const empty = !el.querySelector('img,video,canvas,svg,picture') && !(el.innerText || '').trim();
    return (op < 0.15 && r.width * r.height > 2500) || (big && fixed && (empty || op < 0.6));
  }
  function trap(e) {
    note(e);
    if (!e.isTrusted || e.button > 1) return;
    const path = e.composedPath();
    const a = path.find((n) => n && n.tagName === 'A' && n.href);
    if (!a || !foreign(a.href)) return;
    if (!isOverlay(a)) return;
    last = { t: -1e9, link: '' };   // clicking the ad layer is not asking for the ad
    e.preventDefault(); e.stopImmediatePropagation();
    if (e.type !== 'click') return;
    a.style.setProperty('pointer-events', 'none', 'important'); a.style.setProperty('display', 'none', 'important');
    report('overlay');
    // Pass the click on to what was underneath, so the video starts on the first click.
    const under = document.elementsFromPoint(e.clientX, e.clientY).find((n) => n !== a && !a.contains(n));
    if (under) setTimeout(() => { try { under.click(); } catch { /* ignore */ } }, 0);
  }
  for (const t of ['pointerdown', 'mousedown', 'click', 'auxclick']) window.addEventListener(t, trap, true);
})();
