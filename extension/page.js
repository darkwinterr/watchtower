// Watchtower Ad Blocker: passes "pop-up stopped" notes from guard.js (which can't talk to the extension) to the background.
(() => {
  const api = globalThis.browser || globalThis.chrome;
  window.addEventListener('message', (e) => {
    if (e.source !== window || !e.data || e.data.__wt !== 'blocked') return;
    try { api.runtime.sendMessage({ type: 'blocked', kind: e.data.kind === 'overlay' ? 'overlay' : 'popup' }); } catch { /* extension reloaded */ }
  });
})();
