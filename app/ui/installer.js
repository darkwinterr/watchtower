'use strict';
(async () => {
  const $ = (id) => document.getElementById(id);
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const mode = new URLSearchParams(location.search).get('mode') || 'installer';
  const info = await wt.inst.info();
  const opt = { desktop: info.desktop, launch: true, removeData: false };
  $('ver').textContent = `Watchtower ${info.version}`;
  document.addEventListener('click', (e) => { const w = e.target.closest('[data-win]'); if (w) wt.win(w.dataset.win); });

  const show = (id) => { for (const s of document.querySelectorAll('.stage')) s.classList.toggle('hide', s.id !== id); };
  const sw = (k, title, desc) => `<div class="set"><div class="grow"><b>${title}</b><span>${desc}</span></div><div class="sw ${opt[k] ? 'on' : ''}" data-opt="${k}"></div></div>`;
  const STEPS = mode === 'uninstall' ? ['Close', 'Shortcuts', 'Registry', 'Files'] : ['Prepare', 'Copy', 'Register', 'Shortcuts'];
  const stepAt = (p) => (mode === 'uninstall' ? (p < 35 ? 0 : p < 55 ? 1 : p < 85 ? 2 : 3) : (p < 12 ? 0 : p < 84 ? 1 : p < 90 ? 2 : 3));

  function drawOpts() {
    $('w-opts').innerHTML = mode === 'uninstall'
      ? sw('removeData', 'Also delete my scan history', 'Removes settings, scan results and anything in quarantine (C:\\ProgramData\\Watchtower).')
      : sw('desktop', 'Desktop shortcut', 'Put a Watchtower icon on your desktop.') + sw('launch', 'Open Watchtower when done', 'Start it straight away so you can run a scan.');
  }
  $('w-opts').addEventListener('click', (e) => { const t = e.target.closest('[data-opt]'); if (t) { opt[t.dataset.opt] = !opt[t.dataset.opt]; drawOpts(); } });

  if (mode === 'uninstall') {
    $('w-title').textContent = 'Uninstall Watchtower?';
    $('w-lead').textContent = 'Removes the app, its shortcuts and its registry entries. Files you quarantined stay safe unless you choose to delete them.';
    $('go').textContent = 'Uninstall'; $('work-title').textContent = 'Uninstalling';
  } else if (info.installed) {
    $('w-title').textContent = info.installed === info.version ? 'Reinstall Watchtower' : 'Update Watchtower';
    $('w-lead').textContent = info.installed === info.version ? `Version ${info.version} is already installed. This puts a fresh copy in place; your scan history and settings are kept.` : `Updates version ${info.installed} to ${info.version}. Your scan history, settings and quarantine are kept.`;
    $('go').textContent = info.installed === info.version ? 'Reinstall' : 'Update';
    $('work-title').textContent = 'Updating';
  }
  $('w-where').textContent = mode === 'uninstall' ? '' : `Installs to ${info.target}`;
  drawOpts();
  $('steps').innerHTML = STEPS.map((s) => `<span>${s}</span>`).join('');

  wt.inst.onProgress(({ pct, msg }) => {
    $('arc').style.strokeDashoffset = String(402 * (1 - pct / 100));
    $('pct').textContent = pct + '%'; $('msg').textContent = msg;
    const at = stepAt(pct);
    [...$('steps').children].forEach((el, i) => { el.className = i < at || pct >= 100 ? 'ok' : i === at ? 'on' : ''; });
  });

  async function go() {
    show('s-work');
    const r = await wt.inst.run(mode, opt);
    if (!r.ok) {
      $('d-title').textContent = mode === 'uninstall' ? 'Uninstall failed' : 'Setup failed';
      $('d-lead').innerHTML = `<span class="err">${esc(r.msg)}</span>`;
      document.querySelector('.check').style.display = 'none';
      $('d-row').innerHTML = '<button class="btn primary" id="retry">Try again</button><button class="btn" data-win="close">Close</button>';
      $('retry').onclick = () => { document.querySelector('.check').style.display = ''; go(); };
      show('s-done'); return;
    }
    if (mode === 'uninstall') {
      $('d-title').textContent = 'Watchtower was removed';
      $('d-lead').textContent = opt.removeData ? 'Everything is gone. Thanks for trying it.' : 'Your scan history and quarantine are still in C:\\ProgramData\\Watchtower if you reinstall later.';
      $('d-row').innerHTML = '<button class="btn primary" data-win="close">Close</button>';
    } else {
      $('d-row').innerHTML = '<button class="btn primary" id="open">Open Watchtower</button><button class="btn" data-win="close">Close</button>';
      $('open').onclick = () => wt.inst.launch();
      if (opt.launch) setTimeout(() => wt.inst.launch(), 1400);
    }
    show('s-done');
  }
  $('go').onclick = go;
  // dev screenshots only
  window.__shot = (p) => { if (p === 'work') { show('s-work'); $('arc').style.strokeDashoffset = String(402 * 0.38); $('pct').textContent = '62%'; $('msg').textContent = 'Copying files (212 of 341)'; [...$('steps').children].forEach((el, i) => { el.className = i < 1 ? 'ok' : i === 1 ? 'on' : ''; }); } if (p === 'done') { $('d-row').innerHTML = '<button class="btn primary">Open Watchtower</button><button class="btn">Close</button>'; show('s-done'); } };
})();
// Keyboard: Enter presses the main button on the current screen, Escape closes (not while working).
document.addEventListener('keydown', (e) => {
  const stage = [...document.querySelectorAll('.stage')].find((s) => !s.classList.contains('hide'));
  if (!stage) return;
  if (e.key === 'Enter') { const b = stage.querySelector('.btn.primary'); if (b) { e.preventDefault(); b.click(); } }
  if (e.key === 'Escape' && stage.id !== 's-work') wt.win('close');
});
