(async () => {
  const g = (await window.wt.gate()) || { kind: 'setup', msg: '' };
  const $ = (id) => document.getElementById(id);
  document.querySelector('[data-win=close]').onclick = () => window.wt.win('close');
  $('p').textContent = g.msg;
  const btn = (label, cls, fn) => { const b = document.createElement('button'); b.className = 'btn ' + cls; b.textContent = label; b.onclick = fn; $('row').appendChild(b); return b; };
  if (g.kind === 'admin') {
    $('h').textContent = 'Administrator rights needed';
    btn('Restart as administrator', 'primary', async (e) => {
      e.target.classList.add('busy');
      const r = await window.wt.elevate();
      if (!r.ok) { e.target.classList.remove('busy'); $('p').textContent = r.msg; }
    });
  } else {
    $('h').textContent = 'Run Setup first';
    if (g.open) btn('Open the installed Watchtower', 'primary', () => window.wt.launch(g.open));
  }
  btn('Close', '', () => window.wt.win('close'));
})();

// Follow the theme chosen in Settings (main sets the system theme source, so this media query reflects it).
const lightQ = matchMedia('(prefers-color-scheme: light)');
const setLight = () => document.body.classList.toggle('light', lightQ.matches);
setLight(); lightQ.addEventListener('change', setLight);
