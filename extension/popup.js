// Watchtower Ad Blocker: the popup. Shows what was blocked on this page and lets you pause one site or everything.
const api = globalThis.browser || globalThis.chrome;
const $ = (id) => document.getElementById(id);
let tab = null; let st = null;

async function load() {
  [tab] = await api.tabs.query({ active: true, currentWindow: true });
  st = await api.runtime.sendMessage({ type: 'status', tabId: tab ? tab.id : null });
  draw();
}
function draw() {
  document.body.classList.toggle('off', !st.on);
  $('on').checked = st.on;
  $('name').textContent = st.web ? st.site : 'This page';
  const dot = $('dot'); dot.className = 'dot' + (!st.on ? '' : st.paused ? ' paused' : st.web ? ' on' : '');
  $('state').textContent = !st.on ? 'Blocking is off everywhere' : !st.web ? 'Nothing to block on browser pages' : st.paused ? 'Paused on this site' : 'Blocking ads and pop-ups';
  const p = $('pause'); p.hidden = !st.on || !st.web; p.textContent = st.paused ? 'Resume' : 'Pause here';
  $('ads').textContent = st.ads; $('popups').textContent = st.popups; $('overlays').textContent = st.overlays;
  $('note').textContent = st.paused ? 'Nothing is blocked on this site while it is paused.' : 'On this page since it loaded.';
  const list = st.pausedList || [];
  $('pausedBox').hidden = !list.length;
  $('pausedList').replaceChildren(...list.map((s) => {
    const row = document.createElement('div'); row.className = 'row';
    const name = document.createElement('span'); name.textContent = s;
    const b = document.createElement('button'); b.textContent = 'Resume';
    b.onclick = async () => { await api.runtime.sendMessage({ type: 'unpause', site: s }); if (s === st.site && tab) api.tabs.reload(tab.id); load(); };
    row.append(name, b); return row;
  }));
}
$('on').onchange = async (e) => { await api.runtime.sendMessage({ type: 'setOn', on: e.target.checked }); if (tab) api.tabs.reload(tab.id); load(); };
$('pause').onclick = async () => {
  await api.runtime.sendMessage({ type: st.paused ? 'unpause' : 'pause', site: st.site });
  if (tab) api.tabs.reload(tab.id);
  load();
};
load();
