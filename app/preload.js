const { contextBridge, ipcRenderer } = require('electron');
const inv = (ch) => (...a) => ipcRenderer.invoke(ch, ...a);
const on = (ch) => (fn) => { const h = (_e, v) => fn(v); ipcRenderer.on(ch, h); return () => ipcRenderer.removeListener(ch, h); };
contextBridge.exposeInMainWorld('wt', {
  win: (cmd) => ipcRenderer.send('wt:win', cmd),
  onMax: on('wt:max'),
  info: inv('wt:info'), settings: inv('wt:settings'), setSettings: inv('wt:setSettings'),
  last: inv('wt:last'), history: inv('wt:history'), report: inv('wt:report'), scan: inv('wt:scan'), cancel: inv('wt:cancel'), onProgress: on('wt:progress'),
  trust: inv('wt:trust'), disableAuto: inv('wt:disableAuto'), fix: inv('wt:fix'), kill: inv('wt:kill'), quarantineFile: inv('wt:quarantineFile'),
  defender: inv('wt:defender'), onDefender: on('wt:defenderResult'), vt: inv('wt:vt'),
  reveal: inv('wt:reveal'), openDir: inv('wt:openDir'), regedit: inv('wt:regedit'), open: inv('wt:open'),
  mp: inv('wt:mp'), clean: inv('wt:clean'), cleanList: inv('wt:cleanList'), cleanRun: inv('wt:cleanRun'), quarantine: inv('wt:quarantine'), restore: inv('wt:restore'),
  deleteQ: inv('wt:deleteQ'), undo: inv('wt:undo'), uninstall: inv('wt:uninstall'), outdated: inv('wt:outdated'), space: inv('wt:space'), dupes: inv('wt:dupes'), trashItem: inv('wt:trashItem'), emptyTrash: inv('wt:emptyTrash'), upgrade: inv('wt:upgrade'), icon: inv('wt:icon'),
  perf: inv('wt:perf'), onPerf: on('wt:perfSample'),
  schedule: inv('wt:schedule'), onAutoScan: on('wt:autoScan'),
  updateInfo: inv('wt:updateInfo'), checkUpdate: inv('wt:checkUpdate'), installUpdate: inv('wt:installUpdate'), onUpdate: on('wt:update'), onUpdateProgress: on('wt:updateProgress'),
  trials: inv('wt:trials'), trial: inv('wt:trial'), trialDone: inv('wt:trialDone'),
  ab: { status: inv('wt:ab:status'), data: inv('wt:ab:data'), enable: inv('wt:ab:enable'), disable: inv('wt:ab:disable'), config: inv('wt:ab:config'), reset: inv('wt:ab:reset') },
  ext: { status: inv('wt:ext:status'), get: inv('wt:ext:get'), open: inv('wt:ext:open'), folder: inv('wt:ext:folder') }, copy: inv('wt:copy'),
  gate: inv('wt:gate'), elevate: inv('wt:elevate'), launch: inv('wt:launch'),
  inst: { info: inv('wt:instInfo'), run: inv('wt:instRun'), onProgress: on('wt:instProgress'), launch: inv('wt:instLaunch') },
});
