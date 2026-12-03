import { app, dialog } from 'electron';
import { openDesktop } from './window.js';

const node = process.argv.find(value => value.startsWith('--wie-node='))?.slice('--wie-node='.length);
app.setName('WIE Desktop');
if (!app.requestSingleInstanceLock()) app.quit();
else if (!node) {
  dialog.showErrorBox('WIE Desktop', 'Inicia la aplicación con npm.cmd run desktop.');
  app.quit();
} else {
  void openDesktop(node).then(window => {
    app.on('second-instance', () => { if (window.isMinimized()) window.restore(); window.focus(); });
  }).catch(() => {
    dialog.showErrorBox('WIE Desktop', 'No se pudo iniciar la aplicación local.');
    app.quit();
  });
}
