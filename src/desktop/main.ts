import { app, dialog, type BrowserWindow } from 'electron';
import { openDesktop } from './window.js';
import { isAbsolute, join } from 'node:path';

const node = app.isPackaged ? join(process.resourcesPath, 'node', 'node.exe') :
  process.argv.find(value => value.startsWith('--wie-node='))?.slice('--wie-node='.length);
if (app.isPackaged) process.env.PLAYWRIGHT_BROWSERS_PATH = join(process.resourcesPath, 'browsers');
app.setName('WIE Desktop');
const smoke = process.argv.find(value => value.startsWith('--wie-smoke='))?.slice('--wie-smoke='.length);
if (smoke && isAbsolute(smoke)) app.setPath('userData', smoke);
let desktop: BrowserWindow | undefined;
if (!app.requestSingleInstanceLock()) app.quit();
else if (!node) {
  dialog.showErrorBox('WIE Desktop', 'Inicia la aplicación con npm.cmd run desktop.');
  app.quit();
} else {
  app.on('second-instance', () => {
    if (!desktop || desktop.isDestroyed()) return;
    if (desktop.isMinimized()) desktop.restore();
    desktop.show();
    desktop.focus();
  });
  void openDesktop(node).then(({ window, runtime }) => {
    desktop = window;
    if (smoke) {
      if (!window.isVisible()) throw new Error('Window is hidden.');
      process.stdout.write('WIE Desktop: WINDOW_VISIBLE\n' + JSON.stringify(runtime) + '\n');
      window.close();
    }
  }).catch((error: unknown) => {
    const code = error instanceof Error && 'code' in error && typeof error.code === 'string' &&
      /^[A-Z_0-9-]{1,48}$/.test(error.code) ? error.code : 'DESKTOP_STARTUP';
    process.stderr.write('WIE Desktop: ' + code + '\n');
    if (!smoke) dialog.showErrorBox('WIE Desktop', 'No se pudo iniciar la aplicación local (' + code + ').');
    app.exit(1);
  });
}
