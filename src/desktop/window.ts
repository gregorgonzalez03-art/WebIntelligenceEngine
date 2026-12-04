import { readFile, writeFile } from 'node:fs/promises';
import { isAbsolute } from 'node:path';
import { fileURLToPath } from 'node:url';
import { app, BrowserWindow, clipboard, dialog, ipcMain, Menu, nativeTheme, protocol, session, type IpcMainInvokeEvent } from 'electron';
import { WieError } from '../model.js';
import { BackendClient } from './client.js';
import { desktopSchemas, failed, validate, type DesktopMethod } from './contracts.js';

const origin = 'wie://app';
const documentUrl = origin + '/index.html';
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const repository = fileURLToPath(new URL('../../../', import.meta.url));
const assets = new Map<string, [string, string]>([
  ['/index.html', ['index.html', 'text/html; charset=utf-8']],
  ['/style.css', ['style.css', 'text/css; charset=utf-8']],
  ['/renderer.js', ['renderer.js', 'text/javascript; charset=utf-8']],
  ['/elements.js', ['elements.js', 'text/javascript; charset=utf-8']],
  ['/workflows.js', ['workflows.js', 'text/javascript; charset=utf-8']],
  ['/viewers.js', ['viewers.js', 'text/javascript; charset=utf-8']],
]);

protocol.registerSchemesAsPrivileged([{ scheme: 'wie', privileges: { standard: true, secure: true } }]);

export function trustedSender(expected: number, event: Pick<IpcMainInvokeEvent, 'sender' | 'senderFrame'>): boolean {
  const frame = event.senderFrame;
  return event.sender.id === expected && frame !== null && frame.parent === null && frame.url === documentUrl;
}

export async function openDesktop(node: string, data?: string) {
  if (!isAbsolute(node)) throw new Error('Node path must be absolute.');
  await app.whenReady();
  const backend = new BackendClient(node, data ?? app.getPath('userData'), repository);
  try {
    await backend.ready();
    await readFile(new URL('./ui/index.html', import.meta.url));
  } catch (error) { await backend.shutdown(); throw error; }
  nativeTheme.themeSource = 'dark';
  Menu.setApplicationMenu(null);
  const isolated = session.fromPartition('wie-desktop');
  isolated.setPermissionCheckHandler(() => false);
  isolated.setPermissionRequestHandler((_contents, _permission, callback) => callback(false));
  isolated.setDevicePermissionHandler(() => false);
  isolated.on('will-download', event => event.preventDefault());
  isolated.webRequest.onBeforeRequest((details, callback) => {
    const url = URL.parse(details.url);
    callback({ cancel: !url || url.protocol !== 'wie:' || url.host !== 'app' || !assets.has(url.pathname) });
  });
  isolated.protocol.handle('wie', async request => {
    const url = new URL(request.url);
    const asset = url.host === 'app' && !url.search ? assets.get(url.pathname) : undefined;
    if (!asset || request.method !== 'GET') return new Response(null, { status: 404 });
    const [file, mime] = asset;
    return new Response(await readFile(new URL('./ui/' + file, import.meta.url)), {
      headers: { 'Content-Type': mime, 'Content-Security-Policy': csp, 'X-Content-Type-Options': 'nosniff' },
    });
  });
  const window = new BrowserWindow({
    title: 'WIE Desktop', width: 1440, height: 900, minWidth: 940, minHeight: 640, backgroundColor: '#10141c', show: false,
    webPreferences: { preload: fileURLToPath(new URL('./preload.cjs', import.meta.url)), session: isolated,
      contextIsolation: true, nodeIntegration: false, sandbox: true, webviewTag: false, devTools: false, spellcheck: false },
  });
  window.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  window.webContents.on('will-frame-navigate', event => event.preventDefault());
  window.webContents.on('will-navigate', event => event.preventDefault());
  window.webContents.on('will-redirect', event => event.preventDefault());
  window.webContents.on('will-attach-webview', event => event.preventDefault());
  window.webContents.once('render-process-gone', () => app.quit());
  const id = window.webContents.id;
  for (const method of Object.keys(desktopSchemas) as DesktopMethod[]) {
    ipcMain.handle('wie:' + method, async (event, input: unknown) => {
      try {
        if (!trustedSender(id, event)) throw new WieError('IPC_DENIED', 'Origen de la operación rechazado.');
        if (Buffer.byteLength(JSON.stringify(input) ?? '') > 24 * 1024) throw new WieError('INVALID_ARGUMENTS', 'Solicitud demasiado grande.');
        validate(method, input);
        if (method === 'database') {
          const choice = await dialog.showOpenDialog(window, { title: 'Abrir base local WIE v4', properties: ['openFile'],
            filters: [{ name: 'SQLite', extensions: ['sqlite', 'sqlite3', 'db'] }] });
          const path = choice.filePaths[0];
          if (!choice.canceled && path) return await backend.request({ action: 'database', path });
        }
        const result = await backend.request({ method, input });
        if (method === 'saveReport' && result.ok && typeof result.value === 'string') {
          const choice = await dialog.showSaveDialog(window, { title: 'Guardar informe local', defaultPath: 'informe-wie.md',
            filters: [{ name: 'Markdown', extensions: ['md'] }] });
          if (choice.canceled || !choice.filePath) return { ok: true, value: false };
          await writeFile(choice.filePath, result.value, { encoding: 'utf8', flag: 'w' });
          return { ok: true, value: true };
        }
        if (method === 'copy' && result.ok && typeof result.value === 'string') {
          clipboard.writeText(result.value);
          return { ok: true, value: null };
        }
        return result;
      } catch (error) { return failed(error); }
    });
  }
  let quitting = false;
  let draining = false;
  app.on('before-quit', event => {
    if (quitting) return;
    event.preventDefault();
    if (draining) return;
    draining = true;
    void backend.shutdown().finally(() => { quitting = true; app.quit(); });
  });
  app.on('window-all-closed', () => app.quit());
  try { await window.loadURL(documentUrl); }
  catch (error) { await backend.shutdown(); throw error; }
  window.show();
  return window;
}
