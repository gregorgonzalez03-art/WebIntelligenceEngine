import { execFileSync } from 'node:child_process';
import { cpSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { createRequire } from 'node:module';
import { chromium } from 'playwright';

if (process.platform !== 'win32' || process.arch !== 'x64') throw new Error('Windows x64 is required.');
const root = resolve(import.meta.dirname, '../..');
const lock = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8'));
const require = createRequire(import.meta.url);
const electron = require('electron');
const version = lock.packages[''].version;
const output = join(root, 'dist', 'WIE-' + version + '-win-x64-portable');
const app = join(output, 'resources', 'app');
const browsers = join(output, 'resources', 'browsers');
const browser = dirname(dirname(chromium.executablePath()));
const npm = process.env.npm_execpath;
if (!npm || !isAbsolute(npm)) throw new Error('Use npm.cmd run desktop:package.');
const installed = execFileSync(process.execPath, [npm, 'ls', '--omit=dev', '--all', '--parseable'],
  { cwd: root, encoding: 'utf8', windowsHide: true }).trim().split(/\r?\n/);
const production = installed.filter(path => path !== root).map(path => {
  const name = relative(root, path);
  const pin = lock.packages[name.split(sep).join('/')];
  if (!name.startsWith('node_modules' + sep) || !pin ||
      JSON.parse(readFileSync(join(path, 'package.json'), 'utf8')).version !== pin.version) {
    throw new Error('Installed production dependency does not match the lockfile.');
  }
  return { path, name };
});
mkdirSync(output);
const electronRoot = dirname(electron);
const runtimeFiles = new Set(['locales', 'chrome_100_percent.pak', 'chrome_200_percent.pak', 'd3dcompiler_47.dll',
  'dxcompiler.dll', 'electron.exe', 'electron_wer.dll', 'ffmpeg.dll', 'icudtl.dat', 'LICENSE', 'LICENSES.chromium.html',
  'resources.pak', 'snapshot_blob.bin', 'v8_context_snapshot.bin', 'version', 'vk_swiftshader.dll',
  'vk_swiftshader_icd.json', 'vulkan-1.dll']);
cpSync(electronRoot, output, { recursive: true, filter: path => path === electronRoot ||
  runtimeFiles.has(relative(electronRoot, path).split(sep)[0]) });
renameSync(join(output, 'electron.exe'), join(output, 'WIE Desktop.exe'));
mkdirSync(app, { recursive: true });
cpSync(join(root, 'dist', 'src'), join(app, 'dist', 'src'), { recursive: true });
for (const { path, name } of production) {
  cpSync(path, join(app, name), { recursive: true, filter: source => source === path ||
    !relative(path, source).split(sep).includes('node_modules') });
}
cpSync(browser, join(browsers, relative(dirname(browser), browser)), { recursive: true });
writeFileSync(join(app, 'package.json'), JSON.stringify({
  name: 'wie-desktop', version, type: 'module', main: 'dist/src/desktop/main.js',
}));
writeFileSync(join(output, 'LEEME.txt'), 'WIE Desktop para Windows x64.\r\n' +
  'Instala Node.js 24.15 o posterior de la serie 24 en Program Files\\nodejs.\r\n' +
  'Ejecuta WIE Desktop.exe. Los datos se conservan en el perfil de usuario.\r\n' +
  'La distribución de WIE no tiene firma propia. Codex es opcional y requiere instalación y autenticación separadas.\r\n');
process.stdout.write(output + '\n');
