import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { isAbsolute, join, relative, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '../..');
const dist = join(root, 'dist');
const version = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).version;
const name = process.env.WIE_PACKAGE_NAME ?? 'WIE-' + version + '-win-x64-portable';
if (!/^WIE-[a-zA-Z0-9.-]{1,80}$/.test(name)) throw new Error('Invalid WIE_PACKAGE_NAME.');
const portable = join(dist, name);
const compiler = process.env.WIE_MAKENSIS ?? join(dist, 'nsis-toolchain', 'nsis-3.12', 'makensis.exe');
if (!isAbsolute(compiler) || !existsSync(compiler)) throw new Error('Set WIE_MAKENSIS to the absolute path of NSIS 3.12 makensis.exe.');
if (!/^v?3\.12(?:\s|$)/.test(execFileSync(compiler, ['/VERSION'], { encoding: 'utf8', windowsHide: true }).trim())) {
  throw new Error('NSIS 3.12 is required.');
}
if (!existsSync(join(portable, 'resources', 'node', 'SHASUMS256.txt'))) throw new Error('Build the portable distribution with bundled Node first.');
const setupName = process.env.WIE_SETUP_NAME ?? 'WIE-' + version + '-win-x64-setup.exe';
if (!/^WIE-[a-zA-Z0-9.-]{1,80}\.exe$/.test(setupName)) throw new Error('Invalid WIE_SETUP_NAME.');
const output = join(dist, setupName);
if (existsSync(output)) throw new Error('Installer output already exists.');
const safe = path => {
  if (/["$\r\n]/.test(path)) throw new Error('Path contains an unsupported NSIS character.');
  return path;
};
const install = [];
const uninstall = [];
function addDirectory(path) {
  const subdirectory = safe(relative(portable, path));
  const destination = '$INSTDIR' + (subdirectory ? '\\' + subdirectory : '');
  install.push('SetOutPath "' + destination + '"');
  const children = readdirSync(path, { withFileTypes: true }).sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
  for (const entry of children) {
    if (entry.isDirectory()) continue;
    if (!entry.isFile()) throw new Error('Installer input must contain regular files and directories.');
    install.push('File "' + safe(join(path, entry.name)) + '"');
    uninstall.push('Delete "' + destination + '\\' + safe(entry.name) + '"');
  }
  for (const entry of children) if (entry.isDirectory()) addDirectory(join(path, entry.name));
  if (subdirectory) uninstall.push('RMDir "' + destination + '"');
}
addDirectory(portable);
const script = join(dist, 'wie-installer.nsi');
const template = readFileSync(join(import.meta.dirname, 'wie-installer.nsi'), 'utf8');
writeFileSync(script, '\uFEFF' + template
  .replace('@VERSION@', () => safe(version))
  .replace('@OUTPUT@', () => safe(output))
  .replace('@INSTALL@', () => install.join('\r\n'))
  .replace('@UNINSTALL@', () => uninstall.join('\r\n')));
execFileSync(compiler, ['/V2', script], { stdio: 'inherit', windowsHide: true });
console.log(output);
