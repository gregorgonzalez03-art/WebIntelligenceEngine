import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { cp, mkdir, mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, normalize, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';

async function launch(distribution, data, root) {
  const environment = { ...process.env };
  delete environment.ELECTRON_RUN_AS_NODE;
  delete environment.NODE_OPTIONS;
  for (const key of Object.keys(environment)) if (key.toLowerCase() === 'path') delete environment[key];
  environment.Path = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32');
  const child = spawn(join(distribution, 'WIE Desktop.exe'), ['--wie-smoke=' + data],
    { cwd: root, env: environment, stdio: ['ignore', 'pipe', 'inherit'] });
  const timer = setTimeout(() => child.kill(), 30_000);
  let stdout = '';
  child.stdout.setEncoding('utf8').on('data', chunk => { stdout = (stdout + chunk).slice(-4096); });
  try {
    const code = await new Promise((resolve, reject) => {
      child.once('error', reject);
      child.once('close', resolve);
    });
    assert.equal(code, 0);
    assert.match(stdout, /WINDOW_VISIBLE/);
    const runtime = JSON.parse(stdout.split(/\r?\n/).find(line => line.startsWith('{')) ?? '{}');
    assert.equal(runtime.node, '24.15.0');
    assert.equal(normalize(runtime.executable).toLowerCase(), join(distribution, 'resources', 'node', 'node.exe').toLowerCase());
  } finally { clearTimeout(timer); }
}

async function browserSmoke(distribution) {
  process.env.PLAYWRIGHT_BROWSERS_PATH = join(distribution, 'resources', 'browsers');
  const { default: playwright } = await import(pathToFileURL(
    join(distribution, 'resources', 'app', 'node_modules', 'playwright', 'index.js')).href);
  const browser = await playwright.chromium.launch({ channel: 'chromium', headless: true, chromiumSandbox: true, timeout: 15_000 });
  try {
    const page = await browser.newPage();
    await page.setContent('<title>WIE package</title>');
    assert.equal(await page.title(), 'WIE package');
  } finally { await browser.close(); }
}

const installed = process.argv[2] === '--installer';
const source = resolve(process.argv[installed ? 3 : 2] ?? 'dist/WIE-0.1.0-win-x64-portable');
const root = await mkdtemp(join(tmpdir(), 'wie-package-smoke-'));
const distribution = join(root, installed ? 'WIE Installed' : 'WIE Portable');
const data = join(root, 'profile');
const uninstaller = join(distribution, 'Uninstall WIE.exe');
const key = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\WIE Desktop';
const reg = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'reg.exe');
const registered = () => spawnSync(reg, ['query', key], { windowsHide: true, stdio: 'ignore' }).status === 0;
const exists = async path => stat(path).then(() => true, () => false);
let installAttempted = false;
async function removeInstalled() {
  if (!installAttempted) return;
  if (await exists(uninstaller)) {
    execFileSync(uninstaller, ['/S'], { windowsHide: true, timeout: 30_000 });
    const deadline = Date.now() + 30_000;
    while ((registered() || await exists(join(distribution, 'WIE Desktop.exe'))) && Date.now() < deadline) {
      await delay(150);
    }
  }
  assert.equal(registered(), false);
  assert.equal(await exists(join(distribution, 'WIE Desktop.exe')), false);
  installAttempted = false;
}
try {
  await mkdir(data);
  if (installed) {
    assert.equal(registered(), false, 'Use a Windows profile without an existing WIE installation.');
    const install = () => {
      installAttempted = true;
      execFileSync(source, ['/S', '/D=' + distribution], {
        windowsHide: true, windowsVerbatimArguments: true, timeout: 90_000,
      });
      assert.equal(registered(), true);
    };
    install();
    await launch(distribution, data, root);
    const db = join(data, 'evidence.sqlite');
    const first = await readFile(db);
    install();
    assert.deepEqual(await readFile(db), first);
    await launch(distribution, data, root);
    await browserSmoke(distribution);
    await removeInstalled();
    assert.deepEqual(await readFile(db), first);
    console.log('Instalador: instalación, actualización sobre sí misma, ventana visible, Node incluido y desinstalación con datos preservados.');
  } else {
    await cp(source, distribution, { recursive: true });
    await launch(distribution, data, root);
    await browserSmoke(distribution);
    console.log('Portable: ventana visible, Node 24.15.0 incluido y comprobado sin Node en PATH, SQLite listo, salida 0 y Chromium funcional.');
  }
} finally {
  try { await removeInstalled(); }
  finally { await rm(root, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 }); }
}
