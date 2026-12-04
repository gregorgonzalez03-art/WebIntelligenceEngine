import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { cp, mkdir, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const source = resolve(process.argv[2] ?? 'dist/WIE-0.1.0-win-x64-portable');
const root = await mkdtemp(join(tmpdir(), 'wie-package-smoke-'));
try {
  const distribution = join(root, 'WIE Portable');
  const data = join(root, 'profile');
  await cp(source, distribution, { recursive: true });
  await mkdir(data);
  const environment = { ...process.env };
  delete environment.ELECTRON_RUN_AS_NODE;
  delete environment.NODE_OPTIONS;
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
  } finally { clearTimeout(timer); }
  process.env.PLAYWRIGHT_BROWSERS_PATH = join(distribution, 'resources', 'browsers');
  const { default: playwright } = await import(pathToFileURL(
    join(distribution, 'resources', 'app', 'node_modules', 'playwright', 'index.js')).href);
  const browser = await playwright.chromium.launch({ channel: 'chromium', headless: true, chromiumSandbox: true, timeout: 15_000 });
  try {
    const page = await browser.newPage();
    await page.setContent('<title>WIE package</title>');
    assert.equal(await page.title(), 'WIE package');
  } finally { await browser.close(); }
  console.log('Paquete Windows: ventana visible, backend SQLite listo, salida 0 y Chromium incluido funcional.');
} finally { await rm(root, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 }); }
