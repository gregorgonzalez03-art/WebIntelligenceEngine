import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const electron = createRequire(import.meta.url)('electron') as string;
const root = await mkdtemp(join(tmpdir(), 'wie-desktop-smoke-'));
try {
  const env: NodeJS.ProcessEnv = { ...process.env, WIE_SMOKE_NODE: process.execPath, WIE_SMOKE_ROOT: root,
    WIE_SMOKE_VERIFY_CODEX: process.argv.includes('--verify-codex') ? '1' : '0' };
  delete env.ELECTRON_RUN_AS_NODE;
  const child = spawn(electron, [fileURLToPath(new URL('./desktop-smoke.js', import.meta.url))], { env, stdio: 'inherit', windowsHide: true });
  const watchdog = setTimeout(() => {
    process.stderr.write('Electron did not finish the smoke test within 75 seconds.\n');
    child.kill();
  }, 75_000);
  process.exitCode = await new Promise<number>(resolve => {
    child.once('error', () => resolve(1));
    child.once('exit', code => resolve(code ?? 1));
  });
  clearTimeout(watchdog);
} finally { await rm(root, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 }); }
