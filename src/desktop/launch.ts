import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

const electron = createRequire(import.meta.url)('electron') as string;
const env = { ...process.env };
delete env.ELECTRON_RUN_AS_NODE;
delete env.NODE_OPTIONS;
const smokeRoot = process.argv.includes('--smoke') ? await mkdtemp(join(tmpdir(), 'wie-normal-launch-')) : undefined;
const child = spawn(electron, [fileURLToPath(new URL('./main.js', import.meta.url)), '--wie-node=' + process.execPath,
  ...(smokeRoot ? ['--wie-smoke=' + smokeRoot] : [])], { env, stdio: 'inherit' });
const watchdog = smokeRoot ? setTimeout(() => {
  process.stderr.write('WIE Desktop: SMOKE_TIMEOUT\n');
  child.kill();
}, 30_000) : undefined;
try {
  process.exitCode = await new Promise<number>(resolve => {
    child.once('error', () => { process.stderr.write('No se pudo iniciar WIE Desktop.\n'); resolve(1); });
    child.once('exit', code => resolve(code ?? 1));
  });
} finally {
  clearTimeout(watchdog);
  if (smokeRoot) await rm(smokeRoot, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
}
