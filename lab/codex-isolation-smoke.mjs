import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';

const codex = process.argv[2];
if (!codex || !isAbsolute(codex)) throw new Error('Supply the absolute path to codex.exe.');
const root = await mkdtemp(join(tmpdir(), 'wie-codex-isolation-'));
try {
  const work = join(root, 'selected');
  const isolatedConfig = join(root, 'config');
  const denied = join(root, 'outside');
  for (const dir of [work, isolatedConfig, denied]) await mkdir(dir);
  await writeFile(join(work, 'allowed.txt'), 'allowed fixture');
  await writeFile(join(denied, 'denied.txt'), 'outside fixture');
  const probe = join(work, 'probe.cjs');
  await writeFile(probe, "const fs = require('node:fs'); const read = p => { try { fs.readFileSync(p); return 'read'; } catch (e) { return e.code; } }; " +
    "console.log(JSON.stringify({ allowed: read(process.argv[2]), outside: read(process.argv[3]) }));");
  await writeFile(join(isolatedConfig, 'config.toml'), [
    'default_permissions = "wie_probe"',
    '[windows]', 'sandbox = "unelevated"',
    '[permissions.wie_probe.filesystem]', '":minimal" = "read"',
    JSON.stringify(work) + ' = "read"', JSON.stringify(denied) + ' = "deny"',
    '[permissions.wie_probe.network]', 'enabled = false',
  ].join('\n'));
  const env = { ...process.env, CODEX_HOME: isolatedConfig };
  for (const key of ['OPENAI_API_KEY', 'CODEX_API_KEY', 'NODE_OPTIONS', 'NODE_PATH']) delete env[key];
  const outcome = spawnSync(codex, ['sandbox', '--permission-profile', 'wie_probe', '--cd', work, '--',
    process.execPath, probe, join(work, 'allowed.txt'), join(denied, 'denied.txt')], {
    cwd: work, env, windowsHide: true, timeout: 12_000, maxBuffer: 64 * 1024, encoding: 'utf8',
  });
  console.log(JSON.stringify({ exit: outcome.status, executionError: outcome.error?.code ?? null,
    stdout: outcome.stdout?.trim(), stderr: outcome.stderr?.trim() }));
} finally { await rm(root, { recursive: true, force: true, maxRetries: 4, retryDelay: 150 }); }
