import { spawnSync } from 'node:child_process';
import { basename, isAbsolute } from 'node:path';
import { z } from 'zod';

const [codex, mode, encoded, extra] = process.argv.slice(2);
if (!codex || !isAbsolute(codex) || basename(codex).toLowerCase() !== 'codex.exe' ||
    !encoded || encoded.length > 20_000 || extra || !(mode === 'verify' || mode === 'exec')) process.exit(2);
const launch = z.strictObject({
  config: z.string().max(10_000).startsWith('mcp_servers.wie_desktop='),
  prompt: z.string().max(4000),
}).safeParse(JSON.parse(Buffer.from(encoded, 'base64').toString('utf8')));
if (!launch.success) process.exit(2);
const args = mode === 'verify' ? ['mcp', 'get', 'wie_desktop'] : ['exec', '--sandbox', 'read-only', launch.data.prompt];
const result = spawnSync(codex, ['-c', launch.data.config, ...args], { stdio: 'inherit' });
if (result.error) process.stderr.write('No se pudo iniciar Codex CLI.\n');
process.exitCode = result.status ?? 1;
