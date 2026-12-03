import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const electron = createRequire(import.meta.url)('electron') as string;
const env = { ...process.env };
delete env.ELECTRON_RUN_AS_NODE;
delete env.NODE_OPTIONS;
const child = spawn(electron, [fileURLToPath(new URL('./main.js', import.meta.url)), '--wie-node=' + process.execPath],
  { env, stdio: 'inherit', windowsHide: true });
child.once('error', () => { process.stderr.write('No se pudo iniciar WIE Desktop.\n'); process.exitCode = 1; });
child.once('exit', code => { process.exitCode = code ?? 1; });
