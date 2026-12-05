import { spawn, type ChildProcess } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { join } from 'node:path';
import { WieError } from '../model.js';
import type { DesktopMethod, Input, Result } from './contracts.js';
import type { DesktopService } from './service.js';

type Value<M extends DesktopMethod> = M extends 'copy' ? null : M extends 'saveReport' ? boolean : ReturnType<DesktopService['handlers'][M]>;
export type DesktopAPI = { [M in DesktopMethod]: (input: Input<M>) => Promise<Result<Value<M>>> };

type Request = { method: DesktopMethod; input: unknown } | { action: 'database'; path: string } |
  { action: 'importReport'; input: unknown; markdown: string };

export class BackendClient {
  readonly #child: ChildProcess;
  readonly #pending = new Map<number, (value: Result<unknown>) => void>();
  readonly #exited = Promise.withResolvers<void>();
  readonly #ready = Promise.withResolvers<Result<unknown>>();
  #id = 0;
  #stopping = false;

  constructor(node: string, root: string, repository: string) {
    const env = { ...process.env };
    delete env.NODE_OPTIONS;
    delete env.NODE_PATH;
    delete env.ELECTRON_RUN_AS_NODE;
    this.#child = spawn(node, [fileURLToPath(new URL('./backend.js', import.meta.url)), root, repository], {
      env, stdio: ['ignore', 'ignore', 'ignore', 'ipc'], windowsHide: true,
    });
    this.#child.on('message', (message: { id: number; result: Result<unknown> }) => {
      if (message.id === 0) this.#ready.resolve(message.result);
      else {
        this.#pending.get(message.id)?.(message.result);
        this.#pending.delete(message.id);
      }
    });
    const unavailable: Result<never> = { ok: false,
      error: { code: 'BACKEND_OFFLINE', message: 'No se pudo iniciar el motor Node 24.15+. Comprueba la distribución o vuelve a generar el paquete.' } };
    const ended = () => {
      this.#ready.resolve(unavailable);
      this.#exited.resolve();
      for (const settle of this.#pending.values()) settle(unavailable);
      this.#pending.clear();
    };
    this.#child.once('error', ended);
    this.#child.once('exit', ended);
  }

  async ready() {
    const ready = await Promise.race([this.#ready.promise, delay(10_000, undefined, { ref: false })]);
    if (!ready) throw new WieError('BACKEND_TIMEOUT', 'El proceso local no respondió.');
    if (!ready.ok) throw new WieError(ready.error.code, ready.error.message);
    return ready.value as { node: string; executable: string };
  }

  async request(request: Request) {
    const ready = await this.#ready.promise;
    if (!ready.ok) return ready;
    if (this.#stopping || !this.#child.connected) throw new WieError('BACKEND_OFFLINE', 'El proceso local se cerró.');
    if (this.#pending.size >= 16) throw new WieError('DESKTOP_BUSY', 'Hay demasiadas consultas locales en curso.');
    const id = ++this.#id;
    const operation = Promise.withResolvers<Result<unknown>>();
    this.#pending.set(id, operation.resolve);
    this.#child.send({ ...request, id }, error => {
      if (error) {
        this.#pending.delete(id);
        operation.resolve({ ok: false, error: { code: 'BACKEND_OFFLINE', message: 'Se perdió la conexión con el proceso local.' } });
      }
    });
    return operation.promise;
  }

  async shutdown() {
    if (this.#stopping) return;
    this.#stopping = true;
    if (this.#child.connected) this.#child.send({ action: 'shutdown' }, () => {});
    const ended = this.#exited.promise.then(() => true);
    if (await Promise.race([ended, delay(8_000, false, { ref: false })])) return;
    const pid = this.#child.pid;
    if (process.platform === 'win32' && pid && this.#child.exitCode === null && this.#child.signalCode === null) {
      const cleanup = spawn(join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'taskkill.exe'),
        ['/PID', String(pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
      const finished = new Promise<void>(resolve => {
        cleanup.once('error', () => resolve());
        cleanup.once('exit', () => resolve());
      });
      await Promise.race([finished, delay(2_000, undefined, { ref: false })]);
      cleanup.kill();
    }
    this.#child.kill();
    if (this.#child.connected) this.#child.disconnect();
    this.#child.unref();
  }
}
