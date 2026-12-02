import { EventEmitter } from 'node:events';
import type { CDPSession } from 'playwright';

// Playwright exposes the browser CDP session. Nested targets use its private pipe
// through the protocol's encapsulated messages, without a listening debugger port.
export class TargetChannel extends EventEmitter {
  #id = 0;
  #closed = false;
  readonly #pending = new Map<number, {
    resolve: (value: unknown) => void;
    reject: (error: Error) => void;
    timer: ReturnType<typeof setTimeout>;
  }>();

  constructor(private readonly root: CDPSession, private readonly sessionId: string) {
    super();
    this.setMaxListeners(20);
  }

  get network(): CDPSession {
    return this as unknown as CDPSession;
  }

  send(method: string, params?: object): Promise<unknown> {
    if (this.#closed) return Promise.reject(new Error('CDP_TARGET_CLOSED'));
    const id = ++this.#id;
    const message = JSON.stringify({ id, method, params });
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => this.#reject(id, 'CDP_TARGET_TIMEOUT'), 5000);
      this.#pending.set(id, { resolve, reject, timer });
      void this.root.send('Target.sendMessageToTarget', { sessionId: this.sessionId, message })
        .catch(() => this.#reject(id, 'CDP_TARGET_SEND'));
    });
  }

  #reject(id: number, reason: string): void {
    const operation = this.#pending.get(id);
    if (!operation) return;
    this.#pending.delete(id);
    clearTimeout(operation.timer);
    operation.reject(new Error(reason));
  }

  dispatch(message: string): void {
    const event = JSON.parse(message) as { id?: number; result?: unknown; error?: unknown; method?: string; params?: unknown };
    if (event.id !== undefined) {
      const operation = this.#pending.get(event.id);
      if (!operation) return;
      if (event.error) this.#reject(event.id, 'CDP_TARGET_COMMAND');
      else {
        this.#pending.delete(event.id);
        clearTimeout(operation.timer);
        operation.resolve(event.result);
      }
    } else if (event.method?.startsWith('Network.')) {
      this.emit(event.method, event.params);
    }
  }

  close(): void {
    this.#closed = true;
    for (const id of this.#pending.keys()) this.#reject(id, 'CDP_TARGET_CLOSED');
    this.emit('close');
    this.removeAllListeners();
  }
}
