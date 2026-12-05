import { Worker } from 'node:worker_threads';
import { WieError } from '../model.js';
import { failed, type Result } from './contracts.js';
import type { DesktopService } from './service.js';

type Target = ReturnType<DesktopService['analysisTarget']>;
type Method = 'comparison' | 'report';

export class LocalAnalysis {
  #worker: Worker | undefined;
  #database: string | undefined;
  #pending: { resolve: (result: Result<unknown>) => void; timer: NodeJS.Timeout } | undefined;

  get busy() { return this.#pending !== undefined; }

  run(target: Target, method: Method, input: unknown): Promise<Result<unknown>> {
    if (this.busy) throw new WieError('DESKTOP_BUSY', 'Ya hay un análisis en curso.');
    if (this.#database !== target.database) this.stop();
    if (!this.#worker) {
      const worker = new Worker(new URL('./local-analysis-worker.js', import.meta.url), { workerData: target });
      this.#worker = worker;
      this.#database = target.database;
      worker.on('message', (result: Result<unknown>) => {
        if (worker === this.#worker) this.#finish(result);
      });
      worker.on('error', () => {
        if (worker === this.#worker) this.stop('ANALYSIS_FAILURE');
      });
      worker.on('exit', () => {
        if (worker === this.#worker) this.stop('ANALYSIS_FAILURE');
      });
    }
    const job = Promise.withResolvers<Result<unknown>>();
    this.#pending = { resolve: job.resolve, timer: setTimeout(() => this.stop('ANALYSIS_TIMEOUT'), 45_000) };
    try { this.#worker.postMessage({ method, input }); }
    catch { this.stop('ANALYSIS_FAILURE'); }
    return job.promise;
  }

  stop(code = 'ANALYSIS_CANCELLED') {
    const active = this.busy;
    const worker = this.#worker;
    this.#worker = undefined;
    this.#database = undefined;
    if (worker) void worker.terminate().catch(() => {});
    this.#finish(failed(new WieError(code, code === 'ANALYSIS_CANCELLED' ? 'Análisis cancelado.' :
      code === 'ANALYSIS_TIMEOUT' ? 'El análisis superó 45 segundos. Reduce el alcance e inténtalo de nuevo.' :
        'El proceso de análisis local se cerró. Vuelve a intentarlo.')));
    return active;
  }

  #finish(result: Result<unknown>) {
    if (!this.#pending) return;
    const { timer, resolve } = this.#pending;
    this.#pending = undefined;
    clearTimeout(timer);
    resolve(result);
  }
}
