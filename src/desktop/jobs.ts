import { randomUUID } from 'node:crypto';
import { setImmediate } from 'node:timers/promises';
import { captureSession } from '../capture/session.js';
import { WieError } from '../model.js';
import type { EvidenceStore, Session } from '../storage/evidence-store.js';
import { failed, type Validated } from './contracts.js';

const batchSize = 64;
const maxPreparationMs = 45_000;

export interface Preparation {
  sessionId: string;
  javascriptPending: number;
  securityPending: number;
  securityIncomplete: boolean;
}

export interface Job {
  id: string;
  type: 'capture' | 'prepare';
  phase: 'opening' | 'recording' | 'stopping' | 'preparing' | 'complete' | 'limited' | 'cancelled' | 'failed';
  sessionId?: string;
  capture?: Session;
  batches: number;
  elapsedMs: number;
  analysisMs?: number;
  preparation: Preparation[];
  reason?: string;
}

export class DesktopJobs {
  #job: Job | null = null;
  #running: Promise<void> | undefined;
  #cancel: AbortController | undefined;
  #finish: AbortController | undefined;

  get current(): Job | null { return this.#job; }
  get busy(): boolean { return this.#running !== undefined; }

  ensureIdle() {
    if (this.busy) throw new WieError('JOB_BUSY', 'Espera a que termine el trabajo en curso.');
  }

  capture(open: () => EvidenceStore, input: Validated<'capture'>) {
    return this.#start('capture', async (store, job, cancel, finish) => {
      job.capture = await captureSession(store, {
        url: input.url, origins: input.origins, budgets: input.budgets, signal: cancel.signal, stopSignal: finish.signal,
        ...(input.durationMs !== undefined ? { durationMs: input.durationMs } : {}),
        onProgress(session, ready) {
          job.capture = session;
          job.sessionId = session.id;
          if (ready && job.phase === 'opening') job.phase = 'recording';
        },
      });
      if (job.capture.status === 'complete' && !cancel.signal.aborted) {
        await this.#prepare(store, job, [job.capture], input.batches, cancel.signal);
      } else if (cancel.signal.aborted) job.phase = 'cancelled';
      else {
        job.phase = 'limited';
        job.reason = job.capture.stats?.stopReason ?? 'captura_interrumpida';
      }
    }, open);
  }

  prepare(open: () => EvidenceStore, sessions: Session[], limit: number) {
    if (sessions.some(session => session.status !== 'complete')) {
      throw new WieError('SESSION_INCOMPLETE', 'Selecciona sesiones de captura finalizadas.');
    }
    return this.#start('prepare', (store, job, cancel) => this.#prepare(store, job, sessions, limit, cancel.signal), open);
  }

  stop(jobId: string, cancel: boolean) {
    const job = this.#job;
    if (!job || job.id !== jobId || !this.busy) throw new WieError('JOB_NOT_RUNNING', 'El trabajo ya ha terminado.');
    if (!cancel && job.phase !== 'recording' && job.phase !== 'opening') {
      throw new WieError('JOB_NOT_RECORDING', 'Solo se puede finalizar una captura abierta.');
    }
    job.phase = 'stopping';
    if (cancel) this.#cancel?.abort(); else this.#finish?.abort();
    return job;
  }

  async shutdown() {
    this.#cancel?.abort();
    await this.#running;
  }

  #start(type: Job['type'], run: (store: EvidenceStore, job: Job, cancel: AbortController, finish: AbortController) => Promise<void>,
      open: () => EvidenceStore) {
    this.ensureIdle();
    const job: Job = { id: randomUUID(), type, phase: type === 'capture' ? 'opening' : 'preparing',
      batches: 0, elapsedMs: 0, preparation: [] };
    this.#job = job;
    const cancel = this.#cancel = new AbortController();
    const finish = this.#finish = new AbortController();
    const started = performance.now();
    this.#running = (async () => {
      let store: EvidenceStore | undefined;
      try {
        await setImmediate();
        store = open();
        await run(store, job, cancel, finish);
      } catch (error) {
        if (store && job.sessionId) job.capture = store.session(job.sessionId);
        const failure = failed(error);
        job.phase = cancel.signal.aborted ? 'cancelled' : 'failed';
        if (!failure.ok) job.reason = failure.error.code + ' · ' + failure.error.message;
      } finally {
        try { store?.close(); }
        finally {
          job.elapsedMs = Math.round(performance.now() - started);
          this.#running = undefined;
        }
      }
    })();
    return job;
  }

  async #prepare(store: EvidenceStore, job: Job, sessions: Session[], limit: number, signal: AbortSignal) {
    job.phase = 'preparing';
    const start = performance.now();
    job.analysisMs = 0;
    job.preparation = sessions.map(session => {
      const security = store.security.coverage(session);
      return { sessionId: session.id, javascriptPending: store.javascript.summary(session.id).pending,
        securityPending: security.pending, securityIncomplete: security.incomplete };
    });
    // security.analyze first advances the existing JavaScript pass, then the contiguous security cursor.
    for (const [index, session] of sessions.entries()) {
      const counts = job.preparation[index]!;
      let pending = counts.javascriptPending + counts.securityPending;
      while (pending > 0) {
        if (signal.aborted) { job.phase = 'cancelled'; return; }
        if (job.batches >= limit || performance.now() - start >= maxPreparationMs) {
          job.phase = 'limited';
          job.reason = job.batches >= limit ? 'Límite de lotes alcanzado' : 'Límite de 45 s comprobado entre lotes';
          return;
        }
        job.sessionId = session.id;
        const result = store.security.analyze(session, batchSize);
        job.batches++;
        job.analysisMs = Math.round(performance.now() - start);
        counts.javascriptPending = result.javascriptPending;
        counts.securityPending = result.pending;
        counts.securityIncomplete = result.incomplete;
        const now = counts.javascriptPending + counts.securityPending;
        if (now >= pending) {
          job.phase = 'limited';
          job.reason = 'El analizador no avanzó en el último lote';
          return;
        }
        pending = now;
        await setImmediate();
      }
    }
    job.phase = signal.aborted ? 'cancelled' : 'complete';
  }
}
