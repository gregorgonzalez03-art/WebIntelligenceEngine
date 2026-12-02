import type { BrowserContext, Request } from 'playwright';
import { evidenceId, type RawEvidence } from '../model.js';
import { digest } from '../analysis/structure.js';
import { networkOrigin } from './scope.js';
import { projectResponsePolicies } from './response-policies.js';
import type { CaptureWriter } from './writer.js';

export function supplement(context: BrowserContext, writer: CaptureWriter) {
  type Candidate = { item: RawEvidence; started: number; key: string };
  const pending = new Map<Request, Candidate>();
  const finished: Candidate[] = [];
  const observed = new Map<string, number[]>();
  let observedCount = 0;
  let closed = false;
  const windowMs = 750;
  const limit = writer.budgets.requests * writer.budgets.targets;
  const keyOf = (method: string, url: string, worker: boolean) => digest(JSON.stringify([method, url, worker]));

  context.on('request', request => {
    if (closed) return;
    const worker = Boolean(request.serviceWorker());
    if (!worker) {
      if (!request.isNavigationRequest()) return;
      try {
        request.frame();
        return;
      } catch {
        // The context can see a popup navigation before its frame is available.
      }
    }
    const url = request.url();
    const origin = networkOrigin(url);
    if (!origin || !writer.origins.has(origin)) {
      writer.omit('OUT_OF_SCOPE_CONTEXT_FALLBACK');
      return;
    }
    if (pending.size + finished.length >= limit) {
      writer.omit('CONTEXT_FALLBACK_CAPACITY');
      return;
    }
    const started = Date.now();
    const method = request.method();
    const key = keyOf(method, url, worker);
    pending.set(request, { key, started, item: {
      id: evidenceId(), time: new Date(started).toISOString(), type: 'http', method: /^[A-Z]{1,12}$/.test(method) ? method : 'OTHER',
      url: url.length <= 8192 ? url : origin + '/%5BREDACTED%5D',
      resource: request.resourceType(), target: worker ? 'service_worker_context' : 'popup_context',
      state: 'not_measured', failure: 'CONTEXT_METADATA_ONLY',
    } });
  });

  context.on('response', response => {
    const candidate = pending.get(response.request());
    if (!candidate) return;
    candidate.item.status = response.status();
    candidate.item.responsePolicies = projectResponsePolicies(response.headers(), { missingUnavailable: true });
    if (response.fromServiceWorker()) candidate.item.delivery = 'service_worker';
  });

  function finish(request: Request, failed: boolean): void {
    const candidate = pending.get(request);
    if (!candidate) return;
    pending.delete(request);
    if (failed) {
      candidate.item.state = 'failed';
      candidate.item.failure = 'CONTEXT_REQUEST_FAILED';
    }
    finished.push(candidate);
  }

  context.on('requestfinished', request => finish(request, false));
  context.on('requestfailed', request => finish(request, true));

  return {
    observe(method: string, url: string, wallTime: number, target: string) {
      if (observedCount >= writer.budgets.records + limit) return;
      const key = keyOf(method, url, target === 'service_worker');
      const times = observed.get(key) ?? [];
      times.push(wallTime);
      observed.set(key, times);
      observedCount++;
    },
    close() {
      closed = true;
      for (const candidate of pending.values()) {
        candidate.item.state = 'interrupted';
        candidate.item.failure = 'CONTEXT_REQUEST_OPEN';
        finished.push(candidate);
      }
      pending.clear();
      for (const { item, key, started } of finished) {
        const matches = observed.get(key);
        const index = matches?.findIndex(time => Math.abs(time - started) <= windowMs) ?? -1;
        if (index >= 0) matches?.splice(index, 1);
        else writer.emit(item);
      }
      observed.clear();
      finished.length = 0;
    },
  };
}
