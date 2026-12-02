import { javascriptKind } from '../analysis/javascript-media.js';
import { evidenceId, type RawEvidence } from '../model.js';
import { isJsonMime } from '../redaction/sanitize.js';
import type { CDPSession } from 'playwright';
import { networkOrigin } from './scope.js';
import { projectResponsePolicies, type ResponsePolicies } from './response-policies.js';
import type { CaptureWriter } from './writer.js';

const methods = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'CONNECT', 'TRACE']);

function deliveryOf(response: { fromServiceWorker?: boolean; fromDiskCache?: boolean; fromPrefetchCache?: boolean },
    previous?: RawEvidence['delivery']): NonNullable<RawEvidence['delivery']> {
  if (response.fromServiceWorker) return 'service_worker';
  if (response.fromDiskCache) return 'disk_cache';
  if (response.fromPrefetchCache) return 'prefetch';
  return previous ?? 'network';
}

interface HttpRequest {
  evidence: RawEvidence;
  bytes: number;
  headersReceived: boolean;
  declaredBytes?: number;
  firstHop: boolean;
  expectsExtra?: boolean;
  extraCookies?: { status: number; policies: ResponsePolicies['cookies'] };
}

function cookieExtra(request: HttpRequest, status: number, expectsExtra: boolean, delivery: RawEvidence['delivery']) {
  return request.firstHop && expectsExtra && delivery === 'network' && request.extraCookies?.status === status
    ? request.extraCookies.policies : undefined;
}

function textMime(mime: string): boolean {
  return mime.startsWith('text/') || isJsonMime(mime) || mime.endsWith('+xml') ||
    ['application/javascript', 'application/x-javascript', 'application/ecmascript', 'application/xml'].includes(mime);
}

function responseMime(value: string): string {
  const mime = value.toLowerCase().split(';', 1)[0]?.trim() ?? '';
  return /^[a-z0-9.+_-]{1,45}\/[a-z0-9.+_-]{1,60}$/.test(mime) ? mime : 'application/octet-stream';
}

export function observeHttp(client: CDPSession, writer: CaptureWriter, target: string,
    onObserved: (method: string, url: string, wallTime: number, target: string) => void): {
  stop(): void;
  drain(): Promise<void>;
} {
  const requests = new Map<string, HttpRequest>();
  type Read = { task: Promise<void>; done: () => void; cancel?: () => void };
  const reads = new Map<RawEvidence, Read>();
  let stopped = false;

  function storeBody(evidence: RawEvidence, body: string, base64Encoded: boolean, limit: number): void {
    if (!reads.has(evidence)) return;
    const bytes = Buffer.byteLength(body, base64Encoded ? 'base64' : 'utf8');
    if (bytes > limit) {
      evidence.state = 'body_limit';
      evidence.failure = 'BODY_CDP_BYTES';
      return;
    }
    evidence.body = base64Encoded ? Buffer.from(body, 'base64').toString('utf8') : body;
    if (Buffer.byteLength(evidence.body) > limit) {
      delete evidence.body;
      evidence.state = 'body_limit';
      evidence.failure = 'BODY_UTF8_BYTES';
      return;
    }
    evidence.state = bytes === 0 ? 'empty' : 'captured';
    delete evidence.failure;
  }

  function finishRead(evidence: RawEvidence): void {
    const read = reads.get(evidence);
    if (!read) return;
    reads.delete(evidence);
    read.cancel?.();
    writer.emit(evidence);
    read.done();
  }

  client.on('Network.requestWillBeSent', ({ requestId, request, type, redirectResponse, redirectHasExtraInfo, wallTime }) => {
    if (stopped) return;
    const previous = requests.get(requestId);
    if (previous) {
      requests.delete(requestId);
      if (redirectResponse && networkOrigin(redirectResponse.url) === networkOrigin(previous.evidence.url)) {
        const delivery = deliveryOf(redirectResponse, previous.evidence.delivery);
        const responsePolicies = projectResponsePolicies(redirectResponse.headers, { cookiesUnavailable: true });
        responsePolicies.cookies = cookieExtra(previous, redirectResponse.status, redirectHasExtraInfo, delivery) ??
          responsePolicies.cookies;
        writer.emit({ ...previous.evidence, status: redirectResponse.status,
          delivery, responsePolicies,
          mime: responseMime(redirectResponse.mimeType), state: 'redirect', failure: 'REDIRECT_BODY_OMITTED' });
      } else {
        writer.emit({ ...previous.evidence, state: 'interrupted' });
      }
    }
    const origin = networkOrigin(request.url);
    if (!origin || !writer.origins.has(origin)) {
      writer.stats.excludedHttp++;
      writer.omit('OUT_OF_SCOPE_HTTP');
      return;
    }
    if (requests.size >= writer.budgets.requests) {
      writer.stats.droppedRequests++;
      writer.omit('TARGET_REQUESTS');
      return;
    }
    onObserved(request.method, request.url, wallTime * 1000, target);
    requests.set(requestId, {
      bytes: 0, headersReceived: false, firstHop: !redirectResponse,
      evidence: {
        id: evidenceId(), type: 'http', url: request.url.length <= 8192 ? request.url : origin + '/%5BREDACTED%5D',
        time: new Date(wallTime * 1000).toISOString(), target,
        method: methods.has(request.method) ? request.method : 'OTHER',
        resource: type ?? 'Other', state: 'unavailable',
      },
    });
    writer.stats.peakRequests = Math.max(writer.stats.peakRequests ?? 0, requests.size);
  });

  client.on('Network.responseReceived', ({ requestId, response, type, hasExtraInfo }) => {
    const tracked = requests.get(requestId);
    if (!tracked) {
      const origin = networkOrigin(response.url);
      if (!stopped && origin && writer.origins.has(origin)) writer.omit('CDP_RESPONSE_WITHOUT_TRACKED_REQUEST');
      return;
    }
    if (networkOrigin(response.url) !== networkOrigin(tracked.evidence.url)) {
      requests.delete(requestId);
      writer.emit({ ...tracked.evidence, state: 'unavailable', failure: 'RESPONSE_ORIGIN_MISMATCH' });
      return;
    }
    tracked.headersReceived = true;
    tracked.expectsExtra = hasExtraInfo;
    tracked.evidence.delivery = deliveryOf(response, tracked.evidence.delivery);
    tracked.evidence.status = response.status;
    tracked.evidence.mime = responseMime(response.mimeType);
    tracked.evidence.resource = type;
    const policies = projectResponsePolicies(response.headers, { cookiesUnavailable: true });
    policies.cookies = cookieExtra(tracked, response.status, hasExtraInfo, tracked.evidence.delivery) ?? policies.cookies;
    tracked.evidence.responsePolicies = policies;
    for (const [name, value] of Object.entries(response.headers)) {
      if (name.toLowerCase() === 'content-length' && /^\d{1,15}$/.test(String(value))) {
        tracked.declaredBytes = Number(value);
        break;
      }
    }
  });

  client.on('Network.responseReceivedExtraInfo', ({ requestId, statusCode, headers }) => {
    const tracked = requests.get(requestId);
    // Redirect hops share an ID. Ignore extra metadata after the first hop to avoid borrowing another origin's cookies.
    if (!tracked?.firstHop || statusCode < 200 || tracked.extraCookies) return;
    tracked.extraCookies = { status: statusCode, policies: projectResponsePolicies(headers).cookies };
    const { evidence, expectsExtra } = tracked;
    const extra = evidence.status === undefined ? undefined : cookieExtra(tracked, evidence.status, Boolean(expectsExtra), evidence.delivery);
    if (extra && evidence.responsePolicies) evidence.responsePolicies.cookies = extra;
  });

  client.on('Network.requestServedFromCache', ({ requestId }) => {
    const tracked = requests.get(requestId);
    if (tracked && (!tracked.evidence.delivery || tracked.evidence.delivery === 'network')) {
      tracked.evidence.delivery = 'memory_cache';
    }
  });

  client.on('Network.dataReceived', ({ requestId, dataLength }) => {
    const tracked = requests.get(requestId);
    if (tracked) tracked.bytes += dataLength;
  });

  client.on('Network.loadingFinished', ({ requestId }) => {
    const tracked = requests.get(requestId);
    if (!tracked) return;
    requests.delete(requestId);
    const { evidence, bytes, declaredBytes } = tracked;
    const limit = writer.limit(evidence);
    if (bytes > 0) evidence.bytes = bytes;
    if (!tracked.headersReceived) {
      evidence.state = 'unavailable';
      evidence.failure = 'CDP_HEADERS_MISSING';
    }
    else if (evidence.method === 'HEAD' || [204, 205, 304].includes(evidence.status ?? 0)) evidence.state = 'empty';
    else if (!textMime(evidence.mime ?? '') && !javascriptKind(evidence)) evidence.state = 'non_text';
    else if (!limit) {
      evidence.state = 'policy_limit';
      evidence.failure = 'BODY_DISABLED_BY_POLICY';
    } else if (bytes > limit || (declaredBytes ?? 0) > limit) {
      evidence.state = 'body_limit';
      evidence.failure = bytes > limit ? 'BODY_DECODED_BYTES' : 'BODY_DECLARED_BYTES';
    } else if (bytes > writer.protocolBuffer) {
      evidence.state = 'read_limit';
      evidence.failure = 'TARGET_PROTOCOL_BYTES';
    } else if (!bytes) {
      evidence.state = declaredBytes === 0 ? 'empty' : 'not_measured';
      if (evidence.state === 'not_measured') {
        evidence.failure = evidence.delivery !== 'network' ? 'CACHE_OR_WORKER_BYTES_UNMEASURED' : 'NETWORK_BYTES_UNMEASURED';
      }
    } else if (bytes > writer.budgets.storageBytes - (writer.stats.storageBytes ?? 0)) {
      evidence.state = 'storage_limit';
      evidence.failure = 'SESSION_STORAGE_BODY';
    }
    else {
      const finished = Promise.withResolvers<void>();
      const read: Read = { task: finished.promise, done: finished.resolve };
      reads.set(evidence, read);
      evidence.failure = 'CDP_BODY_UNAVAILABLE';
      const cancel = writer.scheduleRead(bytes, release => {
        void client.send('Network.getResponseBody', { requestId })
          .then(({ body, base64Encoded }) => storeBody(evidence, body, base64Encoded, limit),
            () => { /* Keep the unavailable state. */ })
          .finally(() => {
            try { finishRead(evidence); } finally { release(); }
          });
      });
      if (typeof cancel === 'string') {
        evidence.state = 'read_limit';
        evidence.failure = cancel;
        finishRead(evidence);
      } else {
        read.cancel = cancel;
      }
      return;
    }
    writer.emit(evidence);
  });

  client.on('Network.loadingFailed', ({ requestId, errorText }) => {
    const tracked = requests.get(requestId);
    if (!tracked) return;
    requests.delete(requestId);
    writer.emit({ ...tracked.evidence, state: 'failed',
      ...(tracked.bytes ? { bytes: tracked.bytes } : {}),
      failure: /^net::ERR_[A-Z0-9_]{1,64}$/.test(errorText) ? errorText : 'NETWORK_FAILED' });
  });

  return {
    stop() {
      stopped = true;
      for (const { evidence, bytes } of requests.values()) {
        writer.emit({ ...evidence, state: 'interrupted', failure: 'REQUEST_OPEN_AT_SHUTDOWN', ...(bytes ? { bytes } : {}) });
      }
      requests.clear();
    },
    async drain() {
      if (reads.size === 0) return;
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        await Promise.race([Promise.all([...reads.values()].map(read => read.task)), new Promise<void>(resolve => {
          timer = setTimeout(resolve, writer.budgets.drainMs);
        })]);
      } finally {
        clearTimeout(timer);
        for (const evidence of reads.keys()) {
          evidence.failure = 'BODY_DRAIN_TIMEOUT';
          finishRead(evidence);
        }
      }
    },
  };
}
