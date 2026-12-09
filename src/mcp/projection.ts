import { createHmac, randomBytes } from 'node:crypto';
import { clientSecuritySignals, observationKinds, type ObservationKind } from '../analysis/javascript.js';
import { labSecurityCode, securityRules, type SecurityRuleId } from '../analysis/security.js';
import { evidenceTypes } from '../model.js';
import type { EvidenceRow } from '../storage/evidence-store.js';

export const idPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
export const structuralPath = /^\$(?:\.[A-Za-z_$][\w$]*|\[\])*$/;
export const reviewedName = /^[A-Za-z_$][A-Za-z0-9_$.-]{0,31}$/;
export const states = ['captured', 'empty', 'body_limit', 'non_text', 'not_measured', 'unavailable', 'read_limit',
  'invalid_json', 'redirect', 'failed', 'interrupted', 'metadata', 'binary', 'storage_limit', 'policy_limit'] as const;
export const ruleIds = Object.keys(securityRules) as SecurityRuleId[];
const statuses = ['running', 'complete', 'interrupted', 'failed'] as const;
const methods = ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE', 'CONNECT', 'TRACE', 'WS'] as const;
const mimeTypes = ['text/html', 'text/plain', 'text/css', 'application/json', 'application/javascript', 'text/javascript',
  'application/wasm', 'application/xml', 'text/xml', 'image/png', 'image/jpeg', 'image/svg+xml'] as const;
const targets = ['page', 'popup', 'iframe', 'worker', 'shared_worker', 'service_worker', 'popup_context', 'service_worker_context'] as const;
const deliveries = ['network', 'disk_cache', 'memory_cache', 'prefetch', 'service_worker'] as const;
const names = new Set([
  'api', 'catalog', 'config', 'configuration', 'settings', 'options', 'featureFlags', 'feature_flags', 'compare',
  'flags', 'features', 'enabled', 'disabled', 'metrics', 'sessionTimeout', 'tokenCount', 'status', 'version',
  'items', 'results', 'data', 'payload', 'total', 'count', 'limit', 'price', 'currency', 'amount', 'quantity',
  'runtimeConfig', 'environment', 'tier', 'obsolete', 'fresh', 'deep-config', 'nested', 'schema', 'repeat',
  'phase02', 'phase02.js', 'phase02-large.js', 'phase04', 'insecure.js', 'secure.js', 'leaky-data', 'private-data',
]);
const omissions = new Set([
  ...states.map(value => value.toUpperCase()), 'BODY_CDP_BYTES', 'BODY_DECLARED_BYTES', 'BODY_DECODED_BYTES',
  'BODY_DISABLED_BY_POLICY', 'BODY_DRAIN_TIMEOUT', 'BODY_INPUT_BYTES', 'BODY_SANITIZED_BYTES', 'BODY_UTF8_BYTES',
  'BROWSER_DISCONNECTED', 'CACHE_OR_WORKER_BYTES_UNMEASURED', 'CDP_BODY_UNAVAILABLE', 'CDP_HEADERS_MISSING',
  'CDP_RESPONSE_WITHOUT_TRACKED_REQUEST', 'CONCURRENT_READS', 'CONTEXT_FALLBACK_CAPACITY', 'CONTEXT_METADATA_ONLY',
  'CONTEXT_REQUEST_FAILED', 'CONTEXT_REQUEST_OPEN', 'INFLIGHT_BYTES', 'INITIAL_NAVIGATION_FAILED', 'JSON_PARSE_FAILED',
  'NETWORK_BYTES_UNMEASURED', 'NETWORK_FAILED', 'OUT_OF_SCOPE_CONTEXT_FALLBACK', 'OUT_OF_SCOPE_HTTP',
  'OUT_OF_SCOPE_WEBSOCKET', 'READ_QUEUE_FULL', 'REDIRECT_BODY_OMITTED', 'REQUEST_OPEN_AT_SHUTDOWN',
  'RESPONSE_ORIGIN_MISMATCH', 'SESSION_RECORDS', 'SESSION_STORAGE_BODY', 'SESSION_STORAGE_RECORD', 'SOCKET_FRAMES',
  'SOCKET_PARENT_OMITTED', 'TARGET_DISCOVERY_UNAVAILABLE', 'TARGET_INITIAL_ATTACH', 'TARGET_PROTOCOL_BYTES',
  'TARGET_REQUESTS', 'TARGET_SOCKETS', 'WEBSOCKET_CONTROL_OR_CONTINUATION', 'WEBSOCKET_ERROR',
  ...targets.flatMap(target => ['SESSION_TARGETS_' + target.toUpperCase(), 'TARGET_ATTACH_' + target.toUpperCase()]),
  ...states.map(value => 'JS_BODY_' + value.toUpperCase()), 'JS_ANALYSIS_BYTES', 'JS_ANALYSIS_REVISION_PENDING',
  'JS_AST_LIMIT', 'JS_COMMENT_LIMIT', 'JS_INPUT_ALTERED', 'JS_LEGACY_REDACTION', 'JS_OBSERVATION_LIMIT', 'JS_PARSE_FAILED',
  'JS_SANITIZE_BYTES', 'JS_SANITIZE_NODE_LIMIT', 'SOURCE_CONTENT_MISSING', 'SOURCEMAP_ANALYSIS_BYTES',
  'SOURCEMAP_NO_SOURCES_CONTENT', 'SOURCEMAP_NOT_CAPTURED', 'SOURCEMAP_PARSE_FAILED', 'SOURCEMAP_REFERENCE_UNSUPPORTED',
  'SOURCEMAP_SANITIZE_BYTES', 'SOURCEMAP_SOURCE_LIMIT', 'SOURCEMAP_UNSUPPORTED', 'STRUCTURE_PARTIAL',
  'REDACTION_DIAGNOSTICS_PARTIAL', 'CONTENT_UNAVAILABLE', 'JAVASCRIPT_PARTIAL', 'HTTP_RESPONSE_UNOBSERVED',
  'HTTP_POLICIES_UNAVAILABLE', 'HTTP_POLICIES_PARTIAL', 'HTTP_POLICIES_UNINTERPRETED',
]);
const labCodes = new Set(['LAB_JS_OVER_1_MIB', 'LAB_JSON_OVER_1_MIB', 'LAB_FEATURE_FLAG_BEFORE',
  'LAB_FEATURE_FLAG_AFTER', ...ruleIds.map(labSecurityCode)]);

export function choice<T extends string>(values: readonly T[], value: unknown): T | null {
  return values.find(entry => value === entry) ?? null;
}

export function safeId(value: string): string {
  if (!idPattern.test(value)) throw new Error('Invalid stored identifier');
  return value;
}

export function status(value: unknown) { return choice(statuses, value); }
export function target(value: unknown) { return choice(targets, value); }
export function delivery(value: unknown) { return choice(deliveries, value); }
export function issue(value: string) { return omissions.has(value) ? value : 'OTHER_OMISSION'; }
export function position(value: unknown): number | null {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null;
}

export function issueCounts(entries: Iterable<readonly [string, number]>) {
  const counts = new Map<string, number>();
  for (const [raw, count] of entries) {
    if (!Number.isSafeInteger(count) || count <= 0) continue;
    const code = issue(raw);
    counts.set(code, (counts.get(code) ?? 0) + count);
  }
  return [...counts].sort(([a], [b]) => a.localeCompare(b)).map(([code, count]) => ({ code, count }));
}

export function labProof(row: { evidenceId: string; code: string }) {
  return { evidenceId: safeId(row.evidenceId), code: labCodes.has(row.code) ? row.code : 'UNRECOGNIZED_LAB_CODE',
    category: labCodes.has(row.code) ? 'laboratory_verified_detection' : 'unclassified',
    confidence: labCodes.has(row.code) ? 'high' : 'unknown' };
}

export class Projection {
  readonly #key = randomBytes(32);
  readonly #names: ReadonlySet<string>;
  readonly #fieldPaths = new Map<string, { raw: string; evidenceId?: string }>();

  constructor(reviewed: readonly string[]) { this.#names = new Set([...names, ...reviewed]); }

  ref(domain: string, value: string): string {
    return createHmac('sha256', this.#key).update(domain + '\0').update(value).digest('hex').slice(0, 32);
  }

  field(raw: string, reviewedEvidence?: string) {
    const fieldRef = this.ref(reviewedEvidence ? 'field:' + reviewedEvidence : 'field', raw);
    if (raw.length <= 1024 && this.#fieldPaths.size < 8192) {
      this.#fieldPaths.set(fieldRef, { raw, ...(reviewedEvidence ? { evidenceId: reviewedEvidence } : {}) });
    }
    const path = reviewedEvidence ? raw : raw.length <= 160 && structuralPath.test(raw)
      ? raw.replace(/\.([\w$]+)/g, (_, name: string) => this.#names.has(name) ? '.' + name : '.<hidden>') : null;
    return { fieldRef, path };
  }

  fieldPath(ref: string, evidenceId?: string): string | undefined {
    const field = this.#fieldPaths.get(ref);
    return field && (!field.evidenceId || field.evidenceId === evidenceId) ? field.raw : undefined;
  }

  endpoint(raw: string, reviewedRoute?: string) {
    const split = raw.indexOf(' ');
    const url = split < 0 ? null : URL.parse(raw.slice(split + 1));
    return { endpointRef: this.ref('endpoint', raw), method: choice(methods, raw.slice(0, split)),
      originRef: url ? this.ref('origin', url.origin) : null, route: reviewedRoute ?? (url ? this.#route(url.pathname) : null) };
  }

  #route(pathname: string): string | null {
    if (pathname.length > 160) return null;
    const segments = pathname.split('/');
    if (segments.length > 12) return null;
    return segments.map(segment => !segment || this.#names.has(segment) ? segment : ':hidden').join('/');
  }

  #symbol(label: string): string | null {
    if (label.length > 120) return null;
    const operator = /^(?:===|!==|==|!=|<=|>=|>>>|>>|<<|\*\*|\+\+|--|[<>+*/%&|^~-]|in|instanceof) · /.exec(label)?.[0] ?? '';
    const symbols = label.slice(operator.length).split(/(, | → )/u);
    if (symbols.some((entry, index) => index % 2 === 0 && !/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$/.test(entry))) return null;
    return operator + symbols.map((entry, index) => index % 2 ? entry :
      entry.split('.').map(name => this.#names.has(name) ? name : '<hidden>').join('.')).join('');
  }

  label(kind: ObservationKind, raw: string) {
    const labelRef = this.ref('label:' + kind, kind === 'feature_flag' ? raw.split(' = ', 1)[0] ?? '' : raw);
    let label: string | null = null;
    if (kind === 'client_security') label = choice(clientSecuritySignals, raw);
    else if (kind === 'endpoint_literal' || kind === 'source_map') {
      const url = URL.parse(raw, 'http://wie.invalid');
      label = url ? this.#route(url.pathname) : null;
    } else if (kind !== 'module') {
      label = this.#symbol(kind === 'feature_flag' ? raw.split(' = ', 1)[0] ?? '' : raw);
    }
    return { label, labelRef };
  }

  evidence(row: EvidenceRow, reviewedRoute?: string) {
    return { evidenceId: safeId(row.id), type: choice(evidenceTypes, row.type), state: choice(states, row.state),
      status: row.status !== null && Number.isInteger(row.status) && row.status >= 100 && row.status <= 599 ? row.status : null,
      mime: choice(mimeTypes, row.mime), target: target(row.target), delivery: delivery(row.delivery),
      endpoint: row.endpoint === null ? null : this.endpoint(row.endpoint, reviewedRoute),
      fieldsLimited: Boolean(row.fields_limited), bodyTruncated: Boolean(row.truncated),
      category: 'direct_observation', confidence: 'high' };
  }

  observationKind(value: unknown) { return choice(observationKinds, value); }
}
