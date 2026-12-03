import { z } from 'zod';
import { WieError } from '../model.js';
import type { EvidenceStore } from '../storage/evidence-store.js';
import { idPattern, structuralPath } from './projection.js';

const context = /^(?:api|config|configuration|runtimeConfig|settings|options|features|featureFlags|feature_flags|flags|catalog|items|metrics|data|payload|results|schema|nested|compare|environment)$/;
const scalarName = /^(?:enabled|disabled|active|visible|count|total|limit|quantity|version|sessionTimeout|retryCount|timeoutMs|maxItems|minItems|price|amount|weight)$/;
const structuralName = /^(?:[a-z]{2,16}(?:Enabled|Disabled|Limit|Count|Timeout|Mode|Flags|Settings|Config|Options)|[a-z]{2,16}_(?:enabled|disabled|limit|count|timeout|mode|flags|settings|config|options))$/;
const sensitive = /(?:person|user|member|employee|contact|profile|client|device|customer|account|session(?!Timeout$)|auth|password|passwd|credential|secret|cookie|token|email|phone|address|birth|name|passport|ssn|card|bank|payment|identifier|uuid|hash|signature|private|key|ipAddress)/i;
const id = z.string().regex(idPattern);
export const reviewSelection = z.strictObject({
  sessionId: id, evidenceId: id, path: z.string().max(160).regex(structuralPath),
  kind: z.enum(['name', 'scalar']),
});
export const disclosure = reviewSelection.extend({
  value: z.union([z.boolean(), z.number().min(-1e6).max(1e6)]).optional(),
});
export type ReviewSelection = z.infer<typeof reviewSelection>;
export type Disclosure = z.infer<typeof disclosure>;

function leaf(path: string): string | undefined {
  if (path.length > 160 || !structuralPath.test(path)) return undefined;
  const parts = path.slice(2).split('.').map(part => part.replace(/(?:\[\])+$/, ''));
  if (parts.length > 8 || !parts.every(part => !sensitive.test(part) &&
      (context.test(part) || scalarName.test(part) || structuralName.test(part)))) return undefined;
  return parts.at(-1);
}

export function reviewCandidates(store: EvidenceStore, sessionId: string, evidenceId: string): Disclosure[] {
  const [row] = store.search({ sessionId, id: evidenceId, limit: 1 });
  if (!row) throw new WieError('EVIDENCE_NOT_FOUND', 'La evidencia no pertenece a esta sesión.');
  if (!row.shape || row.fields_limited || row.state !== 'captured') return [];
  const fields = store.fieldDetails(evidenceId);
  const redacted = fields.filter(field => field.types.includes('redacted')).map(field => field.path);
  const base = { sessionId, evidenceId };
  const result: Disclosure[] = [];
  const eligible = fields.filter(field => leaf(field.path) && !field.limited &&
    !redacted.some(path => path === field.path || path.startsWith(field.path + '.') || path.startsWith(field.path + '[')) &&
    field.types.every(type => ['object', 'array', 'number', 'boolean'].includes(type)));
  let body: unknown;
  if (row.body_bytes <= 256 * 1024) {
    try { body = JSON.parse(store.search({ sessionId, id: evidenceId, includeBody: true, limit: 1 })[0]?.body ?? 'null'); }
    catch { body = undefined; }
  }
  const values = new Map<string, number | boolean>();
  function collect(value: unknown, path: string) {
    if (typeof value === 'boolean' || typeof value === 'number' && Math.abs(value) <= 1e6) values.set(path, value);
    else if (Array.isArray(value)) for (const item of value) collect(item, path + '[]');
    else if (value && typeof value === 'object') {
      for (const [key, item] of Object.entries(value)) {
        const next = path + '.' + key;
        if (/^[A-Za-z_$][\w$]*$/.test(key) && leaf(next)) collect(item, next);
      }
    }
  }
  collect(body, '$');
  const read = store.investigation();
  for (const field of eligible) {
    if (result.length >= 64) break;
    result.push({ ...base, path: field.path, kind: 'name' });
    const value = values.get(field.path);
    const name = leaf(field.path) ?? '';
    if (result.length < 64 && value !== undefined &&
        (scalarName.test(name) || typeof value === 'boolean' && structuralName.test(name)) &&
        read.matchesApprovedScalar(sessionId, evidenceId, field.path, value)) {
      result.push({ ...base, path: field.path, kind: 'scalar', value });
    }
  }
  return result;
}

export function reviewKey(item: ReviewSelection): string {
  return [item.sessionId, item.evidenceId, item.path, item.kind].join('/');
}

export function resolveDisclosures(store: EvidenceStore, sessions: ReadonlySet<string>, selections: ReviewSelection[]): Disclosure[] {
  const seen = new Set<string>();
  const cache = new Map<string, Map<string, Disclosure>>();
  return selections.map(item => {
    const key = reviewKey(item);
    if (!sessions.has(item.sessionId) || seen.has(key)) throw new WieError('INVALID_REVIEW', 'Divulgación duplicada o fuera del alcance.');
    seen.add(key);
    const evidence = item.sessionId + '/' + item.evidenceId;
    let eligible = cache.get(evidence);
    if (!eligible) {
      eligible = new Map(reviewCandidates(store, item.sessionId, item.evidenceId).map(candidate => [reviewKey(candidate), candidate]));
      cache.set(evidence, eligible);
    }
    const found = eligible.get(key);
    if (!found) throw new WieError('INVALID_REVIEW', 'La selección no coincide con una observación elegible.');
    return found;
  });
}
