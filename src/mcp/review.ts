import { z } from 'zod';
import { WieError } from '../model.js';
import type { EvidenceStore } from '../storage/evidence-store.js';
import type { DataType, Field } from '../analysis/structure.js';
import { javascriptKind } from '../analysis/javascript-media.js';
import { catalogRoute, catalogShape, fieldNames, javascriptLabel, scalarName, structuralLeaf, structuralName } from './metadata-policy.js';
import { idPattern } from './projection.js';

export const disclosureLimit = 32;
const id = z.string().regex(idPattern);
export const reviewSelection = z.strictObject({
  sessionId: id, evidenceId: id, path: z.string().min(1).max(160),
  kind: z.enum(['name', 'scalar', 'route', 'javascript']),
});
export const storedDisclosure = reviewSelection.extend({
  value: z.union([z.boolean(), z.number().min(-1e6).max(1e6)]).optional(),
});
export type ReviewSelection = z.infer<typeof reviewSelection>;
export type Disclosure = z.infer<typeof storedDisclosure> & {
  types?: DataType[];
  occurrences?: number;
};
type Explanation = { path: string; kind: ReviewSelection['kind']; reason: string };

function allowedField(field: Field, catalog: boolean): boolean {
  const leaf = structuralLeaf(field.path, catalog);
  const parts = fieldNames(field.path);
  if (!leaf || field.types.includes('redacted') || parts.slice(0, -1).includes('LastEvaluatedKey')) return false;
  if (leaf === 'id' || leaf === 'sku') {
    return /\.(?:items|Items|products|Products|variants)\[\]\.(?:id|sku)$/.test(field.path);
  }
  return true;
}

export function reviewCandidates(store: EvidenceStore, sessionId: string, evidenceId: string) {
  const [row] = store.search({ sessionId, id: evidenceId, limit: 1 });
  if (!row) throw new WieError('EVIDENCE_NOT_FOUND', 'La evidencia no pertenece a esta sesión.');
  const fields = store.fieldDetails(evidenceId);
  const base = { sessionId, evidenceId };
  const eligible: Disclosure[] = [];
  const restricted: Explanation[] = [];
  const unavailable: Explanation[] = [];
  const result = { eligible, restricted, unavailable };
  const route = URL.parse(row.url)?.pathname ?? '';
  const usable = row.state === 'captured' && !row.truncated;
  if (javascriptKind({ url: row.url, type: row.type, mime: row.mime ?? '', resource: row.resource ?? '' })) {
    const work = store.investigation().javascriptWork(sessionId, 257, evidenceId);
    if (!usable || !work.sources || work.sources > 256 || work.bytes > 8 * 1024 ** 2) {
      unavailable.push({ kind: 'javascript', path: '', reason: 'Análisis de fuente ausente o fuera del límite de revisión.' });
    } else {
      const js = store.javascript.search(sessionId, { id: evidenceId, limit: 160 });
      const seen = new Set<string>();
      for (const observation of js.observations) {
        const { kind, label } = observation;
        const path = kind + ':' + label;
        if (seen.has(path)) continue;
        seen.add(path);
        if (kind === 'endpoint_literal' ? catalogRoute(label) && observation.links.some(link => link.kind === 'endpoint_path') :
            !['feature_flag', 'module', 'source_map', 'client_security'].includes(kind) && javascriptLabel(label)) {
          eligible.push({ ...base, kind: 'javascript', path });
        } else restricted.push({ kind: 'javascript', path, reason: 'Referencia fuera del contexto técnico admitido o con datos ambiguos.' });
      }
      if (js.more || js.issues.length || !js.observations.length) unavailable.push({
        kind: 'javascript', path: '', reason: 'La revisión usa hasta 160 observaciones del análisis guardado. Puede haber fuentes o entradas sin cobertura.',
      });
    }
  }
  const catalog = catalogShape(fields.map(field => field.path), route);
  if (usable && row.type === 'http' && row.shape && row.status !== null && row.status >= 200 && row.status < 300 && catalogRoute(route)) {
    eligible.unshift({ ...base, kind: 'route', path: route });
  } else if (row.endpoint && route && route !== '/') {
    restricted.push({ kind: 'route', path: route, reason: 'Ruta fuera del contexto de API de catálogo observado.' });
  }
  if (!usable || !row.shape || row.fields_limited) {
    unavailable.push({ kind: 'name', path: '', reason: 'No hay un índice JSON completo para esta evidencia.' });
    return result;
  }
  for (const field of fields) {
    if (!field.path.startsWith('$.') && /^\$(?:\[\])*$/.test(field.path)) continue;
    if (allowedField(field, catalog)) {
      eligible.push({ ...base, path: field.path, kind: 'name', types: field.types, occurrences: field.occurrences });
    } else restricted.push({ kind: 'name', path: field.path, reason: field.types.includes('redacted')
      ? 'El campo contiene contenido redactado.' : 'Nombre dinámico, sensible o fuera del contexto técnico reconocido.' });
  }
  const redacted = fields.filter(field => field.types.includes('redacted')).map(field => field.path);
  const scalarFields = fields.filter(field => structuralLeaf(field.path) && !field.limited &&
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
        if (/^[A-Za-z_$][\w$]*$/.test(key) && structuralLeaf(next)) collect(item, next);
      }
    }
  }
  collect(body, '$');
  const read = store.investigation();
  for (const field of scalarFields) {
    const value = values.get(field.path);
    const name = structuralLeaf(field.path) ?? '';
    if (value !== undefined &&
        (scalarName.test(name) || typeof value === 'boolean' && structuralName.test(name)) &&
        read.matchesApprovedScalar(sessionId, evidenceId, field.path, value)) {
      eligible.push({ ...base, path: field.path, kind: 'scalar', value });
    }
  }
  if (!eligible.some(item => item.kind === 'scalar')) unavailable.push({
    kind: 'scalar', path: '', reason: 'No hay un booleano o número único que cumpla la política de escalares.',
  });
  return result;
}

export function reviewKey(item: ReviewSelection): string {
  return [item.sessionId, item.evidenceId, item.path, item.kind].join('/');
}

export function resolveDisclosures(store: EvidenceStore, sessions: ReadonlySet<string>, selections: ReviewSelection[]): Disclosure[] {
  if (selections.length > disclosureLimit) throw new WieError('INVALID_REVIEW', 'Se admiten hasta 32 divulgaciones.');
  const seen = new Set<string>();
  const cache = new Map<string, Map<string, Disclosure>>();
  return selections.map(item => {
    const key = reviewKey(item);
    if (!sessions.has(item.sessionId) || seen.has(key)) throw new WieError('INVALID_REVIEW', 'Divulgación duplicada o fuera del alcance.');
    seen.add(key);
    const evidence = item.sessionId + '/' + item.evidenceId;
    let eligible = cache.get(evidence);
    if (!eligible) {
      eligible = new Map(reviewCandidates(store, item.sessionId, item.evidenceId).eligible.map(candidate => [reviewKey(candidate), candidate]));
      cache.set(evidence, eligible);
    }
    const found = eligible.get(key);
    if (!found) throw new WieError('INVALID_REVIEW', 'La selección no coincide con una observación elegible.');
    return found;
  });
}
