import type { Endpoint, EvidenceStore, Session, StructuralRow } from '../storage/evidence-store.js';
import { isJsonMime } from '../redaction/sanitize.js';
import { configPath } from './intelligence.js';
import { digest, type DataType } from './structure.js';
import { WieError } from '../model.js';

type Certainty = 'observed' | 'sample_only' | 'coverage_uncertain';

export interface Difference {
  kind: string;
  certainty: Certainty;
  endpoint?: string;
  path?: string;
  variant?: string;
  configuration?: boolean;
  before: string[];
  after: string[];
  detail?: string;
  types?: { before: DataType[]; after: DataType[] };
}

interface Sample {
  ids: string[];
  fields: Map<string, { types: Map<DataType, string>; values: Map<string, string>; limited: boolean; id: string }>;
  shapes: Map<string, string>;
  unavailable: boolean;
  limited: boolean;
}

function sample(): Sample {
  return { ids: [], fields: new Map(), shapes: new Map(), unavailable: false, limited: false };
}

function variant(row: StructuralRow): string {
  return JSON.stringify([row.status, new URL(row.url).search]);
}

function samples(store: EvidenceStore, id: string, endpoint: string) {
  const groups = new Map<string, Sample>();
  let limitedId: string | undefined;
  let fieldTotal = 0;
  for (const row of store.endpointRows(id, endpoint)) {
    if (!row.shape && !(row.mime && isJsonMime(row.mime))) continue;
    const key = variant(row);
    let current = groups.get(key);
    if (!current) {
      if (groups.size >= 128) {
        limitedId ??= row.id;
        continue;
      }
      current = sample();
      groups.set(key, current);
    }
    if (current.ids.length < 12) current.ids.push(row.id);
    if (!row.shape) {
      current.unavailable = true;
      continue;
    }
    if (!current.shapes.has(row.shape)) {
      if (current.shapes.size < 256) current.shapes.set(row.shape, row.id);
      else { current.limited = true; limitedId ??= row.id; }
    }
    for (const field of store.fieldDetails(row.id)) {
      let value = current.fields.get(field.path);
      if (!value && fieldTotal >= 4096) {
        current.limited = true;
        limitedId ??= row.id;
        continue;
      }
      if (!value) {
        value = { types: new Map(), values: new Map(), limited: false, id: row.id };
        current.fields.set(field.path, value);
        fieldTotal++;
      }
      for (const type of field.types) if (!value.types.has(type)) value.types.set(type, row.id);
      value.limited ||= field.limited;
      for (const hash of field.values) {
        if (value.values.size < 32 && !value.values.has(hash)) value.values.set(hash, row.id);
        else if (!value.values.has(hash)) value.limited = true;
      }
    }
  }
  return { groups, limitedId };
}

function limited(session: Session): boolean {
  const stats = session.stats;
  return session.status !== 'complete' || !stats || stats.attachmentFailures > 0 ||
    stats.skippedPages > 0 || stats.droppedRequests > 0 || stats.droppedEvidence > 0 ||
    stats.navigationFailures > 0 || stats.droppedSockets > 0 ||
    Object.keys(stats.omissions ?? {}).some(code =>
      code === 'CONTEXT_FALLBACK_CAPACITY' || code === 'TARGET_DISCOVERY_UNAVAILABLE');
}

function unequal<T>(a: ReadonlySet<T> | ReadonlyMap<T, unknown>, b: ReadonlySet<T> | ReadonlyMap<T, unknown>): boolean {
  return a.size !== b.size || [...a.keys()].some(value => !b.has(value));
}

function witnesses<T>(a: Map<T, string>, b: Map<T, string>): string[] {
  const unique: string[] = [];
  for (const [key, id] of a) {
    if (!b.has(key) && !unique.includes(id)) unique.push(id);
    if (unique.length >= 8) break;
  }
  if (!unique.length) {
    const first = a.values().next().value;
    if (first) unique.push(first);
  }
  return unique;
}

export const comparisonBudget = { records: 24_000, fields: 600_000 };

interface Selection {
  offset?: number;
  filter?: (row: Difference) => boolean;
  priority?: boolean;
}

export function compareSessions(store: EvidenceStore, beforeId: string, afterId: string, limit = 1000,
    includeValueChange: (path: string, before: string[], after: string[]) => boolean = () => true, selection: Selection = {}) {
  const before = store.session(beforeId);
  const after = store.session(afterId);
  const read = store.investigation();
  const records = read.records(beforeId, comparisonBudget.records + 1);
  const fields = read.fieldRows({ sessionId: beforeId }, comparisonBudget.fields + 1);
  if (records > comparisonBudget.records || fields > comparisonBudget.fields ||
      read.records(afterId, comparisonBudget.records - records + 1) > comparisonBudget.records - records ||
      read.fieldRows({ sessionId: afterId }, comparisonBudget.fields - fields + 1) > comparisonBudget.fields - fields) {
    throw new WieError('WORKLOAD_LIMIT', 'Selecciona dos muestras con hasta 24.000 evidencias y 600.000 filas de campos en total.');
  }
  const entries: Difference[] = [];
  const ranked = Array.from({ length: 8 }, () => [] as Difference[]);
  const offset = selection.offset ?? 0;
  let total = 0;
  let matches = 0;
  const emit = (entry: Difference) => {
    total++;
    if (selection.filter && !selection.filter(entry)) return;
    matches++;
    if (selection.priority) {
      const rank = (entry.configuration ? 0 : 4) + (entry.kind === 'data_type_changed' ? 0 : 2) +
        (entry.certainty === 'observed' ? 0 : 1);
      const bucket = ranked[rank]!;
      if (bucket.length < limit) bucket.push(entry);
    } else if (matches > offset && entries.length < limit) entries.push(entry);
  };
  const originsEqual = !unequal(new Set(before.origins), new Set(after.origins));
  const comparableSessions = originsEqual && !limited(before) && !limited(after);
  const scopeWitnesses = new Map<string, string[]>();
  const scopeIds = (session: string, origin: string) => {
    const key = session + '/' + origin;
    let ids = scopeWitnesses.get(key);
    if (!ids) {
      ids = store.search({ sessionId: session, limit: 1, url: origin + '/' }).map(row => row.id);
      scopeWitnesses.set(key, ids);
    }
    return ids;
  };

  function absent(endpoint: Endpoint, presentBefore: boolean): void {
    const missing = presentBefore ? after : before;
    const witness = scopeIds(missing.id, endpoint.origin);
    emit({
      endpoint: endpoint.key, kind: presentBefore ? 'endpoint_no_longer_observed' : 'endpoint_newly_observed',
      certainty: comparableSessions && missing.origins.includes(endpoint.origin) ? 'sample_only' : 'coverage_uncertain',
      before: presentBefore ? [endpoint.evidenceId] : witness, after: presentBefore ? witness : [endpoint.evidenceId],
      detail: 'Presencia o ausencia en la muestra de navegación.',
    });
  }

  for (const { key, left, right } of store.comparisonEndpoints(beforeId, afterId)) {
    if (!left || !right) {
      if (left) absent(left, true);
      if (right) absent(right, false);
      continue;
    }
    const { groups: former, limitedId: limitBefore } = samples(store, beforeId, key);
    const { groups: latter, limitedId: limitAfter } = samples(store, afterId, key);
    if (limitBefore || limitAfter) {
      emit({ kind: 'analysis_sample_limit', certainty: 'coverage_uncertain', endpoint: key,
        before: [limitBefore ?? left.evidenceId], after: [limitAfter ?? right.evidenceId] });
    }
    for (const name of [...new Set([...former.keys(), ...latter.keys()])].sort()) {
      const old = former.get(name);
      const next = latter.get(name);
      const variantId = digest(name).slice(0, 16);
      if (!old || !next || !old.shapes.size || !next.shapes.size) {
        emit({ kind: 'json_comparison_unavailable', certainty: 'coverage_uncertain', endpoint: key, variant: variantId,
          before: old?.ids ?? [left.evidenceId], after: next?.ids ?? [right.evidenceId] });
        continue;
      }
      const stable = comparableSessions && !left.incomplete && !right.incomplete &&
        !old.unavailable && !next.unavailable && !old.limited && !next.limited;
      if (unequal(old.shapes, next.shapes)) {
        emit({ kind: 'response_structure_changed', certainty: stable ? 'observed' : 'coverage_uncertain',
          endpoint: key, variant: variantId, before: witnesses(old.shapes, next.shapes), after: witnesses(next.shapes, old.shapes) });
      }
      for (const path of [...new Set([...old.fields.keys(), ...next.fields.keys()])].sort()) {
        const earlier = old.fields.get(path);
        const later = next.fields.get(path);
        const base = {
          endpoint: key, variant: variantId, path, configuration: configPath(path),
          before: earlier ? [earlier.id] : old.ids, after: later ? [later.id] : next.ids,
        };
        if (!earlier || !later) {
          emit({ ...base, kind: earlier ? 'property_removed_from_sample' : 'property_added_to_sample',
            certainty: stable ? 'observed' : 'coverage_uncertain' });
          continue;
        }
        if (earlier.types.has('redacted') || later.types.has('redacted')) continue;
        if (unequal(earlier.types, later.types)) {
          emit({ ...base, kind: 'data_type_changed', certainty: stable ? 'observed' : 'coverage_uncertain',
            before: witnesses(earlier.types, later.types), after: witnesses(later.types, earlier.types),
            types: { before: [...earlier.types.keys()].sort(), after: [...later.types.keys()].sort() },
            detail: [...earlier.types.keys()].sort().join('/') + ' → ' + [...later.types.keys()].sort().join('/') });
        }
        if (!earlier.limited && !later.limited && earlier.values.size && later.values.size && unequal(earlier.values, later.values)) {
          const before = witnesses(earlier.values, later.values);
          const after = witnesses(later.values, earlier.values);
          if (includeValueChange(path, before, after)) {
            emit({ ...base, kind: 'sanitized_value_changed', certainty: stable ? 'observed' : 'coverage_uncertain', before, after });
          }
        }
      }
    }
  }

  const coverage: Difference[] = [];
  function coverageEntry(kind: string, detail: string, left = store.search({ sessionId: beforeId, limit: 1 }).map(x => x.id),
      right = store.search({ sessionId: afterId, limit: 1 }).map(x => x.id)) {
    coverage.push({ kind, detail, certainty: 'observed', before: left, after: right });
  }
  if (!originsEqual) coverageEntry('origin_scope_changed', 'La lista de orígenes cambió.');
  if (before.status !== after.status) coverageEntry('session_status_changed', before.status + ' → ' + after.status);
  if (before.body_limit !== after.body_limit || JSON.stringify(before.budgets) !== JSON.stringify(after.budgets)) {
    coverageEntry('capture_budget_changed', 'La política de captura cambió.');
  }
  const counts = (id: string) => new Map(store.counts(id).map(row => [row.type + '/' + row.state, row.total]));
  const from = counts(beforeId);
  const to = counts(afterId);
  for (const key of [...new Set([...from.keys(), ...to.keys()])].sort()) {
    if ((from.get(key) ?? 0) === (to.get(key) ?? 0)) continue;
    const [type, state] = key.split('/') as [Parameters<EvidenceStore['search']>[0]['type'], string];
    const witness = (id: string) => store.search({ sessionId: id, ...(type ? { type } : {}), state, limit: 1 }).map(row => row.id);
    coverageEntry('evidence_state_count_changed', key + ' · ' + (from.get(key) ?? 0) + ' → ' + (to.get(key) ?? 0),
      witness(beforeId), witness(afterId));
  }
  const oldOmissions = before.stats?.omissions ?? {};
  const newOmissions = after.stats?.omissions ?? {};
  for (const key of [...new Set([...Object.keys(oldOmissions), ...Object.keys(newOmissions)])].sort()) {
    if ((oldOmissions[key] ?? 0) === (newOmissions[key] ?? 0)) continue;
    const witness = (id: string) => store.search({ sessionId: id, failure: key, limit: 1 }).map(row => row.id);
    coverageEntry('omission_count_changed', key + ' · ' + (oldOmissions[key] ?? 0) + ' → ' + (newOmissions[key] ?? 0),
      witness(beforeId), witness(afterId));
  }
  const bySource = (id: string) => new Map(store.coverage(id).map(group =>
    [[group.target ?? 'unknown', group.delivery ?? 'unknown'].join('/'), group]));
  const oldSources = bySource(beforeId);
  const newSources = bySource(afterId);
  for (const key of [...new Set([...oldSources.keys(), ...newSources.keys()])].sort()) {
    const a = oldSources.get(key);
    const b = newSources.get(key);
    if ((a?.records ?? 0) === (b?.records ?? 0)) continue;
    coverageEntry('target_delivery_count_changed', key + ' · ' + (a?.records ?? 0) + ' → ' + (b?.records ?? 0),
      a ? [a.evidenceId] : [], b ? [b.evidenceId] : []);
  }
  if (selection.priority) entries.push(...ranked.flat().slice(0, limit));
  return { before: beforeId, after: afterId, entries, coverage, total, matches, omitted: total - entries.length };
}
