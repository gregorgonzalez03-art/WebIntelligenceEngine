import type { EvidenceStore } from '../storage/evidence-store.js';
import type { DataType } from './structure.js';

export function configPath(path: string): boolean {
  return /(?:^|[.\["])(?:config|configuration|settings|featureFlags|feature_flags|runtimeConfig|environment)(?=$|[.\]"])/i.test(path);
}

export interface FieldSummary {
  path: string;
  types: DataType[];
  documents: number;
  occurrences: number;
  evidenceId: string;
}

export function inventory(store: EvidenceStore, sessionId: string, endpoint?: string, shape?: string) {
  const fields = new Map<string, FieldSummary>();
  let fieldsLimited = false;
  for (const { id, field } of store.structuralFields(sessionId, endpoint, shape)) {
    let summary = fields.get(field.path);
    if (!summary) {
      if (fields.size >= 4096) {
        fieldsLimited = true;
        continue;
      }
      summary = { path: field.path, types: [], documents: 0, occurrences: 0, evidenceId: id };
      fields.set(field.path, summary);
    }
    summary.documents++;
    summary.occurrences += field.occurrences;
    for (const kind of field.types) if (!summary.types.includes(kind)) summary.types.push(kind);
  }
  const schemas = store.schemaGroups(sessionId, endpoint).filter(group => shape === undefined || group.shape === shape);
  const details = [...fields.values()].sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  for (const field of details) field.types.sort();
  return { schemas, fields: details, fieldsLimited };
}
