import type { StatementSync } from 'node:sqlite';
import type { ScriptBudgets } from '../analysis/javascript-ast.js';
import { javascriptKind } from '../analysis/javascript-media.js';
import { analyzeJson, digest, redacted, type Structure } from '../analysis/structure.js';
import type { RawEvidence } from '../model.js';
import { isJsonBody, redactEvidence, type RedactionDiagnostics } from '../redaction/sanitize.js';

export const fieldInsertSql = 'INSERT INTO evidence_fields(evidence_id, path, kinds, occurrences, digests, values_limited) VALUES (?, ?, ?, ?, ?, ?)';

export function insertFields(insert: StatementSync, id: string, structure: Structure): void {
  for (const field of structure.fields) {
    insert.run(id, field.path, JSON.stringify(field.types), field.occurrences,
      JSON.stringify(field.values), Number(field.limited));
  }
}

export function endpointOf(item: Pick<RawEvidence, 'url' | 'type' | 'method'>): string | null {
  if (item.type === 'ws_frame') return null;
  const url = new URL(item.url);
  const method = item.type === 'ws' ? 'WS' : item.method ?? 'UNKNOWN';
  return method + ' ' + url.origin + url.pathname;
}

export function summarize(item: RawEvidence, diagnostics: RedactionDiagnostics): Structure {
  const body = item.body;
  const js = javascriptKind(item);
  if (js) {
    return { fields: [], limited: false, shape: null, content: js === 'script' && body &&
      !diagnostics.fields && !diagnostics.text && !diagnostics.legacy && !body.includes(redacted) &&
      !/%5BREDACTED%5D/i.test(body) ? digest(body) : null };
  }
  if (body !== undefined && body.length && isJsonBody(item.mime ?? '', body)) {
    const structure = analyzeJson(JSON.parse(body) as unknown);
    if (diagnostics.depth) return { ...structure, limited: true, shape: null, content: null };
    return structure;
  }
  return {
    fields: [], limited: false, shape: null,
    content: body && !body.includes(redacted) && !/%5BREDACTED%5D/i.test(body) ? digest(body) : null,
  };
}

export function prepareEvidence(input: RawEvidence, limit: number, scripts?: ScriptBudgets) {
  const item = { ...input };
  if (item.state !== 'captured') delete item.body;
  if (item.body !== undefined && Buffer.byteLength(item.body) > limit) {
    item.state = 'body_limit';
    item.failure = 'BODY_INPUT_BYTES';
    delete item.body;
  }
  const { evidence, diagnostics } = redactEvidence(item, scripts);
  if (evidence.body !== undefined && Buffer.byteLength(evidence.body) > limit) {
    evidence.state = 'body_limit';
    evidence.failure = 'BODY_SANITIZED_BYTES';
    delete evidence.body;
  }
  return { evidence, diagnostics, structure: summarize(evidence, diagnostics) };
}

export function logicalSize(item: RawEvidence, diagnostics: RedactionDiagnostics, structure: Structure): number {
  const { body, ...metadata } = item;
  return Buffer.byteLength(body ?? '') + Buffer.byteLength(JSON.stringify([metadata, diagnostics, structure, endpointOf(item)]));
}
