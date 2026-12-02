import type { DatabaseSync } from 'node:sqlite';
import { javascriptKind } from '../analysis/javascript-media.js';
import { bodyBytes, type Budgets } from '../capture/budgets.js';
import type { RawEvidence } from '../model.js';
import { networkOrigin } from '../capture/scope.js';
import { migration2, migration3, migration4, schema, schemaVersion } from './schema.js';
import { endpointOf, fieldInsertSql, insertFields, logicalSize, prepareEvidence, summarize } from './prepare-evidence.js';

export function version(db: DatabaseSync): number {
  return Number(db.prepare('PRAGMA user_version').get()?.user_version);
}

export function transaction<T>(db: DatabaseSync, operation: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = operation();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

export function migrate(db: DatabaseSync): void {
  if (version(db) >= schemaVersion) return;
  transaction(db, () => {
    // Re-read after acquiring the write lock.
    const current = version(db);
    if (current >= schemaVersion) return;
    if (current === 0) db.exec(schema);
    if (current <= 1) db.exec(migration2);
    if (current <= 2) {
      db.exec(migration3);
      if (current !== 0) backfill(db, current === 2);
    }
    db.exec(migration4);
    db.exec('PRAGMA user_version = ' + schemaVersion);
  });
}

function backfill(db: DatabaseSync, scriptsOnly: boolean): void {
  const get = db.prepare([
    'SELECT e.seq,e.id,e.time,e.url,e.origin,e.type,e.state,e.method,e.mime,e.status,e.resource,e.bytes,e.failure,',
    'e.parent_id,e.direction,e.target,e.delivery,e.redactions,s.body_limit,s.budgets',
    'FROM evidence e JOIN sessions s ON e.session_id=s.id WHERE e.seq > ? ORDER BY e.seq LIMIT 128',
  ].join(' '));
  const getBody = db.prepare('SELECT body FROM evidence WHERE seq=?');
  const update = db.prepare([
    'UPDATE evidence SET url=?, origin=?, state=?, body=?, failure=?, fields_limited=?,',
    'endpoint=?, shape=?, content_hash=?, body_bytes=?, logical_bytes=?, redactions=?, js_kind=? WHERE seq=?',
  ].join(' '));
  const removeFields = db.prepare('DELETE FROM evidence_fields WHERE evidence_id=?');
  const insert = db.prepare(fieldInsertSql);
  let cursor = 0;
  let refreshFts = false;
  for (;;) {
    const rows = get.all(cursor);
    if (!rows.length) break;
    for (const row of rows) {
      cursor = Number(row.seq);
      const input: RawEvidence = {
        id: String(row.id), time: String(row.time), url: String(row.url),
        type: row.type as RawEvidence['type'], state: row.state as RawEvidence['state'],
        ...(typeof row.method === 'string' ? { method: row.method } : {}),
        ...(typeof row.mime === 'string' ? { mime: row.mime } : {}),
        ...(typeof row.status === 'number' ? { status: row.status } : {}),
        ...(typeof row.resource === 'string' ? { resource: row.resource } : {}),
        ...(typeof row.bytes === 'number' ? { bytes: row.bytes } : {}),
        ...(typeof row.failure === 'string' ? { failure: row.failure } : {}),
        ...(typeof row.parent_id === 'string' ? { parentId: row.parent_id } : {}),
        ...(row.direction === 'sent' || row.direction === 'received' ? { direction: row.direction } : {}),
        ...(typeof row.target === 'string' ? { target: row.target } : {}),
        ...(typeof row.delivery === 'string' ? { delivery: row.delivery as NonNullable<RawEvidence['delivery']> } : {}),
      };
      const kind = javascriptKind(input);
      if (scriptsOnly && !kind) continue;
      const body = getBody.get(cursor)?.body;
      if (typeof body === 'string') input.body = body;
      const budgets = typeof row.budgets === 'string' ? JSON.parse(row.budgets) as Budgets : undefined;
      const limit = budgets ? bodyBytes(budgets, input.resource, input.mime) : Number(row.body_limit);
      const prepared = prepareEvidence(input, limit, budgets?.scripts);
      const { evidence, diagnostics } = prepared;
      if (scriptsOnly && kind && typeof row.redactions === 'string') {
        const previous = JSON.parse(row.redactions) as { text?: number; fields?: number; depth?: number };
        if (previous.text || previous.fields || previous.depth) diagnostics.legacy = 1;
      }
      const structure = diagnostics.legacy ? summarize(evidence, diagnostics) : prepared.structure;
      refreshFts ||= evidence.url !== input.url || evidence.body !== input.body;
      update.run(evidence.url, networkOrigin(evidence.url) ?? row.origin ?? '', evidence.state,
        evidence.body ?? null, evidence.failure ?? null, Number(structure.limited), endpointOf(evidence), structure.shape,
        structure.content, Buffer.byteLength(evidence.body ?? ''), logicalSize(evidence, diagnostics, structure),
        JSON.stringify(diagnostics), kind, cursor);
      removeFields.run(evidence.id);
      insertFields(insert, evidence.id, structure);
    }
  }
  if (refreshFts) db.exec("INSERT INTO evidence_text(evidence_text) VALUES ('rebuild')");
  db.exec([
    'UPDATE sessions SET storage_used=(SELECT coalesce(sum(logical_bytes),0) FROM evidence WHERE session_id=sessions.id),',
    'evidence_count=(SELECT count(*) FROM evidence WHERE session_id=sessions.id)',
  ].join(' '));
}
