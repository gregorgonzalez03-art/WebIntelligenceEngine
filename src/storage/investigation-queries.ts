import type { DatabaseSync, SQLInputValue } from 'node:sqlite';
import { configPath } from '../analysis/intelligence.js';
import { digest, type DataType } from '../analysis/structure.js';

const kinds = ['array', 'boolean', 'null', 'number', 'object', 'redacted', 'string'] as const satisfies readonly DataType[];

export interface FieldScope {
  sessionId: string;
  evidenceId?: string;
  endpoint?: string;
  path?: string;
  contains?: string;
}

function fieldQuery(scope: FieldScope) {
  const args: SQLInputValue[] = [scope.sessionId];
  const clauses = ['e.session_id=?'];
  for (const [column, value] of [['e.id', scope.evidenceId], ['e.endpoint', scope.endpoint], ['f.path', scope.path]]) {
    if (value !== undefined) {
      clauses.push(column + '=?');
      args.push(value);
    }
  }
  if (scope.contains !== undefined) {
    clauses.push('instr(lower(f.path), lower(?))>0');
    args.push(scope.contains);
  }
  // Select the scope before joining field rows, even when other sessions have the same paths.
  const index = scope.evidenceId ? '' : scope.endpoint ? ' INDEXED BY evidence_endpoint' : ' INDEXED BY evidence_session';
  const sql = ' FROM evidence e' + index + ' CROSS JOIN evidence_fields f ON f.evidence_id=e.id WHERE ' + clauses.join(' AND ');
  return { sql, args };
}

/** Fixed, parameterized projections and work checks for the read-only investigation interface. */
export class InvestigationQueries {
  constructor(private readonly db: DatabaseSync) {}

  configureReadOnly(): void {
    this.db.exec('PRAGMA query_only=ON; PRAGMA temp_store=MEMORY; PRAGMA trusted_schema=OFF; PRAGMA busy_timeout=250');
  }

  snapshot<T>(read: () => T): T {
    this.db.exec('BEGIN');
    try { return read(); }
    finally { this.db.exec('ROLLBACK'); }
  }

  records(sessionId: string, stopAt: number): number {
    return Number(this.db.prepare('SELECT count(*) AS n FROM (SELECT 1 FROM evidence WHERE session_id=? LIMIT ?)')
      .get(sessionId, stopAt)?.n);
  }

  endpointRecords(sessionId: string, endpoint: string, stopAt: number): number {
    return Number(this.db.prepare('SELECT count(*) AS n FROM (SELECT 1 FROM evidence WHERE session_id=? AND endpoint=? LIMIT ?)')
      .get(sessionId, endpoint, stopAt)?.n);
  }

  fieldRows(scope: FieldScope, stopAt: number): number {
    const { sql, args } = fieldQuery(scope);
    return Number(this.db.prepare('SELECT count(*) AS n FROM (SELECT 1' + sql + ' LIMIT ?)').get(...args, stopAt)?.n);
  }

  schema(scope: FieldScope, limit: number, offset: number, configuration?: boolean) {
    const { sql, args } = fieldQuery(scope);
    if (configuration !== undefined) this.db.function('wie_configuration_path', { deterministic: true }, value => Number(configPath(String(value))));
    const category = configuration === undefined ? '' : ' AND f.path<>\'$\' AND wie_configuration_path(f.path)=' + Number(configuration);
    const witnesses = kinds.map((kind, i) => `min(CASE WHEN instr(f.kinds, '"${kind}"')>0 THEN e.id END) AS t${i}`);
    const rows = this.db.prepare('SELECT f.path,count(*) AS documents,sum(f.occurrences) AS occurrences,' +
      'min(e.id) AS evidence_id,max(e.fields_limited) AS partial,' + witnesses.join(',') + sql + category +
      ' GROUP BY f.path ORDER BY f.path LIMIT ? OFFSET ?').all(...args, limit, offset);
    return rows.map(row => ({ path: String(row.path), documents: Number(row.documents), occurrences: Number(row.occurrences),
      evidenceId: String(row.evidence_id), partial: Boolean(row.partial),
      types: kinds.flatMap((type, i) => typeof row['t' + i] === 'string' ? [{ type, evidenceId: String(row['t' + i]) }] : []),
    }));
  }

  javascriptWork(sessionId: string, stopAt: number, evidenceId?: string, distinctSources = false) {
    const scope = evidenceId === undefined ? [sessionId, stopAt] : [sessionId, evidenceId, stopAt];
    const rows = this.db.prepare([
      'SELECT count(*) AS sources,coalesce(sum(bytes),0) AS bytes FROM (SELECT length(CAST(i.observations AS BLOB)) AS bytes',
      'FROM evidence e CROSS JOIN js_sources s ON s.evidence_id=e.id LEFT JOIN js_inputs i ON i.hash=s.input_hash',
      'WHERE e.session_id=? AND e.js_kind IS NOT NULL', evidenceId === undefined ? '' : 'AND e.id=?', distinctSources ? 'GROUP BY s.input_hash,e.origin' : '', 'LIMIT ?)',
    ].join(' ')).get(...scope);
    return { sources: Number(rows?.sources), bytes: Number(rows?.bytes) };
  }

  schemaCoverage(sessionId: string) {
    const row = this.db.prepare('SELECT sum(shape IS NOT NULL AND fields_limited=0) AS complete,sum(fields_limited) AS partial ' +
      'FROM evidence WHERE session_id=?').get(sessionId);
    return { complete: Number(row?.complete ?? 0), partial: Number(row?.partial ?? 0) };
  }

  labResults(sessionId: string, limit: number, offset = 0, evidenceId?: string) {
    const args = evidenceId === undefined ? [sessionId] : [sessionId, evidenceId];
    return this.db.prepare('SELECT r.code,r.evidence_id FROM lab_results r JOIN evidence e ON e.id=r.evidence_id ' +
      'AND e.session_id=r.session_id WHERE r.session_id=?' + (evidenceId === undefined ? '' : ' AND r.evidence_id=?') +
      ' ORDER BY r.code,r.evidence_id LIMIT ? OFFSET ?').all(...args, limit, offset)
      .map(row => ({ code: String(row.code), evidenceId: String(row.evidence_id) }));
  }

  matchesApprovedScalar(sessionId: string, evidenceId: string, path: string, value: boolean | number): boolean {
    return Boolean(this.db.prepare([
      'SELECT 1 FROM evidence e JOIN evidence_fields f ON f.evidence_id=e.id',
      'WHERE e.session_id=? AND e.id=? AND f.path=? AND f.kinds=? AND f.digests=? AND f.values_limited=0',
    ].join(' ')).get(sessionId, evidenceId, path, JSON.stringify([typeof value]), JSON.stringify([digest(JSON.stringify(value))])));
  }

  bodyPreview(sessionId: string, id: string, bytes: number): string | null {
    const row = this.db.prepare('SELECT substr(CAST(body AS BLOB),1,?) AS data FROM evidence WHERE session_id=? AND id=?')
      .get(bytes, sessionId, id);
    return row?.data instanceof Uint8Array ? Buffer.from(row.data).toString('utf8') : null;
  }
}
