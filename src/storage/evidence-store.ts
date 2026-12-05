import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync, type SQLInputValue, type StatementSync } from 'node:sqlite';
import { bodyBytes, type Budgets } from '../capture/budgets.js';
import { networkOrigin } from '../capture/scope.js';
import type { ResponsePolicies } from '../capture/response-policies.js';
import { captureStats, evidenceId, WieError, type CaptureStats, type EvidenceType, type RawEvidence, type SessionStatus } from '../model.js';
import type { Field } from '../analysis/structure.js';
import { javascriptKind } from '../analysis/javascript-media.js';
import type { RedactionDiagnostics } from '../redaction/sanitize.js';
import { migrate, transaction, version } from './migrate.js';
import { endpointOf, fieldInsertSql, insertFields, logicalSize, prepareEvidence, summarize } from './prepare-evidence.js';
import { schemaVersion } from './schema.js';
import { JavaScriptStore } from './javascript-store.js';
import { SecurityStore } from './security-store.js';
import { InvestigationQueries } from './investigation-queries.js';

export interface SearchOptions {
  sessionId?: string;
  id?: string;
  query?: string;
  matchMetadata?: boolean;
  url?: string;
  field?: string;
  type?: EvidenceType;
  limit?: number;
  includeBody?: boolean;
  after?: number;
  sort?: 'sequence' | 'size' | 'status';
  endpoint?: string;
  shape?: string;
  kind?: Field['types'][number];
  mime?: string;
  state?: string;
  status?: number;
  target?: string;
  delivery?: string;
  failure?: string;
}

export interface EvidenceRow {
  id: string;
  session_id: string;
  time: string;
  type: EvidenceType;
  url: string;
  origin: string;
  status: number | null;
  method: string | null;
  mime: string | null;
  resource: string | null;
  bytes: number | null;
  state: RawEvidence['state'];
  truncated: 0 | 1;
  failure: string | null;
  parent_id: string | null;
  direction: string | null;
  fields_limited: 0 | 1;
  body?: string | null;
  seq: number;
  endpoint: string | null;
  shape: string | null;
  target: string | null;
  delivery: string | null;
  body_bytes: number;
  redactions: RedactionDiagnostics | null;
  response_policies: ResponsePolicies | null;
}

export interface Session {
  id: string;
  started_at: string;
  ended_at: string | null;
  status: SessionStatus;
  origins: string[];
  body_limit: number;
  stats: CaptureStats | null;
  budgets: Budgets | null;
  owner_pid: number | null;
  storage_used: number;
  evidence_count: number;
}

export interface RecordOutcome {
  state: RawEvidence['state'];
  reason: string | undefined;
  stored: boolean;
  bytes: number;
  bodyBytes: number;
  redactions: RedactionDiagnostics;
}

export interface Endpoint {
  key: string;
  origin: string;
  records: number;
  json: number;
  incomplete: number;
  evidenceId: string;
}

export interface StructuralRow {
  id: string;
  url: string;
  status: number | null;
  state: string;
  shape: string | null;
  content_hash: string | null;
  fields_limited: number;
  mime: string | null;
}

const unavailable = "'body_limit','read_limit','not_measured','unavailable','invalid_json','interrupted','failed','storage_limit','policy_limit'";

function decodeSession(row: Record<string, unknown>): Session {
  return {
    ...row,
    origins: JSON.parse(String(row.origins)) as string[],
    stats: row.stats === null ? null : JSON.parse(String(row.stats)) as CaptureStats,
    budgets: row.budgets === null ? null : JSON.parse(String(row.budgets)) as Budgets,
  } as Session;
}

export class EvidenceStore {
  readonly javascript: JavaScriptStore;
  readonly security: SecurityStore;
  readonly #db: DatabaseSync;
  readonly #fieldsByEvidence: StatementSync;
  readonly #rowsByEndpoint: StatementSync;
  readonly #active: StatementSync;
  readonly #write: StatementSync;
  readonly #field: StatementSync;
  readonly #use: StatementSync;

  constructor(file: string, readOnly = false) {
    try {
      if (!readOnly && file !== ':memory:') mkdirSync(dirname(file), { recursive: true });
      this.#db = new DatabaseSync(file, { readOnly, timeout: 5000 });
    } catch (cause) {
      throw new WieError('DB_OPEN', 'No se pudo abrir la base de evidencia.', { cause });
    }
    try {
      if (!readOnly) {
        this.#db.exec('PRAGMA journal_mode = WAL');
        migrate(this.#db);
      }
      const current = version(this.#db);
      if (current > 0 && current < schemaVersion) {
        throw new WieError('DB_MIGRATION_REQUIRED', 'Ejecuta migrate --db ARCHIVO para actualizar esta base.');
      }
      if (current !== schemaVersion) {
        throw new WieError('DB_VERSION', 'La base no contiene un esquema de WIE compatible.');
      }
      this.#active = this.#db.prepare("SELECT origins, body_limit, budgets, storage_used, evidence_count FROM sessions WHERE id=? AND status='running'");
      this.#write = this.#db.prepare([
        'INSERT INTO evidence(id, session_id, time, type, url, origin, status, method, mime, resource, bytes,',
        'state, body, failure, parent_id, direction, fields_limited, target, delivery, endpoint, shape,',
        'content_hash, body_bytes, logical_bytes, redactions, js_kind, response_policies) VALUES (', Array(27).fill('?').join(','), ')',
      ].join(' '));
      this.#field = this.#db.prepare(fieldInsertSql);
      this.#fieldsByEvidence = this.#db.prepare('SELECT * FROM evidence_fields WHERE evidence_id=? ORDER BY path');
      this.#rowsByEndpoint = this.#db.prepare(
        'SELECT id,url,status,state,shape,content_hash,fields_limited,mime FROM evidence WHERE session_id=? AND endpoint=? ORDER BY seq');
      this.#use = this.#db.prepare('UPDATE sessions SET storage_used=storage_used+?, evidence_count=evidence_count+1 WHERE id=?');
      this.javascript = new JavaScriptStore(this.#db);
      this.security = new SecurityStore(this.#db, this.javascript);
    } catch (cause) {
      this.#db.close();
      if (cause instanceof WieError) throw cause;
      throw new WieError('DB_SCHEMA', 'No se pudo inicializar SQLite con FTS5.', { cause });
    }
  }

  close(): void {
    this.#db.close();
  }

  investigation(): InvestigationQueries {
    return new InvestigationQueries(this.#db);
  }

  startSession(origins: readonly string[], bodyLimit: number, budgets?: Budgets): string {
    const id = evidenceId();
    this.#db.prepare('INSERT INTO sessions(id, started_at, status, origins, body_limit, budgets, owner_pid) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .run(id, new Date().toISOString(), 'running', JSON.stringify(origins), bodyLimit,
        budgets ? JSON.stringify(budgets) : null, process.pid);
    return id;
  }

  finishSession(id: string, status: Exclude<SessionStatus, 'running'>, stats: CaptureStats): void {
    this.#db.prepare('UPDATE sessions SET ended_at = ?, status = ?, stats = ? WHERE id = ? AND status = ?')
      .run(new Date().toISOString(), status, JSON.stringify(stats), id, 'running');
  }

  checkpoint(id: string, stats: CaptureStats): void {
    this.#db.prepare("UPDATE sessions SET stats=? WHERE id=? AND status='running' AND owner_pid=?")
      .run(JSON.stringify(stats), id, process.pid);
  }

  recover(id: string, allowLegacy = false): Session {
    transaction(this.#db, () => {
      const session = this.session(id);
      if (session.status !== 'running') throw new WieError('SESSION_CLOSED', 'La sesión ya está cerrada.');
      if (session.owner_pid !== null) {
        try {
          process.kill(session.owner_pid, 0);
          throw new WieError('SESSION_ACTIVE', 'El proceso propietario de la captura sigue activo.');
        } catch (error) {
          if (!(error instanceof Error && 'code' in error && error.code === 'ESRCH')) {
            throw new WieError('SESSION_ACTIVE', 'No se pudo confirmar que el proceso de captura haya terminado.');
          }
        }
      } else if (!allowLegacy) {
        throw new WieError('LEGACY_SESSION', 'La sesión del hito 1 carece de PID. Usa --legacy si su captura ya terminó.');
      }
      const stats = { ...captureStats(), ...session.stats, captured: 0, states: {}, stopReason: 'recovered' };
      for (const { state, total } of this.counts(id)) {
        const states: CaptureStats['states'] = stats.states;
        states[state] = (states[state] ?? 0) + total;
        stats.captured += total;
      }
      stats.storageBytes = session.storage_used;
      stats.bodiesBytes = Number(this.#db.prepare('SELECT coalesce(sum(body_bytes),0) AS total FROM evidence WHERE session_id=?').get(id)?.total);
      const omitted = this.#db.prepare([
        'SELECT failure, count(*) AS total FROM evidence WHERE session_id=? AND failure IS NOT NULL GROUP BY failure',
      ].join(' ')).all(id);
      stats.omissions = { ...stats.omissions, RECOVERED_UNFLUSHED_EVENTS_UNKNOWN: 1 };
      for (const { failure, total } of omitted) {
        stats.omissions[String(failure)] = Math.max(stats.omissions[String(failure)] ?? 0, Number(total));
      }
      this.finishSession(id, 'interrupted', stats);
    });
    return this.session(id);
  }

  record(sessionId: string, input: RawEvidence): RawEvidence['state'] {
    return this.recordDetailed(sessionId, input).state;
  }

  recordDetailed(sessionId: string, input: RawEvidence): RecordOutcome {
    const session = this.#active.get(sessionId);
    if (!session) throw new WieError('SESSION_CLOSED', 'La sesión de captura no está disponible para escritura.');
    const budgets = session.budgets === null ? undefined : JSON.parse(String(session.budgets)) as Budgets;
    const prepared = prepareEvidence(input, budgets ? bodyBytes(budgets, input.resource, input.mime) : Number(session.body_limit),
      budgets?.scripts);
    const { evidence: item, diagnostics } = prepared;
    let { structure } = prepared;
    const origin = networkOrigin(item.url);
    if (!origin || !(JSON.parse(String(session.origins)) as string[]).includes(origin)) {
      throw new WieError('OUT_OF_SCOPE', 'El origen de la evidencia debe estar autorizado para la sesión.');
    }
    let bytes = logicalSize(item, diagnostics, structure);
    return transaction(this.#db, () => {
      const active = this.#active.get(sessionId);
      if (!active) throw new WieError('SESSION_CLOSED', 'La sesión de captura ya se cerró.');
      if (budgets && Number(active.evidence_count) >= budgets.records) {
        return { state: 'storage_limit', reason: 'SESSION_RECORDS', stored: false, bytes: 0, bodyBytes: 0, redactions: diagnostics };
      }
      const available = budgets ? budgets.storageBytes - Number(active.storage_used) : Infinity;
      if (bytes > available && item.body !== undefined) {
        delete item.body;
        item.state = 'storage_limit';
        item.failure = 'SESSION_STORAGE_BODY';
        structure = summarize(item, diagnostics);
        bytes = logicalSize(item, diagnostics, structure);
      }
      if (bytes > available) {
        return { state: 'storage_limit', reason: 'SESSION_STORAGE_RECORD', stored: false, bytes: 0, bodyBytes: 0, redactions: diagnostics };
      }
      const body = Buffer.byteLength(item.body ?? '');
      this.#write.run(
        item.id, sessionId, item.time, item.type, item.url, origin, item.status ?? null, item.method ?? null,
        item.mime ?? null, item.resource ?? null, item.bytes ?? null, item.state, item.body ?? null,
        item.failure ?? null, item.parentId ?? null, item.direction ?? null, Number(structure.limited),
        item.target ?? null, item.delivery ?? null, endpointOf(item), structure.shape, structure.content, body, bytes,
        JSON.stringify(diagnostics), javascriptKind(item),
        item.responsePolicies ? JSON.stringify(item.responsePolicies) : null,
      );
      insertFields(this.#field, item.id, structure);
      this.#use.run(bytes, sessionId);
      return { state: item.state, reason: item.failure, stored: true, bytes, bodyBytes: body, redactions: diagnostics };
    });
  }

  session(id?: string): Session {
    const row = id === undefined
      ? this.#db.prepare('SELECT * FROM sessions ORDER BY rowid DESC LIMIT 1').get()
      : this.#db.prepare('SELECT * FROM sessions WHERE id = ?').get(id);
    if (!row) throw new WieError('SESSION_NOT_FOUND', 'No se encontró una sesión de captura.');
    return decodeSession(row);
  }

  search(options: SearchOptions): EvidenceRow[] {
    return this.searchPage(options).rows;
  }

  searchPage(options: SearchOptions): { rows: EvidenceRow[]; nextCursor: number | null } {
    const clauses: string[] = [];
    const values: SQLInputValue[] = [];
    if (options.query !== undefined) {
      if (!/[\p{L}\p{N}]/u.test(options.query)) {
        throw new WieError('INVALID_QUERY', 'La búsqueda textual requiere al menos una letra o un número.');
      }
      const match = 'e.seq IN (SELECT rowid FROM evidence_text WHERE evidence_text MATCH ?)';
      values.push('"' + options.query.replaceAll('"', '""') + '"');
      if (options.matchMetadata) {
        clauses.push('(' + match + ' OR e.method=upper(?) OR e.status=? OR lower(e.mime)=lower(?) OR e.state=lower(?))');
        values.push(options.query, /^\d{3}$/.test(options.query) ? Number(options.query) : null, options.query, options.query);
      } else clauses.push(match);
    }
    if (options.url !== undefined) {
      clauses.push('e.url GLOB ?');
      values.push(options.url.replace(/[[?*]/g, character => '[' + character + ']') + '*');
    }
    if (options.field !== undefined || options.kind !== undefined) {
      const condition: string[] = [];
      if (options.field !== undefined) {
        condition.push('f.path = ?');
        values.push(options.field);
      }
      if (options.kind !== undefined) {
        condition.push('EXISTS (SELECT 1 FROM json_each(f.kinds) WHERE value = ?)');
        values.push(options.kind);
      }
      clauses.push(options.sessionId === undefined
        ? 'e.id IN (SELECT f.evidence_id FROM evidence_fields f WHERE ' + condition.join(' AND ') + ')'
        : 'EXISTS (SELECT 1 FROM evidence_fields f WHERE f.evidence_id=e.id AND ' + condition.join(' AND ') + ')');
    }
    for (const [column, value] of [
      ['session_id', options.sessionId], ['id', options.id], ['type', options.type], ['endpoint', options.endpoint],
      ['shape', options.shape], ['mime', options.mime], ['state', options.state], ['status', options.status],
      ['target', options.target], ['delivery', options.delivery], ['failure', options.failure],
    ] as const) {
      if (value !== undefined) {
        clauses.push('e.' + column + ' = ?');
        values.push(value);
      }
    }
    const order = options.sort === 'size' ? { column: 'e.body_bytes', direction: 'DESC', op: '<' } :
      options.sort === 'status' ? { column: 'coalesce(e.status,0)', direction: 'ASC', op: '>' } : undefined;
    if (options.after !== undefined) {
      if (!Number.isSafeInteger(options.after) || options.after < 1) {
        throw new WieError('INVALID_CURSOR', 'El cursor debe ser un entero positivo.');
      }
      if (order) {
        const anchor = this.#db.prepare('SELECT ' + order.column + ' AS value FROM evidence e WHERE e.seq=? AND e.session_id=?')
          .get(options.after, options.sessionId ?? '');
        if (!anchor) throw new WieError('INVALID_CURSOR', 'El cursor de red no pertenece a esta sesión.');
        clauses.push('(' + order.column + order.op + '? OR (' + order.column + '=? AND e.seq<?))');
        values.push(Number(anchor.value), Number(anchor.value), options.after);
      } else {
        clauses.push('e.seq < ?');
        values.push(options.after);
      }
    }
    const limit = options.limit ?? 50;
    if (!Number.isInteger(limit) || limit < 1 || limit > 250) {
      throw new WieError('INVALID_LIMIT', 'El límite de resultados debe estar entre 1 y 250.');
    }
    const columns = 'e.seq, e.id, e.session_id, e.time, e.type, e.url, e.origin, e.status, e.method, e.mime, ' +
      'e.resource, e.bytes, e.state, e.truncated, e.failure, e.parent_id, e.direction, e.fields_limited, ' +
      'e.endpoint, e.shape, e.target, e.delivery, e.body_bytes, e.redactions, e.response_policies';
    const where = clauses.length ? ' WHERE ' + clauses.join(' AND ') : '';
    const rows = this.#db.prepare('SELECT ' + columns + (options.includeBody ? ', e.body' : '') +
      ' FROM evidence e' + where + ' ORDER BY ' + (order ? order.column + ' ' + order.direction + ',' : '') + 'e.seq DESC LIMIT ?').all(...values, limit + 1)
      .map(row => ({ ...row, redactions: row.redactions === null ? null :
        JSON.parse(String(row.redactions)) as RedactionDiagnostics, response_policies: row.response_policies === null ? null :
        JSON.parse(String(row.response_policies)) as ResponsePolicies })) as unknown as EvidenceRow[];
    const more = rows.length > limit;
    if (more) rows.pop();
    return { rows, nextCursor: more ? rows.at(-1)?.seq ?? null : null };
  }

  counts(sessionId: string): { type: EvidenceType; state: RawEvidence['state']; total: number }[] {
    return this.#db.prepare(
      'SELECT type, state, count(*) AS total FROM evidence WHERE session_id = ? GROUP BY type, state ORDER BY type, state',
    ).all(sessionId) as ReturnType<EvidenceStore['counts']>;
  }

  coverage(sessionId: string): { target: string | null; delivery: string | null; records: number; evidenceId: string }[] {
    return this.#db.prepare([
      'SELECT target,delivery,count(*) AS records,min(id) AS evidenceId FROM evidence WHERE session_id=?',
      'GROUP BY target,delivery ORDER BY target,delivery',
    ].join(' ')).all(sessionId) as ReturnType<EvidenceStore['coverage']>;
  }

  fields(id: string): string[] {
    return this.#db.prepare('SELECT path FROM evidence_fields WHERE evidence_id = ? ORDER BY path').all(id)
      .map(row => String(row.path));
  }

  fieldDetails(id: string): Field[] {
    return this.#fieldsByEvidence.all(id).map(row => ({
      path: String(row.path), occurrences: Number(row.occurrences), types: JSON.parse(String(row.kinds)) as Field['types'],
      values: JSON.parse(String(row.digests)) as string[], limited: Boolean(row.values_limited),
    }));
  }

  endpoints(sessionId: string, limit = -1, after = 0): Endpoint[] {
    return this.#db.prepare([
      'SELECT endpoint AS key, origin, count(*) AS records, sum(shape IS NOT NULL) AS json,',
      'sum(state IN (' + unavailable + ') OR fields_limited=1) AS incomplete, min(id) AS evidenceId',
      'FROM evidence WHERE session_id=? AND endpoint IS NOT NULL GROUP BY endpoint, origin ORDER BY endpoint LIMIT ? OFFSET ?',
    ].join(' ')).all(sessionId, limit, after) as unknown as Endpoint[];
  }

  *comparisonEndpoints(before: string, after: string): Iterable<{ key: string; left?: Endpoint; right?: Endpoint }> {
    const statement = this.#db.prepare(
      'SELECT session_id, endpoint AS key, origin, count(*) AS records, sum(shape IS NOT NULL) AS json,' +
      ' sum(state IN (' + unavailable + ') OR fields_limited=1) AS incomplete,min(id) AS evidenceId' +
      ' FROM evidence WHERE session_id IN (?,?) AND endpoint IS NOT NULL' +
      ' GROUP BY session_id,endpoint,origin ORDER BY endpoint,session_id');
    let pair: { key: string; left?: Endpoint; right?: Endpoint } | undefined;
    for (const raw of statement.iterate(before, after)) {
      const { session_id, ...row } = raw;
      const endpoint = row as unknown as Endpoint;
      if (pair && pair.key !== endpoint.key) { yield pair; pair = undefined; }
      pair ??= { key: endpoint.key };
      if (session_id === before) pair.left = endpoint;
      if (session_id === after) pair.right = endpoint;
    }
    if (pair) yield pair;
  }

  endpointRows(sessionId: string, endpoint: string): Iterable<StructuralRow> {
    return this.#rowsByEndpoint.iterate(sessionId, endpoint) as unknown as Iterable<StructuralRow>;
  }

  endpointCount(sessionId: string): number {
    return Number(this.#db.prepare('SELECT count(DISTINCT endpoint) AS n FROM evidence WHERE session_id=?').get(sessionId)?.n);
  }

  schemaGroups(sessionId: string, endpoint?: string, limit = -1): { shape: string; records: number; evidenceId: string }[] {
    return this.#db.prepare('SELECT shape,count(*) AS records,min(id) AS evidenceId FROM evidence WHERE session_id=? AND shape IS NOT NULL' +
      (endpoint === undefined ? '' : ' AND endpoint=?') + ' GROUP BY shape ORDER BY records DESC,shape LIMIT ?')
      .all(...(endpoint === undefined ? [sessionId] : [sessionId, endpoint]), limit) as ReturnType<EvidenceStore['schemaGroups']>;
  }

  relatedStructures(sessionId: string, limit: number) {
    return this.#db.prepare([
      'WITH samples AS (SELECT shape,endpoint,count(*) AS records,min(id) AS witness FROM evidence',
      'WHERE session_id=? AND endpoint IS NOT NULL AND shape IS NOT NULL GROUP BY shape,endpoint),',
      'groups AS (SELECT shape,sum(records) AS records,count(*) AS endpoints,min(endpoint) AS first,max(endpoint) AS last',
      'FROM samples GROUP BY shape HAVING count(*)>1)',
      'SELECT g.records,g.endpoints,a.witness AS firstId,b.witness AS lastId FROM groups g',
      'JOIN samples a ON a.shape=g.shape AND a.endpoint=g.first',
      'JOIN samples b ON b.shape=g.shape AND b.endpoint=g.last ORDER BY g.records DESC,g.shape LIMIT ?',
    ].join(' ')).all(sessionId, limit)
      .map(row => ({ records: Number(row.records), endpoints: Number(row.endpoints), firstId: String(row.firstId), lastId: String(row.lastId) }));
  }

  repeats(sessionId: string, limit = -1): { endpoint: string; records: number; firstId: string; lastId: string }[] {
    return this.#db.prepare([
      'SELECT endpoint,count(*) AS records,min(id) AS firstId,max(id) AS lastId FROM evidence',
      'WHERE session_id=? AND endpoint IS NOT NULL AND content_hash IS NOT NULL',
      'GROUP BY endpoint,content_hash HAVING count(*)>1 ORDER BY records DESC,endpoint,firstId LIMIT ?',
    ].join(' ')).all(sessionId, limit) as ReturnType<EvidenceStore['repeats']>;
  }

  redundant(sessionId: string, limit = -1): { endpoint: string; otherEndpoint: string; evidenceId: string; otherId: string; endpoints: number }[] {
    return this.#db.prepare([
      'WITH copies AS (SELECT content_hash,endpoint,min(id) AS id FROM evidence',
      'WHERE session_id=? AND endpoint IS NOT NULL AND content_hash IS NOT NULL GROUP BY content_hash,endpoint),',
      'groups AS (SELECT content_hash,min(endpoint) AS first,max(endpoint) AS last,count(*) AS total',
      'FROM copies GROUP BY content_hash HAVING count(*)>1)',
      'SELECT a.endpoint,b.endpoint AS otherEndpoint,a.id AS evidenceId,b.id AS otherId,g.total AS endpoints',
      'FROM groups g JOIN copies a ON a.content_hash=g.content_hash AND a.endpoint=g.first',
      'JOIN copies b ON b.content_hash=g.content_hash AND b.endpoint=g.last ORDER BY g.total DESC,a.endpoint,b.endpoint,a.id LIMIT ?',
    ].join(' ')).all(sessionId, limit) as ReturnType<EvidenceStore['redundant']>;
  }

  structuralFields(sessionId: string, endpoint?: string, shape?: string): Iterable<{ id: string; field: Field }> {
    const clauses = ['e.session_id=?'];
    const args = [sessionId];
    if (endpoint !== undefined) { clauses.push('e.endpoint=?'); args.push(endpoint); }
    if (shape !== undefined) { clauses.push('e.shape=?'); args.push(shape); }
    const rows = this.#db.prepare(
      'SELECT f.* FROM evidence e JOIN evidence_fields f ON f.evidence_id=e.id WHERE ' + clauses.join(' AND ') +
      ' ORDER BY e.seq, f.path',
    ).iterate(...args);
    return (function* () {
      for (const row of rows) yield { id: String(row.evidence_id), field: {
        path: String(row.path), occurrences: Number(row.occurrences), types: JSON.parse(String(row.kinds)) as Field['types'],
        values: JSON.parse(String(row.digests)) as string[], limited: Boolean(row.values_limited),
      } };
    })();
  }

  sessions(limit = 250, offset = 0, query = ''): Session[] {
    return this.#db.prepare("SELECT * FROM sessions WHERE instr(lower(id || ' ' || status || ' ' || origins),lower(?))>0" +
      ' ORDER BY rowid DESC LIMIT ? OFFSET ?').all(query, limit, offset).map(decodeSession);
  }

  recordLabResults(proofs: { sessionId: string; code: string; evidenceId: string }[]): void {
    transaction(this.#db, () => {
      const write = this.#db.prepare([
        'INSERT INTO lab_results(session_id,code,evidence_id)',
        'SELECT e.session_id,?,e.id FROM evidence e JOIN sessions s ON s.id=e.session_id',
        "WHERE e.session_id=? AND e.id=? AND s.status='complete'",
      ].join(' '));
      for (const proof of proofs) {
        if (write.run(proof.code, proof.sessionId, proof.evidenceId).changes !== 1) {
          throw new WieError('LAB_EVIDENCE_NOT_FOUND', 'El resultado requiere evidencia de la sesión verificada.');
        }
      }
    });
  }

  labResults(sessionId: string): { code: string; evidenceId: string }[] {
    return this.#db.prepare('SELECT code,evidence_id AS evidenceId FROM lab_results WHERE session_id=? ORDER BY code,evidence_id')
      .all(sessionId) as ReturnType<EvidenceStore['labResults']>;
  }
}
