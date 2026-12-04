import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, realpathSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { compareSessions } from '../analysis/difference.js';
import { captureBudgets } from '../capture/budgets.js';
import { checkpointedDatabase } from '../mcp/config.js';
import { ruleIds, states } from '../mcp/projection.js';
import { reviewCandidates } from '../mcp/review.js';
import { observationKinds } from '../analysis/javascript.js';
import { WieError } from '../model.js';
import { makeExecutiveReport, makeReport } from '../reporting/report.js';
import { EvidenceStore } from '../storage/evidence-store.js';
import { failed, validate, type DesktopMethod, type Result, type Validated } from './contracts.js';
import { draftResearch } from './handoff.js';
import { DesktopJobs } from './jobs.js';
import { localDiscoveries, localSearch } from './discovery.js';

const pageSize = 25;
const maxSchemaFields = 65_536;
const bodyPreviewBytes = 32_768;

function localOutsideRepository(path: string, repository: string): string {
  const absolute = resolve(path);
  if (/^[\\/]{2}/.test(absolute) || absolute.slice(process.platform === 'win32' ? 2 : 0).includes(':')) {
    throw new WieError('INVALID_LOCATION', 'Usa una ruta local fuera del repositorio.');
  }
  let ancestor = absolute;
  while (!existsSync(ancestor) && dirname(ancestor) !== ancestor) ancestor = dirname(ancestor);
  const canonical = resolve(realpathSync(ancestor), relative(ancestor, absolute));
  const location = relative(realpathSync(repository), canonical);
  if (!location || !isAbsolute(location) && location !== '..' && !location.startsWith('..' + sep)) {
    throw new WieError('INVALID_LOCATION', 'Guarda las capturas y aprobaciones fuera del repositorio.');
  }
  return canonical;
}

export class DesktopService {
  readonly #root: string;
  readonly #jobs = new DesktopJobs();
  #database: string;
  #draft?: ReturnType<typeof draftResearch> | undefined;
  #handoff?: { token: string; launch: string } | undefined;
  #report?: { token: string; markdown: string } | undefined;
  #comparison?: { key: string; snapshot: () => void; value: ReturnType<typeof compareSessions> } | undefined;
  #names: Record<string, string>;

  constructor(root: string, private readonly repository: string) {
    this.#root = localOutsideRepository(root, repository);
    mkdirSync(this.#root, { recursive: true });
    const names = join(this.#root, 'session-names.json');
    this.#names = existsSync(names) ? JSON.parse(readFileSync(names, 'utf8')) as Record<string, string> : {};
    this.#database = localOutsideRepository(join(this.#root, 'evidence.sqlite'), repository);
    if (!existsSync(this.#database)) this.#open().close();
  }

  #open(readOnly = false) { return new EvidenceStore(this.#database, readOnly); }
  #read<T>(operation: (store: EvidenceStore) => T): T {
    const store = this.#open(true);
    try { return operation(store); }
    finally { store.close(); }
  }

  #invalidate() {
    this.#draft = this.#handoff = this.#report = this.#comparison = undefined;
  }

  selectDatabase(path: string) {
    this.#jobs.ensureIdle();
    const selected = localOutsideRepository(path, this.repository);
    if (!statSync(selected, { throwIfNoEntry: false })?.isFile()) throw new WieError('DB_OPEN', 'Selecciona un archivo WIE v4.');
    new EvidenceStore(selected, true).close();
    this.#database = selected;
    this.#invalidate();
    return this.handlers.settings({});
  }

  shutdown() { return this.#jobs.shutdown(); }

  readonly handlers = {
    settings: (_: Validated<'settings'>) => ({ database: this.#database, node: process.versions.node, capture: captureBudgets(),
      filters: { ruleIds, states, observationKinds } }),
    sessions: ({ offset, query }: Validated<'sessions'>) => this.#read(store => {
      const rows = store.sessions(pageSize + 1, offset, query);
      return { rows: rows.slice(0, pageSize).map(row => ({ ...row, name: this.#names[row.id] ?? '' })),
        next: rows.length > pageSize ? offset + pageSize : null };
    }),
    nameSession: ({ sessionId, name }: Validated<'nameSession'>) => {
      this.#read(store => store.session(sessionId));
      const next = { ...this.#names };
      if (name) next[sessionId] = name; else delete next[sessionId];
      const temporary = join(this.#root, 'session-names-' + randomUUID() + '.tmp');
      writeFileSync(temporary, JSON.stringify(next), { flag: 'wx', mode: 0o600 });
      renameSync(temporary, join(this.#root, 'session-names.json'));
      this.#names = next;
      return { name };
    },
    overview: ({ sessionId }: Validated<'overview'>) => this.#read(store => {
      const session = store.session(sessionId);
      const read = store.investigation();
      return { session, counts: store.counts(sessionId), deliveries: store.coverage(sessionId), schema: read.schemaCoverage(sessionId),
        javascript: { ...store.javascript.summary(sessionId), incomplete: store.javascript.incomplete(sessionId) },
        security: store.security.coverage(session) };
    }),
    discoveries: ({ sessionId }: Validated<'discoveries'>) => this.#read(store => localDiscoveries(store, sessionId)),
    globalSearch: (input: Validated<'globalSearch'>) => this.#read(store => localSearch(store, input)),
    job: (_: Validated<'job'>) => this.#jobs.current,
    capture: (input: Validated<'capture'>) => {
      this.#jobs.ensureIdle();
      this.#invalidate();
      return this.#jobs.capture(() => this.#open(), input);
    },
    prepare: ({ sessionIds, batches, skipIncomplete }: Validated<'prepare'>) => {
      this.#jobs.ensureIdle();
      const sessions = this.#read(store => sessionIds.map(id => store.session(id)));
      this.#invalidate();
      return this.#jobs.prepare(() => this.#open(), skipIncomplete ? sessions.filter(session => session.status === 'complete') : sessions, batches);
    },
    stop: ({ jobId, cancel }: Validated<'stop'>) => this.#jobs.stop(jobId, cancel),
    recover: ({ sessionId }: Validated<'recover'>) => {
      this.#jobs.ensureIdle();
      this.#invalidate();
      const store = this.#open();
      try { return store.recover(sessionId); }
      finally { store.close(); }
    },
    network: (input: Validated<'network'>) => this.#read(store => {
      store.session(input.sessionId);
      const { sessionId, query, url, field, type, state, status, after } = input;
      return store.searchPage({ sessionId, limit: pageSize, ...(query ? { query } : {}), ...(url ? { url } : {}),
        ...(field ? { field } : {}), ...(type ? { type } : {}), ...(state ? { state } : {}),
        ...(status ? { status } : {}), ...(after ? { after } : {}) });
    }),
    schema: ({ sessionId, offset, evidenceId, query }: Validated<'schema'>) => this.#read(store => {
      store.session(sessionId);
      if (evidenceId) findEvidence(store, sessionId, evidenceId);
      const scope = { sessionId, ...(evidenceId ? { evidenceId } : {}), ...(query ? { contains: query } : {}) };
      const read = store.investigation();
      if (read.fieldRows({ sessionId, ...(evidenceId ? { evidenceId } : {}) }, maxSchemaFields + 1) > maxSchemaFields) {
        throw new WieError('WORKLOAD_LIMIT', 'El inventario supera 65.536 filas. Filtra por ID de evidencia.');
      }
      const rows = read.schema(scope, pageSize + 1, offset);
      return { rows: rows.slice(0, pageSize), next: rows.length > pageSize ? offset + pageSize : null };
    }),
    javascript: ({ sessionId, offset, evidenceId, query, kind, issues }: Validated<'javascript'>) => this.#read(store => {
      store.session(sessionId);
      if (evidenceId) findEvidence(store, sessionId, evidenceId);
      const work = store.investigation().javascriptWork(sessionId, 4097, evidenceId);
      if (work.sources > 4096 || work.bytes > 24 * 1024 ** 2) {
        throw new WieError('WORKLOAD_LIMIT', 'La consulta AST supera el presupuesto local. Filtra por ID de evidencia.');
      }
      return store.javascript.search(sessionId, { limit: pageSize, ...(evidenceId ? { id: evidenceId } : {}),
        ...(query ? { query } : {}), ...(kind ? { kind } : {}),
        ...(issues ? { issuesOnly: true, issueOffset: offset } : { offset }) });
    }),
    security: ({ sessionId, rule, evidenceId, after }: Validated<'security'>) => this.#read(store => store.security.search(
      store.session(sessionId), { limit: pageSize, ...(rule ? { rule } : {}), ...(evidenceId ? { id: evidenceId } : {}), ...(after ? { after } : {}) })),
    evidence: ({ sessionId, evidenceId }: Validated<'evidence'>) => this.#read(store => {
      const meta = findEvidence(store, sessionId, evidenceId);
      const body = store.investigation().bodyPreview(sessionId, evidenceId, bodyPreviewBytes);
      const fields = store.fieldDetails(evidenceId).map(({ values: _values, ...field }) => field);
      return { meta, body, bodyLimited: body !== null && meta.body_bytes > bodyPreviewBytes, fields,
        eligible: reviewCandidates(store, sessionId, evidenceId) };
    }),
    comparison: ({ sessionId, baseline, offset, query }: Validated<'comparison'>) => {
      this.#jobs.ensureIdle();
      if (baseline === sessionId) throw new WieError('INVALID_ARGUMENTS', 'Selecciona dos sesiones diferentes.');
      const key = baseline + '/' + sessionId;
      let stored = this.#comparison;
      if (stored?.key === key) {
        try { stored.snapshot(); } catch { stored = undefined; }
      }
      if (stored?.key !== key) {
        const snapshot = checkpointedDatabase(this.#database);
        const store = new EvidenceStore(snapshot.uri, true);
        try {
          const read = store.investigation();
          if ([baseline, sessionId].some(id => read.records(id, 2049) > 2048 || read.fieldRows({ sessionId: id }, 16385) > 16384)) {
            throw new WieError('WORKLOAD_LIMIT', 'La comparación admite 2048 evidencias y 16.384 campos por sesión.');
          }
          stored = { key, value: compareSessions(store, baseline, sessionId, 1000), snapshot: snapshot.verify };
          snapshot.verify();
          this.#comparison = stored;
        } finally { store.close(); }
      }
      const { entries, coverage, omitted } = stored.value;
      const search = query?.toLowerCase();
      const all = [...entries, ...coverage].filter(row => !search ||
        [row.kind, row.path, row.endpoint, row.detail].some(value => value?.toLowerCase().includes(search)));
      return { rows: all.slice(offset, offset + pageSize), next: all.length > offset + pageSize ? offset + pageSize : null, omitted };
    },
    report: ({ sessionId, baseline, format }: Validated<'report'>) => this.#read(store => {
      this.#jobs.ensureIdle();
      const read = store.investigation();
      if ([sessionId, ...(baseline ? [baseline] : [])].some(id => read.records(id, 4001) > 4000 ||
          read.fieldRows({ sessionId: id }, maxSchemaFields + 1) > maxSchemaFields)) {
        throw new WieError('WORKLOAD_LIMIT', 'El informe supera el presupuesto local por sesión.');
      }
      const markdown = format === 'executive' ? makeExecutiveReport(store, sessionId, baseline) : makeReport(store, sessionId, 25, baseline);
      return this.#report = { token: randomUUID(), markdown };
    }),
    research: (input: Validated<'research'>) => {
      this.#jobs.ensureIdle();
      this.#handoff = undefined;
      this.#draft = draftResearch(this.#database, this.#root, input);
      return this.#draft.preview;
    },
    handoff: ({ reviewId }: Validated<'handoff'>) => {
      this.#jobs.ensureIdle();
      if (this.#draft?.preview.reviewId !== reviewId) throw new WieError('REVIEW_EXPIRED', 'Genera y revisa un resumen actualizado.');
      return this.#handoff = this.#draft.authorize();
    },
    copy: ({ token, source }: Validated<'copy'>) => {
      const content = source === 'handoff' && this.#handoff?.token === token ? this.#handoff.launch :
        source === 'report' && this.#report?.token === token ? this.#report.markdown : undefined;
      if (content === undefined) throw new WieError('COPY_EXPIRED', 'Genera el contenido de nuevo antes de copiarlo.');
      return content;
    },
    saveReport: ({ token }: Validated<'saveReport'>) => this.handlers.copy({ source: 'report', token }),
    database: (_: Validated<'database'>) => this.handlers.settings({}),
  };

  dispatch<M extends DesktopMethod>(method: M, input: unknown): Result<ReturnType<DesktopService['handlers'][M]>> {
    try {
      if (!Object.hasOwn(this.handlers, method)) throw new WieError('UNKNOWN_OPERATION', 'Operación desconocida.');
      const handler = this.handlers[method] as unknown as (value: Validated<M>) => ReturnType<DesktopService['handlers'][M]>;
      return { ok: true, value: handler(validate(method, input)) };
    } catch (error) { return failed(error); }
  }
}

function findEvidence(store: EvidenceStore, sessionId: string, evidenceId: string) {
  const [row] = store.search({ sessionId, id: evidenceId, limit: 1 });
  if (!row) throw new WieError('EVIDENCE_NOT_FOUND', 'La evidencia no pertenece a esta sesión.');
  return row;
}
