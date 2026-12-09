import { createHash, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, realpathSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { compareSessions, type Difference } from '../analysis/difference.js';
import { captureBudgets } from '../capture/budgets.js';
import { checkpointedDatabase } from '../mcp/config.js';
import { ruleIds, states } from '../mcp/projection.js';
import { reviewCandidates } from '../mcp/review.js';
import { javascriptKind } from '../analysis/javascript-media.js';
import { observationKinds } from '../analysis/javascript.js';
import { WieError } from '../model.js';
import { makeExecutiveReport, makeReport } from '../reporting/report.js';
import { EvidenceStore } from '../storage/evidence-store.js';
import { failed, validate, type DesktopMethod, type Result, type Validated } from './contracts.js';
import { draftResearch } from './handoff.js';
import { DesktopJobs } from './jobs.js';
import { ExternalReports, safeExternalExport } from './external-reports.js';
import { jsonBranch, sourceSegment } from './evidence-view.js';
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
  readonly #reports: ExternalReports;
  #draft?: ReturnType<typeof draftResearch> | undefined;
  #handoff?: { token: string; launch: string; authorizedAt: string } | undefined;
  #report?: { token: string; markdown: string } | undefined;
  #comparison?: { key: string; snapshot: () => void; value: ReturnType<typeof compareSessions> } | undefined;
  #names: Record<string, string>;

  constructor(root: string, private readonly repository: string) {
    this.#root = localOutsideRepository(root, repository);
    mkdirSync(this.#root, { recursive: true });
    this.#reports = new ExternalReports(join(this.#root, 'investigation-reports.sqlite'));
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

  #reportScope() { return createHash('sha256').update(this.#database).digest('hex'); }

  importReport(raw: unknown, markdown: string) {
    const input = validate('importReport', raw);
    const draft = this.#draft;
    const approval = this.#handoff;
    if (!draft || !approval || approval.token !== input.token) {
      throw new WieError('REVIEW_EXPIRED', 'Autoriza la revisión de esta investigación antes de importar el informe.');
    }
    const { brief, limits, briefBytes } = draft.preview;
    return this.#reports.save(this.#reportScope(), {
      sessionIds: draft.request.sessionIds, objective: draft.request.objective, preset: draft.request.preset,
      authorizedAt: approval.authorizedAt, status: input.status, model: input.model ?? null, durationSeconds: input.durationSeconds ?? null,
      usage: null, limits: { ...limits, briefBytes },
      coverage: { missing: brief.missing, limitedSections: brief.budget.limitedSections },
    }, markdown);
  }

  analysisTarget() {
    this.#jobs.ensureIdle();
    return { root: this.#root, repository: this.repository, database: this.#database };
  }

  keepReport(report: { token: string; markdown: string }) { this.#report = report; }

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
    discoveries: ({ sessionId, baseline }: Validated<'discoveries'>) => this.#read(store => localDiscoveries(store, sessionId, baseline)),
    globalSearch: (input: Validated<'globalSearch'>) => this.#read(store => localSearch(store, input)),
    job: (_: Validated<'job'>) => this.#jobs.current,
    cancelAnalysis: (_: Validated<'cancelAnalysis'>) => false as boolean,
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
      const { sessionId, query, url, field, type, state, status, after, sort } = input;
      return store.searchPage({ sessionId, sort, limit: pageSize, ...(query ? { query } : {}), ...(url ? { url } : {}),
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
      const review = reviewCandidates(store, sessionId, evidenceId);
      return { meta, body, sourceKind: javascriptKind({ url: meta.url, type: meta.type, mime: meta.mime ?? '', resource: meta.resource ?? '' }),
        jsonAvailable: Boolean(meta.shape || fields.length || /json/i.test(meta.mime ?? '')), bodyLimited: body !== null && meta.body_bytes > bodyPreviewBytes, fields,
        ...review };
    }),
    jsonBranch: (input: Validated<'jsonBranch'>) => this.#read(store => jsonBranch(store, input)),
    sourceSegment: (input: Validated<'sourceSegment'>) => this.#read(store => sourceSegment(store, input)),
    comparison: ({ sessionId, baseline, offset, query }: Validated<'comparison'>) => {
      this.#jobs.ensureIdle();
      if (baseline === sessionId) throw new WieError('INVALID_ARGUMENTS', 'Selecciona dos sesiones diferentes.');
      const search = query?.toLowerCase();
      const matches = (row: Difference) => !search ||
        [row.kind, row.path, row.endpoint, row.detail].some(value => value?.toLowerCase().includes(search));
      const from = Math.floor(offset / 250) * 250;
      const key = JSON.stringify([baseline, sessionId, search, from]);
      let stored = this.#comparison;
      if (stored?.key === key) {
        try { stored.snapshot(); } catch { stored = undefined; }
      }
      if (stored?.key !== key) {
        const snapshot = checkpointedDatabase(this.#database);
        const store = new EvidenceStore(snapshot.uri, true);
        try {
          const value = compareSessions(store, baseline, sessionId, 250, undefined, { offset: from, filter: matches });
          stored = { key, value, snapshot: snapshot.verify };
          snapshot.verify();
          this.#comparison = stored;
        } finally { store.close(); }
      }
      const { entries, coverage, matches: count, total } = stored.value;
      const rows = offset < count ? entries.slice(offset - from, offset - from + pageSize) : [];
      const extra = coverage.filter(matches);
      if (rows.length < pageSize) rows.push(...extra.slice(Math.max(0, offset - count), Math.max(0, offset - count) + pageSize - rows.length));
      return { rows, next: count + extra.length > offset + pageSize ? offset + pageSize : null, omitted: 0, total: total + coverage.length };
    },
    report: ({ sessionId, baseline, format }: Validated<'report'>) => this.#read(store => {
      this.#jobs.ensureIdle();
      const markdown = store.investigation().snapshot(() => format === 'executive' ?
        makeExecutiveReport(store, sessionId, baseline) : makeReport(store, sessionId, 25, baseline));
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
      return this.#handoff = { ...this.#draft.authorize(), authorizedAt: new Date().toISOString() };
    },
    importReport: (_: Validated<'importReport'>): ReturnType<DesktopService['importReport']> | null => {
      throw new WieError('REPORT_PICKER_REQUIRED', 'Selecciona el informe mediante el diálogo de WIE.');
    },
    aiReports: ({ offset }: Validated<'aiReports'>) => this.#reports.list(this.#reportScope(), offset),
    aiReport: ({ id }: Validated<'aiReport'>) => {
      const report = this.#reports.get(this.#reportScope(), id);
      const token = randomUUID();
      this.#report = { token, markdown: safeExternalExport(report) };
      return { ...report, token };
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
