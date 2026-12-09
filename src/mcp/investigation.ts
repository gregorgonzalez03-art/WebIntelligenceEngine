import { compareSessions } from '../analysis/difference.js';
import { configPath } from '../analysis/intelligence.js';
import type { ObservationKind } from '../analysis/javascript.js';
import { securityRules, type SecurityRuleId } from '../analysis/security.js';
import { evidenceTypes, WieError, type EvidenceType } from '../model.js';
import type { EvidenceStore, Session } from '../storage/evidence-store.js';
import type { FieldScope, InvestigationQueries } from '../storage/investigation-queries.js';
import type { ApprovedReview, ApprovedScalar } from './config.js';
import { packBrief, type BriefInput, type Section } from './brief.js';
import { resolveDisclosures, type Disclosure } from './review.js';
import { choice, delivery, issue, issueCounts, labProof, position, Projection, ruleIds, safeId, states, status, target } from './projection.js';

export type Position = number | string;
export interface View {
  summary?: Record<string, unknown>;
  rows?: readonly unknown[];
  next?: (consumed: number) => Position;
  hasMore?: boolean;
  detailsLimited?: boolean;
}

type BoundedInput = { sessionId: string; evidenceId?: string | undefined; endpointEvidenceId?: string | undefined };
type FieldInput = BoundedInput & { fieldRef?: string | undefined };
export const coverageSections = ['capture', 'targets', 'javascript', 'security', 'lab'] as const;

const sessionCap = 4000;
const schemaFields = 16_384;
const javascriptSources = 1024;
const javascriptBytes = 8 * 1024 * 1024;

function offsetPage<T>(rows: T[], limit: number, offset: number, more = rows.length > limit): View {
  return { rows: rows.slice(0, limit), next: consumed => offset + consumed, hasMore: more };
}

export class Investigation {
  readonly #read: InvestigationQueries;
  readonly #projection: Projection;
  readonly #approved = new Map<string, ApprovedScalar[]>();
  readonly #disclosures: Disclosure[];
  readonly #byEvidence = new Map<string, Disclosure[]>();
  #comparison?: { key: string; data: ReturnType<typeof compareSessions> };
  #cachedBrief?: { key: string; data: ReturnType<typeof packBrief> };

  constructor(private readonly store: EvidenceStore, private readonly permitted: ReadonlySet<string>,
      approved: ApprovedReview, private readonly verifyDatabase: () => void) {
    this.#read = store.investigation();
    this.#projection = new Projection(approved.names);
    this.#read.configureReadOnly();
    this.#disclosures = this.snapshot(() => {
      for (const id of permitted) store.session(id);
      for (const item of approved.scalars) {
        if (!permitted.has(item.sessionId) || !this.#read.matchesApprovedScalar(item.sessionId, item.evidenceId, item.path, item.value)) {
          throw new WieError('INVALID_REVIEW', 'An approved scalar does not match the configured evidence.');
        }
        const values = this.#approved.get(item.evidenceId) ?? [];
        if (values.some(value => value.path === item.path)) throw new WieError('INVALID_REVIEW', 'Duplicate scalar approval.');
        values.push(item);
        this.#approved.set(item.evidenceId, values);
      }
      const scoped = resolveDisclosures(store, permitted, approved.disclosures ?? []);
      if (scoped.some((item, index) => item.value !== approved.disclosures?.[index]?.value)) {
        throw new WieError('INVALID_REVIEW', 'The approved value does not match the captured evidence.');
      }
      return scoped;
    });
    for (const item of this.#disclosures) {
      const items = this.#byEvidence.get(item.evidenceId) ?? [];
      items.push(item);
      this.#byEvidence.set(item.evidenceId, items);
    }
  }

  snapshot<T>(read: () => T): T {
    this.verifyDatabase();
    try { return this.#read.snapshot(read); }
    finally { this.verifyDatabase(); }
  }

  #session(id: string): Session {
    if (!this.permitted.has(id)) throw new WieError('SESSION_DENIED', 'Session is outside the configured scope.');
    return this.store.session(id);
  }

  #row(sessionId: string, evidenceId: string) {
    const [row] = this.store.search({ sessionId, id: evidenceId, limit: 1 });
    if (!row) throw new WieError('EVIDENCE_NOT_FOUND', 'Evidence is unavailable in this session.');
    return row;
  }

  #bound(sessionId: string, cap = sessionCap): number {
    const records = this.#read.records(sessionId, cap + 1);
    if (records > cap) throw new WieError('WORKLOAD_LIMIT', 'The selected data exceeds this tool’s investigation budget.');
    return records;
  }

  #endpoint(sessionId: string, id: string) {
    const { endpoint } = this.#row(sessionId, id);
    if (endpoint === null) throw new WieError('ENDPOINT_UNAVAILABLE', 'Evidence has no endpoint inventory entry.');
    return endpoint;
  }

  #field(ref: string, evidenceId?: string): string {
    const raw = this.#projection.fieldPath(ref, evidenceId);
    if (raw === undefined) throw new WieError('FIELD_UNAVAILABLE', 'Use a fieldRef returned by this server.');
    return raw;
  }

  #reviewed(evidenceId: string, kind: Disclosure['kind'], path?: string) {
    return this.#byEvidence.get(evidenceId)?.find(item => item.kind === kind && (path === undefined || item.path === path));
  }

  #validScalars(sessionId: string, evidenceId: string): ApprovedScalar[] {
    return (this.#approved.get(evidenceId) ?? []).filter(item => item.sessionId === sessionId &&
      this.#read.matchesApprovedScalar(sessionId, evidenceId, item.path, item.value));
  }

  #analysis(session: Session, security = this.store.security.coverage(session)) {
    const js = this.store.javascript.summary(session.id);
    return {
      javascript: { ...js, ...this.#pending(js, 'js-analyze') },
      security: { total: security.total, processed: security.processed, pending: security.pending, incomplete: security.incomplete,
        ...this.#pending(security, 'security-analyze') },
      captureIncomplete: security.captureIncomplete,
    };
  }

  #pending(counts: { total: number; processed: number; pending: number }, command: 'js-analyze' | 'security-analyze') {
    let state = 'complete';
    if (!counts.total) state = 'not_applicable';
    else if (counts.pending) state = counts.processed ? 'partial' : 'pending';
    return { state, localCommand: counts.pending ? 'npm.cmd run wie -- ' + command + ' --db $wieDb --session $wieSession' : null };
  }

  overview(id: string): View {
    const session = this.#session(id);
    const records = this.#bound(id);
    const analysis = this.#analysis(session);
    return { summary: { sessionId: id, captureStatus: status(session.status), records, originCount: session.origins.length,
      schema: this.#read.schemaCoverage(id), ...analysis, labResultsAvailable: this.#read.labResults(id, 1).length > 0,
      category: 'direct_observation', confidence: 'high' } };
  }

  search(input: FieldInput & { type?: EvidenceType | undefined; state?: string | undefined; status?: number | undefined },
      limit: number, before?: number): View {
    const { sessionId, evidenceId, endpointEvidenceId, fieldRef, type, state, status } = input;
    this.#session(sessionId);
    if (evidenceId) this.#row(sessionId, evidenceId);
    else this.#bound(sessionId);
    const rows = this.store.search({ sessionId, limit: limit + 1,
      ...(evidenceId ? { id: evidenceId } : {}), ...(endpointEvidenceId ? { endpoint: this.#endpoint(sessionId, endpointEvidenceId) } : {}),
      ...(fieldRef ? { field: this.#field(fieldRef, evidenceId) } : {}), ...(type ? { type } : {}), ...(state ? { state } : {}),
      ...(status !== undefined ? { status } : {}), ...(before !== undefined ? { after: before } : {}),
    });
    return { summary: { sessionId, scope: 'indexed_structure_and_metadata' },
      rows: rows.slice(0, limit).map(row => this.#projection.evidence(row)),
      next: consumed => rows[consumed - 1]?.seq ?? 0, hasMore: rows.length > limit };
  }

  endpoints(id: string, limit: number, offset: number): View {
    this.#session(id);
    this.#bound(id);
    return { summary: { sessionId: id }, ...offsetPage(this.store.endpoints(id, limit + 1, offset).map(row => ({
      ...this.#projection.endpoint(row.key), records: row.records, json: row.json, incomplete: row.incomplete,
      evidenceId: safeId(row.evidenceId), category: 'direct_observation', confidence: 'high',
    })), limit, offset) };
  }

  schema(input: FieldInput, limit: number, offset: number): View {
    const { sessionId, evidenceId, endpointEvidenceId, fieldRef } = input;
    this.#session(sessionId);
    if (evidenceId) this.#row(sessionId, evidenceId);
    const scope: FieldScope = { sessionId, ...(evidenceId ? { evidenceId } : {}),
      ...(endpointEvidenceId ? { endpoint: this.#endpoint(sessionId, endpointEvidenceId) } : {}),
      ...(fieldRef ? { path: this.#field(fieldRef, evidenceId) } : {}) };
    if (!evidenceId && scope.endpoint === undefined) this.#bound(sessionId);
    else if (!evidenceId && scope.endpoint !== undefined && this.#read.endpointRecords(sessionId, scope.endpoint, sessionCap + 1) > sessionCap) {
      throw new WieError('WORKLOAD_LIMIT', 'The selected endpoint exceeds this tool’s investigation budget.');
    }
    if (this.#read.fieldRows(scope, schemaFields + 1) > schemaFields) {
      throw new WieError('WORKLOAD_LIMIT', 'Narrow the schema query with an endpoint, evidence ID or field reference.');
    }
    const rows = this.#read.schema(scope, limit + 1, offset).map(row => ({
      ...this.#projection.field(row.path, evidenceId && this.#reviewed(evidenceId, 'name', row.path) ? evidenceId : undefined),
      documents: row.documents, occurrences: row.occurrences,
      types: row.types.map(witness => ({ type: witness.type, evidenceId: safeId(witness.evidenceId) })),
      evidenceId: safeId(row.evidenceId), partial: row.partial, configurationHint: configPath(row.path),
      category: 'direct_observation', confidence: 'high',
    }));
    return { summary: { sessionId, frequency: 'observed_indexed_samples' }, ...offsetPage(rows, limit, offset) };
  }

  javascript(input: { sessionId: string; evidenceId?: string | undefined; kind?: ObservationKind | undefined;
    view?: 'observations' | 'issues' | undefined }, limit: number, offset: number): View {
    const { sessionId, evidenceId, kind, view } = input;
    this.#session(sessionId);
    if (evidenceId) this.#row(sessionId, evidenceId);
    this.#bound(sessionId);
    const work = this.#read.javascriptWork(sessionId, javascriptSources + 1, evidenceId);
    if (work.sources > javascriptSources || work.bytes > javascriptBytes) {
      throw new WieError('WORKLOAD_LIMIT', 'Narrow JavaScript queries with a script evidence ID.');
    }
    const lookingAtIssues = view === 'issues';
    const result = this.store.javascript.search(sessionId, { limit, ...(evidenceId ? { id: evidenceId } : {}),
      ...(kind ? { kind } : {}), ...(lookingAtIssues ? { issueOffset: offset, issuesOnly: true } : { offset }) });
    const summary = { sessionId, total: result.total, processed: result.processed, pending: result.pending,
      ...this.#pending(result, 'js-analyze'), storedIssues: result.issues.length > 0, correlationSampleLimited: result.correlationSampleLimited,
      view: lookingAtIssues ? 'issues' : 'observations' };
    if (lookingAtIssues) {
      return { summary, ...offsetPage(result.issues.map(row => ({ evidenceId: safeId(row.evidenceId),
        sourceIndex: row.sourceIndex, codes: [...new Set(row.codes.map(issue))].slice(0, 12),
        omittedObservations: row.omittedObservations, category: 'coverage', confidence: 'high',
      })), limit, offset, result.moreIssues), detailsLimited: result.issues.some(row => row.codes.length > 12) };
    }
    const rows = result.observations.map(row => {
      const kind = this.#projection.observationKind(row.kind);
      if (kind === null) throw new Error('Invalid stored observation kind');
      const heuristic = row.confidence === 'naming_heuristic' || kind === 'client_security';
      const reviewed = this.#reviewed(row.evidenceId, 'javascript', kind + ':' + row.label);
      const label = reviewed ? { label: row.label, labelRef: this.#projection.ref('label:' + row.evidenceId, reviewed.path) } :
        this.#projection.label(kind, row.label);
      return { evidenceId: safeId(row.evidenceId), sourceIndex: row.sourceIndex, line: position(row.line), column: position(row.column),
        kind, ...label, category: heuristic ? 'heuristic' : 'direct_observation',
        confidence: heuristic ? 'medium' : 'high', codes: [...new Set(row.issues.map(issue))].slice(0, 12),
        links: row.links.map(link => ({ evidenceId: safeId(link.evidenceId), kind: link.kind,
          category: link.confidence === 'heuristic' ? 'heuristic_correlation' : 'direct_observation',
          confidence: link.confidence === 'heuristic' ? 'medium' : 'high',
          ...(link.kind === 'json_path' || link.kind === 'json_name' ? this.#fieldLink(link.evidenceId, link.match) : {}),
          ...(link.kind === 'endpoint_path' ? this.#endpointLink(link.evidenceId, link.match) : {}),
        })),
      };
    });
    return { summary, ...offsetPage(rows, limit, offset, result.more), detailsLimited: result.correlationSampleLimited ||
      result.observations.some(row => row.issues.length > 12) };
  }

  #fieldLink(evidenceId: string, path: string) {
    const reviewed = this.#reviewed(evidenceId, 'name', path);
    const field = this.#projection.field(path, reviewed ? evidenceId : undefined);
    return reviewed ? { fieldRef: field.fieldRef } : field;
  }

  #endpointLink(evidenceId: string, endpoint: string) {
    const projected = this.#projection.endpoint(endpoint);
    return this.#reviewed(evidenceId, 'route') ? { endpointRef: projected.endpointRef } : projected;
  }

  security(input: { sessionId: string; evidenceId?: string | undefined; rule?: SecurityRuleId | undefined },
      limit: number, after?: string): View {
    const { sessionId, evidenceId, rule } = input;
    const session = this.#session(sessionId);
    if (evidenceId) this.#row(sessionId, evidenceId);
    this.#bound(sessionId);
    const result = this.store.security.search(session, { limit: limit + 1, ...(evidenceId ? { id: evidenceId } : {}),
      ...(rule ? { rule } : {}), ...(after ? { after } : {}) });
    const rows = result.findings.slice(0, limit).map(row => {
      const ruleId = choice(ruleIds, row.ruleId);
      const definition = ruleId === null ? null : securityRules[ruleId];
      return { findingRef: this.#projection.ref('finding', row.id), ruleId, title: definition?.title ?? null,
        domain: definition?.category ?? null, severity: definition?.severity ?? null,
        category: definition?.classification ?? 'unclassified', confidence: definition?.confidence ?? 'unknown',
        limitation: definition?.limitations ?? null, evidenceIds: row.evidenceIds.map(safeId), evidenceCount: row.evidenceCount,
        witnessesTruncated: row.evidenceCount > row.evidenceIds.length,
        laboratory: row.laboratoryEvidenceIds.length ? { category: 'laboratory_verified_detection', confidence: 'high',
          evidenceIds: row.laboratoryEvidenceIds.map(safeId) } : null };
    });
    return { summary: { sessionId, total: result.total, processed: result.processed, pending: result.pending,
      incomplete: result.incomplete, ...this.#pending(result, 'security-analyze') }, rows,
      next: consumed => result.findings[consumed - 1]?.id ?? '', hasMore: result.findings.length > limit,
      detailsLimited: rows.some(row => row.witnessesTruncated) };
  }

  compare(before: string, after: string, limit: number, offset: number, focused = false) {
    this.#session(before);
    this.#session(after);
    if (before === after) throw new WieError('INVALID_ARGUMENTS', 'Compare two distinct permitted sessions.');
    const approvals = (sessionId: string) => [
      ...[...this.#approved.keys()].flatMap(id => this.#validScalars(sessionId, id)),
      ...this.#disclosures.flatMap(item => item.sessionId === sessionId && item.kind === 'scalar' && item.value !== undefined ?
        [{ path: item.path, evidenceId: item.evidenceId, value: item.value }] : []),
    ];
    const former = approvals(before);
    const latter = approvals(after);
    const start = focused ? 0 : Math.floor(offset / 64) * 64;
    const key = JSON.stringify([before, after, start]);
    const result = (!focused && this.#comparison?.key === key ? this.#comparison.data : undefined) ??
      compareSessions(this.store, before, after, focused ? limit + 1 : 90, (path, oldIds, newIds) => {
        const old = former.find(item => item.path === path && oldIds.includes(item.evidenceId));
        return old !== undefined && latter.some(item => item.path === path && newIds.includes(item.evidenceId) && item.value !== old.value);
      }, focused ? { priority: true } : { offset: start });
    if (!focused) this.#comparison = { key, data: result };
    const combined = focused ? result.entries : result.entries.slice(offset - start, offset - start + limit + 1);
    const coverageOffset = Math.max(0, offset - result.matches);
    if (!focused && combined.length < limit + 1) {
      combined.push(...result.coverage.slice(coverageOffset, coverageOffset + limit + 1 - combined.length));
    }
    const rows = combined.map(row => ({ kind: row.kind,
      category: row.certainty === 'observed' ? 'direct_observation' : 'sample_observation',
      confidence: row.certainty === 'observed' ? 'high' : 'limited', certainty: row.certainty,
      beforeEvidenceIds: row.before.map(safeId), afterEvidenceIds: row.after.map(safeId),
      ...(row.endpoint ? this.#projection.endpoint(row.endpoint) : {}), ...(row.path ? this.#projection.field(row.path) : {}),
      ...(row.variant ? { variantRef: this.#projection.ref('variant', row.variant) } : {}),
      ...(row.configuration !== undefined ? { configurationHint: row.configuration } : {}),
      ...(row.types ? { types: row.types } : {}),
    }));
    return { summary: { beforeSessionId: before, afterSessionId: after, changes: result.total + (focused ? 0 : result.coverage.length),
      valueChangeScope: 'approved_scalar_witnesses' }, ...offsetPage(rows, limit, offset, rows.length > limit),
      rows: rows.slice(0, limit) };
  }

  evidence(sessionId: string, evidenceId: string, limit: number, offset: number): View {
    this.#session(sessionId);
    const row = this.#row(sessionId, evidenceId);
    const parent = row.parent_id && this.store.search({ sessionId, id: row.parent_id, limit: 1 })[0];
    const scalars = this.#validScalars(sessionId, evidenceId);
    const scoped = this.#byEvidence.get(evidenceId) ?? [];
    const reviewedRoute = this.#reviewed(evidenceId, 'route')?.path;
    const values = [...scalars.map(item => ({ ...this.#projection.field(item.path), value: item.value,
      category: 'direct_observation', confidence: 'high', review: 'locally_approved_scalar', evidenceId })),
    ...scoped.filter(item => item.kind !== 'route').map(item => ({
      ...(item.kind === 'name' ? this.#projection.field(item.path, evidenceId) : { path: item.path }),
      types: item.types, occurrences: item.occurrences, value: item.value, evidenceId, category: 'direct_observation', confidence: 'high',
      review: 'locally_approved_' + item.kind }))].slice(offset, offset + limit + 1);
    const laboratory = values.length > limit ? [] :
      this.#read.labResults(sessionId, limit + 1 - values.length,
        Math.max(0, offset - scalars.length - scoped.length + Number(reviewedRoute !== undefined)), evidenceId).map(labProof);
    return { summary: { sessionId, ...this.#projection.evidence(row, reviewedRoute), parentEvidenceId: parent ? safeId(parent.id) : null,
      failureCode: row.failure === null ? null : issue(row.failure), storedBytes: row.body_bytes },
      ...offsetPage([...values, ...laboratory], limit, offset) };
  }

  #reviewedContext(sessionIds: string[]) {
    const schemas = new Map<string, { session: number; evidenceIds: string[]; endpointRef: string | undefined;
      method: string | null | undefined; route: string | undefined; fields: [string, Disclosure['types'], number | undefined][] }>();
    const scripts: { session: number; evidenceId: string; observations: string[] }[] = [];
    for (const [evidenceId, items] of this.#byEvidence) {
      const sessionId = items[0]!.sessionId;
      const session = sessionIds.indexOf(sessionId) + 1;
      if (!session) continue;
      const fields: [string, Disclosure['types'], number | undefined][] = items.filter(item => item.kind === 'name')
        .sort((a, b) => a.path.localeCompare(b.path)).map(item => [item.path, item.types, item.occurrences]);
      const route = items.find(item => item.kind === 'route')?.path;
      if (fields.length || route) {
        const row = this.#row(sessionId, evidenceId);
        const endpoint = row.endpoint ? this.#projection.endpoint(row.endpoint) : null;
        const key = JSON.stringify([session, endpoint?.endpointRef, route, fields]);
        const previous = schemas.get(key);
        if (previous) previous.evidenceIds.push(evidenceId);
        else schemas.set(key, { session, evidenceIds: [evidenceId], endpointRef: endpoint?.endpointRef,
          method: endpoint?.method, route, fields });
      }
      const observations = items.filter(item => item.kind === 'javascript').map(item => item.path).sort();
      if (observations.length) scripts.push({ session, evidenceId, observations });
    }
    return {
      // Retain a bounded prefix per group so a single large schema cannot crowd out all other context.
      schemas: [...schemas.values()].map(group => ({ ...group, fields: group.fields.slice(0, 16),
        fieldCount: group.fields.length })),
      scripts: scripts.map(group => ({ ...group, observations: group.observations.slice(0, 8),
        observationCount: group.observations.length })),
    };
  }

  brief(input: BriefInput) {
    for (const id of input.sessionIds) this.#session(id);
    const key = JSON.stringify(input);
    if (this.#cachedBrief?.key === key) return this.#cachedBrief.data;
    const sections: Section[] = [];
    const missing = new Set<string>();
    const add = (id: string, items: unknown[], limited = false) => {
      const section = sections.find(section => section.id === id);
      if (section) {
        section.items.push(...items);
        section.limited ||= limited;
      } else sections.push({ id, items, limited });
    };
    const reviewed = this.#reviewedContext(input.sessionIds);
    if (reviewed.schemas.length) add('reviewed_schema', reviewed.schemas, reviewed.schemas.some(group => group.fields.length < group.fieldCount));
    if (reviewed.scripts.length) add('reviewed_javascript', reviewed.scripts,
      reviewed.scripts.some(group => group.observations.length < group.observationCount));
    const sessionSummaries = input.sessionIds.map((id, index) => {
      const session = this.#session(id);
      const records = session.evidence_count;
      const security = this.store.security.search(session, { limit: Math.min(input.maxItems, 4) });
      const js = this.store.javascript.summary(id);
      const jsIncomplete = this.store.javascript.incomplete(id);
      const schema = this.#read.schemaCoverage(id);
      if (js.pending) missing.add('javascript_pending');
      if (security.pending) missing.add('security_pending');
      if (jsIncomplete) missing.add('javascript_partial');
      if (security.incomplete) missing.add('security_partial');
      if (schema.partial) missing.add('schema_partial');
      if (security.captureIncomplete) missing.add('capture_partial');
      add('security', security.findings.map(row => ({ session: index + 1, rule: choice(ruleIds, row.ruleId),
        severity: row.severity, classification: row.classification, witness: safeId(row.evidenceIds[0] ?? ''),
        witnesses: row.evidenceCount, labDetection: row.laboratoryEvidenceIds.length > 0 })), security.nextCursor !== null);
      const work = this.#read.javascriptWork(id, javascriptSources + 1, undefined, true);
      if (work.sources > javascriptSources || work.bytes > javascriptBytes) missing.add('javascript_workload_limit');
      else {
        const result = this.store.javascript.search(id, { limit: Math.min(48, input.maxItems * 4), focused: true, distinctSources: true });
        const scripts = new Map<string, { session: number; evidenceId: string; source: number | null;
          observations: unknown[]; keys: Set<string> }>();
        let limited = result.more || result.correlationSampleLimited;
        for (const row of result.observations) {
          const kind = this.#projection.observationKind(row.kind);
          if (!kind) continue;
          if (this.#reviewed(row.evidenceId, 'javascript', kind + ':' + row.label)) continue;
          const label = this.#projection.label(kind, row.label).label;
          const source = row.evidenceId + '/' + row.sourceIndex;
          const group = scripts.get(source) ?? { session: index + 1, evidenceId: safeId(row.evidenceId),
            source: row.sourceIndex, observations: [], keys: new Set<string>() };
          const links = [...new Map(row.links.map(link => [link.kind + '/' + link.evidenceId, {
            evidenceId: safeId(link.evidenceId), kind: link.kind, confidence: link.confidence,
          }])).values()];
          const key = JSON.stringify([kind, label, links]);
          if (group.keys.has(key)) continue;
          if (group.keys.size >= 3) { limited = true; continue; }
          group.keys.add(key);
          group.observations.push({ kind, label, line: position(row.line), confidence: row.confidence, links: links.slice(0, 2) });
          limited ||= links.length > 2;
          scripts.set(source, group);
        }
        add('javascript', [...scripts.values()].map(({ keys: _keys, ...group }) => group), limited);
      }
      const failures = issueCounts(Object.entries(session.stats?.omissions ?? {})).sort((a, b) => b.count - a.count);
      const coverage = [
        ...failures.map(item => ({ session: index + 1, source: 'capture', ...item })),
        ...issueCounts(security.issues.map(item => [item.code, item.evidence])).map(item => ({ session: index + 1, source: 'security', ...item })),
      ];
      add('coverage', coverage.slice(0, 6), coverage.length > 6);
      return { id, status: status(session.status), records, origins: session.origins.length, captureIncomplete: security.captureIncomplete,
        schema: [schema.complete, schema.partial], js: [js.total, js.pending, jsIncomplete],
        security: [security.total, security.pending, security.incomplete] };
    });
    const [baseline, ...later] = input.sessionIds;
    for (const id of later) {
      try {
        const change = this.compare(baseline!, id, Math.min(input.maxItems, 4), 0, true);
        add('changes', change.rows.map(row => ({ session: input.sessionIds.indexOf(id) + 1, kind: row.kind,
          path: row.path, route: row.route, certainty: row.certainty, types: row.types,
          before: row.beforeEvidenceIds[0], after: row.afterEvidenceIds[0] })),
        Boolean(change.hasMore));
      } catch (error) {
        if (!(error instanceof WieError) || error.code !== 'WORKLOAD_LIMIT') throw error;
        missing.add('comparison_workload_limit');
      }
    }
    const approved = this.#disclosures.filter(item => item.kind === 'scalar' && input.sessionIds.includes(item.sessionId));
    if (approved.length) add('approved', approved.map(item => ({ ...item, sessionId: undefined, session: input.sessionIds.indexOf(item.sessionId) + 1 })));
    const order = ['reviewed_schema', 'reviewed_javascript', 'security', 'changes', 'javascript', 'approved', 'coverage'];
    sections.sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id));
    const data = packBrief(input, sessionSummaries, sections, [...missing]);
    this.#cachedBrief = { key, data };
    return data;
  }

  coverage(id: string, section: typeof coverageSections[number], limit: number, offset: number): View {
    const session = this.#session(id);
    if (section === 'javascript') return this.javascript({ sessionId: id, view: 'issues' }, limit, offset);
    const records = this.#bound(id);
    const security = this.store.security.coverage(session);
    const analysis = this.#analysis(session, security);
    const summary = { sessionId: id, section, records, captureStatus: status(session.status), ...analysis,
      schema: this.#read.schemaCoverage(id), category: 'coverage', confidence: 'high' };
    if (section === 'lab') return { summary, ...offsetPage(this.#read.labResults(id, limit + 1, offset).map(labProof), limit, offset) };

    let rows: unknown[];
    if (section === 'targets') rows = this.store.coverage(id).map(group => ({ target: target(group.target),
      delivery: delivery(group.delivery), records: group.records, evidenceId: safeId(group.evidenceId) }));
    else if (section === 'security') rows = issueCounts(security.issues.map(item => [item.code, item.evidence]));
    else rows = [...this.store.counts(id).map(item => ({ type: choice(evidenceTypes, item.type),
      state: choice(states, item.state), records: item.total })), ...issueCounts(Object.entries(session.stats?.omissions ?? {}))];
    return { summary, ...offsetPage(rows.slice(offset), limit, offset) };
  }
}
