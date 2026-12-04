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
const compareRecords = 512;
const compareFields = 8192;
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

  #field(ref: string): string {
    const raw = this.#projection.fieldPath(ref);
    if (raw === undefined) throw new WieError('FIELD_UNAVAILABLE', 'Use a fieldRef returned by this server.');
    return raw;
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
      ...(fieldRef ? { field: this.#field(fieldRef) } : {}), ...(type ? { type } : {}), ...(state ? { state } : {}),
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
      ...(fieldRef ? { path: this.#field(fieldRef) } : {}) };
    if (!evidenceId && scope.endpoint === undefined) this.#bound(sessionId);
    else if (!evidenceId && scope.endpoint !== undefined && this.#read.endpointRecords(sessionId, scope.endpoint, sessionCap + 1) > sessionCap) {
      throw new WieError('WORKLOAD_LIMIT', 'The selected endpoint exceeds this tool’s investigation budget.');
    }
    if (this.#read.fieldRows(scope, schemaFields + 1) > schemaFields) {
      throw new WieError('WORKLOAD_LIMIT', 'Narrow the schema query with an endpoint, evidence ID or field reference.');
    }
    const rows = this.#read.schema(scope, limit + 1, offset).map(row => ({
      ...this.#projection.field(row.path), documents: row.documents, occurrences: row.occurrences,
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
      return { evidenceId: safeId(row.evidenceId), sourceIndex: row.sourceIndex, line: position(row.line), column: position(row.column),
        kind, ...this.#projection.label(kind, row.label), category: heuristic ? 'heuristic' : 'direct_observation',
        confidence: heuristic ? 'medium' : 'high', codes: [...new Set(row.issues.map(issue))].slice(0, 12),
        links: row.links.map(link => ({ evidenceId: safeId(link.evidenceId), kind: link.kind,
          category: link.confidence === 'heuristic' ? 'heuristic_correlation' : 'direct_observation',
          confidence: link.confidence === 'heuristic' ? 'medium' : 'high',
          ...(link.kind === 'json_path' || link.kind === 'json_name' ? this.#projection.field(link.match) : {}),
          ...(link.kind === 'endpoint_path' ? this.#projection.endpoint(link.match) : {}),
        })),
      };
    });
    return { summary, ...offsetPage(rows, limit, offset, result.more), detailsLimited: result.correlationSampleLimited ||
      result.observations.some(row => row.issues.length > 12) };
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
    const left = this.#bound(before, compareRecords);
    this.#bound(after, compareRecords - left);
    const fields = this.#read.fieldRows({ sessionId: before }, compareFields + 1);
    if (fields > compareFields || this.#read.fieldRows({ sessionId: after }, compareFields - fields + 1) > compareFields - fields) {
      throw new WieError('WORKLOAD_LIMIT', 'Comparison exceeds its combined structural field budget.');
    }
    const approvals = (sessionId: string) => [
      ...[...this.#approved.keys()].flatMap(id => this.#validScalars(sessionId, id)),
      ...this.#disclosures.flatMap(item => item.sessionId === sessionId && item.kind === 'scalar' && item.value !== undefined ?
        [{ path: item.path, evidenceId: item.evidenceId, value: item.value }] : []),
    ];
    const former = approvals(before);
    const latter = approvals(after);
    const result = compareSessions(this.store, before, after, focused ? compareFields * 4 : offset + limit + 1, (path, oldIds, newIds) => {
      const old = former.find(item => item.path === path && oldIds.includes(item.evidenceId));
      return old !== undefined && latter.some(item => item.path === path && newIds.includes(item.evidenceId) && item.value !== old.value);
    });
    const combined = focused ? result.entries.sort((a, b) => Number(Boolean(b.configuration)) - Number(Boolean(a.configuration)) ||
      Number(b.kind === 'data_type_changed') - Number(a.kind === 'data_type_changed') ||
      Number(b.certainty === 'observed') - Number(a.certainty === 'observed')) : [...result.coverage, ...result.entries];
    const rows = combined.slice(offset, offset + limit + 1).map(row => ({ kind: row.kind,
      category: row.certainty === 'observed' ? 'direct_observation' : 'sample_observation',
      confidence: row.certainty === 'observed' ? 'high' : 'limited', certainty: row.certainty,
      beforeEvidenceIds: row.before.map(safeId), afterEvidenceIds: row.after.map(safeId),
      ...(row.endpoint ? this.#projection.endpoint(row.endpoint) : {}), ...(row.path ? this.#projection.field(row.path) : {}),
      ...(row.variant ? { variantRef: this.#projection.ref('variant', row.variant) } : {}),
      ...(row.configuration !== undefined ? { configurationHint: row.configuration } : {}),
      ...(row.types ? { types: row.types } : {}),
    }));
    return { summary: { beforeSessionId: before, afterSessionId: after, changes: combined.length + result.omitted,
      valueChangeScope: 'approved_scalar_witnesses' }, ...offsetPage(rows, limit, offset, rows.length > limit || result.omitted > 0),
      rows: rows.slice(0, limit) };
  }

  evidence(sessionId: string, evidenceId: string, limit: number, offset: number): View {
    this.#session(sessionId);
    const row = this.#row(sessionId, evidenceId);
    const parent = row.parent_id && this.store.search({ sessionId, id: row.parent_id, limit: 1 })[0];
    const scalars = this.#validScalars(sessionId, evidenceId);
    const scoped = this.#disclosures.filter(item => item.sessionId === sessionId && item.evidenceId === evidenceId);
    const values = [...scalars.map(item => ({ ...this.#projection.field(item.path), value: item.value,
      category: 'direct_observation', confidence: 'high', review: 'locally_approved_scalar', evidenceId })),
    ...scoped.map(item => ({ path: item.path, value: item.value, evidenceId, category: 'direct_observation', confidence: 'high',
      review: 'locally_approved_' + item.kind }))].slice(offset, offset + limit + 1);
    const laboratory = values.length > limit ? [] :
      this.#read.labResults(sessionId, limit + 1 - values.length, Math.max(0, offset - scalars.length - scoped.length), evidenceId).map(labProof);
    return { summary: { sessionId, ...this.#projection.evidence(row), parentEvidenceId: parent ? safeId(parent.id) : null,
      failureCode: row.failure === null ? null : issue(row.failure), storedBytes: row.body_bytes },
      ...offsetPage([...values, ...laboratory], limit, offset) };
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
    const sessionSummaries = input.sessionIds.map((id, index) => {
      const session = this.#session(id);
      const records = this.#read.records(id, sessionCap + 1);
      if (records > sessionCap) {
        missing.add('session_workload_limit');
        return { id, status: status(session.status), recordsAtLeast: records };
      }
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
      const work = this.#read.javascriptWork(id, javascriptSources + 1);
      if (work.sources > javascriptSources || work.bytes > javascriptBytes) missing.add('javascript_workload_limit');
      else {
        const result = this.store.javascript.search(id, { limit: Math.min(48, input.maxItems * 4), focused: true });
        const scripts = new Map<string, { session: number; evidenceId: string; source: number | null;
          observations: unknown[]; keys: Set<string> }>();
        let limited = result.more || result.correlationSampleLimited;
        for (const row of result.observations) {
          const kind = this.#projection.observationKind(row.kind);
          if (!kind) continue;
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
    const approved = this.#disclosures.filter(item => input.sessionIds.includes(item.sessionId));
    if (approved.length) add('approved', approved.map(item => ({ ...item, sessionId: undefined, session: input.sessionIds.indexOf(item.sessionId) + 1 })));
    const order = ['security', 'changes', 'javascript', 'approved', 'coverage'];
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
