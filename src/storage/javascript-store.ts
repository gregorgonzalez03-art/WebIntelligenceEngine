import type { DatabaseSync } from 'node:sqlite';
import { maxEmbeddedSources, scriptBudgets } from '../analysis/javascript-ast.js';
import { analyzeScript, type Observation, type ObservationKind } from '../analysis/javascript.js';
import { digest, redacted } from '../analysis/structure.js';
import type { Budgets } from '../capture/budgets.js';
import { WieError } from '../model.js';
import type { RedactionDiagnostics } from '../redaction/sanitize.js';
import type { SanitizedMap } from '../redaction/source-map.js';
import { JavaScriptCorrelations } from './javascript-correlations.js';
import { transaction } from './migrate.js';

export const javascriptRevision = 1;
const maxRecords = 250;

interface ObservationFilters {
  id?: string;
  query?: string;
  kind?: ObservationKind;
  limit?: number;
  offset?: number;
  issueOffset?: number;
  issuesOnly?: boolean;
  focused?: boolean;
  distinctSources?: boolean;
}

function checkedLimit(limit: number): number {
  if (!Number.isInteger(limit) || limit < 1 || limit > maxRecords) {
    throw new WieError('INVALID_LIMIT', 'El límite de JavaScript debe estar entre 1 y 250.');
  }
  return limit;
}

function decodeIssues(value: unknown): string[] {
  return typeof value === 'string' ? JSON.parse(value) as string[] : [];
}

function sourceIssues(row: Record<string, unknown>): string[] {
  const issues = [...decodeIssues(row.source_issues), ...decodeIssues(row.input_issues)];
  if (row.revision !== javascriptRevision) issues.push('JS_ANALYSIS_REVISION_PENDING');
  return issues;
}

function issueForBody(state: string, failure: unknown): string {
  if (typeof failure === 'string' && /^[A-Z0-9_]{1,64}$/.test(failure)) return failure;
  return 'JS_BODY_' + state.toUpperCase();
}

export class JavaScriptStore {
  constructor(private readonly db: DatabaseSync) {}

  summary(sessionId: string) {
    const counts = this.db.prepare([
      'SELECT count(*) AS total, count(s.evidence_id) AS processed FROM evidence e',
      'LEFT JOIN js_sources s ON s.evidence_id=e.id AND s.source_index=-1 AND s.revision=?',
      'WHERE e.session_id=? AND e.js_kind IS NOT NULL',
    ].join(' ')).get(javascriptRevision, sessionId);
    const total = Number(counts?.total ?? 0);
    const processed = Number(counts?.processed ?? 0);
    return { total, processed, pending: total - processed };
  }

  incomplete(sessionId: string): number {
    return Number(this.db.prepare([
      'SELECT count(DISTINCT e.id) AS total FROM evidence e CROSS JOIN js_sources s ON s.evidence_id=e.id',
      'LEFT JOIN js_inputs i ON i.hash=s.input_hash WHERE e.session_id=? AND s.revision=?',
      "AND (EXISTS (SELECT 1 FROM json_each(s.issues) WHERE value<>'JS_INPUT_ALTERED') OR i.issues<>'[]')",
    ].join(' ')).get(sessionId, javascriptRevision)?.total ?? 0);
  }

  analyze(sessionId: string, maxEvidence = 64) {
    const config = this.db.prepare('SELECT budgets FROM sessions WHERE id=?').get(sessionId)?.budgets;
    const limits = scriptBudgets(typeof config === 'string' ? (JSON.parse(config) as Budgets).scripts : undefined);
    const profile = JSON.stringify([javascriptRevision, limits.analyzeBytes, limits.analyzeNodes, limits.observations]);
    const rows = this.db.prepare([
      'SELECT e.id,e.body_bytes,e.js_kind,e.state,e.failure,e.redactions FROM evidence e',
      'WHERE e.session_id=? AND e.js_kind IS NOT NULL AND NOT EXISTS',
      '(SELECT 1 FROM js_sources s WHERE s.evidence_id=e.id AND s.source_index=-1 AND s.revision=?) ORDER BY e.seq LIMIT ?',
    ].join(' ')).all(sessionId, javascriptRevision, checkedLimit(maxEvidence));
    const read = this.db.prepare('SELECT body FROM evidence WHERE id=?');
    const hasInput = this.db.prepare('SELECT 1 FROM js_inputs WHERE hash=?');
    const saveInput = this.db.prepare('INSERT INTO js_inputs(hash,observations,issues,omitted_observations) VALUES (?,?,?,?)');
    const hasSource = this.db.prepare('SELECT revision FROM js_sources WHERE evidence_id=? AND source_index=-1');
    const removeSources = this.db.prepare('DELETE FROM js_sources WHERE evidence_id=?');
    const saveSource = this.db.prepare('INSERT INTO js_sources(evidence_id,source_index,input_hash,issues,revision) VALUES (?,?,?,?,?)');
    let bytes = 0;
    let newEvidence = 0;
    let newInputs = 0;
    let reusedInputs = 0;
    let runBytesLimited = false;
    for (const row of rows) {
      const id = String(row.id);
      const isMap = row.js_kind === 'map';
      const size = Number(row.body_bytes);
      const oversized = size > (isMap ? limits.sanitizeBytes : limits.analyzeBytes);
      const attemptedBytes = oversized || row.state !== 'captured' ? 0 : size;
      if (bytes + attemptedBytes > limits.runBytes) {
        runBytesLimited = true;
        break;
      }
      bytes += attemptedBytes;
      const body = !oversized && row.state === 'captured' ? read.get(id)?.body : null;
      const diagnostics = typeof row.redactions === 'string'
        ? JSON.parse(row.redactions) as RedactionDiagnostics : null;
      const legacyIssues = diagnostics?.legacy ? ['JS_LEGACY_REDACTION'] : [];
      const issues = [...legacyIssues];
      if (oversized) issues.push(isMap ? 'SOURCEMAP_ANALYSIS_BYTES' : 'JS_ANALYSIS_BYTES');
      else if (typeof body !== 'string') issues.push(issueForBody(String(row.state), row.failure));
      if (!isMap && (diagnostics?.text || diagnostics?.fields)) issues.push('JS_INPUT_ALTERED');

      transaction(this.db, () => {
        const previous = hasSource.get(id);
        if (previous?.revision === javascriptRevision) return;
        if (previous) removeSources.run(id);
        newEvidence++;
        function storeSource(index: number, source: string | null, notes: string[]): void {
          const fingerprint = source === null ? null : digest(profile + '\n' + source);
          if (fingerprint !== null && source !== null) {
            if (hasInput.get(fingerprint)) reusedInputs++;
            else {
              const result = analyzeScript(source, limits);
              saveInput.run(fingerprint, JSON.stringify(result.observations), JSON.stringify(result.issues), result.omittedObservations);
              newInputs++;
            }
            if ((source.includes(redacted) || /%5BREDACTED%5D/i.test(source)) && !notes.includes('JS_INPUT_ALTERED')) {
              notes.push('JS_INPUT_ALTERED');
            }
          }
          saveSource.run(id, index, fingerprint, JSON.stringify(notes), javascriptRevision);
        }
        if (!isMap || typeof body !== 'string') storeSource(-1, typeof body === 'string' ? body : null, issues);
        else {
          const map = JSON.parse(body) as SanitizedMap;
          if (map.limited || map.sources.length > maxEmbeddedSources) issues.push('SOURCEMAP_SOURCE_LIMIT');
          storeSource(-1, null, issues);
          map.sources.slice(0, maxEmbeddedSources).forEach((source, index) => {
            if ('failure' in source) storeSource(index, null, [...legacyIssues, source.failure]);
            else storeSource(index, source.body, source.altered ? [...legacyIssues, 'JS_INPUT_ALTERED'] : [...legacyIssues]);
          });
        }
      });
    }
    return { sessionId, ...this.summary(sessionId), newEvidence, newInputs, reusedInputs, bytes, runBytesLimited };
  }

  search(sessionId: string, filters: ObservationFilters = {}) {
    const limit = checkedLimit(filters.limit ?? 50);
    const where = 'WHERE e.session_id=? AND e.js_kind IS NOT NULL' + (filters.id === undefined ? '' : ' AND e.id=?');
    const args = filters.id === undefined ? [sessionId] : [sessionId, filters.id];
    const kind = "json_extract(o.value,'$.kind')";
    const focus = "CASE " + kind + " WHEN 'client_security' THEN 0 WHEN 'feature_flag' THEN 1 WHEN 'config_object' THEN 2" +
      " WHEN 'endpoint_literal' THEN 3 WHEN 'condition' THEN 4 WHEN 'data_flow' THEN 5 WHEN 'comparison' THEN 6 ELSE 7 END";
    const representatives = filters.distinctSources ? [
      'WITH representatives AS (SELECT s.input_hash,e.origin,min(e.seq) AS seq',
      'FROM evidence e JOIN js_sources s ON s.evidence_id=e.id', where, 'GROUP BY s.input_hash,e.origin)',
    ].join(' ') : '';
    const rows = filters.issuesOnly ? [] : this.db.prepare([
      representatives,
      'SELECT e.id,e.url,s.source_index,s.revision,s.issues AS source_issues,i.issues AS input_issues,o.value AS observation',
      'FROM evidence e JOIN js_sources s ON s.evidence_id=e.id JOIN js_inputs i ON i.hash=s.input_hash',
      filters.distinctSources ? 'JOIN representatives r ON r.seq=e.seq AND r.input_hash=i.hash' : '',
      'JOIN json_each(i.observations) o', where,
      "AND (? IS NULL OR instr(lower(json_extract(o.value,'$.label')),lower(?))>0)",
      "AND (? IS NULL OR " + kind + "=?)",
      filters.focused ? "AND " + focus + " < 7 ORDER BY " + focus + ",e.seq,s.source_index,o.key" :
        'ORDER BY e.seq,s.source_index,o.key', 'LIMIT ? OFFSET ?',
    ].join(' ')).all(...(filters.distinctSources ? args : []), ...args, filters.query ?? null, filters.query ?? null, filters.kind ?? null, filters.kind ?? null,
      limit + 1, filters.offset ?? 0);
    const more = rows.length > limit;
    if (more) rows.pop();
    const correlations = new JavaScriptCorrelations(this.db, sessionId);
    const observations = rows.map(row => {
      const observation = JSON.parse(String(row.observation)) as Observation;
      const url = new URL(String(row.url));
      const links = correlations.links(observation, url.href);
      const issues = sourceIssues(row);
      if (observation.mapUrl && !links.length) issues.push('SOURCEMAP_NOT_CAPTURED');
      return {
        evidenceId: String(row.id), sourceUrl: url.origin + url.pathname,
        sourceIndex: Number(row.source_index) < 0 ? null : Number(row.source_index),
        kind: observation.kind, label: observation.label, line: observation.line, column: observation.column,
        confidence: observation.kind === 'config_object' || observation.kind === 'feature_flag' ? 'naming_heuristic' : 'direct_ast',
        issues, links,
      };
    });
    const coverage = this.db.prepare([
      'SELECT e.id,s.source_index,s.revision,s.issues AS source_issues,i.issues AS input_issues,i.omitted_observations',
      'FROM evidence e JOIN js_sources s ON s.evidence_id=e.id LEFT JOIN js_inputs i ON i.hash=s.input_hash',
      where, "AND (s.issues<>'[]' OR i.issues<>'[]' OR s.revision<>?) ORDER BY e.seq,s.source_index LIMIT ? OFFSET ?",
    ].join(' ')).all(...args, javascriptRevision, limit + 1, filters.issueOffset ?? 0);
    const moreIssues = coverage.length > limit;
    if (moreIssues) coverage.pop();
    const issues = coverage.map(row => ({
      evidenceId: String(row.id), sourceIndex: Number(row.source_index) < 0 ? null : Number(row.source_index),
      codes: sourceIssues(row),
      omittedObservations: row.revision === javascriptRevision ? Number(row.omitted_observations ?? 0) : null,
    }));
    return { sessionId, ...this.summary(sessionId), observations, issues, more, moreIssues, correlationSampleLimited: correlations.limited };
  }
}
