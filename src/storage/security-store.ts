import type { DatabaseSync } from 'node:sqlite';
import {
  credentialFieldPath, evaluateSecurity, labSecurityCode, rulePriority, securityRules, type SecurityRuleId,
} from '../analysis/security.js';
import { digest } from '../analysis/structure.js';
import { clientSecuritySignals, type ClientSecuritySignal } from '../analysis/javascript.js';
import type { ResponsePolicies } from '../capture/response-policies.js';
import { WieError, type RawEvidence } from '../model.js';
import type { RedactionDiagnostics } from '../redaction/sanitize.js';
import type { Session } from './evidence-store.js';
import { JavaScriptStore, javascriptRevision } from './javascript-store.js';
import { transaction } from './migrate.js';

interface FindingFilters {
  id?: string;
  rule?: SecurityRuleId;
  rules?: readonly SecurityRuleId[];
  after?: string;
  limit?: number;
}

const maxBatch = 250;
const witnessLimit = 12;
function checkedLimit(limit: number): number {
  if (!Number.isInteger(limit) || limit < 1 || limit > maxBatch) {
    throw new WieError('INVALID_LIMIT', 'El límite de seguridad debe estar entre 1 y 250.');
  }
  return limit;
}

function json<T>(value: unknown): T | null {
  return typeof value === 'string' ? JSON.parse(value) as T : null;
}

export class SecurityStore {
  constructor(private readonly db: DatabaseSync, private readonly javascript: JavaScriptStore) {}

  coverage(session: Session) {
    const counts = this.db.prepare([
      'SELECT (SELECT count(*) FROM evidence WHERE session_id=?) AS total,',
      '(SELECT count(*) FROM security_checks WHERE session_id=?) AS processed',
    ].join(' ')).get(session.id, session.id);
    const issues = this.db.prepare([
      'SELECT j.value AS code,count(*) AS evidence FROM security_checks c',
      'JOIN json_each(c.issues) j WHERE c.session_id=? GROUP BY j.value ORDER BY j.value',
    ].join(' ')).all(session.id).map(row => ({ code: String(row.code), evidence: Number(row.evidence) }));
    const total = Number(counts?.total ?? 0);
    const processed = Number(counts?.processed ?? 0);
    const captureIssues = Object.entries(session.stats?.omissions ?? {})
      .filter(([code, count]) => count > 0 && !code.startsWith('OUT_OF_SCOPE_') &&
        !['REDIRECT_BODY_OMITTED', 'NON_TEXT', 'BINARY'].includes(code))
      .sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
      .map(([code, events]) => ({ code, events }));
    const captureCounts = session.stats;
    const captureIncomplete = session.status !== 'complete' || !captureCounts || captureIssues.length > 0 ||
      Boolean(captureCounts.droppedRequests || captureCounts.droppedSockets || captureCounts.droppedFrames ||
        captureCounts.droppedEvidence || captureCounts.skippedPages || captureCounts.attachmentFailures ||
        captureCounts.navigationFailures);
    return { total, processed, pending: total - processed, issues, captureStatus: session.status, captureIncomplete,
      captureIssues, incomplete: processed !== total || issues.length > 0 || captureIncomplete };
  }

  analyze(session: Session, maxEvidence = 64) {
    const limit = checkedLimit(maxEvidence);
    const javascript = this.javascript.analyze(session.id, limit);
    const pending = this.db.prepare([
      'SELECT e.seq,e.id,e.type,e.url,e.endpoint,e.status,e.method,e.mime,e.resource,e.state,e.delivery,',
      'e.response_policies,e.redactions,e.fields_limited,e.js_kind,',
      'EXISTS (SELECT 1 FROM js_sources s WHERE s.evidence_id=e.id AND s.source_index=-1 AND s.revision=?) AS js_ready',
      'FROM evidence e WHERE e.session_id=? AND e.seq > coalesce(',
      '(SELECT max(c.evidence_seq) FROM security_checks c WHERE c.session_id=?),0) ORDER BY e.seq LIMIT ?',
    ].join(' ')).all(javascriptRevision, session.id, session.id, limit);
    const redactedFields = this.db.prepare([
      'SELECT f.path FROM evidence_fields f JOIN json_each(f.kinds) k',
      "WHERE f.evidence_id=? AND k.value='redacted' ORDER BY f.path LIMIT 1024",
    ].join(' '));
    const signals = this.db.prepare([
      "SELECT DISTINCT json_extract(j.value,'$.label') AS label",
      'FROM js_sources s JOIN js_inputs i ON i.hash=s.input_hash JOIN json_each(i.observations) j',
      "WHERE s.evidence_id=? AND s.revision=? AND json_extract(j.value,'$.kind')='client_security' ORDER BY label",
    ].join(' '));
    const partial = this.db.prepare([
      'SELECT EXISTS (SELECT 1 FROM js_sources s LEFT JOIN js_inputs i ON i.hash=s.input_hash',
      'WHERE s.evidence_id=? AND s.revision=? AND (',
      "EXISTS (SELECT 1 FROM json_each(s.issues) WHERE value<>'JS_INPUT_ALTERED') OR i.issues<>'[]')) AS limited",
    ].join(' '));
    const check = this.db.prepare('INSERT OR IGNORE INTO security_checks(evidence_seq,session_id,issues) VALUES (?,?,?)');
    const finding = this.db.prepare('INSERT OR IGNORE INTO security_findings(id,session_id,rule_id,priority) VALUES (?,?,?,?)');
    const witness = this.db.prepare('INSERT INTO security_witnesses(finding_id,evidence_seq) VALUES (?,?)');
    let processedNow = 0;
    let findingsAdded = 0;
    for (const row of pending) {
      // Keep the cursor contiguous while the JavaScript pass catches up.
      if (row.js_kind !== null && !row.js_ready) break;
      const id = String(row.id);
      const redactions = json<RedactionDiagnostics>(row.redactions);
      const ast = row.js_kind === null ? undefined : {
        signals: signals.all(id, javascriptRevision).map(entry => entry.label)
          .filter((label): label is ClientSecuritySignal => clientSecuritySignals.some(signal => signal === label)),
        partial: Boolean(partial.get(id, javascriptRevision)?.limited),
      };
      const result = evaluateSecurity({
        type: row.type as RawEvidence['type'], url: String(row.url), endpoint: row.endpoint as string | null,
        status: row.status as number | null, method: row.method as string | null, mime: row.mime as string | null,
        resource: row.resource as string | null, state: row.state as RawEvidence['state'], delivery: row.delivery as string | null,
        policies: json<ResponsePolicies>(row.response_policies), redactions, fieldsLimited: Boolean(row.fields_limited),
        redactedCredentialFields: !redactions?.fields && !redactions?.sensitiveText &&
          redactedFields.all(id).some(field => credentialFieldPath(String(field.path))), ...(ast ? { javascript: ast } : {}),
      });
      transaction(this.db, () => {
        const seq = Number(row.seq);
        if (!check.run(seq, session.id, JSON.stringify(result.issues)).changes) return;
        for (const { ruleId, scope } of result.findings) {
          const findingId = digest(JSON.stringify([session.id, ruleId, scope]));
          findingsAdded += Number(finding.run(findingId, session.id, ruleId, rulePriority(ruleId)).changes);
          witness.run(findingId, seq);
        }
        processedNow++;
      });
    }
    return { sessionId: session.id, ...this.coverage(session), processedNow, findingsAdded,
      javascriptPending: javascript.pending, javascriptRunBytesLimited: javascript.runBytesLimited };
  }

  search(session: Session, filters: FindingFilters = {}) {
    const limit = checkedLimit(filters.limit ?? 50);
    const selected = filters.id === undefined ? undefined :
      this.db.prepare('SELECT seq FROM evidence WHERE session_id=? AND id=?').get(session.id, filters.id);
    if (filters.id !== undefined && !selected) {
      throw new WieError('EVIDENCE_NOT_FOUND', 'La evidencia solicitada no se encuentra en esta sesión.');
    }
    const after = filters.after === undefined ? undefined :
      this.db.prepare('SELECT priority,id FROM security_findings WHERE session_id=? AND id=?').get(session.id, filters.after);
    if (filters.after !== undefined && !after) {
      throw new WieError('INVALID_CURSOR', 'Usa el nextCursor de una consulta de hallazgos de esta sesión.');
    }
    const rows = this.db.prepare([
      'SELECT f.id,f.rule_id FROM security_findings f WHERE f.session_id=?',
      filters.rule === undefined ? '' : 'AND f.rule_id=?',
      filters.rules ? 'AND f.rule_id IN (' + filters.rules.map(() => '?').join(',') + ')' : '',
      selected ? 'AND EXISTS (SELECT 1 FROM security_witnesses w WHERE w.evidence_seq=? AND w.finding_id=f.id)' : '',
      after ? 'AND (f.priority,f.id)>(?,?)' : '',
      'ORDER BY f.priority,f.id LIMIT ?',
    ].join(' ')).all(session.id, ...(filters.rule === undefined ? [] : [filters.rule]),
      ...(filters.rules ?? []), ...(selected ? [Number(selected.seq)] : []), ...(after ? [Number(after.priority), String(after.id)] : []), limit + 1);
    const more = rows.length > limit;
    if (more) rows.pop();
    const evidence = this.db.prepare([
      'SELECT e.id FROM security_witnesses w JOIN evidence e ON e.seq=w.evidence_seq WHERE w.finding_id=?',
      'AND e.session_id=? ORDER BY w.evidence_seq LIMIT ?',
    ].join(' '));
    const count = this.db.prepare('SELECT count(*) AS total FROM security_witnesses w JOIN evidence e ON e.seq=w.evidence_seq' +
      ' WHERE w.finding_id=? AND e.session_id=?');
    const lab = this.db.prepare([
      'SELECT r.evidence_id FROM lab_results r JOIN evidence e ON e.id=r.evidence_id',
      'JOIN security_witnesses w ON w.evidence_seq=e.seq WHERE r.session_id=? AND e.session_id=r.session_id AND r.code=? AND w.finding_id=?',
      'ORDER BY w.evidence_seq LIMIT ?',
    ].join(' '));
    const findings = rows.map(row => {
      const id = String(row.id);
      const ruleId = row.rule_id as SecurityRuleId;
      const verified = lab.all(session.id, labSecurityCode(ruleId), id, witnessLimit).map(item => String(item.evidence_id));
      const sampled = evidence.all(id, session.id, witnessLimit).map(item => String(item.id));
      const evidenceIds = [...new Set([...(filters.id ? [filters.id] : []), ...verified, ...sampled])].slice(0, witnessLimit);
      return { id, ruleId, ...securityRules[ruleId], evidenceIds,
        evidenceCount: Number(count.get(id, session.id)?.total ?? 0), laboratoryEvidenceIds: verified };
    });
    return { sessionId: session.id, ...this.coverage(session), findings,
      nextCursor: more ? findings.at(-1)?.id ?? null : null };
  }
}
