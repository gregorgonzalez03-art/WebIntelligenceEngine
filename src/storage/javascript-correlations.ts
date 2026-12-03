import type { DatabaseSync } from 'node:sqlite';
import type { Observation } from '../analysis/javascript.js';

export interface EvidenceLink {
  evidenceId: string;
  match: string;
  kind: 'json_path' | 'json_name' | 'endpoint_path' | 'captured_map_url';
  confidence: 'heuristic' | 'direct_evidence';
}

const maxWitnesses = 3;
const maxSampleFields = 8192;

function lastKey(path: string): string | undefined {
  const parts = /(?:\.([A-Za-z_$][\w$]*)|\[("(?:[^"\\]|\\.)*")\]|\[\])/gy;
  parts.lastIndex = 1;
  let term: RegExpExecArray | null;
  while ((term = parts.exec(path)) !== null) {
    if (parts.lastIndex === path.length) return term[1] ?? (term[2] ? JSON.parse(term[2]) as string : undefined);
  }
  return undefined;
}

export class JavaScriptCorrelations {
  readonly #fields = new Map<string, EvidenceLink[]>();
  readonly #exact = new Map<string, EvidenceLink[]>();
  readonly #endpoints = new Map<string, EvidenceLink[]>();
  readonly #maps = new Map<string, EvidenceLink[]>();
  #sampled = false;
  limited = false;

  constructor(private readonly db: DatabaseSync, private readonly sessionId: string) {}

  links(observation: Observation, sourceUrl: string): EvidenceLink[] {
    if (observation.mapUrl) {
      const url = observation.mapUrl;
      const available = this.#maps.get(url) ?? this.db.prepare([
        "SELECT id FROM evidence INDEXED BY evidence_js WHERE session_id=? AND url=? AND js_kind='map' AND js_kind IS NOT NULL",
        "ORDER BY (state='captured') DESC,seq DESC LIMIT ?",
      ].join(' ')).all(this.sessionId, url, maxWitnesses).map(row => ({
        evidenceId: String(row.id), match: observation.label, kind: 'captured_map_url', confidence: 'direct_evidence',
      }) satisfies EvidenceLink);
      this.#maps.set(url, available);
      return available;
    }
    if (observation.endpoint) {
      const url = new URL(observation.endpoint, new URL(sourceUrl).origin);
      const path = url.origin + url.pathname;
      const matched = this.#endpoints.get(path) ?? this.db.prepare([
        "SELECT id,endpoint FROM evidence WHERE session_id=? AND type='http' AND js_kind IS NULL",
        "AND substr(endpoint,instr(endpoint,' ')+1)=? ORDER BY seq DESC LIMIT ?",
      ].join(' ')).all(this.sessionId, path, maxWitnesses).map(row => ({
        evidenceId: String(row.id), match: String(row.endpoint), kind: 'endpoint_path', confidence: 'heuristic',
      }) satisfies EvidenceLink);
      this.#endpoints.set(path, matched);
      return matched;
    }
    if (!observation.property) return [];
    const exact = observation.path ? this.#byPath(observation.path) : [];
    if (exact.length === maxWitnesses) return exact;
    if (!this.#sampled) this.#indexNames();
    const names = (this.#fields.get(observation.property) ?? [])
      .filter(witness => witness.match !== observation.path);
    return [...exact, ...names].slice(0, maxWitnesses);
  }

  #byPath(path: string): EvidenceLink[] {
    const exact = this.#exact.get(path) ?? this.db.prepare([
      'SELECT f.evidence_id FROM evidence e INDEXED BY evidence_session CROSS JOIN evidence_fields f ON e.id=f.evidence_id',
      'WHERE e.session_id=? AND f.path=? AND f.kinds<>? ORDER BY e.seq DESC LIMIT ?',
    ].join(' ')).all(this.sessionId, path, '["redacted"]', maxWitnesses).map(row => ({
      evidenceId: String(row.evidence_id), match: path, kind: 'json_path', confidence: 'heuristic',
    }) satisfies EvidenceLink);
    this.#exact.set(path, exact);
    return exact;
  }

  #indexNames(): void {
    this.#sampled = true;
    const sample = this.db.prepare([
      'SELECT e.id,f.path FROM evidence e INDEXED BY evidence_session CROSS JOIN evidence_fields f ON f.evidence_id=e.id',
      'WHERE e.session_id=? AND f.path<>? AND f.kinds<>? ORDER BY e.seq DESC,f.path LIMIT ?',
    ].join(' ')).all(this.sessionId, '$', '["redacted"]', maxSampleFields + 1);
    this.limited = sample.length > maxSampleFields;
    for (const row of sample.slice(0, maxSampleFields)) {
      const path = String(row.path);
      const key = lastKey(path);
      if (key === undefined) continue;
      const witnesses = this.#fields.get(key) ?? [];
      // Keep some extra examples so exact paths can be excluded from a name search.
      if (witnesses.length < 2 * maxWitnesses) {
        witnesses.push({ evidenceId: String(row.id), match: path, kind: 'json_name', confidence: 'heuristic' });
        this.#fields.set(key, witnesses);
      }
    }
  }
}
