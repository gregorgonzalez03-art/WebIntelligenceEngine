import type { EvidenceStore } from '../storage/evidence-store.js';
import { WieError } from '../model.js';
import { ruleIds } from '../mcp/projection.js';
import type { Validated } from './contracts.js';

interface Observation {
  title: string;
  context: string;
  classification: string;
  confidence: string;
  limitation: string;
  evidenceIds: string[];
}

export function localDiscoveries(store: EvidenceStore, id: string) {
  const session = store.session(id);
  const read = store.investigation();
  const security = store.security.search(session, { limit: 8 });
  const schema = read.schemaCoverage(id);
  const ast = store.javascript.summary(id);
  const work = read.javascriptWork(id, 1025);
  const scripts = work.sources <= 1024 && work.bytes <= 8 * 1024 ** 2 ?
    store.javascript.search(id, { limit: 20, focused: true }) : undefined;
  const groups: Observation[] = security.findings.map(row => ({
    title: row.title, context: row.ruleId, classification: row.classification, confidence: 'Contextual',
    limitation: row.limitations, evidenceIds: row.evidenceIds,
  }));
  const seen = new Set<string>();
  for (const row of scripts?.observations ?? []) {
    const key = JSON.stringify([row.kind, row.label, row.evidenceId]);
    if (seen.has(key)) continue;
    seen.add(key);
    groups.push({ title: row.label, context: row.kind + ' · línea ' + row.line, classification: 'Observación JavaScript',
      confidence: row.confidence === 'naming_heuristic' ? 'Heurística de nombre' : 'Observación AST',
      limitation: 'Código visible al cliente. Los vínculos son correlaciones de la muestra.',
      evidenceIds: [...new Set([row.evidenceId, ...row.links.map(link => link.evidenceId)])] });
  }
  const fieldsLimited = read.fieldRows({ sessionId: id }, 16_385) > 16_384;
  if (!fieldsLimited) {
    const fields = read.schema({ sessionId: id, contains: 'config' }, 8, 0);
    for (const row of fields) groups.push({ title: row.path, context: row.documents + ' documentos · ' + row.occurrences + ' apariciones',
      classification: 'Estructura JSON de configuración', confidence: 'Observada en la muestra',
      limitation: row.partial ? 'Extracción de campos parcial.' : 'Estructura visible al cliente.',
      evidenceIds: [...new Set([row.evidenceId, ...row.types.map(type => type.evidenceId)])] });
  }
  return { groups, coverage: { capturePartial: security.captureIncomplete, securityPartial: security.incomplete,
    securityPending: security.pending, schemaPartial: schema.partial, astPending: ast.pending,
    astPartial: store.javascript.incomplete(id), astWorkloadLimited: !scripts, fieldsLimited } };
}

export function localSearch(store: EvidenceStore, input: Validated<'globalSearch'>) {
  const sessions = input.sessionIds.map(id => store.session(id));
  const rows: { sessionId: string; evidenceId: string; label: string; context: string }[] = [];
  const limited: string[] = [];
  let next: { sessionIndex: number; position?: number | string } | null = null;
  for (let index = input.sessionIndex; index < sessions.length; index++) {
    const session = sessions[index]!;
    const id = session.id;
    const position = index === input.sessionIndex ? input.position : undefined;
    let continuation: number | string | null = null;
    const add = (evidenceId: string, label: string, context: string) => rows.push({ sessionId: id, evidenceId, label, context });
    const offset = typeof position === 'number' ? position : 0;
    const read = store.investigation();
    if (input.category === 'network') {
      const page = store.searchPage({ sessionId: id, query: input.query, limit: 25, ...(offset ? { after: offset } : {}) });
      page.rows.forEach(row => add(row.id, row.url, [row.method ?? row.type, row.status].filter(Boolean).join(' ')));
      continuation = page.nextCursor;
    } else if (input.category === 'schema') {
      if (read.fieldRows({ sessionId: id }, 16_385) > 16_384) { limited.push(id); continue; }
      const fields = read.schema({ sessionId: id, contains: input.query }, 26, offset);
      fields.slice(0, 25).forEach(row => add(row.evidenceId, row.path, row.types.map(type => type.type).join(', ')));
      if (fields.length > 25) continuation = offset + 25;
    } else if (input.category === 'javascript') {
      const work = read.javascriptWork(id, 1025);
      if (work.sources > 1024 || work.bytes > 8 * 1024 ** 2) { limited.push(id); continue; }
      const ast = store.javascript.search(id, { limit: 25, offset, query: input.query });
      ast.observations.forEach(row => add(row.evidenceId, row.label, row.kind + ' · línea ' + row.line));
      if (ast.more) continuation = offset + 25;
    } else {
      const rule = ruleIds.find(value => value === input.query);
      if (!rule) throw new WieError('INVALID_ARGUMENTS', 'Elige un identificador de regla de seguridad.');
      const findings = store.security.search(session, { rule, limit: 25, ...(typeof position === 'string' ? { after: position } : {}) });
      findings.findings.forEach(row => {
        const witness = row.evidenceIds[0];
        if (witness) add(witness, row.title, row.ruleId);
      });
      continuation = findings.nextCursor;
    }
    if (continuation !== null) next = { sessionIndex: index, position: continuation };
    else if (index + 1 < sessions.length) next = { sessionIndex: index + 1 };
    if (rows.length || continuation !== null) break;
    next = null;
  }
  return { rows, next, limited };
}
