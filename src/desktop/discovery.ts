import type { EvidenceStore } from '../storage/evidence-store.js';
import { compareSessions } from '../analysis/difference.js';
import { securityRules, type SecurityRuleId } from '../analysis/security.js';
import { WieError } from '../model.js';
import { searchCategories, type Validated } from './contracts.js';

interface Observation {
  title: string;
  context: string;
  classification: string;
  confidence: string;
  limitation: string;
  evidenceIds: string[];
  baselineIds?: string[];
  relevance: string;
}

export function localDiscoveries(store: EvidenceStore, id: string, baseline?: string) {
  const session = store.session(id);
  const read = store.investigation();
  const security = store.security.search(session, { limit: 8 });
  const schema = read.schemaCoverage(id);
  const ast = store.javascript.summary(id);
  const work = read.javascriptWork(id, 4097, undefined, true);
  const scripts = work.sources <= 4096 && work.bytes <= 24 * 1024 ** 2 ?
    store.javascript.search(id, { limit: 128, focused: true, distinctSources: true }) : undefined;
  const groups: Observation[] = [];
  let comparisonLimited = false;
  if (baseline && baseline !== id) {
    try {
      const compare = compareSessions(store, baseline, id, 12, undefined,
        { priority: true, filter: row => Boolean(row.configuration) || ['data_type_changed', 'response_structure_changed'].includes(row.kind) });
      comparisonLimited = compare.matches > compare.entries.length;
      for (const row of compare.entries) groups.push({
        title: row.path ?? row.endpoint ?? row.kind, context: [row.kind, row.detail, row.endpoint].filter(Boolean).join(' · '),
        classification: row.configuration ? 'Cambio de configuración' : 'Cambio estructural', confidence: row.certainty,
        relevance: 'La interfaz cliente recibió muestras distintas entre las dos sesiones.',
        limitation: 'Las variantes y la cobertura pueden explicar la diferencia. Compara las solicitudes y respuestas vinculadas.',
        evidenceIds: row.after, baselineIds: row.before,
      });
    } catch (error) {
      if (!(error instanceof WieError) || error.code !== 'WORKLOAD_LIMIT') throw error;
      comparisonLimited = true;
    }
  }

  const byObservation = new Map<string, { item: Observation; correlated: boolean; feature: boolean; witnesses: Set<string> }>();
  for (const row of scripts?.observations ?? []) {
    const key = JSON.stringify([row.kind, row.label]);
    const related = row.links.filter(link => link.kind === 'endpoint_path');
    const feature = row.kind === 'feature_flag' || row.kind === 'config_object';
    const item = byObservation.get(key) ?? { correlated: false, feature, witnesses: new Set<string>(), item: {
      title: row.label, context: row.kind + ' · línea ' + row.line, classification: 'Observación JavaScript',
      confidence: row.confidence === 'naming_heuristic' ? 'Heurística de nombre' : 'Observación AST',
      relevance: feature ? 'El nombre y la estructura pueden ayudar a localizar configuración visible al cliente.' :
        'La ubicación permite revisar cómo aparece este elemento en el código cliente.',
      limitation: 'La interpretación depende del contexto. Un nombre o una referencia no verifica comportamiento del servidor, autorización ni ejecución.',
      evidenceIds: [],
    } };
    item.correlated ||= related.length > 0;
    for (const evidence of [row.evidenceId, ...row.links.map(link => link.evidenceId)]) item.witnesses.add(evidence);
    byObservation.set(key, item);
  }
  const astGroups = [...byObservation.values()].sort((a, b) =>
    Number(b.correlated) - Number(a.correlated) || Number(b.feature) - Number(a.feature));
  for (const { item, correlated, witnesses } of astGroups.slice(0, 20)) {
    if (correlated) {
      item.classification = 'Referencia JavaScript y tráfico';
      item.confidence = 'Correlación heurística';
      item.relevance = 'Una referencia del script coincide con una ruta de tráfico observado.';
      item.limitation = 'La coincidencia de ruta puede deberse a código compartido u otra solicitud. Consulta los testigos de ambos motores.';
    }
    item.evidenceIds = [...witnesses].slice(0, 12);
    item.context += ' · ' + witnesses.size + ' testigos en la muestra AST';
    groups.push(item);
  }
  const fieldsLimited = read.fieldRows({ sessionId: id }, 600_001) > 600_000;
  const fields = fieldsLimited ? [] : read.schema({ sessionId: id }, 9, 0, true);
  for (const row of fields.slice(0, 8)) groups.push({
    title: row.path, context: row.types.map(type => type.type).join('/') + ' · ' + row.documents + ' documentos',
    classification: 'Estructura JSON de configuración', confidence: 'Observación directa',
    relevance: 'Permite localizar la configuración visible y contrastar variantes entre capturas.',
    limitation: row.partial ? 'Extracción parcial de campos.' : 'El nombre sugiere un propósito que se debe contrastar con el contexto.',
    evidenceIds: [...new Set([row.evidenceId, ...row.types.map(type => type.evidenceId)])],
  });
  for (const row of security.findings) groups.push({
    title: row.title, context: row.ruleId + ' · ' + row.evidenceCount + ' testigos',
    classification: row.classification, confidence: row.laboratoryEvidenceIds.length ? 'Detección verificada en laboratorio' :
      row.classification === 'direct_observation' ? 'Observación directa' : 'Indicador contextual',
    relevance: row.explanation, limitation: row.limitations, evidenceIds: row.evidenceIds,
  });
  const repetitions = store.repeats(id, 7);
  for (const row of repetitions.slice(0, 6)) groups.push({
    title: row.endpoint, context: row.records + ' respuestas con la misma huella de contenido',
    classification: 'Respuesta repetida', confidence: 'Observación directa',
    relevance: 'Los testigos permiten comparar la frecuencia y el contexto de solicitudes equivalentes.',
    limitation: 'Puede corresponder a navegación repetida, caché o respuestas legítimamente iguales.',
    evidenceIds: [...new Set([row.firstId, row.lastId])],
  });
  const structures = store.relatedStructures(id, 5);
  for (const row of structures.slice(0, 4)) groups.push({
    title: 'Estructura JSON compartida', context: row.records + ' respuestas · ' + row.endpoints + ' endpoints',
    classification: 'Respuestas estructuralmente relacionadas', confidence: 'Observación directa',
    relevance: 'Los endpoints entregaron respuestas con la misma forma estructural indexada.',
    limitation: 'Una forma compartida puede deberse a convenciones de respuesta. Los valores y el origen de los datos pueden diferir.',
    evidenceIds: [row.firstId, row.lastId],
  });
  return { groups, coverage: { capturePartial: security.captureIncomplete, securityPartial: security.incomplete,
    securityPending: security.pending, schemaPartial: schema.partial, astPending: ast.pending,
    astPartial: store.javascript.incomplete(id), astWorkloadLimited: !scripts, fieldsLimited,
    summaryLimited: comparisonLimited || Boolean(security.nextCursor || scripts?.more || scripts?.correlationSampleLimited) ||
      astGroups.length > 20 || fields.length > 8 || repetitions.length > 6 || structures.length > 4 } };
}

type Category = typeof searchCategories[number];
type Cursor = { sessionIndex: number; categoryIndex: number; position?: number | string };
type SearchRow = { sessionId: string; evidenceId: string; evidenceIds: string[]; category: Category; label: string; context: string };

export function localSearch(store: EvidenceStore, input: Validated<'globalSearch'>) {
  const sessions = input.sessionIds.map(id => store.session(id));
  const categories = input.category === 'all' ? searchCategories : [input.category];
  const rows: SearchRow[] = [];
  const limited = new Set<string>();
  const term = input.query.toLowerCase();
  const includes = (...values: string[]) => values.some(value => value.toLowerCase().includes(term));
  const read = store.investigation();
  for (let index = input.sessionIndex; index < sessions.length; index++) {
    const session = sessions[index]!;
    const id = session.id;
    for (let c = index === input.sessionIndex ? input.categoryIndex : 0; c < categories.length; c++) {
      const category = categories[c]!;
      const position = index === input.sessionIndex && c === input.categoryIndex ? input.position : undefined;
      const offset = typeof position === 'number' ? position : 0;
      const page = 25 - rows.length;
      if (!page) return { rows, next: { sessionIndex: index, categoryIndex: c } as Cursor, limited: [...limited] };
      let continuation: number | string | null = null;
      const add = (ids: string[], label: string, context: string) => {
        if (ids[0]) rows.push({ sessionId: id, evidenceId: ids[0], evidenceIds: ids, category, label, context });
      };
      if (category === 'network' && /[\p{L}\p{N}]/u.test(input.query)) {
        const network = store.searchPage({ sessionId: id, query: input.query, matchMetadata: true, limit: page, ...(offset ? { after: offset } : {}) });
        network.rows.forEach(row => add([row.id], row.url, [row.method ?? row.type, row.status, row.mime, row.state].filter(Boolean).join(' · ')));
        continuation = network.nextCursor;
      } else if (category === 'schema') {
        const scope = { sessionId: id, contains: input.query };
        if (read.fieldRows({ sessionId: id }, 600_001) > 600_000) { limited.add(id); continue; }
        const fields = read.schema(scope, page + 1, offset);
        fields.slice(0, page).forEach(row => add([...new Set([row.evidenceId, ...row.types.map(type => type.evidenceId)])],
          row.path, row.types.map(type => type.type).join(', ')));
        if (fields.length > page) continuation = offset + page;
      } else if (category === 'javascript') {
        const work = read.javascriptWork(id, 12_001);
        if (work.sources > 12_000 || work.bytes > 48 * 1024 ** 2) { limited.add(id); continue; }
        const ast = store.javascript.search(id, { limit: page, offset, query: input.query });
        ast.observations.forEach(row => add([...new Set([row.evidenceId, ...row.links.map(link => link.evidenceId)])],
          row.label, row.kind + ' · línea ' + row.line));
        if (ast.more) continuation = offset + page;
      } else if (category === 'security') {
        const rules = (Object.keys(securityRules) as SecurityRuleId[])
          .filter(rule => includes(rule, securityRules[rule].title, securityRules[rule].explanation));
        if (!rules.length) continue;
        const findings = store.security.search(session, { rules, limit: page, ...(typeof position === 'string' ? { after: position } : {}) });
        findings.findings.forEach(row => add(row.evidenceIds, row.title, row.ruleId));
        continuation = findings.nextCursor;
      } else if (category === 'discoveries') {
        const data = localDiscoveries(store, id);
        if (data.coverage.summaryLimited || data.coverage.fieldsLimited || data.coverage.astWorkloadLimited) limited.add(id);
        const found = data.groups.filter(row => includes(row.title, row.context, row.classification, row.relevance));
        found.slice(offset, offset + page).forEach(row => add(row.evidenceIds, row.title, row.context));
        if (found.length > offset + page) continuation = offset + page;
      }
      if (continuation !== null) return { rows, next: { sessionIndex: index, categoryIndex: c, position: continuation } as Cursor,
        limited: [...limited] };
    }
  }
  return { rows, next: null, limited: [...limited] };
}
