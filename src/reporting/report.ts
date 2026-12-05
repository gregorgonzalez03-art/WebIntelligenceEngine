import type { EvidenceStore } from '../storage/evidence-store.js';
import { compareSessions } from '../analysis/difference.js';

const findingCategories = { http_policy: 'Política HTTP', privacy: 'Privacidad', client_security: 'Seguridad cliente' };
const findingLevels = { info: 'informativa', low: 'baja', medium: 'media', high: 'alta' };

function text(value: string | number | null): string {
  return value === null ? '—' : String(value)
    .replace(/[\p{Cc}\p{Cf}]/gu, ' ')
    .replace(/[&<>"'\\|]/g, character => '&#' + character.charCodeAt(0) + ';')
    .replace(/[\x60*_[\]~]/g, character => '\\' + character);
}

export function makeExecutiveReport(store: EvidenceStore, id: string, baseline?: string): string {
  const session = store.session(id);
  const security = store.security.search(session, { limit: 4 });
  const ast = store.javascript.summary(id);
  const schema = store.investigation().schemaCoverage(id);
  const lines = ['# Informe ejecutivo WIE', '', '- Sesión ' + text(id),
    '- Registros observados ' + session.evidence_count,
    '- Captura ' + (security.captureIncomplete ? 'parcial' : 'sin brechas registradas'),
    '- JSON parciales ' + schema.partial + ' · AST pendientes ' + ast.pending + ' · Seguridad pendiente ' + security.pending,
    '', '## Observaciones pasivas', '',
    ...security.findings.map(row => '- ' + text(row.title) + ' · ' + text(row.limitations) +
      ' · Evidencias ' + row.evidenceIds.slice(0, 3).map(text).join(', '))];
  if (!security.findings.length) lines.push('Sin hallazgos guardados en esta muestra.');
  if (security.nextCursor) lines.push('El informe técnico permite revisar más hallazgos.');
  if (baseline) {
    const comparison = compareSessions(store, baseline, id, 6, undefined, { priority: true });
    lines.push('', '## Cambios observados', '', '- Sesión inicial ' + text(baseline),
      ...comparison.entries.map(row => '- ' + text(row.kind) + ' · ' + text(row.path ?? row.endpoint ?? 'Muestra') +
        ' · ' + text(row.certainty) + ' · Antes ' + row.before.map(text).join(', ') + ' · Después ' + row.after.map(text).join(', ')),
      '- Cambios fuera del resumen ' + comparison.omitted);
  }
  lines.push('', 'Las observaciones describen evidencia visible al cliente y conservan las limitaciones de la muestra.', '');
  return lines.join('\n');
}

export function makeReport(store: EvidenceStore, sessionId?: string, limit = 100, baselineId?: string): string {
  const session = store.session(sessionId);
  const rows = store.search({ sessionId: session.id, limit });
  const groups = store.counts(session.id);
  const count = groups.reduce((sum, entry) => sum + entry.total, 0);
  const read = store.investigation();
  const endpoints = store.endpoints(session.id, limit);
  const schemas = store.schemaGroups(session.id, undefined, limit + 1);
  const fieldsLimited = read.fieldRows({ sessionId: session.id }, 600_001) > 600_000;
  const repetitions = store.repeats(session.id, limit + 1);
  const redundancy = store.redundant(session.id, limit + 1);
  const lines = [
    '# Informe de evidencia WIE',
    '',
    '- Sesión ' + text(session.id),
    '- Estado ' + text(session.status),
    '- Inicio ' + text(session.started_at) + ' · Fin ' + text(session.ended_at),
    '- Orígenes ' + session.origins.map(text).join(', '),
    '- Límite base por cuerpo ' + session.body_limit + ' bytes',
    '',
    '## Observaciones',
    '',
    '### Inventario de endpoints observados',
    '',
    '| Endpoint | Registros | JSON con esquema | Incompletos | Evidencia |',
    '| --- | --- | --- | --- | --- |',
    ...endpoints.slice(0, limit).map(entry => '| ' +
      [entry.key, entry.records, entry.json, entry.incomplete, entry.evidenceId].map(text).join(' | ') + ' |'),
    '',
    'Se muestran ' + endpoints.length + ' de ' + store.endpointCount(session.id) + ' endpoints.',
    '',
    '### Estructuras JSON',
    '',
    ...schemas.slice(0, limit).map(group => '- Estructura ' + text(group.shape.slice(0, 16)) +
      ' · ' + group.records + ' documentos · evidencia ' + text(group.evidenceId)),
    '',
    '### Configuración visible y datos de aplicación',
    '',
  ];
  if (schemas.length > limit) lines.push('- Hay estructuras adicionales fuera del resumen.');
  const fieldLimit = Math.min(limit, 25);
  if (fieldsLimited) lines.push('- Inventario de rutas omitido al superar 600.000 filas indexadas.');
  else for (const [label, configuration] of [['Configuración', true], ['Datos', false]] as const) {
    const selected = read.schema({ sessionId: session.id }, fieldLimit + 1, 0, configuration);
    for (const field of selected.slice(0, fieldLimit)) {
      lines.push('- ' + label + ' · ' + text(field.path) + ' · ' + text(field.types.map(type => type.type).join('/')) +
        ' · ' + field.documents + ' documentos y ' + field.occurrences + ' apariciones · evidencia ' + text(field.evidenceId));
    }
    if (selected.length > fieldLimit) lines.push('- Hay más rutas de ' + label.toLowerCase() + ' fuera del resumen.');
  }
  const work = read.javascriptWork(session.id, 4097, undefined, true);
  const astLimited = work.sources > 4096 || work.bytes > 24 * 1024 ** 2;
  const javascript = store.javascript.search(session.id, { limit: Math.min(limit, 12), distinctSources: true, issuesOnly: astLimited });
  lines.push('', '### Inteligencia de JavaScript', '',
    'Scripts y mapas procesados · ' + javascript.processed + ' de ' + javascript.total + '.');
  if (astLimited) lines.push('Resumen AST omitido por presupuesto de fuentes o bytes.');
  if (javascript.pending) lines.push('Evidencias pendientes · ' + javascript.pending + ' · comando `js-analyze`.');
  for (const entry of javascript.observations) {
    const location = (entry.sourceIndex === null ? '' : 'fuente ' + entry.sourceIndex + ' · ') + entry.line + ':' + entry.column;
    lines.push('- ' + text(entry.kind) + ' · ' + text(entry.label) + ' · ' + text(entry.confidence) +
      ' · evidencia ' + text(entry.evidenceId) + ' · ' + text(location) +
      (entry.issues.length ? ' · ' + text(entry.issues.join(', ')) : ''));
    for (const link of entry.links) {
      lines.push('  - ' + text(link.kind) + ' · ' + text(link.match) + ' · ' + text(link.confidence) + ' · evidencia ' + text(link.evidenceId));
    }
  }
  for (const issue of javascript.issues) {
    lines.push('- Cobertura · evidencia ' + text(issue.evidenceId) +
      (issue.sourceIndex === null ? '' : ' · fuente ' + issue.sourceIndex) + ' · ' + text(issue.codes.join(', ')) +
      (issue.omittedObservations ? ' · observaciones omitidas ' + issue.omittedObservations : ''));
  }
  if (javascript.more || javascript.moreIssues) lines.push('Consulta más resultados con `js-search`.');
  if (javascript.correlationSampleLimited) lines.push('El muestreo de campos por nombre alcanzó su límite.');
  const security = store.security.search(session, { limit: Math.min(limit, 8) });
  lines.push('', '### Seguridad y privacidad pasivas', '',
    'Evidencias analizadas · ' + security.processed + ' de ' + security.total + '.');
  if (security.incomplete) {
    lines.push('- Cobertura incompleta' + (security.captureIncomplete ? ' · captura parcial' : '') +
      (security.pending ? ' · pendientes ' + security.pending + ' · comando `security-analyze`' : '') + '.');
    for (const issue of security.issues) lines.push('- ' + text(issue.code) + ' · ' + issue.evidence + ' evidencias.');
  }
  if (!security.findings.length) lines.push('Sin hallazgos indexados para esta sesión.');
  for (const finding of security.findings) {
    const classification = finding.classification === 'direct_observation' ? 'observación directa' : 'indicador contextual';
    const ids = finding.evidenceIds.slice(0, 3);
    lines.push('- **' + text(finding.title) + '** · ' + text(finding.ruleId) + ' · ' + findingCategories[finding.category] +
      ' · ' + classification + ' · gravedad ' + findingLevels[finding.severity] + ' · confianza ' + findingLevels[finding.confidence] +
      ' · evidencia ' + ids.map(text).join(', ') + (finding.evidenceCount > ids.length ? ' · total ' + finding.evidenceCount : '') + '.',
    '  ' + text(finding.explanation) + ' ' + text(finding.limitations) + ' ' + text(finding.remediation));
    if (finding.laboratoryEvidenceIds.length) {
      lines.push('  Detección verificada en laboratorio · evidencia ' + finding.laboratoryEvidenceIds.slice(0, 3).map(text).join(', ') + '.');
    }
  }
  if (security.nextCursor) lines.push('Consulta más hallazgos con `security-findings`.');
  if (repetitions.length || redundancy.length) {
    lines.push('', '### Cuerpos repetidos', '');
    for (const group of repetitions.slice(0, limit)) {
      lines.push('- ' + text(group.endpoint) + ' · ' + group.records +
        ' copias · ' + text(group.firstId) + ' · ' + text(group.lastId));
    }
    for (const group of redundancy.slice(0, limit)) {
      lines.push('- Mismo cuerpo en ' + group.endpoints + ' endpoints · ' + text(group.endpoint) + ' · ' +
        text(group.evidenceId) + ' · ' + text(group.otherEndpoint) + ' · ' + text(group.otherId));
    }
    if (repetitions.length > limit || redundancy.length > limit) lines.push('- Hay más grupos de cuerpos repetidos.');
    lines.push('', '## Hipótesis', '', 'Las respuestas idénticas podrían corresponder a solicitudes redundantes. ' +
      'Los IDs anteriores permiten revisar el contexto de cada solicitud.');
  }
  if (baselineId !== undefined) {
    const diff = compareSessions(store, baselineId, session.id, limit);
    lines.push('', '## Comparación con la sesión ' + text(baselineId), '',
      '| Cambio | Clasificación | Endpoint o detalle | Ruta | Antes | Después |',
      '| --- | --- | --- | --- | --- | --- |');
    for (const entry of [...diff.entries, ...diff.coverage]) {
      lines.push('| ' + [entry.kind + (entry.configuration ? ' (configuración)' : ''), entry.certainty,
        [entry.endpoint, entry.detail].filter(Boolean).join(' · '), entry.path ?? '—',
        entry.before.join(', ') || text(baselineId), entry.after.join(', ') || text(session.id)].map(text).join(' | ') + ' |');
    }
    if (diff.omitted) lines.push('', 'Cambios adicionales fuera del límite del informe · ' + diff.omitted);
  }
  const confirmations = read.labResults(session.id, limit + 1);
  if (confirmations.length) {
    lines.push('', '## Resultados confirmados en laboratorio', '');
    for (const result of confirmations.slice(0, limit)) lines.push('- ' + text(result.code) + ' · evidencia ' + text(result.evidenceId));
    if (confirmations.length > limit) lines.push('- Hay comprobaciones adicionales de laboratorio.');
  }
  lines.push('',
    '### Registro trazable',
    '',
    'El informe muestra ' + rows.length + ' de ' + count + ' registros de esta sesión.',
    '',
    '| Evidencia | Tipo | Método | Estado HTTP | MIME | Bytes | Resultado | Fallo de captura | URL | Evidencia padre |',
    '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |',
  );
  for (const row of rows) {
    const url = new URL(row.url);
    lines.push('| ' + [row.id, row.type, row.method, row.status, row.mime, row.bytes, row.state, row.failure,
      url.origin + url.pathname, row.parent_id].map(text).join(' | ') + ' |');
  }
  lines.push('', '### Campos JSON observados', '');
  let foundFields = false;
  for (const row of rows) {
    const fields = store.fields(row.id);
    if (fields.length === 0) continue;
    foundFields = true;
    const listed = fields.slice(0, 12);
    const extra = fields.length > listed.length ? ' · ' + (fields.length - listed.length) + ' rutas adicionales indexadas' : '';
    lines.push('- ' + text(row.id) + ' · ' + listed.map(text).join(', ') + extra +
      (row.fields_limited ? ' · índice parcial' : ''));
  }
  if (!foundFields) lines.push('Sin rutas en los registros mostrados.');
  lines.push('', '### Cobertura de captura', '');
  for (const group of groups) lines.push('- ' + text(group.type) + ' · ' + text(group.state) + ' · ' + group.total);
  for (const group of store.coverage(session.id)) {
    lines.push('- Target ' + text(group.target) + ' · entrega ' + text(group.delivery) + ' · ' +
      group.records + ' · evidencia ' + text(group.evidenceId));
  }
  if (session.stats) {
    const stats = session.stats;
    lines.push(
      '- Fuera de alcance · HTTP ' + stats.excludedHttp + ' · Sockets ' + stats.excludedSockets,
      '- Descartados por capacidad · HTTP ' + stats.droppedRequests + ' · Sockets ' + stats.droppedSockets +
        ' · Tramas ' + stats.droppedFrames + ' · Evidencias ' + stats.droppedEvidence + ' · Targets ' + stats.skippedPages,
      '- Fallos de observación de pestaña ' + stats.attachmentFailures + ' · Fallos de navegación inicial ' + stats.navigationFailures,
    );
    if (stats.storageBytes !== undefined) lines.push('- Bytes lógicos retenidos ' + stats.storageBytes + ' · Cuerpos UTF-8 ' +
      (stats.bodiesBytes ?? 0) + ' · Pico de lecturas ' + (stats.peakReads ?? 0) +
      ' · Pico de cola ' + (stats.peakQueuedReads ?? 0) + ' · Pico de bytes reservados ' + (stats.peakReadBytes ?? 0));
    for (const [reason, total] of Object.entries(stats.omissions ?? {}).sort()) {
      lines.push('- Omisión ' + text(reason) + ' · ' + total);
    }
    for (const [category, total] of Object.entries(stats.redactions ?? {}).sort()) {
      lines.push('- Redacción ' + text(category) + ' · ' + total);
    }
  } else {
    lines.push('- Estadísticas finales pendientes.');
  }
  lines.push('', 'Cobertura sujeta a eventos de Chromium, límites de la sesión y disponibilidad de cuerpos medidos.', '');
  return lines.join('\n');
}
