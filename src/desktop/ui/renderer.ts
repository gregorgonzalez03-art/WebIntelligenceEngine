import type { DesktopAPI } from '../client.js';
import type { Input } from '../contracts.js';
import type { Job } from '../jobs.js';
import type { Session } from '../../storage/evidence-store.js';
import { externalReports } from './report-view.js';
import { jsonViewer, sourceViewer } from './viewers.js';
import { button, code, date, disclosure, element, formatted, input, json, label, muted, panel, select, table, tag } from './elements.js';
import { activeJob, captureControls, jobContents, researchControls, selectionKey, selectionKind, selectionLabel, value, type WorkflowState } from './workflows.js';

declare global { interface Window { wie: DesktopAPI } }
const api = window.wie;
const get = (id: string) => document.getElementById(id)!;
const main = get('workspace');
const detail = get('detail');
const notice = get('notice');
const views = ['Resumen', 'Sesiones', 'Captura', 'Descubrimientos', 'Búsqueda global', 'Red', 'Estructura JSON', 'JavaScript', 'Seguridad y privacidad',
  'Comparación', 'Investigación IA', 'Informes', 'Configuración'] as const;
type View = typeof views[number];
const sections = ['Investigación', 'Evidencia', 'Preparación'];
const nav = new Map<View, HTMLButtonElement>();
const scope: WorkflowState = {
  sessions: [], selections: new Map(), research: null, objective: '', maxItems: '12', maxBytes: '3100', units: '64', bytes: '49152', batches: '128',
};
let current: View = 'Resumen';
let sessionId = '';
let baseline = '';
let offset = 0;
let page = 1;
let query = '';
let filter = '';
let state = '';
let evidenceId = '';
let urlPrefix = '';
let statusCode = '';
let field = '';
let cursor: number | string | undefined;
const previous: (typeof cursor)[] = [];
let latest: (Session & { name: string })[] = [];
let viewId = 0;
let detailId = 0;
let isPolling = false;
let job: Job | null = null;

const statusNames: Record<Session['status'], string> = { complete: 'Finalizada', running: 'En curso', failed: 'Fallida', interrupted: 'Interrumpida' };
let stateOptions: readonly string[] = [];
let kinds: readonly string[] = [];
let rules: readonly string[] = [];

function message(text: string, error = false) {
  notice.hidden = false;
  notice.classList.toggle('error', error);
  notice.textContent = text;
}
function run(action: () => Promise<void>) {
  notice.hidden = true;
  void action().catch((error: unknown) => message(error instanceof Error ? error.message : 'La operación ha fallado.', true));
}

function resetPage() { offset = 0; cursor = undefined; page = 1; previous.length = 0; }
function resetFilters() { resetPage(); query = filter = state = evidenceId = urlPrefix = statusCode = field = ''; }
function navigate(view: View) {
  current = view;
  resetFilters();
  for (const [name, control] of nav) {
    if (name === view) control.setAttribute('aria-current', 'page'); else control.removeAttribute('aria-current');
  }
  get('title').textContent = view;
  notice.hidden = true;
  render();
}

for (const [index, name] of views.entries()) {
  const sectionIndex = [0, 3, 10].indexOf(index);
  if (sectionIndex >= 0) get('navigation').append(element('h2', '', sections[sectionIndex]));
  const control = button(name, () => navigate(name));
  control.dataset.view = name;
  nav.set(name, control);
  get('navigation').append(control);
}

function addScope(id: string) {
  if (scope.sessions.includes(id)) return;
  if (scope.sessions.length >= 8) { message('La investigación admite hasta ocho sesiones.', true); return; }
  scope.sessions.push(id);
  scope.research = null;
  showContext();
  if (current === 'Búsqueda global') { searchPosition = {}; searchHistory.length = 0; }
  if (current === 'Sesiones' || current === 'Investigación IA' || current === 'Búsqueda global') render();
}

function pick(id: string) {
  sessionId = id;
  resetFilters();
  showContext();
  render();
}

function showContext() {
  const options: (readonly [string, string])[] = [['', 'Selecciona una sesión']];
  if (sessionId && !latest.some(row => row.id === sessionId)) options.push([sessionId, sessionId.slice(0, 8)]);
  options.push(...latest.map(row => [row.id, (row.name || row.id.slice(0, 8)) + ' · ' + date(row.started_at)] as const));
  const control = select(options, sessionId);
  control.setAttribute('aria-label', 'Sesión activa');
  control.id = 'session-context';
  control.addEventListener('change', () => pick(control.value));
  const add = button(scope.sessions.includes(sessionId) ? 'Agregada a IA' : 'Agregar a IA', () => addScope(sessionId));
  add.disabled = !sessionId || scope.sessions.includes(sessionId);
  get('context').replaceChildren(element('div', 'row', control, add));
}

function pager(next: number | string | null, indexed = false) {
  const back = button('Anterior', () => {
    if (indexed) offset = Math.max(0, offset - 25); else cursor = previous.pop();
    page--;
    render();
  });
  back.disabled = page <= 1;
  const forward = button('Siguiente', () => {
    if (next === null) return;
    if (indexed) offset = Number(next); else { previous.push(cursor); cursor = next; }
    page++;
    render();
  });
  forward.disabled = next === null;
  return element('div', 'row pager', back, element('small', '', 'Página ' + page), forward);
}

const queryInput = (placeholder = '') => input(placeholder, query);
function toolbar(controls: HTMLLabelElement[], apply: () => void) {
  const form = element('form', 'form-row', ...controls);
  const search = element('button', '', 'Aplicar');
  search.type = 'submit';
  form.append(search, button('Limpiar', () => { resetFilters(); render(); }));
  form.addEventListener('submit', event => { event.preventDefault(); resetPage(); apply(); render(); });
  return form;
}

const witness = (id: string, session = sessionId) => {
  const link = button(id.slice(0, 8), () => showEvidence(session, id), 'link');
  link.setAttribute('aria-label', 'Abrir evidencia ' + id);
  link.title = id;
  return link;
};
const links = (ids: string[], session = sessionId) => element('div', 'links', ...ids.map(id => witness(id, session)));
const amount = (value: number) => formatted.format(value);

function showEvidence(session: string, id: string, line?: number, sourceIndex?: number) {
  const sequence = ++detailId;
  detail.hidden = false;
  document.body.classList.add('with-detail');
  function chrome(...contents: Node[]) {
    const close = button('Cerrar', closeEvidence);
    const maximize = button(document.body.classList.contains('detail-maximized') ? 'Restaurar' : 'Maximizar', () => {
      maximize.textContent = document.body.classList.toggle('detail-maximized') ? 'Restaurar' : 'Maximizar';
    });
    const grip = element('div', 'detail-grip');
    grip.tabIndex = 0;
    grip.setAttribute('role', 'separator');
    grip.setAttribute('aria-label', 'Ancho del detalle');
    grip.setAttribute('aria-orientation', 'vertical');
    const resize = (width: number) => document.body.style.setProperty('--detail-width',
      Math.max(320, Math.min(window.innerWidth * 0.76, width)) + 'px');
    grip.addEventListener('pointerdown', event => grip.setPointerCapture(event.pointerId));
    grip.addEventListener('pointermove', event => {
      if (grip.hasPointerCapture(event.pointerId)) resize(window.innerWidth - event.clientX);
    });
    grip.addEventListener('keydown', event => {
      if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
      event.preventDefault();
      resize(detail.getBoundingClientRect().width + (event.key === 'ArrowLeft' ? 24 : -24));
    });
    detail.replaceChildren(grip, element('header', '', element('h2', '', 'Detalle de evidencia'),
      element('div', 'row', maximize, close)), ...contents);
  }
  chrome(muted('Cargando evidencia…'));
  void value(api.evidence({ sessionId: session, evidenceId: id })).then(result => {
    if (sequence !== detailId) return;
    const { meta, body, fields, eligible, restricted, unavailable } = result;
    const eligibility = {
      name: 'Nombre indexado en un contexto técnico reconocido',
      route: 'Etiqueta de una respuesta JSON observada',
      javascript: 'Referencia reconocida en el análisis AST guardado',
      scalar: 'Booleano o número único verificado en esta evidencia',
    };
    const checks = element('div', 'checks');
    function showChoices() {
      checks.replaceChildren();
      checks.append(muted(eligible.length + ' elegibles · ' +
        eligible.filter(item => scope.selections.has(selectionKey(item))).length + ' seleccionados en esta evidencia · ' +
        scope.selections.size + '/32 en la investigación'));
      if (!eligible.length) return;
      if (!scope.sessions.includes(session)) {
        checks.append(button('Agregar sesión a la investigación IA', () => { addScope(session); showChoices(); }));
        return;
      }
      function changed() {
        scope.research = null;
        showChoices();
        if (current === 'Investigación IA') render();
      }
      for (const kind of ['route', 'name', 'javascript'] as const) {
        const group = eligible.filter(item => item.kind === kind && !scope.selections.has(selectionKey(item)));
        if (!group.length || group.length + scope.selections.size > 32) continue;
        checks.append(button('Marcar revisados · ' + selectionKind[kind] + ' (' + group.length + ')', () => {
          if (group.length + scope.selections.size > 32) return;
          for (const item of group) scope.selections.set(selectionKey(item), item);
          changed();
        }));
      }
      for (const item of eligible) {
        const key = selectionKey(item);
        const check = element('input');
        check.type = 'checkbox';
        check.checked = scope.selections.has(key);
        check.addEventListener('change', () => {
          if (check.checked && scope.selections.size >= 32) { check.checked = false; message('Se admiten hasta 32 divulgaciones.', true); return; }
          if (check.checked) scope.selections.set(key, item); else scope.selections.delete(key);
          changed();
        });
        checks.append(element('label', '', check, code(selectionLabel(item)), eligibility[item.kind] +
          (item.types ? ' · ' + item.types.join(', ') + ' · ' + item.occurrences + ' apariciones' : '')));
      }
    }
    showChoices();
    chrome(code(meta.id), muted([meta.method, meta.status, meta.url].filter(Boolean).join(' · ')),
      panel('Cobertura', tag(meta.state, meta.state !== 'captured'), muted([meta.failure, meta.target, meta.delivery,
        meta.truncated ? 'Captura truncada' : null, meta.fields_limited ? 'Campos parciales' : null].filter(Boolean).join(' · ')),
      ...(meta.parent_id ? [element('div', 'row', 'Evidencia relacionada', witness(meta.parent_id, session))] : []),
      disclosure('Metadatos y políticas observadas', json(meta))),
      panel('Texto sanitizado local', body === null ? muted('No hay cuerpo disponible.') :
        (line !== undefined || result.sourceKind === 'script') ?
          sourceViewer(segment => api.sourceSegment({ sessionId: session, evidenceId: id, ...segment,
            ...(sourceIndex === undefined ? {} : { sourceIndex }) }), line) :
          result.jsonAvailable ? jsonViewer(branch => api.jsonBranch({ sessionId: session, evidenceId: id, ...branch })) :
          element('div', '', element('pre', '', body), result.bodyLimited && muted('Vista previa limitada a 32 KiB.'))),
      disclosure('Campos indexados (' + fields.length + ')', table(fields, [['Ruta', row => code(row.path)],
        ['Tipos', row => row.types.join(', ')], ['Apariciones', row => row.occurrences]])),
      panel('Divulgación para IA', muted('Revisa los candidatos en esta evidencia antes de marcarlos. Investigación IA muestra el alcance y el objetivo para la autorización final.'), checks,
        ...(restricted.length ? [disclosure('Restringidos (' + restricted.length + ')', table(restricted, [
          ['Tipo', row => selectionKind[row.kind]], ['Candidato local', row => code(row.path)], ['Motivo', row => row.reason],
        ]))] : []),
        ...unavailable.map(row => muted(selectionKind[row.kind] + ' · ' + row.reason))));
  }).catch(error => {
    if (sequence === detailId) chrome(element('p', 'error', error instanceof Error ? error.message : 'No se pudo leer la evidencia.'));
  });
}

function closeEvidence() {
  detailId++;
  detail.hidden = true;
  document.body.classList.remove('with-detail', 'detail-maximized');
}

let discoveryCategory: Input<'globalSearch'>['category'] = 'all';
type SearchPosition = Pick<Input<'globalSearch'>, 'sessionIndex' | 'position' | 'categoryIndex'>;
let searchPosition: SearchPosition = {};
const searchHistory: SearchPosition[] = [];

async function globalSearch() {
  const q = queryInput('Texto, ruta, etiqueta o ID de regla');
  const category = select([['all', 'Todas las categorías'], ['network', 'Red'], ['schema', 'Rutas JSON'], ['javascript', 'JavaScript'],
    ['security', 'Seguridad'], ['discoveries', 'Descubrimientos']], discoveryCategory);
  const controls = toolbar([label('Categoría', category), label('Consulta', q, true)], () => {
    query = q.value.trim();
    discoveryCategory = category.value as typeof discoveryCategory;
    searchPosition = {};
    searchHistory.length = 0;
  });
  const sessionIds = scope.sessions.length ? scope.sessions : sessionId ? [sessionId] : [];
  const workspace = element('div', '', controls, muted('Sesiones incluidas: ' +
    (sessionIds.map(id => id.slice(0, 8)).join(', ') || 'ninguna') + '. Usa el selector superior para agregar sesiones.'));
  if (!query || !sessionIds.length) return workspace;
  const data = await value(api.globalSearch({ sessionIds, query, category: discoveryCategory, ...searchPosition }));
  const previous = button('Anterior', () => { searchPosition = searchHistory.pop() ?? {}; render(); });
  previous.disabled = searchHistory.length === 0;
  const forward = button('Siguiente', () => {
    if (!data.next) return;
    searchHistory.push(searchPosition);
    searchPosition = data.next;
    render();
  });
  forward.disabled = !data.next;
  workspace.append(table(data.rows, [['Categoría', row => ({ network: 'Red', schema: 'JSON', javascript: 'JavaScript', security: 'Seguridad', discoveries: 'Descubrimientos' })[row.category]],
    ['Coincidencia', row => row.label], ['Contexto', row => row.context],
    ['Sesión', row => row.sessionId.slice(0, 8)], ['Evidencia', row => links(row.evidenceIds, row.sessionId)]]),
  element('div', 'row pager', previous, forward));
  if (data.limited.length) workspace.append(muted('Algunas categorías tienen cobertura acotada en las sesiones  ' + data.limited.join(', ')));
  return workspace;
}

async function discoveries() {
  const id = sessionId;
  const data = await value(api.discoveries({ sessionId: id, ...(baseline && baseline !== id ? { baseline } : {}) }));
  return element('div', 'stack',
    panel('Observaciones guardadas', muted('Cambios de la comparación, cruces con tráfico y señales de configuración aparecen antes que los grupos de contexto.'),
      table(data.groups, [['Observación', row => element('div', '', row.title, muted(row.relevance))], ['Clasificación', row => row.classification],
        ['Contexto', row => row.context], ['Confianza y límites', row => element('div', '', row.confidence, muted(row.limitation))],
        ['Evidencias', row => element('div', '', row.baselineIds ? links(row.baselineIds, baseline) : '', links(row.evidenceIds, id))]])),
    panel('Cobertura', muted('Captura ' + (data.coverage.capturePartial ? 'parcial' : 'sin brechas registradas') +
      ' · JSON parciales ' + data.coverage.schemaPartial + ' · AST pendientes ' + data.coverage.astPending +
      ' · AST parciales ' + data.coverage.astPartial + ' · Seguridad pendiente ' + data.coverage.securityPending +
      (data.coverage.securityPartial ? ' · Seguridad parcial' : '') +
      (data.coverage.astWorkloadLimited || data.coverage.fieldsLimited || data.coverage.summaryLimited ? ' · Resumen acotado' : ''))),
    panel('Cambios entre sesiones', button('Comparar sesión inicial y modificada', () => navigate('Comparación'))));
}

async function overview() {
  const data = await value(api.overview({ sessionId }));
  const s = data.session;
  const metric = (name: string, number: number, info: string) => element('div', 'metric', element('small', '', name),
    element('strong', '', amount(number)), element('small', '', info));
  const omissions = Object.entries(s.stats?.omissions ?? {}).sort((a, b) => b[1] - a[1]);
  return element('div', '',
    element('div', 'metrics', metric('Evidencias', s.evidence_count, amount(s.storage_used) + ' bytes lógicos'),
      metric('JSON con esquema', data.schema.complete, data.schema.partial + ' parciales'),
      metric('JavaScript procesado', data.javascript.processed, data.javascript.pending + ' pendientes · ' + data.javascript.incomplete + ' incompletos'),
      metric('Seguridad procesada', data.security.processed, data.security.pending + ' pendientes')),
    panel('Cobertura de la sesión', element('div', 'row', tag(statusNames[s.status], s.status !== 'complete'),
      tag(data.security.captureIncomplete ? 'Captura parcial' : 'Captura sin brechas registradas', data.security.captureIncomplete),
      tag(data.security.incomplete ? 'Seguridad parcial' : 'Seguridad procesada sin brechas registradas', data.security.incomplete)),
    muted(s.origins.join(' · ')), muted('Inicio ' + date(s.started_at) + (s.ended_at ? ' · Fin ' + date(s.ended_at) : '')),
    button('Preparar análisis locales', () => run(async () => {
      scope.research = null;
      updateJob(await value(api.prepare({ sessionIds: [s.id], ...(scope.batches ? { batches: Number(scope.batches) } : {}) })));
    }))),
    element('div', 'grid', panel('Omisiones de captura', table(omissions, [['Código', row => code(row[0])], ['Eventos', row => row[1]]],
      s.stats ? 'No hay omisiones registradas.' : 'La sesión no conserva estadísticas de captura.')),
    panel('Límites del análisis de seguridad', table(data.security.issues, [['Código', row => code(row.code)], ['Evidencias', row => row.evidence]]))),
    panel('Evidencia por origen técnico y entrega', table(data.deliveries,
      [['Objetivo', row => row.target ?? 'Sin determinar'], ['Entrega', row => row.delivery ?? 'Sin determinar'],
        ['Registros', row => row.records], ['Testigo', row => witness(row.evidenceId, s.id)]])));
}

async function sessions() {
  const data = await value(api.sessions({ offset, ...(query ? { query } : {}) }));
  const q = queryInput('ID, origen o estado');
  return element('div', '', toolbar([label('Buscar sesión', q, true)], () => { query = q.value.trim(); }),
    table(data.rows, [['Inicio', row => button(date(row.started_at), () => { sessionId = row.id; showContext(); navigate('Resumen'); }, 'link')],
      ['Sesión', row => element('div', '', row.name && element('div', '', row.name), code(row.id))], ['Orígenes', row => row.origins.join(', ')],
      ['Estado', row => tag(statusNames[row.status], row.status !== 'complete')], ['Evidencias', row => amount(row.evidence_count)],
      ['Acciones', row => element('div', 'row',
        disclosure('Nombre', sessionName(row.id, row.name)),
        row.status !== 'running' && button(scope.sessions.includes(row.id) ? 'Agregada' : 'Agregar a IA', () => addScope(row.id)),
        row.status === 'running' && button('Recuperar', () => run(async () => {
          await value(api.recover({ sessionId: row.id })); await refreshSessions(); render();
        }), 'warn'))]], 'Todavía no hay sesiones que coincidan.'),
    pager(data.next, true));
}

function sessionName(id: string, name: string) {
  const control = input('Nombre opcional', name);
  control.maxLength = 80;
  return element('div', 'row', label('Nombre de sesión', control), button('Guardar', () => run(async () => {
    await value(api.nameSession({ sessionId: id, name: control.value }));
    await refreshSessions();
    render();
  })));
}

let networkSort: NonNullable<Input<'network'>['sort']> = 'sequence';
async function network() {
  const data = await value(api.network({ sessionId, sort: networkSort, ...(cursor ? { after: Number(cursor) } : {}), ...(query ? { query } : {}),
    ...(urlPrefix ? { url: urlPrefix } : {}), ...(field ? { field } : {}),
    ...(statusCode ? { status: Number(statusCode) } : {}),
    ...(filter ? { type: filter as Input<'network'>['type'] } : {}), ...(state ? { state: state as Input<'network'>['state'] } : {}) }));
  const q = queryInput('Texto indexado');
  const prefix = input('https://…', urlPrefix);
  const path = input('$.config.enabled', field);
  const status = input('200', statusCode, 'number');
  const type = select([['', 'Todos'], ['http', 'HTTP'], ['ws', 'WebSocket'], ['ws_frame', 'Trama WS']], filter);
  const bodyState = select([['', 'Todos'], ...stateOptions.map(item => [item, item] as const)], state);
  const order = select([['sequence', 'Secuencia'], ['size', 'Bytes descendentes'], ['status', 'Código HTTP']], networkSort);
  const rows = data.rows;
  return element('div', '', toolbar([label('Texto', q, true), label('Prefijo URL', prefix, true), label('Ruta JSON', path),
    label('Tipo', type), label('Estado del cuerpo', bodyState), label('Código HTTP', status), label('Orden', order)], () => {
    query = q.value.trim(); urlPrefix = prefix.value.trim(); field = path.value.trim(); filter = type.value; state = bodyState.value; statusCode = status.value;
    networkSort = order.value as typeof networkSort;
  }), table(rows, [['Método', row => row.method ?? row.type], ['Estado', row => row.status ?? '—'],
    ['URL', row => button(row.url, () => showEvidence(row.session_id, row.id), 'link')],
    ['Cuerpo', row => tag(row.state, row.state !== 'captured')], ['Tipo MIME', row => row.mime ?? '—'],
    ['Bytes', row => amount(row.body_bytes)], ['ID', row => witness(row.id, row.session_id)]]), pager(data.nextCursor));
}

async function schema() {
  const data = await value(api.schema({ sessionId, offset, ...(query ? { query } : {}), ...(evidenceId ? { evidenceId } : {}) }));
  const q = queryInput('Config, flags, datos…');
  const id = input('UUID de evidencia', evidenceId);
  return element('div', '', toolbar([label('Buscar ruta', q, true), label('Evidencia', id, true)], () => { query = q.value.trim(); evidenceId = id.value.trim(); }),
    table(data.rows, [['Ruta', row => code(row.path)], ['Documentos', row => row.documents], ['Apariciones', row => row.occurrences],
      ['Tipos y testigos', row => element('div', 'links', ...row.types.map(type => element('span', '', type.type, witness(type.evidenceId))))],
      ['Cobertura', row => row.partial ? tag('Parcial', true) : 'Indexada'], ['Testigo', row => witness(row.evidenceId)]]), pager(data.next, true));
}

async function javascript() {
  const issues = state === 'issues';
  const data = await value(api.javascript({ sessionId, offset, issues, ...(query ? { query } : {}),
    ...(filter ? { kind: filter as Input<'javascript'>['kind'] } : {}), ...(evidenceId ? { evidenceId } : {}) }));
  const q = queryInput('Símbolo o etiqueta');
  const id = input('UUID de script', evidenceId);
  const kind = select([['', 'Todos'], ...kinds.map(item => [item, item] as const)], filter);
  const tab = select([['', 'Observaciones'], ['issues', 'Códigos de cobertura']], state);
  return element('div', '', toolbar([label('Vista', tab), label('Buscar', q, true), label('Tipo AST', kind), label('Evidencia', id, true)], () => {
    query = q.value.trim(); filter = kind.value; evidenceId = id.value.trim(); state = tab.value;
  }), muted(data.processed + ' de ' + data.total + ' evidencias procesadas · ' + data.pending + ' pendientes' +
    (data.correlationSampleLimited ? ' · Muestra de correlaciones limitada' : '')),
  issues ? table(data.issues, [['Evidencia', row => witness(row.evidenceId)], ['Códigos', row => row.codes.join(', ')],
    ['Observaciones omitidas', row => row.omittedObservations ?? 'Sin determinar']]) :
    table(data.observations, [['Tipo', row => row.kind], ['Etiqueta', row => code(row.label)],
      ['Ubicación', row => button(row.line + ':' + row.column + (row.sourceIndex === null ? '' : ' · fuente ' + row.sourceIndex),
        () => showEvidence(sessionId, row.evidenceId, row.line, row.sourceIndex ?? undefined), 'link')],
      ['Criterio', row => row.confidence === 'naming_heuristic' ? 'Heurística de nombre' : 'Observación AST'],
      ['Evidencia', row => witness(row.evidenceId)], ['Correlaciones', row => element('div', 'links', ...row.links.map(item =>
        element('div', '', item.kind + ' · ' + (item.confidence === 'heuristic' ? 'Heurística' : 'Directa'), witness(item.evidenceId))))]]),
  pager((issues ? data.moreIssues : data.more) ? offset + 25 : null, true));
}

async function security() {
  const data = await value(api.security({ sessionId, ...(cursor ? { after: String(cursor) } : {}),
    ...(filter ? { rule: filter as Input<'security'>['rule'] } : {}), ...(evidenceId ? { evidenceId } : {}) }));
  const available = new Set([...rules, ...data.findings.map(row => row.ruleId)]);
  const rule = select([['', 'Todas'], ...[...available].sort().map(item => [item, item] as const)], filter);
  const id = input('UUID de evidencia', evidenceId);
  return element('div', '', toolbar([label('Regla', rule, true), label('Evidencia', id, true)], () => { filter = rule.value; evidenceId = id.value.trim(); }),
    muted(data.processed + ' de ' + data.total + ' procesadas · ' + data.pending + ' pendientes · ' +
      (data.incomplete ? 'Cobertura parcial' : 'Sin brechas registradas') + ' · Indicadores pasivos'),
    table(data.findings, [['Hallazgo', row => element('div', '', row.title, element('div', '', code(row.ruleId)))],
      ['Severidad', row => tag(({ medium: 'Media', low: 'Baja', info: 'Informativa' })[row.severity], row.severity === 'medium')],
      ['Límite', row => row.limitations], ['Evidencias', row => element('div', '', links(row.evidenceIds),
        row.evidenceCount > row.evidenceIds.length && element('small', '', row.evidenceIds.length + ' de ' + row.evidenceCount),
        row.laboratoryEvidenceIds.length > 0 && tag('Detección verificada en laboratorio'))]]), pager(data.nextCursor));
}

async function comparison() {
  const q = queryInput('Ruta, endpoint o cambio');
  const id = input('UUID de la sesión anterior', baseline);
  const base = select([['', 'Sesiones recientes'], ...latest.filter(row => row.id !== sessionId)
    .map(row => [row.id, row.id.slice(0, 8) + ' · ' + date(row.started_at)] as const)], baseline);
  base.addEventListener('change', () => { id.value = base.value; });
  const search = toolbar([label('Sesión inicial', id, true), label('Elegir sesión inicial', base), label('Filtrar cambio', q, true)], () => {
    query = q.value.trim(); baseline = id.value.trim();
  });
  if (!baseline) return element('div', '', search, muted('Elige una sesión base para compararla con la sesión activa.'));
  try {
    const data = await value(api.comparison({ sessionId, baseline, offset, ...(query ? { query } : {}) }));
    return element('div', '', search, muted('Sesión modificada: ' + sessionId), data.omitted > 0 && muted(data.omitted + ' cambios quedaron fuera del límite de comparación.'),
      table(data.rows, [['Cambio', row => code(row.kind)], ['Contexto', row => [row.path, row.endpoint, row.detail].filter(Boolean).join(' · ')],
        ['Certeza', row => row.certainty === 'observed' ? 'Observado' : row.certainty === 'sample_only' ? 'Muestra' : 'Cobertura incierta'],
        ['Antes', row => links(row.before, baseline)], ['Después', row => links(row.after)]]), pager(data.next, true));
  } catch (error) { return element('div', '', search, element('p', 'error', error instanceof Error ? error.message : 'No se pudo comparar.')); }
}

function cancelAnalysis() {
  return button('Cancelar análisis', () => run(async () => { await value(api.cancelAnalysis({})); }));
}

function reports(id: string) {
  const output = element('div');
  const base = input('UUID opcional', baseline);
  const format = select([['executive', 'Ejecutivo'], ['technical', 'Técnico']], 'technical');
  return element('div', '', panel('Informe local en Markdown', label('Sesión base para comparar', base), label('Formato', format),
    muted('Incluye referencias de evidencia y brechas de cobertura. Revisa el contenido local antes de compartirlo.'),
    button('Generar informe', () => run(async () => {
      output.replaceChildren(muted('Generando informe…'), cancelAnalysis());
      try {
        const report = await value(api.report({ sessionId: id, format: format.value === 'executive' ? 'executive' : 'technical',
          ...(base.value.trim() ? { baseline: base.value.trim() } : {}) }));
        output.replaceChildren(panel('Vista del informe', button('Copiar Markdown', () => run(async () => {
          await value(api.copy({ source: 'report', token: report.token })); message('Informe copiado.');
        })), button('Guardar Markdown…', () => run(async () => {
          if (await value(api.saveReport({ token: report.token }))) message('Informe guardado.');
        })), element('pre', '', report.markdown)));
      } catch (error) { output.replaceChildren(); throw error; }
    }), 'primary')), output, externalReports(api, run));
}

async function settings() {
  const data = await value(api.settings({}));
  return element('div', '', panel('Datos locales', muted('Base WIE v4'), code(data.database),
    element('p', '', 'Node.js ' + data.node),
    button('Abrir otra base local WIE v4', () => run(async () => {
      const next = await value(api.database({}));
      if (next.database !== data.database) {
        sessionId = baseline = ''; resetFilters(); scope.sessions = []; scope.selections.clear(); scope.research = null;
        closeEvidence(); await refreshSessions(); render();
      }
    }))), panel('Presupuestos de captura predeterminados', json(data.capture)));
}

const actions = { run, job: updateJob, notify: message };
async function view() {
  if (current === 'Sesiones') return sessions();
  if (current === 'Captura') return captureControls(api, actions, scope);
  if (current === 'Búsqueda global') return globalSearch();
  if (current === 'Configuración') return settings();
  if (current === 'Investigación IA') {
    return researchControls(api, actions, scope, () => { showContext(); render(); }, showEvidence);
  }
  if (!sessionId) return panel('Selecciona una sesión', muted('Abre una sesión guardada o inicia una captura en Chromium.'),
    element('div', 'row', button('Ver sesiones', () => navigate('Sesiones')), button('Ir a captura', () => navigate('Captura'), 'primary')));
  if (current === 'Resumen') return overview();
  if (current === 'Descubrimientos') return discoveries();
  if (current === 'Red') return network();
  if (current === 'Estructura JSON') return schema();
  if (current === 'JavaScript') return javascript();
  if (current === 'Seguridad y privacidad') return security();
  if (current === 'Comparación') return comparison();
  return reports(sessionId);
}

function render() {
  const sequence = ++viewId;
  main.setAttribute('aria-busy', 'true');
  main.replaceChildren(muted('Cargando…'));
  if (current === 'Comparación' && baseline) main.append(cancelAnalysis());
  void view().then(content => {
    if (sequence === viewId) main.replaceChildren(content);
  }).catch(error => {
    if (sequence !== viewId) return;
    main.replaceChildren(panel('No se pudo abrir la vista', element('p', 'error', error instanceof Error ? error.message : 'Error local.'),
      button('Volver a consultar', () => { resetFilters(); render(); })));
  }).finally(() => { if (sequence === viewId) main.setAttribute('aria-busy', 'false'); });
}

async function refreshSessions() {
  latest = (await value(api.sessions({}))).rows;
  if (!sessionId) sessionId = latest[0]?.id ?? '';
  showContext();
}

function updateJob(next: Job | null) {
  const region = get('job');
  const previousJob = job;
  if (JSON.stringify(previousJob) === JSON.stringify(next)) return;
  job = next;
  region.hidden = !next;
  if (next) region.replaceChildren(jobContents(api, next, actions));
  if (next && activeJob(next)) scope.research = null;
  if (next && !activeJob(next) && (!previousJob || activeJob(previousJob) || previousJob.id !== next.id)) {
    run(async () => {
      if (next.capture) sessionId = next.capture.id;
      await refreshSessions();
      if (!['Captura', 'Investigación IA'].includes(current)) render();
    });
  }
}

navigate('Resumen');
run(async () => {
  const data = await value(api.settings({}));
  ({ states: stateOptions, observationKinds: kinds, ruleIds: rules } = data.filters);
  get('runtime').textContent = 'Node.js ' + data.node;
  await refreshSessions();
  render();
});
setInterval(() => {
  if (isPolling) return;
  isPolling = true;
  void value(api.job({})).then(updateJob).catch(() => {}).finally(() => { isPolling = false; });
}, 850);
