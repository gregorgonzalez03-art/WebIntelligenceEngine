import type { DesktopAPI } from '../client.js';
import type { Input } from '../contracts.js';
import type { Job } from '../jobs.js';
import type { Disclosure, ReviewSelection } from '../../mcp/review.js';
import { button, code, disclosure, element, formatted, input, json, label, muted, panel, select, tag } from './elements.js';
import { objectiveLength, objectiveLimit } from './objective.js';

const presets = {
  rápida: ['5', '2500', '32', '24576'],
  equilibrada: ['12', '3100', '64', '49152'],
  profunda: ['24', '3300', '128', '98304'],
} as const;

export type Research = Extract<Awaited<ReturnType<DesktopAPI['research']>>, { ok: true }>['value'];
export interface WorkflowState {
  sessions: string[];
  selections: Map<string, Disclosure>;
  research: Research | null;
  objective: string;
  maxItems: string;
  maxBytes: string;
  units: string;
  bytes: string;
  batches: string;
}

export interface WorkflowActions {
  run: (action: () => Promise<void>) => void;
  job: (job: Job | null) => void;
  notify: (message: string) => void;
}

export function captureControls(api: DesktopAPI, actions: WorkflowActions, state: WorkflowState) {
  const url = input('https://…');
  url.id = 'capture-url';
  const origins = element('textarea');
  origins.id = 'capture-origins';
  origins.placeholder = 'https://…';
  const duration = input('Sin límite', '', 'number');
  const body = input('65.536 por defecto', '', 'number');
  const storage = input('128 por defecto', '', 'number');
  const records = input('10.000 por defecto', '', 'number');
  const batches = input('128', state.batches, 'number');
  batches.addEventListener('input', () => { state.batches = batches.value; });
  const authorized = element('input');
  authorized.type = 'checkbox';
  authorized.id = 'capture-authorized';
  const start = button('Iniciar captura', () => actions.run(async () => {
    const result = await value(api.capture({
      url: url.value, origins: origins.value.split(/\r?\n/).map(item => item.trim()).filter(Boolean),
      ...(duration.value ? { durationMs: Number(duration.value) * 1000 } : {}),
      budgets: { ...(body.value ? { defaultBodyBytes: Number(body.value) } : {}), ...(records.value ? { records: Number(records.value) } : {}),
        ...(storage.value ? { storageBytes: Number(storage.value) * 1024 ** 2 } : {}) },
      ...(batches.value ? { batches: Number(batches.value) } : {}),
    }));
    actions.job(result);
  }), 'primary');
  start.disabled = true;
  authorized.addEventListener('change', () => { start.disabled = !authorized.checked; });
  return panel('Navegación manual', muted('Chromium abre un perfil aislado. Indica los orígenes que autorizas para la observación pasiva.'),
    element('div', 'form-row', label('URL inicial', url, true),
      button('Usar origen de la URL', () => actions.run(async () => {
        const parsed = URL.parse(url.value);
        if (!parsed || !['http:', 'https:'].includes(parsed.protocol)) throw new Error('Introduce una URL HTTP o HTTPS.');
        origins.value = [...new Set([...origins.value.split(/\r?\n/).filter(Boolean), parsed.origin])].join('\n');
      }))),
    label('Orígenes autorizados · uno por línea', origins),
    element('div', 'form-row', label('Duración máxima (s)', duration), label('Cuerpo base (bytes)', body),
      label('Almacenamiento (MiB)', storage), label('Registros máximos', records), label('Lotes de preparación', batches)),
    muted('Los límites específicos del motor para scripts y JSON siguen vigentes. Finalizar analiza la sesión. Cancelar conserva la evidencia ya registrada y marca la sesión como interrumpida.'),
    element('div', 'checks', element('label', '', authorized, 'Autorizo la observación de estos orígenes.')),
    start);
}

export const activeJob = (job: Job) => ['opening', 'recording', 'stopping', 'preparing'].includes(job.phase);
const phases: Record<Job['phase'], string> = {
  opening: 'Abriendo Chromium', recording: 'Captura en curso', stopping: 'Cerrando trabajo', preparing: 'Preparando análisis locales',
  complete: 'Procesamiento finalizado', limited: 'Trabajo con límites', cancelled: 'Trabajo cancelado', failed: 'Trabajo fallido',
};

export function jobContents(api: DesktopAPI, job: Job, actions: WorkflowActions) {
  const captureMs = job.capture?.ended_at ? Date.parse(job.capture.ended_at) - Date.parse(job.capture.started_at) : undefined;
  const details = [job.capture ? formatted.format(job.capture.evidence_count) + ' registros' : '',
    job.batches ? job.batches + ' lotes' : '',
    captureMs !== undefined ? 'Captura ' + formatted.format(captureMs) + ' ms' : '',
    job.analysisMs !== undefined ? 'Análisis ' + formatted.format(job.analysisMs) + ' ms' : '',
    job.reason ?? ''].filter(Boolean);
  const bar = element('div', 'row', tag(phases[job.phase], ['limited', 'cancelled', 'failed'].includes(job.phase)), details.join(' · '));
  if (job.phase === 'opening' || job.phase === 'recording') {
    bar.append(button('Finalizar captura', () => actions.run(async () => actions.job(await value(api.stop({ jobId: job.id, cancel: false }))))));
  }
  if (activeJob(job) && job.phase !== 'stopping') {
    bar.append(button('Cancelar trabajo', () => actions.run(async () => actions.job(await value(api.stop({ jobId: job.id, cancel: true })))), 'warn'));
  }
  for (const item of job.preparation) {
    bar.append(element('small', '', item.sessionId.slice(0, 8) + ' · JS pendientes ' + item.javascriptPending +
      ' · Seguridad pendientes ' + item.securityPending + (item.securityIncomplete ? ' · Cobertura parcial' : '')));
  }
  return bar;
}

export function selectionKey(item: ReviewSelection) { return [item.sessionId, item.evidenceId, item.path, item.kind].join('/'); }
export function selectionLabel(item: Disclosure) {
  return item.kind === 'scalar' ? item.path + ' = ' + String(item.value) : item.path;
}

export const selectionKind: Record<Disclosure['kind'], string> = {
  name: 'Ruta JSON', scalar: 'Valor escalar', route: 'Ruta API', javascript: 'Referencia JavaScript',
};

export function researchControls(api: DesktopAPI, actions: WorkflowActions, state: WorkflowState,
    rerender: () => void, openReference: (sessionId: string, evidenceId: string) => void) {
  const objective = element('textarea');
  objective.placeholder = 'Describe la pregunta que quieres investigar';
  objective.value = state.objective;
  objective.id = 'research-objective';
  const counter = element('small');
  counter.id = 'research-objective-count';
  counter.setAttribute('aria-live', 'polite');
  objective.setAttribute('aria-describedby', counter.id);
  function countObjective() {
    const count = objectiveLength(state.objective);
    counter.textContent = count + ' / ' + objectiveLimit + ' caracteres Unicode' +
      (count > objectiveLimit ? ' · Reduce el objetivo antes de continuar.' : '');
    objective.setAttribute('aria-invalid', String(count > objectiveLimit));
  }
  countObjective();
  objective.addEventListener('input', () => { state.objective = objective.value; countObjective(); invalidate(); });
  function budget(key: 'maxItems' | 'maxBytes' | 'units' | 'bytes') {
    const control = input('', state[key], 'number');
    control.addEventListener('input', () => { state[key] = control.value; invalidate(); });
    return control;
  }
  const output = element('div');
  let revision = 0;
  function invalidate() {
    revision++;
    state.research = null;
    output.replaceChildren();
  }
  const scoped = state.sessions.map((id, index) => element('div', 'row',
    tag(index === 0 ? 'Base' : String(index + 1)), code(id),
    index > 0 && button('Usar como base', () => { state.sessions = [id, ...state.sessions.filter(item => item !== id)]; state.research = null; rerender(); }),
    button('Quitar', () => {
      state.sessions = state.sessions.filter(item => item !== id);
      for (const [key, item] of state.selections) if (item.sessionId === id) state.selections.delete(key);
      state.research = null;
      rerender();
    })));
  const transfer = [...state.selections.values()].map(item => element('div', 'row',
    tag(selectionKind[item.kind]), code(selectionLabel(item)), button(item.evidenceId.slice(0, 8), () => openReference(item.sessionId, item.evidenceId), 'link'),
    button('Quitar', () => { state.selections.delete(selectionKey(item)); state.research = null; rerender(); })));
  const prepare = button('Preparar análisis de las sesiones', () => actions.run(async () => {
    invalidate();
    actions.job(await value(api.prepare({ sessionIds: state.sessions, skipIncomplete: true, ...(state.batches ? { batches: Number(state.batches) } : {}) })));
  }));
  const view = button('Generar brief local', () => actions.run(async () => {
    invalidate();
    if (objectiveLength(state.objective) > objectiveLimit) throw new Error('El objetivo admite hasta ' + objectiveLimit + ' caracteres Unicode.');
    const requestRevision = revision;
    const request: Input<'research'> = {
      sessionIds: state.sessions, objective: state.objective, maxItems: Number(state.maxItems), maxBytes: Number(state.maxBytes),
      queryUnits: Number(state.units), resultBytes: Number(state.bytes),
      preset: ({ rápida: 'quick', equilibrada: 'balanced', profunda: 'deep' } as const)[presetName() as keyof typeof presets] ?? 'custom',
      selections: [...state.selections.values()].map(({ sessionId, evidenceId, kind, path }) => ({ sessionId, evidenceId, kind, path })),
    };
    view.disabled = prepare.disabled = true;
    output.append(muted('Preparando las sesiones finalizadas y el brief local…'));
    try {
      const job = await value(api.prepare({ sessionIds: request.sessionIds, skipIncomplete: true,
        ...(state.batches ? { batches: Number(state.batches) } : {}) }));
      actions.job(job);
      let next: Job | null = job;
      while (next?.id === job.id && activeJob(next)) {
        await new Promise<void>(resolve => setTimeout(resolve, 180));
        next = await value(api.job({}));
      }
      if (next?.id !== job.id || next.phase === 'cancelled') return;
      actions.job(next);
      if (requestRevision !== revision || !output.isConnected) return;
      const result = await value(api.research(request));
      if (requestRevision === revision && output.isConnected) state.research = result;
    } finally {
      view.disabled = prepare.disabled = false;
      show();
    }
  }), 'primary');
  prepare.disabled = view.disabled = state.sessions.length === 0;
  function show() {
    output.replaceChildren();
    const result = state.research;
    if (!result) return;
    const check = element('input');
    check.type = 'checkbox';
    check.id = 'handoff-approved';
    const controls = element('div', 'row');
    const authorize = button('Autorizar y habilitar copia', () => actions.run(async () => {
      const handoff = await value(api.handoff({ reviewId: result.reviewId, approved: true }));
      controls.replaceChildren(button('Copiar invocación de Codex', () => actions.run(async () => {
        await value(api.copy({ source: 'handoff', token: handoff.token }));
        actions.notify('Invocación copiada. Pégala en PowerShell para iniciar la investigación externa.');
      }), 'primary'), disclosure('Importar informe de Codex', importControls(handoff.token)));
    }));
    authorize.disabled = true;
    check.addEventListener('change', () => { authorize.disabled = !check.checked; });
    controls.append(authorize);
    output.append(panel('Revisión del envío', muted(result.briefBytes + ' bytes · ' + result.elapsedMs + ' ms de preparación local'),
      element('h3', '', 'Objetivo completo'), element('pre', '', result.objective),
      muted('En el brief, esquema muestra completos y parciales. JS muestra total, pendientes e incompletos. Seguridad muestra total, pendientes y cobertura incompleta. Los grupos usan posiciones de sesión desde 1.'),
      ...result.brief.groups.map(group => disclosure(group.section, json(group.data))),
      muted('Brechas: ' + (result.brief.missing.join(', ') || 'ninguna registrada') +
        ' · Secciones limitadas: ' + (result.brief.budget.limitedSections.join(', ') || 'ninguna')),
      disclosure('Brief completo (JSON)', json(result.brief)),
      disclosure('Alcance exacto de la divulgación adicional por MCP', result.disclosures.length ? json(result.disclosures) : muted('Sin divulgaciones adicionales.')),
      disclosure('Texto enviado a Codex', element('pre', '', result.prompt)),
      element('div', 'checks', element('label', '', check, 'Revisé el alcance, el objetivo y la divulgación de esta investigación.')),
      controls));
  }
  function importControls(token: string) {
    const approval = element('input');
    approval.type = 'checkbox';
    const status = select([['completed', 'Completada'], ['cancelled', 'Cancelada']], 'completed');
    const model = input('Modelo informado');
    model.maxLength = 80;
    const duration = input('Segundos, si se conocen', '', 'number');
    duration.min = '0';
    const submit = button('Elegir archivo Markdown', () => actions.run(async () => {
      const result = await value(api.importReport({ token, approved: true,
        status: status.value === 'cancelled' ? 'cancelled' : 'completed',
        ...(model.value.trim() ? { model: model.value.trim() } : {}),
        ...(duration.value ? { durationSeconds: Number(duration.value) } : {}) }));
      if (result) actions.notify('Informe externo guardado en Informes.');
    }));
    submit.disabled = true;
    approval.addEventListener('change', () => { submit.disabled = !approval.checked; });
    return element('div', '', element('div', 'form-row', label('Estado informado', status),
      label('Modelo', model), label('Duración', duration)),
      element('div', 'checks', element('label', '', approval, 'Revisé el informe externo y retiré las credenciales y datos privados.')), submit);
  }

  show();
  return element('div', 'stack', panel('Alcance de la investigación', muted('Agrega sesiones desde Sesiones o desde el selector superior. La primera sirve de base para las comparaciones. Se preparan las sesiones finalizadas.'),
    ...(scoped.length ? scoped : [muted('No hay sesiones autorizadas.')]), prepare),
  panel('Objetivo y presupuesto', muted('Los presupuestos internos limitan los datos y consultas de WIE. El consumo de tokens de OpenAI depende de la ejecución en Codex.'),
    element('div', 'form-row', label('Objetivo', objective, true)), counter,
    label('Preajuste', presetControl()),
    disclosure('Presupuestos avanzados', element('div', 'form-row', label('Grupos (1–24)', budget('maxItems')), label('Brief (2304–3300 bytes)', budget('maxBytes')),
      label('Unidades MCP (16–192)', budget('units')), label('Salida MCP (8192–262144 bytes)', budget('bytes')))), view),
  panel('Divulgaciones seleccionadas', ...(transfer.length ? transfer : [muted('Selecciona nombres o escalares elegibles en el detalle de una evidencia autorizada.')])),
  output);

  function presetName() {
    return Object.entries(presets).find(([, values]) =>
      values.join('/') === [state.maxItems, state.maxBytes, state.units, state.bytes].join('/'))?.[0] ?? '';
  }
  function presetControl() {
    const current = presetName();
    const control = select([['', 'Personalizado'], ['rápida', 'Rápida'], ['equilibrada', 'Equilibrada'], ['profunda', 'Profunda']], current);
    control.addEventListener('change', () => {
      const preset = presets[control.value as keyof typeof presets];
      if (!preset) return;
      [state.maxItems, state.maxBytes, state.units, state.bytes] = preset;
      invalidate();
      rerender();
    });
    return control;
  }
}

export async function value<T>(result: Promise<{ ok: true; value: T } | { ok: false; error: { code: string; message: string } }>) {
  const response = await result;
  if (!response.ok) throw new Error(response.error.message + ' · ' + response.error.code);
  return response.value;
}
