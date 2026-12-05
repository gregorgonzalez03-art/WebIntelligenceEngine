import type { DesktopAPI } from '../client.js';
import { button, element, input, label, muted } from './elements.js';
import { value } from './workflows.js';

export function jsonViewer(load: (input: Pick<Parameters<DesktopAPI['jsonBranch']>[0], 'branch' | 'offset' | 'query'>) =>
    ReturnType<DesktopAPI['jsonBranch']>): HTMLElement {
  const search = input('Ruta o nombre');
  const rows = element('div');
  let branch: number[] = [];
  let offset = 0;
  let version = 0;
  async function render() {
    const requested = ++version;
    const query = search.value.trim().slice(0, 512);
    rows.replaceChildren(muted('Cargando rama…'));
    try {
      const data = await value(load({ branch, offset, ...(query ? { query } : {}) }));
      if (requested !== version) return;
      const controls = element('div', 'row');
      if (branch.length) controls.append(button('Rama superior', () => { branch = branch.slice(0, -1); offset = 0; void render(); }));
      if (offset) controls.append(button('Anterior', () => { offset = Math.max(0, offset - 40); void render(); }));
      if (data.next !== null) controls.append(button('Siguiente', () => { offset = data.next ?? 0; void render(); }));
      rows.replaceChildren(controls, element('div', 'json-node', data.path + ' · ' + data.type,
        data.preview === null ? '' : ' · ' + data.preview + (data.clipped ? '…' : '')));
      if (data.truncated || data.searchLimited) rows.append(muted('Captura, índice o resultados de búsqueda parciales.'));
      for (const row of data.rows) {
        const name = row.expandable ? button(row.key, () => {
          branch = row.branch; offset = 0; search.value = ''; void render();
        }, 'link') : row.key;
        rows.append(element('div', 'json-node', name, ' · ' + row.type,
          row.preview === null ? '' : ' · ' + row.preview + (row.clipped ? '…' : ''),
          query ? muted(row.path) : ''));
      }
      if (query && !data.rows.length) rows.append(muted('Sin coincidencias en la rama.'));
    } catch (error) {
      if (requested === version) rows.replaceChildren(element('p', 'error', (error as Error).message));
    }
  }
  const apply = () => { offset = 0; void render(); };
  search.addEventListener('keydown', event => { if (event.key === 'Enter') apply(); });
  void render();
  return element('div', '', element('div', 'row', label('Campo o ruta JSON', search), button('Buscar', apply)), rows);
}

type Segment = Pick<Parameters<DesktopAPI['sourceSegment']>[0], 'position' | 'query' | 'line'>;

export function sourceViewer(load: (segment: Segment) => ReturnType<DesktopAPI['sourceSegment']>, selectedLine?: number): HTMLElement {
  const search = input('Texto exacto en el código');
  const number = input('Línea', String(selectedLine ?? 1), 'number');
  number.min = '1';
  const wrap = element('input');
  wrap.type = 'checkbox';
  const screen = element('pre', 'source-lines');
  const info = muted('');
  const controls = element('div', 'row');
  let active: Segment = { line: selectedLine ?? 1 };
  const history: Segment[] = [];
  let version = 0;
  function reset(request: Segment) { history.length = 0; active = request; void render(); }
  function advance(request: Segment) { history.push(active); active = request; void render(); }
  async function render() {
    const requested = ++version;
    info.textContent = 'Cargando código…';
    try {
      const data = await value(load(active));
      if (requested !== version) return;
      info.textContent = (data.truncated ? 'Captura truncada. ' : '') +
        (!data.rows.length ? 'Sin coincidencias o fin del código.' : data.rows.some(row => row.continued) ? 'Incluye fragmentos de línea.' : '');
      screen.replaceChildren(...data.rows.map(row => element('div', row.line === selectedLine ? 'selected-source-line' : '',
        element('span', 'muted', String(row.line).padStart(5) + '  '), row.text)));
      controls.replaceChildren();
      if (history.length) controls.append(button('Anterior', () => { active = history.pop()!; void render(); }));
      if (active.query && data.nextMatch !== null) {
        const query = active.query;
        controls.append(button('Siguiente coincidencia', () => advance({ query, position: data.nextMatch ?? 0 })));
      }
      if (data.next !== null) controls.append(button('Siguiente segmento', () => advance({ position: data.next ?? 0 })));
    } catch (error) {
      if (requested === version) { info.textContent = (error as Error).message; screen.replaceChildren(); }
    }
  }
  wrap.addEventListener('change', () => screen.classList.toggle('wrap-lines', wrap.checked));
  const searchSource = () => {
    const query = search.value.trim().slice(0, 512);
    if (query) reset({ query }); else reset({ line: 1 });
  };
  search.addEventListener('keydown', event => { if (event.key === 'Enter') searchSource(); });
  const goto = () => reset({ line: Math.max(1, Math.trunc(Number(number.value)) || 1) });
  number.addEventListener('change', goto);
  void render();
  return element('div', '', element('div', 'form-row', label('Buscar texto', search), button('Buscar', searchSource),
    label('Desde línea', number), label('Ajustar líneas', wrap)), info, controls, screen);
}
