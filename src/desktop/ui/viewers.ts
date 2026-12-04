import { button, element, input, label, muted } from './elements.js';

export function jsonViewer(text: string): HTMLElement {
  let root: unknown;
  try { root = JSON.parse(text); }
  catch { return element('pre', '', text); }
  const entries: { path: string; key: string; value: unknown; parent: number; depth: number }[] = [];
  let limited = false;
  function index(key: string, value: unknown, parent: number, depth: number, path: string) {
    if (entries.length >= 600 || depth > 16) { limited = true; return; }
    const id = entries.push({ key, value, parent, depth, path }) - 1;
    if (value !== null && typeof value === 'object') {
      for (const [name, child] of Object.entries(value)) {
        if (entries.length >= 600) { limited = true; break; }
        index(name, child, id, depth + 1, path + '.' + name);
      }
    }
  }
  index('$', root, -1, 0, '$');
  const search = input('Ruta o nombre');
  const rows = element('div');
  const expanded = new Set([0]);
  function render() {
    const term = search.value.trim().toLowerCase();
    const included = new Set<number>();
    if (term) entries.forEach((entry, id) => {
      if (!entry.path.toLowerCase().includes(term)) return;
      for (let ancestor = id; ancestor >= 0; ancestor = entries[ancestor]!.parent) included.add(ancestor);
    });
    const visible = new Set<number>();
    const nodes: Node[] = [];
    entries.forEach(({ key, value, parent, depth }, id) => {
      if (term ? !included.has(id) : parent >= 0 && (!visible.has(parent) || !expanded.has(parent))) return;
      visible.add(id);
      const type = Array.isArray(value) ? 'array' : value === null ? 'null' : typeof value;
      const container = type === 'array' || type === 'object';
      const name = container && !term ? button(key, () => {
        if (expanded.has(id)) expanded.delete(id); else expanded.add(id);
        render();
      }, 'link') : element('span', '', key);
      if (name instanceof HTMLButtonElement) name.setAttribute('aria-expanded', String(expanded.has(id)));
      nodes.push(element('div', 'json-node', '  '.repeat(depth), name,
        element('span', 'muted', ' · ' + type), container ? '' : ' · ' + JSON.stringify(value)));
    });
    rows.replaceChildren(...nodes);
    if (!nodes.length) rows.append(muted('Sin coincidencias en la vista local.'));
  }
  search.addEventListener('input', render);
  render();
  return element('div', '', label('Buscar campo JSON', search), limited && muted('Árbol limitado a 600 nodos y 16 niveles.'), rows);
}

export function sourceViewer(text: string, start?: number): HTMLElement {
  const lines = text.split(/\r?\n/);
  const search = input('Texto en el código');
  const number = input('Línea', String(start ?? 1), 'number');
  number.min = '1';
  const rows = element('pre', 'source-lines');
  const notice = muted('');
  const token = /("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b(?:const|let|var|function|return|if|else|await|async|new|class|import|export|null|true|false)\b|\b\d+(?:\.\d+)?\b)/g;
  function render() {
    const term = search.value.toLowerCase();
    const from = Math.min(lines.length, Math.max(1, Math.trunc(Number(number.value)) || 1));
    const found: { line: string; index: number }[] = [];
    for (let index = term ? 0 : from - 1; index < lines.length && found.length < 161; index++) {
      const line = lines[index]!;
      if (!term || line.toLowerCase().includes(term)) found.push({ line, index });
    }
    rows.replaceChildren(...found.slice(0, 160).map(({ line, index }) => {
      const fragments = line.split(token).map((part, i) => i % 2 ? element('span', 'syntax', part) : part);
      return element('div', '', element('span', 'muted', String(index + 1).padStart(5) + '  '), ...fragments);
    }));
    notice.textContent = (start && start > lines.length ? 'La ubicación AST queda fuera de la vista previa. ' : '') +
      (found.length ? 'Vista de hasta 160 líneas por consulta.' : 'Sin coincidencias en la vista local.');
  }
  search.addEventListener('input', render);
  number.addEventListener('change', () => { search.value = ''; render(); });
  render();
  return element('div', '', element('div', 'form-row', label('Buscar texto', search), label('Desde línea', number)), notice, rows);
}
