type Child = Node | string | number | null | undefined | false;
export function element<K extends keyof HTMLElementTagNameMap>(tag: K, className = '', ...children: Child[]): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  for (const child of children) if (child !== null && child !== undefined && child !== false) node.append(StringOrNode(child));
  return node;
}

function StringOrNode(child: Node | string | number) { return child instanceof Node ? child : String(child); }

export function button(label: string, action: () => void, className = '') {
  const control = element('button', className, label);
  control.type = 'button';
  control.addEventListener('click', action);
  return control;
}

export function input(placeholder: string, value = '', type = 'text') {
  const control = element('input');
  control.type = type;
  control.placeholder = placeholder;
  control.value = value;
  return control;
}

export function label(name: string, control: HTMLElement, grow = false) {
  return element('label', grow ? 'grow' : '', element('span', '', name), control);
}

export function select(values: readonly (readonly [string, string])[], current = '') {
  const control = element('select');
  for (const [value, name] of values) {
    const option = element('option', '', name);
    option.value = value;
    control.append(option);
  }
  control.value = current;
  return control;
}

export function table<T>(rows: readonly T[], columns: [string, (row: T) => Child][], empty = 'No hay resultados para esta selección.') {
  if (!rows.length) return element('p', 'empty', empty);
  const head = element('tr', '', ...columns.map(([title]) => {
    const th = element('th', '', title);
    th.scope = 'col';
    return th;
  }));
  const body = rows.map(row => element('tr', '', ...columns.map(([, cell]) => element('td', '', cell(row)))));
  return element('div', 'table-wrap', element('table', '', element('thead', '', head), element('tbody', '', ...body)));
}

export const json = (value: unknown) => element('pre', '', JSON.stringify(value, null, 2));
export const code = (value: string) => element('code', '', value);
export const muted = (value: string) => element('p', 'muted', value);
export const tag = (value: string, warning = false) => element('span', warning ? 'tag warning' : 'tag', value);
export const panel = (title: string, ...content: Child[]) => element('section', 'panel', element('h2', '', title), ...content);
export const formatted = new Intl.NumberFormat('es-CL');
export const date = (value: string) => new Date(value).toLocaleString('es-CL');

export function disclosure(title: string, content: Node) {
  return element('details', '', element('summary', '', title), content);
}
