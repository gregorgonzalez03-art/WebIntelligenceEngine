import type { DesktopAPI } from '../client.js';
import { button, code, date, element, muted, panel } from './elements.js';
import { value } from './workflows.js';

export function inertMarkdown(text: string) {
  const rows = text.split(/\r?\n/);
  const view = element('div', 'stack');
  let fence: string | undefined;
  let pending: string[] = [];
  function flush() {
    if (pending.length) view.append(element('pre', '', pending.join('\n')));
    pending = [];
  }
  for (const line of rows.slice(0, 1000)) {
    const marker = /^\s*(\x60{3,}|~{3,})/.exec(line)?.[1];
    if (marker && (!fence || marker[0] === fence[0] && marker.length >= fence.length)) {
      flush(); fence = fence ? undefined : marker;
    } else if (fence) pending.push(line);
    else {
      const match = /^(#{1,6})\s+(.+)$/.exec(line);
      if (match?.[2]) view.append(element(match[1]!.length < 3 ? 'h3' : 'h4', '', match[2]));
      else if (line) view.append(element('p', '', line.replace(/^[-*]\s+/, '• ')));
    }
  }
  flush();
  if (rows.length > 1000) view.append(muted('Vista limitada a 1.000 líneas. La exportación conserva el informe completo.'));
  return view;
}

export function externalReports(api: DesktopAPI, run: (work: () => Promise<void>) => void) {
  const list = element('div');
  const preview = element('div');
  let offset = 0;
  async function load() {
    const data = await value(api.aiReports({ offset }));
    list.replaceChildren(...data.rows.map(row => element('div', 'row', button(row.objective, () => run(async () => {
      const report = await value(api.aiReport({ id: row.id }));
      preview.replaceChildren(panel('Informe externo · revisión independiente pendiente',
        element('p', '', report.objective), muted(date(report.importedAt) + ' · ' +
          (report.status === 'completed' ? 'Completada' : 'Cancelada') + ' · ' + report.preset),
        muted('Modelo ' + (report.model ?? 'sin datos') + ' · duración ' +
          (report.durationSeconds === null ? 'sin datos' : report.durationSeconds + ' s') + ' · uso sin telemetría'),
        element('div', 'links', ...report.sessionIds.map(code)),
        muted('Cobertura y límites ' + [...report.coverage.missing, ...report.coverage.limitedSections].join(', ')),
        button('Guardar Markdown', () => run(async () => { await value(api.saveReport({ token: report.token })); })),
        inertMarkdown(report.markdown)));
    }), 'link'), muted(date(row.importedAt)))));
    if (!data.rows.length) list.append(muted('Importa un informe revisado desde Investigación IA.'));
    if (offset) list.append(button('Anterior', () => { offset = Math.max(0, offset - 25); run(load); }));
    if (data.next !== null) list.append(button('Siguiente', () => { offset = data.next ?? 0; run(load); }));
  }
  return panel('Informes externos guardados', button('Cargar historial', () => run(load)), list, preview);
}
