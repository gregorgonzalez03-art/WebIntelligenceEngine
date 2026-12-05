import { EvidenceStore } from '../src/storage/evidence-store.js';
import { captureStats, evidenceId } from '../src/model.js';

export const origin = 'https://synthetic.invalid';

export function largeFixture(database: string, records: number) {
  const store = new EvidenceStore(database);
  const before = store.startSession([origin], 512 * 1024);
  const after = store.startSession([origin], 512 * 1024);
  const half = records / 2;
  const positions = new Map([[1, 'early'], [Math.floor(half / 2), 'middle'], [half - 2, 'tail']]);
  const expected = new Map<string, { before: string; after: string; endpoint: string }>();
  try {
    for (const [side, session] of [before, after].entries()) {
      for (let row = 0; row < half; row++) {
        const point = positions.get(row);
        const id = evidenceId();
        const script = !point && row % 25 === 0;
        const endpoint = script ? '/app.js' : point ? '/api/config/zz-' + point :
          row === half - 1 ? '/api/config/' + (side ? 'new-sample' : 'old-sample') : '/api/config/' + row % 32;
        if (point) {
          if (side) expected.get(point)!.after = id;
          else expected.set(point, { before: id, after: '', endpoint });
        }
        store.record(session, { id, type: 'http', method: 'GET', status: row % 5 === 0 ? 201 : 200,
          url: origin + endpoint, time: new Date().toISOString(),
          mime: script ? 'application/javascript' : 'application/json', resource: script ? 'Script' : 'Fetch',
          state: 'captured', body: script ? 'const config = { enabled: true }; fetch("/api/config/zz-tail");' + (row === 0 ? 'const benchScopeMarker = 1;' : '') :
            JSON.stringify({ config: { tier: side ? 'standard' : 1, enabled: side === 1,
              ...(point ? side ? { added: true } : { removed: true } : {}) }, group: row % 2, ...(point === 'tail' ? { benchScopeMarker: true } : {}) }) });
      }
      store.finishSession(session, 'complete', captureStats());
    }
    return { before, after, expected };
  } finally { store.close(); }
}
