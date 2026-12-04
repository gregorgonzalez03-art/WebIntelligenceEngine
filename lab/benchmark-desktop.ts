import { mkdtemp, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as wait } from 'node:timers/promises';
import { DesktopService } from '../src/desktop/service.js';
import { captureStats, evidenceId } from '../src/model.js';
import { EvidenceStore } from '../src/storage/evidence-store.js';

const origin = 'https://synthetic.invalid';
for (const records of [1000, 5000, 10000]) {
  const root = await mkdtemp(join(tmpdir(), 'wie-desktop-benchmark-'));
  const database = join(root, 'evidence.sqlite');
  try {
    const store = new EvidenceStore(database);
    const ids = [store.startSession([origin], 100 * 1024 ** 2), store.startSession([origin], 100 * 1024 ** 2)];
    try {
      for (const [index, id] of ids.entries()) {
        for (let row = 0; row < records / 2; row++) {
          const script = row % 25 === 0;
          store.record(id, { id: evidenceId(), type: 'http', method: 'GET', status: 200,
            url: origin + (script ? '/app.js' : '/api/config/' + row % 20), time: new Date().toISOString(),
            mime: script ? 'application/javascript' : 'application/json', resource: script ? 'Script' : 'Fetch',
            state: 'captured', body: script ? 'const config = { enabled: true };' :
              JSON.stringify({ config: { tier: index ? 'standard' : 1, enabled: row % 2 === 0 } }) });
        }
        store.finishSession(id, 'complete', captureStats());
      }
    } finally { store.close(); }
    const service = new DesktopService(root, resolve('.'));
    const [before, after] = ids as [string, string];
    const timed = <T>(work: () => T) => {
      const start = performance.now();
      const result = work();
      return { ms: +(performance.now() - start).toFixed(2), result };
    };
    const searches = Array.from({ length: 21 }, () => timed(() => service.dispatch('globalSearch',
      { sessionIds: ids, category: 'network', query: 'config' })));
    if (searches.some(({ result }) => !result.ok || !result.value.rows.length)) throw new Error('Search benchmark produced no matches.');
    const schema = timed(() => service.dispatch('globalSearch', { sessionIds: ids, category: 'schema', query: 'tier' }));
    const preparation = service.dispatch('prepare', { sessionIds: ids, batches: 256 });
    if (!preparation.ok) throw new Error(preparation.error.code);
    const deadline = performance.now() + 60_000;
    let analyze;
    while (performance.now() < deadline) {
      const result = service.handlers.job({});
      if (result && ['complete', 'limited', 'failed', 'cancelled'].includes(result.phase)) { analyze = result; break; }
      await wait(25);
    }
    await service.shutdown();
    if (!analyze || analyze.phase === 'failed') throw new Error('Analysis benchmark failed.');
    const compare = timed(() => service.dispatch('comparison', { baseline: before, sessionId: after }));
    const brief = timed(() => service.dispatch('research', { sessionIds: ids, objective: 'Comparar estructura observada.' }));
    console.log(JSON.stringify({
      records, searchMedianMs: searches.map(item => item.ms).sort((a, b) => a - b)[10],
      schemaMs: schema.ms, schemaMatches: schema.result.ok ? schema.result.value.rows.length : null,
      schemaLimitedSessions: schema.result.ok ? schema.result.value.limited.length : null,
      analysisMs: analyze.analysisMs, analysisPhase: analyze.phase, batches: analyze.batches,
      comparisonMs: compare.ms, comparison: compare.result.ok ? compare.result.value.rows.length : compare.result.error.code,
      briefMs: brief.ms, briefBytes: brief.result.ok ? brief.result.value.briefBytes : null,
      briefCoverage: brief.result.ok ? brief.result.value.brief.missing : [brief.result.error.code],
      sqliteBytes: (await stat(database)).size, processRssMiB: Math.round(process.memoryUsage.rss() / 1024 ** 2),
    }));
  } finally { await rm(root, { recursive: true, force: true, maxRetries: 3 }); }
}
