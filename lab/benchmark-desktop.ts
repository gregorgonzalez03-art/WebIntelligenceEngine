import assert from 'node:assert/strict';
import { mkdtemp, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as wait } from 'node:timers/promises';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { DesktopService } from '../src/desktop/service.js';
import type { Result } from '../src/desktop/contracts.js';
import { largeFixture } from './large-fixture.js';

function ok<T>(result: Result<T>): T {
  if (!result.ok) throw new Error(JSON.stringify(result.error));
  return result.value;
}
function timed<T>(work: () => T) {
  const start = performance.now();
  const result = work();
  return { ms: +(performance.now() - start).toFixed(2), result };
}
function median(values: number[]) { return values.sort((a, b) => a - b)[Math.floor(values.length / 2)]!; }

async function measureMcp(database: string, before: string, after: string) {
  const client = new Client({ name: 'wie-benchmark', version: '1.0.0' });
  const transport = new StdioClientTransport({ command: process.execPath, args: [
    fileURLToPath(new URL('../src/mcp/main.js', import.meta.url)), '--db', database, '--session', before, '--session', after,
    '--query-units', '128', '--result-bytes', '98304',
  ] });
  await client.connect(transport);
  try {
    const start = performance.now();
    const brief = await client.callTool({ name: 'wie_brief', arguments: { sessionIds: [before, after] } });
    const diff = await client.callTool({ name: 'wie_compare', arguments: { beforeSessionId: before, afterSessionId: after } });
    assert.ok(!brief.isError && !diff.isError, JSON.stringify([brief.structuredContent, diff.structuredContent]));
    assert.ok(JSON.stringify(brief).includes('data_type_changed'));
    assert.ok(JSON.stringify(diff).includes('data_type_changed'));
    return { calls: 2, milliseconds: +(performance.now() - start).toFixed(2),
      bytes: Buffer.byteLength(JSON.stringify(brief)) + Buffer.byteLength(JSON.stringify(diff)),
      remaining: (diff.structuredContent as { connectionBudget?: unknown } | undefined)?.connectionBudget };
  } finally { await client.close(); }
}

for (const records of [1000, 5000, 10000]) {
  const root = await mkdtemp(join(tmpdir(), 'wie-desktop-benchmark-'));
  const database = join(root, 'evidence.sqlite');
  try {
    const { before, after, expected } = largeFixture(database, records);
    const ids = [before, after];
    const service = new DesktopService(root, resolve('.'));
    const searches = Array.from({ length: 21 }, () => timed(() => ok(service.dispatch('network', { sessionId: after, query: 'config' }))));
    assert.ok(searches.every(item => item.result.rows.length === 25));
    ok(service.dispatch('prepare', { sessionIds: ids, batches: 256 }));
    const deadline = performance.now() + 60_000;
    let analysis = service.handlers.job({});
    while (performance.now() < deadline && analysis?.phase !== 'complete' && analysis?.phase !== 'failed') {
      await wait(25);
      analysis = service.handlers.job({});
    }
    await service.shutdown();
    assert.equal(analysis?.phase, 'complete', JSON.stringify(analysis));
    const unified = Array.from({ length: 11 }, () => timed(() => ok(service.dispatch('globalSearch', {
      sessionIds: ids, category: 'all', query: 'benchScopeMarker',
    }))));
    assert.ok(unified.every(item => ['network', 'schema', 'javascript'].every(category =>
      item.result.rows.some(row => row.category === category))), JSON.stringify(unified[0]?.result));
    const pair = { baseline: before, sessionId: after };
    const comparison = timed(() => ok(service.dispatch('comparison', pair)));
    const rows = [...comparison.result.rows];
    let pages = 1;
    const pagination = timed(() => {
      for (let next = comparison.result.next; next !== null;) {
        const page = ok(service.dispatch('comparison', { ...pair, offset: next }));
        rows.push(...page.rows);
        pages++;
        next = page.next;
      }
    });
    assert.equal(rows.length, comparison.result.total);
    for (const witness of expected.values()) {
      const change = rows.find(row => row.endpoint?.endsWith(witness.endpoint) && row.kind === 'data_type_changed');
      assert.deepEqual(change?.types, { before: ['number'], after: ['string'] });
      assert.deepEqual(change?.before, [witness.before]);
      assert.deepEqual(change?.after, [witness.after]);
    }
    const report = timed(() => ok(service.dispatch('report', pair)));
    const brief = timed(() => ok(service.dispatch('research', { sessionIds: ids, objective: 'Comparar estructura observada.' })));
    const mcp = await measureMcp(database, before, after);
    console.log(JSON.stringify({
      records, searchMedianMs: median(searches.map(item => item.ms)), unifiedMedianMs: median(unified.map(item => item.ms)),
      analysisMs: analysis.analysisMs, batches: analysis.batches,
      comparisonMs: comparison.ms, paginationMs: pagination.ms, pages, verifiedChanges: rows.length,
      reportMs: report.ms, reportBytes: Buffer.byteLength(report.result.markdown),
      briefMs: brief.ms, briefBytes: brief.result.briefBytes, briefCoverage: brief.result.brief.missing,
      sqliteBytes: (await stat(database)).size, processRssMiB: Math.round(process.memoryUsage.rss() / 1024 ** 2), mcp,
    }));
  } finally { await rm(root, { recursive: true, force: true, maxRetries: 3 }); }
}
