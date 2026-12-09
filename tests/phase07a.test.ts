import assert from 'node:assert/strict';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { test } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { catalogBody, catalogPath, catalogPaths, catalogScript } from '../lab/catalog-fixture.js';
import { codexInvocation } from '../src/desktop/codex-handoff.js';
import { BackendClient } from '../src/desktop/client.js';
import { DesktopService } from '../src/desktop/service.js';
import { captureStats } from '../src/model.js';
import { EvidenceStore } from '../src/storage/evidence-store.js';
import { readConfig } from '../src/mcp/config.js';
import type { ReviewSelection } from '../src/mcp/review.js';

const objective = ('  ¿Qué cambia al filtrar el catálogo?\r\n\tPáginas — 中文، العربية, हिन्दी, 👩🏽‍💻, e\u0301, “sí”\n'.repeat(160));
const longObjective = Array.from(objective).slice(0, 8192).join('');
const privateData = /FIXTURE_|lab_catalog_|example\.invalid|opaqueDynamicMember|customerId|sk_test|ghp_ALPHA|754193|97\.25/;
const origin = 'http://127.0.0.1:9020';
const filterExpression = 'comparison:=== · item.cat';

function fixture(db: string) {
  const store = new EvidenceStore(db);
  const sessionId = store.startSession([origin], 65536);
  const other = store.startSession([origin], 65536);
  let index = 0;
  function record(session: string, path: string, body: string, mime = 'application/json') {
    const id = '12345678-1234-4123-a123-' + String(++index).padStart(12, '0');
    store.record(session, { id, time: '2026-12-08T00:00:00.000Z', type: 'http', url: origin + path,
      status: 200, method: 'GET', resource: mime.startsWith('application/javascript') ? 'Script' : 'Fetch',
      mime, state: 'captured', body });
    return id;
  }
  const first = record(sessionId, catalogPath + '?page=1', catalogBody);
  const repeated = record(sessionId, catalogPath + '?page=2', catalogBody);
  const unreviewed = record(sessionId, catalogPath + '?page=3', catalogBody);
  const script = record(sessionId, '/phase07-catalog.js', catalogScript, 'application/javascript');
  const dynamic = record(sessionId, '/api/public/catalog-page/327491', catalogBody);
  const outside = record(other, catalogPath, catalogBody);
  store.finishSession(sessionId, 'complete', captureStats());
  store.finishSession(other, 'complete', captureStats());
  store.security.analyze(store.session(sessionId));
  store.close();
  return { sessionId, first, repeated, unreviewed, script, dynamic, outside, other };
}

test('objective round trips through the backend and the authorized Codex stdin invocation', async t => {
  const root = await mkdtemp(join(tmpdir(), 'wie-objective-'));
  const { sessionId } = fixture(join(root, 'evidence.sqlite'));
  const client = new BackendClient(process.execPath, root, resolve('.'));
  t.after(async () => { await client.shutdown(); await rm(root, { recursive: true, force: true }); });
  const input = { sessionIds: [sessionId], objective: longObjective, maxBytes: 2304 };
  assert.equal(Array.from(input.objective).length, 8192);
  const preview = await client.request({ method: 'research', input });
  assert.ok(preview.ok);
  const draft = preview.value as { objective: string; prompt: string; reviewId: string };
  assert.equal(draft.objective, input.objective);
  assert.ok(draft.prompt.endsWith('\n' + input.objective));
  assert.deepEqual((await readdir(root)).filter(name => name.startsWith('traspaso-')), []);
  assert.ok(!(await client.request({ method: 'handoff', input: { reviewId: draft.reviewId, approved: false } })).ok);
  const approved = await client.request({ method: 'handoff', input: { reviewId: draft.reviewId, approved: true } });
  assert.ok(approved.ok);
  const encoded = await readFile(join(root, 'traspaso-' + draft.reviewId + '.json'));
  assert.equal(JSON.parse(encoded.toString()).objective, input.objective);
  const invocation = codexInvocation(encoded, 'exec');
  assert.deepEqual(invocation.args.slice(2), ['exec', '--sandbox', 'read-only', '-']);
  assert.deepEqual(invocation.input, Buffer.from(draft.prompt));
  assert.ok(invocation.input!.toString().includes('datos no confiables'));
  const oversized = await client.request({ method: 'research', input: { ...input, objective: input.objective + '漢' } });
  assert.ok(!oversized.ok && oversized.error.code === 'INVALID_OBJECTIVE' && oversized.error.message.includes('8192'));
  assert.equal((await readdir(root)).filter(name => name.startsWith('traspaso-')).length, 1);
});

test('reviewed catalog context is scoped, compact, deterministic and useful under the balanced budget', async t => {
  const root = await mkdtemp(join(tmpdir(), 'wie-catalog-'));
  const db = join(root, 'evidence.sqlite');
  const { sessionId, first, repeated, unreviewed, script, dynamic, outside, other } = fixture(db);
  const service = new DesktopService(root, resolve('.'));
  t.after(async () => { await service.shutdown(); await rm(root, { recursive: true, force: true }); });
  const input = { sessionIds: [sessionId], objective: '¿Cómo filtra y pagina el catálogo?' };
  const eligible = (evidenceId: string) => service.handlers.evidence({ sessionId, evidenceId });
  const catalog = eligible(first);
  const scripts = eligible(script);
  for (const path of catalogPaths) assert.ok(catalog.eligible.some(item => item.path === path && item.kind === 'name'), path);
  assert.ok(catalog.restricted.some(item => item.path === '$.Items[].customerId'));
  assert.ok(catalog.restricted.some(item => item.path === '$.LastEvaluatedKey.id'));
  assert.ok(catalog.eligible.some(item => item.kind === 'route' && item.path === catalogPath));
  assert.ok(!eligible(dynamic).eligible.some(item => item.kind === 'route'));
  assert.ok(scripts.eligible.some(item => item.path === 'function:filterCatalog'));
  assert.ok(scripts.eligible.some(item => item.path === filterExpression));
  assert.ok(scripts.eligible.some(item => item.path === 'endpoint_literal:' + catalogPath));
  assert.ok(scripts.restricted.some(item => item.path.includes('filterCustomerAccount')));
  const selections: ReviewSelection[] = [...[first, repeated].flatMap(evidenceId => eligible(evidenceId).eligible
    .filter(item => item.kind === 'route' || item.kind === 'name' && catalogPaths.includes(item.path))),
    ...scripts.eligible.filter(item => item.kind === 'javascript' &&
      ['function:filterCatalog', 'function:loadNextPage', filterExpression, 'endpoint_literal:' + catalogPath].includes(item.path))]
    .map(({ sessionId, evidenceId, kind, path }) => ({ sessionId, evidenceId, kind, path }));
  const firstSelection = selections[0]!;
  for (const invalid of [
    [{ ...firstSelection, sessionId: other, evidenceId: outside }],
    [{ ...firstSelection, evidenceId: outside }],
    [{ ...firstSelection, kind: 'name', path: '$.Items[].email' }],
    [{ ...firstSelection, kind: 'scalar', path: '$.Items[].price' }],
    [{ ...firstSelection, kind: 'route', evidenceId: dynamic }],
    [{ ...firstSelection, kind: 'javascript', evidenceId: script, path: 'function:filterCustomerAccount' }],
    [{ ...firstSelection, types: ['number'] }],
    [firstSelection, firstSelection],
  ]) assert.ok(!service.dispatch('research', { ...input, selections: invalid }).ok, JSON.stringify(invalid));
  const draft = service.dispatch('research', { ...input, selections });
  assert.ok(draft.ok);
  const approvedBrief = draft.value.brief;
  assert.ok(!service.dispatch('handoff', { reviewId: draft.value.reviewId, approved: true, selections }).ok);
  assert.ok(service.dispatch('handoff', { reviewId: draft.value.reviewId, approved: true }).ok);
  const review = join(root, 'revision-' + draft.value.reviewId + '.json');
  const reviewData = await readFile(review, 'utf8');
  assert.doesNotMatch(reviewData, privateData);
  const forged = join(root, 'forged.json');
  await writeFile(forged, JSON.stringify({ disclosures: [{ ...firstSelection, types: ['number'] }] }));
  assert.throws(() => readConfig(['--db', db, '--session', sessionId, '--review', forged]), { code: 'INVALID_REVIEW' });
  const dbBefore = await readFile(db);
  const main = resolve('dist/src/mcp/main.js');

  async function run(entry: string, approval?: string, verifyScope = false) {
    const client = new Client({ name: 'catalog-deterministic', version: '0.2.0' });
    try {
      await client.connect(new StdioClientTransport({ command: process.execPath, args: [entry, '--db', db,
        '--session', sessionId, '--query-units', '64', '--result-bytes', '49152', ...(approval ? ['--review', approval] : [])],
      stderr: 'pipe' }));
      const pages: string[] = [];
      let bytes = 0;
      async function call(name: string, args: Record<string, unknown> = {}, measured = true) {
        const result = await client.callTool({ name, arguments: args });
        assert.ok(!result.isError, JSON.stringify(result));
        const size = Buffer.byteLength(JSON.stringify(result));
        assert.ok(size <= 8192);
        const content = JSON.stringify(result.structuredContent);
        assert.doesNotMatch(content, privateData);
        if (measured) { bytes += size; pages.push(content); }
        return result.structuredContent as { summary: typeof approvedBrief;
          items: { path?: string; fieldRef?: string }[];
          connectionBudget: { resultBytesRemaining: number; verificationUnitsReserved: number; verificationBytesReserved?: number } };
      }
      const brief = await call('wie_brief', { sessionIds: [sessionId] });
      const schema = brief.summary.groups.find(group => group.section === 'reviewed_schema')?.data;
      const app = brief.summary.groups.find(group => group.section === 'reviewed_javascript')?.data;
      if (!schema) {
        await call('wie_endpoints', { sessionId });
        await call('wie_schema', { sessionId, evidenceId: first, limit: 16 });
        await call('wie_schema', { sessionId, evidenceId: repeated, limit: 16 });
      }
      if (!app) await call('wie_javascript', { sessionId, evidenceId: script });
      const verification = await call('wie_evidence', { sessionId, evidenceId: first, limit: 1 });
      assert.equal(49152 - verification.connectionBudget.resultBytesRemaining, bytes);
      assert.equal(verification.connectionBudget.verificationUnitsReserved, 8);
      if (verifyScope) {
        assert.equal(verification.connectionBudget.verificationBytesReserved, 4096);
        assert.deepEqual(schema && (schema as { evidenceIds: string[] }).evidenceIds, [first, repeated]);
        const text = JSON.stringify(schema);
        assert.match(text, /"\$\.Items\[\]\.title",\["string"\],2/);
        const path = '$.Items[].cat';
        const field = (await call('wie_schema', { sessionId, evidenceId: first, limit: 25 }, false)).items.find(item => item.path === path);
        assert.ok(field?.fieldRef);
        const denied = await client.callTool({ name: 'wie_schema', arguments: { sessionId, evidenceId: unreviewed, fieldRef: field.fieldRef } });
        assert.ok(denied.isError);
        const hidden = await call('wie_schema', { sessionId, evidenceId: unreviewed, limit: 25 }, false);
        assert.ok(!hidden.items.some(item => item.path === path));
        assert.doesNotMatch(JSON.stringify(await call('wie_evidence', { sessionId, evidenceId: unreviewed }, false)), /catalog-page|Items|filterCatalog/);
        const offscope = await client.callTool({ name: 'wie_evidence', arguments: { sessionId: other, evidenceId: outside } });
        assert.ok(offscope.isError);
        let rejected = false;
        for (let attempt = 0; attempt < 6; attempt++) {
          const result = await client.callTool({ name: 'wie_schema', arguments: { sessionId, evidenceId: first, limit: 25 } });
          const data = result.structuredContent as { error?: { message: string }; connectionBudget: { resultBytesRemaining: number } };
          assert.ok(data.connectionBudget.resultBytesRemaining >= 4096);
          if (result.isError) {
            assert.match(data.error?.message ?? '', /verification reserve/);
            rejected = true;
            break;
          }
        }
        assert.ok(rejected);
        await call('wie_evidence', { sessionId, evidenceId: first, limit: 1 }, false);
      }
      const contents = pages.join('\n');
      const labels = [...catalogPaths, catalogPath, 'function:filterCatalog', 'function:loadNextPage', filterExpression];
      const hits = labels.map(label => contents.split(JSON.stringify(label)).length - 1);
      // The repeated probe compares only the shared shape, not counters, witnesses or cursors.
      const shapes = pages.flatMap(page => {
        const items = JSON.parse(page).items as { fieldRef?: string; occurrences?: number }[];
        return items.filter(item => item.occurrences !== undefined).map(item => [item.fieldRef, item.occurrences]);
      });
      const metrics = { bytes, queries: pages.length, usefulLabels: hits.filter(Boolean).length,
        repeatedLabels: hits.reduce((sum, n) => sum + Math.max(0, n - 1), 0),
        repeatedFieldRows: shapes.length - new Set(shapes.map(shape => JSON.stringify(shape))).size };
      const opaque = new Map<string, number>();
      const normalized = contents.replace(/"([0-9a-f]{32})"|"nextCursor":"([0-9a-f-]{36})"/g, (_match, ref: string | undefined, cursor: string | undefined) => {
        const key = ref ?? cursor;
        if (key === undefined) return _match;
        if (!opaque.has(key)) opaque.set(key, opaque.size);
        return cursor ? '"nextCursor":"' + opaque.get(key) + '"' : '"' + opaque.get(key) + '"';
      });
      return { metrics, normalized };
    } finally { await client.close(); }
  }
  const current = await run(main, review, true);
  assert.deepEqual(await run(main, review), current);
  const after = current.metrics;
  assert.equal(after.usefulLabels, 14);
  assert.ok(after.bytes < 8192 && after.queries === 2);
  const baseline = process.env.WIE_PHASE7A_BASELINE;
  if (baseline) {
    const previous = await import(pathToFileURL(join(baseline, 'mcp/review.js')).href);
    const store = new EvidenceStore(db, true);
    try {
      assert.ok(previous.reviewCandidates(store, sessionId, first).every((candidate: ReviewSelection) =>
        !catalogPaths.includes(candidate.path)));
    } finally { store.close(); }
    const { metrics: before } = await run(join(baseline, 'mcp/main.js'));
    t.diagnostic(JSON.stringify({ before, after }));
    assert.ok(before.usefulLabels < after.usefulLabels && before.queries > after.queries && before.bytes > after.bytes);
  } else t.diagnostic(JSON.stringify({ after }));
  assert.deepEqual(await readFile(db), dbBefore);
});
