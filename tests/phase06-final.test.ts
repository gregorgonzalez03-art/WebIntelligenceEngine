import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { setTimeout as wait } from 'node:timers/promises';
import { largeFixture, origin } from '../lab/large-fixture.js';
import { DesktopService } from '../src/desktop/service.js';
import { LocalAnalysis } from '../src/desktop/local-analysis.js';
import { captureStats, evidenceId } from '../src/model.js';
import { EvidenceStore } from '../src/storage/evidence-store.js';
import type { Result } from '../src/desktop/contracts.js';

function ok<T>(result: Result<T>) {
  if (!result.ok) assert.fail(JSON.stringify(result.error));
  return result.value;
}

test('large comparisons exhaust all pages and resolve witnesses at the beginning, middle and end', async t => {
  const root = await mkdtemp(join(tmpdir(), 'wie-final-large-'));
  t.after(() => rm(root, { recursive: true, force: true, maxRetries: 3 }));
  const fixture = largeFixture(join(root, 'evidence.sqlite'), 10_000);
  const service = new DesktopService(root, resolve('.'));
  const pair = { baseline: fixture.before, sessionId: fixture.after };
  const first = ok(service.dispatch('comparison', pair));
  const rows = [...first.rows];
  for (let next = first.next; next !== null;) {
    const page = ok(service.dispatch('comparison', { ...pair, offset: next }));
    rows.push(...page.rows);
    next = page.next;
  }
  assert.equal(rows.length, first.total);
  assert.equal(new Set(rows.map(row => JSON.stringify(row))).size, rows.length);
  for (const [marker, witness] of fixture.expected) {
    const index = rows.findIndex(row => row.kind === 'data_type_changed' && row.endpoint?.endsWith(witness.endpoint));
    assert.ok(index >= 25, marker + ' must be found after the first result page');
    const transition = rows[index]!;
    assert.deepEqual(transition.types, { before: ['number'], after: ['string'] });
    assert.deepEqual(transition.before, [witness.before]);
    assert.deepEqual(transition.after, [witness.after]);
    assert.ok(rows.some(row => row.kind === 'property_removed_from_sample' && row.before.includes(witness.before)));
    assert.ok(rows.some(row => row.kind === 'property_added_to_sample' && row.after.includes(witness.after)));
  }
  assert.ok(rows.some(row => row.kind === 'endpoint_no_longer_observed' && row.certainty === 'sample_only'));
  assert.ok(rows.some(row => row.kind === 'endpoint_newly_observed'));
  const tail = ok(service.dispatch('comparison', { ...pair, query: 'zz-tail' }));
  assert.ok(tail.rows.every(row => row.endpoint?.endsWith('zz-tail')));
  const brief = ok(service.dispatch('research', { sessionIds: [fixture.before, fixture.after], objective: 'Comparar muestras.' }));
  assert.ok(!brief.brief.missing.includes('comparison_workload_limit'));
  assert.ok(brief.brief.groups.some(group => group.section === 'changes' && JSON.stringify(group).includes('"before":["number"]')));
  assert.match(ok(service.dispatch('report', pair)).markdown, /10\.000|5000|5\.000/);
});

test('sorted network cursors, grouped discoveries and all-category pagination stay scoped', async t => {
  const root = await mkdtemp(join(tmpdir(), 'wie-final-search-'));
  t.after(() => rm(root, { recursive: true, force: true, maxRetries: 3 }));
  const store = new EvidenceStore(join(root, 'evidence.sqlite'));
  const id = store.startSession([origin], 512 * 1024);
  const outside = store.startSession([origin], 512 * 1024);
  const expected = new Map<number, string[]>();
  let scriptId = '';
  try {
    for (const sessionId of [id, outside]) for (let i = 0; i < 60; i++) {
      const script = i % 10 === 0;
      const witness = evidenceId();
      const status = 200 + i % 3;
      if (sessionId === id) {
        if (!scriptId && script) scriptId = witness;
        const ids = expected.get(status) ?? [];
        ids.unshift(witness);
        expected.set(status, ids);
      }
      store.record(sessionId, { id: witness, type: 'http', method: 'GET', status, time: new Date().toISOString(),
        url: origin + (script ? '/app.js' : '/api/config'), mime: script ? 'application/javascript' : 'application/json',
        resource: script ? 'Script' : 'Fetch', state: 'captured',
        body: script ? 'const config = { enabled: true }; fetch("/api/config");' : '{"config":{"enabled":true}}' });
    }
    for (const sessionId of [id, outside]) {
      store.finishSession(sessionId, 'complete', captureStats());
      store.security.analyze(store.session(sessionId), 64);
    }
  } finally { store.close(); }
  const service = new DesktopService(root, resolve('.'));
  const sorted: string[] = [];
  for (let after: number | null | undefined; after !== null;) {
    const page = ok(service.dispatch('network', { sessionId: id, sort: 'status', ...(after ? { after } : {}) }));
    sorted.push(...page.rows.map(row => row.id));
    after = page.nextCursor;
  }
  assert.deepEqual(sorted, [...expected.entries()].sort(([a], [b]) => a - b).flatMap(([, ids]) => ids));
  const groups = ok(service.dispatch('discoveries', { sessionId: id })).groups;
  const related = groups.filter(row => row.classification === 'Referencia JavaScript y tráfico');
  assert.equal(related.length, 1);
  assert.ok(related[0]?.evidenceIds.includes(scriptId));
  assert.ok(related[0]?.evidenceIds.some(witness => witness !== scriptId));
  assert.ok(groups.some(row => row.classification === 'Respuesta repetida'));
  const categories = new Set<string>();
  const search = { sessionIds: [id], category: 'all', query: 'config' };
  let cursor = {};
  for (let pageIndex = 0; pageIndex < 20; pageIndex++) {
    const page = ok(service.dispatch('globalSearch', { ...search, ...cursor }));
    assert.ok(page.rows.length <= 25);
    for (const row of page.rows) {
      assert.equal(row.sessionId, id);
      categories.add(row.category);
      assert.ok(row.evidenceIds.length);
    }
    if (!page.next) break;
    cursor = page.next;
  }
  for (const category of ['network', 'schema', 'javascript', 'discoveries']) assert.ok(categories.has(category), category);
});

test('lazy JSON and source pages retain scope and redaction, and external reports require approval', async t => {
  const root = await mkdtemp(join(tmpdir(), 'wie-final-views-'));
  t.after(() => rm(root, { recursive: true, force: true, maxRetries: 3 }));
  const store = new EvidenceStore(join(root, 'evidence.sqlite'));
  const id = store.startSession([origin], 512 * 1024);
  const outside = store.startSession([origin], 512 * 1024);
  const json = evidenceId(), js = evidenceId();
  try {
    for (const [evidence, path, mime, body] of [
      [json, '/structure', 'application/json', JSON.stringify({ list: Array.from({ length: 1800 }, (_, i) =>
        ({ label: '<img src=blocked>' + i, password: 'syntheticHiddenValue', ...(i === 1799 ? { tailMarker: true } : {}) })) })],
      [js, '/app.js', 'application/javascript', 'const value = "' + 'a '.repeat(20_000) + 'uniqueNeedle";\nconst secondLine = 4;'],
    ] as const) {
      store.record(id, { id: evidence, type: 'http', method: 'GET', status: 200, time: new Date().toISOString(),
        url: origin + path, mime, state: 'captured', body });
    }
    for (const session of [id, outside]) store.finishSession(session, 'complete', captureStats());
  } finally { store.close(); }
  const service = new DesktopService(root, resolve('.'));
  assert.equal(service.dispatch('jsonBranch', { sessionId: outside, evidenceId: json }).ok, false);
  const branch = ok(service.dispatch('jsonBranch', { sessionId: id, evidenceId: json, branch: [0], offset: 1798 }));
  assert.equal(branch.rows.length, 2);
  assert.equal(branch.next, null);
  const last = ok(service.dispatch('jsonBranch', { sessionId: id, evidenceId: json, branch: [0, 1799] }));
  assert.ok(last.rows.some(row => row.type === 'redacted'));
  assert.ok(!JSON.stringify(last).includes('syntheticHiddenValue'));
  assert.ok(ok(service.dispatch('jsonBranch', { sessionId: id, evidenceId: json, query: 'tailMarker' })).rows.length);
  const match = ok(service.dispatch('sourceSegment', { sessionId: id, evidenceId: js, query: 'uniqueNeedle' }));
  assert.ok(match.matched && match.position > 32_768 && match.rows.some(row => row.text.includes('uniqueNeedle')));
  assert.deepEqual(ok(service.dispatch('sourceSegment', { sessionId: id, evidenceId: js, line: 2 })).rows.map(row => row.line), [2]);

  const draft = ok(service.dispatch('research', { sessionIds: [id], objective: 'Revisar muestras.', preset: 'deep' }));
  const input = { token: draft.reviewId, approved: true, durationSeconds: 19, model: 'fixture' };
  assert.throws(() => service.importReport(input, '# Review'), { code: 'REVIEW_EXPIRED' });
  assert.equal(service.dispatch('handoff', { reviewId: draft.reviewId, approved: false }).ok, false);
  ok(service.dispatch('handoff', { reviewId: draft.reviewId, approved: true }));
  assert.throws(() => service.importReport(input, 'Authorization: Bearer syntheticFixture'), { code: 'REPORT_REVIEW' });
  assert.throws(() => service.importReport({ ...input, model: 'sk-ExampleFixtureSecret' }, '# Review'), { code: 'INVALID_ARGUMENTS' });
  const markdown = '# Review\r<img src=blocked>\n[x](javascript:alert(1))';
  const saved = service.importReport(input, markdown);
  const reopened = new DesktopService(root, resolve('.'));
  const report = ok(reopened.dispatch('aiReport', { id: saved.id }));
  assert.equal(report.origin, 'external_manual');
  assert.equal(report.durationSeconds, 19);
  assert.equal(report.preset, 'deep');
  assert.equal(report.usage, null);
  assert.deepEqual(report.sessionIds, [id]);
  assert.equal(report.markdown, markdown);
  assert.match(ok(reopened.dispatch('saveReport', { token: report.token })), /^    <img/m);
});

test('owned local comparison worker handles cancellation and a subsequent report', async t => {
  const root = await mkdtemp(join(tmpdir(), 'wie-final-worker-'));
  const analysis = new LocalAnalysis();
  t.after(async () => { analysis.stop(); await wait(50); await rm(root, { recursive: true, force: true, maxRetries: 4 }); });
  const fixture = largeFixture(join(root, 'evidence.sqlite'), 1000);
  const service = new DesktopService(root, resolve('.'));
  const target = service.analysisTarget();
  const processing = analysis.run(target, 'comparison', { sessionId: fixture.after, baseline: fixture.before });
  assert.equal(analysis.stop(), true);
  assert.deepEqual(await processing, { ok: false, error: { code: 'ANALYSIS_CANCELLED', message: 'Análisis cancelado.' } });
  const report = await analysis.run(target, 'report', { sessionId: fixture.after });
  assert.ok(report.ok);
  assert.match(JSON.stringify(report.value), /Informe de evidencia WIE/);
});
