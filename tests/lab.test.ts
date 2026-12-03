import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { startLab } from '../lab/server.js';
import { securityFixtureSecrets } from '../lab/security-fixtures.js';
import { verifyLab } from '../lab/verify.js';
import { captureSession } from '../src/capture/session.js';
import { makeReport } from '../src/reporting/report.js';
import { EvidenceStore } from '../src/storage/evidence-store.js';

test('Chromium captures, sanitizes, indexes and reports the loopback laboratory', { timeout: 30_000 }, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'wie-test-'));
  const database = join(directory, 'capture.sqlite');
  const store = new EvidenceStore(database);
  try {
    const lab = await startLab();
    try {
      const controller = new AbortController();
      const capture = captureSession(store, {
        url: lab.origin, origins: [lab.origin], headless: true, bodyLimit: 4096, signal: controller.signal,
      });
      const expected = new Map([
        ['/', 'captured'], ['/fixture.js', 'captured'], ['/api/catalog', 'captured'], ['/delayed', 'captured'],
        ['/redirect', 'redirect'], ['/redirect-target', 'captured'], ['/redirect-external', 'redirect'],
        ['/large', 'body_limit'], ['/chunked-large', 'body_limit'], ['/gzip-large', 'body_limit'],
        ['/malformed', 'invalid_json'], ['/broken', 'failed'], ['/image.png', 'non_text'],
      ]);
      async function waitForEvents(): Promise<void> {
        const deadline = Date.now() + 15_000;
        while (!controller.signal.aborted && Date.now() < deadline) {
          const rows = store.search({ limit: 250 });
          const httpReady = [...expected].every(([path, state]) =>
            rows.some(row => row.type === 'http' && new URL(row.url).pathname === path && row.state === state));
          if (httpReady && rows.filter(row => row.type === 'ws_frame').length >= 4) {
            await lab.pendingObserved;
            return;
          }
          await delay(50);
        }
        if (controller.signal.aborted) return;
        assert.fail(JSON.stringify(store.search({ limit: 250 }).map(row => [new URL(row.url).pathname, row.state])));
      }

      try {
        await Promise.race([waitForEvents(), capture.then(() => assert.fail('La captura terminó antes de la validación.'))]);
      } finally {
        controller.abort();
        await capture;
      }
      const session = await capture;
      assert.equal(session.status, 'interrupted');
      assert.ok(session.ended_at);
      assert.ok(session.stats);
      assert.ok(session.stats.excludedHttp >= 2);
      assert.equal(session.stats.excludedSockets, 1);
      assert.equal(session.stats.attachmentFailures, 0);
      assert.equal(session.stats.navigationFailures, 0);
      assert.equal(session.stats.droppedEvidence, 0);

      const all = store.search({ sessionId: session.id, limit: 250, includeBody: true });
      assert.equal(all.length, session.stats.captured);
      assert.ok(all.every(row => row.origin === lab.origin));
      assert.ok(all.some(row => new URL(row.url).pathname === '/pending' && row.state === 'interrupted'));
      assert.ok(all.some(row => row.state === 'failed' && row.failure?.startsWith('net::ERR_')));
      assert.ok(all.every(row => Buffer.byteLength(row.body ?? '') <= 4096));
      const oversized = all.filter(row => row.truncated);
      assert.equal(oversized.length, 4);
      assert.ok(oversized.every(row => row.body === null && (row.bytes ?? 0) > 4096));
      assert.equal(all.find(row => row.state === 'invalid_json')?.body, null);

      const [catalog] = store.search({
        sessionId: session.id, query: 'deterministic field beacon', type: 'http', field: '$.catalog.items[].sku',
        url: lab.origin + '/api/catalog?', includeBody: true,
      });
      assert.ok(catalog?.body);
      assert.match(catalog.body, /WIE-001/);
      assert.equal(new URL(catalog.url).searchParams.get('access_token'), '[REDACTED]');
      assert.equal(store.search({ query: 'deterministic delayed beacon' }).length, 1);

      const [socket] = store.search({ sessionId: session.id, type: 'ws' });
      assert.equal(socket?.status, 101);
      const frames = all.filter(row => row.type === 'ws_frame');
      assert.ok(frames.every(row => row.parent_id === socket?.id));
      assert.ok(frames.some(row => row.direction === 'sent' && row.body?.includes('lab ping')));
      assert.ok(frames.some(row => row.direction === 'received' && row.body?.includes('lab pong')));
      assert.ok(frames.some(row => row.state === 'binary' && row.body === null));
      assert.equal(store.search({ field: '$.refresh_token', type: 'ws_frame' }).length, 1);

      const fixture = all.find(row => new URL(row.url).pathname === '/fixture.js');
      assert.ok(fixture);
      assert.equal(store.javascript.analyze(session.id).pending, 0);
      const staticReference = store.javascript.search(session.id, {
        id: fixture.id, kind: 'endpoint_literal', query: '/api/catalog',
      }).observations[0];
      assert.ok(staticReference?.links.some(link => link.evidenceId === catalog.id && link.confidence === 'heuristic'));
      assert.doesNotMatch(JSON.stringify(staticReference), /lab_\w+_secret_\d+/);
      const report = makeReport(store, session.id);
      for (const id of [catalog.id, socket?.id, ...frames.map(frame => frame.id)]) {
        assert.ok(id && report.includes(id));
      }
      assert.ok(report.includes('$.catalog.items\\[\\].sku'));
      assert.doesNotMatch(report + JSON.stringify(all), /lab_\w+_secret_\d+|WIE_OFF_SCOPE|LAB_LIMIT_PAYLOAD/);
      assert.equal(store.search({ query: 'lab_json_secret_41' }).length, 0);
    } finally {
      await lab.close();
    }
  } finally {
    store.close();
    try {
      const persisted = (await readFile(database)).toString('latin1');
      assert.doesNotMatch(persisted, /lab_\w+_secret_\d+|WIE_OFF_SCOPE|LAB_LIMIT_PAYLOAD/);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  }
});

test('Chromium captures large and nested evidence, advanced targets and controlled session differences', { timeout: 45_000 }, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'wie-sec-lab-'));
  const database = join(directory, 'capture.sqlite');
  const store = new EvidenceStore(database);
  let closed = false;
  try {
    const { before, after, comparison, proofs, security } = await verifyLab(store, 3600, AbortSignal.timeout(35_000));
    assert.equal(proofs.length, 6);
    assert.equal(before.status, 'complete');
    assert.equal(after.status, 'complete');
    const [origin] = after.origins;
    assert.ok(origin);
    const observable = store.search({ sessionId: after.id, limit: 250 });
    const details = () => JSON.stringify(observable.map(row => [new URL(row.url).pathname, row.target, row.delivery, row.state]));
    for (const [path, target] of [
      ['/api/popup-data', 'popup'], ['/api/worker-data', 'worker'],
      ['/api/frame-data', 'iframe'], ['/api/sw-origin', 'service_worker'],
    ]) {
      assert.ok(observable.some(row => new URL(row.url).pathname === path &&
        (row.target === target || target === 'service_worker' && row.target === 'service_worker_context')), details());
    }
    assert.ok(observable.some(row => new URL(row.url).pathname === '/api/sw-visible' && row.delivery === 'service_worker'), details());
    assert.ok(observable.some(row => new URL(row.url).pathname === '/api/cached' &&
      (row.delivery === 'disk_cache' || row.delivery === 'memory_cache') && row.state === 'captured'), details());
    assert.ok(observable.some(row => new URL(row.url).pathname === '/phase02-popup'), details());
    const nested = observable.find(row => new URL(row.url).pathname === '/api/nested');
    assert.ok(nested);
    const sku = store.fieldDetails(nested.id).find(field => field.path === '$.catalog.pages[].items[].sku');
    assert.equal(sku?.occurrences, 540);
    assert.equal(sku?.limited, true);
    assert.equal(store.schemaGroups(after.id, 'GET ' + origin + '/api/schema').length, 2);
    assert.ok(store.repeats(after.id).some(group => group.endpoint.endsWith('/api/repeat') && group.records === 2));
    assert.ok(store.redundant(after.id).some(group => group.endpoint.endsWith('/api/repeat') && group.otherEndpoint.endsWith('/api/repeat-copy')));
    assert.ok(comparison.entries.some(change => change.kind === 'data_type_changed' && change.path === '$.config.tier'));
    assert.ok(comparison.entries.some(change => change.kind === 'property_removed_from_sample' && change.path === '$.config.obsolete'));
    assert.ok(comparison.entries.some(change => change.kind === 'endpoint_newly_observed' && change.endpoint?.endsWith('/api/exclusive-b')));
    assert.ok((after.stats?.peakTargets ?? 0) >= 3);
    assert.ok((after.stats?.redactions?.fields ?? 0) >= 3);
    const config = observable.find(row => new URL(row.url).pathname === '/api/deep-config');
    assert.ok(config);
    const [body] = store.search({ id: config.id, includeBody: true });
    assert.match(body?.body ?? '', /"tokenCount":8/);
    assert.doesNotMatch(body?.body ?? '', /lab_phase2_secret|739391|897633/);
    assert.equal(store.search({ sessionId: after.id, query: 'lab_phase2_secret_62' }).length, 0);
    const report = makeReport(store, after.id, 100, before.id);
    assert.match(report, /## Resultados confirmados en laboratorio/);
    assert.match(report, /## Hipótesis/);
    assert.match(report, /## Comparación con la sesión/);
    assert.doesNotMatch(report + JSON.stringify(comparison), /lab_phase2_secret|739391|897633/);
    assert.equal(security.proofs.length, 17);
    const checked = store.security.search(security.session);
    assert.equal(checked.pending, 0);
    assert.ok(checked.findings.some(item => item.ruleId === 'http.cookie.secure' && item.laboratoryEvidenceIds.length === 1));
    assert.ok(checked.findings.some(item => item.ruleId === 'privacy.cache.shared_sensitive' && item.laboratoryEvidenceIds.length === 1));
    const securityReport = makeReport(store, security.session.id);
    assert.match(securityReport, /Detección verificada en laboratorio/);
    const results = securityReport + JSON.stringify(checked) + JSON.stringify(store.search({ sessionId: security.session.id }));
    const wal = await readFile(database + '-wal');
    store.close();
    closed = true;
    const disk = await readFile(database);
    for (const secret of Object.values(securityFixtureSecrets)) {
      assert.ok(!results.includes(secret));
      assert.ok(!disk.includes(Buffer.from(secret)));
      assert.ok(!wal.includes(Buffer.from(secret)));
    }
    const client = new Client({ name: 'wie-chromium-lab', version: '1.0.0' });
    await client.connect(new StdioClientTransport({ command: process.execPath,
      args: [resolve('dist/src/mcp/main.js'), '--db', database,
        '--session', before.id, '--session', after.id, '--session', security.session.id] }));
    try {
      const overview = await client.callTool({ name: 'wie_overview', arguments: { sessionId: after.id } });
      assert.equal(overview.isError, undefined);
      const coverage = await client.callTool({ name: 'wie_coverage', arguments: {
        sessionId: security.session.id, section: 'lab', limit: 3,
      } });
      assert.equal(coverage.isError, undefined);
      const payload = coverage.structuredContent as { items: { evidenceId: string; category: string }[] } | undefined;
      assert.ok(payload);
      const { items } = payload;
      assert.equal(items.length, 3);
      assert.ok(items.every(item => item.category === 'laboratory_verified_detection' &&
        security.proofs.some(proof => proof.evidenceId === item.evidenceId)));
      for (const secret of Object.values(securityFixtureSecrets)) assert.ok(!JSON.stringify(coverage).includes(secret));
    } finally {
      await client.close();
    }
  } finally {
    if (!closed) store.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test('Chromium saturates within configured session limits and records omissions', { timeout: 25_000 }, async () => {
  const lab = await startLab();
  const store = new EvidenceStore(':memory:');
  try {
    const session = await captureSession(store, {
      url: lab.origin, origins: [lab.origin], headless: true, durationMs: 2000,
      budgets: { targets: 1, records: 6, requests: 4, reads: 1, readQueue: 0, storageBytes: 4200, readBytes: 260000 },
    });
    assert.ok(session.stats);
    assert.ok(session.stats.captured <= 6);
    assert.ok(session.storage_used <= 4200);
    assert.ok((session.stats.peakRequests ?? 0) <= 4);
    assert.ok((session.stats.peakReads ?? 0) <= 1);
    const reasons = session.stats.omissions ?? {};
    assert.ok(Object.keys(reasons).some(reason => ['TARGET_REQUESTS', 'CONCURRENT_READS', 'INFLIGHT_BYTES'].includes(reason)));
    assert.ok(session.stats.droppedRequests > 0 || session.stats.droppedEvidence > 0);
  } finally {
    store.close();
    await lab.close();
  }
});
