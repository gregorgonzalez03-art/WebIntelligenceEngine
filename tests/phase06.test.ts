import assert from 'node:assert/strict';
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { test } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { BackendClient } from '../src/desktop/client.js';
import { DesktopService } from '../src/desktop/service.js';
import { projectResponsePolicies } from '../src/capture/response-policies.js';
import { captureStats, evidenceId, type RawEvidence } from '../src/model.js';
import { EvidenceStore } from '../src/storage/evidence-store.js';

const origin = 'https://private-origin.invalid';
const untrusted = '<script>globalThis.WIE_UNTRUSTED_1973 = true</script>';
const secret = 'lab_privacy_secret_98151';
const fixture = { config: { rolloutEnabled: true, retryCount: 2, tier: 1, customerId: 719231, password: secret } };

function record(store: EvidenceStore, session: string, path: string, body: string, other: Partial<RawEvidence> = {}) {
  const id = evidenceId();
  store.record(session, { id, type: 'http', status: 200, method: 'GET', time: new Date().toISOString(),
    url: origin + path, state: 'captured', mime: 'application/json', resource: 'Fetch', body, ...other });
  return id;
}

test('desktop process validates IPC and keeps sessions and local evidence scoped', async () => {
  const root = await mkdtemp(join(tmpdir(), 'wie-desktop-ipc-'));
  const store = new EvidenceStore(join(root, 'evidence.sqlite'));
  const first = store.startSession([origin], 65536);
  const second = store.startSession([origin], 65536);
  const id = record(store, first, '/document', untrusted, { mime: 'text/html', resource: 'Document' });
  const json = record(store, first, '/api/config', JSON.stringify(fixture));
  store.finishSession(first, 'complete', captureStats());
  store.finishSession(second, 'complete', captureStats());
  store.close();
  const client = new BackendClient(process.execPath, root, resolve('.'));
  try {
    assert.deepEqual(await client.request({ method: 'sessions', input: { path: 'C:\\project\\private' } }), {
      ok: false, error: { code: 'INVALID_ARGUMENTS', message: 'Revisa los parámetros de la operación.' },
    });
    assert.equal((await client.request({ method: 'sessions', input: { query: first } })).ok, true);
    const detail = await client.request({ method: 'evidence', input: { sessionId: first, evidenceId: id } });
    assert.ok(detail.ok);
    assert.equal((detail.value as { body: string }).body, untrusted);
    const denied = await client.request({ method: 'evidence', input: { sessionId: second, evidenceId: id } });
    assert.ok(!denied.ok);
    assert.equal(denied.error.code, 'EVIDENCE_NOT_FOUND');
    const mismatch = await client.request({ method: 'capture',
      input: { url: origin, origins: ['https://example.invalid'], budgets: {} } });
    assert.ok(!mismatch.ok);
    assert.equal(mismatch.error.code, 'OUT_OF_SCOPE');
    const scalarReview = await client.request({ method: 'evidence', input: { sessionId: first, evidenceId: json } });
    assert.ok(scalarReview.ok);
    const eligible = JSON.stringify((scalarReview.value as { eligible: unknown }).eligible);
    assert.match(eligible, /rolloutEnabled/);
    assert.match(eligible, /retryCount/);
    assert.doesNotMatch(eligible, /customerId|password|719231|lab_privacy_secret/);
    const discoveries = await client.request({ method: 'discoveries', input: { sessionId: first } });
    assert.ok(discoveries.ok);
    assert.match(JSON.stringify(discoveries.value), new RegExp(json));
    const search = await client.request({ method: 'globalSearch', input: { sessionIds: [second], query: 'config', category: 'schema' } });
    assert.deepEqual(search, { ok: true, value: { rows: [], next: null, limited: [] } });
    assert.ok((await client.request({ method: 'nameSession', input: { sessionId: first, name: 'Sesión inicial' } })).ok);
    const restarted = new DesktopService(root, resolve('.'));
    assert.equal(restarted.handlers.sessions({ offset: 0, query: first }).rows[0]?.name, 'Sesión inicial');
    const report = await client.request({ method: 'report', input: { sessionId: first } });
    assert.ok(report.ok);
    const token = (report.value as { token: string }).token;
    assert.ok((await client.request({ method: 'saveReport', input: { token } })).ok);
    assert.ok(!(await client.request({ method: 'saveReport', input: { token: evidenceId() } })).ok);
    const executive = await client.request({ method: 'report', input: { sessionId: first, format: 'executive' } });
    assert.ok(executive.ok && String((executive.value as { markdown: string }).markdown).startsWith('# Informe ejecutivo'));
    const noApproval = await client.request({ method: 'handoff', input: { reviewId: evidenceId(), approved: false } });
    assert.ok(!noApproval.ok);
    assert.equal(noApproval.error.code, 'INVALID_ARGUMENTS');
    assert.throws(() => new DesktopService(resolve('captures'), resolve('.')), { code: 'INVALID_LOCATION' });
  } finally {
    await client.shutdown();
    await rm(root, { recursive: true, force: true });
  }
});

test('preparation resumes bounded batches and a reviewed MCP brief links evidence with bounded output', async () => {
  const root = await mkdtemp(join(tmpdir(), 'wie-desktop-brief-'));
  const db = join(root, 'evidence.sqlite');
  const store = new EvidenceStore(db);
  const first = store.startSession([origin], 65536);
  const second = store.startSession([origin], 65536);
  const outside = store.startSession([origin], 65536);
  const json = record(store, first, '/api/config', JSON.stringify(fixture));
  const jsonAfter = record(store, second, '/api/config', '{"config":{"added":17,"rolloutEnabled":true,"retryCount":2,"tier":"standard"}}');
  const script = record(store, first, '/app.js', 'const config = { enabled: true }; void fetch("/api/config");', {
    mime: 'application/javascript', resource: 'Script',
  });
  const html = record(store, first, '/', untrusted, { mime: 'text/html', resource: 'Document', delivery: 'network',
    responsePolicies: projectResponsePolicies({}) });
  for (let i = 0; i < 96; i++) record(store, first, '/blank', '', { state: 'empty' });
  for (const session of [first, second, outside]) store.finishSession(session, 'complete', captureStats());
  store.close();
  const service = new DesktopService(root, resolve('.'));
  const poll = async () => {
    for (let attempts = 0; attempts < 300; attempts++) {
      const result = service.dispatch('job', {});
      if (result.ok && result.value && ['limited', 'complete', 'failed'].includes(result.value.phase)) return result.value;
      await delay(10);
    }
    assert.fail('Desktop preparation timed out');
  };
  const client = new Client({ name: 'wie-desktop-verification', version: '1.0.0' });
  try {
    assert.ok(service.dispatch('prepare', { sessionIds: [first, second], batches: 1 }).ok);
    const limited = await poll();
    assert.equal(limited.phase, 'limited');
    assert.ok(limited.preparation[0]!.securityPending > 0);
    assert.ok(service.dispatch('prepare', { sessionIds: [first, second], batches: 4 }).ok);
    const done = await poll();
    assert.equal(done.phase, 'complete');
    assert.ok(done.preparation.every(item => item.javascriptPending === 0 && item.securityPending === 0));
    assert.ok(done.preparation.some(item => item.securityIncomplete));
    const input = { sessionIds: [first, second], objective: 'Revisar el cambio de configuración', maxBytes: 3100,
      maxItems: 12, queryUnits: 26, resultBytes: 16_384 };
    const scalar = { sessionId: first, evidenceId: json, path: '$.config.rolloutEnabled', kind: 'scalar' };
    const redact = service.dispatch('research', { ...input, selections: [{ ...scalar, path: '$.config.password' }] });
    assert.ok(!redact.ok && redact.error.code === 'INVALID_REVIEW');
    const cross = service.dispatch('research', { ...input, selections: [{ ...scalar, sessionId: outside }] });
    assert.ok(!cross.ok && cross.error.code === 'INVALID_REVIEW');
    const draft = service.dispatch('research', { ...input, selections: [scalar] });
    assert.ok(draft.ok);
    assert.equal(draft.value.disclosures[0]?.value, true);
    assert.ok(!(await readdir(root)).some(name => name.startsWith('revision-')));
    const handoff = service.dispatch('handoff', { reviewId: draft.value.reviewId, approved: true });
    assert.ok(handoff.ok);
    assert.deepEqual(service.dispatch('copy', { source: 'handoff', token: handoff.value.token }), {
      ok: true, value: handoff.value.launch,
    });
    const review = join(root, (await readdir(root)).find(name => name.startsWith('revision-'))!);
    assert.doesNotMatch(await readFile(review, 'utf8'), /customerId|719231|password|lab_privacy_secret/);
    const bytes = await readFile(db);
    await client.connect(new StdioClientTransport({ command: process.execPath, args: [resolve('dist/src/mcp/main.js'), '--db', db,
      '--session', first, '--session', second, '--review', review, '--query-units', '26', '--result-bytes', '16384'], stderr: 'pipe' }));
    const bad = await client.callTool({ name: 'wie_brief', arguments: { sessionIds: [outside] } });
    assert.equal((bad.structuredContent as { error: { code: string } }).error.code, 'SESSION_DENIED');
    const result = await client.callTool({ name: 'wie_brief', arguments: { sessionIds: [first, second], maxBytes: 3100 } });
    assert.ok(!result.isError, JSON.stringify(result));
    const output = Buffer.byteLength(JSON.stringify(result));
    assert.ok(output <= 8192);
    assert.doesNotMatch(JSON.stringify(result), /private-origin|WIE_UNTRUSTED|lab_privacy_secret|719231/);
    const data = result.structuredContent as { summary: typeof draft.value.brief;
      connectionBudget: { queryUnitsRemaining: number; resultBytesRemaining: number } };
    const brief = data.summary;
    assert.ok(Buffer.byteLength(JSON.stringify(brief)) <= 3100);
    const sections = brief.groups.map(group => group.section);
    assert.ok(brief.groups.some(group => group.section === 'changes' &&
      JSON.stringify(group.data).includes('"types":{"before":["number"],"after":["string"]}')));
    assert.doesNotMatch(JSON.stringify(brief), /standard/);
    for (const section of ['security', 'changes', 'javascript', 'approved']) assert.ok(sections.includes(section), section);
    for (const id of [json, jsonAfter, script, html]) assert.ok(JSON.stringify(brief).includes(id), id);
    const limits = data.connectionBudget;
    assert.equal(limits.queryUnitsRemaining, 2);
    assert.ok(limits.resultBytesRemaining > 0 && limits.resultBytesRemaining < 16_384);
    const evidence = await client.callTool({ name: 'wie_evidence', arguments: { sessionId: first, evidenceId: json } });
    assert.ok(JSON.stringify(evidence).includes('locally_approved_scalar'));
    const secondBrief = await client.callTool({ name: 'wie_brief', arguments: { sessionIds: [first, second], maxItems: 1 } });
    assert.equal((secondBrief.structuredContent as { error: { code: string } }).error.code, 'QUERY_BUDGET');
    await client.close();
    const small = new Client({ name: 'wie-output-budget-verification', version: '1.0.0' });
    try {
      await small.connect(new StdioClientTransport({ command: process.execPath, args: [resolve('dist/src/mcp/main.js'), '--db', db,
        '--session', first, '--session', second, '--review', review, '--result-bytes', '8192'], stderr: 'pipe' }));
      const args = { name: 'wie_brief', arguments: { sessionIds: [first, second] } };
      assert.ok(!(await small.callTool(args)).isError);
      const exhausted = await small.callTool(args);
      assert.equal((exhausted.structuredContent as { error: { code: string } }).error.code, 'QUERY_BUDGET');
    } finally { await small.close(); }
    assert.deepEqual(await readFile(db), bytes);
  } finally {
    await client.close();
    await service.shutdown();
    await rm(root, { recursive: true, force: true });
  }
});
