import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import type { CDPSession } from 'playwright';
import { analyzeScript } from '../src/analysis/javascript.js';
import { scriptBudgets } from '../src/analysis/javascript-ast.js';
import { evaluateSecurity, type SecurityRuleId } from '../src/analysis/security.js';
import { captureBudgets } from '../src/capture/budgets.js';
import { observeHttp } from '../src/capture/http.js';
import { projectResponsePolicies } from '../src/capture/response-policies.js';
import { CaptureWriter } from '../src/capture/writer.js';
import { captureStats, evidenceId, type RawEvidence } from '../src/model.js';
import { redactEvidence } from '../src/redaction/sanitize.js';
import { makeReport } from '../src/reporting/report.js';
import { EvidenceStore } from '../src/storage/evidence-store.js';
import { migration2, migration3, schema } from '../src/storage/schema.js';

const origin = 'https://passive.example.test';
type RuleInput = Parameters<typeof evaluateSecurity>[0];
const doc: RuleInput = {
  type: 'http', url: origin + '/document', endpoint: null, status: 200, method: 'GET', mime: 'text/html',
  resource: 'Document', state: 'captured', delivery: 'network', policies: projectResponsePolicies({}),
  redactions: { url: 0, fields: 0, text: 0, depth: 0, malformed: 0 }, fieldsLimited: false, redactedCredentialFields: false,
};
const rules = (overrides: Partial<RuleInput> = {}) =>
  evaluateSecurity({ ...doc, ...overrides }).findings.map(result => result.ruleId);

test('projects only security policy facts and represents missing, invalid and unavailable values', () => {
  const sentinel = 'wie_fake_auth_material_7931';
  const policies = projectResponsePolicies({
    'Content-Security-Policy': "default-src 'self'; script-src 'unsafe-inline' 'nonce-" + sentinel +
      "'; frame-ancestors 'self'; report-uri https://" + sentinel + ".invalid/",
    'Content-Security-Policy-Report-Only': 'script-src *',
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'SAMEORIGIN',
    'Referrer-Policy': 'unsafe-url, made-up, no-referrer',
    'Cache-Control': 'private="' + sentinel + ', custom", public, max-age=0, s-maxage="60"',
    'Set-Cookie': 'session_' + sentinel + '=' + sentinel + '; Expires=Wed, 09 Jun 2038 10:18:14 GMT; Secure;' +
      ' HttpOnly; SameSite=Strict; Domain=' + sentinel + '.invalid; Partitioned\nlocale=' + sentinel + '; SameSite=Lax',
    'Authorization': 'Bearer ' + sentinel,
    'Authentication-Info': sentinel,
    'Unrestricted-Header': sentinel,
  });
  assert.deepEqual(policies.csp, [{ script: 'restricted', framing: 'restricted' }]);
  assert.deepEqual(policies.cspReportOnly, [{ script: 'restricted', framing: 'unspecified' }]);
  assert.deepEqual(policies.hsts, { maxAge: 'positive', includeSubDomains: true });
  assert.equal(policies.referrer, 'no-referrer');
  assert.deepEqual(policies.cache, { public: true, private: false, noStore: false, noCache: false,
    maxAge: 'zero', sharedMaxAge: 'positive' });
  assert.deepEqual(policies.cookies, { partial: false, entries: [
    { credentialLike: true, secure: true, httpOnly: true, sameSite: 'strict', domainScoped: true, partitioned: true },
    { credentialLike: false, secure: false, httpOnly: false, sameSite: 'lax', domainScoped: false, partitioned: false },
  ] });
  assert.doesNotMatch(JSON.stringify(policies), new RegExp(sentinel));
  assert.equal(projectResponsePolicies({}).cookies, 'absent');
  assert.equal(projectResponsePolicies(undefined).csp, 'unavailable');
  assert.equal(projectResponsePolicies({}, { missingUnavailable: true }).frameOptions, 'unavailable');
  assert.equal(projectResponsePolicies({ 'Set-Cookie': 'a=1, b=2; Secure' }).cookies, 'invalid');
  assert.equal(projectResponsePolicies({ 'Set-Cookie': 'a=' + 'x'.repeat(8192) }).cookies, 'unavailable');
  assert.equal(projectResponsePolicies({ 'Strict-Transport-Security': 'max-age=0; max-age=1' }).hsts, 'invalid');
});

test('applies rules in response, resource and transport context and suppresses weak inferences', () => {
  assert.deepEqual(rules(), ['http.csp.missing', 'http.framing.unspecified', 'http.hsts.missing']);
  assert.deepEqual(rules({ policies: null }), []);
  assert.deepEqual(rules({ policies: projectResponsePolicies(undefined) }), []);
  assert.deepEqual(rules({ resource: 'Fetch', mime: 'application/json' }), []);
  assert.deepEqual(rules({ mime: 'application/json' }), []);
  assert.deepEqual(rules({ status: 302 }), []);
  assert.deepEqual(rules({ status: 304, resource: 'Script' }), []);
  assert.deepEqual(rules({ method: 'HEAD' }), []);
  assert.deepEqual(rules({ resource: 'Script' }), ['http.nosniff.missing']);
  assert.deepEqual(rules({ resource: 'stylesheet', policies: projectResponsePolicies({ 'X-Content-Type-Options': 'nosniff' }) }), []);
  assert.ok(!rules({ url: 'http://passive.example.test/document' }).includes('http.hsts.missing'));
  assert.ok(!rules({ url: 'https://127.0.0.1/document' }).includes('http.hsts.missing'));
  assert.ok(!rules({ delivery: 'service_worker' }).includes('http.hsts.missing'));
  const safe = {
    'Content-Security-Policy': "script-src 'unsafe-inline'; frame-ancestors *, default-src 'self'; frame-ancestors 'self'",
    'Strict-Transport-Security': 'max-age=40', 'Referrer-Policy': 'unsafe-url, strict-origin-when-cross-origin',
    'Set-Cookie': 'prefs=1; SameSite=Lax\nsession=2; Secure; HttpOnly; SameSite=Strict',
  };
  assert.deepEqual(rules({ policies: projectResponsePolicies(safe) }), []);
  assert.deepEqual(rules({ policies: projectResponsePolicies({
    ...safe, 'Content-Security-Policy': "script-src 'unsafe-inline'; frame-ancestors *",
    'X-Frame-Options': 'DENY', 'Strict-Transport-Security': 'max-age=0', 'Referrer-Policy': 'unsafe-url',
  }) }), ['http.csp.inline', 'http.framing.unspecified', 'http.referrer.full_url', 'http.hsts.disabled']);
  assert.deepEqual(rules({ policies: projectResponsePolicies({
    ...safe, 'Content-Security-Policy': "script-src 'unsafe-inline'; script-src-elem 'self'; frame-ancestors 'none'",
  }) }), []);
  assert.deepEqual(rules({ policies: projectResponsePolicies({
    ...safe, 'Content-Security-Policy': "script-src 'unsafe-inline'; sandbox; frame-ancestors 'none'",
  }) }), []);
  assert.deepEqual(rules({ url: 'http://passive.example.test/api', resource: 'XHR', redactedCredentialFields: true,
    policies: projectResponsePolicies({ 'Cache-Control': 'public, s-maxage=60' }),
  }), ['privacy.sensitive.body', 'privacy.sensitive.cleartext', 'privacy.cache.shared_sensitive']);
  assert.deepEqual(rules({ url: 'http://passive.example.test/api', resource: 'XHR', delivery: 'disk_cache',
    redactedCredentialFields: true }), ['privacy.sensitive.body']);
  assert.deepEqual(rules({ url: 'http://passive.example.test/api', status: 307, state: 'redirect',
    redactions: { ...doc.redactions!, sensitiveUrl: 1 } }), ['privacy.sensitive.url']);
  for (const directives of ['public, private', 'public, no-store', 'public, no-cache', 'public, s-maxage=0', 'max-age=600']) {
    assert.deepEqual(rules({ resource: 'Fetch', redactedCredentialFields: true,
      policies: projectResponsePolicies({ 'Cache-Control': directives }) }), ['privacy.sensitive.body']);
  }
  const cache = projectResponsePolicies({ 'Cache-Control': 'public' });
  assert.deepEqual(rules({ resource: 'Fetch', redactions: { url: 1, text: 5, fields: 0, depth: 0, malformed: 0 },
    policies: cache }), []);
  assert.deepEqual(evaluateSecurity({ ...doc, policies: null }).issues, ['HTTP_POLICIES_UNAVAILABLE']);
  assert.deepEqual(evaluateSecurity({ ...doc, status: null, policies: null }).issues, ['HTTP_RESPONSE_UNOBSERVED']);
});

const evidence = (overrides: Partial<RawEvidence> = {}): RawEvidence => ({
  type: 'http', id: evidenceId(), time: '2026-01-01T00:00:00Z', status: 200, method: 'GET', url: origin + '/api',
  resource: 'Fetch', mime: 'application/json', state: 'captured', delivery: 'network', body: '{}',
  ...overrides,
});

test('matches cookie extra info on either side of the response event and isolates redirects', () => {
  const store = new EvidenceStore(':memory:');
  const id = store.startSession([origin], 1024);
  const client = new EventEmitter();
  const writer = new CaptureWriter(new Set([origin]), captureBudgets(), item => store.recordDetailed(id, item),
    error => { throw error; });
  const capture = observeHttp(client as unknown as CDPSession, writer, 'page', () => undefined);
  const request = (requestId: string, url: string, redirectUrl?: string) =>
    client.emit('Network.requestWillBeSent', {
      requestId, request: { url, method: 'GET' }, type: 'Fetch', wallTime: 1736000000,
      ...(redirectUrl ? { redirectResponse: { url: redirectUrl, status: 302, mimeType: 'text/html', headers: {} } } : {}),
    });
  const response = (requestId: string, url: string) => client.emit('Network.responseReceived', {
    requestId, hasExtraInfo: true, type: 'Fetch',
    response: { url, status: 200, mimeType: 'application/json', headers: { 'content-length': '0' } },
  });
  const extra = (requestId: string, statusCode: number) => client.emit('Network.responseReceivedExtraInfo', {
    requestId, statusCode, headers: { 'Set-Cookie': 'session=unit_fixture_value; HttpOnly' },
  });
  try {
    for (const before of [true, false]) {
      const key = before ? 'before' : 'after';
      const url = origin + '/' + key;
      request(key, url);
      if (before) extra(key, 200);
      response(key, url);
      if (!before) extra(key, 200);
      client.emit('Network.loadingFinished', { requestId: key });
      const cookies = store.search({ url })[0]?.response_policies?.cookies;
      assert.ok(typeof cookies === 'object' && cookies.entries[0]?.httpOnly);
    }
    const excluded = 'https://excluded.example.test/redirect';
    const inbound = origin + '/redirected';
    request('redirect', excluded);
    extra('redirect', 302);
    request('redirect', inbound, excluded);
    extra('redirect', 200);
    response('redirect', inbound);
    client.emit('Network.loadingFinished', { requestId: 'redirect' });
    assert.equal(store.search({ url: inbound })[0]?.response_policies?.cookies, 'unavailable');
    assert.equal(store.search({ url: excluded }).length, 0);
  } finally {
    capture.stop();
    store.close();
  }
});

test('enforces script budgets and retains later structure while counting discarded observations', () => {
  const later = analyzeScript('let a=1;let b=2;let c=3;function review(){return 1}', { observations: 2 });
  assert.deepEqual(later.issues, ['JS_OBSERVATION_LIMIT']);
  assert.equal(later.omittedObservations, 3);
  assert.ok(later.observations.some(item => item.kind === 'function' && item.label === 'review'));
  const both = analyzeScript('let a=1;let b=2;let c=3;' + ';'.repeat(100), { analyzeNodes: 14, observations: 1 });
  assert.deepEqual(both.issues, ['JS_AST_LIMIT', 'JS_OBSERVATION_LIMIT']);
  assert.equal(both.omittedObservations, 2);
  assert.throws(() => captureBudgets({ scripts: { analyzeBytes: 4 * 1024 * 1024 + 1 } }), { code: 'INVALID_BUDGET' });
  assert.throws(() => scriptBudgets({ runBytes: 200 }), { code: 'INVALID_BUDGET' });
  const js = evidence({ url: origin + '/demo.js', mime: 'application/javascript', resource: 'Script',
    body: 'const apiKey="wie_fixture_budget_secret";let excessive=2;' });
  const checked = redactEvidence(js, scriptBudgets({ sanitizeNodes: 3 })).evidence;
  assert.equal(checked.failure, 'JS_SANITIZE_NODE_LIMIT');
  assert.equal(checked.body, undefined);
  assert.equal(redactEvidence(js, scriptBudgets({ sanitizeBytes: 16 })).evidence.failure, 'JS_SANITIZE_BYTES');
  const reportOnly = redactEvidence({ ...js, body: '/* comment */ const ordinary=1;' });
  assert.equal(reportOnly.diagnostics.text, 1);
  assert.equal(reportOnly.diagnostics.sensitiveText, undefined);
  const store = new EvidenceStore(':memory:');
  try {
    const config = captureBudgets({ scripts: { sanitizeBytes: 128, analyzeBytes: 128, runBytes: 128, observations: 1 } });
    const session = store.startSession([origin], 1024, config);
    const source = 'let a=1;let b=2;function grand(){return 1}' + ' '.repeat(45);
    store.record(session, { ...js, body: source });
    store.record(session, { ...js, id: evidenceId(), body: source });
    const first = store.javascript.analyze(session);
    assert.equal(first.runBytesLimited, true);
    assert.equal(first.pending, 1);
    assert.equal(store.javascript.search(session).issues[0]?.omittedObservations, 3);
    assert.equal(store.javascript.analyze(session).reusedInputs, 1);
    const other = store.startSession([origin], 1024);
    store.record(other, { ...js, id: evidenceId(), body: source });
    assert.equal(store.javascript.analyze(other).newInputs, 1);
    assert.ok(store.javascript.search(other).observations.length > 1);
  } finally { store.close(); }
});

test('indexes findings incrementally, deduplicates witnesses and keeps authentication material out of exports', () => {
  const directory = mkdtempSync(join(tmpdir(), 'wie-passive-'));
  const file = join(directory, 'evidence.sqlite');
  const store = new EvidenceStore(file);
  const cli = (...args: string[]) => execFileSync(process.execPath, ['dist/src/cli/main.js', ...args, '--db', file],
    { encoding: 'utf8', env: { ...process.env, NODE_NO_WARNINGS: '1' } });
  const secret = 'wie_synthetic_auth_613789';
  let closed = false;
  try {
    const id = store.startSession([origin], 8192);
    const other = store.startSession([origin], 8192);
    const witnesses = Array.from({ length: 16 }, () => evidence({
      url: origin + '/api?access_token=' + secret, body: JSON.stringify({ password: secret }),
      responsePolicies: projectResponsePolicies({
        'Cache-Control': 'public, s-maxage=60', 'Set-Cookie': 'session=' + secret + '; SameSite=Lax; Secure; HttpOnly',
        'Authentication-Info': secret, 'X-Evidence-Noise': secret,
      }),
    }));
    for (const witness of witnesses) store.record(id, witness);
    const noMetadata = evidence({ url: origin + '/private' });
    const missingPolicy = evidence({ url: origin + '/landing', mime: 'text/html', resource: 'Document',
      body: '<p>Test</p>', responsePolicies: projectResponsePolicies({}) });
    store.record(id, noMetadata);
    store.record(id, missingPolicy);
    const outsideSession = evidence({ url: origin + '/elsewhere' });
    store.record(other, outsideSession);
    store.finishSession(id, 'complete', captureStats());
    const session = store.session(id);
    const job = JSON.parse(cli('security-analyze', '--session', id, '--max-evidence', '1')) as ReturnType<typeof store.security.analyze>;
    assert.equal(job.processedNow, 1);
    assert.equal(job.pending, 17);
    assert.equal(job.findingsAdded, 3);
    assert.equal(store.security.analyze(session).pending, 0);
    assert.equal(store.security.analyze(session).processedNow, 0);
    const first = store.security.search(session, { limit: 1 });
    assert.ok(first.nextCursor);
    const remaining = store.security.search(session, { after: first.nextCursor });
    assert.equal(remaining.findings.length, 5);
    assert.equal(remaining.nextCursor, null);
    assert.equal(remaining.incomplete, true);
    assert.deepEqual(remaining.issues, [{ code: 'HTTP_POLICIES_UNAVAILABLE', evidence: 1 }]);
    const { id: last } = witnesses.at(-1)!;
    const query = JSON.parse(cli('security-findings', '--session', id, '--id', last, '--rule', 'privacy.cache.shared_sensitive')) as ReturnType<typeof store.security.search>;
    const [finding] = query.findings;
    assert.ok(finding);
    assert.equal(finding.evidenceCount, 16);
    assert.equal(finding.evidenceIds.length, 12);
    assert.equal(finding.evidenceIds[0], last);
    assert.equal(finding.classification, 'contextual_risk');
    assert.equal(finding.laboratoryEvidenceIds.length, 0);
    assert.ok(finding.remediation && finding.explanation && finding.limitations);
    assert.equal(store.security.search(session, { id: noMetadata.id }).findings.length, 0);
    assert.throws(() => store.security.search(session, { id: outsideSession.id }), { code: 'EVIDENCE_NOT_FOUND' });
    const report = makeReport(store, id);
    assert.match(report, /Seguridad y privacidad pasivas/);
    assert.match(report, /Cobertura incompleta/);
    assert.ok(report.includes(witnesses[0]!.id));
    assert.ok(![report, JSON.stringify(query), JSON.stringify(store.search({ id: last, includeBody: true }))]
      .some(output => output.includes(secret)));
    assert.equal(store.search({ query: secret }).length, 0);
    store.close();
    closed = true;
    assert.equal(readFileSync(file).includes(Buffer.from(secret)), false);
  } finally {
    if (!closed) store.close();
    rmSync(directory, { recursive: true, force: true });
  }
});

test('migrates version three with the original evidence and refreshes old JavaScript results on demand', () => {
  const directory = mkdtempSync(join(tmpdir(), 'wie-v3-'));
  const file = join(directory, 'legacy.sqlite');
  try {
    const db = new DatabaseSync(file);
    try {
      db.exec(schema);
      db.exec(migration2);
      db.exec(migration3);
      db.exec('PRAGMA user_version=3');
      db.prepare('INSERT INTO sessions(id,started_at,status,origins,body_limit) VALUES (?,?,?,?,?)')
        .run('legacy', '2026-01-01', 'complete', JSON.stringify([origin]), 4096);
      const body = 'function show(user) { if (user.isAdmin) { return true; } }';
      db.prepare([
        'INSERT INTO evidence(id,session_id,time,type,url,origin,method,mime,status,state,body,body_bytes,fields_limited,js_kind,redactions)',
        'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
      ].join(' ')).run('legacy-js', 'legacy', '2026-01-01', 'http', origin + '/legacy.js', origin, 'GET', 'application/javascript',
        200, 'captured', body, Buffer.byteLength(body), 0, 'script', JSON.stringify(doc.redactions));
      db.prepare('INSERT INTO js_inputs VALUES (?,?,?)').run('m3', JSON.stringify([
        { kind: 'function', label: 'show', line: 1, column: 1 },
      ]), '[]');
      db.prepare('INSERT INTO js_sources VALUES (?,?,?,?)').run('legacy-js', -1, 'm3', '[]');
    } finally { db.close(); }
    assert.throws(() => new EvidenceStore(file, true), { code: 'DB_MIGRATION_REQUIRED' });
    const migrated = new EvidenceStore(file);
    try {
      const session = migrated.session('legacy');
      assert.equal(migrated.search({ id: 'legacy-js' })[0]?.response_policies, null);
      const legacy = migrated.javascript.search(session.id);
      assert.equal(legacy.pending, 1);
      assert.equal(legacy.observations[0]?.label, 'show');
      assert.deepEqual(legacy.issues[0]?.codes, ['JS_ANALYSIS_REVISION_PENDING']);
      assert.equal(migrated.security.analyze(session).pending, 0);
      const findings = migrated.security.search(session, { id: 'legacy-js' });
      assert.deepEqual(findings.findings.map(entry => entry.ruleId), ['js.client.privilege_condition'] satisfies SecurityRuleId[]);
      assert.deepEqual(findings.findings[0]?.evidenceIds, ['legacy-js']);
      assert.deepEqual(findings.issues, [{ code: 'HTTP_POLICIES_UNAVAILABLE', evidence: 1 }]);
    } finally { migrated.close(); }
    const inspection = new DatabaseSync(file, { readOnly: true });
    try { assert.equal(inspection.prepare('PRAGMA user_version').get()?.user_version, 4); }
    finally { inspection.close(); }
  } finally { rmSync(directory, { recursive: true, force: true }); }
});
