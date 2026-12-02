import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { compareSessions } from '../src/analysis/difference.js';
import { inventory } from '../src/analysis/intelligence.js';
import { analyzeScript } from '../src/analysis/javascript.js';
import { defaultScriptBudgets, parseScript, visitAst } from '../src/analysis/javascript-ast.js';
import { analyzeJson } from '../src/analysis/structure.js';
import { bodyBytes, captureBudgets } from '../src/capture/budgets.js';
import { captureStats, evidenceId, type RawEvidence } from '../src/model.js';
import { redactEvidence } from '../src/redaction/sanitize.js';
import { makeReport } from '../src/reporting/report.js';
import { EvidenceStore } from '../src/storage/evidence-store.js';
import { migration2, schema } from '../src/storage/schema.js';

const origin = 'http://127.0.0.1:12345';
const endpoint = 'GET ' + origin + '/api/data';
const fresh = (body: string, url = origin + '/api/data'): RawEvidence => ({
  id: evidenceId(), time: new Date().toISOString(), type: 'http', method: 'GET',
  url, status: 200, mime: 'application/json', state: 'captured', body,
});

test('resolves MIME and resource budgets and enforces logical storage atomically', () => {
  const budgets = captureBudgets({
    storageBytes: 600, defaultBodyBytes: 4096,
    resources: { Script: 20, Image: 0 }, mimes: { 'application/json': 100, '*+json': 180, 'text/*': 200 },
  });
  assert.equal(bodyBytes(budgets, 'Script', 'application/json'), 100);
  assert.equal(bodyBytes(budgets, 'Script', 'text/plain'), 20);
  assert.equal(bodyBytes(budgets, 'Fetch', 'application/vendor+json'), 180);
  assert.equal(bodyBytes(budgets, 'Fetch', 'text/plain'), 200);
  assert.equal(bodyBytes(budgets, 'Image', 'image/png'), 0);
  assert.equal(bodyBytes(captureBudgets({}, 2048), 'Script', 'application/json'), 2048);
  assert.throws(() => captureBudgets({ storageBytes: -1 }), { code: 'INVALID_BUDGET' });
  const store = new EvidenceStore(':memory:');
  try {
    const id = store.startSession([origin], 4096, budgets);
    const first = fresh('{"list":[1,2,3,4,5,6,7]}');
    const result = store.recordDetailed(id, first);
    assert.equal(result.reason, 'SESSION_STORAGE_BODY');
    assert.equal(result.stored, true);
    assert.equal(store.search({ id: first.id, includeBody: true })[0]?.body, null);
    const second = store.recordDetailed(id, fresh('{"x":"smaller"}'));
    assert.equal(second.stored, false);
    assert.equal(second.reason, 'SESSION_STORAGE_RECORD');
    assert.equal(store.session(id).storage_used, result.bytes);
    assert.ok(store.session(id).storage_used <= budgets.storageBytes);
  } finally { store.close(); }
});

test('distinguishes nested schema variants and groups canonical repeated bodies', () => {
  const mixed = analyzeJson([{ a: 1 }, { b: true }]);
  assert.notEqual(mixed.shape, analyzeJson([{ a: 1, b: true }, {}]).shape);
  assert.equal(mixed.shape, analyzeJson([{ b: false }, { a: 8 }, { a: 9 }]).shape);
  assert.equal(analyzeJson({ b: 1, a: true }).content, analyzeJson({ a: true, b: 1 }).content);
  assert.equal(analyzeJson({ token: '[REDACTED]' }).content, null);
  const tested = analyzeJson({ records: [{ id: 3 }, { id: 's' }, { id: 2 }] });
  const field = tested.fields.find(field => field.path === '$.records[].id');
  assert.deepEqual(field?.types, ['number', 'string']);
  assert.equal(field?.occurrences, 3);
  assert.equal(analyzeJson(Object.fromEntries(Array.from({ length: 1030 }, (_, n) => ['field' + n, n]))).limited, true);
});

test('reports structural changes with correct witnesses and separates partial capture', () => {
  const store = new EvidenceStore(':memory:');
  try {
    const a = store.startSession([origin], 4096);
    const b = store.startSession([origin], 4096);
    const c = store.startSession([origin], 4096);
    const old = fresh('{"config":{"tier":5,"obsolete":true,"stable":5},"catalog":{"items":[{"sku":"a"},{"sku":"b"}]}}');
    const unchanged = fresh('{"config":{"tier":5,"fresh":true,"stable":5}}');
    const next = fresh('{"config":{"tier":"pro","fresh":true,"stable":6}}');
    store.record(a, old);
    store.record(b, unchanged);
    store.record(b, next);
    const aOnly = fresh('{"value":1}', origin + '/a-only');
    const bOnly = fresh('{"value":1}', origin + '/b-only');
    store.record(a, aOnly);
    store.record(b, bOnly);
    store.record(c, { ...fresh(''), state: 'body_limit', failure: 'BODY_DECODED_BYTES' });
    store.finishSession(a, 'complete', captureStats());
    store.finishSession(b, 'complete', captureStats());
    store.finishSession(c, 'interrupted', captureStats());
    const diff = compareSessions(store, a, b);
    assert.ok(diff.entries.some(change => change.kind === 'endpoint_no_longer_observed' && change.before.includes(aOnly.id)));
    assert.ok(diff.entries.some(change => change.kind === 'endpoint_newly_observed' && change.after.includes(bOnly.id)));
    assert.ok(diff.entries.some(change => change.kind === 'property_added_to_sample' && change.path === '$.config.fresh'));
    assert.ok(diff.entries.some(change => change.kind === 'property_removed_from_sample' && change.path === '$.config.obsolete'));
    const tier = diff.entries.find(change => change.kind === 'data_type_changed' && change.path === '$.config.tier');
    assert.deepEqual(tier?.before, [old.id]);
    assert.deepEqual(tier?.after, [next.id]);
    assert.equal(tier?.configuration, true);
    assert.ok(diff.entries.some(change => change.kind === 'response_structure_changed' && change.endpoint === endpoint));
    assert.ok(diff.entries.some(change => change.kind === 'sanitized_value_changed' && change.path === '$.config.stable'));
    const partial = compareSessions(store, a, c);
    assert.ok(partial.entries.some(change => change.kind === 'json_comparison_unavailable' && change.certainty === 'coverage_uncertain'));
    assert.ok(!partial.entries.some(change => change.path?.startsWith('$.config')));
    assert.ok(partial.coverage.some(change => change.kind === 'session_status_changed'));
    const fields = inventory(store, a, endpoint).fields;
    assert.equal(fields.find(field => field.path === '$.catalog.items[].sku')?.occurrences, 2);
  } finally { store.close(); }
});

test('keeps pagination stable across appends and combines structural filters', () => {
  const store = new EvidenceStore(':memory:');
  try {
    const sessionId = store.startSession([origin], 4096);
    const rows = [fresh('{"id":1}'), fresh('{"id":"a"}'), fresh('{"id":2}')];
    for (const row of rows) store.record(sessionId, row);
    const first = store.searchPage({ sessionId, field: '$.id', kind: 'number', endpoint, limit: 1 });
    assert.equal(first.rows[0]?.id, rows[2]?.id);
    assert.ok(first.nextCursor);
    store.record(sessionId, fresh('{"id":3}'));
    const second = store.searchPage({ sessionId, field: '$.id', kind: 'number', endpoint, limit: 1, after: first.nextCursor });
    assert.equal(second.rows[0]?.id, rows[0]?.id);
    assert.equal(second.nextCursor, null);
    assert.equal(store.search({ endpoint, shape: first.rows[0]?.shape ?? '' }).length, 3);
  } finally { store.close(); }
});

test('redacts contextual authentication fields and keeps safe application data', () => {
  const raw = fresh(JSON.stringify({
    auth: { tokenCount: 737731, value: 'lab_phase2_secret_71' },
    descriptor: { 'Header-Name': 'Authorization', data: 'lab_phase2_secret_72' },
    metrics: { tokenCount: 40, sessionTimeout: 30, maxTokens: 160 },
    currency: { code: 'USD' }, token: 938374, opaque: 'glpat-lab_phase2_secret_73',
  }), origin + '/data?%2574oken=lab_phase2_secret_74');
  const { evidence, diagnostics } = redactEvidence(raw);
  assert.doesNotMatch(JSON.stringify(evidence), /lab_phase2_secret|737731|938374/);
  assert.match(evidence.body ?? '', /"tokenCount":40/);
  assert.match(evidence.body ?? '', /"sessionTimeout":30/);
  assert.match(evidence.body ?? '', /"code":"USD"/);
  assert.ok(diagnostics.fields >= 3 && diagnostics.url === 1 && diagnostics.text > 0);
  const plain = redactEvidence({ ...fresh('[INFO] useful application message'), mime: 'text/plain' });
  assert.equal(plain.evidence.body, '[INFO] useful application message');
});

test('stops JSON and AST traversal when the node budget is exhausted', () => {
  const values = Array<unknown>(140_000).fill(0);
  Object.defineProperty(values, 99_998, { get: () => assert.fail('JSON traversal read past the budget') });
  const input = { values, get later() { return assert.fail('JSON traversal resumed after exhaustion'); } };
  const structure = analyzeJson(input);
  assert.equal(structure.limited, true);
  assert.equal(structure.shape, null);
  assert.equal(structure.content, null);
  assert.equal(structure.fields.find(field => field.path === '$.values[]')?.occurrences, 99_998);
  assert.equal(analyzeJson(Array(99_999).fill(0)).limited, false);

  const ast = parseScript('let first=1;let later=2;');
  Object.defineProperty(ast.program.body, 1, { get: () => assert.fail('AST traversal read past the budget') });
  const visited: string[] = [];
  assert.equal(visitAst(ast, 6, node => { visited.push(node.type); }), false);
  assert.deepEqual(visited, ['File', 'Program', 'VariableDeclaration', 'VariableDeclarator', 'Identifier', 'NumericLiteral']);
  assert.deepEqual(analyzeScript(';'.repeat(50_001)).issues, ['JS_AST_LIMIT']);
});

test('indexes sanitized minified JavaScript incrementally and links captured witnesses', () => {
  const directory = mkdtempSync(join(tmpdir(), 'wie-js-'));
  const file = join(directory, 'evidence.sqlite');
  const store = new EvidenceStore(file);
  let closed = false;
  const cli = (...args: string[]) => execFileSync(process.execPath, ['dist/src/cli/main.js', ...args, '--db', file],
    { encoding: 'utf8', env: { ...process.env, NODE_NO_WARNINGS: '1' } });
  try {
    const scriptBytes = 3 * 1024 * 1024;
    const session = store.startSession([origin], scriptBytes, captureBudgets({
      resources: { Script: scriptBytes }, scripts: { sanitizeBytes: scriptBytes },
    }));
    const script = (body: string, name: string): RawEvidence => ({
      ...fresh(body, origin + '/' + name), mime: 'application/javascript', resource: 'Script',
    });
    const secret = 'wie_fixture_credential_87';
    const payload = fresh('{"catalog":{"price":8},"featureFlags":{"compare":true}}');
    const otherSession = store.startSession([origin], 4096);
    const externalWitness = fresh('{"catalog":{"price":16}}');
    store.record(otherSession, externalWitness);
    store.record(session, payload);
    const code = "import widget from './widget.js';fetch('/api/data?token=" + secret + "');" +
      'const featureFlags={compare:true};let sessionTimeout=30;sessionTimeout=45;' +
      'export function total(payload,unrelated){const price=payload.catalog.price;' +
      'return payload.catalog.price>=10?payload.catalog.price*2:unrelated.price}' +
      'const a="' + secret + '",b=a;const descriptor={"Header-Name":"Authorization",data:b};' +
      'const pwd="' + secret + '";const headers=new Headers([["Authorization","' + secret + '"]]);' +
      '\n//# sourceMappingURL=bundle.js.map';
    const generated = script(code, 'bundle.js');
    const duplicate = script(code, 'copy.js');
    const malformed = script('const password="' + secret, 'malformed.js');
    const oversized = script('/*' + 'x'.repeat(defaultScriptBudgets.analyzeBytes) + '*/', 'oversized.js');
    const captureOmitted = { ...script('', 'uncaptured.js'), state: 'body_limit' as const, failure: 'BODY_UTF8_BYTES' };
    const map = fresh(JSON.stringify({ version: 3, mappings: '', sources: [secret + '.js', 'missing.js'],
      sourcesContent: ['const settings={bannerEnabled:true};const apiKey="' + secret + '";', null] }), origin + '/bundle.js.map');
    const indexed = fresh(JSON.stringify({ version: 3, sections: [] }), origin + '/indexed.js.map');
    const inline = script('const inline=true;\n//# sourceMappingURL=data:application/json;base64,' + secret, 'inline.js');
    const missingMap = script('let declared=1;\n//# sourceMappingURL=missing.js.map', 'unmapped.js');
    for (const input of [generated, duplicate, malformed, oversized, captureOmitted, map, indexed, inline, missingMap]) {
      store.record(session, input);
    }
    store.finishSession(session, 'complete', captureStats());
    assert.match(store.search({ id: generated.id, includeBody: true })[0]?.body ?? '', /sessionTimeout=30;sessionTimeout=45/);
    assert.equal(store.search({ id: malformed.id, includeBody: true })[0]?.body, null);
    assert.equal(store.search({ query: secret }).length, 0);
    const first = JSON.parse(cli('js-analyze', '--session', session, '--max-scripts', '1')) as ReturnType<typeof store.javascript.analyze>;
    assert.equal(first.newEvidence, 1);
    assert.equal(first.pending, 8);
    const rest = store.javascript.analyze(session);
    assert.equal(rest.reusedInputs, 1);
    assert.equal(rest.pending, 0);
    assert.equal(store.javascript.analyze(session).newEvidence, 0);
    const result = store.javascript.search(session, { limit: 250 });
    assert.doesNotMatch(JSON.stringify(result), new RegExp(secret));
    const find = (kind: string, text: string, id = generated.id) =>
      result.observations.find(entry => entry.evidenceId === id && entry.kind === kind && entry.label.includes(text));
    for (const [kind, label] of [
      ['function', 'total'], ['module', './widget.js'], ['binding', 'payload'], ['condition', 'payload.catalog.price'],
      ['comparison', '>='], ['arithmetic', '*'], ['data_flow', 'payload.catalog.price → price'],
      ['config_object', 'featureFlags'], ['feature_flag', 'compare = true'],
    ]) {
      assert.ok(find(kind ?? '', label ?? ''), kind + ' · ' + label);
    }
    assert.equal(find('property', 'payload.catalog.price')?.confidence, 'direct_ast');
    assert.equal(find('property', 'payload.catalog.price')?.line, 1);
    assert.ok((find('property', 'payload.catalog.price')?.column ?? 0) > 0);
    assert.deepEqual(find('property', 'payload.catalog.price')?.links, [
      { evidenceId: payload.id, kind: 'json_path', match: '$.catalog.price', confidence: 'heuristic' },
    ]);
    assert.deepEqual(find('property', 'unrelated.price')?.links, [
      { evidenceId: payload.id, kind: 'json_name', match: '$.catalog.price', confidence: 'heuristic' },
    ]);
    assert.deepEqual(find('endpoint_literal', '/api/data')?.links, [
      { evidenceId: payload.id, kind: 'endpoint_path', match: endpoint, confidence: 'heuristic' },
    ]);
    assert.equal(find('source_map', '/bundle.js.map')?.links[0]?.evidenceId, map.id);
    assert.deepEqual(find('source_map', '/missing.js.map', missingMap.id)?.issues,
      ['JS_INPUT_ALTERED', 'SOURCEMAP_NOT_CAPTURED']);
    assert.equal(find('feature_flag', 'bannerEnabled = true', map.id)?.sourceIndex, 0);
    const issues = (id: string, sourceIndex: number | null = null) =>
      result.issues.find(issue => issue.evidenceId === id && issue.sourceIndex === sourceIndex)?.codes;
    assert.deepEqual(issues(malformed.id), ['JS_PARSE_FAILED']);
    assert.ok(issues(oversized.id)?.includes('JS_ANALYSIS_BYTES'));
    assert.deepEqual(issues(captureOmitted.id), ['BODY_UTF8_BYTES']);
    assert.deepEqual(issues(indexed.id), ['SOURCEMAP_UNSUPPORTED']);
    assert.ok(issues(inline.id)?.includes('SOURCEMAP_REFERENCE_UNSUPPORTED'));
    assert.deepEqual(issues(map.id, 1), ['SOURCE_CONTENT_MISSING']);
    assert.ok(issues(generated.id)?.includes('JS_INPUT_ALTERED'));
    const searched = JSON.parse(cli('js-search', '--session', session, '--id', generated.id,
      '--kind', 'property', '--query', 'unrelated.price')) as typeof result;
    assert.equal(searched.observations.length, 1);
    assert.equal(searched.observations[0]?.links[0]?.confidence, 'heuristic');
    const report = makeReport(store, session);
    assert.match(report, /Inteligencia de JavaScript/);
    assert.ok(report.includes(generated.id) && report.includes(payload.id));
    assert.doesNotMatch(report, new RegExp(secret));
    const inspection = new DatabaseSync(file, { readOnly: true });
    try {
      assert.equal(inspection.prepare('SELECT count(*) AS total FROM js_inputs').get()?.total, rest.newInputs + first.newInputs);
    } finally { inspection.close(); }
    store.close();
    closed = true;
    assert.equal(readFileSync(file).includes(Buffer.from(secret)), false);
  } finally {
    if (!closed) store.close();
    rmSync(directory, { recursive: true, force: true });
  }
});

test('migrates v2 scripts while retaining IDs and marking legacy redaction', () => {
  const directory = mkdtempSync(join(tmpdir(), 'wie-js-v2-'));
  const file = join(directory, 'evidence.sqlite');
  try {
    const legacy = new DatabaseSync(file);
    const secret = 'wie_legacy_js_credential_21';
    try {
      legacy.exec(schema);
      legacy.exec(migration2);
      legacy.exec('PRAGMA user_version=2');
      legacy.prepare('INSERT INTO sessions(id,started_at,status,origins,body_limit) VALUES (?,?,?,?,?)')
        .run('legacy', '2026-01-01', 'complete', JSON.stringify([origin]), 4096);
      const source = 'let sessionTimeout="[REDACTED]"; const password="' + secret + '"; const flags={beta:true};';
      legacy.prepare([
        'INSERT INTO evidence(id,session_id,time,type,url,origin,method,mime,state,body,body_bytes,fields_limited,redactions)',
        'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
      ].join(' ')).run('legacy-js', 'legacy', '2026-01-01', 'http', origin + '/legacy.js', origin, 'GET',
        'application/javascript', 'captured', source, source.length, 0, '{"text":1}');
    } finally { legacy.close(); }
    const updated = new EvidenceStore(file);
    try {
      assert.equal(updated.search({ query: secret }).length, 0);
      assert.doesNotMatch(updated.search({ id: 'legacy-js', includeBody: true })[0]?.body ?? '', new RegExp(secret));
      assert.equal(updated.javascript.analyze('legacy').processed, 1);
      assert.deepEqual(updated.javascript.search('legacy').issues[0]?.codes, ['JS_LEGACY_REDACTION', 'JS_INPUT_ALTERED']);
    } finally { updated.close(); }
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

test('migrates a v1 SQLite database in place with evidence IDs and rebuilt indexes', () => {
  const directory = mkdtempSync(join(tmpdir(), 'wie-migrate-'));
  const file = join(directory, 'legacy.sqlite');
  try {
    const db = new DatabaseSync(file);
    db.exec(schema);
    db.exec('PRAGMA user_version=1');
    db.prepare('INSERT INTO sessions(id,started_at,status,origins,body_limit) VALUES (?,?,?,?,?)')
      .run('legacy', '2026-12-01', 'complete', JSON.stringify([origin]), 4096);
    const old = fresh('{"descriptor":{"Header-Name":"Authorization","data":"lab_migration_secret_81"},"number":14}');
    db.prepare([
      'INSERT INTO evidence(id,session_id,time,type,url,origin,status,method,mime,state,body,fields_limited)',
      'VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
    ].join(' ')).run(old.id, 'legacy', old.time, old.type, old.url, origin, 200, 'GET', 'application/json', 'captured', old.body ?? '', 0);
    db.close();
    assert.throws(() => new EvidenceStore(file, true), { code: 'DB_MIGRATION_REQUIRED' });
    const migrated = new EvidenceStore(file);
    assert.equal(migrated.search({ id: old.id, endpoint, field: '$.number', kind: 'number' })[0]?.id, old.id);
    assert.equal(migrated.search({ query: 'lab_migration_secret_81' }).length, 0);
    assert.doesNotMatch(migrated.search({ id: old.id, includeBody: true })[0]?.body ?? '', /lab_migration_secret_81/);
    assert.ok(migrated.session('legacy').storage_used > 0);
    migrated.close();
    const reopened = new EvidenceStore(file, true);
    assert.equal(reopened.search({ id: old.id }).length, 1);
    reopened.close();
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

test('recovers committed rows after an exited owner and protects an active session', () => {
  const directory = mkdtempSync(join(tmpdir(), 'wie-recovery-'));
  const file = join(directory, 'capture.sqlite');
  try {
    const child = [
      "import {EvidenceStore} from './dist/src/storage/evidence-store.js';",
      'const store = new EvidenceStore(process.argv[1]);',
      'const id=store.startSession([process.argv[2]],4096);',
      "store.record(id,{id:'retained',time:'2026-12-02',type:'http',url:process.argv[2]+'/pending',state:'interrupted',failure:'REQUEST_OPEN_AT_SHUTDOWN'});",
      'process.stdout.write(id, () => process.exit(0));',
    ].join('\n');
    const abandoned = execFileSync(process.execPath, ['--input-type=module', '-e', child, file, origin], { encoding: 'utf8' });
    const store = new EvidenceStore(file);
    try {
      const active = store.startSession([origin], 4096);
      assert.throws(() => store.recover(active), { code: 'SESSION_ACTIVE' });
      const recovered = store.recover(abandoned);
      assert.equal(recovered.status, 'interrupted');
      assert.equal(recovered.stats?.stopReason, 'recovered');
      assert.equal(recovered.stats?.captured, 1);
      assert.equal(recovered.stats?.omissions?.REQUEST_OPEN_AT_SHUTDOWN, 1);
      assert.equal(store.search({ sessionId: abandoned })[0]?.id, 'retained');
      assert.throws(() => store.recover(abandoned), { code: 'SESSION_CLOSED' });
    } finally { store.close(); }
  } finally { rmSync(directory, { recursive: true, force: true }); }
});
