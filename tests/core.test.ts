import assert from 'node:assert/strict';
import { test } from 'node:test';
import { jsonFields } from '../src/analysis/json-fields.js';
import { allowedOrigins, networkOrigin } from '../src/capture/scope.js';
import { captureStats, evidenceId, type RawEvidence } from '../src/model.js';
import { sanitizeEvidence, sanitizeUrl } from '../src/redaction/sanitize.js';
import { makeReport } from '../src/reporting/report.js';
import { EvidenceStore } from '../src/storage/evidence-store.js';

const origin = 'http://127.0.0.1:4173';

function record(overrides: Partial<RawEvidence> = {}): RawEvidence {
  return {
    id: evidenceId(), time: '2026-12-02T00:00:00.000Z', type: 'http', url: origin + '/research',
    mime: 'application/json', state: 'captured', ...overrides,
  };
}

test('validates explicit origins and matches schemes and ports', () => {
  assert.deepEqual([...allowedOrigins(['HTTPS://EXAMPLE.test:443/'], 'https://example.test/path')], ['https://example.test']);
  assert.equal(networkOrigin('wss://example.test:8443/something'), 'https://example.test:8443');
  assert.equal(networkOrigin('data:text/plain,ignored'), undefined);
  assert.throws(() => allowedOrigins(['https://example.test:8443'], 'https://example.test'), { code: 'OUT_OF_SCOPE' });
  assert.throws(() => allowedOrigins([origin + '/research'], origin), { code: 'INVALID_ORIGIN' });
  assert.throws(() => allowedOrigins([origin], 'http://user:private@127.0.0.1:4173/'), { code: 'INVALID_URL' });
});

test('redacts URLs, JSON and embedded markup before handing them to the store', () => {
  const url = new URL(sanitizeUrl('https://user:private@example.test/tokens/token/SENSITIVE?%74oken=secret-1&view=open#fragment'));
  assert.equal(url.username, '');
  assert.equal(url.password, '');
  assert.equal(url.hash, '');
  assert.equal(url.searchParams.get('token'), '[REDACTED]');
  assert.equal(url.searchParams.get('view'), 'open');
  assert.ok(!url.href.includes('SENSITIVE'));

  const json = sanitizeEvidence(record({ body: String.raw`{
    "x":[{"\u0070assword":"lit secret"}, {"session_id":"secret-2"}],
    "header":{"name":"Cookie","value":"secret-3"},
    "more":[["Authorization","secret-4"],["other","useful"],["X","Bearer secret-5"]],
    "link":"https://user:secret-6@example.test/path?access_token=secret-7",
    "keyName":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.YWJj",
    "__proto__":{"csrf":"secret-8"}
  }` })).body;
  assert.ok(json);
  assert.doesNotMatch(json, /lit secret|secret-\d|eyJhbGci/);
  assert.deepEqual((JSON.parse(json) as { x: unknown }).x, [{ password: '[REDACTED]' }, { session_id: '[REDACTED]' }]);
  assert.match(json, /useful/);
  const html = sanitizeEvidence(record({
    mime: 'text/html',
    body: "<input value='html-pass' name='password'><meta content=html-csrf id=public name=csrf-token>" +
      "<input type=hidden name=plain value='html-hidden'><input type=password value=html-anonymous>" +
      "<a href='/next?view=public&amp;token=html-token'>visible</a>",
  })).body ?? '';
  assert.doesNotMatch(html, /html-pass|html-csrf|html-token|html-hidden|html-anonymous/);
  assert.match(html, /view=public/);
  assert.match(html, /visible/);
  const invalid = sanitizeEvidence(record({ body: '{"password":"malformed secret",' }));
  assert.equal(invalid.state, 'invalid_json');
  assert.equal(invalid.body, undefined);
});

test('extracts indexed paths from arrays and bounds large JSON field sets', () => {
  assert.deepEqual(jsonFields({ records: [{ sku: 'A' }, { 'name.with.dot': 'B' }] }).paths,
    ['$', '$.records', '$.records[]', '$.records[].sku', '$.records[]["name.with.dot"]']);
  const result = jsonFields(Object.fromEntries(Array.from({ length: 400 }, (_, i) => ['field' + i, i])));
  assert.equal(result.paths.length, 256);
  assert.equal(result.limited, true);
});

test('combines search indexes, preserves evidence IDs and escapes report input', () => {
  const store = new EvidenceStore(':memory:');
  try {
    const first = store.startSession([origin], 4096);
    const other = store.startSession([origin], 4096);
    const item = record({
      url: origin + '/research?password=do-not-persist',
      body: '{"<script>bad|line</script>":"visible","catalog":{"price":2.5,"name":"Frost beacon"}}',
    });
    store.record(first, item);
    store.record(other, record({ body: '{"catalog":{"price":3.5,"name":"Frost beacon"}}' }));
    store.record(first, record({ body: '{"random":"beacon only"}' }));
    const found = store.search({
      sessionId: first, url: origin + '/research?', type: 'http', field: '$.catalog.price', query: 'Frost beacon',
    });
    assert.deepEqual(found.map(row => row.id), [item.id]);
    assert.equal(found[0]?.body, undefined);
    assert.equal(store.search({ id: item.id, includeBody: true })[0]?.body, item.body);
    assert.equal(store.search({ query: 'do-not-persist' }).length, 0);
    assert.equal(store.search({ query: 'beacon" OR "Frost' }).length, 0);
    assert.throws(() => store.search({ limit: 251 }), { code: 'INVALID_LIMIT' });
    assert.throws(() => store.record(first, record({ url: 'http://127.0.0.1:9/outside' })), { code: 'OUT_OF_SCOPE' });

    store.finishSession(first, 'complete', captureStats());
    assert.throws(() => store.record(first, record()), { code: 'SESSION_CLOSED' });
    const report = makeReport(store, first);
    assert.ok(report.includes(item.id));
    assert.ok(report.includes('$.catalog.price'));
    assert.doesNotMatch(report, /<script>|do-not-persist/);
    assert.match(report, /### Inventario de endpoints observados/);
    assert.match(report, /### Configuración visible y datos de aplicación/);
  } finally {
    store.close();
  }
});

test('does not store bodies beyond the limit even when redaction expands them', () => {
  const store = new EvidenceStore(':memory:');
  try {
    const session = store.startSession([origin], 21);
    const oversized = record({ body: '{"password":"123456789"}' });
    const expanded = record({ body: '{"password":"a"}' });
    for (const input of [oversized, expanded]) {
      assert.equal(store.record(session, input), 'body_limit');
      const saved = store.search({ id: input.id, includeBody: true })[0];
      assert.equal(saved?.body, null);
      assert.equal(saved?.truncated, 1);
    }
  } finally {
    store.close();
  }
});
