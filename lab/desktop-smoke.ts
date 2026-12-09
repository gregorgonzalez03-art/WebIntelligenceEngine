import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { app } from 'electron';
import { startLab } from './server.js';
import { catalogPath } from './catalog-fixture.js';
import { codexInvocation } from '../src/desktop/codex-handoff.js';
import type { DesktopAPI } from '../src/desktop/client.js';
import type { Job } from '../src/desktop/jobs.js';
import { openDesktop } from '../src/desktop/window.js';

const node = process.env.WIE_SMOKE_NODE;
const root = process.env.WIE_SMOKE_ROOT;
if (!node || !root) throw new Error('Usa npm.cmd run desktop:smoke.');
mkdirSync(join(root, 'profile'), { recursive: true });
app.setPath('userData', join(root, 'profile'));

void app.whenReady().then(async () => {
const lab = await startLab();
const timeout = setTimeout(() => { process.stderr.write('Desktop smoke timed out.\n'); process.exitCode = 1; app.quit(); }, 55_000);
try {
  const { window } = await openDesktop(node, join(root, 'evidence'));
  const evaluate = <T>(code: string): Promise<T> => window.webContents.executeJavaScript(code);
  const call = async <M extends keyof DesktopAPI>(method: M, input: Parameters<DesktopAPI[M]>[0]) => {
    const result: Awaited<ReturnType<DesktopAPI[M]>> = await evaluate('window.wie[' + JSON.stringify(method) + '](' + JSON.stringify(input) + ')');
    if (!result.ok) throw new Error(result.error.code + ' · ' + result.error.message);
    return result.value;
  };
  const wait = async <T>(read: () => Promise<T>, ready: (value: T) => boolean, context: string): Promise<T> => {
    const end = Date.now() + 12_000;
    let value = await read();
    while (!ready(value) && Date.now() < end) { await delay(100); value = await read(); }
    assert.ok(ready(value), context + ' · ' + JSON.stringify(value).slice(0, 480));
    return value;
  };
  async function navigate(view: string) {
    await evaluate('document.querySelector(' + JSON.stringify('[data-view="' + view + '"]') + ').click()');
    await wait(() => evaluate('document.getElementById("workspace").getAttribute("aria-busy")'), busy => busy === 'false', view);
  }
  async function start(path: string) {
    await navigate('Captura');
    await evaluate('document.getElementById("capture-url").value=' + JSON.stringify(lab.origin + path) +
      ';document.getElementById("capture-origins").value=' + JSON.stringify(lab.origin) +
      ';document.getElementById("capture-authorized").click();' +
      '[...document.querySelectorAll("button")].find(node => node.textContent==="Iniciar captura").click()');
    const job = await wait(() => call('job', {}), item => item?.phase === 'recording', 'Chromium ready');
    assert.ok(job?.sessionId);
    return job as Job & { sessionId: string };
  }
  async function complete(path: string, endpoint = '/api/deep-config') {
    const job = await start(path);
    const data = await wait(() => call('network', { sessionId: job.sessionId, url: lab.origin + endpoint }),
      result => result.rows.some(row => row.state === 'captured'), 'network capture');
    await call('stop', { jobId: job.id, cancel: false });
    const finished = await wait(() => call('job', {}), item => item?.id === job.id && item.phase === 'complete', 'preparation');
    assert.ok(finished && finished.capture?.status === 'complete');
    assert.ok(finished.preparation.every(item => item.javascriptPending === 0 && item.securityPending === 0));
    return { id: job.sessionId, evidence: data.rows[0]!.id, records: finished.capture.evidence_count,
      batches: finished.batches, analysisMs: finished.analysisMs };
  }
  assert.deepEqual(await evaluate('[typeof require, typeof process, typeof window.wie.capture]'), ['undefined', 'undefined', 'function']);
  const invalid = await evaluate<{ error: { code: string } }>('window.wie.database({path:"outside"})');
  assert.equal(invalid.error.code, 'INVALID_ARGUMENTS');
  assert.equal(await evaluate('window.open("https://example.invalid") === null'), true);

  const first = await complete('/phase02/a');
  const second = await complete('/phase02/b');
  const catalog = await complete('/phase07-catalog', catalogPath);
  const cancelled = await start('/');
  await call('stop', { jobId: cancelled.id, cancel: true });
  await wait(() => call('job', {}), item => item?.id === cancelled.id && item.phase === 'cancelled', 'cancel capture');
  const ended = await call('overview', { sessionId: cancelled.sessionId });
  assert.equal(ended.session.status, 'interrupted');
  assert.equal(ended.session.stats?.stopReason, 'abort');
  assert.ok(ended.session.ended_at);
  const settings = await call('settings', {});
  assert.equal(statSync(settings.database + '-wal', { throwIfNoEntry: false })?.size ?? 0, 0);

  const comparison = await call('comparison', { sessionId: second.id, baseline: first.id });
  assert.ok(comparison.rows.length);
  const evidence = await call('evidence', { sessionId: first.id, evidenceId: first.evidence });
  assert.ok(evidence.body && evidence.fields.length > 0);
  const scalar = evidence.eligible.find(item => item.kind === 'scalar' && item.path === '$.metrics.sessionTimeout');
  assert.ok(scalar);
  const { value: _value, ...selection } = scalar;
  const research = await call('research', { sessionIds: [first.id, second.id],
    objective: 'Revisar las diferencias del laboratorio', selections: [selection] });
  const handoff = await call('handoff', { reviewId: research.reviewId, approved: true });
  assert.ok(handoff.launch.startsWith('& '));
  let codexVerified = false;
  if (process.env.WIE_SMOKE_VERIFY_CODEX === '1') {
    const codexDir = join(root, 'codex');
    mkdirSync(codexDir);
    const verify = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', handoff.verify], {
      cwd: root, env: { ...process.env, CODEX_HOME: codexDir }, encoding: 'utf8', timeout: 12_000, windowsHide: true,
    });
    assert.equal(verify.status, 0, verify.stderr);
    assert.match(verify.stdout, /wie_desktop/);
    assert.match(verify.stdout, /--session/);
    codexVerified = true;
  }

  // Render a captured HTML document through the real evidence panel and verify it is still text.
  await wait(() => evaluate('document.getElementById("session-context").value'), value => value === cancelled.sessionId, 'active session');
  await evaluate('document.getElementById("session-context").value=' + JSON.stringify(first.id) +
    ';document.getElementById("session-context").dispatchEvent(new Event("change"))');
  await navigate('Red');
  const display = await call('network', { sessionId: first.id, url: lab.origin + '/phase02/a' });
  const doc = display.rows.find(row => row.mime?.startsWith('text/html'));
  assert.ok(doc);
  const selector = '[aria-label="Abrir evidencia ' + doc.id + '"]';
  await evaluate('document.querySelector(' + JSON.stringify(selector) + ').click()');
  await wait(() => evaluate<string>('document.getElementById("detail").textContent'), text => /<script/.test(text), 'HTML rendered as text');
  assert.equal(await evaluate('document.querySelectorAll("#detail script, #detail iframe, #detail img").length'), 0);
  const viewerLimits = await evaluate<{ json: number; lines: number; passive: boolean; highlighted: boolean }>(`
    Promise.all([import('wie://app/viewers.js'), import('wie://app/report-view.js')]).then(async ([viewers, reports]) => {
      const tree = viewers.jsonViewer(async () => ({ ok: true, value: {
        path: '$', type: 'array', next: 40, truncated: false, searchLimited: false, preview: null,
        rows: Array.from({ length: 40 }, (_, i) => ({ key: String(i), type: 'string', preview: '<img src=ignored>' })),
      } }));
      const source = viewers.sourceViewer(async () => ({ ok: true, value: {
        rows: Array.from({ length: 160 }, (_, i) => ({ line: i + 1, text: 'const label = "<script>";' })),
      } }), 41);
      const report = reports.inertMarkdown('# Review\\n<img src=ignored>\\n[x](javascript:alert(1))');
      await new Promise(resolve => setTimeout(resolve, 0));
      return { json: tree.querySelectorAll('.json-node').length, lines: source.querySelectorAll('.source-lines > div').length,
        passive: !tree.querySelector('img') && !source.querySelector('script') && !report.querySelector('a,img,script') &&
          report.textContent.includes('<img'), highlighted: source.querySelector('.selected-source-line').textContent.includes('41') };
    })
  `);
  assert.deepEqual(viewerLimits, { json: 41, lines: 160, passive: true, highlighted: true });
  assert.ok((await call('report', { sessionId: first.id })).markdown.includes(first.id));
  await evaluate('document.getElementById("session-context").value=' + JSON.stringify(catalog.id) +
    ';document.getElementById("session-context").dispatchEvent(new Event("change"))');
  await navigate('Red');
  await evaluate('document.querySelector(' + JSON.stringify('[aria-label="Abrir evidencia ' + catalog.evidence + '"]') + ').click()');
  await wait(() => evaluate<string>('document.getElementById("detail").textContent'), text => text.includes('Restringidos'), 'catalog disclosure');
  await evaluate(`
    const detail = document.getElementById('detail');
    const clickText = text => [...detail.querySelectorAll('button')].find(node => node.textContent.startsWith(text)).click();
    clickText('Agregar sesión');
    clickText('Marcar revisados · Ruta API');
    clickText('Marcar revisados · Ruta JSON');
  `);
  await navigate('Investigación IA');
  const objective = Array.from(('  ¿Cómo filtra el catálogo?\n\tEspañol · العربية · 中文 · 👩🏽‍💻 “fin”\n').repeat(210)).slice(0, 8192).join('');
  async function enterObjective(text: string) {
    return evaluate<string>(`(() => {
      const field = document.getElementById('research-objective');
      field.value = ${JSON.stringify(text)};
      field.dispatchEvent(new Event('input'));
      return document.getElementById('research-objective-count').textContent;
    })()`);
  }
  assert.match(await enterObjective(objective + '語'), /8193 \/ 8192.*Reduce/);
  const huge = await evaluate<{ error: { code: string } }>('window.wie.research(' + JSON.stringify({
    sessionIds: [catalog.id], objective: '🎉'.repeat(8193),
  }) + ')');
  assert.equal(huge.error.code, 'INVALID_OBJECTIVE');
  assert.match(await enterObjective(objective), /^8192 \/ 8192/);
  await evaluate('[...document.querySelectorAll("button")].find(node => node.textContent==="Generar brief local").click()');
  await wait(() => evaluate<string>('document.getElementById("workspace").textContent'), text => text.includes('Objetivo completo'), 'objective preview');
  assert.equal(await evaluate(`[...document.querySelectorAll('#workspace pre')].find(node => node.previousElementSibling?.textContent === 'Objetivo completo').textContent`), objective);
  await evaluate(`document.getElementById('handoff-approved').click();
    [...document.querySelectorAll('button')].find(node => node.textContent === 'Autorizar y habilitar copia').click();`);
  await wait(() => evaluate<string>('document.getElementById("workspace").textContent'), text => text.includes('Copiar invocación de Codex'), 'explicit approval');
  const evidenceRoot = join(root, 'evidence');
  const payload = readdirSync(evidenceRoot).filter(name => name.startsWith('traspaso-'))
    .map(name => readFileSync(join(evidenceRoot, name))).find(data => JSON.parse(data.toString()).objective === objective);
  assert.ok(payload);
  const prompt = await evaluate<string>(`[...document.querySelectorAll('#workspace details')].find(item =>
    item.querySelector('summary')?.textContent === 'Texto enviado a Codex').querySelector('pre').textContent`);
  assert.ok(prompt.endsWith('\n' + objective));
  assert.equal(codexInvocation(payload, 'exec').input!.toString(), prompt);
  process.stdout.write(JSON.stringify({ electron: process.versions.electron, platform: process.platform,
    runs: [first, second].map(({ records, batches, analysisMs }) => ({ records, batches, analysisMs })),
    cancelled: true, codexVerified, briefBytes: research.briefBytes, briefMs: research.elapsedMs,
    objectiveCharacters: Array.from(objective).length, catalogRecords: catalog.records }) + '\n');
} catch (error) {
  process.stderr.write(String(error) + '\n');
  process.exitCode = 1;
} finally {
  clearTimeout(timeout);
  await lab.close();
  app.once('will-quit', () => app.exit(Number(process.exitCode ?? 0)));
  app.quit();
}
}).catch(error => { process.stderr.write(String(error) + '\n'); app.exit(1); });
