import { DesktopService } from './service.js';
import { WieError } from '../model.js';
import { LocalAnalysis } from './local-analysis.js';
import { failed, validate, type DesktopMethod, type Result } from './contracts.js';

const [root, repository] = process.argv.slice(2);
if (!root || !repository || !process.send || !/^24\./.test(process.versions.node) ||
    Number(process.versions.node.split('.')[1]) < 15) process.exit(1);

try {
  const service = new DesktopService(root, repository);
  const analysis = new LocalAnalysis();
  let stopping = false;
  async function stop() {
    if (stopping) return;
    stopping = true;
    try { analysis.stop(); await service.shutdown(); }
    finally {
      if (process.connected) process.disconnect();
    }
  }
  process.on('disconnect', () => { void stop(); });
  process.on('message', (request: { id?: number; action?: string; method?: DesktopMethod; input?: unknown; path?: string; markdown?: string } | null) => {
    if (request?.action === 'shutdown') { void stop(); return; }
    if (stopping || !request || !Number.isSafeInteger(request.id)) return;
    const send = (result: Result<unknown>) => { if (process.connected) process.send?.({ id: request.id, result }); };
    try {
      const { method } = request;
      if (method === 'cancelAnalysis') {
        validate(method, request.input);
        send({ ok: true, value: analysis.stop() });
        return;
      }
      if (method === 'comparison' || method === 'report') {
        const input = validate(method, request.input);
        const run = analysis.run(service.analysisTarget(), method, input);
        void run.then(result => {
          if (method === 'report' && result.ok) service.keepReport(result.value as { token: string; markdown: string });
          send(result);
        }).catch(error => send(failed(error)));
        return;
      }
      if ((request.action === 'database' || method === 'capture' || method === 'prepare' || method === 'recover') && analysis.busy) {
        throw new WieError('DESKTOP_BUSY', 'Cancela el análisis en curso o espera a que termine.');
      }
      const result: Result<unknown> = request.action === 'database' && request.path ? { ok: true, value: service.selectDatabase(request.path) } :
        request.action === 'importReport' && typeof request.markdown === 'string' ?
          { ok: true, value: service.importReport(request.input, request.markdown) } : request.method ? service.dispatch(request.method, request.input) : failed(undefined);
      send(result);
    } catch (error) {
      send(failed(error));
    }
  });
  process.send({ id: 0, result: { ok: true, value: { node: process.versions.node, executable: process.execPath } } });
} catch (error) {
  process.send({ id: 0, result: failed(error) }, undefined, {}, () => { process.disconnect(); });
}
