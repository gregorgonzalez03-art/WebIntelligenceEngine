import { DesktopService } from './service.js';
import { failed, type DesktopMethod } from './contracts.js';

const [root, repository] = process.argv.slice(2);
if (!root || !repository || !process.send || !/^24\./.test(process.versions.node) ||
    Number(process.versions.node.split('.')[1]) < 15) process.exit(1);

try {
  const service = new DesktopService(root, repository);
  let stopping = false;
  async function stop() {
    if (stopping) return;
    stopping = true;
    try { await service.shutdown(); }
    finally {
      if (process.connected) process.disconnect();
    }
  }
  process.on('disconnect', () => { void stop(); });
  process.on('message', (request: { id?: number; action?: string; method?: DesktopMethod; input?: unknown; path?: string } | null) => {
    if (request?.action === 'shutdown') { void stop(); return; }
    if (stopping || !request || !Number.isSafeInteger(request.id)) return;
    try {
      const result = request.action === 'database' && request.path ? { ok: true, value: service.selectDatabase(request.path) } :
        request.method ? service.dispatch(request.method, request.input) : failed(undefined);
      if (process.connected) process.send?.({ id: request.id, result });
    } catch (error) {
      if (process.connected) process.send?.({ id: request.id, result: failed(error) });
    }
  });
  process.send({ id: 0, result: { ok: true, value: null } });
} catch (error) {
  process.send({ id: 0, result: failed(error) }, undefined, {}, () => { process.disconnect(); });
}
