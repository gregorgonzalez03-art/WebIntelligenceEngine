import { createServer, type Server, type ServerResponse } from 'node:http';
import { gzipSync } from 'node:zlib';
import { WebSocketServer } from 'ws';
import { WieError } from '../src/model.js';
import { serveSecurityFixture } from './security-fixtures.js';
import { catalogBody, catalogPath, catalogScript } from './catalog-fixture.js';

const oversized = 'LAB_LIMIT_PAYLOAD_' + 'x'.repeat(192 * 1024);
const compressed = gzipSync(oversized);
const image = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMBAAZ/qLkAAAAASUVORK5CYII=', 'base64');
const json = JSON.stringify({
  catalog: { items: [{ sku: 'WIE-001', label: 'deterministic field beacon', price: 12.5 }] },
  credentials: { access_token: 'lab_json_secret_41', password: 'lab_password_secret_42' },
  sessionId: 'lab_session_secret_43',
  note: 'Bearer lab_bearer_secret_44',
});
const script = [
  'const read = (...args) => fetch(...args).then(response => response.arrayBuffer());',
  'const requests = [',
  "  read('/api/catalog?access_token=lab_query_secret_45&view=compact', { headers: { Authorization: 'Bearer lab_header_secret_46' } }),",
  "  ...['/delayed', '/redirect', '/redirect-external', '/large', '/chunked-large', '/gzip-large', '/malformed',",
  "    '/broken', '/pending', '/image.png'].map(url => read(url)),",
  '];',
  "const socket = new WebSocket(location.origin.replace(/^http/, 'ws') + '/socket?token=lab_ws_query_secret_47');",
  "socket.onopen = () => socket.send(JSON.stringify({ action: 'lab ping', api_key: 'lab_ws_sent_secret_48' }));",
  "const other = document.body.dataset.other;",
  "new WebSocket(other.replace(/^http/, 'ws') + '/socket');",
  "Promise.allSettled(requests.slice(0, 4)).then(() => { document.body.dataset.lab = 'ready'; });",
].join('\n');

const largeScript = 'globalThis.wieLargeFixture = true;\n/*' + 'lab-js-fixture '.repeat(76_000) + '*/';
const deepJson = JSON.stringify({
  catalog: { pages: [{ items: Array.from({ length: 540 }, (_, n) => ({
    sku: 'LAB-' + n, details: { active: n % 2 === 0, weight: n, description: 'laboratory-data '.repeat(131) },
  })) }] },
});
const repeatBody = '{"catalog":{"items":[{"sku":"REPEATED","price":12.5}]}}';
const deeperScript = [
  "const take = path => fetch(path).then(r => r.arrayBuffer());",
  "const variant = document.body.dataset.variant;",
  "take('/api/nested'); take('/api/deep-config'); take('/api/exclusive-' + variant);",
  "take('/api/schema?variant=compact'); take('/api/schema?variant=expanded');",
  "void (async () => { await take('/api/repeat'); await take('/api/repeat'); await take('/api/repeat-copy'); })();",
  "void (async () => { await take('/api/cached'); await take('/api/cached'); })();",
  "window.open('/phase02-popup');",
  "const worker = new Worker('/phase02-worker.js');",
  "void navigator.serviceWorker.register('/phase02-sw.js').then(async () => {",
  "  await navigator.serviceWorker.ready;",
  "  if (!navigator.serviceWorker.controller) await new Promise(r => navigator.serviceWorker.addEventListener('controllerchange', r, {once:true}));",
  "  await take('/api/sw-visible');",
  "});",
].join('\n');

const serviceWorker = [
  "self.addEventListener('install', event => event.waitUntil(self.skipWaiting()));",
  "self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));",
  "self.addEventListener('fetch', event => {",
  "  if (new URL(event.request.url).pathname === '/api/sw-visible') {",
  "    event.respondWith(fetch('/api/sw-origin').then(() => new Response('{\"from\":\"service worker\"}',",
  "      {headers:{'Content-Type':'application/json'}})));",
  "  }",
  "});",
].join('\n');

function send(res: ServerResponse, mime: string, body: string | Buffer): void {
  res.setHeader('Content-Type', mime);
  res.setHeader('Content-Length', Buffer.byteLength(body));
  res.end(body);
}

function later(res: ServerResponse, ms: number, action: () => void): void {
  const timer = setTimeout(action, ms);
  res.once('close', () => clearTimeout(timer));
}

function listen(server: Server, port: number): Promise<string> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => {
      server.off('error', reject);
      const address = server.address();
      if (address && typeof address === 'object') resolve('http://127.0.0.1:' + address.port);
      else reject(new WieError('LAB_BIND', 'No se pudo resolver el origen del laboratorio.'));
    });
  });
}

function stop(server: Server): Promise<void> {
  return new Promise(resolve => {
    server.close(() => resolve());
    server.closeAllConnections();
  });
}

export interface Lab {
  origin: string;
  otherOrigin: string;
  frameOrigin: string;
  pendingObserved: Promise<void>;
  close(): Promise<void>;
}

export async function startLab(port = 0): Promise<Lab> {
  const other = createServer((req, res) => {
    if (req.url === '/phase02-frame') {
      send(res, 'text/html', "<title>Frame fixture</title><script>setTimeout(() => fetch('/api/frame-data').then(r => r.text()), 200)</script>");
    } else if (req.url === '/api/frame-data') {
      send(res, 'application/json', '{"from":"out-of-process frame"}');
    } else send(res, 'text/plain', 'WIE_OFF_SCOPE_BEACON');
  });
  const decoySockets = new WebSocketServer({ noServer: true });
  other.on('upgrade', (req, socket, head) => {
    if (req.url !== '/socket') return socket.destroy();
    decoySockets.handleUpgrade(req, socket, head, ws => {
      ws.send('WIE_OFF_SCOPE_WEBSOCKET_BEACON');
      ws.close();
    });
  });
  const pending = Promise.withResolvers<void>();
  const sockets = new WebSocketServer({ noServer: true });
  const otherOrigin = await listen(other, 0);
  const frameOrigin = otherOrigin.replace('127.0.0.1', 'localhost');
  const main = createServer((req, res) => {
    const path = req.url?.split('?', 1)[0];
    if (path && serveSecurityFixture(path, res, send)) return;
    const variant = (req.headers.cookie ?? '').includes('wie_lab_variant=b') ? 'b' : 'a';
    res.setHeader('Cache-Control', 'no-store');
    switch (path) {
      case '/phase07-catalog':
        send(res, 'text/html', '<!doctype html><title>Catalog fixture</title><script src="/phase07-catalog.js" defer></script>');
        break;
      case '/phase07-catalog.js': send(res, 'application/javascript', catalogScript); break;
      case catalogPath: send(res, 'application/json', catalogBody); break;
      case '/':
        res.setHeader('Set-Cookie', 'lab_session=lab_cookie_secret_49; HttpOnly; SameSite=Strict; Path=/');
        send(res, 'text/html; charset=utf-8',
          '<!doctype html><title>WIE laboratory</title><body data-other="' + otherOrigin + '">' +
          '<h1>WIE local research laboratory</h1><meta name="csrf-token" content="lab_csrf_secret_50">' +
          '<img src="' + otherOrigin + '/asset"><script src="/fixture.js" defer></script></body>');
        break;
      case '/fixture.js': send(res, 'text/javascript; charset=utf-8', script); break;
      case '/api/catalog': send(res, 'application/json', json); break;
      case '/delayed': later(res, 100, () => send(res, 'text/plain', 'deterministic delayed beacon')); break;
      case '/redirect':
        res.writeHead(302, { Location: '/redirect-target' }).end();
        break;
      case '/redirect-target': send(res, 'text/plain', 'deterministic redirect beacon'); break;
      case '/redirect-external':
        res.writeHead(302, { Location: otherOrigin + '/redirected' }).end();
        break;
      case '/large': send(res, 'text/plain', oversized); break;
      case '/chunked-large':
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.write(oversized.slice(0, 20));
        later(res, 30, () => res.end(oversized.slice(20)));
        break;
      case '/gzip-large':
        res.setHeader('Content-Encoding', 'gzip');
        send(res, 'text/plain', compressed);
        break;
      case '/malformed': send(res, 'application/json', '{"password":"lab_invalid_secret_51","unfinished":'); break;
      case '/broken':
        res.writeHead(200, { 'Content-Type': 'text/plain', 'Content-Length': 1024 });
        res.write('incomplete response');
        later(res, 50, () => res.destroy());
        break;
      case '/pending':
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.write('response deliberately held open');
        pending.resolve();
        break;
      case '/image.png': send(res, 'image/png', image); break;
      case '/phase02/a': case '/phase02/b': {
        const selected = path.endsWith('/b') ? 'b' : 'a';
        res.setHeader('Set-Cookie', 'wie_lab_variant=' + selected + '; HttpOnly; SameSite=Strict; Path=/');
        send(res, 'text/html', '<!doctype html><title>WIE phase 2</title><body data-variant="' + selected + '">' +
          '<iframe src="' + frameOrigin + '/phase02-frame"></iframe>' +
          '<script src="/phase02-large.js" defer></script><script src="/phase02.js" defer></script>');
        break;
      }
      case '/phase02.js': send(res, 'text/javascript', deeperScript); break;
      case '/phase02-large.js': send(res, 'text/javascript', largeScript); break;
      case '/phase02-popup':
        send(res, 'text/html', "<title>Popup fixture</title><script>setTimeout(() => fetch('/api/popup-data').then(r => r.text()), 180)</script>");
        break;
      case '/phase02-worker.js':
        send(res, 'text/javascript', "setTimeout(() => fetch('/api/worker-data').then(r => r.text()), 180);");
        break;
      case '/phase02-sw.js': send(res, 'text/javascript', serviceWorker); break;
      case '/api/nested': send(res, 'application/json', deepJson); break;
      case '/api/deep-config':
        send(res, 'application/json', JSON.stringify({
          config: variant === 'a' ? { featureFlags: { compare: false }, enabled: true, tier: 2, obsolete: 'on' } :
            { featureFlags: { compare: true }, enabled: true, tier: 'gold', fresh: true },
          metrics: { tokenCount: 8, sessionTimeout: 30 },
          catalog: { currency: { code: 'USD' }, items: [{ sku: 'CAT-42' }] },
          descriptor: { 'Header-Name': 'Authorization', data: 'lab_phase2_secret_62' },
          auth: { tokenCount: 739391, value: 'lab_phase2_secret_63' },
          token: 897633,
        }));
        break;
      case '/api/exclusive-a': case '/api/exclusive-b':
        send(res, 'application/json', JSON.stringify({ selected: variant }));
        break;
      case '/api/schema':
        send(res, 'application/json', req.url?.endsWith('expanded') ?
          '{"records":[{"id":3,"details":{"active":true}}]}' : '{"records":[3,4]}');
        break;
      case '/api/repeat': case '/api/repeat-copy': send(res, 'application/json', repeatBody); break;
      case '/api/cached':
        res.setHeader('Cache-Control', 'public, max-age=600');
        send(res, 'application/json', '{"from":"cache fixture"}');
        break;
      case '/api/popup-data': case '/api/worker-data': case '/api/sw-origin':
        send(res, 'application/json', JSON.stringify({ path }));
        break;
      case '/favicon.ico': res.writeHead(204).end(); break;
      default: res.writeHead(404).end();
    }
  });
  main.on('upgrade', (req, socket, head) => {
    if (req.url?.split('?', 1)[0] !== '/socket') return socket.destroy();
    sockets.handleUpgrade(req, socket, head, ws => {
      ws.once('message', () => {
        ws.send(JSON.stringify({ event: 'lab pong', refresh_token: 'lab_ws_received_secret_52' }));
        ws.send(Buffer.from([1, 2, 3]));
        ws.send(oversized);
        ws.close();
      });
    });
  });

  try {
    const origin = await listen(main, port);
    return {
      origin, otherOrigin, frameOrigin, pendingObserved: pending.promise,
      async close() {
        for (const server of [sockets, decoySockets]) {
          for (const client of server.clients) client.terminate();
          server.close();
        }
        await Promise.all([stop(main), stop(other)]);
      },
    };
  } catch (cause) {
    await stop(other);
    throw new WieError('LAB_BIND', 'No se pudo iniciar el laboratorio en el puerto de loopback indicado.', { cause });
  }
}
