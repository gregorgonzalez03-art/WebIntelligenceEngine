import type { Browser, CDPSession } from 'playwright';
import { observeHttp } from './http.js';
import { observeSockets } from './websocket.js';
import { TargetChannel } from './target-channel.js';
import type { CaptureWriter } from './writer.js';

const supported = ['page', 'iframe', 'worker', 'shared_worker', 'service_worker'];

export async function observeTargets(browser: Browser, initial: CDPSession, writer: CaptureWriter,
    onObserved: (method: string, url: string, wallTime: number, target: string) => void): Promise<() => Promise<void>> {
  const { targetInfo: first } = await initial.send('Target.getTargetInfo');
  const root = await browser.newBrowserCDPSession();
  const tasks = new Map<string, Promise<void>>();
  const clients = new Map<string, () => Promise<void>>();
  const channels = new Map<string, TargetChannel>();
  let stopped = false;

  async function enable(client: CDPSession, targetId: string, label: string): Promise<void> {
    const http = observeHttp(client, writer, label, onObserved);
    const sockets = observeSockets(client, writer, label);
    let closing: Promise<void> | undefined;
    function finish(): Promise<void> {
      if (closing) return closing;
      http.stop();
      sockets();
      closing = http.drain().finally(() => clients.delete(targetId));
      return closing;
    }
    clients.set(targetId, finish);
    client.once('close', () => { void finish(); });
    try {
      await client.send('Network.enable', {
        maxResourceBufferSize: writer.protocolBuffer, maxTotalBufferSize: writer.protocolBuffer, maxPostDataSize: 0,
      });
    } catch (error) {
      await finish();
      throw error;
    }
  }

  function discover(info: { type: string; targetId: string; browserContextId?: string; openerId?: string }): void {
    const { targetId } = info;
    if (stopped || targetId === first.targetId || tasks.has(targetId) || clients.has(targetId) || !supported.includes(info.type)) return;
    if (info.browserContextId && first.browserContextId && info.browserContextId !== first.browserContextId) return;
    const count = new Set([...tasks.keys(), ...clients.keys()]).size;
    if (count >= writer.budgets.targets) {
      writer.stats.skippedPages++;
      writer.omit('SESSION_TARGETS_' + info.type.toUpperCase());
      return;
    }
    const task = root.send('Target.attachToTarget', { targetId, flatten: false }).then(async ({ sessionId }) => {
      if (stopped) {
        await root.send('Target.detachFromTarget', { sessionId }).catch(() => undefined);
        return;
      }
      const channel = new TargetChannel(root, sessionId);
      channels.set(sessionId, channel);
      try {
        await enable(channel.network, targetId, info.type === 'page' && info.openerId ? 'popup' : info.type);
      } catch (error) {
        channel.close();
        channels.delete(sessionId);
        await root.send('Target.detachFromTarget', { sessionId }).catch(() => undefined);
        throw error;
      }
    }).catch(() => {
      writer.stats.attachmentFailures++;
      writer.omit('TARGET_ATTACH_' + info.type.toUpperCase());
    }).finally(() => tasks.delete(targetId));
    tasks.set(targetId, task);
    writer.stats.peakTargets = Math.max(writer.stats.peakTargets ?? 0, count + 1);
  }

  root.on('Target.receivedMessageFromTarget', ({ sessionId, message }) => channels.get(sessionId)?.dispatch(message));
  root.on('Target.detachedFromTarget', ({ sessionId }) => {
    channels.get(sessionId)?.close();
    channels.delete(sessionId);
  });
  root.on('close', () => {
    for (const channel of channels.values()) channel.close();
    channels.clear();
  });
  root.on('Target.targetCreated', ({ targetInfo }) => discover(targetInfo));
  await enable(initial, first.targetId, 'page');
  writer.stats.peakTargets = 1;
  try {
    await root.send('Target.setDiscoverTargets', {
      discover: true, filter: [...supported.map(type => ({ type, exclude: false })), { exclude: true }],
    });
  } catch {
    writer.stats.attachmentFailures++;
    writer.omit('TARGET_DISCOVERY_UNAVAILABLE');
  }
  return async () => {
    stopped = true;
    await Promise.all([...clients.values()].map(close => close()));
    for (const channel of channels.values()) channel.close();
    channels.clear();
    await root.detach().catch(() => undefined);
    await Promise.all(tasks.values());
  };
}
