import { chromium, type Browser } from 'playwright';
import { WieError, type SessionStatus } from '../model.js';
import type { EvidenceStore, Session } from '../storage/evidence-store.js';
import { captureBudgets } from './budgets.js';
import { allowedOrigins } from './scope.js';
import { supplement } from './supplement.js';
import { observeTargets } from './targets.js';
import { CaptureWriter } from './writer.js';

export interface CaptureOptions {
  url: string;
  origins: string[];
  headless?: boolean;
  bodyLimit?: number;
  budgets?: unknown;
  durationMs?: number;
  signal?: AbortSignal;
  stopSignal?: AbortSignal;
  onProgress?: (session: Session, ready: boolean) => void;
}

type StopReason = 'abort' | 'failure' | 'duration' | 'browser' | 'browser_disconnected' | 'manual';

export async function captureSession(store: EvidenceStore, options: CaptureOptions): Promise<Session> {
  const origins = allowedOrigins(options.origins, options.url);
  const budgets = captureBudgets(options.budgets, options.bodyLimit);
  if (options.durationMs !== undefined &&
      (!Number.isInteger(options.durationMs) || options.durationMs < 1 || options.durationMs > 86_400_000)) {
    throw new WieError('INVALID_DURATION', 'La duración debe estar entre 1 y 86400000 ms.');
  }
  if (options.signal?.aborted) throw new WieError('CAPTURE_ABORTED', 'Se canceló la captura antes de iniciarse.');

  const sessionId = store.startSession([...origins], budgets.defaultBodyBytes, budgets);
  const stop = Promise.withResolvers<StopReason>();
  let stopReason: StopReason | undefined;
  let storageError: WieError | undefined;
  function end(reason: StopReason): void {
    stopReason ??= reason;
    stop.resolve(reason);
  }
  const abort = () => end('abort');
  const finish = () => end('manual');
  options.signal?.addEventListener('abort', abort, { once: true });
  options.stopSignal?.addEventListener('abort', finish, { once: true });
  if (options.stopSignal?.aborted) finish();
  const storageFailure = (cause: unknown) => {
    storageError ??= new WieError('DB_WRITE', 'No se pudo guardar la evidencia de captura.', { cause });
    end('failure');
  };
  const writer = new CaptureWriter(origins, budgets, item => store.recordDetailed(sessionId, item), storageFailure);

  let browser: Browser | undefined;
  let stopTargets: (() => Promise<void>) | undefined;
  let fallback: ReturnType<typeof supplement> | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let checkpoint: ReturnType<typeof setInterval> | undefined;
  let status: Exclude<SessionStatus, 'running'> = 'failed';

  try {
    options.onProgress?.(store.session(sessionId), false);
    browser = await chromium.launch({
      channel: 'chromium',
      headless: options.headless ?? false,
      chromiumSandbox: true,
      handleSIGINT: false, handleSIGTERM: false, handleSIGHUP: false,
    }).catch(cause => {
      throw new WieError('BROWSER_LAUNCH', 'No se pudo iniciar Chromium. Ejecuta npx.cmd playwright install chromium.', { cause });
    });
    browser.once('disconnected', () => {
      if (!stopReason && options.headless) writer.omit('BROWSER_DISCONNECTED');
      end(options.headless ? 'browser_disconnected' : 'browser');
    });
    const { context, initial } = await browser.newContext().then(async context => ({
      context, initial: await context.newPage(),
    })).catch(cause => {
      throw new WieError('BROWSER_CONTEXT', 'Chromium se inició, pero no pudo abrir una pestaña de captura.', { cause });
    });
    fallback = supplement(context, writer);
    try {
      const client = await context.newCDPSession(initial);
      stopTargets = await observeTargets(browser, client, writer, fallback.observe);
    } catch (cause) {
      writer.stats.attachmentFailures++;
      writer.omit('TARGET_INITIAL_ATTACH');
      throw new WieError('CAPTURE_ATTACH', 'No se pudo observar la pestaña inicial de Chromium.', { cause });
    }
    if (!stopReason) {
      options.onProgress?.(store.session(sessionId), true);
      checkpoint = setInterval(() => {
        try {
          store.checkpoint(sessionId, writer.stats);
          options.onProgress?.(store.session(sessionId), true);
        } catch (cause) { storageFailure(cause); }
      }, 2000);
      if (options.durationMs !== undefined) timer = setTimeout(() => end('duration'), options.durationMs);
      void initial.goto(options.url, { waitUntil: 'domcontentloaded' }).catch(() => {
        if (!stopReason) {
          writer.stats.navigationFailures++;
          writer.omit('INITIAL_NAVIGATION_FAILED');
        }
      });
    }
    const reason = await stop.promise;
    status = reason === 'abort' || reason === 'browser_disconnected' ? 'interrupted' :
      reason === 'failure' ? 'failed' : 'complete';
  } finally {
    clearTimeout(timer);
    clearInterval(checkpoint);
    options.signal?.removeEventListener('abort', abort);
    options.stopSignal?.removeEventListener('abort', finish);
    try {
      try {
        await stopTargets?.();
        fallback?.close();
      } finally {
        if (browser?.isConnected()) await browser.close();
      }
    } finally {
      writer.stats.stopReason = storageError ? 'storage_failure' : stopReason ?? 'startup_failure';
      store.finishSession(sessionId, storageError ? 'failed' : status, writer.stats);
    }
  }
  if (storageError) throw storageError;
  return store.session(sessionId);
}
