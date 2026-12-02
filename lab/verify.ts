import type { EvidenceStore } from '../src/storage/evidence-store.js';
import { captureSession } from '../src/capture/session.js';
import { compareSessions } from '../src/analysis/difference.js';
import { WieError } from '../src/model.js';
import { startLab } from './server.js';
import { verifySecurityLab } from './verify-security.js';

export async function verifyLab(store: EvidenceStore, durationMs: number, signal: AbortSignal) {
  const lab = await startLab();
  try {
    const capture = (variant: string) => captureSession(store, {
      url: lab.origin + '/phase02/' + variant, origins: [lab.origin, lab.frameOrigin],
      headless: true, durationMs, signal,
    });
    const before = await capture('a');
    const after = await capture('b');
    const comparison = compareSessions(store, before.id, after.id);
    const changed = comparison.entries.find(entry => entry.kind === 'sanitized_value_changed' &&
      entry.path === '$.config.featureFlags.compare');
    const proofs: { sessionId: string; code: string; evidenceId: string }[] = [];
    function prove(sessionId: string, code: string, evidenceId: string | undefined): void {
      if (!evidenceId) throw new WieError('LAB_VERIFICATION_FAILED', 'Falta evidencia para ' + code + '.');
      proofs.push({ sessionId, code, evidenceId });
    }
    for (const session of [before, after]) {
      for (const [path, code] of [
        ['/phase02-large.js', 'LAB_JS_OVER_1_MIB'],
        ['/api/nested', 'LAB_JSON_OVER_1_MIB'],
      ] as const) {
        const [row] = store.search({ sessionId: session.id, url: lab.origin + path, limit: 1 });
        if (!row || row.state !== 'captured' || row.body_bytes <= 1024 * 1024) {
          throw new WieError('LAB_VERIFICATION_FAILED', code + ' · ' + (row?.state ?? 'evento ausente') +
            ' · ' + (row?.failure ?? 'sin código') + ' · ' + (row?.bytes ?? 0) + ' bytes observados.');
        }
        prove(session.id, code, row.id);
      }
    }
    for (const [session, id, expected] of [[before, changed?.before[0], false], [after, changed?.after[0], true]] as const) {
      const [witness] = id ? store.search({ sessionId: session.id, id, includeBody: true, limit: 1 }) : [];
      const payload = JSON.parse(witness?.body ?? '{}') as { config?: { featureFlags?: { compare?: unknown } } };
      prove(session.id, expected ? 'LAB_FEATURE_FLAG_AFTER' : 'LAB_FEATURE_FLAG_BEFORE',
        payload.config?.featureFlags?.compare === expected ? witness?.id : undefined);
    }
    const security = await verifySecurityLab(store, lab.origin, durationMs, signal);
    store.recordLabResults([...proofs, ...security.proofs]);
    return { before, after, proofs, comparison, security };
  } finally {
    await lab.close();
  }
}
