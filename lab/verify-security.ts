import { labSecurityCode, type SecurityRuleId } from '../src/analysis/security.js';
import { captureSession } from '../src/capture/session.js';
import { WieError } from '../src/model.js';
import type { EvidenceStore } from '../src/storage/evidence-store.js';

export async function verifySecurityLab(store: EvidenceStore, origin: string, durationMs: number, signal: AbortSignal) {
  const session = await captureSession(store, {
    url: origin + '/phase04/insecure', origins: [origin], headless: true, durationMs, signal,
  });
  store.security.analyze(session, 64);
  const proofs: { sessionId: string; code: string; evidenceId: string }[] = [];
  for (const [path, expected] of [
    ['insecure', ['http.csp.missing', 'http.framing.unspecified', 'http.referrer.full_url',
      'http.cookie.secure', 'http.cookie.httponly', 'http.cookie.samesite_unset', 'http.cookie.samesite_none_insecure']],
    ['secure', []],
    ['insecure.js', ['http.nosniff.missing', 'js.client.privilege_condition', 'js.client.credential_storage', 'privacy.sensitive.body']],
    ['secure.js', []],
    ['leaky-data', ['privacy.sensitive.url', 'privacy.sensitive.body', 'privacy.cache.shared_sensitive']],
    ['private-data', ['privacy.sensitive.body']],
  ] as const satisfies readonly (readonly [string, readonly SecurityRuleId[]])[]) {
    const url = origin + '/phase04/' + path;
    const row = store.search({ sessionId: session.id, url, limit: 20 })
      .find(item => item.status === 200 && item.state === 'captured' && item.response_policies &&
        new URL(item.url).pathname === new URL(url).pathname);
    if (!row) throw new WieError('LAB_VERIFICATION_FAILED', 'Falta una respuesta capturada para /phase04/' + path + '.');
    const actual = store.security.search(session, { id: row.id, limit: 50 }).findings.map(item => item.ruleId).sort();
    if (JSON.stringify(actual) !== JSON.stringify([...expected].sort())) {
      throw new WieError('LAB_VERIFICATION_FAILED', 'Reglas inesperadas en /phase04/' + path + '. Observadas: ' +
        (actual.join(', ') || 'ninguna') + '.');
    }
    const policies = row.response_policies;
    if (path === 'secure' && (!policies || !Array.isArray(policies.csp) || policies.frameOptions !== 'sameorigin' ||
        policies.referrer !== 'no-referrer' || typeof policies.cookies !== 'object' ||
        !policies.cookies.entries.some(item => item.credentialLike && item.secure && item.httpOnly && item.sameSite === 'strict'))) {
      throw new WieError('LAB_VERIFICATION_FAILED', 'La respuesta protegida requiere CSP, políticas de marco y referente, y una cookie con atributos.');
    }
    if (path === 'secure.js' && (policies?.contentTypeOptions !== 'nosniff' || policies.cookies !== 'absent')) {
      throw new WieError('LAB_VERIFICATION_FAILED', 'El script protegido requiere nosniff y metadatos de cookies disponibles.');
    }
    for (const ruleId of expected) proofs.push({ sessionId: session.id, code: labSecurityCode(ruleId), evidenceId: row.id });
    if (!expected.length) {
      proofs.push({ sessionId: session.id, code: path === 'secure' ? 'LAB_SECURITY_PROTECTED_DOCUMENT' :
        'LAB_SECURITY_PROTECTED_SCRIPT', evidenceId: row.id });
    }
  }
  return { session, proofs };
}
