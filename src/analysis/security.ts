import { isIP } from 'node:net';
import { policyFields, type ResponsePolicies } from '../capture/response-policies.js';
import type { RawEvidence } from '../model.js';
import type { RedactionDiagnostics } from '../redaction/sanitize.js';
import type { ClientSecuritySignal } from './javascript.js';

interface Rule {
  category: 'http_policy' | 'privacy' | 'client_security';
  title: string;
  severity: 'info' | 'low' | 'medium';
  confidence: 'high' | 'medium';
  classification: 'direct_observation' | 'contextual_risk';
  explanation: string;
  limitations: string;
  remediation: string;
}

export const securityRules = {
  'http.csp.missing': {
    category: 'http_policy', title: 'Documento sin CSP de aplicación', severity: 'low', confidence: 'high',
    classification: 'direct_observation', explanation: 'La respuesta HTML observada carece de la cabecera Content-Security-Policy.',
    limitations: 'La revisión cubre cabeceras observadas. El documento puede declarar controles mediante etiquetas meta.',
    remediation: 'Define una CSP de aplicación adaptada al documento y revisa su compatibilidad antes de activarla.',
  },
  'http.csp.inline': {
    category: 'http_policy', title: 'CSP compatible con scripts en línea sin nonce', severity: 'low', confidence: 'medium',
    classification: 'contextual_risk', explanation: 'Las políticas de aplicación observadas permiten elementos script en línea o carecen de una directiva aplicable.',
    limitations: 'La proyección cubre elementos script y fuentes reconocidas. La ejecución depende también del documento y el navegador.',
    remediation: 'Restringe script-src con nonces por respuesta o hashes y elimina unsafe-inline donde corresponda.',
  },
  'http.framing.unspecified': {
    category: 'http_policy', title: 'Documento sin restricción de enmarcado observada', severity: 'low', confidence: 'medium',
    classification: 'contextual_risk', explanation: 'Las cabeceras observadas carecen de una restricción efectiva de frame-ancestors o X-Frame-Options.',
    limitations: 'El riesgo depende de la interfaz y de las acciones accesibles en un marco. Se revisa la respuesta observada.',
    remediation: 'Declara frame-ancestors con los orígenes admitidos o usa none si no se permite enmarcar.',
  },
  'http.hsts.missing': {
    category: 'http_policy', title: 'Documento HTTPS sin cabecera HSTS', severity: 'low', confidence: 'high',
    classification: 'direct_observation', explanation: 'El documento HTML recibido por HTTPS desde la red carece de Strict-Transport-Security.',
    limitations: 'La sesión puede beneficiarse de una política previa, heredada o precargada.',
    remediation: 'Cuando el sitio funcione completamente sobre HTTPS, añade HSTS con una duración adecuada.',
  },
  'http.hsts.disabled': {
    category: 'http_policy', title: 'HSTS anuncia max-age igual a cero', severity: 'low', confidence: 'high',
    classification: 'direct_observation', explanation: 'Una respuesta HTTPS de red anuncia la eliminación de la política HSTS dinámica para el host.',
    limitations: 'La aplicación depende de TLS y del navegador. Las políticas heredadas o precargadas pueden seguir vigentes.',
    remediation: 'Revisa si el retiro es intencional y configura un max-age positivo cuando el host requiera HSTS.',
  },
  'http.nosniff.missing': {
    category: 'http_policy', title: 'Script o estilo sin nosniff observado', severity: 'low', confidence: 'high',
    classification: 'direct_observation', explanation: 'Un recurso destinado a ejecutar código o cargar estilos carece de X-Content-Type-Options en la respuesta.',
    limitations: 'La observación se limita al encabezado y al tipo de recurso. El MIME y otros controles pueden reducir el riesgo.',
    remediation: 'Sirve el recurso con su Content-Type correcto y X-Content-Type-Options: nosniff.',
  },
  'http.referrer.full_url': {
    category: 'privacy', title: 'Política que puede enviar la URL completa como referente', severity: 'low', confidence: 'high',
    classification: 'contextual_risk', explanation: 'La política del documento permite compartir la ruta y la consulta en ciertos cruces de origen.',
    limitations: 'Los atributos de cada solicitud, el esquema y el navegador pueden restringir lo enviado.',
    remediation: 'Adopta strict-origin-when-cross-origin o una política más restrictiva según el sitio.',
  },
  'privacy.cache.shared_sensitive': {
    category: 'privacy', title: 'Caché compartida habilitada en respuesta con datos redactados', severity: 'medium', confidence: 'medium',
    classification: 'contextual_risk', explanation: 'Una respuesta GET con señales de datos sensibles permite almacenamiento compartido mediante public o s-maxage.',
    limitations: 'La redacción es heurística y la directiva declara una posibilidad. La reutilización efectiva depende de la caché y sus reglas.',
    remediation: 'Revisa la sensibilidad de la respuesta y usa Cache-Control: private, no-store si contiene datos que no deben almacenarse.',
  },
  'http.cookie.secure': {
    category: 'http_policy', title: 'Cookie con nombre afín a sesión sin Secure', severity: 'medium', confidence: 'medium',
    classification: 'contextual_risk', explanation: 'Una respuesta de red declaró una cookie cuyo nombre sugiere credenciales y omitió Secure.',
    limitations: 'La clasificación usa el nombre durante la captura. La aceptación y los envíos posteriores de la cookie quedan fuera de la observación.',
    remediation: 'Emite las cookies de sesión sobre HTTPS con Secure y revisa su alcance.',
  },
  'http.cookie.httponly': {
    category: 'http_policy', title: 'Cookie con nombre afín a sesión sin HttpOnly', severity: 'low', confidence: 'medium',
    classification: 'contextual_risk', explanation: 'Una respuesta de red declaró una cookie con nombre afín a credenciales y omitió HttpOnly.',
    limitations: 'La finalidad es heurística y la observación no mide accesibilidad efectiva desde JavaScript.',
    remediation: 'Usa HttpOnly para cookies de sesión que deban quedar fuera del alcance de JavaScript.',
  },
  'http.cookie.samesite_unset': {
    category: 'http_policy', title: 'Cookie con nombre afín a sesión sin SameSite válido', severity: 'low', confidence: 'medium',
    classification: 'contextual_risk', explanation: 'Una cookie con nombre afín a credenciales omite SameSite o usa un valor no reconocido.',
    limitations: 'El navegador puede aplicar un valor por defecto. La observación no valida flujos entre sitios.',
    remediation: 'Declara SameSite=Lax o Strict si el flujo lo permite y revisa las excepciones entre sitios.',
  },
  'http.cookie.samesite_none_insecure': {
    category: 'http_policy', title: 'Cookie declarada con SameSite=None y sin Secure', severity: 'low', confidence: 'high',
    classification: 'direct_observation', explanation: 'Una cookie observada combina SameSite=None con la ausencia de Secure.',
    limitations: 'La cabecera solo refleja lo que intentó declarar el servidor. El navegador puede rechazarla.',
    remediation: 'Si hace falta una cookie entre sitios, usa SameSite=None junto con Secure sobre HTTPS.',
  },
  'privacy.sensitive.url': {
    category: 'privacy', title: 'Señal de material sensible en una URL', severity: 'medium', confidence: 'medium',
    classification: 'contextual_risk', explanation: 'La etapa de redacción transformó material con apariencia de credenciales en una URL observada.',
    limitations: 'Los patrones pueden coincidir con datos sintéticos o inofensivos. No se comprueba la validez del material.',
    remediation: 'Evita credenciales en URLs y revisa su propagación a historial, registros y referentes.',
  },
  'privacy.sensitive.body': {
    category: 'privacy', title: 'Señal de material sensible en contenido cliente', severity: 'medium', confidence: 'medium',
    classification: 'contextual_risk', explanation: 'Los diagnósticos de redacción o las rutas JSON detectaron campos o texto con apariencia de datos sensibles.',
    limitations: 'La señal es heurística. Puede corresponder a datos esperados, valores inofensivos o fixtures.',
    remediation: 'Revisa si el navegador necesita recibir o enviar esos datos y limita su alcance y vigencia.',
  },
  'privacy.sensitive.cleartext': {
    category: 'privacy', title: 'Señal de datos sensibles sobre transporte sin TLS', severity: 'medium', confidence: 'medium',
    classification: 'contextual_risk', explanation: 'La evidencia HTTP o WebSocket observada usa un esquema sin TLS y activó la redacción de datos sensibles.',
    limitations: 'Se excluye loopback. La señal no verifica las credenciales ni observa intermediarios.',
    remediation: 'Usa HTTPS o WSS y evita colocar credenciales en URLs o cargas innecesarias.',
  },
  'js.client.privilege_condition': {
    category: 'client_security', title: 'Condición cliente con nombre afín a autorización', severity: 'info', confidence: 'medium',
    classification: 'direct_observation', explanation: 'El AST contiene una condición que consulta un identificador asociado por nombre a permisos o autenticación.',
    limitations: 'El análisis estático observa una posible decisión de interfaz. No evalúa permisos en el servidor ni ejecución de esa rama.',
    remediation: 'Mantén las comprobaciones de interfaz y verifica permisos en el servidor para cada operación protegida.',
  },
  'js.client.credential_storage': {
    category: 'privacy', title: 'Escritura en almacenamiento web con clave afín a credenciales', severity: 'low', confidence: 'medium',
    classification: 'contextual_risk', explanation: 'El AST contiene una llamada reconocible a setItem con una clave de nombre afín a credenciales.',
    limitations: 'La llamada puede estar sin ejecutar o referirse a un objeto local. El valor almacenado y su validez son desconocidos.',
    remediation: 'Evita almacenar credenciales duraderas donde JavaScript pueda leerlas y revisa las alternativas para el flujo.',
  },
} as const satisfies Record<string, Rule>;

export type SecurityRuleId = keyof typeof securityRules;
export function labSecurityCode(ruleId: SecurityRuleId): string {
  return 'LAB_SECURITY_' + ruleId.toUpperCase().replaceAll('.', '_');
}

interface SecurityEvidence {
  type: RawEvidence['type'];
  url: string;
  endpoint: string | null;
  status: number | null;
  method: string | null;
  mime: string | null;
  resource: string | null;
  state: RawEvidence['state'];
  delivery: string | null;
  policies: ResponsePolicies | null;
  redactions: RedactionDiagnostics | null;
  fieldsLimited: boolean;
  redactedCredentialFields: boolean;
  javascript?: { signals: readonly ClientSecuritySignal[]; partial: boolean };
}

const missingBodies = new Set<RawEvidence['state']>([
  'body_limit', 'read_limit', 'not_measured', 'unavailable', 'invalid_json', 'interrupted', 'failed',
  'storage_limit', 'policy_limit',
]);
const severityPriority = { medium: 0, low: 1, info: 2 };
export function rulePriority(ruleId: SecurityRuleId): number {
  return severityPriority[securityRules[ruleId].severity];
}

export function credentialFieldPath(path: string): boolean {
  return /(?:\.|\[")(?:password|passwd|authorization|credentials?|api[-_]?key|access[-_]?token|refresh[-_]?token|session[-_]?id|private[-_]?key|csrf[-_]?token|jwt)(?:"\])?(?:\[\])*$/i.test(path);
}

export function evaluateSecurity(input: SecurityEvidence) {
  const url = new URL(input.url);
  const scope = input.endpoint ?? url.origin + url.pathname;
  const rules = new Map<SecurityRuleId, string>();
  const issues: string[] = [];
  const add = (ruleId: SecurityRuleId, location = scope) => rules.set(ruleId, location);
  const diagnostics = input.redactions;
  const sensitiveUrl = Boolean(diagnostics?.sensitiveUrl);
  const sensitiveBody = Boolean(diagnostics?.fields || diagnostics?.sensitiveText || input.redactedCredentialFields);
  const hostname = url.hostname.toLowerCase().replace(/\.$/, '');
  const loopback = hostname === 'localhost' || hostname.endsWith('.localhost') ||
    hostname.startsWith('127.') && isIP(hostname) === 4 || hostname === '[::1]';
  if (sensitiveUrl && input.type !== 'ws_frame') add('privacy.sensitive.url');
  if (sensitiveBody) add('privacy.sensitive.body');
  const observedStatus = input.status ?? 0;
  const cleartextNetwork = url.protocol === 'http:' && input.delivery === 'network' &&
    (observedStatus >= 200 && observedStatus < 300 || observedStatus >= 400 && observedStatus < 600) ||
    url.protocol === 'ws:' && (input.type === 'ws_frame' || observedStatus === 101);
  if (!loopback && cleartextNetwork &&
      (sensitiveBody || sensitiveUrl && input.type !== 'ws_frame')) add('privacy.sensitive.cleartext');
  if (input.fieldsLimited || diagnostics?.depth) issues.push('STRUCTURE_PARTIAL');
  if (!diagnostics || diagnostics.legacy) issues.push('REDACTION_DIAGNOSTICS_PARTIAL');
  if (missingBodies.has(input.state)) issues.push('CONTENT_UNAVAILABLE');
  if (input.javascript?.partial) issues.push('JAVASCRIPT_PARTIAL');
  if (input.javascript?.signals.includes('privilege_condition')) add('js.client.privilege_condition');
  if (input.javascript?.signals.includes('credential_storage_write')) add('js.client.credential_storage');

  if (input.type === 'http') {
    const p = input.policies;
    if (input.status === null) issues.push('HTTP_RESPONSE_UNOBSERVED');
    else if (!p) issues.push('HTTP_POLICIES_UNAVAILABLE');
    else {
      if (policyFields.some(key => p[key] === 'unavailable') ||
          typeof p.cookies === 'object' && p.cookies.partial) issues.push('HTTP_POLICIES_PARTIAL');
      if (policyFields.some(key => p[key] === 'invalid') ||
          Array.isArray(p.csp) && p.csp.some(item => item.framing === 'unknown')) {
        issues.push('HTTP_POLICIES_UNINTERPRETED');
      }
      const resource = input.resource?.toLowerCase();
      const status = input.status;
      const usable = input.method !== 'HEAD' && input.state !== 'failed' && input.state !== 'interrupted' &&
        status >= 200 && status < 600 && ![204, 205, 206].includes(status) && (status < 300 || status >= 400);
      const document = usable && resource === 'document' && ['text/html', 'application/xhtml+xml'].includes(input.mime ?? '');
      if (document) {
        if (p.csp === 'absent') add('http.csp.missing');
        if (Array.isArray(p.csp) && p.csp.every(item => item.script === 'inline' || item.script === 'unrestricted')) {
          add('http.csp.inline');
        }
        const frames = Array.isArray(p.csp) ? p.csp.map(item => item.framing) : [];
        const cspAllowsFraming = p.csp === 'absent' ||
          Array.isArray(p.csp) && frames.every(frame => frame === 'unrestricted' || frame === 'unspecified');
        if (cspAllowsFraming && (frames.includes('unrestricted') || p.frameOptions === 'absent')) {
          add('http.framing.unspecified');
        }
        if (p.referrer === 'unsafe-url' || p.referrer === 'no-referrer-when-downgrade') add('http.referrer.full_url');
      }
      if (!loopback && !hostname.startsWith('[') && !isIP(hostname) && url.protocol === 'https:' && input.delivery === 'network') {
        if (document && p.hsts === 'absent') add('http.hsts.missing', url.origin);
        if (typeof p.hsts === 'object' && p.hsts.maxAge === 'zero') add('http.hsts.disabled', url.origin);
      }
      if (usable && status < 300 && (resource === 'script' || resource === 'stylesheet') && p.contentTypeOptions === 'absent') {
        add('http.nosniff.missing');
      }
      if (input.method === 'GET' && status === 200 && sensitiveBody && typeof p.cache === 'object') {
        const cache = p.cache;
        if (!cache.private && !cache.noStore && !cache.noCache && cache.sharedMaxAge !== 'zero' &&
            (cache.public || cache.sharedMaxAge === 'positive')) add('privacy.cache.shared_sensitive');
      }
      if (input.delivery === 'network' && typeof p.cookies === 'object') {
        for (const cookie of p.cookies.entries) {
          if (cookie.sameSite === 'none' && !cookie.secure) add('http.cookie.samesite_none_insecure');
          if (!cookie.credentialLike) continue;
          if (!cookie.secure) add('http.cookie.secure');
          if (!cookie.httpOnly) add('http.cookie.httponly');
          if (cookie.sameSite === 'unspecified' || cookie.sameSite === 'invalid') add('http.cookie.samesite_unset');
        }
      }
    }
  }
  return { findings: [...rules].map(([ruleId, scope]) => ({ ruleId, scope })), issues };
}
