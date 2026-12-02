import type { RawEvidence } from '../model.js';
import type { Node } from '@babel/types';
import { javascriptKind } from '../analysis/javascript-media.js';
import { defaultScriptBudgets } from '../analysis/javascript-ast.js';
import { containsNewRedaction, redacted as hidden } from '../analysis/structure.js';
import { sanitizeScript } from './javascript.js';
import { sanitizeSourceMap } from './source-map.js';

const maxDepth = 48;
const secretKey = /(?:^(?:auth|authentication|authorization|credential|credentials|cookie|cookies|jwt|otp|pin|pkce|pwd|key|code|signature|sig)$|password|passwd|passphrase|secret|token|setcookie|authorization|apikey|accesskey|privatekey|session|csrf|xsrf|codeverifier|codechallenge)/i;
const keyValue = /(?<![\w?&-])(["']?)([\w.-]{1,120})\1(\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;&<>{}\]]+)/gs;
const authHeader = /(^|[\r\n])(\s*(?:proxy-authorization|authorization|set-cookie|cookie)\s*:\s*)[^\r\n]*/gi;
const authScheme = /\b(?:Bearer\s+[A-Za-z0-9._~+/%=-]+|Basic\s+[A-Za-z0-9+/%]{8,}={0,2})/gi;
const opaqueSecret = /\b(?:eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|(?:sk|rk)_(?:test|live)_[A-Za-z0-9_-]{6,}|(?:gh[pousr]_|github_pat_|xox[baprs]-|sk-|glpat-|npm_)[A-Za-z0-9_-]{8,}|(?:AKIA|ASIA)[A-Z0-9]{16})\b/g;
const privateKey = /-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?(?:-----END [^-]*PRIVATE KEY-----|$)/g;
const controls = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g;

function sensitive(key: string): boolean {
  return secretKey.test(normalize(key));
}

function normalize(key: string): string {
  for (let i = 0; i < 2 && key.includes('%'); i++) {
    try { key = decodeURIComponent(key); } catch { break; }
  }
  return key.normalize('NFKC').toLowerCase().replace(/[^a-z0-9]/g, '');
}

function redactUrls(value: string): string {
  return value.replace(/(?:https?|wss?):\/\/[^\s"'<>]+/gi, match => {
    const url = URL.parse(match);
    if (!url) return hidden;
    const clean = sanitizeUrl(url.href);
    return clean === url.href ? match : clean;
  }).replace(/([?&](?:amp;)?)([\w%.-]{1,120})=([^&#\s"'<>)]*)/gi,
    (match: string, separator: string, field: string, entry: string) => {
      let key = field;
      try { key = decodeURIComponent(field); } catch { /* Keep the literal key. */ }
      return sensitive(key) || redactValue(entry) !== entry ? separator + field + '=%5BREDACTED%5D' : match;
    });
}

function redactText(value: string): string {
  return value.replace(controls, '')
    .replace(privateKey, hidden)
    .replace(authHeader, '$1$2' + hidden)
    .replace(authScheme, hidden)
    .replace(opaqueSecret, hidden)
    .replace(keyValue, (match: string, quote: string, key: string, separator: string) =>
      sensitive(key) ? quote + key + quote + separator + '"' + hidden + '"' : match)
    .replace(/<(?:input|meta)\b[^>]*>/gi, tag => {
      const attributes = tag.matchAll(/\s(name|property|id|type)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi);
      for (const [, name, double, single, unquoted] of attributes) {
        const entry = double ?? single ?? unquoted ?? '';
        if (name?.toLowerCase() === 'type' ? !/^(?:hidden|password)$/i.test(entry) : !sensitive(entry)) continue;
        return tag.replace(/(\b(?:value|content)\s*=\s*)(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '$1"' + hidden + '"');
      }
      return tag;
    })
    .replace(/<([\w.-]{1,120})(?:\s[^>]*)?>([^<]*)<\/\1\s*>/gi,
      (match: string, tag: string) => sensitive(tag) ? '<' + tag + '>' + hidden + '</' + tag + '>' : match);
}

function redactValue(value: string): string {
  try {
    const decoded = decodeURIComponent(value);
    if (redactText(decoded) !== decoded) return hidden;
  } catch {
    // Invalid URL escapes are handled as literal text.
  }
  return redactText(value);
}

export function sanitizeUrl(value: string): string {
  const url = new URL(value);
  url.username = '';
  url.password = '';
  url.hash = '';
  if (url.href.length > 8192) return url.origin + '/%5BREDACTED%5D';
  const path = url.pathname.split('/');
  let hideNext = false;
  const sanitized = path.map(segment => {
    let decoded = segment;
    try { decoded = decodeURIComponent(segment); } catch { /* Keep the literal segment. */ }
    const clean = hideNext && segment ? hidden : redactValue(decoded);
    hideNext = /^(?:auth|authorization|bearer|password|secret|token|access[-_]?token|session|api[-_]?key|code)$/i.test(decoded);
    return clean === decoded ? segment : encodeURIComponent(clean);
  }).join('/');
  const query = new URLSearchParams();
  const originals = [...url.searchParams];
  for (const [key, entry] of originals) {
    query.append(redactValue(key), sensitive(key) ? hidden : redactValue(entry));
  }
  const hasChanges = [...query].some(([key, entry], index) => {
    const original = originals[index];
    return key !== original?.[0] || entry !== original?.[1];
  });
  if (hasChanges) url.search = query.toString();
  url.pathname = sanitized;
  return url.href;
}

export interface RedactionDiagnostics {
  url: number;
  fields: number;
  text: number;
  depth: number;
  malformed: number;
  legacy?: number;
  sensitiveUrl?: number;
  sensitiveText?: number;
}

function noteText(before: string, after: string, diagnostics: RedactionDiagnostics): void {
  if (after === before) return;
  diagnostics.text++;
  if (containsNewRedaction(before, after)) diagnostics.sensitiveText = (diagnostics.sensitiveText ?? 0) + 1;
}

const numericMetadata = /^(?:token(?:count|limit|budget|used|remaining)|(?:max|min|total|used|remaining)tokens|session(?:timeout|timeoutms|ttl|count|duration|durationms)|(?:cookie|password)(?:count|minlength|maxlength))$/;
const authContext = /^(?:auth|authentication|authorization|oauth|oauth2|oidc|credentials?|secrets?|headers|cookies|tokens?)$/i;
const businessContext = /^(?:currenc(?:y|ies)|countr(?:y|ies))$/i;
const headerDescriptors = new Set(['name', 'field', 'key', 'header', 'headername', 'type', 'scheme', 'tokentype']);

function redactJson(value: unknown, depth: number, diagnostics: RedactionDiagnostics,
    context: { auth: boolean; business: boolean }): unknown {
  if (depth > maxDepth) {
    diagnostics.depth++;
    return hidden;
  }
  if (typeof value === 'string') {
    const sanitized = redactText(redactUrls(value));
    noteText(value, sanitized, diagnostics);
    return sanitized;
  }
  if (Array.isArray(value)) {
    if (value.length === 2 && typeof value[0] === 'string' && sensitive(value[0])) {
      if (value[1] !== hidden) diagnostics.fields++;
      return [redactValue(value[0]), hidden];
    }
    return value.map((element: unknown) => redactJson(element, depth + 1, diagnostics, context));
  }
  if (value === null || typeof value !== 'object') return value;
  const entries = Object.entries(value);
  const namedSecret = entries.some(([key, entry]) => headerDescriptors.has(normalize(key)) &&
    typeof entry === 'string' && (sensitive(entry) || /^(?:bearer|basic|digest|api[-_ ]?key)$/i.test(entry)));
  const localAuth = context.auth || namedSecret || entries.some(([key]) => authContext.test(normalize(key)));
  return Object.fromEntries(entries.map(([key, entry]) => {
    const name = normalize(key);
    const safeCount = !localAuth && typeof entry === 'number' && numericMetadata.test(name);
    const safeCode = !localAuth && context.business && name === 'code' &&
      typeof entry === 'string' && /^[A-Z]{2,3}$/.test(entry);
    const looksSensitive = sensitive(key) || (namedSecret && /^(?:value|content|data|credentials?|payload)$/.test(name));
    if (looksSensitive && !safeCount && !safeCode) {
      if (entry !== hidden) diagnostics.fields++;
      return [redactValue(key), hidden];
    }
    return [redactValue(key), redactJson(entry, depth + 1, diagnostics, {
      auth: context.auth || authContext.test(name),
      business: context.business || businessContext.test(name),
    })];
  }));
}

export function isJsonMime(mime: string): boolean {
  return mime === 'application/json' || mime === 'text/json' || mime.endsWith('+json');
}

export function isJsonBody(mime: string, body: string): boolean {
  return isJsonMime(mime) || mime === 'text/plain' &&
    /^\s*(?:\{\s*["}]|\[\s*(?:[\[\]{"-]|\d|true\b|false\b|null\b))/.test(body);
}

export function cleanScriptLiteral(value: string): string {
  return /^\s*data:/i.test(value) ? hidden : redactText(redactUrls(value));
}

function safeMapUrl(reference: string, base: string): string | undefined {
  if (!reference || reference.length > 2048 || /[\s\p{Cc}\p{Cf}]/u.test(reference)) return undefined;
  const url = URL.parse(reference, base);
  if (!url || !['http:', 'https:'].includes(url.protocol)) return undefined;
  const clean = sanitizeUrl(url.href);
  return clean.includes('*/') ? undefined : clean;
}

function scriptSecret(key: string, value?: Node): boolean {
  const name = normalize(key);
  if (value && (value.type === 'NumericLiteral' ||
      value.type === 'UnaryExpression' && ['+', '-'].includes(value.operator) && value.argument.type === 'NumericLiteral') &&
      numericMetadata.test(name)) return false;
  return sensitive(key) || authContext.test(name);
}

export function redactEvidence(input: RawEvidence, limits = defaultScriptBudgets):
    { evidence: RawEvidence; diagnostics: RedactionDiagnostics } {
  const diagnostics: RedactionDiagnostics = { url: 0, fields: 0, text: 0, depth: 0, malformed: 0 };
  const evidence = { ...input, url: sanitizeUrl(input.url) };
  diagnostics.url = Number(evidence.url !== input.url);
  if (diagnostics.url) {
    const original = new URL(input.url);
    const safe = new URL(evidence.url);
    if (original.username || original.password ||
        containsNewRedaction(original.pathname + original.search, safe.pathname + safe.search)) diagnostics.sensitiveUrl = 1;
  }
  if (input.body === undefined) return { evidence, diagnostics };
  const js = javascriptKind(input);
  if (js) {
    const sanitize = (code: string) => sanitizeScript(code, {
      sensitive: scriptSecret, clean: cleanScriptLiteral,
      mapUrl: reference => js === 'map' ? undefined : safeMapUrl(reference, evidence.url),
    }, limits);
    const result = js === 'script' ? sanitize(input.body) : sanitizeSourceMap(input.body, sanitize, limits.sanitizeBytes);
    if ('failure' in result) {
      evidence.state = 'unavailable';
      evidence.failure = result.failure;
      diagnostics.malformed = Number(result.failure.endsWith('PARSE_FAILED'));
      delete evidence.body;
    } else {
      evidence.body = 'body' in result ? result.body : JSON.stringify(result.map);
      diagnostics.fields = result.fields;
      diagnostics.text = result.text;
      if (result.sensitiveText) diagnostics.sensitiveText = result.sensitiveText;
    }
    return { evidence, diagnostics };
  }
  if (isJsonBody(input.mime ?? '', input.body)) {
    try {
      evidence.body = JSON.stringify(redactJson(JSON.parse(input.body.replace(/^\uFEFF/, '')) as unknown,
        0, diagnostics, { auth: false, business: false }));
    } catch {
      evidence.state = 'invalid_json';
      evidence.failure = 'JSON_PARSE_FAILED';
      diagnostics.malformed++;
      delete evidence.body;
    }
  } else {
    evidence.body = redactText(redactUrls(input.body));
    noteText(input.body, evidence.body, diagnostics);
  }
  return { evidence, diagnostics };
}

export function sanitizeEvidence(input: RawEvidence): RawEvidence {
  return redactEvidence(input).evidence;
}
