import { defaultScriptBudgets, maxEmbeddedSources } from '../analysis/javascript-ast.js';
import type { sanitizeScript } from './javascript.js';

export interface SanitizedMap {
  sources: ({ body: string; altered: boolean } | { failure: string })[];
  limited: boolean;
}

export function sanitizeSourceMap(body: string, sanitize: (code: string) => ReturnType<typeof sanitizeScript>,
    maxBytes = defaultScriptBudgets.sanitizeBytes):
    { map: SanitizedMap; text: number; fields: number; sensitiveText: number } | { failure: string } {
  if (Buffer.byteLength(body) > maxBytes) return { failure: 'SOURCEMAP_SANITIZE_BYTES' };
  let value: unknown;
  try { value = JSON.parse(body.replace(/^\uFEFF/, '')) as unknown; }
  catch { return { failure: 'SOURCEMAP_PARSE_FAILED' }; }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return { failure: 'SOURCEMAP_UNSUPPORTED' };
  const input = value as Record<string, unknown>;
  if (input.version !== 3 || Object.hasOwn(input, 'sections') || typeof input.mappings !== 'string' || !Array.isArray(input.sources)) {
    return { failure: 'SOURCEMAP_UNSUPPORTED' };
  }
  if (input.sourcesContent == null || Array.isArray(input.sourcesContent) && !input.sourcesContent.length) {
    return { failure: 'SOURCEMAP_NO_SOURCES_CONTENT' };
  }
  if (!Array.isArray(input.sourcesContent) || input.sourcesContent.length !== input.sources.length) {
    return { failure: 'SOURCEMAP_UNSUPPORTED' };
  }
  let text = 0;
  let fields = 0;
  let sensitiveText = 0;
  const sources = input.sourcesContent.slice(0, maxEmbeddedSources).map((entry: unknown) => {
    if (typeof entry !== 'string') return { failure: entry === null ? 'SOURCE_CONTENT_MISSING' : 'SOURCEMAP_UNSUPPORTED' };
    // Embedded sources are self-contained. Their map locators have no captured URL base.
    const result = sanitize(entry);
    if ('failure' in result) return result;
    text += result.text;
    fields += result.fields;
    sensitiveText += result.sensitiveText;
    return { body: result.body, altered: result.text > 0 || result.fields > 0 };
  });
  return { map: { sources, limited: input.sourcesContent.length > maxEmbeddedSources }, text, fields, sensitiveText };
}
