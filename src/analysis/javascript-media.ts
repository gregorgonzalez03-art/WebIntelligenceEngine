import type { RawEvidence } from '../model.js';

export type JavaScriptKind = 'script' | 'map';

export function javascriptKind(item: Pick<RawEvidence, 'url' | 'type' | 'resource' | 'mime'>): JavaScriptKind | null {
  if (item.type !== 'http') return null;
  const path = URL.parse(item.url)?.pathname ?? '';
  const mime = item.mime ?? '';
  if (/\.map$/i.test(path) || mime === 'application/source-map+json') return 'map';
  if (/^(?:application|text)\/(?:x-)?(?:java|ecma)script$/.test(mime)) return 'script';
  if (!mime || mime === 'text/plain' || mime === 'application/octet-stream') {
    if (item.resource === 'Script' || /\.(?:[cm]?js)$/i.test(path)) return 'script';
  }
  return null;
}

export const unsupportedMapReference = 'wie-unsupported-source-map';
export const mapDirective = /^\s*[#@]\s*sourceMappingURL\s*=\s*(.*?)\s*$/s;
