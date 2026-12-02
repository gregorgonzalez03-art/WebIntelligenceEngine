import { WieError } from '../model.js';

export function parseHttpUrl(value: string): URL {
  const url = URL.parse(value);
  if (!url || !['http:', 'https:'].includes(url.protocol) || url.username || url.password) {
    throw new WieError('INVALID_URL', 'Se requiere una URL HTTP o HTTPS sin credenciales.');
  }
  return url;
}

export function networkOrigin(value: string): string | undefined {
  const url = URL.parse(value);
  switch (url?.protocol) {
    case 'http:': case 'https:': return url.origin;
    case 'ws:': return 'http://' + url.host;
    case 'wss:': return 'https://' + url.host;
    default: return undefined;
  }
}

export function allowedOrigins(values: readonly string[], startUrl: string): ReadonlySet<string> {
  const origins = new Set(values.map(value => {
    const url = parseHttpUrl(value);
    if (url.href !== url.origin + '/') {
      throw new WieError('INVALID_ORIGIN', 'Cada origen debe contener solo esquema, host y puerto opcional.');
    }
    return url.origin;
  }));
  if (!origins.has(parseHttpUrl(startUrl).origin)) {
    throw new WieError('OUT_OF_SCOPE', 'Incluye el origen de la URL inicial mediante --origin.');
  }
  return origins;
}
