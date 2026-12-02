export const policyFields = [
  'csp', 'cspReportOnly', 'hsts', 'contentTypeOptions', 'frameOptions', 'referrer', 'cache', 'cookies',
] as const;

type Policy<T> = 'absent' | 'unavailable' | 'invalid' | T;
type Age = 'zero' | 'positive';
interface Csp {
  script: 'unrestricted' | 'inline' | 'restricted';
  framing: 'unspecified' | 'unrestricted' | 'restricted' | 'unknown';
}
interface CacheControl {
  public: boolean;
  private: boolean;
  noStore: boolean;
  noCache: boolean;
  maxAge: Age | null;
  sharedMaxAge: Age | null;
}
interface CookieAttributes {
  credentialLike: boolean;
  secure: boolean;
  httpOnly: boolean;
  sameSite: 'strict' | 'lax' | 'none' | 'unspecified' | 'invalid';
  domainScoped: boolean;
  partitioned: boolean;
}
const referrers = [
  'no-referrer', 'no-referrer-when-downgrade', 'same-origin', 'origin', 'strict-origin', 'origin-when-cross-origin',
  'strict-origin-when-cross-origin', 'unsafe-url',
] as const;

export interface ResponsePolicies {
  csp: Policy<Csp[]>;
  cspReportOnly: Policy<Csp[]>;
  hsts: Policy<{ maxAge: Age; includeSubDomains: boolean }>;
  contentTypeOptions: Policy<'nosniff'>;
  frameOptions: Policy<'deny' | 'sameorigin'>;
  referrer: Policy<typeof referrers[number]>;
  cache: Policy<CacheControl>;
  cookies: Policy<{ entries: CookieAttributes[]; partial: boolean }>;
}

const names = {
  csp: 'content-security-policy', cspReportOnly: 'content-security-policy-report-only',
  hsts: 'strict-transport-security', contentTypeOptions: 'x-content-type-options',
  frameOptions: 'x-frame-options', referrer: 'referrer-policy',
  cache: 'cache-control', cookies: 'set-cookie',
} satisfies Record<typeof policyFields[number], string>;
const allowlisted = new Set<string>(Object.values(names));
const maxHeaderBytes = 8192;
const token = /^[!#$%&'*+.^_abcdefghijklmnopqrstuvwxyz0-9\x60|~-]+$/i;

function age(value: string): Age | null {
  const digits = /^(\d+)$|^"(\d+)"$/.exec(value);
  const number = digits?.[1] ?? digits?.[2];
  return number ? /[1-9]/.test(number) ? 'positive' : 'zero' : null;
}

function csp(value: string): Policy<Csp[]> {
  const parts = value.split(/[,\n]/).filter(part => part.trim());
  if (!parts.length) return 'invalid';
  if (parts.length > 8 || parts.some(part => part.split(';').length > 64)) return 'unavailable';
  return parts.map(part => {
    const directives = new Map<string, string[]>();
    for (const entry of part.split(';')) {
      const [name = '', ...sources] = entry.trim().split(/[\t ]+/);
      const key = name.toLowerCase();
      if (!directives.has(key)) directives.set(key, sources);
    }
    const script = directives.get('script-src-elem') ?? directives.get('script-src') ?? directives.get('default-src');
    const frames = directives.get('frame-ancestors');
    const inline = script?.some(source => /^'unsafe-inline'$/i.test(source));
    const nonceOrHash = script?.some(source => /^'(?:nonce-|sha(?:256|384|512)-)[a-z0-9+/_-]+=*'$/i.test(source));
    const dynamic = script?.some(source => /^'strict-dynamic'$/i.test(source));
    const sandbox = directives.get('sandbox');
    const scriptsBlocked = sandbox && !sandbox.some(source => source.toLowerCase() === 'allow-scripts');
    const framing = !frames ? 'unspecified' : frames.includes('*') ? 'unrestricted' :
      !frames.length || frames.every(source => /^(?:'(?:self|none)'|(?:[a-z][a-z0-9+.-]*:\/\/)?(?:\*\.)?[a-z0-9.-]+(?::(?:\d+|\*))?)$/i.test(source))
        ? 'restricted' : 'unknown';
    return { script: scriptsBlocked ? 'restricted' : !script ? 'unrestricted' :
      inline && !dynamic && !nonceOrHash ? 'inline' : 'restricted', framing };
  });
}

function hsts(value: string): ResponsePolicies['hsts'] {
  // A repeated field is ambiguous in the browser snapshot.
  if (/[,\n]/.test(value)) return 'invalid';
  let maxAge: Age | null = null;
  let includeSubDomains = false;
  for (const entry of value.split(';')) {
    const [key = '', val, extra] = entry.trim().split('=');
    switch (key.trim().toLowerCase()) {
      case 'max-age':
        if (maxAge || extra !== undefined || !(maxAge = age(val?.trim() ?? ''))) return 'invalid';
        break;
      case 'includesubdomains':
        if (includeSubDomains || val !== undefined) return 'invalid';
        includeSubDomains = true;
        break;
    }
  }
  return maxAge ? { maxAge, includeSubDomains } : 'invalid';
}

function cache(value: string): ResponsePolicies['cache'] {
  // Quoted field lists can contain commas. Their field names are discarded.
  const entries = value.match(/(?:[^,"\n]+|"(?:\\.|[^"\\])*")+|[,\n]/g) ?? [];
  if (!entries.length || entries.join('') !== value) return 'invalid';
  const result: CacheControl = { public: false, private: false, noStore: false, noCache: false,
    maxAge: null, sharedMaxAge: null };
  for (const entry of entries) {
    if (entry === ',' || entry === '\n') continue;
    const match = /^([^=\s]+)\s*(?:=\s*(.*))?$/.exec(entry.trim());
    if (!match) continue;
    const key = match[1]?.toLowerCase();
    const val = match[2];
    if (val === undefined) {
      if (key === 'public') result.public = true;
      if (key === 'private') result.private = true;
      if (key === 'no-store') result.noStore = true;
      if (key === 'no-cache') result.noCache = true;
    }
    if (key === 'max-age' || key === 's-maxage') {
      const field = key === 'max-age' ? 'maxAge' : 'sharedMaxAge';
      const parsed = age(val ?? '');
      if (result[field] || !parsed) return 'invalid';
      result[field] = parsed;
    }
  }
  return result;
}

function cookies(value: string): ResponsePolicies['cookies'] {
  const entries: CookieAttributes[] = [];
  const lines = value.split(/\r?\n/);
  let partial = lines.length > 32;
  for (const line of lines.slice(0, 32)) {
    const [pair = '', ...attrs] = line.split(';');
    const separator = pair.indexOf('=');
    const name = pair.slice(0, Math.max(0, separator)).trim();
    // Commas in Expires are valid. A merged Set-Cookie line cannot be split safely.
    if (!token.test(name) || /,\s*[^\s;,=]+\s*=/.test(line)) {
      partial = true;
      continue;
    }
    const entry: CookieAttributes = {
      credentialLike: /(?:session|sessid|(?:^|[-_])sid(?:$|[-_])|(?:access|refresh|auth)[_-]?token|^auth$|^jwt$)/i.test(name),
      secure: false, httpOnly: false, sameSite: 'unspecified', domainScoped: false, partitioned: false,
    };
    for (const attr of attrs) {
      const [key = '', ...rest] = attr.trim().split('=');
      const val = rest.join('=').trim().toLowerCase();
      switch (key.trim().toLowerCase()) {
        case 'secure': entry.secure = true; break;
        case 'httponly': entry.httpOnly = true; break;
        case 'partitioned': entry.partitioned = true; break;
        case 'domain': entry.domainScoped = Boolean(val); break;
        case 'samesite':
          entry.sameSite = val === 'none' || val === 'lax' || val === 'strict' ? val : 'invalid';
          break;
      }
    }
    entries.push(entry);
  }
  return entries.length ? { entries, partial } : 'invalid';
}

export function projectResponsePolicies(headers: Readonly<Record<string, string>> | undefined,
    options: { cookiesUnavailable?: boolean; missingUnavailable?: boolean } = {}): ResponsePolicies {
  const fields = new Map<string, string | null>();
  let complete = headers !== undefined;
  let inspected = 0;
  for (const name in headers) {
    if (!Object.hasOwn(headers, name)) continue;
    if (++inspected > 256) {
      complete = false;
      break;
    }
    if (name.length > 64) continue;
    const key = name.toLowerCase();
    if (!allowlisted.has(key)) continue;
    const value = headers[name];
    const previous = fields.get(key);
    const combined = typeof value === 'string' && value.length <= maxHeaderBytes && previous !== null
      ? previous === undefined ? value : previous + '\n' + value : null;
    fields.set(key, combined !== null && Buffer.byteLength(combined) <= maxHeaderBytes ? combined : null);
  }
  function read<T>(key: typeof policyFields[number], parse: (value: string) => Policy<T>): Policy<T> {
    const value = fields.get(names[key]);
    if (!complete || value === null) return 'unavailable';
    if (value === undefined) {
      return options.missingUnavailable || key === 'cookies' && options.cookiesUnavailable ? 'unavailable' : 'absent';
    }
    return parse(value.trim());
  }
  return {
    csp: read('csp', csp),
    cspReportOnly: read('cspReportOnly', csp),
    hsts: read('hsts', hsts),
    contentTypeOptions: read('contentTypeOptions', value =>
      value.split(/[,\n]/, 1)[0]?.trim().toLowerCase() === 'nosniff' ? 'nosniff' : 'invalid'),
    frameOptions: read('frameOptions', value => {
      const tokens = value.toLowerCase().split(/[,\n]/).map(part => part.trim());
      const first = tokens[0];
      return (first === 'deny' || first === 'sameorigin') && tokens.every(part => part === first) ? first : 'invalid';
    }),
    referrer: read('referrer', value => {
      const tokens = value.toLowerCase().split(/[,\n]/).map(part => part.trim());
      return tokens.findLast((part): part is typeof referrers[number] => referrers.some(item => item === part)) ?? 'invalid';
    }),
    cache: read('cache', cache),
    cookies: read('cookies', cookies),
  };
}
