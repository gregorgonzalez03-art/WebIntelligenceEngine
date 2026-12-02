import { createHash } from 'node:crypto';

export const redacted = '[REDACTED]';

export function containsNewRedaction(before: string, after: string): boolean {
  const marker = /\[REDACTED\]|%5BREDACTED%5D/gi;
  return (after.match(marker)?.length ?? 0) > (before.match(marker)?.length ?? 0);
}
export type DataType = 'object' | 'array' | 'string' | 'number' | 'boolean' | 'null' | 'redacted';

export interface Field {
  path: string;
  types: DataType[];
  occurrences: number;
  values: string[];
  limited: boolean;
}

export interface Structure {
  fields: Field[];
  limited: boolean;
  shape: string | null;
  content: string | null;
}

export function digest(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

function jsonKind(value: unknown): DataType {
  if (typeof value === 'string' && (value.includes(redacted) || /%5BREDACTED%5D/i.test(value))) return 'redacted';
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  const kind = typeof value;
  return kind === 'string' || kind === 'number' || kind === 'boolean' ? kind : 'object';
}

const maxPaths = 1024;
const maxValues = 32;
const maxDepth = 48;
const maxNodes = 100_000;

export function analyzeJson(value: unknown): Structure {
  const fields = new Map<string, { types: Set<DataType>; occurrences: number; values: Set<string>; limited: boolean }>();
  let limited = false;
  let hasRedactions = false;
  let nodes = 0;

  function visit(entry: unknown, path: string, depth: number): { value: unknown; signature: string } {
    nodes++;
    if (depth > maxDepth) {
      limited = true;
      return { value: null, signature: 'omitted' };
    }
    const kind = jsonKind(entry);
    hasRedactions ||= kind === 'redacted';
    let field = fields.get(path);
    if (!field && fields.size < maxPaths && path.length <= 1024) {
      field = { types: new Set(), occurrences: 0, values: new Set(), limited: false };
      fields.set(path, field);
    }
    if (!field) limited = true;
    else {
      field.types.add(kind);
      field.occurrences++;
      if (kind !== 'array' && kind !== 'object' && kind !== 'redacted') {
        const hash = digest(JSON.stringify(entry));
        if (field.values.size < maxValues) field.values.add(hash);
        else if (!field.values.has(hash)) field.limited = true;
      }
    }
    if (Array.isArray(entry)) {
      const items: ReturnType<typeof visit>[] = [];
      for (let index = 0; index < entry.length; index++) {
        if (nodes >= maxNodes) { limited = true; break; }
        items.push(visit(entry[index], path + '[]', depth + 1));
      }
      const variants = [...new Set(items.map(item => item.signature))].sort();
      return { value: items.map(item => item.value), signature: 'a:' + digest(JSON.stringify(variants)) };
    }
    if (entry !== null && typeof entry === 'object') {
      const items: (readonly [string, ReturnType<typeof visit>])[] = [];
      const object = entry as Record<string, unknown>;
      for (const key in object) {
        if (!Object.hasOwn(object, key)) continue;
        if (nodes >= maxNodes) { limited = true; break; }
        items.push([key, visit(object[key], path + jsonPathKey(key), depth + 1)]);
      }
      items.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0);
      return {
        value: Object.fromEntries(items.map(([key, item]) => [key, item.value])),
        signature: 'o:' + digest(JSON.stringify(items.map(([key, item]) => [key, item.signature]))),
      };
    }
    return { value: entry, signature: kind };
  }

  const canonical = visit(value, '$', 0);
  const observed: Field[] = [...fields].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
    .map(([path, field]) => ({
      path, types: [...field.types].sort(), occurrences: field.occurrences,
      values: [...field.values].sort(), limited: field.limited,
    }));
  return {
    fields: observed, limited,
    shape: limited ? null : digest(canonical.signature),
    content: limited || hasRedactions ? null : digest(JSON.stringify(canonical.value)),
  };
}

export function jsonPathKey(key: string): string {
  return /^[A-Za-z_$][\w$]*$/.test(key) ? '.' + key : '[' + JSON.stringify(key) + ']';
}
