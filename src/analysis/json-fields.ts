const maxFields = 256;

export interface JsonFields {
  paths: string[];
  limited: boolean;
}

export function jsonFields(value: unknown): JsonFields {
  const paths = new Set<string>();
  let limited = false;

  function visit(entry: unknown, path: string): void {
    if (limited || paths.has(path) && (entry === null || typeof entry !== 'object')) return;
    if (!paths.has(path) && (paths.size === maxFields || path.length > 1024)) {
      limited = true;
      return;
    }
    paths.add(path);
    if (Array.isArray(entry)) {
      for (const item of entry) {
        visit(item, path + '[]');
        if (limited) break;
      }
    } else if (entry !== null && typeof entry === 'object') {
      for (const [key, item] of Object.entries(entry)) {
        const suffix = /^[A-Za-z_$][\w$]*$/.test(key) ? '.' + key : '[' + JSON.stringify(key) + ']';
        visit(item, path + suffix);
        if (limited) break;
      }
    }
  }

  visit(value, '$');
  return { paths: [...paths], limited };
}
