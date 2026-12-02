import { WieError } from '../model.js';
import { scriptBudgets, type ScriptBudgets } from '../analysis/javascript-ast.js';

const KiB = 1024;
const MiB = KiB * KiB;
export const maxBodyLimit = 16 * MiB;

const ranges = {
  defaultBodyBytes: [0, maxBodyLimit, 64 * KiB],
  readBytes: [1, 256 * MiB, 32 * MiB],
  protocolBytes: [64 * KiB, 512 * MiB, 64 * MiB],
  storageBytes: [1, 8 * 1024 * MiB, 128 * MiB],
  targets: [1, 32, 12],
  requests: [1, 2048, 128],
  sockets: [1, 256, 32],
  frames: [1, 10000, 100],
  reads: [1, 64, 8],
  readQueue: [0, 2048, 64],
  records: [1, 100000, 10000],
  drainMs: [0, 30000, 1500],
} as const;

export type Budgets = { -readonly [K in keyof typeof ranges]: number } & {
  resources: Record<string, number>;
  mimes: Record<string, number>;
  scripts?: ScriptBudgets;
};

function invalid(field: string): never {
  throw new WieError('INVALID_BUDGET', 'Valor de presupuesto inválido para ' + field + '.');
}

export function captureBudgets(input: unknown = {}, defaultOverride?: number): Budgets {
  if (!input || typeof input !== 'object' || Array.isArray(input)) invalid('configuración');
  const options = input as Record<string, unknown>;
  const result = {} as Budgets;
  for (const key of Object.keys(options)) {
    if (!Object.hasOwn(ranges, key) && key !== 'mimes' && key !== 'resources' && key !== 'scripts') invalid('campo desconocido');
  }
  for (const key of Object.keys(ranges) as (keyof typeof ranges)[]) {
    const [min, max, fallback] = ranges[key];
    const value = (key === 'defaultBodyBytes' ? defaultOverride : undefined) ??
      (Object.hasOwn(options, key) ? options[key] : fallback);
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < min || value > max) invalid(key);
    result[key] = value;
  }
  const defaults = defaultOverride === undefined ? { Script: 2 * MiB } : {};
  result.resources = { ...defaults, ...map(options.resources, /^[A-Z][A-Za-z0-9]{0,31}$/, 'resources') };
  result.mimes = {
    ...(defaultOverride === undefined ? { 'application/json': 2 * MiB, 'text/json': 2 * MiB, '*+json': 2 * MiB } : {}),
    ...map(options.mimes, /^(?:[a-z0-9.+_-]+\/(?:[a-z0-9.+_-]+|\*)|\*\+[a-z0-9._-]+)$/, 'mimes'),
  };
  if (Object.hasOwn(options, 'scripts')) result.scripts = scriptBudgets(options.scripts);
  return result;
}

function map(input: unknown, pattern: RegExp, label: string): Record<string, number> {
  if (input === undefined) return {};
  if (!input || typeof input !== 'object' || Array.isArray(input)) invalid(label);
  const entries = Object.entries(input);
  if (entries.length > 64) invalid(label);
  return Object.fromEntries(entries.map(([key, value]) => {
    if (!pattern.test(key) || typeof value !== 'number' || !Number.isSafeInteger(value) ||
        value < 0 || value > maxBodyLimit) invalid(label);
    return [key, value];
  }));
}

export function bodyBytes(budgets: Budgets, resource = '', mime = ''): number {
  const suffix = mime.lastIndexOf('+');
  return budgets.mimes[mime] ?? budgets.resources[resource] ??
    (suffix === -1 ? undefined : budgets.mimes['*' + mime.slice(suffix)]) ??
    budgets.mimes[mime.split('/')[0] + '/*'] ?? budgets.defaultBodyBytes;
}
