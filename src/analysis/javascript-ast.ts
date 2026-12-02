import { parse } from '@babel/parser';
import { VISITOR_KEYS, type Node } from '@babel/types';
import { WieError } from '../model.js';

const MiB = 1024 * 1024;
const scriptLimits = {
  sanitizeBytes: [2 * MiB, 4 * MiB],
  sanitizeNodes: [250_000, 500_000],
  analyzeBytes: [2 * MiB, 4 * MiB],
  analyzeNodes: [50_000, 250_000],
  observations: [256, 1024],
  runBytes: [16 * MiB, 32 * MiB],
} as const;

export type ScriptBudgets = Readonly<Record<keyof typeof scriptLimits, number>>;
export function scriptBudgets(input: unknown = {}): ScriptBudgets {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new WieError('INVALID_BUDGET', 'Los presupuestos de scripts requieren un objeto JSON.');
  }
  const options = input as Record<string, unknown>;
  if (Object.keys(options).some(key => !Object.hasOwn(scriptLimits, key))) {
    throw new WieError('INVALID_BUDGET', 'Campo desconocido en los presupuestos de scripts.');
  }
  const budgets = {} as Record<keyof ScriptBudgets, number>;
  for (const key of Object.keys(scriptLimits) as (keyof ScriptBudgets)[]) {
    const [fallback, max] = scriptLimits[key];
    const value = Object.hasOwn(options, key) ? options[key] : fallback;
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1 || value > max) {
      throw new WieError('INVALID_BUDGET', 'Presupuesto inválido para scripts.' + key + '.');
    }
    budgets[key] = value;
  }
  // A full-sized script or map must fit in a fresh analysis batch.
  if (budgets.runBytes < Math.max(budgets.sanitizeBytes, budgets.analyzeBytes)) {
    throw new WieError('INVALID_BUDGET', 'scripts.runBytes debe cubrir los límites de bytes por archivo.');
  }
  return budgets;
}

export const defaultScriptBudgets = Object.freeze(scriptBudgets());
export const maxEmbeddedSources = 32;
export const maxAstDepth = 256;

export function parseScript(source: string) {
  return parse(source, { sourceType: 'unambiguous', attachComment: false, createImportExpressions: true });
}

export interface AstContext {
  parent: Node | null;
  key: string;
}

export function visitAst(root: Node, maxNodes: number,
    enter: (node: Node, context: AstContext) => void | 'skip' | 'stop'): boolean {
  let nodes = 0;
  function visit(node: Node, parent: Node | null, key: string, depth: number): boolean {
    if (nodes === maxNodes || depth > maxAstDepth) return false;
    nodes++;
    const action = enter(node, { parent, key });
    if (action === 'stop') return false;
    if (action === 'skip') return true;
    const fields = node as unknown as Record<string, Node | (Node | null)[] | undefined>;
    for (const name of VISITOR_KEYS[node.type] ?? []) {
      const child = fields[name];
      if (Array.isArray(child)) {
        for (let index = 0; index < child.length; index++) {
          if (nodes === maxNodes) return false;
          const item = child[index];
          if (item && !visit(item, node, name, depth + 1)) return false;
        }
      } else if (child && !visit(child, node, name, depth + 1)) return false;
    }
    return true;
  }
  return visit(root, null, '', 0);
}

export function staticKey(node: Node, computed = false): string | undefined {
  if (!computed && node.type === 'Identifier') return node.name;
  if (node.type === 'StringLiteral' || node.type === 'NumericLiteral') return String(node.value);
  if (node.type === 'TemplateLiteral' && !node.expressions.length) return node.quasis[0]?.value.cooked ?? undefined;
  if (node.type === 'PrivateName') return '#' + node.id.name;
  return undefined;
}

export function memberKey(node: Node): string | undefined {
  return node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression'
    ? staticKey(node.property, node.computed) : undefined;
}

export function writtenKey(node: Node): string | undefined {
  return node.type === 'Identifier' ? node.name : memberKey(node);
}
