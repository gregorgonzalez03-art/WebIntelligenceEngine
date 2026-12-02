import type { Node } from '@babel/types';
import { defaultScriptBudgets, memberKey, parseScript, scriptBudgets, staticKey, visitAst, writtenKey } from '../analysis/javascript-ast.js';
import { mapDirective, unsupportedMapReference } from '../analysis/javascript-media.js';
import { containsNewRedaction, redacted } from '../analysis/structure.js';

interface Policy {
  sensitive(key: string, value?: Node): boolean;
  clean(value: string): string;
  mapUrl(reference: string): string | undefined;
}

type SanitizedScript =
  | { body: string; fields: number; text: number; sensitiveText: number }
  | { failure: 'JS_SANITIZE_BYTES' | 'JS_SANITIZE_NODE_LIMIT' | 'JS_PARSE_FAILED' };

interface Edit { start: number; end: number; replacement: string }
const writtenMethods = new Set(['set', 'append', 'setHeader', 'setRequestHeader', 'setItem']);
const descriptors = new Set(['name', 'key', 'field', 'header', 'headername', 'type', 'scheme']);
const descriptorValues = /^(?:value|content|data|payload|credentials?)$/i;

export function sanitizeScript(source: string, policy: Policy, input = defaultScriptBudgets): SanitizedScript {
  const limits = scriptBudgets(input);
  if (Buffer.byteLength(source) > limits.sanitizeBytes) return { failure: 'JS_SANITIZE_BYTES' };
  let ast: ReturnType<typeof parseScript>;
  try { ast = parseScript(source); }
  catch (error) { return { failure: error instanceof RangeError ? 'JS_SANITIZE_NODE_LIMIT' : 'JS_PARSE_FAILED' }; }

  const edits: Edit[] = [];
  const replaced = new WeakSet<Node>();
  const writes = new Map<string, Node[]>();
  const aliases = new Set<string>();
  let fields = 0;
  let text = 0;
  let sensitiveText = 0;
  let descriptorBudget = limits.sanitizeNodes;
  function cleaned(value: string): string {
    const clean = policy.clean(value);
    if (clean !== value && !/^\s*data:/i.test(value) && containsNewRedaction(value, clean)) sensitiveText++;
    return clean;
  }
  function edit(node: Pick<Node, 'start' | 'end'>, replacement: string): void {
    if (node.start == null || node.end == null) return;
    if (source.slice(node.start, node.end) !== replacement) edits.push({ start: node.start, end: node.end, replacement });
  }
  function hide(node: Node): void {
    if (replaced.has(node) || node.type === 'StringLiteral' && node.value === redacted) return;
    edit(node, JSON.stringify(redacted));
    replaced.add(node);
    fields++;
    rememberAliases(node);
  }
  function rememberAliases(node: Node, depth = 0): void {
    if (depth === 6) return;
    if (node.type === 'Identifier') aliases.add(node.name);
    if (node.type === 'BinaryExpression' && node.operator === '+') {
      rememberAliases(node.left, depth + 1);
      rememberAliases(node.right, depth + 1);
    }
    if (node.type === 'ConditionalExpression') {
      rememberAliases(node.consequent, depth + 1);
      rememberAliases(node.alternate, depth + 1);
    }
  }
  function bindingWrite(target: Node, value: Node | null | undefined): void {
    if (target.type === 'Identifier' && value) {
      const entries = writes.get(target.name) ?? [];
      entries.push(value);
      writes.set(target.name, entries);
    }
    redactWrite(writtenKey(target), value);
  }
  function redactWrite(key: string | undefined, value: Node | null | undefined): void {
    if (key !== undefined && value && policy.sensitive(key, value)) hide(value);
  }

  const complete = visitAst(ast, limits.sanitizeNodes, (node, { parent }) => {
    if (replaced.has(node)) return 'skip';
    switch (node.type) {
      case 'VariableDeclarator':
        bindingWrite(node.id, node.init);
        break;
      case 'AssignmentExpression':
      case 'AssignmentPattern':
        bindingWrite(node.left, node.right);
        break;
      case 'ObjectProperty':
        if (parent?.type !== 'ObjectPattern' && !node.shorthand) redactWrite(staticKey(node.key, node.computed), node.value);
        break;
      case 'ClassProperty':
      case 'ClassPrivateProperty':
        redactWrite(staticKey(node.key, node.type === 'ClassProperty' && node.computed), node.value);
        break;
      case 'ObjectExpression': {
        // Inspect descriptor records before visiting their values.
        descriptorBudget -= node.properties.length;
        if (descriptorBudget < 0) return 'stop';
        const credential = node.properties.some(property => property.type === 'ObjectProperty' &&
          descriptors.has(staticKey(property.key, property.computed)?.toLowerCase().replace(/[^a-z0-9]/g, '') ?? '') &&
          property.value.type === 'StringLiteral' &&
          (policy.sensitive(property.value.value) || /^(?:bearer|basic|digest)$/i.test(property.value.value)));
        if (credential) {
          for (const property of node.properties) {
            if (property.type === 'ObjectProperty' && !property.shorthand &&
                descriptorValues.test(staticKey(property.key, property.computed) ?? '')) hide(property.value);
          }
        }
        break;
      }
      case 'ArrayExpression': {
        const [key, value] = node.elements;
        if (node.elements.length === 2 && key?.type === 'StringLiteral') redactWrite(key.value, value);
        break;
      }
      case 'CallExpression':
      case 'OptionalCallExpression': {
        const [key, value] = node.arguments;
        if (writtenMethods.has(memberKey(node.callee) ?? '') && key?.type === 'StringLiteral') {
          redactWrite(key.value, value);
        }
        break;
      }
      case 'StringLiteral':
      case 'DirectiveLiteral': {
        const clean = cleaned(node.value);
        if (clean !== node.value) {
          edit(node, JSON.stringify(clean));
          text++;
        }
        break;
      }
      case 'TemplateElement': {
        if (cleaned(node.value.raw) !== node.value.raw ||
            node.value.cooked != null && cleaned(node.value.cooked) !== node.value.cooked) {
          edit(node, redacted);
          text++;
        }
        break;
      }
      case 'RegExpLiteral':
        if (cleaned(node.pattern) !== node.pattern) {
          edit(node, '/(?:)/');
          text++;
        }
        break;
      case 'Identifier':
        if (cleaned(node.name) !== node.name) {
          edit(node, '__wie_redacted__');
          text++;
        }
        break;
    }
  });
  if (!complete) return { failure: 'JS_SANITIZE_NODE_LIMIT' };
  for (const name of aliases) {
    for (const value of writes.get(name) ?? []) hide(value);
  }

  // Comment text has no role in the AST observations. Retain whitespace and a safe map locator.
  const comments = ast.comments ?? [];
  if (comments.length + Number(Boolean(ast.program.interpreter)) > limits.sanitizeNodes) {
    return { failure: 'JS_SANITIZE_NODE_LIMIT' };
  }
  for (const comment of [...comments, ...(ast.program.interpreter ? [ast.program.interpreter] : [])]) {
    const match = comment.type === 'InterpreterDirective' ? null : mapDirective.exec(comment.value);
    const replacement = match
      ? '/*# sourceMappingURL=' + (policy.mapUrl(match[1] ?? '') ?? unsupportedMapReference) + ' */'
      : source.slice(comment.start ?? 0, comment.end ?? 0).replace(/[^\r\n\u2028\u2029]+/g, run => ' '.repeat(run.length));
    const before = edits.length;
    edit(comment, replacement);
    text += Number(edits.length !== before);
  }
  if (!edits.length) return { body: source, fields, text, sensitiveText };
  edits.sort((a, b) => a.start - b.start || b.end - a.end);
  const pieces: string[] = [];
  let cursor = 0;
  for (const { start, end, replacement } of edits) {
    if (start < cursor) continue;
    pieces.push(source.slice(cursor, start), replacement);
    cursor = end;
  }
  pieces.push(source.slice(cursor));
  return { body: pieces.join(''), fields, text, sensitiveText };
}
