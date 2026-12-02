import type { Node } from '@babel/types';
import { cleanScriptLiteral, sanitizeUrl } from '../redaction/sanitize.js';
import { defaultScriptBudgets, memberKey, parseScript, scriptBudgets, staticKey, visitAst, writtenKey } from './javascript-ast.js';
import { mapDirective, unsupportedMapReference } from './javascript-media.js';
import { jsonPathKey, redacted } from './structure.js';

export const observationKinds = [
  'function', 'binding', 'property', 'module', 'endpoint_literal', 'config_object', 'feature_flag',
  'condition', 'comparison', 'arithmetic', 'data_flow', 'source_map', 'client_security',
] as const;
export type ObservationKind = typeof observationKinds[number];

export interface Observation {
  kind: ObservationKind;
  label: string;
  line: number;
  column: number;
  property?: string;
  path?: string;
  endpoint?: string;
  mapUrl?: string;
}

export interface ScriptAnalysis {
  observations: Observation[];
  issues: string[];
  omittedObservations: number;
}

export const clientSecuritySignals = ['privilege_condition', 'credential_storage_write'] as const;
export type ClientSecuritySignal = typeof clientSecuritySignals[number];
const privilegeNames = /^(?:isAdmin|isAuthorized|isAuthenticated|hasPermission|hasRole|canAccess)$/i;
const credentialKeys = /^(?:access[-_]?token|refresh[-_]?token|auth[-_]?token|session[-_]?id|api[-_]?key|authorization|credentials?|password|jwt)$/i;

function privilegeCondition(node: Node, depth = 0): boolean {
  if (depth === 5) return false;
  switch (node.type) {
    case 'Identifier': return privilegeNames.test(node.name);
    case 'MemberExpression':
    case 'OptionalMemberExpression': return privilegeNames.test(memberKey(node) ?? '');
    case 'CallExpression':
    case 'OptionalCallExpression': return privilegeCondition(node.callee, depth + 1);
    case 'LogicalExpression':
    case 'BinaryExpression':
      return privilegeCondition(node.left, depth + 1) || privilegeCondition(node.right, depth + 1);
    case 'UnaryExpression': return node.operator === '!' && privilegeCondition(node.argument, depth + 1);
    default: return false;
  }
}

function credentialWrite(node: Node): boolean {
  if (node.type !== 'CallExpression' && node.type !== 'OptionalCallExpression') return false;
  const { callee, arguments: args } = node;
  if (callee.type !== 'MemberExpression' && callee.type !== 'OptionalMemberExpression' ||
      memberKey(callee) !== 'setItem' || args.length < 2 ||
      !args[0] || !credentialKeys.test(staticKey(args[0], true) ?? '')) return false;
  const storage = callee.object;
  if (storage.type === 'Identifier') return /^(?:localStorage|sessionStorage)$/.test(storage.name);
  return storage.type === 'MemberExpression' && storage.object.type === 'Identifier' &&
    /^(?:window|globalThis|self)$/.test(storage.object.name) &&
    /^(?:localStorage|sessionStorage)$/.test(memberKey(storage) ?? '');
}

interface Reference { label: string; property?: string; path?: string }
const comparisons = new Set(['==', '!=', '===', '!==', '<', '<=', '>', '>=', 'in', 'instanceof']);
const arithmetic = new Set(['+', '-', '*', '/', '%', '**', '&', '|', '^', '<<', '>>', '>>>']);
const configName = /(?:config(?:uration)?|settings|options|flags|features|toggles)$/i;
const flagContainer = /(?:flags|features|toggles)$/i;
const flagName = /^(?:enable|disable)[A-Z_]|(?:enabled|disabled)$/i;

function safeLabel(label: string | undefined): string | undefined {
  return label && label.length <= 256 && !/[\p{Cc}\p{Cf}]/u.test(label) &&
    !label.includes(redacted) && !/%5BREDACTED%5D/i.test(label) && cleanScriptLiteral(label) === label ? label : undefined;
}

function reference(node: Node, depth = 0): Reference | undefined {
  if (depth === 12) return undefined;
  if (node.type === 'Identifier' || node.type === 'ThisExpression') {
    const label = safeLabel(node.type === 'Identifier' ? node.name : 'this');
    return label ? { label } : undefined;
  }
  if (node.type !== 'MemberExpression' && node.type !== 'OptionalMemberExpression') return undefined;
  const property = safeLabel(memberKey(node));
  if (!property) return undefined;
  const object = reference(node.object, depth + 1);
  const suffix = jsonPathKey(property);
  const label = object ? object.label + suffix : '…' + suffix;
  if (label.length > 256) return undefined;
  return object && !object.label.startsWith('…')
    ? { label, property, path: (object.path ?? '$') + suffix } : { label, property };
}

function operands(node: Node, identifiers = false, depth = 0): Reference[] {
  if (depth === 3) return [];
  const ref = reference(node);
  if (ref) return ref.property || identifiers ? [ref] : [];
  if (node.type === 'BinaryExpression' || node.type === 'LogicalExpression') {
    return [...operands(node.left, identifiers, depth + 1), ...operands(node.right, identifiers, depth + 1)];
  }
  if (node.type === 'UnaryExpression') return operands(node.argument, identifiers, depth + 1);
  return [];
}

function pathLiteral(literal: string): string | undefined {
  const rooted = literal.startsWith('/') && !literal.startsWith('//');
  if ((!rooted && !/^https?:\/\//i.test(literal)) || /[\s\\\p{Cc}\p{Cf}]/u.test(literal) || literal.length > 1024) {
    return undefined;
  }
  const url = URL.parse(literal, 'http://wie.invalid');
  if (!url) return undefined;
  const safe = new URL(sanitizeUrl(url.href));
  return safeLabel((rooted ? '' : safe.origin) + safe.pathname);
}

function moduleSpecifier(literal: string): string | undefined {
  const candidate = literal.split(/[?#]/, 1)[0];
  return pathLiteral(literal) ?? (candidate && /^(?:node:)?[\p{L}\p{N}@$_./%+~-]+$/u.test(candidate) ? safeLabel(candidate) : undefined);
}

function assignedName(node: Node, parent: Node | null, key: string): string | undefined {
  if (parent?.type === 'VariableDeclarator' && key === 'init') return safeLabel(writtenKey(parent.id));
  if (parent?.type === 'AssignmentExpression' && key === 'right') return safeLabel(writtenKey(parent.left));
  if (parent?.type === 'ObjectProperty' && key === 'value') return safeLabel(staticKey(parent.key, parent.computed));
  if (node.type === 'FunctionDeclaration' || node.type === 'FunctionExpression') return safeLabel(node.id?.name);
  if (node.type === 'ObjectMethod' || node.type === 'ClassMethod' || node.type === 'ClassPrivateMethod') {
    return safeLabel(staticKey(node.key, node.type !== 'ClassPrivateMethod' && node.computed));
  }
  return undefined;
}

function isFunction(node: Node): boolean {
  return node.type === 'FunctionDeclaration' || node.type === 'FunctionExpression' ||
    node.type === 'ArrowFunctionExpression' || node.type === 'ObjectMethod' ||
    node.type === 'ClassMethod' || node.type === 'ClassPrivateMethod';
}

function moduleReference(parent: Node | null, node: Node, key: string): string | undefined {
  if (!parent) return undefined;
  if (key === 'source') {
    if (parent.type === 'ImportExpression') return 'import()';
    if (parent.type === 'ImportDeclaration') return 'import';
    if (parent.type === 'ExportAllDeclaration' || parent.type === 'ExportNamedDeclaration') return 'export desde';
  }
  if (parent.type === 'CallExpression' && parent.arguments[0] === node &&
      parent.callee.type === 'Identifier' && parent.callee.name === 'require') return 'require()';
  return undefined;
}

export function analyzeScript(source: string, input: unknown = defaultScriptBudgets): ScriptAnalysis {
  const limits = scriptBudgets(input);
  const issues: string[] = [];
  const omitted = (code: string): ScriptAnalysis => ({ observations: [], issues: [code], omittedObservations: 0 });
  if (Buffer.byteLength(source) > limits.analyzeBytes) return omitted('JS_ANALYSIS_BYTES');
  let ast: ReturnType<typeof parseScript>;
  try { ast = parseScript(source); }
  catch (error) { return omitted(error instanceof RangeError ? 'JS_AST_LIMIT' : 'JS_PARSE_FAILED'); }

  type Candidate = { order: number; observation: Observation };
  const critical: Candidate[] = [];
  const structural: Candidate[] = [];
  const routine: Candidate[] = [];
  let candidates = 0;
  const signals = new Set<ClientSecuritySignal>();
  const bindings = new WeakSet<Node>();
  const flagObjects = new WeakSet<Node>();
  function add(node: Pick<Node, 'loc'>, kind: ObservationKind, label: string,
      detail: Pick<Observation, 'property' | 'path' | 'endpoint' | 'mapUrl'> = {}): void {
    if (!node.loc) return;
    const order = candidates++;
    const bucket = kind === 'client_security' ? critical :
      kind === 'binding' || kind === 'property' ? routine : structural;
    if (bucket.length < limits.observations) {
      bucket.push({ order, observation: { kind, label, line: node.loc.start.line, column: node.loc.start.column + 1, ...detail } });
    }
  }

  function addSecurity(node: Node, signal: ClientSecuritySignal): void {
    if (signals.has(signal)) return;
    signals.add(signal);
    add(node, 'client_security', signal);
  }

  const comments = ast.comments ?? [];
  if (comments.length > limits.analyzeNodes) issues.push('JS_COMMENT_LIMIT');
  for (const comment of comments.slice(0, limits.analyzeNodes)) {
    const match = mapDirective.exec(comment.value);
    if (!match) continue;
    const locator = match[1] ?? '';
    const label = locator === unsupportedMapReference ? undefined : pathLiteral(locator);
    if (!label) {
      if (!issues.includes('SOURCEMAP_REFERENCE_UNSUPPORTED')) issues.push('SOURCEMAP_REFERENCE_UNSUPPORTED');
      continue;
    }
    add(comment, 'source_map', label, { mapUrl: locator });
  }

  function addFlow(node: Node, target: Node, sourceNode: Node): void {
    const destination = reference(target)?.label;
    if (!destination || sourceNode.type === 'StringLiteral' && sourceNode.value.includes(redacted)) return;
    for (const dependency of new Set(operands(sourceNode, true).map(item => item.label))) {
      add(node, 'data_flow', dependency + ' → ' + destination);
    }
  }

  const complete = visitAst(ast, limits.analyzeNodes, (node, { parent, key }) => {
    if (isFunction(node)) add(node, 'function', assignedName(node, parent, key) ?? '(anónima)');
    if (credentialWrite(node)) addSecurity(node, 'credential_storage_write');
    const binding = parent && (
      parent.type === 'VariableDeclarator' && key === 'id' ||
      isFunction(parent) && (key === 'params' || key === 'id') ||
      parent.type === 'ClassDeclaration' && key === 'id' ||
      parent.type === 'CatchClause' && key === 'param' ||
      key === 'local' && ['ImportSpecifier', 'ImportDefaultSpecifier', 'ImportNamespaceSpecifier'].includes(parent.type) ||
      bindings.has(parent) && ['properties', 'elements', 'argument', 'left', 'value'].includes(key)
    );
    if (binding) {
      bindings.add(node);
      if (node.type === 'Identifier') {
        const label = safeLabel(node.name);
        if (label) add(node, 'binding', label);
      }
    }

    switch (node.type) {
      case 'MemberExpression':
      case 'OptionalMemberExpression': {
        const ref = reference(node);
        if (ref) {
          const { label, ...detail } = ref;
          add(node, 'property', label, detail);
        }
        break;
      }
      case 'StringLiteral':
      case 'TemplateLiteral': {
        const literal = staticKey(node);
        if (literal === undefined || key === 'key' || key === 'property') break;
        const relationship = moduleReference(parent, node, key);
        if (relationship) {
          const specifier = moduleSpecifier(literal);
          if (specifier) add(node, 'module', relationship + ' ' + specifier);
        } else {
          const endpoint = pathLiteral(literal);
          if (endpoint) add(node, 'endpoint_literal', endpoint, { endpoint });
        }
        break;
      }
      case 'ObjectExpression': {
        const name = assignedName(node, parent, key);
        if (name && configName.test(name)) add(node, 'config_object', name);
        if (name && flagContainer.test(name)) flagObjects.add(node);
        break;
      }
      case 'ObjectProperty': {
        const label = safeLabel(staticKey(node.key, node.computed));
        if (label && parent?.type === 'ObjectExpression') {
          add(node, 'property', label);
          if (node.value.type === 'BooleanLiteral' && (flagObjects.has(parent) || flagName.test(label))) {
            add(node, 'feature_flag', label + ' = ' + String(node.value.value));
          }
        }
        break;
      }
      case 'VariableDeclarator':
      case 'AssignmentExpression': {
        const target = node.type === 'VariableDeclarator' ? node.id : node.left;
        const value = node.type === 'VariableDeclarator' ? node.init : node.right;
        if (value && (node.type === 'VariableDeclarator' || node.operator === '=')) addFlow(node, target, value);
        const name = safeLabel(writtenKey(target));
        if (name && flagName.test(name) && value?.type === 'BooleanLiteral') {
          add(node, 'feature_flag', name + ' = ' + String(value.value));
        }
        break;
      }
      case 'IfStatement':
      case 'ConditionalExpression':
      case 'WhileStatement':
      case 'DoWhileStatement':
      case 'ForStatement':
      case 'SwitchStatement': {
        const test = node.type === 'SwitchStatement' ? node.discriminant : node.test;
        const refs = test ? operands(test).map(entry => entry.label) : [];
        if (test) {
          add(test, 'condition', refs.length ? refs.join(', ') : node.type);
          if (privilegeCondition(test)) addSecurity(test, 'privilege_condition');
        }
        break;
      }
      case 'BinaryExpression':
      case 'LogicalExpression': {
        if (node.type === 'LogicalExpression' && privilegeCondition(node.left)) {
          addSecurity(node.left, 'privilege_condition');
        }
        const refs = [...operands(node.left), ...operands(node.right)].map(entry => entry.label);
        const kind = node.type === 'LogicalExpression' ? 'condition' :
          comparisons.has(node.operator) ? 'comparison' : arithmetic.has(node.operator) ? 'arithmetic' : undefined;
        if (kind && refs.length) add(node, kind, node.operator + ' · ' + refs.join(', '));
        break;
      }
      case 'UnaryExpression':
      case 'UpdateExpression': {
        const ref = reference(node.argument);
        if (ref?.property && ['+', '-', '~', '++', '--'].includes(node.operator)) {
          add(node, 'arithmetic', node.operator + ' · ' + ref.label);
        }
        break;
      }
    }
  });
  if (!complete) issues.push('JS_AST_LIMIT');
  const observations = [...critical, ...structural, ...routine].slice(0, limits.observations)
    .sort((a, b) => a.order - b.order).map(entry => entry.observation);
  const omittedObservations = candidates - observations.length;
  if (omittedObservations) issues.push('JS_OBSERVATION_LIMIT');
  return { observations, issues, omittedObservations };
}
