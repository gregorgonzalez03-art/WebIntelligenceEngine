import { structuralPath } from './projection.js';

export const structuralContext = /^(?:api|config|configuration|runtimeConfig|settings|options|features|featureFlags|feature_flags|flags|catalog|items|metrics|data|payload|results|schema|nested|compare|environment)$/;
export const scalarName = /^(?:enabled|disabled|active|visible|count|total|limit|quantity|version|sessionTimeout|retryCount|timeoutMs|maxItems|minItems|price|amount|weight)$/;
export const structuralName = /^(?:[a-z]{2,16}(?:Enabled|Disabled|Limit|Count|Timeout|Mode|Flags|Settings|Config|Options)|[a-z]{2,16}_(?:enabled|disabled|limit|count|timeout|mode|flags|settings|config|options))$/;
export const sensitiveName = /(?:person|user|member|employee|contact|profile|client|device|customer|account|session(?!Timeout$)|auth|password|passwd|credential|secret|cookie|token|email|phone|address|birth|name|passport|ssn|card|bank|payment|identifier|uuid|hash|signature|private|key|ipAddress)/i;

const catalogAnchor = /^(?:Items|items|catalog|products|Products)$/;
const catalogField = /^(?:cat|category|categories|desc|description|id|img|image|images|price|title|currency|products|Products|product|variants|attributes|tags|stock|sku|Items|page|pages|pagination|pageSize|hasMore|nextPage|LastEvaluatedKey|pageInfo|sort|filter|filters)$/;
const contextualSegment = /^(?:api|public|catalog|items|product|products|categories|category|page|pages|pagination|search|filter|render|list|entries|featured|details|browse|config|settings|by|bycat|v[1-9])$/;
const catalogSegment = /^(?:catalog|items|product|products|categories|category|page|pages|pagination|entries|bycat)$/;

export function catalogRoute(path: string): boolean {
  if (!path.startsWith('/') || path.length > 120) return false;
  const segments = path.slice(1).replace(/\/$/, '').split('/');
  if (segments.length > 6 || !segments.every(segment => segment.split('-').every(word => contextualSegment.test(word)))) return false;
  return segments.some(segment => segment.split('-').some(word => catalogSegment.test(word)));
}

export function fieldNames(path: string): string[] {
  return path.slice(2).split('.').map(part => part.replace(/(?:\[\])+$/, ''));
}

export function structuralLeaf(path: string, catalog = false): string | undefined {
  if (!path.startsWith('$.') || path.length > 160 || !structuralPath.test(path)) return undefined;
  const parts = fieldNames(path);
  if (parts.length > 8 || !parts.every(part => {
    if (catalog && part === 'LastEvaluatedKey') return true;
    if (sensitiveName.test(part)) return false;
    return structuralContext.test(part) || scalarName.test(part) || structuralName.test(part) || catalog && catalogField.test(part);
  })) return undefined;
  return parts.at(-1);
}

export function catalogShape(paths: readonly string[], route: string): boolean {
  if (sensitiveName.test(route)) return false;
  return catalogRoute(route) || paths.some(path =>
    /^\$\.(?:(?:data|payload|results|catalog)\.)?([A-Za-z]+)\[\]\.(?:cat|price|title|img|desc|sku)$/.test(path) &&
    catalogAnchor.test(fieldNames(path).at(-2) ?? ''));
}

export function javascriptLabel(label: string): boolean {
  // Accept identifier expressions emitted by the AST, with no literals or opaque names.
  const expression = label.replace(/^(?:===|!==|==|!=|<=|>=|>>>|>>|<<|\*\*|\+\+|--|[<>+*/%&|^~-]|in|instanceof) · /, '');
  const names = expression.split(/\.|, | → /);
  if (!names.some(name => /(?:catalog|category|categories|products|item|page|pagination|filters)/i.test(name))) return false;
  return label.length <= 120 && names.length <= 8 && names.every(name =>
    /^[A-Za-z_$][\w$]{0,31}$/.test(name) && !sensitiveName.test(name) &&
    (name === 'item' || structuralContext.test(name) || scalarName.test(name) || catalogField.test(name) ||
    /^(?:filter|load|fetch|render|list|show|select|display|sort|update|reset|apply|build|read|parse|next|previous|paginate)(?:Catalog|Products|Items|Category|Categories|Page|NextPage|PreviousPage|PageInfo|Pagination|Filters|Results)$/.test(name)));
}
