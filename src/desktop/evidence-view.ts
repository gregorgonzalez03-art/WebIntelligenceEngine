import { maxBodyLimit } from '../capture/budgets.js';
import { javascriptKind } from '../analysis/javascript-media.js';
import { WieError } from '../model.js';
import type { SanitizedMap } from '../redaction/source-map.js';
import type { EvidenceStore } from '../storage/evidence-store.js';
import type { Validated } from './contracts.js';

function body(store: EvidenceStore, scope: { sessionId: string; evidenceId: string }) {
  const { sessionId, evidenceId } = scope;
  const [meta] = store.search({ sessionId, id: evidenceId, limit: 1 });
  if (!meta) throw new WieError('EVIDENCE_NOT_FOUND', 'La evidencia no pertenece a esta sesión.');
  if (meta.body_bytes > maxBodyLimit) throw new WieError('WORKLOAD_LIMIT', 'El cuerpo supera el límite local del visor.');
  const text = store.investigation().bodyPreview(sessionId, evidenceId, maxBodyLimit);
  if (text === null) throw new WieError('BODY_UNAVAILABLE', 'No hay texto sanitizado disponible.');
  return { text, meta };
}

function parse(text: string): unknown {
  try { return JSON.parse(text.replace(/^\uFEFF/, '')) as unknown; }
  catch { throw new WieError('JSON_UNAVAILABLE', 'El cuerpo sanitizado no contiene un documento JSON completo.'); }
}

function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object';
}

function children(value: unknown) {
  const keys = !Array.isArray(value) && object(value) ? Object.keys(value) : undefined;
  return {
    length: Array.isArray(value) ? value.length : keys?.length ?? 0,
    at(index: number) {
      const key = Array.isArray(value) ? String(index) : keys?.[index];
      if (key === undefined || !object(value) || !Object.hasOwn(value, key)) {
        throw new WieError('INVALID_BRANCH', 'La rama JSON ha dejado de estar disponible.');
      }
      return { key, value: value[key], fragment: Array.isArray(value) ? '[' + key + ']' : '[' + JSON.stringify(key) + ']' };
    },
  };
}

function describe(value: unknown) {
  const type = value === '[REDACTED]' ? 'redacted' : Array.isArray(value) ? 'array' : value === null ? 'null' : typeof value;
  const raw = object(value) ? null : JSON.stringify(value);
  return { type, expandable: object(value), preview: raw?.slice(0, 384) ?? null, clipped: (raw?.length ?? 0) > 384 };
}

export function jsonBranch(store: EvidenceStore, input: Validated<'jsonBranch'>) {
  const { text, meta } = body(store, input);
  const document = parse(text);
  let parent = document;
  let path = '$';
  for (const index of input.branch) {
    const child = children(parent).at(index);
    parent = child.value;
    path = (path + child.fragment).slice(0, 1024);
  }
  const rows: (ReturnType<typeof describe> & { key: string; path: string; branch: number[] })[] = [];
  const add = (value: unknown, key: string, path: string, branch: number[]) =>
    rows.push({ ...describe(value), key: key.slice(0, 384), path: path.slice(0, 1024), branch });
  const truncated = Boolean(meta.truncated || meta.fields_limited);
  const page = 40;
  let next: number | null = null;
  let searchLimited = false;
  if (input.query) {
    const search = input.query.toLowerCase();
    let visited = 0;
    const visit = (value: unknown, branch: number[], prefix: string) => {
      if (branch.length >= 48 || rows.length >= page || visited >= 100_000) { searchLimited = true; return; }
      const list = children(value);
      for (let i = 0; i < list.length; i++) {
        if (rows.length >= page || visited >= 100_000) { searchLimited = true; break; }
        visited++;
        const child = list.at(i);
        const childPath = (prefix + child.fragment).slice(0, 1024);
        const address = [...branch, i];
        if (child.key.toLowerCase().includes(search) || childPath.toLowerCase().includes(search)) {
          add(child.value, child.key, childPath, address);
        }
        if (object(child.value)) visit(child.value, address, childPath);
      }
    };
    visit(parent, input.branch, path);
  } else {
    const list = children(parent);
    const end = Math.min(input.offset + page, list.length);
    for (let i = input.offset; i < end; i++) {
      const child = list.at(i);
      add(child.value, child.key, path + child.fragment, [...input.branch, i]);
    }
    if (end < list.length) next = end;
  }
  return { ...describe(parent), path, rows, next, truncated, searchLimited };
}

export function sourceSegment(store: EvidenceStore, input: Validated<'sourceSegment'>) {
  const { text, meta } = body(store, input);
  const kind = javascriptKind({ url: meta.url, type: meta.type, mime: meta.mime ?? '', resource: meta.resource ?? '' });
  let source = text;
  if (input.sourceIndex !== undefined) {
    if (kind !== 'map') {
      throw new WieError('SOURCE_UNAVAILABLE', 'La evidencia no contiene un mapa de fuentes sanitizado.');
    }
    const map = parse(text) as Partial<SanitizedMap> | null;
    const embedded = map?.sources?.[input.sourceIndex];
    if (!embedded || !('body' in embedded) || typeof embedded.body !== 'string') {
      throw new WieError('SOURCE_UNAVAILABLE', 'Esa fuente embebida no está disponible.');
    }
    source = embedded.body;
  } else if (kind !== 'script') throw new WieError('SOURCE_UNAVAILABLE', 'La evidencia no contiene código JavaScript directo.');

  const breaks = /\r\n|[\n\r\u2028\u2029]/g;
  let position = Math.min(input.position ?? 0, source.length);
  const match = input.query ? source.indexOf(input.query, position) : -1;
  if (input.query && match < 0) return { rows: [], position, next: null, nextMatch: null, matched: false, truncated: Boolean(meta.truncated) };
  if (match >= 0) position = match;
  let line = 1;
  let lineStart = 0;
  for (let br = breaks.exec(source); br; br = breaks.exec(source)) {
    if (input.line !== undefined && input.position === undefined && !input.query ? line >= input.line :
        br.index + br[0].length > position) break;
    line++;
    lineStart = br.index + br[0].length;
  }
  if (input.line !== undefined && input.position === undefined && !input.query) position = lineStart;
  if (match >= 0) position = Math.max(lineStart, match - 160);
  breaks.lastIndex = position;
  const end = Math.min(source.length, position + 16_384);
  const rows: { line: number; text: string; continued: boolean }[] = [];
  let cursor = position;
  while (cursor < end && rows.length < 160) {
    const br = breaks.exec(source);
    const stop = Math.min(br?.index ?? source.length, end);
    rows.push({ line, text: source.slice(cursor, stop), continued: cursor > lineStart || (br?.index ?? source.length) > end });
    cursor = br && br.index < end ? br.index + br[0].length : stop;
    if (br && br.index < end) { line++; lineStart = cursor; }
  }
  return { rows, position, next: cursor < source.length ? cursor : null,
    nextMatch: match >= 0 && match + input.query!.length < source.length ? match + input.query!.length : null,
    matched: match >= 0, truncated: Boolean(meta.truncated) };
}
