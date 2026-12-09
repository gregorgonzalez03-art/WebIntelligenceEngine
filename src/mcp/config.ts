import { closeSync, fstatSync, openSync, readSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { z } from 'zod';
import { WieError } from '../model.js';
import { idPattern, reviewedName, structuralPath } from './projection.js';
import { connectionLimits } from './brief.js';
import { disclosureLimit, storedDisclosure } from './review.js';

export const identifier = z.string().regex(idPattern);
const sensitiveName = /(?:^id$|password|passwd|credential|authorization|authentication|cookie|secret|privatekey|apikey|accesskey|token|email|phone|address|personal|passport|ssn|username|customer|account|cardnumber|birth)/i;
const numericMetadata = new Set(['sessionTimeout', 'tokenCount']);

function reviewablePath(path: string): boolean {
  return path.slice(2).split('.').every(part => {
    const name = part.replace(/(?:\[\])+$/, '');
    return numericMetadata.has(name) || !/(?:Id|ID|_id)$/.test(name) &&
      !sensitiveName.test(name.replaceAll('_', '').replaceAll('$', ''));
  });
}

const reviewSchema = z.strictObject({
  names: z.array(z.string().regex(reviewedName)).max(64).default([]),
  scalars: z.array(z.strictObject({
    sessionId: identifier,
    evidenceId: identifier,
    path: z.string().max(160).regex(structuralPath).refine(reviewablePath),
    value: z.union([z.boolean(), z.number().min(-1e12).max(1e12)]),
  })).max(48).default([]),
  disclosures: z.array(storedDisclosure).max(disclosureLimit).optional(),
});

export type ApprovedScalar = z.infer<typeof reviewSchema>['scalars'][number];
export type ApprovedReview = z.infer<typeof reviewSchema>;

export function readConfig(args: readonly string[]) {
  let file: string | undefined;
  let review: string | undefined;
  let queryUnits: number | undefined;
  let resultBytes: number | undefined;
  const sessions = new Set<string>();
  for (let i = 0; i < args.length; i += 2) {
    const flag = args[i];
    const value = args[i + 1];
    if (!value || value.startsWith('--') || value.length > 2048) invalidConfig();
    if (flag === '--db' && file === undefined && value !== ':memory:') file = value;
    else if (flag === '--session' && idPattern.test(value) && !sessions.has(value) && sessions.size < 8) sessions.add(value);
    else if (flag === '--review' && review === undefined) review = value;
    else if (flag === '--query-units' && queryUnits === undefined) queryUnits = budget(value, 16, connectionLimits.queryUnits);
    else if (flag === '--result-bytes' && resultBytes === undefined) resultBytes = budget(value, 8192, connectionLimits.resultBytes);
    else invalidConfig();
  }
  if (file === undefined || sessions.size === 0) invalidConfig();
  const db = localFile(file);
  const approved = review === undefined ? { names: [], scalars: [] } : readReview(localFile(review));
  return { db, sessions, approved, limits: { queryUnits: queryUnits ?? connectionLimits.queryUnits,
    resultBytes: resultBytes ?? connectionLimits.resultBytes } };
}

function budget(value: string, min: number, max: number): number {
  const number = Number(value);
  if (!/^\d+$/.test(value) || !Number.isInteger(number) || number < min || number > max) invalidConfig();
  return number;
}

function localFile(value: string): string {
  const path = resolve(value);
  if (/^[\\/]{2}/.test(path) || path.slice(process.platform === 'win32' ? 2 : 0).includes(':')) invalidConfig();
  return path;
}

/** SQLite's immutable URI avoids creating WAL sidecars. Refuse pending transactions and changed inputs. */
export function checkpointedDatabase(path: string) {
  function fingerprint() {
    for (const suffix of ['-wal', '-journal']) {
      const journal = statSync(path + suffix, { throwIfNoEntry: false });
      if (journal && journal.size !== 0) throw new WieError('DB_NOT_CHECKPOINTED', 'Use a closed, checkpointed database.');
    }
    const file = statSync(path, { bigint: true, throwIfNoEntry: false });
    if (!file?.isFile()) throw new WieError('DB_OPEN', 'Select an existing SQLite file.');
    return [file.dev, file.ino, file.size, file.mtimeNs, file.ctimeNs].join(':');
  }

  const original = fingerprint();
  let changed = false;
  return { uri: pathToFileURL(path).href + '?immutable=1', verify() {
    if (!changed) {
      try { changed = fingerprint() !== original; }
      catch { changed = true; }
    }
    if (changed) throw new WieError('DB_CHANGED', 'The database changed. Close writers and restart the MCP server.');
  } };
}

function invalidConfig(): never {
  throw new WieError('INVALID_STARTUP', 'Use --db FILE --session UUID [--session UUID] [--review FILE].');
}

function readReview(path: string): z.infer<typeof reviewSchema> {
  const failure = new WieError('INVALID_REVIEW', 'Review file is unreadable or does not match the approval format.');
  try {
    if (!statSync(path).isFile()) throw failure;
    const file = openSync(path, 'r');
    try {
      const maxBytes = 16 * 1024;
      if (!fstatSync(file).isFile()) throw failure;
      const buffer = Buffer.alloc(maxBytes + 1);
      let bytes = 0;
      while (bytes < buffer.length) {
        const read = readSync(file, buffer, bytes, buffer.length - bytes, null);
        if (read === 0) break;
        bytes += read;
      }
      if (bytes > maxBytes) throw failure;
      return reviewSchema.parse(JSON.parse(buffer.toString('utf8', 0, bytes).replace(/^\uFEFF/, '')));
    } finally { closeSync(file); }
  } catch { throw failure; }
}
