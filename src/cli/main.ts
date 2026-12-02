import { readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseArgs, type ParseArgsOptionsConfig } from 'node:util';
import { startLab } from '../../lab/server.js';
import { verifyLab } from '../../lab/verify.js';
import { compareSessions } from '../analysis/difference.js';
import { inventory } from '../analysis/intelligence.js';
import { observationKinds, type ObservationKind } from '../analysis/javascript.js';
import { securityRules, type SecurityRuleId } from '../analysis/security.js';
import type { DataType } from '../analysis/structure.js';
import { maxBodyLimit } from '../capture/budgets.js';
import { allowedOrigins } from '../capture/scope.js';
import { captureSession } from '../capture/session.js';
import { evidenceTypes, WieError, type EvidenceType } from '../model.js';
import { makeReport } from '../reporting/report.js';
import { EvidenceStore } from '../storage/evidence-store.js';
import { schemaVersion } from '../storage/schema.js';

const usage = [
  'Web Intelligence Engine · captura pasiva local',
  '',
  'npm.cmd run wie -- lab [--port 4173]',
  'npm.cmd run wie -- lab-verify [--db ARCHIVO] [--duration-ms MS]',
  'npm.cmd run wie -- capture --url URL --origin ORIGEN [--origin ORIGEN] [--db ARCHIVO]',
  '    [--body-bytes BYTES] [--budgets JSON] [--duration-ms MS] [--headless]',
  'npm.cmd run wie -- search [--db ARCHIVO] [--session ID] [--id EVIDENCIA] [--query FRASE]',
  '    [--url PREFIJO] [--field RUTA] [--type http|ws|ws_frame] [--kind TIPO] [--mime MIME]',
  '    [--endpoint CLAVE] [--shape ID] [--state ESTADO] [--limit N] [--page] [--after CURSOR] [--body]',
  '    [--target CLASE] [--delivery ORIGEN_DE_RESPUESTA] [--failure CODIGO]',
  'npm.cmd run wie -- sessions [--db ARCHIVO]',
  'npm.cmd run wie -- endpoints [--db ARCHIVO] [--session ID] [--limit N]',
  'npm.cmd run wie -- schema [--db ARCHIVO] [--session ID] [--id EVIDENCIA] [--endpoint CLAVE] [--shape ID] [--limit N]',
  'npm.cmd run wie -- js-analyze [--db ARCHIVO] [--session ID] [--max-scripts N]',
  'npm.cmd run wie -- js-search [--db ARCHIVO] [--session ID] [--id EVIDENCIA] [--query TEXTO] [--kind TIPO] [--limit N]',
  '    Tipos: ' + observationKinds.join(', '),
  'npm.cmd run wie -- security-analyze [--db ARCHIVO] [--session ID] [--max-evidence N]',
  'npm.cmd run wie -- security-findings [--db ARCHIVO] [--session ID] [--id EVIDENCIA] [--rule REGLA] [--limit N] [--after CURSOR]',
  'npm.cmd run wie -- diff --before ID --after ID [--db ARCHIVO] [--limit N]',
  'npm.cmd run wie -- report [--db ARCHIVO] [--session ID] [--compare BASE] [--limit N] [--out ARCHIVO]',
  'npm.cmd run wie -- migrate --db ARCHIVO',
  'npm.cmd run wie -- recover --session ID [--db ARCHIVO] [--legacy]',
  '',
  'Base por defecto: captures/wie.sqlite. Usa Ctrl+C o cierra Chromium para terminar la captura.',
].join('\n') + '\n';

const flags = {
  lab: ['port'],
  'lab-verify': ['db', 'duration-ms'],
  capture: ['url', 'origin', 'db', 'body-bytes', 'budgets', 'duration-ms', 'headless'],
  search: ['db', 'session', 'id', 'query', 'url', 'field', 'type', 'limit', 'body', 'after', 'page',
    'endpoint', 'shape', 'kind', 'mime', 'state', 'target', 'delivery', 'failure'],
  endpoints: ['db', 'session', 'limit'],
  schema: ['db', 'session', 'id', 'limit', 'endpoint', 'shape'],
  'js-analyze': ['db', 'session', 'max-scripts'],
  'js-search': ['db', 'session', 'id', 'query', 'kind', 'limit'],
  'security-analyze': ['db', 'session', 'max-evidence'],
  'security-findings': ['db', 'session', 'id', 'rule', 'limit', 'after'],
  diff: ['db', 'before', 'after', 'limit'],
  report: ['db', 'session', 'limit', 'out', 'compare'],
  migrate: ['db'],
  recover: ['db', 'session', 'legacy'],
  sessions: ['db'],
} as const;

type Command = keyof typeof flags;
const booleanFlags = ['headless', 'body', 'page', 'legacy'] as const;
type BooleanFlag = typeof booleanFlags[number];
type StringFlag = Exclude<typeof flags[Command][number], 'origin' | BooleanFlag>;

function readBudgets(file: string): unknown {
  try {
    if (statSync(file).size > 65_536) throw new Error('CAPTURE_CONFIG_TOO_LARGE');
    return JSON.parse(readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
  } catch (cause) {
    throw new WieError('BUDGET_FILE', 'Proporciona un archivo JSON de presupuestos de hasta 64 KiB.', { cause });
  }
}

function integer(value: string | undefined, min: number, max: number, flag: string): number | undefined {
  if (value === undefined) return undefined;
  const parsed = Number(value);
  if (!/^\d+$/.test(value) || !Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    throw new WieError('INVALID_ARGUMENT', flag + ' requiere un entero entre ' + min + ' y ' + max + '.');
  }
  return parsed;
}

function writeJson(value: unknown): void {
  process.stdout.write(JSON.stringify(value, null, 2) + '\n');
}

async function runUntilSignal<T>(run: (signal: AbortSignal) => Promise<T>): Promise<T> {
  const controller = new AbortController();
  const interrupt = () => controller.abort();
  process.on('SIGINT', interrupt);
  process.on('SIGTERM', interrupt);
  try {
    return await run(controller.signal);
  } finally {
    process.off('SIGINT', interrupt);
    process.off('SIGTERM', interrupt);
  }
}

async function main([command, ...args]: string[]): Promise<void> {
  if (!command || command === '--help' || command === '-h' || args.length === 1 && args[0] === '--help') {
    process.stdout.write(usage);
    return;
  }
  if (!Object.hasOwn(flags, command)) throw new WieError('UNKNOWN_COMMAND', 'Comando desconocido. Consulta --help.');
  const config: ParseArgsOptionsConfig = Object.fromEntries(flags[command as Command].map(name => [
    name, booleanFlags.includes(name as BooleanFlag) ? { type: 'boolean' } :
      name === 'origin' ? { type: 'string', multiple: true } : { type: 'string' },
  ]));
  const { values } = parseArgs({ args, options: config });
  const options = values as Partial<Record<StringFlag, string> & Record<BooleanFlag, boolean>> & { origin?: string[] };
  const db = options.db ?? join('captures', 'wie.sqlite');
  const limit = integer(options.limit, 1, 250, '--limit');

  switch (command) {
    case 'lab': {
      const port = integer(options.port, 0, 65535, '--port') ?? 4173;
      await runUntilSignal(async signal => {
        const lab = await startLab(port);
        try {
          writeJson({ origin: lab.origin, otherOrigin: lab.otherOrigin, frameOrigin: lab.frameOrigin });
          if (!signal.aborted) await new Promise<void>(resolve => {
            signal.addEventListener('abort', () => resolve(), { once: true });
          });
        } finally {
          await lab.close();
        }
      });
      break;
    }
    case 'lab-verify': {
      const duration = integer(options['duration-ms'], 1, 60000, '--duration-ms') ?? 4500;
      const store = new EvidenceStore(db);
      try { writeJson(await runUntilSignal(signal => verifyLab(store, duration, signal))); }
      finally { store.close(); }
      break;
    }
    case 'capture': {
      const { url, origin, headless } = options;
      if (!url || !origin?.length) throw new WieError('MISSING_SCOPE', 'Indica --url y al menos un --origin.');
      const durationMs = integer(options['duration-ms'], 1, 86_400_000, '--duration-ms');
      const bodyLimit = integer(options['body-bytes'], 0, maxBodyLimit, '--body-bytes');
      const budgets = options.budgets === undefined ? undefined : readBudgets(options.budgets);
      if (headless && durationMs === undefined) {
        throw new WieError('MISSING_DURATION', 'La captura con --headless requiere --duration-ms.');
      }
      allowedOrigins(origin, url);
      const store = new EvidenceStore(db);
      try {
        const session = await runUntilSignal(signal => captureSession(store, {
          url, origins: origin, signal, headless: Boolean(headless),
          ...(budgets === undefined ? {} : { budgets }),
          ...(bodyLimit === undefined ? {} : { bodyLimit }),
          ...(durationMs === undefined ? {} : { durationMs }),
        }));
        writeJson(session);
      } finally {
        store.close();
      }
      break;
    }
    case 'search': {
      const { session, id, query, url, field, type, body, endpoint, shape, kind, mime, state, target, delivery, failure } = options;
      if (type !== undefined && !evidenceTypes.includes(type as EvidenceType)) {
        throw new WieError('INVALID_TYPE', '--type admite http, ws o ws_frame.');
      }
      if (body && !id) throw new WieError('MISSING_ID', 'Usa --id EVIDENCIA para consultar un cuerpo con --body.');
      if (kind !== undefined && !['object', 'array', 'string', 'number', 'boolean', 'null', 'redacted'].includes(kind)) {
        throw new WieError('INVALID_KIND', 'Tipo estructural desconocido.');
      }
      const after = integer(options.after, 1, Number.MAX_SAFE_INTEGER, '--after');
      const store = new EvidenceStore(db, true);
      try {
        const filters = Object.fromEntries(Object.entries({
          sessionId: session, id, query, url, field, type, limit, includeBody: Boolean(body),
          after, endpoint, shape, kind: kind as DataType | undefined, mime, state, target, delivery, failure,
        }).filter(([, value]) => value !== undefined));
        const page = store.searchPage(filters);
        const rows = body ? page.rows.map(row => ({ ...row, fields: store.fields(row.id) })) : page.rows;
        writeJson(options.page || after !== undefined ? { rows, nextCursor: page.nextCursor } : rows);
      } finally {
        store.close();
      }
      break;
    }
    case 'migrate': {
      if (!options.db) throw new WieError('MISSING_DB', 'Indica --db ARCHIVO.');
      const store = new EvidenceStore(db);
      try { writeJson({ version: schemaVersion }); } finally { store.close(); }
      break;
    }
    case 'security-analyze': {
      const maxEvidence = integer(options['max-evidence'], 1, 250, '--max-evidence');
      const store = new EvidenceStore(db);
      try { writeJson(store.security.analyze(store.session(options.session), maxEvidence)); }
      finally { store.close(); }
      break;
    }
    case 'security-findings': {
      const { id, rule, after } = options;
      if (rule !== undefined && !Object.hasOwn(securityRules, rule)) {
        throw new WieError('INVALID_SECURITY_RULE', 'El identificador de regla de seguridad no está reconocido.');
      }
      const store = new EvidenceStore(db, true);
      try {
        writeJson(store.security.search(store.session(options.session), {
          ...(id === undefined ? {} : { id }),
          ...(rule === undefined ? {} : { rule: rule as SecurityRuleId }),
          ...(after === undefined ? {} : { after }),
          ...(limit === undefined ? {} : { limit }),
        }));
      } finally { store.close(); }
      break;
    }
    case 'js-analyze': {
      const maxScripts = integer(options['max-scripts'], 1, 250, '--max-scripts');
      const store = new EvidenceStore(db);
      try { writeJson(store.javascript.analyze(store.session(options.session).id, maxScripts)); }
      finally { store.close(); }
      break;
    }
    case 'js-search': {
      const { id, query, kind } = options;
      if (kind !== undefined && !observationKinds.includes(kind as ObservationKind)) {
        throw new WieError('INVALID_KIND', 'Tipo de observación JavaScript desconocido.');
      }
      if (query !== undefined && (!query.trim() || query.length > 256)) {
        throw new WieError('INVALID_QUERY', 'La búsqueda JavaScript admite entre 1 y 256 caracteres.');
      }
      const store = new EvidenceStore(db, true);
      try {
        writeJson(store.javascript.search(store.session(options.session).id, {
          ...(id === undefined ? {} : { id }), ...(query === undefined ? {} : { query }),
          ...(kind === undefined ? {} : { kind: kind as ObservationKind }), ...(limit === undefined ? {} : { limit }),
        }));
      } finally { store.close(); }
      break;
    }
    case 'recover': {
      if (!options.session) throw new WieError('MISSING_SESSION', 'Indica --session ID.');
      const store = new EvidenceStore(db);
      try { writeJson(store.recover(options.session, options.legacy)); } finally { store.close(); }
      break;
    }
    case 'sessions': case 'endpoints': case 'schema': case 'diff': {
      const store = new EvidenceStore(db, true);
      try {
        if (command === 'sessions') writeJson(store.sessions());
        else if (command === 'diff') {
          if (!options.before || !options.after) throw new WieError('MISSING_SESSIONS', 'Indica --before ID y --after ID.');
          writeJson(compareSessions(store, options.before, options.after, limit));
        } else {
          const session = store.session(options.session);
          if (command === 'endpoints') {
            const endpoints = store.endpoints(session.id);
            writeJson({ sessionId: session.id, total: endpoints.length, endpoints: endpoints.slice(0, limit ?? 100) });
          } else if (options.id) {
            const [evidence] = store.search({ id: options.id, ...(options.session ? { sessionId: session.id } : {}) });
            if (!evidence) throw new WieError('EVIDENCE_NOT_FOUND', 'No se encontró la evidencia solicitada.');
            const fields = store.fieldDetails(evidence.id).map(({ path, types, occurrences, limited }) =>
              ({ path, types, occurrences, limited }));
            writeJson({ evidenceId: evidence.id, shape: evidence.shape, fieldsLimited: Boolean(evidence.fields_limited),
              totalFields: fields.length, fields: fields.slice(0, limit ?? 100) });
          } else {
            const result = inventory(store, session.id, options.endpoint, options.shape);
            writeJson({ sessionId: session.id, fieldsLimited: result.fieldsLimited, totalFields: result.fields.length,
              totalSchemas: result.schemas.length, schemas: result.schemas.slice(0, limit ?? 100),
              fields: result.fields.slice(0, limit ?? 100) });
          }
        }
      } finally { store.close(); }
      break;
    }
    case 'report': {
      const store = new EvidenceStore(db, true);
      try {
        const report = makeReport(store, options.session, limit, options.compare);
        if (options.out === undefined) process.stdout.write(report);
        else {
          try {
            writeFileSync(options.out, report, { flag: 'wx' });
          } catch (cause) {
            throw new WieError('REPORT_WRITE', 'No se pudo crear el informe. Usa una ruta nueva en un directorio existente.', { cause });
          }
        }
      } finally {
        store.close();
      }
      break;
    }
  }
}

main(process.argv.slice(2)).catch((error: unknown) => {
  const failure = error instanceof WieError ? error :
    error instanceof TypeError && 'code' in error && String(error.code).startsWith('ERR_PARSE_ARGS_')
      ? new WieError('INVALID_ARGUMENT', 'Argumentos inválidos. Consulta --help.')
      : new WieError('WIE_ERROR', 'La operación de WIE no pudo completarse.');
  process.stderr.write(JSON.stringify({ code: failure.code, message: failure.message }) + '\n');
  process.exitCode = 1;
});
