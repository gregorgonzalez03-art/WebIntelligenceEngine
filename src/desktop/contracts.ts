import { z } from 'zod';
import { observationKinds } from '../analysis/javascript.js';
import { evidenceTypes, WieError } from '../model.js';
import { maxBodyLimit, captureBudgets } from '../capture/budgets.js';
import { allowedOrigins } from '../capture/scope.js';
import { briefShape, connectionLimits } from '../mcp/brief.js';
import { identifier } from '../mcp/config.js';
import { ruleIds, states } from '../mcp/projection.js';
import { disclosureLimit, reviewSelection } from '../mcp/review.js';
import { cleanScriptLiteral } from '../redaction/sanitize.js';
import { objectiveLimit, objectiveTooLong } from './ui/objective.js';

const text = z.string().trim().min(1).max(512);
const session = { sessionId: identifier };
const offset = { offset: z.number().int().min(0).max(100_000).default(0) };
const pair = { ...session, baseline: identifier };
export const searchCategories = ['network', 'schema', 'javascript', 'security', 'discoveries'] as const;
const request = {
  ...briefShape,
  preset: z.enum(['quick', 'balanced', 'deep', 'custom']).default('custom'),
  objective: z.string().superRefine((value, ctx) => {
    const message = objectiveTooLong(value)
      ? 'El objetivo admite hasta ' + objectiveLimit + ' caracteres Unicode.'
      : !value.trim() ? 'Escribe un objetivo de investigación.'
      : !value.isWellFormed() || /\p{Cc}/u.test(value.replace(/[\r\n\t]/g, ''))
        ? 'El objetivo contiene caracteres de control o Unicode inválido.'
        : value.split(/\r\n|\r|\n/).some(line => cleanScriptLiteral(line) !== line)
          ? 'El objetivo contiene texto que activa la protección de credenciales.'
          : undefined;
    if (message) ctx.addIssue({ code: 'custom', message });
  }),
  queryUnits: z.number().int().min(16).max(connectionLimits.queryUnits).default(64),
  resultBytes: z.number().int().min(8192).max(connectionLimits.resultBytes).default(49152),
  selections: z.array(reviewSelection).max(disclosureLimit).default([]),
};
const batches = z.number().int().min(1).max(512).default(128);
const empty = z.strictObject({});
export const desktopSchemas = {
  sessions: z.strictObject({ ...offset, query: text.optional() }),
  overview: z.strictObject(session),
  nameSession: z.strictObject({ ...session, name: z.string().trim().max(80).refine(name => !/[\p{Cc}\p{Cf}]/u.test(name)) }),
  discoveries: z.strictObject({ ...session, baseline: identifier.optional() }),
  globalSearch: z.strictObject({ sessionIds: briefShape.sessionIds, query: text,
    category: z.enum(['all', ...searchCategories]),
    categoryIndex: z.number().int().min(0).max(searchCategories.length - 1).default(0),
    sessionIndex: z.number().int().min(0).max(7).default(0),
    position: z.union([z.number().int().min(0).max(Number.MAX_SAFE_INTEGER), z.string().regex(/^[0-9a-f]{64}$/)]).optional() }),
  capture: z.strictObject({
    url: z.string().trim().min(1).max(2048), origins: z.array(z.string().trim().min(1).max(512)).min(1).max(16),
    durationMs: z.number().int().min(100).max(86_400_000).optional(),
    budgets: z.strictObject({
      defaultBodyBytes: z.number().int().min(0).max(maxBodyLimit).optional(),
      storageBytes: z.number().int().min(1).max(8 * 1024 ** 3).optional(),
      records: z.number().int().min(1).max(100_000).optional(),
    }),
    batches,
  }).transform(input => {
    allowedOrigins(input.origins, input.url);
    return { ...input, budgets: captureBudgets(input.budgets) };
  }),
  job: empty,
  cancelAnalysis: empty,
  stop: z.strictObject({ jobId: identifier, cancel: z.boolean() }),
  prepare: z.strictObject({ sessionIds: briefShape.sessionIds, batches, skipIncomplete: z.boolean().default(false) }),
  recover: z.strictObject(session),
  network: z.strictObject({ ...session, sort: z.enum(['sequence', 'size', 'status']).default('sequence'), query: text.optional(), url: text.optional(), field: text.optional(),
    type: z.enum(evidenceTypes).optional(), state: z.enum(states).optional(), status: z.number().int().min(100).max(599).optional(),
    after: z.number().int().positive().max(Number.MAX_SAFE_INTEGER).optional() }),
  schema: z.strictObject({ ...session, ...offset, query: text.optional(), evidenceId: identifier.optional() }),
  javascript: z.strictObject({ ...session, ...offset, query: text.optional(), kind: z.enum(observationKinds).optional(),
    evidenceId: identifier.optional(), issues: z.boolean().default(false) }),
  security: z.strictObject({ ...session, rule: z.enum(ruleIds).optional(), evidenceId: identifier.optional(),
    after: z.string().regex(/^[0-9a-f]{64}$/).optional() }),
  evidence: z.strictObject({ ...session, evidenceId: identifier }),
  jsonBranch: z.strictObject({ ...session, evidenceId: identifier,
    branch: z.array(z.number().int().min(0).max(maxBodyLimit)).max(48).default([]),
    offset: z.number().int().min(0).max(maxBodyLimit).default(0), query: text.optional() }),
  sourceSegment: z.strictObject({ ...session, evidenceId: identifier,
    sourceIndex: z.number().int().min(0).max(255).optional(),
    line: z.number().int().min(1).max(maxBodyLimit).optional(),
    position: z.number().int().min(0).max(maxBodyLimit).optional(), query: text.optional() }),
  comparison: z.strictObject({ ...pair, offset: z.number().int().min(0).max(2_000_000).default(0), query: text.optional() }),
  report: z.strictObject({ ...session, baseline: identifier.optional(), format: z.enum(['technical', 'executive']).default('technical') }),
  research: z.strictObject(request),
  handoff: z.strictObject({ reviewId: identifier, approved: z.literal(true) }),
  importReport: z.strictObject({ token: identifier, approved: z.literal(true),
    status: z.enum(['completed', 'cancelled']).default('completed'),
    durationSeconds: z.number().int().min(0).max(86_400).optional(),
    model: z.string().trim().regex(/^[a-zA-Z0-9_.-]{1,80}$/).refine(value => cleanScriptLiteral(value) === value).optional() }),
  aiReports: z.strictObject(offset),
  aiReport: z.strictObject({ id: identifier }),
  settings: empty,
  database: empty,
  copy: z.strictObject({ source: z.enum(['report', 'handoff']), token: identifier }),
  saveReport: z.strictObject({ token: identifier }),
};

export type DesktopMethod = keyof typeof desktopSchemas;
export type Input<M extends DesktopMethod> = z.input<(typeof desktopSchemas)[M]>;
export type Validated<M extends DesktopMethod> = z.output<(typeof desktopSchemas)[M]>;
export type Result<T> = { ok: true; value: T } | { ok: false; error: { code: string; message: string } };

export function validate<M extends DesktopMethod>(method: M, input: unknown): Validated<M> {
  const result = desktopSchemas[method].safeParse(input);
  if (!result.success) {
    const issue = result.error.issues.find(issue => issue.path[0] === 'objective' && issue.code === 'custom');
    if (issue) throw new WieError('INVALID_OBJECTIVE', issue.message);
    const field = result.error.issues[0]?.path.join('.');
    throw new WieError('INVALID_ARGUMENTS', 'Revisa los parámetros de la operación' + (field ? ' (' + field + ')' : '') + '.');
  }
  return result.data as Validated<M>;
}

export function failed(error: unknown): Result<never> {
  return { ok: false, error: error instanceof WieError ? { code: error.code, message: error.message } :
    { code: 'LOCAL_FAILURE', message: 'La operación local no pudo completarse.' } };
}
