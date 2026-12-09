import { randomUUID } from 'node:crypto';
import type { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { CallToolRequestSchema, ListToolsRequestSchema, type CallToolResult, type Tool } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { observationKinds } from '../analysis/javascript.js';
import { evidenceTypes, WieError } from '../model.js';
import { identifier } from './config.js';
import { coverageSections, type Investigation, type Position, type View } from './investigation.js';
import { ruleIds, states } from './projection.js';
import { briefShape, connectionLimits } from './brief.js';

const maxResultBytes = 8192;
const maxOffset = 2000;
const maxComparisonOffset = 100_000;
const ref = z.string().regex(/^[0-9a-f]{32}$/);
const session = { sessionId: identifier.describe('Permitted capture session UUID.') };
const evidence = { evidenceId: identifier.optional() };
const structure = { endpointEvidenceId: identifier.optional().describe('Evidence UUID from an endpoint in this session.'),
  fieldRef: ref.optional().describe('Opaque field reference returned by this server.') };
const page = { limit: z.number().int().min(1).max(25).default(10), cursor: identifier.optional() };
const toolsErrorCodes = new Set(['SESSION_DENIED', 'SESSION_NOT_FOUND', 'EVIDENCE_NOT_FOUND', 'ENDPOINT_UNAVAILABLE',
  'FIELD_UNAVAILABLE', 'INVALID_CURSOR', 'INVALID_ARGUMENTS', 'WORKLOAD_LIMIT', 'OUTPUT_LIMIT', 'DB_CHANGED']);

function result(data: Record<string, unknown>, isError = false): CallToolResult {
  return { structuredContent: data, content: [{ type: 'text', text: JSON.stringify(data) }], ...(isError ? { isError } : {}) };
}

function failure(code: string, message: string): CallToolResult {
  return result({ error: { code, message } }, true);
}

interface Registration {
  tool: Tool;
  cost: number;
  execute: (args: unknown) => CallToolResult;
}

interface Pagination { cursor?: string | undefined; limit?: number | undefined }

export function registerTools(server: Server, investigation: Investigation, limits = connectionLimits): void {
  const registrations = new Map<string, Registration>();
  const cursors = new Map<string, { scope: string; position: Position }>();
  const views = new Map<string, View>();
  const reserve = limits.queryUnits >= 32 ? 8 : 0;
  const byteReserve = limits.resultBytes >= 32 * 1024 ? 4096 : 0;
  const verification = (name: string) => name === 'wie_evidence' || name === 'wie_coverage';
  let units = 0;
  let returnedBytes = 0;
  const remaining = () => ({
    queryUnitsRemaining: Math.max(0, limits.queryUnits - units),
    resultBytesRemaining: Math.max(0, limits.resultBytes - returnedBytes),
    verificationUnitsReserved: Math.min(reserve, Math.max(0, limits.queryUnits - units)),
    verificationBytesReserved: Math.min(byteReserve, Math.max(0, limits.resultBytes - returnedBytes)),
  });
  const exhausted = (message: string) => result({ error: { code: 'QUERY_BUDGET', message }, connectionBudget: remaining() }, true);

  function register<S extends z.ZodRawShape>(name: string, description: string, cost: number, shape: S,
      read: (input: z.infer<z.ZodObject<S>>, position?: Position) => View) {
    const schema = z.strictObject(shape);
    const jsonSchema = z.toJSONSchema(schema, { target: 'draft-07', io: 'input' });
    const inputSchema: Tool['inputSchema'] = { type: 'object', additionalProperties: false,
      properties: Object.fromEntries(Object.entries(jsonSchema.properties ?? {}).flatMap(([key, value]) =>
        typeof value === 'object' ? [[key, value]] : [])), ...(jsonSchema.required ? { required: jsonSchema.required } : {}) };
    const tool: Tool = { name, description, inputSchema,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false } };

    registrations.set(name, { tool, cost, execute(args) {
      const parsed = schema.safeParse(args);
      if (!parsed.success) return failure('INVALID_ARGUMENTS', 'Arguments must match this tool’s advertised schema.');
      const input: z.infer<z.ZodObject<S>> & Pagination = parsed.data;
      const { cursor, limit: _limit, ...filters } = input;
      const scope = JSON.stringify([name, filters]);
      const previous = cursor === undefined ? undefined : cursors.get(cursor);
      if (cursor !== undefined && previous?.scope !== scope) return failure('INVALID_CURSOR', 'Use a cursor from the same tool and filters.');
      const key = JSON.stringify([scope, input.limit, previous?.position]);
      const view = investigation.snapshot(() => {
        const cached = views.get(key);
        if (cached) return cached;
        const fresh = read(input, previous?.position);
        if (views.size >= 12) views.delete(views.keys().next().value!);
        views.set(key, fresh);
        return fresh;
      });
      const rows = [...(view.rows ?? [])];
      const original = rows.length;
      let output: CallToolResult;
      let token: string | null;
      let position: Position | undefined;
      while (true) {
        const outputLimited = rows.length < original;
        const more = Boolean(view.hasMore || outputLimited);
        position = more && rows.length > 0 ? view.next?.(rows.length) : undefined;
        const offsetLimit = name === 'wie_compare' ? maxComparisonOffset : maxOffset;
        const offsetLimited = !['wie_search', 'wie_security'].includes(name) && typeof position === 'number' && position >= offsetLimit;
        token = position === undefined || offsetLimited ? null : randomUUID();
        const budget = remaining();
        const data = { summary: view.summary ?? {}, items: rows, nextCursor: token,
          truncation: { page: Boolean(view.hasMore), output: outputLimited, workload: offsetLimited,
            details: Boolean(view.detailsLimited) }, connectionBudget: budget };
        output = result(data);
        const available = Math.max(0, budget.resultBytesRemaining - (verification(name) ? 0 : byteReserve));
        const total = budget.resultBytesRemaining;
        for (let attempt = 0; attempt < 4; attempt++) {
          const next = Math.max(0, total - Buffer.byteLength(JSON.stringify(output)));
          const reserved = Math.min(byteReserve, next);
          if (next === budget.resultBytesRemaining && reserved === budget.verificationBytesReserved) break;
          budget.resultBytesRemaining = next;
          budget.verificationBytesReserved = reserved;
          output = result(data);
        }
        const bytes = Buffer.byteLength(JSON.stringify(output));
        if (bytes <= maxResultBytes) {
          if (bytes > available) {
            if (rows.length) { rows.pop(); continue; }
            return exhausted(verification(name) ? 'Connection result budget exhausted.' : 'Connection result budget exhausted outside the verification reserve.');
          }
          returnedBytes += bytes;
          break;
        }
        if (!rows.length) return failure('OUTPUT_LIMIT', 'Result exceeds the serialized output budget.');
        rows.pop();
      }
      if (token !== null && position !== undefined) cursors.set(token, { scope, position });
      return output;
    } });
  }

  register('wie_overview', 'Summarize a permitted session and saved analysis availability.', 2, session,
    input => investigation.overview(input.sessionId));
  register('wie_search', 'Search sanitized evidence by indexed metadata or a returned field or endpoint reference.', 2,
    { ...session, ...evidence, ...structure, ...page, type: z.enum(evidenceTypes).optional(), state: z.enum(states).optional(),
      status: z.number().int().min(100).max(599).optional() },
    (input, after) => investigation.search(input, input.limit, typeof after === 'number' ? after : undefined));
  register('wie_endpoints', 'List observed endpoint groups with minimized route labels and evidence IDs.', 3, { ...session, ...page },
    (input, offset) => investigation.endpoints(input.sessionId, input.limit, Number(offset ?? 0)));
  register('wie_schema', 'List observed JSON property paths, frequencies and a witness for each observed type.', 5,
    { ...session, ...evidence, ...structure, ...page },
    (input, offset) => investigation.schema(input, input.limit, Number(offset ?? 0)));
  register('wie_javascript', 'Read stored AST observations, correlation witnesses or analysis coverage issues.', 6,
    { ...session, ...evidence, ...page, kind: z.enum(observationKinds).optional(), view: z.enum(['observations', 'issues']).optional() },
    (input, offset) => investigation.javascript(input, input.limit, Number(offset ?? 0)));
  register('wie_security', 'Read stored passive findings and any linked laboratory detection witnesses.', 4,
    { ...session, ...evidence, ...page, rule: z.enum(ruleIds).optional() },
    (input, after) => investigation.security(input, input.limit, typeof after === 'string' ? after : undefined));
  register('wie_compare', 'Compare two permitted capture samples, returning evidence on both sides.', 16,
    { beforeSessionId: identifier, afterSessionId: identifier, ...page },
    (input, offset) => investigation.compare(input.beforeSessionId, input.afterSessionId, input.limit, Number(offset ?? 0)));
  register('wie_evidence', 'Verify an evidence ID. Returns approved structure, scalars or JavaScript references and laboratory results.', 1,
    { ...session, evidenceId: identifier, ...page },
    (input, offset) => investigation.evidence(input.sessionId, input.evidenceId, input.limit, Number(offset ?? 0)));
  register('wie_coverage', 'Review capture omissions, targets, incomplete analysis or laboratory proof coverage.', 4,
    { ...session, ...page, section: z.enum(coverageSections).default('capture') },
    (input, offset) => investigation.coverage(input.sessionId, input.section, input.limit, Number(offset ?? 0)));
  register('wie_brief', 'Start here. Read a compact evidence-linked investigation brief. The first session is the comparison baseline. ' +
    'Counts per session: schema [complete, partial], js [total, pending, incomplete], security [total, pending, incomplete coverage]. ' +
    'Reviewed schema fields are [path, types, occurrences per evidence]. Reviewed JavaScript labels are kind:label from the stored AST; config_object is a naming heuristic. ' +
    'Groups use one-based session indexes. Reuse witnesses and references for targeted follow-ups.', 12, briefShape, input => {
    const summary = investigation.brief(input);
    return { summary, detailsLimited: summary.missing.length > 0 || summary.budget.limitedSections.length > 0 };
  });

  server.setRequestHandler(ListToolsRequestSchema, () => ({ tools: [...registrations.values()].map(entry => entry.tool) }));
  server.setRequestHandler(CallToolRequestSchema, request => {
    const ceiling = limits.queryUnits - (verification(request.params.name) ? 0 : reserve);
    if (units >= ceiling) return exhausted('Connection query budget exhausted for this tool.');
    const tool = registrations.get(request.params.name);
    if (!tool) {
      units++;
      return failure('UNKNOWN_TOOL', 'Use a tool from discovery.');
    }
    if (units + tool.cost > ceiling) return exhausted('Connection query budget exhausted for this tool.');
    units += tool.cost;
    try { return tool.execute(request.params.arguments ?? {}); }
    catch (error) {
      if (error instanceof WieError && toolsErrorCodes.has(error.code)) {
        // Store errors can include detailed local context. Only errors owned by this boundary carry messages through.
        if (error.code === 'INVALID_CURSOR') return failure(error.code, 'Use a valid cursor from this tool.');
        if (error.code === 'SESSION_NOT_FOUND') return failure(error.code, 'The configured session is no longer available.');
        return failure(error.code, error.message);
      }
      process.stderr.write('wie-mcp: QUERY_FAILED\n');
      return failure('QUERY_FAILED', 'Could not read the selected evidence.');
    }
  });
}
