import { randomUUID } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { WieError } from '../model.js';
import { checkpointedDatabase } from '../mcp/config.js';
import { Investigation } from '../mcp/investigation.js';
import { resolveDisclosures } from '../mcp/review.js';
import { EvidenceStore } from '../storage/evidence-store.js';
import type { Validated } from './contracts.js';
import { encodeHandoff, investigationPrompt } from './codex-handoff.js';

function powershell(value: string) { return "'" + value.replaceAll("'", "''") + "'"; }

function codexCommands(database: string, input: Validated<'research'>, handoff: string, review?: string) {
  const args = [fileURLToPath(new URL('../mcp/main.js', import.meta.url)), '--db', database,
    ...input.sessionIds.flatMap(id => ['--session', id]), '--query-units', String(input.queryUnits),
    '--result-bytes', String(input.resultBytes), ...(review ? ['--review', review] : [])];
  const config = 'mcp_servers.wie_desktop={command=' + JSON.stringify(process.execPath) + ',args=' + JSON.stringify(args) + '}';
  const invocation = { sessionIds: input.sessionIds, maxItems: input.maxItems, maxBytes: input.maxBytes };
  const payload = { config, invocation, objective: input.objective };
  const helper = fileURLToPath(new URL('./codex-handoff.js', import.meta.url));
  const command = '& ' + powershell(process.execPath) + ' ' + powershell(helper) + ' (Get-Command codex.exe -ErrorAction Stop).Source ';
  return { config, prompt: investigationPrompt(payload), payload: encodeHandoff(payload),
    launch: command + 'exec ' + powershell(handoff), verify: command + 'verify ' + powershell(handoff) };
}

export function draftResearch(database: string, root: string, input: Validated<'research'>) {
  const started = performance.now();
  const snapshot = checkpointedDatabase(database);
  const store = new EvidenceStore(snapshot.uri, true);
  try {
    const scope = new Set(input.sessionIds);
    for (const id of scope) {
      if (store.session(id).status === 'running') throw new WieError('SESSION_ACTIVE', 'Finaliza la captura antes de preparar la investigación.');
    }
    const disclosures = resolveDisclosures(store, scope, input.selections);
    const investigation = new Investigation(store, scope, { names: [], scalars: [], disclosures }, snapshot.verify);
    const brief = investigation.snapshot(() => investigation.brief({
      sessionIds: input.sessionIds, maxBytes: input.maxBytes, maxItems: input.maxItems,
    }));
    const reviewId = randomUUID();
    const review = disclosures.length ? join(root, 'revision-' + reviewId + '.json') : undefined;
    const handoff = join(root, 'traspaso-' + reviewId + '.json');
    const { payload, launch, verify, config, prompt } = codexCommands(database, input, handoff, review);
    let reviewWritten = false;
    let handoffWritten = false;
    return {
      request: input,
      preview: { reviewId, brief, disclosures, objective: input.objective, prompt,
        limits: { queryUnits: input.queryUnits, resultBytes: input.resultBytes },
        elapsedMs: Math.round(performance.now() - started), briefBytes: Buffer.byteLength(JSON.stringify(brief)) },
      authorize() {
        snapshot.verify();
        if (review && !reviewWritten) {
          writeFileSync(review, JSON.stringify({ disclosures: disclosures.map(({ types: _types, occurrences: _count, ...item }) => item) }),
            { flag: 'wx', mode: 0o600 });
          reviewWritten = true;
        }
        if (!handoffWritten) {
          writeFileSync(handoff, payload, { flag: 'wx', mode: 0o600 });
          handoffWritten = true;
        }
        return { token: reviewId, config, prompt, launch, verify };
      },
    };
  } finally { store.close(); }
}
