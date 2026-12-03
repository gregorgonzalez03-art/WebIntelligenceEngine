import { z } from 'zod';
import { WieError } from '../model.js';
import { idPattern } from './projection.js';

export const briefShape = {
  sessionIds: z.array(z.string().regex(idPattern)).min(1).max(8)
    .refine(ids => new Set(ids).size === ids.length),
  maxItems: z.number().int().min(1).max(24).default(12),
  maxBytes: z.number().int().min(2304).max(3300).default(3100),
};
export const briefInput = z.strictObject(briefShape);
export type BriefInput = z.infer<typeof briefInput>;
export const connectionLimits = { queryUnits: 192, resultBytes: 256 * 1024 };

export interface Section {
  id: string;
  items: unknown[];
  limited: boolean;
}

export function packBrief(input: BriefInput, sessions: unknown[], sections: Section[], missing: string[]) {
  const output = {
    sessions,
    baseline: input.sessionIds.length > 1 ? input.sessionIds[0] : null,
    missing,
    uncertainty: 'Observed samples only. AST correlations are heuristic. Processing and coverage are independent.',
    groups: [] as { section: string; data: unknown }[],
    budget: {
      items: input.maxItems, itemsRemaining: input.maxItems,
      bytes: input.maxBytes, bytesRemaining: input.maxBytes,
      limitedSections: sections.filter(s => s.limited || s.items.length).map(s => s.id),
    },
  };
  const bytes = () => Buffer.byteLength(JSON.stringify(output));
  const packed = new Map<Section, number>();
  // Round robin keeps each section represented under a small shared output budget.
  for (let i = 0; i < input.maxItems && output.budget.itemsRemaining > 0; i++) {
    for (const section of sections) {
      if (i >= section.items.length || !output.budget.itemsRemaining) continue;
      output.groups.push({ section: section.id, data: section.items[i] });
      if (bytes() > input.maxBytes) output.groups.pop();
      else {
        output.budget.itemsRemaining--;
        packed.set(section, (packed.get(section) ?? 0) + 1);
      }
    }
  }
  output.budget.limitedSections = sections.filter(s => s.limited || (packed.get(s) ?? 0) < s.items.length).map(s => s.id);
  // Account for the width of the remaining-byte counter itself.
  for (let i = 0; i < 8; i++) {
    const remaining = input.maxBytes - bytes();
    if (remaining === output.budget.bytesRemaining) break;
    output.budget.bytesRemaining = remaining;
  }
  if (bytes() > input.maxBytes) throw new WieError('OUTPUT_LIMIT', 'El resumen base excede el presupuesto solicitado.');
  return output;
}
