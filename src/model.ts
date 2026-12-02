import { randomUUID } from 'node:crypto';
import type { ResponsePolicies } from './capture/response-policies.js';

export class WieError extends Error {
  constructor(readonly code: string, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'WieError';
  }
}

export function evidenceId(): string {
  return randomUUID();
}

export const evidenceTypes = ['http', 'ws', 'ws_frame'] as const;
export type EvidenceType = typeof evidenceTypes[number];

export type BodyState =
  | 'captured' | 'empty' | 'body_limit' | 'non_text' | 'not_measured'
  | 'unavailable' | 'read_limit' | 'invalid_json' | 'redirect' | 'failed'
  | 'interrupted' | 'metadata' | 'binary' | 'storage_limit' | 'policy_limit';

export interface RawEvidence {
  id: string;
  time: string;
  type: EvidenceType;
  url: string;
  status?: number;
  method?: string;
  mime?: string;
  resource?: string;
  responsePolicies?: ResponsePolicies;
  bytes?: number;
  state: BodyState;
  body?: string;
  failure?: string;
  parentId?: string;
  direction?: 'sent' | 'received';
  target?: string;
  delivery?: 'network' | 'disk_cache' | 'memory_cache' | 'prefetch' | 'service_worker';
}

export interface CaptureStats {
  excludedHttp: number;
  excludedSockets: number;
  droppedRequests: number;
  droppedSockets: number;
  droppedFrames: number;
  droppedEvidence: number;
  skippedPages: number;
  attachmentFailures: number;
  navigationFailures: number;
  captured: number;
  states: Partial<Record<BodyState, number>>;
  omissions?: Record<string, number>;
  peakReads?: number;
  peakReadBytes?: number;
  peakQueuedReads?: number;
  peakTargets?: number;
  peakRequests?: number;
  storageBytes?: number;
  bodiesBytes?: number;
  stopReason?: string;
  redactions?: Record<string, number>;
}

export function captureStats(): CaptureStats {
  return {
    excludedHttp: 0, excludedSockets: 0, droppedRequests: 0, droppedSockets: 0,
    droppedFrames: 0, droppedEvidence: 0, skippedPages: 0, attachmentFailures: 0,
    navigationFailures: 0, captured: 0, states: {}, omissions: {}, redactions: {},
    peakReads: 0, peakReadBytes: 0, peakQueuedReads: 0, peakTargets: 0, peakRequests: 0, storageBytes: 0, bodiesBytes: 0,
  };
}

export type SessionStatus = 'running' | 'complete' | 'interrupted' | 'failed';
