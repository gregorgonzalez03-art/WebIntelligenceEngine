import { captureStats, type RawEvidence } from '../model.js';
import type { RecordOutcome } from '../storage/evidence-store.js';
import { bodyBytes, type Budgets } from './budgets.js';

export class CaptureWriter {
  readonly stats = captureStats();
  readonly omissions: Record<string, number> = {};
  readonly redactions: Record<string, number> = {};
  #reads = 0;
  #readBytes = 0;
  readonly #queue: { bytes: number; start: (release: () => void) => void }[] = [];

  constructor(
    readonly origins: ReadonlySet<string>,
    readonly budgets: Budgets,
    private readonly persist: (item: RawEvidence) => RecordOutcome,
    private readonly fatal: (error: unknown) => void,
  ) {
    this.stats.omissions = this.omissions;
    this.stats.redactions = this.redactions;
  }

  omit(reason: string): void {
    this.omissions[reason] = (this.omissions[reason] ?? 0) + 1;
  }

  get protocolBuffer(): number {
    return Math.floor(this.budgets.protocolBytes / this.budgets.targets);
  }

  limit(item: RawEvidence): number {
    return bodyBytes(this.budgets, item.resource, item.mime);
  }

  scheduleRead(measured: number, start: (release: () => void) => void): (() => void) | string {
    const bytes = 4 * measured + 1024;
    if (bytes > this.budgets.readBytes) return 'INFLIGHT_BYTES';
    const next = { bytes, start };
    if (!this.#queue.length && this.#hasCapacity(bytes)) this.#start(next);
    else {
      if (this.#queue.length >= this.budgets.readQueue) {
        return this.budgets.readQueue ? 'READ_QUEUE_FULL' :
          this.#reads >= this.budgets.reads ? 'CONCURRENT_READS' : 'INFLIGHT_BYTES';
      }
      this.#queue.push(next);
      this.stats.peakQueuedReads = Math.max(this.stats.peakQueuedReads ?? 0, this.#queue.length);
    }
    return () => {
      const index = this.#queue.indexOf(next);
      if (index >= 0) {
        this.#queue.splice(index, 1);
        this.#drainQueue();
      }
    };
  }

  #hasCapacity(bytes: number): boolean {
    return this.#reads < this.budgets.reads && this.#readBytes + bytes <= this.budgets.readBytes;
  }

  #start(task: { bytes: number; start: (release: () => void) => void }): void {
    this.#reads++;
    this.#readBytes += task.bytes;
    this.stats.peakReads = Math.max(this.stats.peakReads ?? 0, this.#reads);
    this.stats.peakReadBytes = Math.max(this.stats.peakReadBytes ?? 0, this.#readBytes);
    task.start(() => {
      this.#reads--;
      this.#readBytes -= task.bytes;
      this.#drainQueue();
    });
  }

  #drainQueue(): void {
    while (this.#queue[0] && this.#hasCapacity(this.#queue[0].bytes)) {
      const task = this.#queue.shift();
      if (task) this.#start(task);
    }
  }

  emit(item: RawEvidence): boolean {
    if (this.stats.captured >= this.budgets.records) {
      this.stats.droppedEvidence++;
      this.omit('SESSION_RECORDS');
      return false;
    }
    try {
      const result = this.persist(item);
      for (const [category, count] of Object.entries(result.redactions)) {
        if (count) this.redactions[category] = (this.redactions[category] ?? 0) + count;
      }
      if (result.reason) this.omit(result.reason);
      else if (!['captured', 'empty', 'metadata'].includes(result.state)) this.omit(result.state.toUpperCase());
      if (!result.stored) {
        this.stats.droppedEvidence++;
        return false;
      }
      this.stats.captured++;
      this.stats.storageBytes = (this.stats.storageBytes ?? 0) + result.bytes;
      this.stats.bodiesBytes = (this.stats.bodiesBytes ?? 0) + result.bodyBytes;
      this.stats.states[result.state] = (this.stats.states[result.state] ?? 0) + 1;
      return true;
    } catch (error) {
      this.fatal(error);
      return false;
    }
  }
}
