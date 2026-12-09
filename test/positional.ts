/**
 * Positional (out-of-order) upload test runner.
 *
 * Unlike `runInterleaved` (legacy sequential DATA frames in file order), this
 * driver emits PDATA frames at explicit body offsets:
 *
 *   - each stream's body is partitioned into random-sized blocks;
 *   - a prefix of the first entry header (or any other range) can be HELD
 *     BACK and only sent after every other byte is already on the wire;
 *   - block order is shuffled deterministically, simulating a controller that
 *     re-sequences fragments by body position;
 *   - retransmissions resend an already-covered range (identical bytes), and
 *     raw overrides can inject differing bytes at an offset to force an
 *     immediate content-conflict failure.
 *
 * Several streams still share ONE UploadConnection (one TCP connection) and
 * frames keep the chaos byte-fragmentation treatment.
 */

import * as fs from 'node:fs';
import { UploadConnection, type ChaosRange, createGate, type Gate } from './uploader';

export interface PositionalSpec {
  streamId: number;
  deviceId: string;
  recordId: string;
  file: string;
  size: number;
  sha256: string;
}

export interface PosOp {
  streamId: number;
  offset: number;
  length: number;
}

/** Deterministic PRNG so a given seed yields the same shuffled block plan. */
export function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randInt(rnd: () => number, min: number, max: number): number {
  return min + Math.floor(rnd() * (max - min + 1));
}

export interface PartitionOptions {
  /** Byte range held back from the plan (sent later via sendHeld). */
  hold?: { offset: number; length: number };
  /** Inclusive block-size bounds for the partition. */
  blockMin: number;
  blockMax: number;
  rnd: () => number;
}

/**
 * Partition [0,size) into random blocks, skipping any held sub-range (which
 * becomes its own single op returned separately).
 */
export function partitionBody(
  spec: PositionalSpec,
  opts: PartitionOptions,
): { queue: PosOp[]; held: PosOp[] } {
  const hold = opts.hold;
  if (hold && (hold.offset < 0 || hold.offset + hold.length > spec.size)) {
    throw new Error(`hold range outside body for ${spec.deviceId}/${spec.recordId}`);
  }
  const held: PosOp[] = [];
  const queue: PosOp[] = [];
  let off = 0;
  while (off < spec.size) {
    if (hold && off === hold.offset) {
      held.push({ streamId: spec.streamId, offset: hold.offset, length: hold.length });
      off += hold.length;
      continue;
    }
    let n = randInt(opts.rnd, opts.blockMin, opts.blockMax);
    if (hold && off < hold.offset && off + n > hold.offset) {
      n = hold.offset - off;
    }
    n = Math.min(n, spec.size - off);
    queue.push({ streamId: spec.streamId, offset: off, length: n });
    off += n;
  }
  return { queue, held };
}

export interface PositionalRunnerOptions {
  chaos?: ChaosRange;
  /** Per-stream body bytes that must be queued before the barrier gate fires. */
  barrierPerStream?: number;
  gate?: Gate;
  onBarrier?: () => void;
}

interface StreamState {
  spec: PositionalSpec;
  fd: number;
  queue: PosOp[];
  held: PosOp[];
  /** Next index into queue for round-robin scheduling. */
  nextIdx: number;
  /** Distinct body bytes queued (held prefix excluded until released). */
  queuedBytes: number;
  done: boolean;
}

/** Minimal BEGIN fields the runner needs (a structural subset of RunSpec). */
interface BeginInfo {
  streamId: number;
  deviceId: string;
  recordId: string;
  file: string;
  size: number;
  sha256: string;
}

export class PositionalRunner {
  private readonly states = new Map<number, StreamState>();
  private readonly order: number[] = [];
  private readonly chaos: ChaosRange;
  private readonly barrierPerStream?: number;
  private readonly gate?: Gate;
  private readonly onBarrier?: () => void;
  private barrierFired = false;

  constructor(
    private readonly conn: UploadConnection,
    specs: Array<{ spec: PositionalSpec; queue: PosOp[]; held: PosOp[] }>,
    opts: PositionalRunnerOptions = {},
  ) {
    this.chaos = opts.chaos ?? [1, 4096];
    this.barrierPerStream = opts.barrierPerStream;
    this.gate = opts.gate;
    this.onBarrier = opts.onBarrier;
    for (const s of specs) {
      this.states.set(s.spec.streamId, {
        spec: s.spec,
        fd: fs.openSync(s.spec.file, 'r'),
        queue: s.queue,
        held: s.held,
        nextIdx: 0,
        queuedBytes: 0,
        done: false,
      });
      this.order.push(s.spec.streamId);
    }
  }

  async beginAll(): Promise<void> {
    for (const id of this.order) {
      const st = this.states.get(id)!;
      const info: BeginInfo = {
        streamId: st.spec.streamId,
        deviceId: st.spec.deviceId,
        recordId: st.spec.recordId,
        file: st.spec.file,
        size: st.spec.size,
        sha256: st.spec.sha256,
      };
      await this.conn.sendBegin(info, this.chaos);
    }
  }

  private readAt(st: StreamState, offset: number, length: number): Buffer {
    const buf = Buffer.allocUnsafe(length);
    const n = fs.readSync(st.fd, buf, 0, length, offset);
    if (n !== length) throw new Error(`short read ${st.spec.file}@${offset}: ${n}/${length}`);
    return buf;
  }

  private maybeBarrier(): Promise<void> | void {
    if (
      this.barrierPerStream !== undefined &&
      !this.barrierFired &&
      this.order.every((id) => this.states.get(id)!.queuedBytes >= this.barrierPerStream!)
    ) {
      this.barrierFired = true;
      this.onBarrier?.();
      if (this.gate) return this.gate.promise;
    }
  }

  /**
   * Drain the shuffled queues round-robin until every stream's queued blocks
   * are on the wire (held ranges excluded until sendHeld is called).
   */
  async pump(): Promise<void> {
    let rr = 0;
    for (;;) {
      let progress = false;
      for (let k = 0; k < this.order.length; k += 1) {
        const id = this.order[(rr + k) % this.order.length];
        const st = this.states.get(id)!;
        if (st.nextIdx >= st.queue.length) continue;
        const op = st.queue[st.nextIdx];
        st.nextIdx += 1;
        const chunk = this.readAt(st, op.offset, op.length);
        await this.conn.sendPositionalData(st.spec.streamId, op.offset, chunk, this.chaos);
        st.queuedBytes += op.length;
        progress = true;
        const gateWait = this.maybeBarrier();
        if (gateWait) await gateWait;
      }
      rr = (rr + 1) % Math.max(1, this.order.length);
      if (!progress) break;
    }
    for (const st of this.states.values()) st.done = st.nextIdx >= st.queue.length;
  }

  /** Send the held-back range (e.g. the first entry-header bytes) last. */
  async sendHeld(streamId: number): Promise<void> {
    const st = this.states.get(streamId);
    if (!st) throw new Error(`unknown stream ${streamId}`);
    for (const op of st.held) {
      const chunk = this.readAt(st, op.offset, op.length);
      await this.conn.sendPositionalData(streamId, op.offset, chunk, this.chaos);
      st.queuedBytes += op.length;
    }
  }

  /** Retransmit an already-covered range with the same bytes (idempotent). */
  async retransmit(streamId: number, offset: number, length: number): Promise<void> {
    const st = this.states.get(streamId);
    if (!st) throw new Error(`unknown stream ${streamId}`);
    const chunk = this.readAt(st, offset, length);
    await this.conn.sendPositionalData(streamId, offset, chunk, this.chaos);
  }

  /**
   * Override body bytes at an offset with arbitrary content (used to prove a
   * one-byte overlap conflict fails the record before END).
   */
  async sendRaw(streamId: number, offset: number, bytes: Buffer): Promise<void> {
    await this.conn.sendPositionalData(streamId, offset, bytes, this.chaos);
  }

  async sendEnd(streamId: number, endOffset: number): Promise<void> {
    await this.conn.sendEnd(streamId, endOffset, this.chaos);
  }

  queuedOf(streamId: number): number {
    return this.states.get(streamId)?.queuedBytes ?? 0;
  }

  close(): void {
    for (const st of this.states.values()) {
      try {
        fs.closeSync(st.fd);
      } catch {
        /* already closed */
      }
    }
  }
}

export { createGate };
