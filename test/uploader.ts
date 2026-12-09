/**
 * Test uploader for the DREC protocol.
 *
 * `UploadConnection` is one TCP socket. Every encoded frame is additionally
 * split into random tiny raw writes (chaos fragmentation) so the server's
 * length-prefixed decoder routinely sees half a transport block.
 *
 * `runInterleaved` multiplexes several fixture streams over that ONE socket:
 * round-robin reads of random-sized body slices, each wrapped in a DATA frame
 * tagged with the stream id. Per-stream send limits and end modes model
 * truncation, slow devices and abrupt disconnects.
 */

import * as net from 'node:net';
import * as fs from 'node:fs';
import {
  encodeBegin,
  encodeData,
  encodeEnd,
  encodeHello,
} from '../src/protocol';
import type { FixtureEntry } from './fixtures';

export type ChaosRange = [number, number];

export interface RunSpec extends FixtureEntry {
  /** Connection-local stream id; unique across all phases on one connection. */
  streamId: number;
  /** Override the run-level chaos split for this stream's DATA frames. */
  chaos?: ChaosRange;
  /** Override body read chunk range for this stream. */
  readChunk?: ChaosRange;
  /** Send only the first N body bytes (defaults to the whole file). */
  sendLimit?: number;
}

export interface Gate {
  promise: Promise<void>;
  resolve: () => void;
}

export function createGate(): Gate {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

function randInt(min: number, max: number): number {
  return min + Math.floor(Math.random() * (max - min + 1));
}

function onceDrain(socket: net.Socket): Promise<void> {
  return new Promise((resolve) => {
    const onDrain = () => {
      socket.removeListener('error', onError);
      resolve();
    };
    const onError = () => resolve();
    socket.once('drain', onDrain);
    socket.once('error', onError);
  });
}

export class UploadConnection {
  readonly socket: net.Socket;
  private connected: Promise<void>;

  constructor(readonly port: number, readonly host = '127.0.0.1') {
    this.socket = new net.Socket();
    this.connected = new Promise<void>((resolve, reject) => {
      this.socket.once('connect', () => resolve());
      this.socket.once('error', reject);
    });
    this.socket.connect(port, host);
  }

  async ready(): Promise<void> {
    await this.connected;
    this.socket.setNoDelay(true);
  }

  /**
   * Write one encoded frame, splitting its bytes into random fragments of
   * size in [min, max]. Writes stay ordered; backpressure is awaited.
   */
  async writeChaos(frame: Buffer, chaos: ChaosRange): Promise<void> {
    const [min, max] = chaos;
    let off = 0;
    while (off < frame.length) {
      const n = Math.min(frame.length - off, randInt(min, max));
      const part = frame.subarray(off, off + n);
      const ok = this.socket.write(part);
      if (!ok) await onceDrain(this.socket);
      off += n;
    }
  }

  async sendHello(chaos: ChaosRange = [1, 4096]): Promise<void> {
    await this.writeChaos(encodeHello(), chaos);
  }

  async sendBegin(spec: RunSpec, chaos: ChaosRange): Promise<void> {
    const frame = encodeBegin({
      streamId: spec.streamId,
      deviceId: spec.deviceId,
      recordId: spec.recordId,
      declaredLength: spec.size,
      sha256: Buffer.from(spec.sha256, 'hex'),
    });
    await this.writeChaos(frame, chaos);
  }

  async sendData(streamId: number, chunk: Buffer, chaos: ChaosRange): Promise<void> {
    await this.writeChaos(encodeData(streamId, chunk), chaos);
  }

  async sendEnd(streamId: number, endOffset: number, chaos: ChaosRange): Promise<void> {
    await this.writeChaos(encodeEnd(streamId, endOffset), chaos);
  }

  /**
   * Write an already-encoded raw byte buffer and wait until the socket accepts
   * the whole write. Used for the single near-4 MiB parked block prefix and
   * for supplementing its withheld tail.
   */
  writeRaw(buf: Buffer): Promise<void> {
    return new Promise((resolve, reject) => {
      if (this.socket.destroyed) {
        reject(new Error('cannot writeRaw: socket destroyed'));
        return;
      }
      this.socket.write(buf, (err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  }

  /** Flush and close the socket gracefully (FIN after queued bytes). */
  close(): Promise<void> {
    return new Promise((resolve) => {
      if (this.socket.destroyed) return resolve();
      this.socket.end(() => resolve());
      // Safety: never hang the suite on half-close.
      setTimeout(() => {
        if (!this.socket.destroyed) this.socket.destroy();
        resolve();
      }, 2000).unref();
    });
  }

  /** Abruptly destroy the socket (models a controller disconnect). */
  destroy(): void {
    if (!this.socket.destroyed) this.socket.destroy();
  }
}

export interface RunInterleavedOptions {
  specs: RunSpec[];
  /** Default chaos fragmentation for frame bytes. */
  chaos?: ChaosRange;
  /** Default body read slice range. */
  readChunk?: ChaosRange;
  /**
   * If set, the runner pauses (and calls onBarrier once) after EVERY stream
   * has sent at least this many body bytes. The caller releases `gate`.
   */
  barrierPerStream?: number;
  gate?: Gate;
  onBarrier?: () => void;
  onProgress?: (totalBodySent: number) => void;
  /**
   * 'end' (default): send END with the per-stream sent offset after all
   * slices. 'none': leave streams open without END (stall/disconnect).
   */
  endMode?: 'end' | 'none';
}

export interface StreamHandle {
  spec: RunSpec;
  fd: number;
  offset: number;
  sent: number;
  limit: number;
}

/**
 * Run the round-robin interleaved upload to completion. All specs share the
 * same UploadConnection (one TCP connection). Returns per-stream counters.
 */
export async function runInterleaved(
  conn: UploadConnection,
  opts: RunInterleavedOptions,
): Promise<StreamHandle[]> {
  const chaos = opts.chaos ?? [1, 8192];
  const readChunk = opts.readChunk ?? [16 * 1024, 256 * 1024];
  const endMode = opts.endMode ?? 'end';
  const barrierPerStream = opts.barrierPerStream;

  const handles: StreamHandle[] = opts.specs.map((spec) => ({
    spec,
    fd: fs.openSync(spec.file, 'r'),
    offset: 0,
    sent: 0,
    limit: spec.sendLimit ?? spec.size,
  }));

  try {
    for (const h of handles) {
      await conn.sendBegin(h.spec, chaos);
    }

    let next = 0;
    let totalSent = 0;
    let barrierFired = false;

    for (;;) {
      let active: StreamHandle | null = null;
      for (let k = 0; k < handles.length; k += 1) {
        const cand = handles[(next + k) % handles.length];
        if (cand.sent < cand.limit) {
          active = cand;
          next = (next + k + 1) % handles.length;
          break;
        }
      }
      if (!active) break;

      const h = active;
      const [rmin, rmax] = h.spec.readChunk ?? readChunk;
      const want = Math.min(h.limit - h.sent, randInt(rmin, rmax));
      const buf = Buffer.allocUnsafe(want);
      const n = fs.readSync(h.fd, buf, 0, want, h.offset);
      if (n <= 0) throw new Error(`short read on ${h.spec.file} at offset ${h.offset}`);
      const chunk = n === want ? buf : buf.subarray(0, n);

      await conn.sendData(h.spec.streamId, chunk, h.spec.chaos ?? chaos);

      h.offset += n;
      h.sent += n;
      totalSent += n;
      opts.onProgress?.(totalSent);

      if (
        barrierPerStream !== undefined &&
        !barrierFired &&
        handles.every((x) => x.sent >= barrierPerStream)
      ) {
        barrierFired = true;
        opts.onBarrier?.();
        if (opts.gate) await opts.gate.promise;
      }
    }

    if (endMode === 'end') {
      for (const h of handles) {
        await conn.sendEnd(h.spec.streamId, h.sent, h.spec.chaos ?? chaos);
      }
    }
    return handles;
  } finally {
    for (const h of handles) {
      try {
        fs.closeSync(h.fd);
      } catch {
        // already closed
      }
    }
  }
}

/* ------------------------------------------------------------------ */
/* Withheld near-4 MiB tail-block helpers (scenario E)                  */
/* ------------------------------------------------------------------ */

/**
 * Send `length` body bytes from `file` at `offset` as a sequence of COMPLETE
 * DATA frames (each body slice wrapped in its own frame; frame bytes are still
 * chaos-fragmented on the wire). The server progress counter therefore sees
 * every one of these bytes as a complete block. Returns the number of body
 * bytes sent.
 */
export async function sendBodyRegion(
  conn: UploadConnection,
  streamId: number,
  file: string,
  offset: number,
  length: number,
  chaos: ChaosRange = [1, 4096],
  sliceRange: ChaosRange = [128 * 1024, 256 * 1024],
): Promise<number> {
  const fd = fs.openSync(file, 'r');
  let sent = 0;
  try {
    while (sent < length) {
      const want = Math.min(length - sent, randInt(sliceRange[0], sliceRange[1]));
      const buf = Buffer.allocUnsafe(want);
      const n = fs.readSync(fd, buf, 0, want, offset + sent);
      if (n <= 0) throw new Error(`short read on ${file} at offset ${offset + sent}`);
      const chunk = n === want ? buf : buf.subarray(0, n);
      await conn.sendData(streamId, chunk, chaos);
      sent += n;
    }
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      /* ignore */
    }
  }
  return sent;
}

export interface ParkedDataFrame {
  /** Full encoded frame (u32 length prefix + type + payload). */
  frame: Buffer;
  /** Frame prefix actually written while parking (frame minus the tail). */
  prefix: Buffer;
  /** The withheld short tail as an independent copy (safe to retain). */
  tail: Buffer;
  /** Wire bytes in the parked prefix (length-prefix included). */
  prefixWireBytes: number;
}

/**
 * Encode one giant DATA frame and split off its final `withhold` bytes as the
 * "short tail the controller holds back". The returned `tail` is copied so
 * retaining it does not pin the whole multi-MiB frame Buffer.
 */
export function buildParkedDataFrame(streamId: number, bodyChunk: Buffer, withhold: number): ParkedDataFrame {
  const frame = encodeData(streamId, bodyChunk);
  if (withhold <= 0 || withhold >= frame.length) {
    throw new Error(`invalid withheld tail ${withhold} for frame of ${frame.length} bytes`);
  }
  const prefix = frame.subarray(0, frame.length - withhold);
  const tail = Buffer.from(frame.subarray(frame.length - withhold));
  return { frame, prefix, tail, prefixWireBytes: prefix.length };
}
