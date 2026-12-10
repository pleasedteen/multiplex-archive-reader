/**
 * Wire protocol for the DREC (diagnostic record) upload channel.
 *
 * The upload side is ONE TCP connection carrying many interleaved record
 * streams (one stream per device/record upload attempt). Every frame is
 * length-prefixed so TCP segment boundaries are irrelevant:
 *
 *   +----------------+------------------+----------------------------------+
 *   | u32 BE frameLen| u8 type          | payload (frameLen - 1 bytes)     |
 *   +----------------+------------------+----------------------------------+
 *
 * frameLen counts the type byte plus the payload. The 4-byte length prefix
 * is not counted. The receiver accumulates bytes until a whole frame is
 * available, so a read() that returns half a frame is harmless.
 *
 * Frame types:
 *   HELLO  0x01  u16 protocolVersion
 *   BEGIN  0x10  u32 streamId, u16 devLen, deviceId(utf8),
 *                u16 recLen, recordId(utf8), u64be declaredBodyLength,
 *                u8 digestLen(=32), sha256(body)
 *   DATA   0x20  u32 streamId + raw record body bytes (any slice)
 *   END    0x30  u32 streamId + u64be endOffset (total body bytes sent)
 *   ABORT  0x40  u32 streamId + u8 reasonCode
 *
 * streamId is unique per TCP connection and maps a frame to exactly one
 * (deviceId, recordId) record. Body bytes of different streams may be
 * interleaved frame-by-frame in any order.
 */

export const PROTOCOL_VERSION = 1;

/** Maximum accepted value of the u32 frameLen field (type + payload). */
export const MAX_FRAME_LEN = 4 * 1024 * 1024;

/** Maximum declared record body size accepted by the server (8 GiB). */
export const MAX_RECORD_BYTES = 8 * 1024 * 1024 * 1024;

/** IDs use a conservative filesystem/URL-safe alphabet. */
export const ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;

export function isValidId(id: string): boolean {
  return typeof id === 'string' && ID_PATTERN.test(id);
}

export enum FrameType {
  Hello = 0x01,
  Begin = 0x10,
  Data = 0x20,
  End = 0x30,
  Abort = 0x40,
}

/**
 * Markers of the on-disk/archived record body format (DREC body v1).
 * A record body is a concatenation of entries:
 *
 *   Entry := u16BE marker | u32BE payloadLength | payload[payloadLength]
 *
 * The whole body must be exactly `declaredBodyLength` bytes and every entry
 * header+payload must fit inside that length. Any marker outside
 * KNOWN_MARKERS is a validation failure (`unknown-marker`).
 */
export enum EntryMarker {
  RecordHeader = 0x0001,
  DiagBlob = 0x0002,
  Event = 0x0003,
  RecordFooter = 0x0004,
}

export const KNOWN_MARKERS: ReadonlySet<number> = new Set<number>([
  EntryMarker.RecordHeader,
  EntryMarker.DiagBlob,
  EntryMarker.Event,
  EntryMarker.RecordFooter,
]);

export class ProtocolError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ProtocolError';
  }
}

/* ------------------------------------------------------------------ */
/* Frame encoding                                                      */
/* ------------------------------------------------------------------ */

export function encodeFrame(type: number, payload: Buffer = Buffer.alloc(0)): Buffer {
  const frameLen = 1 + payload.length;
  if (frameLen > MAX_FRAME_LEN) {
    throw new ProtocolError(`frame payload too large: ${frameLen}`);
  }
  const out = Buffer.allocUnsafe(4 + frameLen);
  out.writeUInt32BE(frameLen, 0);
  out.writeUInt8(type, 4);
  payload.copy(out, 5);
  return out;
}

export function encodeHello(version: number = PROTOCOL_VERSION): Buffer {
  const payload = Buffer.alloc(2);
  payload.writeUInt16BE(version, 0);
  return encodeFrame(FrameType.Hello, payload);
}

export interface BeginMessage {
  streamId: number;
  deviceId: string;
  recordId: string;
  declaredLength: number;
  sha256: Buffer;
}

export function encodeBegin(msg: BeginMessage): Buffer {
  const device = Buffer.from(msg.deviceId, 'utf8');
  const record = Buffer.from(msg.recordId, 'utf8');
  if (device.length > 0xffff || record.length > 0xffff) {
    throw new ProtocolError('id too long');
  }
  if (msg.sha256.length !== 32) {
    throw new ProtocolError('sha256 digest must be 32 bytes');
  }
  const payload = Buffer.alloc(4 + 2 + device.length + 2 + record.length + 8 + 1 + 32);
  let o = 0;
  payload.writeUInt32BE(msg.streamId >>> 0, o);
  o += 4;
  payload.writeUInt16BE(device.length, o);
  o += 2;
  device.copy(payload, o);
  o += device.length;
  payload.writeUInt16BE(record.length, o);
  o += 2;
  record.copy(payload, o);
  o += record.length;
  payload.writeBigUInt64BE(BigInt(msg.declaredLength), o);
  o += 8;
  payload.writeUInt8(32, o);
  o += 1;
  msg.sha256.copy(payload, o);
  return encodeFrame(FrameType.Begin, payload);
}

export function encodeData(streamId: number, chunk: Buffer): Buffer {
  const payload = Buffer.alloc(4 + chunk.length);
  payload.writeUInt32BE(streamId >>> 0, 0);
  chunk.copy(payload, 4);
  return encodeFrame(FrameType.Data, payload);
}

export function encodeEnd(streamId: number, endOffset: number): Buffer {
  const payload = Buffer.alloc(12);
  payload.writeUInt32BE(streamId >>> 0, 0);
  payload.writeBigUInt64BE(BigInt(endOffset), 4);
  return encodeFrame(FrameType.End, payload);
}

export function encodeAbort(streamId: number, reasonCode: number): Buffer {
  const payload = Buffer.alloc(5);
  payload.writeUInt32BE(streamId >>> 0, 0);
  payload.writeUInt8(reasonCode & 0xff, 4);
  return encodeFrame(FrameType.Abort, payload);
}

/* ------------------------------------------------------------------ */
/* Frame decoding                                                      */
/* ------------------------------------------------------------------ */

export interface DecodedFrame {
  type: number;
  /** Payload view (type byte excluded); valid only during the emit call. */
  payload: Buffer;
}

/**
 * Streaming length-prefixed frame decoder. Feed arbitrary TCP chunks;
 * `emit` is called once per complete frame. Partial frames stay buffered.
 * A declared length outside the allowed range throws ProtocolError (the
 * connection must be torn down — the byte stream can no longer be framed).
 */
export class FrameDecoder {
  private rx: Buffer = Buffer.alloc(0);

  feed(chunk: Buffer, emit: (frame: DecodedFrame) => void): void {
    this.rx = this.rx.length === 0 ? chunk : Buffer.concat([this.rx, chunk]);

    for (;;) {
      if (this.rx.length < 4) return;
      const frameLen = this.rx.readUInt32BE(0);
      if (frameLen < 1 || frameLen > MAX_FRAME_LEN) {
        throw new ProtocolError(`illegal frame length ${frameLen}`);
      }
      const total = 4 + frameLen;
      if (this.rx.length < total) return; // wait for the rest of the frame

      const type = this.rx.readUInt8(4);
      const payload = this.rx.subarray(5, total);
      emit({ type, payload });

      // Consume. subarray keeps the backing buffer alive only until the
      // next feed() replaces this.rx; worst-case retention is one max frame.
      this.rx = this.rx.subarray(total);
    }
  }

  get bufferedBytes(): number {
    return this.rx.length;
  }
}

/* ------------------------------------------------------------------ */
/* Incremental frame streaming (large-block mid-flight visibility)     */
/* ------------------------------------------------------------------ */

/**
 * Events emitted by {@link IncrementalFrameDecoder}.
 *
 * Control frames (HELLO/BEGIN/END/ABORT) are small and are delivered whole
 * via `onFrame` once their payload is assembled. A DATA frame is different:
 * its payload is `u32 streamId + body`, and a single DATA frame may be close
 * to the 4 MiB wire cap. Instead of accumulating that whole frame (which
 * would pin ~4 MiB per stalled connection and break the 64-connection /
 * 192 MiB RSS budget), the decoder parses the 4-byte streamId and then
 * streams every newly arrived BODY SLICE through `onDataBody` immediately —
 * even while the frame tail is still in transit. The server writes each
 * slice to the spool file, hashes it and feeds the entry validator at once,
 * so `receivedBytes` and `lastValidEntryEnd` are queryable mid-block.
 *
 * Implementations must not retain the `chunk` Buffer passed to
 * `onDataBody` after the callback returns (it is a view into the incoming
 * socket chunk).
 */
export interface IncrementalFrameEvents {
  /** A complete non-DATA frame (type byte + full payload). */
  onFrame(type: number, payload: Buffer): void;
  /** The DATA frame's 4-byte streamId has been parsed. */
  onDataStart(streamId: number): void;
  /** A slice of the DATA record body, in wire order, possibly mid-frame. */
  onDataBody(streamId: number, chunk: Buffer): void;
  /** The DATA frame's declared payload (streamId + body) is complete. */
  onDataEnd(streamId: number): void;
}

type IncStage = 'len' | 'type' | 'payload';

export class IncrementalFrameDecoder {
  private readonly lenBuf = Buffer.alloc(4);
  private lenGot = 0;
  private stage: IncStage = 'len';

  private frameLen = 0; // u32 BE value: counts the type byte + payload
  private frameType = 0;
  private payloadLen = 0; // frameLen - 1 (bytes after the type byte)
  private payloadGot = 0;

  /** Accumulated payload for small control frames only. */
  private ctrl: Buffer | null = null;
  private ctrlGot = 0;

  /** Accumulated 4-byte streamId prefix of a DATA frame. */
  private readonly idBuf = Buffer.alloc(4);
  private idGot = 0;
  private dataStreamId = 0;

  /** Number of bytes currently retained in fixed/small assembly buffers. */
  get bufferedBytes(): number {
    let n = this.lenGot;
    if (this.stage === 'payload' && this.ctrl) n += this.ctrlGot;
    if (this.stage === 'payload' && this.frameType === FrameType.Data) n += this.idGot;
    return n;
  }

  feed(chunk: Buffer, ev: IncrementalFrameEvents): void {
    let off = 0;
    while (off < chunk.length) {
      if (this.stage === 'len') {
        const take = Math.min(4 - this.lenGot, chunk.length - off);
        chunk.copy(this.lenBuf, this.lenGot, off, off + take);
        this.lenGot += take;
        off += take;
        if (this.lenGot < 4) return; // need more length-prefix bytes

        this.frameLen = this.lenBuf.readUInt32BE(0);
        if (this.frameLen < 1 || this.frameLen > MAX_FRAME_LEN) {
          throw new ProtocolError(`illegal frame length ${this.frameLen}`);
        }
        this.payloadLen = this.frameLen - 1;
        this.payloadGot = 0;
        this.ctrl = null;
        this.ctrlGot = 0;
        this.idGot = 0;
        this.stage = 'type';
        // Continue in the same iteration to consume the type byte if present.
      } else if (this.stage === 'type') {
        this.frameType = chunk[off];
        off += 1;
        this.payloadGot = 0;

        if (this.frameType === FrameType.Data) {
          // streamId prefix is assembled in idBuf; body slices stream through.
          this.idGot = 0;
          this.stage = 'payload';
        } else {
          // Control frame: bounded by MAX_FRAME_LEN and in practice tiny.
          this.ctrl = Buffer.allocUnsafe(this.payloadLen);
          this.ctrlGot = 0;
          this.stage = 'payload';
        }
      } else {
        const remaining = this.payloadLen - this.payloadGot;
        const take = Math.min(remaining, chunk.length - off);
        if (take <= 0) {
          this.finishFrame(ev);
          continue;
        }

        if (this.frameType === FrameType.Data) {
          this.consumeDataPayload(chunk, off, take, ev);
        } else if (this.ctrl) {
          chunk.copy(this.ctrl, this.ctrlGot, off, off + take);
          this.ctrlGot += take;
        }
        this.payloadGot += take;
        off += take;

        if (this.payloadGot === this.payloadLen) {
          this.finishFrame(ev);
        }
      }
    }
  }

  private consumeDataPayload(
    chunk: Buffer,
    off: number,
    len: number,
    ev: IncrementalFrameEvents,
  ): void {
    let p = off;
    let end = off + len;

    // First come the 4 streamId bytes (may straddle reads).
    if (this.idGot < 4) {
      const need = 4 - this.idGot;
      const take = Math.min(need, end - p);
      chunk.copy(this.idBuf, this.idGot, p, p + take);
      this.idGot += take;
      p += take;
      if (this.idGot === 4) {
        this.dataStreamId = this.idBuf.readUInt32BE(0);
        ev.onDataStart(this.dataStreamId);
      } else {
        return; // still assembling streamId; no body bytes yet
      }
    }

    if (p < end) {
      ev.onDataBody(this.dataStreamId, chunk.subarray(p, end));
    }
  }

  private finishFrame(ev: IncrementalFrameEvents): void {
    if (this.frameType === FrameType.Data) {
      ev.onDataEnd(this.dataStreamId);
    } else if (this.ctrl) {
      const payload = this.ctrl.subarray(0, this.ctrlGot);
      ev.onFrame(this.frameType, payload);
    }
    // Reset for the next frame.
    this.stage = 'len';
    this.lenGot = 0;
    this.ctrl = null;
    this.ctrlGot = 0;
    this.idGot = 0;
    this.frameType = 0;
    this.payloadLen = 0;
    this.payloadGot = 0;
  }
}

/* ------------------------------------------------------------------ */
/* Payload parsing (server side)                                       */
/* ------------------------------------------------------------------ */

function need(p: Buffer, offset: number, n: number, what: string): void {
  if (offset + n > p.length) {
    throw new ProtocolError(`truncated ${what}: need ${n} bytes at ${offset}, have ${p.length}`);
  }
}

export interface BeginPayload {
  streamId: number;
  deviceId: string;
  recordId: string;
  declaredLength: number;
  sha256: Buffer;
}

export function parseBegin(p: Buffer): BeginPayload {
  let o = 0;
  need(p, o, 4, 'streamId');
  const streamId = p.readUInt32BE(o);
  o += 4;

  need(p, o, 2, 'deviceId length');
  const devLen = p.readUInt16BE(o);
  o += 2;
  need(p, o, devLen, 'deviceId');
  const deviceId = p.toString('utf8', o, o + devLen);
  o += devLen;

  need(p, o, 2, 'recordId length');
  const recLen = p.readUInt16BE(o);
  o += 2;
  need(p, o, recLen, 'recordId');
  const recordId = p.toString('utf8', o, o + recLen);
  o += recLen;

  need(p, o, 8, 'declaredLength');
  const declaredLength = Number(p.readBigUInt64BE(o));
  o += 8;

  need(p, o, 1, 'digest length');
  const digestLen = p.readUInt8(o);
  o += 1;
  if (digestLen !== 32) throw new ProtocolError(`unsupported digest length ${digestLen}`);
  need(p, o, 32, 'sha256');
  const sha256 = Buffer.from(p.subarray(o, o + 32));
  o += 32;

  if (o !== p.length) throw new ProtocolError(`trailing ${p.length - o} bytes in BEGIN payload`);
  return { streamId, deviceId, recordId, declaredLength, sha256 };
}

export interface DataPayload {
  streamId: number;
  chunk: Buffer;
}

export function parseData(p: Buffer): DataPayload {
  if (p.length < 4) throw new ProtocolError('truncated DATA payload');
  return { streamId: p.readUInt32BE(0), chunk: p.subarray(4) };
}

export interface EndPayload {
  streamId: number;
  endOffset: number;
}

export function parseEnd(p: Buffer): EndPayload {
  if (p.length !== 12) throw new ProtocolError(`END payload must be 12 bytes, got ${p.length}`);
  return { streamId: p.readUInt32BE(0), endOffset: Number(p.readBigUInt64BE(4)) };
}

export function parseAbort(p: Buffer): { streamId: number; reasonCode: number } {
  if (p.length < 5) throw new ProtocolError('truncated ABORT payload');
  return { streamId: p.readUInt32BE(0), reasonCode: p.readUInt8(4) };
}
