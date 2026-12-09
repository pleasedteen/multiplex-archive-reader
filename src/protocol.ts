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
/* Streaming frame decoder (large / partially withheld frames)          */
/* ------------------------------------------------------------------ */

export interface DataFrameSink {
  /**
   * Called once the 4-byte DATA payload streamId has been assembled
   * (it may straddle arbitrary feed boundaries). Throw ProtocolError to
   * tear the connection down for an unknown stream id.
   */
  onDataStart(streamId: number): void;
  /**
   * Successive slices of the record body (everything after the 4-byte
   * streamId), delivered in order with arbitrary boundaries. The buffer
   * is only valid for the duration of the call — implementations must
   * consume (copy/write/hash) it synchronously and must not retain it.
   */
  onDataBody(chunk: Buffer): void;
  /** Called exactly once after the final payload byte of the DATA frame. */
  onDataEnd(): void;
}

export interface ControlFrameSink {
  /** Complete HELLO/BEGIN/END/ABORT frame with its full payload. */
  onControlFrame(frame: DecodedFrame): void;
}

/**
 * State-machine frame decoder that never buffers a whole frame.
 *
 * Unlike {@link FrameDecoder} (which accumulates the entire head frame and
 * emits it only once complete), this decoder streams DATA payload fragments
 * to {@link DataFrameSink} as soon as they arrive. That matters when a
 * controller withholds the short tail of a frame close to MAX_FRAME_LEN:
 * the already-received prefix still contains the entry header (and hence a
 * possible unknown marker), and the receiver can fail the record by
 * device/record before the tail is supplemented — while keeping per-connection
 * memory O(1) instead of retaining up to 4 MiB per parked connection.
 *
 * Control frames are small and are accumulated/emitted whole exactly as
 * before. Feed boundaries (and even multiple frames per feed) are irrelevant.
 * A declared frame length outside the allowed range throws ProtocolError;
 * the byte stream can no longer be framed and the connection is torn down.
 */
export class StreamingFrameDecoder {
  private readonly header = Buffer.alloc(5); // u32BE frameLen | u8 type
  private headerGot = 0;
  private frameLen = 0;
  private type = 0;
  private payloadRemaining = 0;

  // Control-frame payload accumulation (control payloads are tiny).
  private ctrlParts: Buffer[] | null = null;
  private ctrlLen = 0;

  // DATA frame streamId assembly (first 4 payload bytes).
  private readonly idBuf = Buffer.alloc(4);
  private idGot = 0;
  private dataStarted = false;

  constructor(
    private readonly dataSink: DataFrameSink,
    private readonly ctrlSink: ControlFrameSink,
  ) {}

  feed(chunk: Buffer): void {
    let off = 0;
    while (off < chunk.length) {
      if (this.headerGot < 5) {
        const take = Math.min(5 - this.headerGot, chunk.length - off);
        chunk.copy(this.header, this.headerGot, off, off + take);
        this.headerGot += take;
        off += take;
        if (this.headerGot < 5) return; // wait for the rest of the header

        this.frameLen = this.header.readUInt32BE(0);
        if (this.frameLen < 1 || this.frameLen > MAX_FRAME_LEN) {
          throw new ProtocolError(`illegal frame length ${this.frameLen}`);
        }
        this.type = this.header.readUInt8(4);
        this.payloadRemaining = this.frameLen - 1; // frameLen counts type byte

        if (this.type === FrameType.Data) {
          if (this.payloadRemaining < 4) {
            throw new ProtocolError(`truncated DATA payload: need 4 streamId bytes, have ${this.payloadRemaining}`);
          }
          this.idBuf.fill(0);
          this.idGot = 0;
          this.dataStarted = false;
        } else {
          this.ctrlParts = [];
          this.ctrlLen = 0;
        }

        if (this.payloadRemaining === 0) this.finishFrame();
        continue;
      }

      const n = Math.min(this.payloadRemaining, chunk.length - off);
      const frag = chunk.subarray(off, off + n);
      off += n;
      this.payloadRemaining -= n;

      if (this.type === FrameType.Data) {
        this.deliverDataFragment(frag);
      } else if (this.ctrlParts) {
        // subarray shares the incoming chunk; control payloads complete fast.
        this.ctrlParts.push(frag);
        this.ctrlLen += frag.length;
      }

      if (this.payloadRemaining === 0) this.finishFrame();
    }
  }

  private deliverDataFragment(frag: Buffer): void {
    let p = 0;
    if (!this.dataStarted) {
      const need = 4 - this.idGot;
      const take = Math.min(need, frag.length);
      frag.copy(this.idBuf, this.idGot, p, p + take);
      this.idGot += take;
      p += take;
      if (this.idGot < 4) return; // whole fragment went into the streamId
      this.dataStarted = true;
      this.dataSink.onDataStart(this.idBuf.readUInt32BE(0));
    }
    if (p < frag.length) {
      this.dataSink.onDataBody(frag.subarray(p));
    }
  }

  private finishFrame(): void {
    if (this.type === FrameType.Data) {
      this.dataSink.onDataEnd();
    } else if (this.ctrlParts) {
      const payload = Buffer.concat(this.ctrlParts, this.ctrlLen);
      this.ctrlSink.onControlFrame({ type: this.type, payload });
    }
    this.headerGot = 0;
    this.frameLen = 0;
    this.payloadRemaining = 0;
    this.ctrlParts = null;
    this.ctrlLen = 0;
    this.dataStarted = false;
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
