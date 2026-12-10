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
/* Streaming frame decoder (incremental payload delivery)              */
/* ------------------------------------------------------------------ */

export interface StreamFrameSink {
  /**
   * Called once as soon as the 4-byte length prefix and the type byte of a
   * frame have been parsed. `frameLen` is the u32 length-prefix field
   * (type byte + payload bytes), so the total payload size is frameLen - 1.
   * The frame's body has NOT been delivered yet at this point.
   */
  onFrameStart(type: number, frameLen: number): void;
  /**
   * Delivers a slice of the frame payload (everything after the type byte),
   * in order, with arbitrary boundaries. A single frame produces zero or
   * more callbacks; payload bytes are never accumulated by the decoder beyond
   * the current feed chunk.
   */
  onPayload(chunk: Buffer): void;
  /** Called exactly once after all frameLen - 1 payload bytes were delivered. */
  onFrameEnd(): void;
}

/**
 * Streaming variant of {@link FrameDecoder} that exposes frame payload bytes
 * as they arrive instead of waiting for the whole frame. This is what lets
 * the server account (and persist) the already-received prefix of a multi-MiB
 * DATA block while the uploader is paused mid-block, and decide early whether
 * a block's declared length + stream ownership already crosses the record
 * end — before the block body finishes (or even starts) arriving.
 *
 * The parser keeps only the unconsumed tail of the latest feed plus at most
 * a 4-byte length prefix, so a paused 4 MiB frame does not retain 4 MiB per
 * connection in the server process.
 */
export class StreamingFrameDecoder {
  private rx: Buffer = Buffer.alloc(0);
  private phase: 'length' | 'frame' = 'length';
  private frameLen = 0;
  private frameRemaining = 0;
  private typeConsumed = false;

  feed(chunk: Buffer, sink: StreamFrameSink): void {
    if (chunk.length === 0) return;
    this.rx = this.rx.length === 0 ? chunk : Buffer.concat([this.rx, chunk]);

    for (;;) {
      if (this.phase === 'length') {
        if (this.rx.length < 4) return;
        this.frameLen = this.rx.readUInt32BE(0);
        if (this.frameLen < 1 || this.frameLen > MAX_FRAME_LEN) {
          throw new ProtocolError(`illegal frame length ${this.frameLen}`);
        }
        this.rx = this.rx.subarray(4);
        this.frameRemaining = this.frameLen; // includes the type byte
        this.typeConsumed = false;
        this.phase = 'frame';
      }

      // Consume the single type byte first and announce the frame header.
      if (!this.typeConsumed) {
        if (this.rx.length === 0) return;
        const type = this.rx.readUInt8(0);
        this.rx = this.rx.subarray(1);
        this.frameRemaining -= 1;
        this.typeConsumed = true;
        sink.onFrameStart(type, this.frameLen);
      }

      // Deliver as many payload bytes as are currently available.
      if (this.frameRemaining > 0) {
        if (this.rx.length === 0) return;
        const take = Math.min(this.rx.length, this.frameRemaining);
        const payloadPart = this.rx.subarray(0, take);
        this.rx = this.rx.subarray(take);
        this.frameRemaining -= take;
        sink.onPayload(payloadPart);
      }

      if (this.frameRemaining === 0) {
        sink.onFrameEnd();
        this.phase = 'length';
        this.typeConsumed = false;
        // Loop to parse the next frame already present in `this.rx`.
        continue;
      }
      return; // waiting for the rest of this frame
    }
  }

  get bufferedBytes(): number {
    return this.rx.length;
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
