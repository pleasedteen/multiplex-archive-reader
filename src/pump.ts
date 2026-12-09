/**
 * Streaming length-prefixed frame pump.
 *
 * Unlike {@link FrameDecoder} (which only emits whole frames), this pump
 * processes raw TCP bytes as they arrive and streams the BODY bytes of a
 * DATA frame out through `onDataBody` while the frame is still incomplete.
 * That is what lets the server raise a record-level failure at the exact
 * byte that completes an offending entry marker / length field — even when
 * the containing transport block has only half arrived.
 *
 * Frame synchronization is maintained strictly from the u32BE frameLen
 * prefix: once a frame's length is known, exactly `frameLen - 1` payload
 * bytes are consumed before the next length prefix is parsed. A stream that
 * fails mid-DATA-frame is simply drained by the caller; the pump itself never
 * loses framing sync.
 *
 * Only tiny fixed buffers (4-byte length prefix, 4-byte streamId, and small
 * control-frame payloads) are retained; DATA body ranges are passed as
 * subarrays of the feed chunk and consumed synchronously.
 */

import { FrameType, MAX_FRAME_LEN, ProtocolError } from './protocol';

export interface PumpHandlers {
  /** A complete non-DATA frame (HELLO/BEGIN/END/ABORT) with copied payload. */
  onControlFrame(type: number, payload: Buffer, frameConnectionOffset: number): void;
  /**
   * A contiguous range of DATA frame body bytes (the bytes AFTER the 4-byte
   * streamId). `connectionOffset` is the absolute offset of `chunk[0]` in
   * the raw connection byte recording.
   */
  onDataBody(streamId: number, chunk: Buffer, connectionOffset: number): void;
}

type Stage = 'len' | 'type' | 'control' | 'data';

const CONTROL_TYPES: ReadonlySet<number> = new Set<number>([
  FrameType.Hello,
  FrameType.Begin,
  FrameType.End,
  FrameType.Abort,
]);

export class StreamingFramePump {
  /** Total raw bytes fed so far (equals the connection recording size). */
  private totalBytes = 0;

  private stage: Stage = 'len';

  private readonly lenPrefix = Buffer.alloc(4);
  private lenGot = 0;
  private frameLen = 0;
  private frameStart = 0;

  private type = 0;
  private payloadRemaining = 0;

  // Control-frame payload accumulation (small frames only).
  private controlPayload: Buffer | null = null;
  private controlGot = 0;

  // DATA frame: first 4 payload bytes are the streamId.
  private readonly sidPrefix = Buffer.alloc(4);
  private sidGot = 0;
  private streamId = 0;

  get bytesFed(): number {
    return this.totalBytes;
  }

  feed(chunk: Buffer, handlers: PumpHandlers): void {
    if (chunk.length === 0) return;
    const chunkBase = this.totalBytes;
    this.totalBytes += chunk.length;

    let p = 0;
    while (p < chunk.length) {
      if (this.stage === 'len') {
        const need = 4 - this.lenGot;
        const take = Math.min(need, chunk.length - p);
        chunk.copy(this.lenPrefix, this.lenGot, p, p + take);
        this.lenGot += take;
        p += take;
        if (this.lenGot < 4) return; // wait for the rest of the length prefix

        this.frameLen = this.lenPrefix.readUInt32BE(0);
        if (this.frameLen < 1 || this.frameLen > MAX_FRAME_LEN) {
          throw new ProtocolError(`illegal frame length ${this.frameLen}`);
        }
        // Absolute offset of the first byte of this 4-byte prefix.
        this.frameStart = chunkBase + p - 4;
        this.stage = 'type';
      }

      if (this.stage === 'type') {
        if (p >= chunk.length) return; // type byte arrives in a later chunk
        this.type = chunk[p];
        p += 1;
        this.payloadRemaining = this.frameLen - 1;

        if (this.type === FrameType.Data) {
          this.sidGot = 0;
          this.streamId = 0;
          this.stage = 'data';
        } else if (CONTROL_TYPES.has(this.type)) {
          this.controlPayload = Buffer.allocUnsafe(this.payloadRemaining);
          this.controlGot = 0;
          this.stage = 'control';
        } else {
          throw new ProtocolError(`unknown frame type 0x${this.type.toString(16)}`);
        }
      }

      if (this.stage === 'control') {
        const take = Math.min(this.payloadRemaining, chunk.length - p);
        if (take > 0) {
          chunk.copy(this.controlPayload as Buffer, this.controlGot, p, p + take);
          this.controlGot += take;
          this.payloadRemaining -= take;
          p += take;
        }
        if (this.payloadRemaining === 0) {
          const payload = this.controlPayload as Buffer;
          const frameStart = this.frameStart;
          const type = this.type;
          this.resetFrame();
          handlers.onControlFrame(type, payload, frameStart);
        } else {
          return; // chunk exhausted before the control payload completed
        }
        continue;
      }

      // stage === 'data'
      if (this.sidGot < 4) {
        const sidNeed = 4 - this.sidGot;
        const take = Math.min(sidNeed, this.payloadRemaining, chunk.length - p);
        if (take > 0) {
          chunk.copy(this.sidPrefix, this.sidGot, p, p + take);
          this.sidGot += take;
          this.payloadRemaining -= take;
          p += take;
        }
        if (this.sidGot === 4) this.streamId = this.sidPrefix.readUInt32BE(0);
        if (this.payloadRemaining === 0) {
          if (this.sidGot < 4) {
            throw new ProtocolError('truncated DATA payload: missing streamId');
          }
          this.resetFrame(); // zero-body DATA frame
          continue;
        }
        if (p >= chunk.length) return; // streamId still partial / chunk ended
      }

      if (this.sidGot === 4 && this.payloadRemaining > 0) {
        const take = Math.min(this.payloadRemaining, chunk.length - p);
        if (take > 0) {
          handlers.onDataBody(
            this.streamId,
            chunk.subarray(p, p + take),
            chunkBase + p,
          );
          this.payloadRemaining -= take;
          p += take;
        }
      }

      if (this.payloadRemaining === 0) {
        this.resetFrame();
      } else if (p >= chunk.length) {
        return;
      }
    }
  }

  private resetFrame(): void {
    this.stage = 'len';
    this.lenGot = 0;
    this.frameLen = 0;
    this.frameStart = 0;
    this.type = 0;
    this.payloadRemaining = 0;
    this.controlPayload = null;
    this.controlGot = 0;
    this.sidGot = 0;
    this.streamId = 0;
  }
}
