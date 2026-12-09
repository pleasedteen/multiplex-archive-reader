/**
 * Streaming validator for the DREC record body format.
 *
 * The validator observes the exact body byte stream as it arrives (it never
 * buffers payloads — only the 6-byte entry header), so it works correctly
 * when a TCP read ends in the middle of a transport frame OR in the middle of
 * an entry header/payload. Memory use per active record is O(1).
 *
 * Field-level immediacy and locateability:
 *   - the u16BE marker is checked as soon as its LAST byte (header byte 1)
 *     has been fed, so `unknown-marker` is raised even while the rest of the
 *     6-byte header / transport block is still in flight;
 *   - the u32BE payloadLength is checked the moment header byte 5 arrives
 *     (`entry-beyond-end`);
 *   - every fault carries `faultField.bytes`, one entry per field byte with
 *     its exact offset inside the record body AND inside the raw connection
 *     recording (the latter is supplied via the optional `connBase` argument
 *     of feed()).
 *
 * Failure codes (reported per device/record through the query API):
 *   unknown-marker      an entry marker is not in KNOWN_MARKERS
 *   entry-beyond-end    an entry's header+payload would pass declaredLength
 *   incomplete-entry    END arrived while an entry header/payload is partial
 *   empty-record        the body contains zero entries
 */

import { KNOWN_MARKERS } from './protocol';

export interface ValidationError {
  code: string;
  message: string;
}

/** One byte of the offending header field, located in both address spaces. */
export interface FieldBytePosition {
  /** Zero-based index of the byte inside the field (big-endian order). */
  index: number;
  /** Byte value 0..255. */
  value: number;
  /** Two-hex-digit rendering of the byte, e.g. "be". */
  hex: string;
  /** Offset of this byte within the record body (0-based). */
  bodyOffset: number;
  /**
   * Offset of this byte within the raw whole-connection recording (0-based,
   * including frame length prefixes/type/streamId). `null` when the validator
   * was driven without connection coordinates (pure unit checks).
   */
  connectionOffset: number | null;
}

export type FaultFieldKind = 'marker' | 'payloadLength';

/** Precise description of the field that triggered a structural failure. */
export interface FaultFieldInfo {
  code: 'unknown-marker' | 'entry-beyond-end';
  /** Which header field is at fault: the u16 marker or the u32 length. */
  field: FaultFieldKind;
  /** Stable dotted name for the field. */
  fieldName: 'entry.marker' | 'entry.payloadLength';
  /** Body offset of the start of the 6-byte entry header. */
  entryBodyOffset: number;
  /** Body offset of the start of the offending field itself. */
  fieldBodyOffset: number;
  /** Decoded numeric value of the field. */
  value: number;
  /** Hex rendering of the full field value (marker: 4 hex; length: 8). */
  hex: string;
  /** Field width in bytes (2 or 4). */
  byteLength: number;
  /** Per-byte locations, in wire (big-endian) order. */
  bytes: FieldBytePosition[];
  /** Present for entry-beyond-end: declared payload length. */
  payloadLength?: number;
  /** Present for entry-beyond-end: where the entry would end in the body. */
  entryEnd?: number;
  /** The BEGIN-declared record body length. */
  recordLength?: number;
}

type Phase = 'header' | 'payload';

const HEADER_SIZE = 6;

export class EntryStreamValidator {
  /** Number of body bytes accounted for so far (headers + payloads). */
  pos = 0;
  entryCount = 0;
  error: ValidationError | null = null;
  /** Detailed location of the failing field, once a structural error fires. */
  faultField: FaultFieldInfo | null = null;

  private readonly header = Buffer.alloc(HEADER_SIZE);
  /** Connection-recording offset of each accumulated header byte. */
  private readonly headerConn: Array<number | null> = new Array<number | null>(HEADER_SIZE).fill(null);
  private headerGot = 0;
  private markerChecked = false;
  private marker = 0;
  private payloadLength = 0;
  private payloadRemaining = 0;
  private phase: Phase = 'header';

  constructor(private readonly totalLength: number) {}

  /**
   * Feed any slice of the record body, in order, with arbitrary boundaries.
   * `connBase` is the absolute offset in the raw connection recording of
   * `chunk[0]`; it lets fault bytes be located in the whole connection.
   */
  feed(chunk: Buffer, connBase: number | null = null): void {
    if (this.error) return;
    let off = 0;

    while (off < chunk.length && this.error === null) {
      if (this.phase === 'header') {
        const need = HEADER_SIZE - this.headerGot;
        const take = Math.min(need, chunk.length - off);
        for (let j = 0; j < take; j += 1) {
          const hi = this.headerGot + j;
          this.header[hi] = chunk[off + j];
          this.headerConn[hi] = connBase === null ? null : connBase + off + j;
        }
        this.headerGot += take;
        off += take;
        this.pos += take;

        // The u16 marker field is complete as soon as header bytes 0..1 are
        // present — fail immediately on an unknown marker, without waiting
        // for the length field or the rest of the transport block.
        if (!this.markerChecked && this.headerGot >= 2) {
          this.markerChecked = true;
          this.marker = this.header.readUInt16BE(0);
          if (!KNOWN_MARKERS.has(this.marker)) {
            this.failUnknownMarker();
            return;
          }
        }

        if (this.headerGot === HEADER_SIZE) {
          this.payloadLength = this.header.readUInt32BE(2);

          // Header occupies the 6 bytes already counted in pos; the payload
          // must fit before the end of the declared record.
          const entryEnd = this.pos + this.payloadLength;
          if (entryEnd > this.totalLength) {
            this.failBeyondEnd(entryEnd);
            return;
          }

          this.entryCount += 1;
          this.resetHeaderAccumulator();
          this.phase = 'payload';
          this.payloadRemaining = this.payloadLength;
          if (this.payloadRemaining === 0) {
            this.phase = 'header';
          }
        }
      } else {
        const take = Math.min(this.payloadRemaining, chunk.length - off);
        this.payloadRemaining -= take;
        off += take;
        this.pos += take;
        if (this.payloadRemaining === 0) {
          this.phase = 'header';
        }
      }
    }
  }

  /**
   * Called once the uploader marked the record end. Returns null when the
   * whole declared body consists of complete, in-bounds entries and the
   * validator consumed exactly totalLength bytes.
   */
  finalize(): ValidationError | null {
    if (this.error) return this.error;
    if (this.entryCount === 0) {
      return { code: 'empty-record', message: 'record body contains no entries' };
    }
    if (this.phase !== 'header' || this.headerGot !== 0 || this.pos !== this.totalLength) {
      return {
        code: 'incomplete-entry',
        message:
          `record ends inside an entry: consumed=${this.pos} declared=${this.totalLength} ` +
          `phase=${this.phase} headerBytes=${this.headerGot} entries=${this.entryCount}`,
      };
    }
    return null;
  }

  private resetHeaderAccumulator(): void {
    this.headerGot = 0;
    this.markerChecked = false;
    for (let i = 0; i < HEADER_SIZE; i += 1) this.headerConn[i] = null;
  }

  private entryBodyOffset(): number {
    // `pos` includes the header bytes accumulated for the current entry.
    return this.pos - this.headerGot;
  }

  private buildFieldBytes(headerIndexes: number[], entryStart: number): FieldBytePosition[] {
    return headerIndexes.map((hi, index) => {
      const value = this.header[hi];
      return {
        index,
        value,
        hex: value.toString(16).padStart(2, '0'),
        bodyOffset: entryStart + hi,
        connectionOffset: this.headerConn[hi],
      };
    });
  }

  private failUnknownMarker(): void {
    const entryStart = this.entryBodyOffset();
    const value = this.marker >>> 0;
    const field: FaultFieldInfo = {
      code: 'unknown-marker',
      field: 'marker',
      fieldName: 'entry.marker',
      entryBodyOffset: entryStart,
      fieldBodyOffset: entryStart,
      value,
      hex: value.toString(16).padStart(4, '0'),
      byteLength: 2,
      bytes: this.buildFieldBytes([0, 1], entryStart),
      recordLength: this.totalLength,
    };
    this.faultField = field;
    this.error = {
      code: 'unknown-marker',
      message:
        `unrecognized entry marker 0x${field.hex} at body offset ${entryStart} ` +
        `(record length ${this.totalLength}); marker bytes at body ` +
        `[${field.bytes[0].bodyOffset},${field.bytes[1].bodyOffset}]` +
        (field.bytes[0].connectionOffset !== null
          ? ` / connection [${field.bytes[0].connectionOffset},${field.bytes[1].connectionOffset}]`
          : ''),
    };
  }

  private failBeyondEnd(entryEnd: number): void {
    const entryStart = this.entryBodyOffset();
    const value = this.payloadLength >>> 0;
    const field: FaultFieldInfo = {
      code: 'entry-beyond-end',
      field: 'payloadLength',
      fieldName: 'entry.payloadLength',
      entryBodyOffset: entryStart,
      fieldBodyOffset: entryStart + 2,
      value,
      hex: value.toString(16).padStart(8, '0'),
      byteLength: 4,
      bytes: this.buildFieldBytes([2, 3, 4, 5], entryStart),
      payloadLength: value,
      entryEnd,
      recordLength: this.totalLength,
    };
    this.faultField = field;
    this.error = {
      code: 'entry-beyond-end',
      message:
        `entry marker 0x${this.marker.toString(16).padStart(4, '0')} at offset ${entryStart} ` +
        `declares ${value} payload bytes; entry ends at ${entryEnd} ` +
        `but record body ends at ${this.totalLength}; length bytes at body ` +
        `[${field.bytes[0].bodyOffset},${field.bytes[3].bodyOffset}]` +
        (field.bytes[0].connectionOffset !== null
          ? ` / connection [${field.bytes[0].connectionOffset},${field.bytes[3].connectionOffset}]`
          : ''),
    };
  }
}
