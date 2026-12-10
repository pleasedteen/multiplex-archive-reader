/**
 * Streaming validator for the DREC record body format.
 *
 * The validator observes the exact body byte stream as it arrives (it never
 * buffers payloads — only the 6-byte entry header), so it works correctly
 * when a TCP read ends in the middle of a transport frame OR in the middle of
 * an entry header/payload. Memory use per active record is O(1).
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

type Phase = 'header' | 'payload';

export class EntryStreamValidator {
  /** Number of body bytes accounted for so far (headers + payloads). */
  pos = 0;
  entryCount = 0;
  /**
   * End offset (exclusive) of the last complete, legal entry. 0 until the
   * first entry has fully arrived. This is the "last complete valid entry
   * position" exposed to the repair query API while a multi-MiB transport
   * block is still only partially on the wire. It survives a later rejected
   * header so failed records still report their last good boundary.
   */
  lastValidEntryEnd = 0;
  /** Marker of the entry that produced `lastValidEntryEnd` (0 if none). */
  lastValidEntryMarker = 0;
  error: ValidationError | null = null;

  private readonly header = Buffer.alloc(6);
  private headerGot = 0;
  private marker = 0;
  private payloadLength = 0;
  private payloadRemaining = 0;
  private phase: Phase = 'header';

  constructor(private readonly totalLength: number) {}

  /** Feed any slice of the record body, in order, with arbitrary boundaries. */
  feed(chunk: Buffer): void {
    if (this.error) return;
    let off = 0;

    while (off < chunk.length && this.error === null) {
      if (this.phase === 'header') {
        const need = 6 - this.headerGot;
        const take = Math.min(need, chunk.length - off);
        chunk.copy(this.header, this.headerGot, off, off + take);
        this.headerGot += take;
        off += take;
        this.pos += take;

        if (this.headerGot === 6) {
          this.marker = this.header.readUInt16BE(0);
          this.payloadLength = this.header.readUInt32BE(2);

          if (!KNOWN_MARKERS.has(this.marker)) {
            this.fail(
              'unknown-marker',
              `unrecognized entry marker 0x${this.marker.toString(16).padStart(4, '0')} ` +
                `at body offset ${this.pos - 6} (record length ${this.totalLength})`,
            );
            return;
          }

          // Header occupies the 6 bytes already counted in pos; the payload
          // must fit before the end of the declared record.
          const entryEnd = this.pos + this.payloadLength;
          if (entryEnd > this.totalLength) {
            this.fail(
              'entry-beyond-end',
              `entry marker 0x${this.marker.toString(16).padStart(4, '0')} at offset ${this.pos - 6} ` +
                `declares ${this.payloadLength} payload bytes; entry ends at ${entryEnd} ` +
                `but record body ends at ${this.totalLength}`,
            );
            return;
          }

          this.entryCount += 1;
          this.headerGot = 0;
          this.phase = 'payload';
          this.payloadRemaining = this.payloadLength;
          if (this.payloadRemaining === 0) {
            // Zero-payload entry is complete the instant its header is parsed.
            this.markLastValidEntry();
            this.phase = 'header';
          }
        }
      } else {
        const take = Math.min(this.payloadRemaining, chunk.length - off);
        this.payloadRemaining -= take;
        off += take;
        this.pos += take;
        if (this.payloadRemaining === 0) {
          this.markLastValidEntry();
          this.phase = 'header';
        }
      }
    }
  }

  /** Progress snapshot for the HTTP record DTO while a block is in flight. */
  progressSnapshot(): {
    receivedBytes: number;
    lastValidEntryEnd: number;
    lastValidEntryMarker: number;
    entryCount: number;
  } {
    return {
      receivedBytes: this.pos,
      lastValidEntryEnd: this.lastValidEntryEnd,
      lastValidEntryMarker: this.lastValidEntryMarker,
      entryCount: this.entryCount,
    };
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

  private markLastValidEntry(): void {
    this.lastValidEntryEnd = this.pos;
    this.lastValidEntryMarker = this.marker;
  }

  private fail(code: string, message: string): void {
    this.error = { code, message };
  }
}
