/**
 * Streaming validator for the DREC record body format.
 *
 * The validator observes the exact body byte stream as it arrives (it never
 * buffers payloads — only the 6-byte entry header), so it works correctly
 * when a TCP read ends in the middle of a transport frame OR in the middle of
 * an entry header/payload. Memory use per active record is O(1).
 *
 * Sequential uploads feed bytes through `feed()` as they arrive. Positional
 * (out-of-order) uploads cannot be validated incrementally because the byte
 * order on the wire differs from the body order; instead, once coverage is
 * complete at END time, `validateBodyFile()` re-reads the spool file from
 * offset zero in fixed small slices through the same state machine, hashes
 * the stream alongside, and returns the structural error (if any) and the
 * digest — still with O(1) extra memory.
 *
 * Failure codes (reported per device/record through the query API):
 *   unknown-marker      an entry marker is not in KNOWN_MARKERS
 *   entry-beyond-end    an entry's header+payload would pass declaredLength
 *   incomplete-entry    END arrived while an entry header/payload is partial
 *   empty-record        the body contains zero entries
 */

import * as fs from 'node:fs';
import * as crypto from 'node:crypto';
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

  private fail(code: string, message: string): void {
    this.error = { code, message };
  }
}

/**
 * Final validation for positional uploads: read the fully covered spool file
 * from offset zero in fixed-size slices (64 KiB) and drive a fresh
 * EntryStreamValidator plus a SHA-256 hasher. Bounds the extra memory at one
 * slice regardless of the record size. The caller guarantees the file is
 * exactly `declaredLength` bytes and every byte was covered.
 */
export function validateBodyFile(
  fd: number,
  declaredLength: number,
): { error: ValidationError | null; sha256: Buffer } {
  const validator = new EntryStreamValidator(declaredLength);
  const hasher = crypto.createHash('sha256');
  const READ_SIZE = 64 * 1024;
  const buf = Buffer.allocUnsafe(READ_SIZE);
  let offset = 0;

  while (offset < declaredLength) {
    const want = Math.min(READ_SIZE, declaredLength - offset);
    const n = fs.readSync(fd, buf, 0, want, offset);
    if (n <= 0) {
      return {
        error: {
          code: 'length-mismatch',
          message: `spool read returned ${n} at offset ${offset}, declared ${declaredLength}`,
        },
        sha256: hasher.digest(),
      };
    }
    const slice = n === buf.length ? buf : buf.subarray(0, n);
    hasher.update(slice);
    validator.feed(slice);
    if (validator.error) {
      return { error: validator.error, sha256: hasher.digest() };
    }
    offset += n;
  }

  return { error: validator.finalize(), sha256: hasher.digest() };
}
