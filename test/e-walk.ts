/**
 * Independent reference walker for the DREC entry stream, used by the E
 * scenario as the "对照" (control/oracle) side of the mid-block progress
 * comparison.
 *
 * It walks a prefix of a complete fixture body the same way the format
 * specifies — u16 marker | u32 payloadLength | payload — but is deliberately
 * written as a separate, simple implementation from the server's
 * EntryStreamValidator. For a partial ~4 MiB block (only the first S body
 * bytes arrived) it computes:
 *
 *   - `lastValidEntryEnd`: end offset of the last entry whose full
 *     header+payload is present in the prefix AND whose marker is known AND
 *     whose declared extent stays inside the record's declared length;
 *   - `verdict`: whether the prefix cuts inside a good entry, or the first
 *     rejected marker / out-of-bounds header is already visible.
 *
 * The server's HTTP DTO (`receivedBytes`, `lastValidEntryEnd`, status/reason)
 * must match this oracle exactly once the partial frame bytes are processed.
 */

import { KNOWN_MARKERS } from '../src/protocol';

export type EWalkVerdict =
  | 'good-prefix' // prefix is a prefix of a valid entry stream (may end mid-entry)
  | 'unknown-marker'
  | 'entry-beyond-end';

export interface PrefixWalkResult {
  /** Length of the body prefix that has arrived (== expected receivedBytes). */
  prefixLength: number;
  /** End offset (exclusive) of the last complete legal entry in the prefix. */
  lastValidEntryEnd: number;
  /** Number of complete legal entries fully contained in the prefix. */
  completeEntries: number;
  verdict: EWalkVerdict;
  /** Body offset of the header that triggered a fault (if any). */
  faultEntryOffset?: number;
  /** Marker value of the faulting header (if any). */
  faultMarker?: number;
  /**
   * True when the cutoff falls inside the payload/header of the next entry
   * after the last complete one (the intended "stopped inside the block"
   * shape for good blocks).
   */
  cutInsideNextEntry: boolean;
}

export function walkBodyPrefix(prefix: Buffer, declaredLength: number): PrefixWalkResult {
  let pos = 0;
  let lastEnd = 0;
  let completeEntries = 0;

  for (;;) {
    // Partial 6-byte entry header at the cutoff: no new complete entry.
    if (pos + 6 > prefix.length) {
      return {
        prefixLength: prefix.length,
        lastValidEntryEnd: lastEnd,
        completeEntries,
        verdict: 'good-prefix',
        cutInsideNextEntry: pos < prefix.length,
      };
    }

    const entryStart = pos;
    const marker = prefix.readUInt16BE(pos);
    const payloadLength = prefix.readUInt32BE(pos + 2);
    const headerEnd = pos + 6;
    const entryEnd = headerEnd + payloadLength;

    if (!KNOWN_MARKERS.has(marker)) {
      return {
        prefixLength: prefix.length,
        lastValidEntryEnd: lastEnd,
        completeEntries,
        verdict: 'unknown-marker',
        faultEntryOffset: entryStart,
        faultMarker: marker,
        cutInsideNextEntry: false,
      };
    }

    // Same boundary rule as the server validator: the declared entry extent
    // must fit inside the BEGIN-declared record length.
    if (entryEnd > declaredLength) {
      return {
        prefixLength: prefix.length,
        lastValidEntryEnd: lastEnd,
        completeEntries,
        verdict: 'entry-beyond-end',
        faultEntryOffset: entryStart,
        faultMarker: marker,
        cutInsideNextEntry: false,
      };
    }

    if (entryEnd > prefix.length) {
      // Header is fully present and legal, but the payload is still in the
      // late block tail: the stall is inside this entry.
      return {
        prefixLength: prefix.length,
        lastValidEntryEnd: lastEnd,
        completeEntries,
        verdict: 'good-prefix',
        cutInsideNextEntry: true,
      };
    }

    // Whole entry (header + payload) is present and legal.
    lastEnd = entryEnd;
    completeEntries += 1;
    pos = entryEnd;
  }
}
