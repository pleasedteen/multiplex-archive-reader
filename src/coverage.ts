/**
 * Byte-range coverage tracker for positional (out-of-order) body uploads.
 *
 * The uploader may send body slices in any order at explicit offsets, may
 * resend identical bytes and may overlap earlier writes. The server must:
 *   - know exactly which body bytes have already been covered (progress must
 *     count each byte at most once);
 *   - enumerate the already-covered sub-range of every incoming write so the
 *     spooled bytes can be compared against the retransmitted ones;
 *   - answer "is the whole declared body covered?" at END time.
 *
 * Memory design: the body is split into fixed BLOCK-sized blocks. A block is
 * either fully covered (one bitmap byte) or partially covered, in which case
 * its covered sub-ranges are kept as a short sorted interval list. A block
 * leaves the partial map exactly when it becomes full. Memory per stream is
 * bounded by ceil(declaredLength / BLOCK) bytes plus at most a handful of
 * intervals per partial block — never proportional to the number of writes,
 * so three concurrent 80 MiB streams stay well inside the process RSS budget.
 */

/** Block granularity for the full-coverage bitmap (4 KiB). */
export const COVERAGE_BLOCK = 4096;

interface Interval {
  start: number;
  end: number; // exclusive
}

export interface Overlap {
  /** Offset relative to the start of the incoming write. */
  writeRel: number;
  /** Start offset inside the already-covered body region. */
  fileStart: number;
  /** Number of overlapping, already-covered bytes. */
  length: number;
}

export interface AddResult {
  /** Bytes covered for the first time by this write. */
  newlyCovered: number;
  /** Sub-ranges of this write whose body bytes were already covered. */
  overlaps: Overlap[];
}

export class CoverageTracker {
  /** Full-block bitmap: non-zero means every byte of that block is covered. */
  private readonly full: Uint8Array;
  /** Partial blocks: block index -> sorted, disjoint, non-adjacent intervals. */
  private readonly partial = new Map<number, Interval[]>();
  private coveredCount = 0;

  constructor(private readonly totalLength: number) {
    if (!Number.isSafeInteger(totalLength) || totalLength < 0) {
      throw new Error(`illegal total length ${totalLength}`);
    }
    this.full = new Uint8Array((totalLength + COVERAGE_BLOCK - 1) >>> 12);
  }

  get coveredBytes(): number {
    return this.coveredCount;
  }

  get isComplete(): boolean {
    return this.coveredCount === this.totalLength;
  }

  isCovered(offset: number, length: number): boolean {
    if (length <= 0) return true;
    let pos = offset;
    const end = offset + length;
    while (pos < end) {
      const block = pos >>> 12;
      const blockStart = block * COVERAGE_BLOCK;
      const blockEnd = Math.min(blockStart + COVERAGE_BLOCK, this.totalLength);
      if (this.full[block]) {
        pos = blockEnd;
        continue;
      }
      const list = this.partial.get(block);
      if (!list) return false;
      const iv = this.firstIntervalAtOrAfter(list, pos);
      if (!iv || pos < iv.start) return false;
      pos = iv.end; // iv contains pos
    }
    return true;
  }

  /**
   * Register a write of `length` bytes at body `offset`. Returns the number of
   * newly covered bytes and the overlap sub-ranges (positions already covered
   * before this write). Overlaps are reported in ascending order.
   */
  add(offset: number, length: number): AddResult {
    if (length <= 0) return { newlyCovered: 0, overlaps: [] };
    if (!Number.isSafeInteger(offset) || offset < 0 || offset + length > this.totalLength) {
      throw new Error(
        `coverage write out of bounds: offset=${offset} length=${length} total=${this.totalLength}`,
      );
    }

    let newlyCovered = 0;
    const overlaps: Overlap[] = [];
    let pos = offset;
    const writeEnd = offset + length;

    while (pos < writeEnd) {
      const block = pos >>> 12;
      const blockStart = block * COVERAGE_BLOCK;
      const blockEnd = Math.min(blockStart + COVERAGE_BLOCK, writeEnd);

      if (this.full[block]) {
        // Entire remainder of this block was already covered.
        overlaps.push({ writeRel: pos - offset, fileStart: pos, length: blockEnd - pos });
        pos = blockEnd;
        continue;
      }

      let list = this.partial.get(block);
      if (!list) {
        list = [];
        this.partial.set(block, list);
      }

      let cursor = pos;
      while (cursor < blockEnd) {
        const iv = this.firstIntervalAtOrAfter(list, cursor);
        if (!iv) {
          // No covered interval reaches cursor: everything up to blockEnd
          // within this block is fresh.
          list = this.insertRange(list, block, blockStart, cursor, blockEnd);
          newlyCovered += blockEnd - cursor;
          cursor = blockEnd;
        } else if (cursor < iv.start) {
          // Gap before the next covered interval: fresh bytes.
          const freshEnd = Math.min(iv.start, blockEnd);
          list = this.insertRange(list, block, blockStart, cursor, freshEnd);
          newlyCovered += freshEnd - cursor;
          cursor = freshEnd;
        } else {
          // cursor lies inside [iv.start, iv.end): already covered.
          const ovEnd = Math.min(iv.end, blockEnd);
          overlaps.push({ writeRel: cursor - offset, fileStart: cursor, length: ovEnd - cursor });
          cursor = ovEnd;
        }
      }
      pos = blockEnd;
    }

    this.coveredCount += newlyCovered;
    return { newlyCovered, overlaps };
  }

  /** First interval whose end is greater than `pos`, or undefined. */
  private firstIntervalAtOrAfter(list: Interval[], pos: number): Interval | undefined {
    for (const iv of list) {
      if (iv.end > pos) return iv; // either contains pos or starts after it
    }
    return undefined;
  }

  /**
   * Merge a freshly covered range into a partial block's interval list.
   * Returns the (possibly new) list; when the merge fills the whole block the
   * block is promoted to the bitmap and its partial entry is dropped.
   */
  private insertRange(
    list: Interval[],
    block: number,
    blockStart: number,
    start: number,
    end: number,
  ): Interval[] {
    let mergedStart = start;
    let mergedEnd = end;
    const kept: Interval[] = [];
    for (const iv of list) {
      if (iv.end < mergedStart || iv.start > mergedEnd) {
        kept.push(iv);
      } else {
        mergedStart = Math.min(mergedStart, iv.start);
        mergedEnd = Math.max(mergedEnd, iv.end);
      }
    }
    kept.push({ start: mergedStart, end: mergedEnd });
    kept.sort((a, b) => a.start - b.start);

    const blockEnd = Math.min(blockStart + COVERAGE_BLOCK, this.totalLength);
    if (mergedStart <= blockStart && mergedEnd >= blockEnd) {
      this.full[block] = 1;
      this.partial.delete(block);
    } else {
      this.partial.set(block, kept);
    }
    return kept;
  }
}
