/**
 * In-memory registry + on-disk archive layout for received records.
 *
 * Layout under dataDir:
 *   spool/c<connSeq>-s<streamId>.part          streaming upload temp file
 *   archive/<deviceId>/<recordId>.drec        committed byte-exact body
 *   archive/<deviceId>/<recordId>.drec.meta.json  commit metadata
 *
 * The registry is the source of truth for the query API. Bodies live only on
 * disk (never buffered whole in the server process), which is what keeps peak
 * RSS bounded during three concurrent 80 MiB interleaved uploads.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';

export type RecordStatus = 'receiving' | 'available' | 'failed';

export interface RecordInfo {
  deviceId: string;
  recordId: string;
  status: RecordStatus;
  declaredLength: number;
  receivedBytes: number;
  /**
   * Body offset (exclusive) of the last fully received, structurally legal
   * entry. Updated incrementally while a large transport block is still in
   * flight; null when no complete legal entry has been observed yet.
   * Preserved on failed records (it marks the last good boundary before the
   * rejected marker/extent).
   */
  lastValidEntryEnd: number | null;
  /** Marker of the entry ending at `lastValidEntryEnd` (null if none). */
  lastValidEntryMarker?: number | null;
  size?: number;
  sha256?: string;
  reason?: string;
  detail?: string;
  startedAt: number;
  updatedAt: number;
  committedAt?: number;
  /** Server-local path; never serialized to the HTTP API. */
  archivePath?: string;
}

export function recordKey(deviceId: string, recordId: string): string {
  return `${deviceId}\u0000${recordId}`;
}

/** Map an externally validated id to a single safe filesystem path segment. */
export function safeSegment(id: string): string {
  return id.replace(/[^A-Za-z0-9._-]/g, '_');
}

export class ArchiveStore {
  private readonly records = new Map<string, RecordInfo>();
  readonly spoolDir: string;
  readonly archiveDir: string;

  constructor(readonly dataDir: string) {
    this.spoolDir = path.join(dataDir, 'spool');
    this.archiveDir = path.join(dataDir, 'archive');
    fs.mkdirSync(this.spoolDir, { recursive: true });
    fs.mkdirSync(this.archiveDir, { recursive: true });
  }

  begin(deviceId: string, recordId: string, declaredLength: number): RecordInfo {
    const key = recordKey(deviceId, recordId);
    if (this.records.has(key)) {
      const existing = this.records.get(key)!;
      throw new Error(
        `record ${deviceId}/${recordId} already registered (status=${existing.status})`,
      );
    }
    const now = Date.now();
    const rec: RecordInfo = {
      deviceId,
      recordId,
      status: 'receiving',
      declaredLength,
      receivedBytes: 0,
      lastValidEntryEnd: null,
      lastValidEntryMarker: null,
      startedAt: now,
      updatedAt: now,
    };
    this.records.set(key, rec);
    return rec;
  }

  get(deviceId: string, recordId: string): RecordInfo | undefined {
    return this.records.get(recordKey(deviceId, recordId));
  }

  list(deviceId?: string): RecordInfo[] {
    const all = [...this.records.values()];
    const filtered = deviceId ? all.filter((r) => r.deviceId === deviceId) : all;
    return filtered.sort((a, b) => a.startedAt - b.startedAt || a.recordId.localeCompare(b.recordId));
  }

  touchProgress(
    rec: RecordInfo,
    receivedBytes: number,
    lastValidEntryEnd?: number,
    lastValidEntryMarker?: number,
  ): void {
    rec.receivedBytes = receivedBytes;
    if (lastValidEntryEnd !== undefined) rec.lastValidEntryEnd = lastValidEntryEnd;
    if (lastValidEntryMarker !== undefined) rec.lastValidEntryMarker = lastValidEntryMarker;
    rec.updatedAt = Date.now();
  }

  commit(rec: RecordInfo, archivePath: string, sha256Hex: string): void {
    rec.status = 'available';
    rec.size = rec.receivedBytes;
    rec.sha256 = sha256Hex;
    rec.archivePath = archivePath;
    // A fully accepted body ends exactly at the last entry boundary.
    rec.lastValidEntryEnd = rec.receivedBytes;
    rec.committedAt = Date.now();
    rec.updatedAt = rec.committedAt;
    delete rec.reason;
    delete rec.detail;
  }

  fail(rec: RecordInfo, reason: string, detail: string): void {
    if (rec.status === 'available') return; // never overwrite a committed record
    rec.status = 'failed';
    rec.reason = reason;
    rec.detail = detail;
    rec.updatedAt = Date.now();
  }

  spoolPath(connId: number, streamId: number): string {
    return path.join(this.spoolDir, `c${connId}-s${streamId}.part`);
  }

  archivePathFor(deviceId: string, recordId: string): string {
    return path.join(this.archiveDir, safeSegment(deviceId), `${safeSegment(recordId)}.drec`);
  }

  writeMeta(archivePath: string, rec: RecordInfo, sha256Hex: string): void {
    const meta = {
      format: 'drec-body-v1',
      deviceId: rec.deviceId,
      recordId: rec.recordId,
      size: rec.size,
      sha256: sha256Hex,
      committedAt: new Date(rec.committedAt ?? Date.now()).toISOString(),
    };
    fs.writeFileSync(`${archivePath}.meta.json`, `${JSON.stringify(meta, null, 2)}\n`, 'utf8');
  }
}
