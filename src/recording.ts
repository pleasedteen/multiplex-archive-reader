/**
 * Raw connection recording for repair-side verification.
 *
 * Every byte the server receives on an upload TCP connection is appended,
 * in arrival order, to `recordings/conn-<connId>.bin` — the exact wire
 * byte stream (u32 frame lengths, type bytes, streamIds and body slices).
 * The repair console can download this recording and cross-check a failed
 * record's offending field bytes at the connection-level offsets reported
 * by the record query DTO.
 *
 * The recording is written with positional synchronous writes from the
 * socket data path; chunks are not retained, so recording a 240 MiB
 * interleaved connection costs only a fixed number of open fds and small
 * kernel buffers — peak RSS stays bounded by the 192 MiB budget.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';

export class ConnectionRecorder {
  readonly filePath: string;
  /** Total raw bytes written to the recording so far. */
  bytes = 0;
  private fd: number;

  constructor(readonly recordingsDir: string, readonly connId: number) {
    fs.mkdirSync(recordingsDir, { recursive: true });
    this.filePath = path.join(recordingsDir, `conn-${connId}.bin`);
    this.fd = fs.openSync(this.filePath, 'w');
  }

  /** Record one raw socket chunk at the current explicit file offset. */
  write(chunk: Buffer): void {
    if (chunk.length === 0 || this.fd < 0) return;
    fs.writeSync(this.fd, chunk, 0, chunk.length, this.bytes);
    this.bytes += chunk.length;
  }

  /** Flush and close the recording fd (the file remains on disk). */
  close(): void {
    if (this.fd >= 0) {
      try {
        fs.closeSync(this.fd);
      } catch {
        // already closed
      }
      this.fd = -1;
    }
  }
}
