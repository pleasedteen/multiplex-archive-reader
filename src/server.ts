/**
 * DREC local diagnostic archive receiving service.
 *
 * One Node process runs two listeners:
 *   - TCP upload listener (default 19100): length-prefixed multiplexed
 *     upload frames; many device/record streams interleaved per connection.
 *   - HTTP API listener (default 19101): repair-console queries and
 *     byte-exact downloads over a separate connection.
 *
 * Memory design: record bodies are streamed straight to per-stream spool
 * files with positional synchronous writes; only small frame/entry headers
 * and fixed-size chunks live in memory. Validation is incremental. Committed
 * bodies are renamed into the archive directory and served by file stream.
 */

import * as net from 'node:net';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as crypto from 'node:crypto';

import {
  FrameDecoder,
  FrameType,
  ProtocolError,
  PROTOCOL_VERSION,
  MAX_RECORD_BYTES,
  isValidId,
  parseBegin,
  parseEnd,
  parseAbort,
  type FrameStreamSink,
} from './protocol';
import { EntryStreamValidator } from './validator';
import { ArchiveStore, type RecordInfo } from './store';

interface StreamCtx {
  streamId: number;
  deviceId: string;
  recordId: string;
  declaredLength: number;
  expectedSha256: Buffer;
  rec: RecordInfo;
  fd: number;
  spoolPath: string;
  archivePath: string;
  hasher: crypto.Hash;
  validator: EntryStreamValidator;
  /** Every body byte handed to this stream (END/checksum semantics). */
  received: number;
  /**
   * Body bytes belonging to COMPLETE transport blocks (DATA frames). This is
   * what the query API publishes as progress: a block that is still arriving
   * (uploader stalled mid-frame) must not inflate the progress figure.
   */
  progress: number;
  filePos: number;
  state: 'active' | 'failed' | 'committed';
}

/** Valid control frames are tiny; reject oversized ones before buffering. */
const MAX_CONTROL_FRAME_BYTES = 64 * 1024;

/**
 * Per-connection streaming sink for the upload frame decoder.
 *
 * Control frames (HELLO/BEGIN/END/ABORT) are buffered (they are small), but
 * DATA payload bytes are fed to the target stream as soon as they arrive.
 * That means a complete entry header inside an unfinished ~4 MiB block is
 * validated immediately: a bad record becomes `failed` (with a queryable
 * reason) before its frame finishes and even if the controller stalls or
 * later disconnects. It also means no connection ever holds a whole frame,
 * so 64 simultaneous stalled near-4 MiB blocks still fit in bounded memory.
 */
class UploadFrameSink implements FrameStreamSink {
  private type = 0;
  private control: Buffer | null = null;
  private controlGot = 0;

  /** Reassembled u32 streamId from the first 4 DATA payload bytes. */
  private readonly dataStreamIdBuf = Buffer.alloc(4);
  private dataHeaderGot = 0;
  private dataCtx: StreamCtx | null = null;
  /** Body bytes from the current DATA frame accepted into the active stream. */
  private dataBodyAccepted = 0;

  constructor(
    private readonly server: ArchiveServer,
    private readonly conn: ConnCtx,
  ) {}

  onFrameStart(type: number, payloadLength: number): void {
    this.type = type;
    this.control = null;
    this.controlGot = 0;
    this.dataHeaderGot = 0;
    this.dataBodyAccepted = 0;
    this.dataCtx = null;

    if (type === FrameType.Data) {
      if (payloadLength < 4) {
        throw new ProtocolError(`DATA frame payload too short: ${payloadLength}`);
      }
      return;
    }
    if (payloadLength > MAX_CONTROL_FRAME_BYTES) {
      throw new ProtocolError(
        `control frame type 0x${type.toString(16)} payload too large: ${payloadLength}`,
      );
    }
    if (payloadLength > 0) this.control = Buffer.allocUnsafe(payloadLength);
  }

  onPayloadChunk(chunk: Buffer): void {
    if (this.type === FrameType.Data) {
      this.acceptDataChunk(chunk);
      return;
    }

    // Control frame: accumulate the whole (small) payload.
    if (this.control) {
      chunk.copy(this.control, this.controlGot);
      this.controlGot += chunk.length;
    }
  }

  onFrameEnd(): void {
    if (this.type === FrameType.Data) {
      const ctx = this.dataCtx;
      if (ctx && ctx.state === 'active' && this.dataBodyAccepted > 0) {
        ctx.progress += this.dataBodyAccepted;
        this.server.store.touchProgress(ctx.rec, ctx.progress);
      }
      return;
    }
    const payload = this.control ?? Buffer.alloc(0);
    this.control = null;
    this.server.dispatchControlFrame(this.conn, this.type, payload);
  }

  private acceptDataChunk(chunk: Buffer): void {
    let off = 0;

    // First 4 payload bytes: the connection-local streamId. If the chunk
    // boundary splits it, reassemble before routing any body bytes.
    if (this.dataHeaderGot < 4) {
      const take = Math.min(4 - this.dataHeaderGot, chunk.length);
      chunk.copy(this.dataStreamIdBuf, this.dataHeaderGot, 0, take);
      this.dataHeaderGot += take;
      off += take;
      if (this.dataHeaderGot < 4) return;

      const streamId = this.dataStreamIdBuf.readUInt32BE(0);
      const ctx = this.conn.streams.get(streamId);
      if (!ctx) throw new ProtocolError(`DATA frame for unknown streamId ${streamId}`);
      this.dataCtx = ctx;
    }

    if (off >= chunk.length) return;
    const body = off === 0 ? chunk : chunk.subarray(off);
    if (!this.dataCtx) return;
    const wasActive = this.dataCtx.state === 'active';
    this.server.acceptStreamBytes(this.dataCtx, body);
    // Only tally bytes for a frame that is still active afterwards; a frame
    // that trips validation mid-slice is failed and contributes no progress.
    if (wasActive && this.dataCtx.state === 'active') {
      this.dataBodyAccepted += body.length;
    }
  }
}

interface ConnCtx {
  id: number;
  socket: net.Socket;
  decoder: FrameDecoder;
  streams: Map<number, StreamCtx>;
  closed: boolean;
  /** Upload-frame streaming sink; payload bytes are processed as they arrive. */
  sink: UploadFrameSink;
}

export interface ServerOptions {
  tcpPort: number;
  httpPort: number;
  dataDir: string;
  log?: (line: string) => void;
}

export class ArchiveServer {
  readonly store: ArchiveStore;
  tcpPort = 0;
  httpPort = 0;
  private tcpServer: net.Server | null = null;
  private httpServer: http.Server | null = null;
  private connSeq = 0;
  private readonly log: (line: string) => void;

  constructor(private readonly opts: ServerOptions) {
    this.store = new ArchiveStore(opts.dataDir);
    this.log = opts.log ?? ((line: string) => process.stdout.write(`${line}\n`));
  }

  async start(): Promise<{ tcpPort: number; httpPort: number }> {
    this.tcpServer = await new Promise<net.Server>((resolve, reject) => {
      const server = net.createServer((socket) => this.onConnection(socket));
      server.on('error', reject);
      server.listen(this.opts.tcpPort, '127.0.0.1', () => resolve(server));
    });
    this.tcpPort = (this.tcpServer.address() as AddressInfo).port;

    this.httpServer = await new Promise<http.Server>((resolve, reject) => {
      const server = http.createServer((req, res) => this.handleHttp(req, res));
      server.on('error', reject);
      server.listen(this.opts.httpPort, '127.0.0.1', () => resolve(server));
    });
    this.httpPort = (this.httpServer.address() as AddressInfo).port;

    this.log(`[server] TCP upload listener on 127.0.0.1:${this.tcpPort}`);
    this.log(`[server] HTTP API listener on 127.0.0.1:${this.httpPort}`);
    this.log(`[server] archive data directory: ${this.opts.dataDir}`);
    return { tcpPort: this.tcpPort, httpPort: this.httpPort };
  }

  async close(): Promise<void> {
    const close = (s: net.Server | http.Server | null) =>
      new Promise<void>((resolve) => {
        if (!s) return resolve();
        s.close(() => resolve());
      });
    await Promise.all([close(this.tcpServer), close(this.httpServer)]);
  }

  /* -------------------------------------------------------------- */
  /* Upload channel                                                  */
  /* -------------------------------------------------------------- */

  private onConnection(socket: net.Socket): void {
    const conn: ConnCtx = {
      id: ++this.connSeq,
      socket,
      decoder: new FrameDecoder(),
      streams: new Map(),
      closed: false,
    } as ConnCtx;
    conn.sink = new UploadFrameSink(this, conn);
    socket.setNoDelay(true);

    socket.on('data', (chunk: Buffer) => {
      try {
        conn.decoder.feedStreaming(chunk, conn.sink);
      } catch (err) {
        this.log(`[tcp] conn=${conn.id} framing/protocol error: ${(err as Error).message}`);
        this.destroyConnection(conn);
      }
    });
    socket.on('error', (err: Error) => {
      // 'close' follows; the error is logged for diagnostics.
      this.log(`[tcp] conn=${conn.id} socket error: ${err.message}`);
    });
    socket.on('close', () => this.handleConnectionClose(conn));

    this.log(
      `[tcp] conn=${conn.id} connected from ${socket.remoteAddress}:${socket.remotePort}`,
    );
  }

  private destroyConnection(conn: ConnCtx): void {
    if (!conn.socket.destroyed) conn.socket.destroy();
  }

  private handleConnectionClose(conn: ConnCtx): void {
    if (conn.closed) return;
    conn.closed = true;
    let unfinished = 0;
    for (const ctx of conn.streams.values()) {
      if (ctx.state === 'active') {
        unfinished += 1;
        this.failStream(
          ctx,
          'connection-closed-incomplete',
          `upload connection closed before END: received ${ctx.received}/${ctx.declaredLength} body bytes`,
        );
      }
    }
    this.log(
      `[tcp] conn=${conn.id} closed (streams=${conn.streams.size}, unfinishedFailed=${unfinished})`,
    );
  }

  /** Dispatch a fully buffered (small) control frame. */
  dispatchControlFrame(conn: ConnCtx, type: number, payload: Buffer): void {
    switch (type) {
      case FrameType.Hello: {
        const version = payload.length >= 2 ? payload.readUInt16BE(0) : 0;
        if (version !== PROTOCOL_VERSION) {
          throw new ProtocolError(`unsupported protocol version ${version} (want ${PROTOCOL_VERSION})`);
        }
        return;
      }
      case FrameType.Begin:
        this.onBegin(conn, payload);
        return;
      case FrameType.End:
        this.onEnd(conn, payload);
        return;
      case FrameType.Abort:
        this.onAbort(conn, payload);
        return;
      default:
        throw new ProtocolError(`unknown frame type 0x${type.toString(16)}`);
    }
  }

  private onBegin(conn: ConnCtx, payload: Buffer): void {
    const msg = parseBegin(payload);
    if (!isValidId(msg.deviceId) || !isValidId(msg.recordId)) {
      throw new ProtocolError(`invalid device/record id (device=${JSON.stringify(msg.deviceId)}, record=${JSON.stringify(msg.recordId)})`);
    }
    if (!Number.isSafeInteger(msg.declaredLength) || msg.declaredLength < 6 || msg.declaredLength > MAX_RECORD_BYTES) {
      throw new ProtocolError(`declaredLength out of range: ${msg.declaredLength}`);
    }
    if (conn.streams.has(msg.streamId)) {
      throw new ProtocolError(`duplicate streamId ${msg.streamId} on connection ${conn.id}`);
    }

    let rec: RecordInfo;
    try {
      rec = this.store.begin(msg.deviceId, msg.recordId, msg.declaredLength);
    } catch (err) {
      // Same device/record key already exists in this process (e.g. retry).
      throw new ProtocolError((err as Error).message);
    }

    const spoolPath = this.store.spoolPath(conn.id, msg.streamId);
    const archivePath = this.store.archivePathFor(msg.deviceId, msg.recordId);
    let fd: number;
    try {
      fd = fs.openSync(spoolPath, 'w');
    } catch (err) {
      this.store.fail(rec, 'spool-open-error', (err as Error).message);
      throw new ProtocolError(`cannot open spool ${spoolPath}: ${(err as Error).message}`);
    }

    const ctx: StreamCtx = {
      streamId: msg.streamId,
      deviceId: msg.deviceId,
      recordId: msg.recordId,
      declaredLength: msg.declaredLength,
      expectedSha256: msg.sha256,
      rec,
      fd,
      spoolPath,
      archivePath,
      hasher: crypto.createHash('sha256'),
      validator: new EntryStreamValidator(msg.declaredLength),
      received: 0,
      progress: 0,
      filePos: 0,
      state: 'active',
    };
    conn.streams.set(msg.streamId, ctx);

    this.log(
      `[record] BEGIN conn=${conn.id} stream=${msg.streamId} ${msg.deviceId}/${msg.recordId} ` +
        `declared=${msg.declaredLength} sha256=${msg.sha256.toString('hex').slice(0, 16)}…`,
    );
  }

  /**
   * Consume one slice of body bytes for a stream as it arrives from the
   * network (never a whole held-back DATA frame). Only this path feeds the
   * spool file, the hash and the incremental validator.
   *
   * A stream that already failed is drained: its remaining bytes are
   * discarded so the shared connection stays in framing sync and sibling
   * streams (other devices, later records) keep working.
   */
  acceptStreamBytes(ctx: StreamCtx, chunk: Buffer): void {
    if (ctx.state !== 'active') return;
    if (chunk.length === 0) return;

    try {
      fs.writeSync(ctx.fd, chunk, 0, chunk.length, ctx.filePos);
    } catch (err) {
      this.failStream(ctx, 'spool-write-error', (err as Error).message);
      return;
    }
    ctx.filePos += chunk.length;
    ctx.hasher.update(chunk);
    ctx.received += chunk.length;

    // Surface structural failures as soon as the deciding bytes arrive, not
    // only once the enclosing DATA frame completes. e.g. a 6-byte entry
    // header with an unknown marker deep inside a stalled ~4 MiB block
    // flips this record to failed immediately and keeps its reason.
    ctx.validator.feed(chunk);
    if (ctx.validator.error) {
      this.failStream(ctx, ctx.validator.error.code, ctx.validator.error.message);
    }
  }

  private onEnd(conn: ConnCtx, payload: Buffer): void {
    const { streamId, endOffset } = parseEnd(payload);
    const ctx = conn.streams.get(streamId);
    if (!ctx) throw new ProtocolError(`END frame for unknown streamId ${streamId}`);
    if (ctx.state !== 'active') return;

    if (endOffset !== ctx.received) {
      this.failStream(
        ctx,
        'length-mismatch',
        `END endOffset=${endOffset} but ${ctx.received} body bytes were received for ${ctx.deviceId}/${ctx.recordId}`,
      );
      return;
    }
    if (ctx.received !== ctx.declaredLength) {
      this.failStream(
        ctx,
        'length-mismatch',
        `received ${ctx.received} bytes but BEGIN declared ${ctx.declaredLength} for ${ctx.deviceId}/${ctx.recordId}`,
      );
      return;
    }

    const structuralError = ctx.validator.finalize();
    if (structuralError) {
      this.failStream(ctx, structuralError.code, structuralError.message);
      return;
    }

    const actualDigest = ctx.hasher.digest();
    if (!crypto.timingSafeEqual(actualDigest, ctx.expectedSha256)) {
      this.failStream(
        ctx,
        'checksum-mismatch',
        `sha256 mismatch for ${ctx.deviceId}/${ctx.recordId}: expected ${ctx.expectedSha256.toString('hex')} ` +
          `actual ${actualDigest.toString('hex')}`,
      );
      return;
    }

    this.commitStream(ctx, actualDigest.toString('hex'));
  }

  private onAbort(conn: ConnCtx, payload: Buffer): void {
    const { streamId, reasonCode } = parseAbort(payload);
    const ctx = conn.streams.get(streamId);
    if (!ctx) throw new ProtocolError(`ABORT frame for unknown streamId ${streamId}`);
    if (ctx.state === 'active') {
      this.failStream(ctx, 'upload-aborted', `uploader aborted stream (reasonCode=${reasonCode})`);
    }
  }

  private commitStream(ctx: StreamCtx, sha256Hex: string): void {
    try {
      this.closeFd(ctx);
      fs.mkdirSync(path.dirname(ctx.archivePath), { recursive: true });
      fs.renameSync(ctx.spoolPath, ctx.archivePath);
      this.store.commit(ctx.rec, ctx.archivePath, sha256Hex);
      this.store.writeMeta(ctx.archivePath, ctx.rec, sha256Hex);
      ctx.state = 'committed';
      this.log(
        `[record] AVAILABLE ${ctx.deviceId}/${ctx.recordId} bytes=${ctx.received} sha256=${sha256Hex.slice(0, 16)}…`,
      );
    } catch (err) {
      this.failStream(ctx, 'commit-error', (err as Error).stack ?? (err as Error).message);
    }
  }

  private failStream(ctx: StreamCtx, reason: string, detail: string): void {
    if (ctx.state !== 'active') return;
    ctx.state = 'failed';
    this.closeFd(ctx);
    try {
      fs.unlinkSync(ctx.spoolPath);
    } catch {
      // spool may already be gone; nothing to do.
    }
    this.store.fail(ctx.rec, reason, detail);
    this.log(`[record] FAILED ${ctx.deviceId}/${ctx.recordId} code=${reason} :: ${detail}`);
  }

  private closeFd(ctx: StreamCtx): void {
    if (ctx.fd >= 0) {
      try {
        fs.closeSync(ctx.fd);
      } catch {
        // ignore double-close
      }
      ctx.fd = -1;
    }
  }

  /* -------------------------------------------------------------- */
  /* HTTP API                                                        */
  /* -------------------------------------------------------------- */

  private handleHttp(req: http.IncomingMessage, res: http.ServerResponse): void {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const pathname = url.pathname;

    try {
      if (req.method === 'GET' && pathname === '/healthz') {
        this.sendJson(res, 200, {
          ok: true,
          service: 'drec-archive-receiver',
          pid: process.pid,
          uptimeSeconds: Math.round(process.uptime()),
          records: this.store.list().length,
        });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/stats') {
        const records = this.store.list();
        const counts = { receiving: 0, available: 0, failed: 0 };
        for (const r of records) counts[r.status] += 1;
        this.sendJson(res, 200, { counts, memory: process.memoryUsage() });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/records') {
        const device = url.searchParams.get('device') ?? undefined;
        if (device !== undefined && !isValidId(device)) {
          this.sendJson(res, 400, { error: 'invalid-device-id' });
          return;
        }
        this.sendJson(res, 200, { records: this.store.list(device).map(toDto) });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/record') {
        const device = url.searchParams.get('device') ?? '';
        const record = url.searchParams.get('record') ?? '';
        if (!isValidId(device) || !isValidId(record)) {
          this.sendJson(res, 400, { error: 'invalid-id', deviceId: device, recordId: record });
          return;
        }
        const rec = this.store.get(device, record);
        if (!rec) {
          this.sendJson(res, 404, { error: 'record-not-found', deviceId: device, recordId: record });
          return;
        }
        this.sendJson(res, 200, toDto(rec));
        return;
      }

      if (req.method === 'GET' && pathname === '/api/download') {
        this.handleDownload(url, res);
        return;
      }

      if (req.method === 'GET') {
        this.sendJson(res, 404, { error: 'route-not-found', path: pathname });
        return;
      }

      res.writeHead(405, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'method-not-allowed' }));
    } catch (err) {
      this.log(`[http] handler error ${req.method} ${req.url}: ${(err as Error).message}`);
      if (!res.headersSent) this.sendJson(res, 500, { error: 'internal-error', detail: (err as Error).message });
      else res.destroy();
    }
  }

  private handleDownload(url: URL, res: http.ServerResponse): void {
    const device = url.searchParams.get('device') ?? '';
    const record = url.searchParams.get('record') ?? '';
    if (!isValidId(device) || !isValidId(record)) {
      this.sendJson(res, 400, { error: 'invalid-id' });
      return;
    }
    const rec = this.store.get(device, record);
    if (!rec) {
      this.sendJson(res, 404, { error: 'record-not-found', deviceId: device, recordId: record });
      return;
    }
    if (rec.status === 'receiving') {
      this.sendJson(res, 409, {
        error: 'record-not-available',
        status: 'receiving',
        deviceId: device,
        recordId: record,
        receivedBytes: rec.receivedBytes,
        declaredLength: rec.declaredLength,
      });
      return;
    }
    if (rec.status === 'failed' || !rec.archivePath) {
      this.sendJson(res, 404, {
        error: 'record-failed',
        status: 'failed',
        deviceId: device,
        recordId: record,
        reason: rec.reason ?? 'unknown',
        detail: rec.detail,
      });
      return;
    }

    let stat: fs.Stats;
    try {
      stat = fs.statSync(rec.archivePath);
    } catch {
      this.sendJson(res, 404, { error: 'archive-body-missing', deviceId: device, recordId: record });
      return;
    }

    res.writeHead(200, {
      'content-type': 'application/octet-stream',
      'content-length': stat.size,
      'content-disposition': `attachment; filename="${safeDownloadName(record)}.drec"`,
      'x-record-device': device,
      'x-record-id': record,
      'x-record-sha256': rec.sha256 ?? '',
      'cache-control': 'no-store',
    });

    const stream = fs.createReadStream(rec.archivePath);
    stream.on('error', (err) => {
      this.log(`[http] download stream error ${device}/${record}: ${err.message}`);
      res.destroy();
    });
    stream.pipe(res);
  }

  private sendJson(res: http.ServerResponse, status: number, body: unknown): void {
    const text = JSON.stringify(body);
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'content-length': Buffer.byteLength(text),
    });
    res.end(text);
  }
}

function safeDownloadName(recordId: string): string {
  return recordId.replace(/[^A-Za-z0-9._-]/g, '_');
}

function toDto(r: RecordInfo): Record<string, unknown> {
  const dto: Record<string, unknown> = {
    deviceId: r.deviceId,
    recordId: r.recordId,
    status: r.status,
    declaredLength: r.declaredLength,
    // Progress only counts bytes in fully received transport blocks; a block
    // still arriving (or one whose frame never finished) is not counted.
    receivedBytes: r.receivedBytes,
    startedAt: new Date(r.startedAt).toISOString(),
    updatedAt: new Date(r.updatedAt).toISOString(),
  };
  if (r.size !== undefined) dto.size = r.size;
  if (r.sha256) dto.sha256 = r.sha256;
  if (r.reason) dto.reason = r.reason;
  if (r.detail) dto.detail = r.detail;
  if (r.committedAt) dto.committedAt = new Date(r.committedAt).toISOString();
  return dto;
}

/* ------------------------------------------------------------------ */
/* Process entry point                                                 */
/* ------------------------------------------------------------------ */

function parseCliArgs(argv: string[]): { tcpPort: number; httpPort: number; dataDir: string } {
  const envPort = (name: string, fallback: number): number => {
    const v = process.env[name];
    if (v === undefined || v === '') return fallback;
    const n = Number(v);
    return Number.isInteger(n) && n >= 0 && n <= 65535 ? n : fallback;
  };
  const opts = {
    tcpPort: envPort('DREC_TCP_PORT', 19100),
    httpPort: envPort('DREC_HTTP_PORT', 19101),
    dataDir: process.env.DREC_DATA_DIR ?? path.resolve(process.cwd(), 'data'),
  };
  for (const arg of argv.slice(2)) {
    if (arg.startsWith('--tcp-port=')) opts.tcpPort = Number(arg.split('=', 2)[1]);
    else if (arg.startsWith('--http-port=')) opts.httpPort = Number(arg.split('=', 2)[1]);
    else if (arg.startsWith('--data-dir=')) opts.dataDir = arg.split('=', 2)[1];
  }
  if (!Number.isInteger(opts.tcpPort) || opts.tcpPort < 0 || opts.tcpPort > 65535) {
    throw new Error(`invalid --tcp-port: ${opts.tcpPort}`);
  }
  if (!Number.isInteger(opts.httpPort) || opts.httpPort < 0 || opts.httpPort > 65535) {
    throw new Error(`invalid --http-port: ${opts.httpPort}`);
  }
  return opts;
}

async function main(): Promise<void> {
  const args = parseCliArgs(process.argv);
  const server = new ArchiveServer({
    tcpPort: args.tcpPort,
    httpPort: args.httpPort,
    dataDir: args.dataDir,
  });
  const ports = await server.start();

  // Machine-readable readiness line for test harnesses / process managers.
  process.stdout.write(
    `${JSON.stringify({ event: 'ready', tcpPort: ports.tcpPort, httpPort: ports.httpPort, dataDir: args.dataDir, pid: process.pid })}\n`,
  );

  const shutdown = (signal: string) => {
    process.stdout.write(`[server] received ${signal}, shutting down\n`);
    void server.close().finally(() => process.exit(0));
    setTimeout(() => process.exit(0), 3000).unref();
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

if (require.main === module) {
  main().catch((err) => {
    process.stderr.write(`[server] fatal: ${(err as Error).stack ?? err}\n`);
    process.exit(1);
  });
}

export { ArchiveServer as default };
