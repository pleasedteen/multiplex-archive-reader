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
  FrameType,
  ProtocolError,
  PROTOCOL_VERSION,
  MAX_RECORD_BYTES,
  isValidId,
  parseBegin,
  parseEnd,
  parseAbort,
  type DecodedFrame,
} from './protocol';
import { StreamingFramePump } from './pump';
import { ConnectionRecorder } from './recording';
import { EntryStreamValidator, type FaultFieldInfo } from './validator';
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
  received: number;
  filePos: number;
  state: 'active' | 'failed' | 'committed';
}

interface ConnCtx {
  id: number;
  socket: net.Socket;
  pump: StreamingFramePump;
  recorder: ConnectionRecorder;
  streams: Map<number, StreamCtx>;
  closed: boolean;
  startedAt: number;
  endedAt?: number;
}

export interface ServerOptions {
  tcpPort: number;
  httpPort: number;
  dataDir: string;
  log?: (line: string) => void;
}

export interface ConnectionStreamDto {
  streamId: number;
  deviceId: string;
  recordId: string;
  state: string;
  receivedBytes: number;
  declaredLength: number;
}

export interface ConnectionDto {
  connectionId: number;
  startedAt: string;
  endedAt: string | null;
  remoteAddress: string | null;
  remotePort: number | null;
  bytes: number;
  recordingPath: string;
  recordingUrl: string;
  streams: ConnectionStreamDto[];
}

export class ArchiveServer {
  readonly store: ArchiveStore;
  readonly recordingsDir: string;
  tcpPort = 0;
  httpPort = 0;
  private tcpServer: net.Server | null = null;
  private httpServer: http.Server | null = null;
  private connSeq = 0;
  /** All upload connections ever accepted (kept after close so recordings stay queryable). */
  private readonly conns = new Map<number, ConnCtx>();
  private readonly log: (line: string) => void;

  constructor(private readonly opts: ServerOptions) {
    this.store = new ArchiveStore(opts.dataDir);
    this.recordingsDir = path.join(opts.dataDir, 'recordings');
    fs.mkdirSync(this.recordingsDir, { recursive: true });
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
    const id = ++this.connSeq;
    const recorder = new ConnectionRecorder(this.recordingsDir, id);
    const conn: ConnCtx = {
      id,
      socket,
      pump: new StreamingFramePump(),
      recorder,
      streams: new Map(),
      closed: false,
      startedAt: Date.now(),
    };
    this.conns.set(id, conn);
    socket.setNoDelay(true);

    socket.on('data', (chunk: Buffer) => {
      try {
        // 1) Record the exact raw wire bytes for repair-side verification.
        conn.recorder.write(chunk);
        // 2) Stream frames; DATA body ranges are validated while the frame is
        //    still only partially received.
        conn.pump.feed(chunk, {
          onControlFrame: (type, payload) => this.onFrame(conn, { type, payload }),
          onDataBody: (streamId, body, connectionOffset) =>
            this.onDataBody(conn, streamId, body, connectionOffset),
        });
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
      `[tcp] conn=${conn.id} connected from ${socket.remoteAddress}:${socket.remotePort} ` +
        `recording=${recorder.filePath}`,
    );
  }

  private destroyConnection(conn: ConnCtx): void {
    if (!conn.socket.destroyed) conn.socket.destroy();
  }

  private handleConnectionClose(conn: ConnCtx): void {
    if (conn.closed) return;
    conn.closed = true;
    conn.endedAt = Date.now();
    conn.recorder.close();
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
      `[tcp] conn=${conn.id} closed (bytes=${conn.recorder.bytes}, streams=${conn.streams.size}, unfinishedFailed=${unfinished})`,
    );
  }

  private onFrame(conn: ConnCtx, frame: DecodedFrame): void {
    // DATA frames are streamed directly by StreamingFramePump (see
    // onDataBody) so field-level failures are visible mid-frame; this
    // dispatcher only handles the small control frames.
    switch (frame.type) {
      case FrameType.Hello: {
        const version = frame.payload.length >= 2 ? frame.payload.readUInt16BE(0) : 0;
        if (version !== PROTOCOL_VERSION) {
          throw new ProtocolError(`unsupported protocol version ${version} (want ${PROTOCOL_VERSION})`);
        }
        return;
      }
      case FrameType.Begin:
        this.onBegin(conn, frame.payload);
        return;
      case FrameType.End:
        this.onEnd(conn, frame.payload);
        return;
      case FrameType.Abort:
        this.onAbort(conn, frame.payload);
        return;
      default:
        throw new ProtocolError(`unexpected frame type 0x${frame.type.toString(16)}`);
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
    rec.connectionId = conn.id;
    rec.streamId = msg.streamId;
    rec.recordingPath = conn.recorder.filePath;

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
   * Process one contiguous range of a DATA frame's body bytes, delivered by
   * the pump as soon as those bytes arrive — even if the enclosing frame is
   * only half received. `connectionOffset` is the byte's position in the raw
   * connection recording and is forwarded to the validator for fault mapping.
   */
  private onDataBody(
    conn: ConnCtx,
    streamId: number,
    chunk: Buffer,
    connectionOffset: number,
  ): void {
    const ctx = conn.streams.get(streamId);
    if (!ctx) throw new ProtocolError(`DATA frame for unknown streamId ${streamId}`);

    // A stream that already failed is drained: its remaining body bytes
    // (including the tail of the very frame that triggered the failure) are
    // discarded so the shared connection stays in framing sync and sibling
    // streams (other devices, later records) keep working.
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
    this.store.touchProgress(ctx.rec, ctx.received);

    ctx.validator.feed(chunk, connectionOffset);
    if (ctx.validator.error) {
      this.failStream(
        ctx,
        ctx.validator.error.code,
        ctx.validator.error.message,
        ctx.validator.faultField ?? undefined,
      );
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

  private failStream(
    ctx: StreamCtx,
    reason: string,
    detail: string,
    faultField?: FaultFieldInfo,
  ): void {
    if (ctx.state !== 'active') return;
    ctx.state = 'failed';
    this.closeFd(ctx);
    try {
      fs.unlinkSync(ctx.spoolPath);
    } catch {
      // spool may already be gone; nothing to do.
    }
    this.store.fail(ctx.rec, reason, detail, faultField);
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

      if (req.method === 'GET' && (pathname === '/api/connections' || pathname === '/api/connections/')) {
        this.sendJson(res, 200, { connections: this.listConnectionDtos() });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/connection') {
        this.handleConnectionQuery(url, res);
        return;
      }

      if (req.method === 'GET' && pathname.startsWith('/api/connections/')) {
        const idText = pathname.slice('/api/connections/'.length);
        const id = Number(idText);
        if (!Number.isInteger(id) || id < 1) {
          this.sendJson(res, 400, { error: 'invalid-connection-id' });
          return;
        }
        const dto = this.connectionDto(id);
        if (!dto) {
          this.sendJson(res, 404, { error: 'connection-not-found', connectionId: id });
          return;
        }
        this.sendJson(res, 200, dto);
        return;
      }

      if (req.method === 'GET' && (pathname === '/api/recording' || pathname === '/api/recordings')) {
        this.handleRecording(url, res);
        return;
      }

      if (req.method === 'GET' && pathname.startsWith('/api/recording/')) {
        const idText = pathname.slice('/api/recording/'.length);
        const id = Number(idText);
        if (!Number.isInteger(id) || id < 1) {
          this.sendJson(res, 400, { error: 'invalid-connection-id' });
          return;
        }
        this.streamRecording(id, res);
        return;
      }

      if (req.method === 'GET' && pathname.startsWith('/api/recordings/')) {
        const idText = pathname.slice('/api/recordings/'.length);
        const id = Number(idText);
        if (!Number.isInteger(id) || id < 1) {
          this.sendJson(res, 400, { error: 'invalid-connection-id' });
          return;
        }
        this.streamRecording(id, res);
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

  /* -------------------------------------------------------------- */
  /* Connection recordings (repair-side wire verification)            */
  /* -------------------------------------------------------------- */

  private listConnectionDtos(): ConnectionDto[] {
    return [...this.conns.values()]
      .sort((a, b) => a.id - b.id)
      .map((c) => this.toConnectionDto(c));
  }

  private connectionDto(id: number): ConnectionDto | null {
    const conn = this.conns.get(id);
    return conn ? this.toConnectionDto(conn) : null;
  }

  private toConnectionDto(conn: ConnCtx): ConnectionDto {
    return {
      connectionId: conn.id,
      startedAt: new Date(conn.startedAt).toISOString(),
      endedAt: conn.endedAt ? new Date(conn.endedAt).toISOString() : null,
      remoteAddress: conn.socket.remoteAddress ?? null,
      remotePort: conn.socket.remotePort ?? null,
      bytes: conn.recorder.bytes,
      recordingPath: conn.recorder.filePath,
      recordingUrl: `/api/recording?connection=${conn.id}`,
      streams: [...conn.streams.values()].map((s) => ({
        streamId: s.streamId,
        deviceId: s.deviceId,
        recordId: s.recordId,
        state: s.state,
        receivedBytes: s.received,
        declaredLength: s.declaredLength,
      })),
    };
  }

  private handleConnectionQuery(url: URL, res: http.ServerResponse): void {
    const idText = url.searchParams.get('connection') ?? '';
    const id = Number(idText);
    if (!Number.isInteger(id) || id < 1) {
      this.sendJson(res, 400, { error: 'invalid-connection-id', connection: idText });
      return;
    }
    const dto = this.connectionDto(id);
    if (!dto) {
      this.sendJson(res, 404, { error: 'connection-not-found', connectionId: id });
      return;
    }
    this.sendJson(res, 200, dto);
  }

  /**
   * Resolve a recording either by `?connection=<id>` or by the
   * `?device=&record=` pair of a record carried on that connection.
   */
  private handleRecording(url: URL, res: http.ServerResponse): void {
    const connParam = url.searchParams.get('connection');
    if (connParam !== null && connParam !== '') {
      const id = Number(connParam);
      if (!Number.isInteger(id) || id < 1) {
        this.sendJson(res, 400, { error: 'invalid-connection-id', connection: connParam });
        return;
      }
      this.streamRecording(id, res);
      return;
    }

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
    if (rec.connectionId === undefined) {
      this.sendJson(res, 404, { error: 'recording-not-available', deviceId: device, recordId: record });
      return;
    }
    this.streamRecording(rec.connectionId, res);
  }

  private streamRecording(connectionId: number, res: http.ServerResponse): void {
    const conn = this.conns.get(connectionId);
    if (!conn) {
      this.sendJson(res, 404, { error: 'connection-not-found', connectionId });
      return;
    }
    const file = conn.recorder.filePath;
    let stat: fs.Stats;
    try {
      stat = fs.statSync(file);
    } catch {
      this.sendJson(res, 404, { error: 'recording-missing', connectionId });
      return;
    }

    res.writeHead(200, {
      'content-type': 'application/octet-stream',
      'content-length': stat.size,
      'content-disposition': `inline; filename="conn-${connectionId}.bin"`,
      'x-connection-id': String(connectionId),
      'x-recording-bytes': String(stat.size),
      'cache-control': 'no-store',
    });

    const stream = fs.createReadStream(file);
    stream.on('error', (err) => {
      this.log(`[http] recording stream error conn=${connectionId}: ${err.message}`);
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
    receivedBytes: r.receivedBytes,
    startedAt: new Date(r.startedAt).toISOString(),
    updatedAt: new Date(r.updatedAt).toISOString(),
  };
  if (r.size !== undefined) dto.size = r.size;
  if (r.sha256) dto.sha256 = r.sha256;
  if (r.reason) dto.reason = r.reason;
  if (r.detail) dto.detail = r.detail;
  if (r.committedAt) dto.committedAt = new Date(r.committedAt).toISOString();
  if (r.connectionId !== undefined) {
    dto.connectionId = r.connectionId;
    dto.recordingUrl = `/api/recording?connection=${r.connectionId}`;
  }
  if (r.streamId !== undefined) dto.streamId = r.streamId;
  if (r.recordingPath) dto.recordingPath = r.recordingPath;
  if (r.faultField) {
    // Canonical structured location report plus convenience aliases for
    // repair consoles / verifiers.
    dto.faultField = r.faultField;
    dto.field = r.faultField;
    dto.fieldPositions = r.faultField.bytes;
  }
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
