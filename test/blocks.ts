/**
 * E-scenario fleet for the two-round "64 connections × ~4 MiB block"
 * comparison required by the retest specification.
 *
 * Every connection uploads exactly one diagnostic record whose dominant
 * entry is a single DiagBlob block close to 4 MiB. All workers stream the
 * block payload and park simultaneously after exactly 3 MiB of block body
 * bytes (the enclosing DATA frame stays open — the server must account the
 * partial block through its streaming frame parser).
 *
 *   round 1 (badIndex = -1): every block length exactly fills its record.
 *   round 2 (badIndex = 7) : one connection's block declares/sends one byte
 *                           more than the record end; the server must fail it
 *                           from frame length + stream ownership at the
 *                           block header, before its payload is sent.
 *
 * The bad connection also carries (after resume) a peer record and the errored
 * device's next valid record on the SAME TCP connection, proving record-level
 * isolation and byte-exact continuation.
 *
 * This module only generates files and drives sockets; assertions/HTTP queries
 * live in retest.ts.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import * as crypto from 'node:crypto';
import type { Socket } from 'node:net';

import { EntryMarker, FrameType } from '../src/protocol';
import {
  UploadConnection,
  createGate,
  runInterleaved,
  type Gate,
  type RunSpec,
} from './uploader';

export const MiB = 1024 * 1024;

/** Number of concurrent upload connections in each round. */
export const BLOCK_CONN_COUNT = 64;

/** All workers park once this many block-payload bytes have been written. */
export const BLOCK_PAUSE_BYTES = 3 * MiB;

/**
 * DiagBlob payload length of the nominal ~4 MiB block. The 6-byte entry
 * header makes the whole block entry exactly 4 MiB - 64 bytes; the enclosing
 * DATA frame is 4 MiB - 59 bytes on the wire (under MAX_FRAME_LEN = 4 MiB).
 */
export const BLOCK_PAYLOAD_BYTES = 4 * MiB - 70; // + 6 entry header = 4 MiB - 64

/** Connection index that carries the one-byte-overrun record in round 2. */
export const BLOCK_BAD_INDEX = 7;

/** Connection-local stream id base for block records (one id per socket). */
export const BLOCK_STREAM_BASE = 5000;

const BAD_DEVICE = `blkdev-${String(BLOCK_BAD_INDEX).padStart(2, '0')}`;
const BAD_RECORD = 'rec-block';

export interface BlockFixture {
  index: number;
  deviceId: string;
  recordId: string;
  /** Absolute path of the (actual) body file. */
  file: string;
  /** Length declared in BEGIN for this upload (the nominal exact record size). */
  declaredSize: number;
  /** Actual body file length (declaredSize for good blocks, +1 for the bad). */
  actualSize: number;
  /** sha256 of the actual body file. */
  sha256: string;
  /** Bytes of the leading RecordHeader entry (6-byte header + JSON payload). */
  headerEntryBytes: number;
  /** DiagBlob payload length actually present in the file. */
  payloadBytes: number;
  /**
   * Server-accounted record body bytes at the simultaneous pause point:
   * full header entry + 6-byte block entry header + 3 MiB block payload.
   */
  pauseReceived: number;
  bad: boolean;
}

export interface CompanionFixture {
  deviceId: string;
  recordId: string;
  file: string;
  size: number;
  sha256: string;
}

export interface BlockFleetPlan {
  rootDir: string;
  /** 64 nominal exactly-filling block fixtures, index == connection index. */
  blocks: BlockFixture[];
  /** The round-2 one-byte-overrun variant for blocks[BLOCK_BAD_INDEX]. */
  bad: BlockFixture;
  badIndex: number;
  /** A valid record from a different device sharing the bad connection. */
  peer: CompanionFixture;
  /** The errored device's next valid record on the same connection. */
  nextAfterBad: CompanionFixture;
}

/** Deterministic PRNG so block content is reproducible. */
function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function makePattern(seed: number): Buffer {
  const pattern = Buffer.alloc(64 * 1024);
  const rnd = mulberry32(seed);
  for (let i = 0; i < pattern.length; i += 1) pattern[i] = rnd() * 256;
  return pattern;
}

/** Streaming file writer that also hashes every byte and tracks position. */
class BodyWriter {
  readonly fd: number;
  pos = 0;
  private readonly hash = crypto.createHash('sha256');

  constructor(readonly absPath: string) {
    fs.mkdirSync(path.dirname(absPath), { recursive: true });
    this.fd = fs.openSync(absPath, 'w');
  }

  write(buf: Buffer): void {
    if (buf.length === 0) return;
    fs.writeSync(this.fd, buf, 0, buf.length, this.pos);
    this.pos += buf.length;
    this.hash.update(buf);
  }

  entry(marker: number, payload: Buffer): void {
    const header = Buffer.alloc(6);
    header.writeUInt16BE(marker, 0);
    header.writeUInt32BE(payload.length >>> 0, 2);
    this.write(header);
    this.write(payload);
  }

  finish(): { size: number; sha256: string } {
    fs.closeSync(this.fd);
    return { size: this.pos, sha256: this.hash.digest('hex') };
  }
}

/**
 * Build one block record: RecordHeader entry + ONE DiagBlob block entry that
 * ends exactly at the file end. With `payloadExtra = 1` the block declares
 * and contains one byte more than the nominal exact record length.
 */
function buildBlockRecord(
  absPath: string,
  index: number,
  deviceId: string,
  recordId: string,
  payloadLength: number,
  seed: number,
): { size: number; sha256: string; headerEntryBytes: number } {
  const bw = new BodyWriter(absPath);
  const headerPayload = Buffer.from(
    JSON.stringify({
      format: 'drec-body-v1',
      deviceId,
      recordId,
      kind: 'block-fleet',
      idx: String(index).padStart(2, '0'),
      createdAt: '2026-12-10T00:00:00Z',
    }),
    'utf8',
  );
  bw.entry(EntryMarker.RecordHeader, headerPayload);
  const headerEntryBytes = 6 + headerPayload.length;

  const blockHeader = Buffer.alloc(6);
  blockHeader.writeUInt16BE(EntryMarker.DiagBlob, 0);
  blockHeader.writeUInt32BE(payloadLength >>> 0, 2);
  bw.write(blockHeader);

  const pattern = makePattern(seed);
  let off = 0;
  while (off < payloadLength) {
    const n = Math.min(pattern.length, payloadLength - off);
    bw.write(pattern.subarray(0, n));
    off += n;
  }

  const r = bw.finish();
  return { size: r.size, sha256: r.sha256, headerEntryBytes };
}

/** Build a small fully-valid header+blob+footer record for companions. */
function buildSmallValidRecord(
  absPath: string,
  deviceId: string,
  recordId: string,
  targetSize: number,
  seed: number,
): CompanionFixture {
  const bw = new BodyWriter(absPath);
  const headerPayload = Buffer.from(
    JSON.stringify({ format: 'drec-body-v1', deviceId, recordId, kind: 'companion' }),
    'utf8',
  );
  bw.entry(EntryMarker.RecordHeader, headerPayload);

  const footerPayload = Buffer.alloc(32);
  footerPayload.writeUInt32BE(0x44524543, 0);
  footerPayload.writeUInt32BE(seed >>> 0, 4);
  const footerEntryBytes = 6 + footerPayload.length;

  // Total must be exactly targetSize:
  //   headerEntryBytes + blobHeader(6) + blobPayload + footerEntryBytes
  const blobPayloadLength = targetSize - (6 + headerPayload.length) - 6 - footerEntryBytes;
  if (blobPayloadLength < 16) throw new Error(`companion target ${targetSize} too small`);
  const pattern = makePattern(seed);
  const blobHeader = Buffer.alloc(6);
  blobHeader.writeUInt16BE(EntryMarker.DiagBlob, 0);
  blobHeader.writeUInt32BE(blobPayloadLength >>> 0, 2);
  bw.write(blobHeader);
  let off = 0;
  while (off < blobPayloadLength) {
    const n = Math.min(pattern.length, blobPayloadLength - off);
    bw.write(pattern.subarray(0, n));
    off += n;
  }
  bw.entry(EntryMarker.RecordFooter, footerPayload);

  const r = bw.finish();
  if (r.size !== targetSize) throw new Error(`companion size mismatch ${r.size} != ${targetSize}`);
  return { deviceId, recordId, file: absPath, size: r.size, sha256: r.sha256 };
}

/** Generate the shared fleet fixture set (64 good blocks + 1 bad + 2 peers). */
export function generateBlockFleet(rootDir: string): BlockFleetPlan {
  fs.rmSync(rootDir, { recursive: true, force: true });
  fs.mkdirSync(path.join(rootDir, 'blocks'), { recursive: true });
  fs.mkdirSync(path.join(rootDir, 'bad'), { recursive: true });
  fs.mkdirSync(path.join(rootDir, 'companion'), { recursive: true });

  const blocks: BlockFixture[] = [];
  for (let i = 0; i < BLOCK_CONN_COUNT; i += 1) {
    const deviceId = `blkdev-${String(i).padStart(2, '0')}`;
    const file = path.join(rootDir, 'blocks', `b${String(i).padStart(2, '0')}.drec`);
    const r = buildBlockRecord(file, i, deviceId, BAD_RECORD, BLOCK_PAYLOAD_BYTES, 0x1000 + i);
    blocks.push({
      index: i,
      deviceId,
      recordId: BAD_RECORD,
      file,
      declaredSize: r.size,
      actualSize: r.size,
      sha256: r.sha256,
      headerEntryBytes: r.headerEntryBytes,
      payloadBytes: BLOCK_PAYLOAD_BYTES,
      pauseReceived: r.headerEntryBytes + 6 + BLOCK_PAUSE_BYTES,
      bad: false,
    });
  }

  // One connection's block is exactly one byte too long relative to the
  // nominal record end (the BEGIN still declares the exact-fill size).
  const good7 = blocks[BLOCK_BAD_INDEX];
  const badFile = path.join(rootDir, 'bad', 'block-bad-one-byte.drec');
  const badBuilt = buildBlockRecord(
    badFile,
    BLOCK_BAD_INDEX,
    BAD_DEVICE,
    BAD_RECORD,
    BLOCK_PAYLOAD_BYTES + 1,
    0x1000 + BLOCK_BAD_INDEX,
  );
  const bad: BlockFixture = {
    index: BLOCK_BAD_INDEX,
    deviceId: BAD_DEVICE,
    recordId: BAD_RECORD,
    file: badFile,
    declaredSize: good7.declaredSize,
    actualSize: badBuilt.size,
    sha256: badBuilt.sha256,
    headerEntryBytes: badBuilt.headerEntryBytes,
    payloadBytes: BLOCK_PAYLOAD_BYTES + 1,
    pauseReceived: good7.pauseReceived,
    bad: true,
  };
  if (bad.actualSize !== bad.declaredSize + 1) {
    throw new Error(`bad fixture must overrun by exactly 1 byte: ${bad.actualSize} vs ${bad.declaredSize}`);
  }

  const peer = buildSmallValidRecord(
    path.join(rootDir, 'companion', 'peer-ok.drec'),
    'blk-peer',
    'rec-peer-ok',
    128 * 1024, // 128 KiB
    0x7101,
  );
  const nextAfterBad = buildSmallValidRecord(
    path.join(rootDir, 'companion', 'bad-next-good.drec'),
    BAD_DEVICE,
    'rec-next-good',
    256 * 1024,
    0x7102,
  );

  const plan: BlockFleetPlan = {
    rootDir,
    blocks,
    bad,
    badIndex: BLOCK_BAD_INDEX,
    peer,
    nextAfterBad,
  };
  fs.writeFileSync(path.join(rootDir, 'fleet-manifest.json'), `${JSON.stringify(plan, null, 2)}\n`, 'utf8');
  return plan;
}

/* ------------------------------------------------------------------ */
/* Fleet driver                                                        */
/* ------------------------------------------------------------------ */

export interface FleetOutcome {
  index: number;
  deviceId: string;
  recordId: string;
  /** Record body bytes the client placed in DATA frames for this stream. */
  totalBodySent: number;
  /** END endOffset value. */
  endOffset: number;
  error?: string;
}

export interface FleetHandles {
  conns: UploadConnection[];
  /** The connection carrying the bad block (used for post-resume companions). */
  badConn: UploadConnection | null;
  /** Resolves once the bad worker has written its block head and is parked. */
  badHeadReady: Promise<void>;
  /** Resolves once all 64 workers have written 3 MiB and are parked. */
  allPaused: Promise<void>;
  /** Release the bad worker's pre-payload early-check gate. */
  releaseEarly: () => void;
  /** Release the simultaneous 3 MiB pause gate for every worker. */
  releasePause: () => void;
  /** Resolves with per-connection outcomes after all END frames are written. */
  done: Promise<FleetOutcome[]>;
}

function readAt(file: string, pos: number, len: number): Buffer {
  const fd = fs.openSync(file, 'r');
  try {
    const buf = Buffer.alloc(len);
    const n = fs.readSync(fd, buf, 0, len, pos);
    if (n !== len) throw new Error(`short read ${n}/${len} at ${pos} in ${file}`);
    return buf;
  } finally {
    fs.closeSync(fd);
  }
}

async function writeSocketAll(sock: Socket, buf: Buffer): Promise<void> {
  if (sock.destroyed) throw new Error('upload socket already destroyed');
  const ok = sock.write(buf);
  if (!ok) {
    await new Promise<void>((resolve, reject) => {
      const onDrain = () => {
        sock.removeListener('error', onError);
        resolve();
      };
      const onError = (err: Error) => {
        sock.removeListener('drain', onDrain);
        reject(err);
      };
      sock.once('drain', onDrain);
      sock.once('error', onError);
    });
  }
}

function randChunk(min: number, max: number): number {
  return min + Math.floor(Math.random() * (max - min + 1));
}

/**
 * Open 64 connections and launch all block workers. The returned handles let
 * the orchestrator inspect the early-failure state of the bad record before
 * releasing its payload, query all records at the simultaneous pause, then
 * resume the fleet.
 *
 * @param badIndex - connection index carrying the +1 record, or -1 (round 1).
 */
export async function startBlockFleet(
  port: number,
  plan: BlockFleetPlan,
  badIndex: number,
): Promise<FleetHandles> {
  const conns: UploadConnection[] = [];
  for (let i = 0; i < BLOCK_CONN_COUNT; i += 1) {
    const conn = new UploadConnection(port);
    await conn.ready();
    await conn.sendHello([1, 4096]);
    conns.push(conn);
  }

  const earlyGate: Gate = createGate();
  const pauseGate: Gate = createGate();
  let resolveBadHead!: () => void;
  const badHeadReady = new Promise<void>((r) => {
    resolveBadHead = r;
  });

  let pausedArrivals = 0;
  let resolveAllPaused!: () => void;
  const allPaused = new Promise<void>((r) => {
    resolveAllPaused = r;
  });

  const outcomes: FleetOutcome[] = new Array(BLOCK_CONN_COUNT);
  let resolveDone!: (o: FleetOutcome[]) => void;
  const done = new Promise<FleetOutcome[]>((r) => {
    resolveDone = r;
  });

  const worker = async (i: number): Promise<FleetOutcome> => {
    const isBad = i === badIndex;
    const bf: BlockFixture = isBad ? plan.bad : plan.blocks[i];
    const conn = conns[i];
    const sock = conn.socket;
    const streamId = BLOCK_STREAM_BASE + i;

    const beginSpec: RunSpec = {
      streamId,
      deviceId: bf.deviceId,
      recordId: bf.recordId,
      file: bf.file,
      size: bf.declaredSize,
      sha256: bf.sha256,
      kind: 'valid-small',
    };
    await conn.sendBegin(beginSpec, [1, 4096]);

    // The leading RecordHeader entry goes as one complete small DATA frame so
    // the server has accounted it before the dominant block frame.
    const headerEntry = readAt(bf.file, 0, bf.headerEntryBytes);
    await conn.sendData(streamId, headerEntry, [1, 4096]);

    // Block frame head: u32 frameLen | type DATA | u32 streamId | 6B entry
    // header. Writing ONLY these 15 bytes means the block length + ownership
    // are on the wire while zero block-payload bytes have been sent.
    const blockEntryBytes = 6 + bf.payloadBytes;
    const frameLen = 1 + 4 + blockEntryBytes;
    if (frameLen > 4 * MiB) throw new Error(`block frame too large: ${frameLen}`);
    const entryHeader = readAt(bf.file, bf.headerEntryBytes, 6);
    const head = Buffer.alloc(4 + 1 + 4 + 6);
    head.writeUInt32BE(frameLen >>> 0, 0);
    head.writeUInt8(FrameType.Data, 4);
    head.writeUInt32BE(streamId >>> 0, 5);
    entryHeader.copy(head, 9);
    await writeSocketAll(sock, head);

    if (isBad) {
      resolveBadHead();
      // The orchestrator queries the API and asserts the early failure before
      // any block payload byte is written.
      await earlyGate.promise;
    }

    // Stream exactly BLOCK_PAUSE_BYTES of the DiagBlob payload from the file.
    const fd = fs.openSync(bf.file, 'r');
    let payloadSent = 0;
    try {
      while (payloadSent < BLOCK_PAUSE_BYTES) {
        const want = Math.min(randChunk(64 * 1024, 256 * 1024), BLOCK_PAUSE_BYTES - payloadSent);
        const buf = Buffer.allocUnsafe(want);
        const n = fs.readSync(fd, buf, 0, want, bf.headerEntryBytes + 6 + payloadSent);
        if (n <= 0) throw new Error(`short payload read at ${payloadSent}`);
        await writeSocketAll(sock, n === want ? buf : buf.subarray(0, n));
        payloadSent += n;
      }
    } finally {
      fs.closeSync(fd);
    }

    // Simultaneous pause barrier.
    pausedArrivals += 1;
    if (pausedArrivals === BLOCK_CONN_COUNT) resolveAllPaused();
    await pauseGate.promise;

    // Resume: send the remainder of the block payload.
    const fd2 = fs.openSync(bf.file, 'r');
    try {
      while (payloadSent < bf.payloadBytes) {
        const want = Math.min(randChunk(64 * 1024, 256 * 1024), bf.payloadBytes - payloadSent);
        const buf = Buffer.allocUnsafe(want);
        const n = fs.readSync(fd2, buf, 0, want, bf.headerEntryBytes + 6 + payloadSent);
        if (n <= 0) throw new Error(`short payload read at ${payloadSent}`);
        await writeSocketAll(sock, n === want ? buf : buf.subarray(0, n));
        payloadSent += n;
      }
    } finally {
      fs.closeSync(fd2);
    }

    const totalBodySent = bf.headerEntryBytes + 6 + payloadSent;
    await conn.sendEnd(streamId, totalBodySent, [1, 4096]);
    return {
      index: i,
      deviceId: bf.deviceId,
      recordId: bf.recordId,
      totalBodySent,
      endOffset: totalBodySent,
    };
  };

  void Promise.all(
    conns.map((_conn, i) =>
      worker(i).then(
        (out) => {
          outcomes[i] = out;
        },
        (err: unknown) => {
          const bf = i === badIndex ? plan.bad : plan.blocks[i];
          outcomes[i] = {
            index: i,
            deviceId: bf.deviceId,
            recordId: bf.recordId,
            totalBodySent: -1,
            endOffset: -1,
            error: (err as Error).stack ?? String(err),
          };
        },
      ),
    ),
  ).then(() => resolveDone(outcomes));

  return {
    conns,
    badConn: badIndex >= 0 ? conns[badIndex] : null,
    badHeadReady,
    allPaused,
    releaseEarly: () => {
      earlyGate.resolve();
    },
    releasePause: () => {
      pauseGate.resolve();
    },
    done,
  };
}

/** Upload the two post-resume companion records over the bad connection. */
export async function uploadCompanions(conn: UploadConnection, plan: BlockFleetPlan): Promise<void> {
  const peerSpec: RunSpec = {
    streamId: 8001,
    deviceId: plan.peer.deviceId,
    recordId: plan.peer.recordId,
    file: plan.peer.file,
    size: plan.peer.size,
    sha256: plan.peer.sha256,
    kind: 'valid-small',
  };
  const nextSpec: RunSpec = {
    streamId: 8002,
    deviceId: plan.nextAfterBad.deviceId,
    recordId: plan.nextAfterBad.recordId,
    file: plan.nextAfterBad.file,
    size: plan.nextAfterBad.size,
    sha256: plan.nextAfterBad.sha256,
    kind: 'valid-small',
  };
  await runInterleaved(conn, {
    specs: [peerSpec, nextSpec],
    chaos: [1, 4096],
    readChunk: [8192, 65536],
  });
}
