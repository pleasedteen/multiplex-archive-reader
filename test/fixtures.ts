/**
 * Local archive fixture generator (no network, no dependencies beyond Node).
 *
 * Produces a directory of DREC-body fixture files plus manifest.json:
 *
 *   big/ctrl-1__diag-main.drec   exactly 80 MiB, valid, deterministic content
 *   big/ctrl-2__diag-main.drec   exactly 80 MiB, valid, different seed
 *   big/ctrl-3__diag-main.drec   exactly 80 MiB, valid, different seed
 *   small/good-a.drec            256 KiB valid
 *   small/good-after.drec        128 KiB valid (later record from a device
 *                                that also uploaded a failing record)
 *   small/good-before.drec       128 KiB valid (committed before disconnect)
 *   small/frag.drec              64 KiB valid (byte-at-a-time fragmentation)
 *   fault/unknown-marker.drec    contains marker 0xBEEF
 *   fault/overrun.drec           entry claims 64 KiB inside a ~200 B body
 *   fault/trunc-source.drec      1 MiB valid source; uploader sends half
 *   slow/slow-source.drec        5 MiB valid source; uploader sends 2 MiB
 *   fault/half-source.drec      1 MiB valid source; disconnect mid-upload
 *
 * Every manifest entry carries the logical device/record ids used on the
 * wire, the file size and the sha256 of the complete pre-packaging body.
 * The receiver must reproduce those exact bytes on download.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import * as crypto from 'node:crypto';

import { EntryMarker } from '../src/protocol';

export type FixtureKind =
  | 'big'
  | 'valid-small'
  | 'fault-unknown-marker'
  | 'fault-overrun'
  | 'truncatable'
  | 'slow-partial'
  | 'disconnect-half';

export interface FixtureEntry {
  deviceId: string;
  recordId: string;
  /** Path relative to the fixture directory. */
  file: string;
  size: number;
  sha256: string;
  kind: FixtureKind;
  /** For truncatable/slow/disconnect fixtures: bytes the uploader sends. */
  sendLimit?: number;
}

export interface FixtureManifest {
  format: 'drec-fixture-manifest-v1';
  generatedAt: string;
  fixtureDir: string;
  targetBigBytes: number;
  fixtures: FixtureEntry[];
  /** E scenario: 64 near-4 MiB single-block connections. */
  e?: EManifest;
}

/* ------------------------------------------------------------------ */
/* E scenario fixtures: 64 connections × one near-4 MiB block         */
/* ------------------------------------------------------------------ */

export const E_CONNECTION_COUNT = 64;
export const E_GOOD_COUNT = 56;
export const E_BAD_MARKER_COUNT = 4;
export const E_BAD_OVERRUN_COUNT = 4;

/**
 * Each E block body is exactly 4 MiB − 1 KiB. Its encoded DATA frame adds
 * 9 wire bytes (u32 length + u8 type + u32 streamId), so frameLen =
 * body + 5 stays under MAX_FRAME_LEN (4 MiB) and the block is "near 4 MiB".
 * (Literal MiB here because the shared `MiB` constant is declared below.)
 */
export const E_BLOCK_BODY_BYTES = 4 * 1024 * 1024 - 1024;

/**
 * Coordinated stall point expressed as BODY bytes already sent inside the
 * single DATA frame (the client writes `E_FRAME_PREFIX_BYTES = 9 + this`
 * frame bytes and stops mid-frame). ~2 MiB + an odd offset so the cutoff
 * lands inside a 64 KiB blob payload rather than on an entry boundary.
 */
export const E_STALL_BODY_OFFSET = 2 * 1024 * 1024 + 12345;
export const E_FRAME_OVERHEAD_BYTES = 9; // 4 length prefix + 1 type + 4 streamId
export const E_FRAME_PREFIX_BYTES = E_FRAME_OVERHEAD_BYTES + E_STALL_BODY_OFFSET;
export const E_BLOB_PAYLOAD = 64 * 1024;

export type EBlockKind = 'good' | 'unknown-marker' | 'entry-beyond-end';

export interface EBlockSpec {
  /** Connection index 0..63; one block per connection. */
  index: number;
  kind: EBlockKind;
  /** Connection-local stream id (unique on that connection). */
  streamId: number;
  deviceId: string;
  recordId: string;
  /** Path relative to the E fixture directory. */
  file: string;
  size: number;
  sha256: string;
  seed: number;
}

export interface EManifest {
  format: 'drec-e-fixture-manifest-v1';
  generatedAt: string;
  /** Absolute directory containing the `blocks/` and `follow/` trees. */
  fixtureDir: string;
  blockBodyBytes: number;
  stallBodyOffset: number;
  framePrefixBytes: number;
  counts: { connections: number; good: number; 'unknown-marker': number; 'entry-beyond-end': number };
  blocks: EBlockSpec[];
  /** Small valid records uploaded on selected resumed connections. */
  followUps: FixtureEntry[];
}

/** Append deterministic raw filler until the body reaches exactly target. */
function fillRawToSize(bf: BodyFile, target: number, seed: number): void {
  const pattern = makePattern(seed);
  while (bf.pos < target) {
    const n = Math.min(pattern.length, target - bf.pos);
    bf.write(pattern.subarray(0, n));
  }
  if (bf.pos !== target) throw new Error(`fillRawToSize overshoot ${bf.pos} > ${target}`);
}

/** E block carrying an unrecognized marker shortly after a good 128 KiB blob. */
function buildEUnknownMarkerBlock(absPath: string, seed: number): { size: number; sha256: string } {
  const bf = new BodyFile(absPath);
  bf.entry(
    EntryMarker.RecordHeader,
    Buffer.from(JSON.stringify({ format: 'drec-body-v1', e: 'unknown-marker', seed }), 'utf8'),
  );
  writeBlobEntry(bf, 128 * 1024, makePattern(seed));
  // The faulting header sits well inside the coordinated stall prefix.
  bf.entry(0xbEEF, Buffer.alloc(32, 0x5a));
  fillRawToSize(bf, E_BLOCK_BODY_BYTES, seed + 0x100);
  return bf.finish();
}

/** E block whose known-marker header declares an extent past the record end. */
function buildEOverrunBlock(absPath: string, seed: number): { size: number; sha256: string } {
  const bf = new BodyFile(absPath);
  bf.entry(
    EntryMarker.RecordHeader,
    Buffer.from(JSON.stringify({ format: 'drec-body-v1', e: 'entry-beyond-end', seed }), 'utf8'),
  );
  writeBlobEntry(bf, 128 * 1024, makePattern(seed));
  // DiagBlob header claims 32 MiB of payload; the whole record is ~4 MiB.
  const lying = Buffer.alloc(6);
  lying.writeUInt16BE(EntryMarker.DiagBlob, 0);
  lying.writeUInt32BE(0x02000000, 2); // 33,554,432
  bf.write(lying);
  bf.write(Buffer.alloc(32, 0x77));
  fillRawToSize(bf, E_BLOCK_BODY_BYTES, seed + 0x200);
  return bf.finish();
}

/**
 * Generate the E scenario tree under `eDir`: 64 near-4 MiB blocks (56 good,
 * 4 unknown-marker, 4 entry-beyond-end) plus 9 small same-connection
 * follow-up records.
 */
export function generateEFixtures(eDir: string): EManifest {
  fs.rmSync(eDir, { recursive: true, force: true });
  fs.mkdirSync(eDir, { recursive: true });

  const blocks: EBlockSpec[] = [];
  const addBlock = (b: EBlockSpec): void => {
    blocks.push(b);
  };

  for (let i = 0; i < E_GOOD_COUNT; i += 1) {
    const deviceId = `e-good-${String(i).padStart(2, '0')}`;
    const rel = path.join('blocks', 'good', `${deviceId}__block.drec`);
    const abs = path.join(eDir, rel);
    const seed = 0xe000 + i;
    const r = buildExactValidRecord(abs, E_BLOCK_BODY_BYTES, deviceId, 'block', seed, E_BLOB_PAYLOAD);
    addBlock({
      index: i,
      kind: 'good',
      streamId: 1000 + i,
      deviceId,
      recordId: 'block',
      file: rel,
      size: r.size,
      sha256: r.sha256,
      seed,
    });
  }

  for (let j = 0; j < E_BAD_MARKER_COUNT; j += 1) {
    const index = E_GOOD_COUNT + j;
    const deviceId = `e-bad-marker-${j}`;
    const rel = path.join('blocks', 'bad', `${deviceId}__block.drec`);
    const abs = path.join(eDir, rel);
    const seed = 0xe100 + j;
    const r = buildEUnknownMarkerBlock(abs, seed);
    addBlock({
      index,
      kind: 'unknown-marker',
      streamId: 1000 + index,
      deviceId,
      recordId: 'block',
      file: rel,
      size: r.size,
      sha256: r.sha256,
      seed,
    });
  }

  for (let j = 0; j < E_BAD_OVERRUN_COUNT; j += 1) {
    const index = E_GOOD_COUNT + E_BAD_MARKER_COUNT + j;
    const deviceId = `e-bad-over-${j}`;
    const rel = path.join('blocks', 'bad', `${deviceId}__block.drec`);
    const abs = path.join(eDir, rel);
    const seed = 0xe200 + j;
    const r = buildEOverrunBlock(abs, seed);
    addBlock({
      index,
      kind: 'entry-beyond-end',
      streamId: 1000 + index,
      deviceId,
      recordId: 'block',
      file: rel,
      size: r.size,
      sha256: r.sha256,
      seed,
    });
  }

  // Small valid follow-up records reusing selected stalled connections:
  // one on the first good connection, one on every bad connection's device.
  const followUps: FixtureEntry[] = [];
  const addFollow = (deviceId: string, recordId: string, rel: string, bytes: number, seed: number): void => {
    const r = buildExactValidRecord(path.join(eDir, rel), bytes, deviceId, recordId, seed, 32 * 1024);
    followUps.push({
      deviceId,
      recordId,
      file: rel,
      size: r.size,
      sha256: r.sha256,
      kind: 'valid-small',
    });
  };
  addFollow('e-good-00', 'e-follow', path.join('follow', 'e-good-00__e-follow.drec'), 128 * 1024, 0xef00);
  for (let j = 0; j < E_BAD_MARKER_COUNT; j += 1) {
    addFollow(`e-bad-marker-${j}`, 'good-after', path.join('follow', `e-bad-marker-${j}__good-after.drec`), 128 * 1024, 0xef10 + j);
  }
  for (let j = 0; j < E_BAD_OVERRUN_COUNT; j += 1) {
    addFollow(`e-bad-over-${j}`, 'good-after', path.join('follow', `e-bad-over-${j}__good-after.drec`), 128 * 1024, 0xef20 + j);
  }

  const manifest: EManifest = {
    format: 'drec-e-fixture-manifest-v1',
    generatedAt: new Date().toISOString(),
    fixtureDir: eDir,
    blockBodyBytes: E_BLOCK_BODY_BYTES,
    stallBodyOffset: E_STALL_BODY_OFFSET,
    framePrefixBytes: E_FRAME_PREFIX_BYTES,
    counts: {
      connections: E_CONNECTION_COUNT,
      good: E_GOOD_COUNT,
      'unknown-marker': E_BAD_MARKER_COUNT,
      'entry-beyond-end': E_BAD_OVERRUN_COUNT,
    },
    blocks,
    followUps,
  };
  fs.writeFileSync(path.join(eDir, 'e-manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  return manifest;
}

const MiB = 1024 * 1024;

/** Deterministic PRNG so fixtures are reproducible byte-for-byte. */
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

/**
 * Streaming body writer: every byte written is also fed to sha256, and the
 * file position is tracked explicitly so writes never depend on fd offsets.
 */
class BodyFile {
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

  entry(marker: EntryMarker | number, payload: Buffer): void {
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

/** Deterministic 64 KiB content pattern for one seed. */
function makePattern(seed: number): Buffer {
  const pattern = Buffer.alloc(64 * 1024);
  const rnd = mulberry32(seed);
  for (let i = 0; i < pattern.length; i += 1) {
    pattern[i] = rnd() * 256;
  }
  return pattern;
}

/** Write one DIAG_BLOB entry whose payload is the repeating pattern. */
function writeBlobEntry(bf: BodyFile, payloadLength: number, pattern: Buffer): void {
  const header = Buffer.alloc(6);
  header.writeUInt16BE(EntryMarker.DiagBlob, 0);
  header.writeUInt32BE(payloadLength >>> 0, 2);
  bf.write(header);
  let off = 0;
  while (off < payloadLength) {
    const n = Math.min(pattern.length, payloadLength - off);
    bf.write(pattern.subarray(0, n));
    off += n;
  }
}

/**
 * Build a fully valid DREC body of EXACTLY targetSize bytes:
 * RECORD_HEADER entry + N DIAG_BLOB entries + RECORD_FOOTER entry.
 * `blockPayload` is the payload size of each full DIAG_BLOB entry (the
 * headline 80 MiB fixtures use 1 MiB; the E scenario uses 64 KiB so entry
 * boundaries are fine-grained mid-block).
 */
function buildExactValidRecord(
  absPath: string,
  targetSize: number,
  deviceId: string,
  recordId: string,
  seed: number,
  blockPayload: number = 1024 * 1024,
): { size: number; sha256: string } {
  const bf = new BodyFile(absPath);
  const headerPayload = Buffer.from(
    JSON.stringify({
      format: 'drec-body-v1',
      deviceId,
      recordId,
      kind: 'diagnostic-archive',
      createdAt: '2026-12-09T00:00:00Z',
      generator: 'drec-fixture-generator',
    }),
    'utf8',
  );
  bf.entry(EntryMarker.RecordHeader, headerPayload);

  const footerPayload = Buffer.alloc(32);
  footerPayload.writeUInt32BE(0x44524543, 0); // 'DREC'
  footerPayload.writeUInt32BE(seed >>> 0, 4);
  bf.entry(EntryMarker.RecordFooter, footerPayload);

  const headerEntrySize = 6 + headerPayload.length;
  const footerEntrySize = 6 + footerPayload.length;
  let bulk = targetSize - headerEntrySize - footerEntrySize;
  if (bulk < 6) throw new Error(`targetSize ${targetSize} too small for entries`);

  const pattern = makePattern(seed);
  const BLOCK_PAYLOAD = blockPayload;
  const BLOCK_ENTRY = BLOCK_PAYLOAD + 6;
  let fullBlocks = Math.floor(bulk / BLOCK_ENTRY);
  let remainder = bulk - fullBlocks * BLOCK_ENTRY;

  // Guarantee room for a final entry header; absorb a tiny remainder by
  // enlarging the last partial blob.
  if (remainder < 6) {
    if (fullBlocks === 0) throw new Error('cannot fit any bulk entry');
    fullBlocks -= 1;
    remainder += BLOCK_ENTRY;
  }

  for (let i = 0; i < fullBlocks; i += 1) {
    writeBlobEntry(bf, BLOCK_PAYLOAD, pattern);
  }
  if (remainder > 0) {
    const lastPayload = remainder - 6;
    if (lastPayload < 0) throw new Error(`bad remainder ${remainder}`);
    writeBlobEntry(bf, lastPayload, pattern);
  }

  const result = bf.finish();
  if (result.size !== targetSize) {
    throw new Error(`fixture size mismatch for ${absPath}: ${result.size} != ${targetSize}`);
  }
  return result;
}

/** Fixture whose body contains an unrecognized entry marker. */
function buildUnknownMarkerFixture(absPath: string): { size: number; sha256: string } {
  const bf = new BodyFile(absPath);
  bf.entry(EntryMarker.RecordHeader, Buffer.from('{"format":"drec-body-v1","fault":"unknown-marker"}', 'utf8'));

  const badPayload = Buffer.alloc(32, 0x5a);
  const badHeader = Buffer.alloc(6);
  badHeader.writeUInt16BE(0xbEEF, 0); // unrecognized marker
  badHeader.writeUInt32BE(badPayload.length, 2);
  bf.write(badHeader);
  bf.write(badPayload);

  for (let i = 0; i < 4; i += 1) {
    bf.entry(EntryMarker.DiagBlob, Buffer.alloc(4096, i & 0xff));
  }
  bf.entry(EntryMarker.RecordFooter, Buffer.alloc(16, 0x0f));
  return bf.finish();
}

/** Fixture whose known-marker entry declares payload past record end. */
function buildOverrunFixture(absPath: string): { size: number; sha256: string } {
  const bf = new BodyFile(absPath);
  bf.entry(EntryMarker.RecordHeader, Buffer.from('{"format":"drec-body-v1","fault":"entry-beyond-end"}', 'utf8'));

  // DIAG_BLOB header claims 64 KiB of payload; only 32 bytes exist before
  // the file ends (and the BEGIN declared length is this file's size).
  const lyingHeader = Buffer.alloc(6);
  lyingHeader.writeUInt16BE(EntryMarker.DiagBlob, 0);
  lyingHeader.writeUInt32BE(0x00010000, 2); // 65536
  bf.write(lyingHeader);
  bf.write(Buffer.alloc(32, 0x77));
  return bf.finish();
}

export function generateFixtures(fixtureDir: string): FixtureManifest {
  fs.rmSync(fixtureDir, { recursive: true, force: true });
  fs.mkdirSync(fixtureDir, { recursive: true });

  const fixtures: FixtureEntry[] = [];
  const add = (e: FixtureEntry): void => {
    fixtures.push(e);
  };

  // The headline load: three controllers, each one exactly 80 MiB record.
  const bigSpecs = [
    { deviceId: 'ctrl-1', seed: 0x1001 },
    { deviceId: 'ctrl-2', seed: 0x2002 },
    { deviceId: 'ctrl-3', seed: 0x3003 },
  ];
  for (const spec of bigSpecs) {
    const rel = path.join('big', `${spec.deviceId}__diag-main.drec`);
    const abs = path.join(fixtureDir, rel);
    const r = buildExactValidRecord(abs, 80 * MiB, spec.deviceId, 'diag-main', spec.seed);
    add({
      deviceId: spec.deviceId,
      recordId: 'diag-main',
      file: rel,
      size: r.size,
      sha256: r.sha256,
      kind: 'big',
    });
  }

  // Small valid records used by the isolation/disconnect scenarios.
  const smallSpecs: Array<{
    deviceId: string;
    recordId: string;
    rel: string;
    bytes: number;
    seed: number;
    kind: FixtureKind;
  }> = [
    { deviceId: 'dev-ok-a', recordId: 'rec-good-a', rel: path.join('small', 'good-a.drec'), bytes: 256 * 1024, seed: 11, kind: 'valid-small' },
    { deviceId: 'dev-bad', recordId: 'rec-good-after', rel: path.join('small', 'good-after.drec'), bytes: 128 * 1024, seed: 22, kind: 'valid-small' },
    { deviceId: 'dev-disc', recordId: 'rec-before', rel: path.join('small', 'good-before.drec'), bytes: 128 * 1024, seed: 33, kind: 'valid-small' },
    { deviceId: 'dev-frag', recordId: 'rec-frag', rel: path.join('small', 'frag.drec'), bytes: 64 * 1024, seed: 44, kind: 'valid-small' },
  ];
  for (const s of smallSpecs) {
    const r = buildExactValidRecord(path.join(fixtureDir, s.rel), s.bytes, s.deviceId, s.recordId, s.seed);
    add({ deviceId: s.deviceId, recordId: s.recordId, file: s.rel, size: r.size, sha256: r.sha256, kind: s.kind });
  }

  // Fault fixtures.
  const um = buildUnknownMarkerFixture(path.join(fixtureDir, 'fault', 'unknown-marker.drec'));
  add({
    deviceId: 'dev-bad',
    recordId: 'rec-unknown-marker',
    file: path.join('fault', 'unknown-marker.drec'),
    size: um.size,
    sha256: um.sha256,
    kind: 'fault-unknown-marker',
  });

  const ov = buildOverrunFixture(path.join(fixtureDir, 'fault', 'overrun.drec'));
  add({
    deviceId: 'dev-over',
    recordId: 'rec-overrun',
    file: path.join('fault', 'overrun.drec'),
    size: ov.size,
    sha256: ov.sha256,
    kind: 'fault-overrun',
  });

  // Truncated upload: complete valid 1 MiB source, uploader sends half and
  // marks END at the sent offset (which disagrees with BEGIN declared size).
  const tr = buildExactValidRecord(path.join(fixtureDir, 'fault', 'trunc-source.drec'), MiB, 'dev-trunc', 'rec-truncated', 55);
  add({
    deviceId: 'dev-trunc',
    recordId: 'rec-truncated',
    file: path.join('fault', 'trunc-source.drec'),
    size: tr.size,
    sha256: tr.sha256,
    kind: 'truncatable',
    sendLimit: Math.floor(tr.size / 2),
  });

  // Slow device: 5 MiB source, only first 2 MiB sent, no END, connection held.
  const slow = buildExactValidRecord(path.join(fixtureDir, 'slow', 'slow-source.drec'), 5 * MiB, 'dev-slow', 'rec-slow', 66);
  add({
    deviceId: 'dev-slow',
    recordId: 'rec-slow',
    file: path.join('slow', 'slow-source.drec'),
    size: slow.size,
    sha256: slow.sha256,
    kind: 'slow-partial',
    sendLimit: 2 * MiB,
  });

  // Disconnect-half record on a dedicated connection.
  const half = buildExactValidRecord(path.join(fixtureDir, 'fault', 'half-source.drec'), MiB, 'dev-disc', 'rec-half', 77);
  add({
    deviceId: 'dev-disc',
    recordId: 'rec-half',
    file: path.join('fault', 'half-source.drec'),
    size: half.size,
    sha256: half.sha256,
    kind: 'disconnect-half',
    sendLimit: 300 * 1024,
  });

  const e = generateEFixtures(path.join(fixtureDir, 'e'));

  const manifest: FixtureManifest = {
    format: 'drec-fixture-manifest-v1',
    generatedAt: new Date().toISOString(),
    fixtureDir,
    targetBigBytes: 80 * MiB,
    fixtures,
    e,
  };
  fs.writeFileSync(
    path.join(fixtureDir, 'manifest.json'),
    `${JSON.stringify(manifest, null, 2)}\n`,
    'utf8',
  );
  return manifest;
}

// CLI: node dist/test/generate-fixtures.js [fixtureDir]
if (require.main === module) {
  const outDir = process.argv[2] ?? path.resolve(process.cwd(), '.run', 'fixtures');
  const manifest = generateFixtures(outDir);
  const totalBytes = manifest.fixtures.reduce((a, f) => a + f.size, 0);
  process.stdout.write(
    `Generated ${manifest.fixtures.length} fixtures (${(totalBytes / MiB).toFixed(1)} MiB) under ${outDir}\n`,
  );
  for (const f of manifest.fixtures) {
    process.stdout.write(
      `  ${f.deviceId}/${f.recordId} ${f.size} bytes sha256=${f.sha256.slice(0, 24)}… [${f.kind}]\n`,
    );
  }
}
