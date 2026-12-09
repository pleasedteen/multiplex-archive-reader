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

import { EntryMarker, MAX_FRAME_LEN } from '../src/protocol';

export type FixtureKind =
  | 'big'
  | 'valid-small'
  | 'fault-unknown-marker'
  | 'fault-overrun'
  | 'truncatable'
  | 'slow-partial'
  | 'disconnect-half'
  | 'tail-bad-block'
  | 'tail-good-block'
  | 'tail-next'
  | 'tail-sibling';

const MiB = 1024 * 1024;

/* ------------------------------------------------------------------ */
/* 64-connection withheld-tail load scenario geometry                   */
/* ------------------------------------------------------------------ */

/** Number of simultaneous upload connections in the E retest. */
export const TAIL64_CONNECTIONS = 64;
/** Cohort that gets the withheld tail supplemented and continues. */
export const TAIL64_FILL_COUNT = 32;
/** Cohort disconnected mid-block while waiting. */
export const TAIL64_DROP_COUNT = TAIL64_CONNECTIONS - TAIL64_FILL_COUNT;
/** Every connection must have emitted at least this many wire bytes. */
export const TAIL64_MIN_WIRE_BYTES = 3.5 * MiB;
/** Short tail withheld from the near-4 MiB transport block (frame bytes). */
export const TAIL64_WITHHELD_TAIL = 512;
/** frameLen of the giant block: the 4 MiB protocol cap minus a small margin. */
export const TAIL64_FRAME_LEN = MAX_FRAME_LEN - 256;
/** Record-body bytes carried by the giant DATA frame (frameLen - type - streamId). */
export const TAIL64_GIANT_BODY = TAIL64_FRAME_LEN - 1 - 4;
/**
 * Leading body region sent as a handful of COMPLETE DATA frames before the
 * giant parked block. The receiver's progress counter must account exactly
 * these bytes (complete blocks only), never the incomplete giant prefix.
 */
export const TAIL64_PREFIX_BYTES = 2 * MiB;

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
}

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
 */
function buildExactValidRecord(
  absPath: string,
  targetSize: number,
  deviceId: string,
  recordId: string,
  seed: number,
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
  const BLOCK_PAYLOAD = 1024 * 1024; // 1 MiB blob payload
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

/**
 * Build the composite source body for one E-scenario parked connection.
 *
 * Layout (exact):
 *   [RecordHeader entry][DiagBlob entry ending at TAIL64_PREFIX_BYTES]
 *   [giant region, exactly TAIL64_GIANT_BODY bytes]
 *       first 6 bytes = the giant block's entry header
 *       bad=true  -> marker 0xBEEF (unknown-marker) at the very start of the
 *                    not-yet-complete near-4 MiB transport block;
 *       bad=false -> known DiagBlob header whose payload ends exactly at EOF.
 *
 * The E uploader sends the prefix region as complete DATA frames, then one
 * giant DATA frame carrying the giant region but withholds its short final
 * tail. The unknown-marker header is therefore already inside the received
 * prefix while the block is incomplete.
 */
function buildTailBlockSource(
  absPath: string,
  opts: { bad: boolean; seed: number },
): { size: number; sha256: string } {
  const bf = new BodyFile(absPath);

  const headerPayload = Buffer.from(
    JSON.stringify({
      format: 'drec-body-v1',
      kind: opts.bad ? 'tail64-bad-block' : 'tail64-good-block',
      seed: opts.seed,
      createdAt: '2026-12-09T00:00:00Z',
    }),
    'utf8',
  );
  bf.entry(EntryMarker.RecordHeader, headerPayload);
  const headerEntryLen = 6 + headerPayload.length;

  // Prefix DiagBlob entry whose header+payload lands exactly on PREFIX_BYTES.
  const prefixBlobPayload = TAIL64_PREFIX_BYTES - headerEntryLen - 6;
  if (prefixBlobPayload < 0) throw new Error('tail prefix too small for header entry');
  writeBlobEntry(bf, prefixBlobPayload, makePattern(opts.seed));
  if (bf.pos !== TAIL64_PREFIX_BYTES) {
    throw new Error(`tail prefix layout mismatch: pos=${bf.pos} expected=${TAIL64_PREFIX_BYTES}`);
  }

  // Giant region begins with the entry header the server must inspect early.
  const giantHeader = Buffer.alloc(6);
  const giantPayloadLen = TAIL64_GIANT_BODY - 6;
  if (opts.bad) {
    giantHeader.writeUInt16BE(0xbEEF, 0); // unrecognized marker
    giantHeader.writeUInt32BE(giantPayloadLen >>> 0, 2);
  } else {
    giantHeader.writeUInt16BE(EntryMarker.DiagBlob, 0);
    giantHeader.writeUInt32BE(giantPayloadLen >>> 0, 2);
  }
  bf.write(giantHeader);

  const fillPattern = makePattern(opts.seed + 0x51);
  let off = 0;
  while (off < giantPayloadLen) {
    const n = Math.min(fillPattern.length, giantPayloadLen - off);
    bf.write(fillPattern.subarray(0, n));
    off += n;
  }

  const result = bf.finish();
  const expectedSize = TAIL64_PREFIX_BYTES + TAIL64_GIANT_BODY;
  if (result.size !== expectedSize) {
    throw new Error(`tail block size mismatch for ${absPath}: ${result.size} != ${expectedSize}`);
  }
  return result;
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

  // E scenario: 64-connection withheld near-4 MiB tail-block load. The two
  // block sources are shared templates; the retest assigns per-connection
  // device/record ids. The small records are the same-connection sibling and
  // the errored device's next (valid) record after tail completion.
  const tailBad = buildTailBlockSource(path.join(fixtureDir, 'tail64', 'bad-block.drec'), {
    bad: true,
    seed: 0xa17e,
  });
  add({
    deviceId: 'tail64-bad',
    recordId: 'parked-bad-block',
    file: path.join('tail64', 'bad-block.drec'),
    size: tailBad.size,
    sha256: tailBad.sha256,
    kind: 'tail-bad-block',
  });

  const tailGood = buildTailBlockSource(path.join(fixtureDir, 'tail64', 'good-block.drec'), {
    bad: false,
    seed: 0xb06d,
  });
  add({
    deviceId: 'tail64-good',
    recordId: 'parked-good-block',
    file: path.join('tail64', 'good-block.drec'),
    size: tailGood.size,
    sha256: tailGood.sha256,
    kind: 'tail-good-block',
  });

  const tailNext = buildExactValidRecord(
    path.join(fixtureDir, 'tail64', 'next-good.drec'),
    256 * 1024,
    'tail64-next-device',
    'good-next',
    0xc0de,
  );
  add({
    deviceId: 'tail64-next',
    recordId: 'good-next',
    file: path.join('tail64', 'next-good.drec'),
    size: tailNext.size,
    sha256: tailNext.sha256,
    kind: 'tail-next',
  });

  const tailSibling = buildExactValidRecord(
    path.join(fixtureDir, 'tail64', 'sibling-ok.drec'),
    128 * 1024,
    'tail64-sibling-device',
    'sibling-ok',
    0xd00d,
  );
  add({
    deviceId: 'tail64-sibling',
    recordId: 'sibling-ok',
    file: path.join('tail64', 'sibling-ok.drec'),
    size: tailSibling.size,
    sha256: tailSibling.sha256,
    kind: 'tail-sibling',
  });

  const manifest: FixtureManifest = {
    format: 'drec-fixture-manifest-v1',
    generatedAt: new Date().toISOString(),
    fixtureDir,
    targetBigBytes: 80 * MiB,
    fixtures,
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
