/**
 * One-command retest harness for the DREC archive receiver.
 *
 *   npm run retest   (builds with tsc first; or: ./retest.sh)
 *
 * It generates local fixtures, spawns the single Node server process on
 * ephemeral loopback ports, and exercises every requirement:
 *   U  codec/validator/streaming-decoder fragmentation unit checks
 *   A  3 controllers x 80 MiB interleaved on ONE connection + mid-upload
 *      queries + byte-exact downloads + RSS cap
 *   B  same-connection isolation: unknown marker, overrun, truncation,
 *      byte-at-a-time fragmentation, slow device stall, disconnect
 *   C  dedicated disconnect: pre-committed record stays downloadable
 *   E  64 connections each emitting >=3.5 MiB then parked together on a
 *      near-4 MiB block with a short withheld tail: 32 unknown-marker
 *      blocks fail by record BEFORE tail fill and stay 404; after 补尾 the
 *      sibling record and the errored device's next record download
 *      byte-exact; 32 valid blocks are cut mid-wait ->
 *      connection-closed-incomplete + 404
 *   D  archive layout, registry counts, peak RSS <= 192 MiB, 80 s budget
 *
 * Every assertion prints one `PASS`/`FAIL` line as soon as it completes.
 * Exit code is 0 only when every item passes.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import * as crypto from 'node:crypto';
import { spawn, type ChildProcess } from 'node:child_process';
import { pipeline } from 'node:stream/promises';
import { Readable } from 'node:stream';

import { generateFixtures, type FixtureEntry, type FixtureManifest } from './fixtures';
import {
  TAIL64_CONNECTIONS,
  TAIL64_FILL_COUNT,
  TAIL64_DROP_COUNT,
  TAIL64_MIN_WIRE_BYTES,
  TAIL64_WITHHELD_TAIL,
  TAIL64_FRAME_LEN,
  TAIL64_GIANT_BODY,
  TAIL64_PREFIX_BYTES,
} from './fixtures';
import {
  UploadConnection,
  runInterleaved,
  createGate,
  sendBodyRegion,
  buildParkedDataFrame,
  type RunSpec,
} from './uploader';
import {
  FrameDecoder,
  StreamingFrameDecoder,
  FrameType,
  parseData,
  encodeData,
  EntryMarker,
} from '../src/protocol';
import { EntryStreamValidator } from '../src/validator';

const MiB = 1024 * 1024;
const REPO_ROOT = path.join(__dirname, '..', '..');
const RUN_DIR = process.env.DREC_RUN_DIR ?? path.join(REPO_ROOT, '.run');
const FIXTURE_DIR = path.join(RUN_DIR, 'fixtures');
const DATA_DIR = path.join(RUN_DIR, 'server-data');
const DL_DIR = path.join(RUN_DIR, 'downloads');
const LOG_FILE = path.join(RUN_DIR, 'server.log');
const RESULT_FILE = path.join(RUN_DIR, 'result.json');

const RSS_LIMIT_BYTES = 192 * MiB;
const BUDGET_MS = 80_000;

const AVAILABLE = new Set(['available']);
const TERMINAL = new Set(['available', 'failed']);
const FAILED = new Set(['failed']);

const t0 = Date.now();
const elapsedSec = (): string => ((Date.now() - t0) / 1000).toFixed(1);
const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

interface ItemResult {
  id: string;
  name: string;
  ok: boolean;
  detail: string;
  atSec: number;
}

const items: ItemResult[] = [];
let passCount = 0;
let failCount = 0;

function check(id: string, name: string, ok: boolean, detail = ''): boolean {
  const item: ItemResult = { id, name, ok: !!ok, detail, atSec: (Date.now() - t0) / 1000 };
  items.push(item);
  if (ok) passCount += 1;
  else failCount += 1;
  const head = ok ? 'PASS' : 'FAIL';
  process.stdout.write(
    `${head}  ${id.padEnd(14)} ${name}${detail ? `  — ${detail}` : ''}  [${elapsedSec()}s]\n`,
  );
  return !!ok;
}

async function runSection(id: string, name: string, fn: () => Promise<void>): Promise<void> {
  process.stdout.write(`\n── ${id} ${name} [${elapsedSec()}s] ─────────────────────────\n`);
  try {
    await fn();
  } catch (err) {
    check(`EXC-${id}`, `场景 ${id} 执行抛出异常`, false, (err as Error).stack ?? String(err));
  }
}

/* ---------------- HTTP helpers ---------------- */

let BASE = '';
let tcpPortGlobal = 0;

async function getRecord(device: string, record: string): Promise<{ status: number; json: any }> {
  const url = `${BASE}/api/record?device=${encodeURIComponent(device)}&record=${encodeURIComponent(record)}`;
  const res = await fetch(url);
  let json: any = null;
  try {
    json = await res.json();
  } catch {
    /* non-json error body */
  }
  return { status: res.status, json };
}

async function apiJson(urlPath: string): Promise<any> {
  const res = await fetch(`${BASE}${urlPath}`);
  return res.json();
}

async function waitStatus(
  device: string,
  record: string,
  want: ReadonlySet<string>,
  timeoutMs: number,
): Promise<any> {
  const deadline = Date.now() + timeoutMs;
  let last: unknown = null;
  while (Date.now() < deadline) {
    const q = await getRecord(device, record);
    last = q;
    if (q.status === 200 && want.has(q.json.status)) return q.json;
    await sleep(150);
  }
  throw new Error(
    `waitStatus ${device}/${record} want=[${[...want].join(',')}] timed out; last=${JSON.stringify(last)}`,
  );
}

function hashFile(file: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const rs = fs.createReadStream(file);
    rs.on('data', (chunk) => hash.update(chunk));
    rs.on('end', () => resolve(hash.digest('hex')));
    rs.on('error', reject);
  });
}

async function downloadToFile(
  device: string,
  record: string,
  dest: string,
): Promise<{ httpStatus: number; size?: number; sha256?: string; json?: any }> {
  const url = `${BASE}/api/download?device=${encodeURIComponent(device)}&record=${encodeURIComponent(record)}`;
  const res = await fetch(url);
  if (res.status !== 200) {
    const json = await res.json().catch(() => null);
    return { httpStatus: res.status, json };
  }
  await fs.promises.mkdir(path.dirname(dest), { recursive: true });
  await pipeline(Readable.fromWeb(res.body as unknown as Parameters<typeof Readable.fromWeb>[0]), fs.createWriteStream(dest));
  const stat = fs.statSync(dest);
  const sha256 = await hashFile(dest);
  return { httpStatus: 200, size: stat.size, sha256 };
}

async function verifyDownload(f: FixtureEntry, checkId: string): Promise<boolean> {
  const dest = path.join(DL_DIR, `${f.deviceId}__${f.recordId}.bin`);
  const r = await downloadToFile(f.deviceId, f.recordId, dest);
  const ok =
    r.httpStatus === 200 && r.size === f.size && r.sha256 === f.sha256;
  return check(
    checkId,
    `下载 ${f.deviceId}/${f.recordId} 与打包前正文逐字节一致 (sha256)`,
    ok,
    ok
      ? `bytes=${r.size} sha256=${(r.sha256 ?? '').slice(0, 24)}…`
      : `http=${r.httpStatus} size=${r.size} sha=${r.sha256 ?? '-'} json=${JSON.stringify(r.json ?? {})}`,
  );
}

async function expectFailedDownload(device: string, record: string, checkId: string, reason: string): Promise<void> {
  const r = await downloadToFile(device, record, path.join(DL_DIR, `forbidden-${device}__${record}.bin`));
  check(
    checkId,
    `失败记录 ${device}/${record} 正文始终不可下载`,
    r.httpStatus === 404 && r.json?.error === 'record-failed' && r.json?.reason === reason,
    `http=${r.httpStatus} error=${r.json?.error} reason=${r.json?.reason ?? '-'}`,
  );
}

/* ---------------- /proc memory sampling ---------------- */

interface MemorySampler {
  stop: () => { rssPeakBytes: number; hwmBytes: number };
}

function startMemorySampler(pid: number): MemorySampler {
  let rssPeakKb = 0;
  const timer = setInterval(() => {
    try {
      const text = fs.readFileSync(`/proc/${pid}/status`, 'utf8');
      const m = /^VmRSS:\s+(\d+)\s+kB/m.exec(text);
      if (m) rssPeakKb = Math.max(rssPeakKb, Number(m[1]));
    } catch {
      /* process may have exited */
    }
  }, 100);
  return {
    stop() {
      clearInterval(timer);
      let hwmKb = rssPeakKb;
      try {
        const text = fs.readFileSync(`/proc/${pid}/status`, 'utf8');
        const m = /^VmHWM:\s+(\d+)\s+kB/m.exec(text);
        if (m) hwmKb = Math.max(hwmKb, Number(m[1]));
      } catch {
        /* ignore */
      }
      return { rssPeakBytes: rssPeakKb * 1024, hwmBytes: hwmKb * 1024 };
    },
  };
}

/* ---------------- server lifecycle ---------------- */

function startServer(): Promise<{ tcpPort: number; httpPort: number; child: ChildProcess }> {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const logStream = fs.createWriteStream(LOG_FILE, { flags: 'w' });
  const child = spawn(
    process.execPath,
    [path.join(REPO_ROOT, 'dist', 'src', 'server.js'), `--tcp-port=0`, `--http-port=0`, `--data-dir=${DATA_DIR}`],
    { cwd: REPO_ROOT, stdio: ['ignore', 'pipe', 'pipe'] },
  );
  child.stdout?.on('data', (chunk: Buffer) => logStream.write(chunk));
  child.stderr?.on('data', (chunk: Buffer) => logStream.write(chunk));

  return new Promise((resolve, reject) => {
    let lineBuf = '';
    const timer = setTimeout(() => reject(new Error('server ready line timeout (see server.log)')), 25_000);
    child.stdout?.on('data', (chunk: Buffer) => {
      lineBuf += chunk.toString('utf8');
      let idx: number;
      while ((idx = lineBuf.indexOf('\n')) >= 0) {
        const line = lineBuf.slice(0, idx).trim();
        lineBuf = lineBuf.slice(idx + 1);
        if (line.startsWith('{') && line.includes('"event":"ready"')) {
          try {
            const j = JSON.parse(line);
            clearTimeout(timer);
            resolve({ tcpPort: j.tcpPort, httpPort: j.httpPort, child });
          } catch (err) {
            reject(new Error(`bad ready JSON: ${line} (${(err as Error).message})`));
          }
        }
      }
    });
    child.on('exit', (code, signal) => {
      clearTimeout(timer);
      reject(new Error(`server exited before ready: code=${code} signal=${signal}; see ${LOG_FILE}`));
    });
  });
}

async function stopServer(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return;
  child.kill('SIGTERM');
  await new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch {
        /* ignore */
      }
      resolve();
    }, 4000);
    child.once('exit', () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

/* ---------------- U: in-process codec/validator checks ---------------- */

function entryFrame(marker: number, payload: Buffer): Buffer {
  const h = Buffer.alloc(6);
  h.writeUInt16BE(marker, 0);
  h.writeUInt32BE(payload.length >>> 0, 2);
  return Buffer.concat([h, payload]);
}

function runUnitChecks(): void {
  process.stdout.write(`\n── U 编解码与条目校验器碎片单元检查 [${elapsedSec()}s] ──────────\n`);

  // U1: byte-by-byte frame decoding of a DATA frame built by the real encoder.
  const frame = encodeData(4242, Buffer.from('half-block-body-payload', 'utf8'));
  const decoder = new FrameDecoder();
  const decoded: Array<{ type: number; streamId: number; chunk: Buffer }> = [];
  for (let i = 0; i < frame.length; i += 1) {
    decoder.feed(Buffer.from([frame[i]]), (f) => {
      const p = parseData(f.payload);
      decoded.push({ type: f.type, streamId: p.streamId, chunk: Buffer.from(p.chunk) });
    });
  }
  check(
    'U1',
    '传输帧逐字节到达(半个传输块)时帧解码器仍完整还原并归属 streamId',
    decoded.length === 1 &&
      decoded[0].type === FrameType.Data &&
      decoded[0].streamId === 4242 &&
      decoded[0].chunk.toString('utf8') === 'half-block-body-payload',
    `frames=${decoded.length} buffered=${decoder.bufferedBytes}`,
  );

  // U2: valid three-entry body fed one byte at a time.
  const validBody = Buffer.concat([
    entryFrame(EntryMarker.RecordHeader, Buffer.from('{"ok":true}', 'utf8')),
    entryFrame(EntryMarker.DiagBlob, Buffer.alloc(100, 7)),
    entryFrame(EntryMarker.RecordFooter, Buffer.alloc(4, 1)),
  ]);
  const vOk = new EntryStreamValidator(validBody.length);
  for (let i = 0; i < validBody.length; i += 1) vOk.feed(validBody.subarray(i, i + 1));
  const errOk = vOk.finalize();
  check(
    'U2',
    '条目流逐字节到达(半个条目)时校验器完整验收',
    errOk === null && vOk.entryCount === 3 && vOk.pos === validBody.length,
    `entries=${vOk.entryCount} pos=${vOk.pos}/${validBody.length} err=${JSON.stringify(errOk)}`,
  );

  // U3: overrun entry detected under 1-byte feeding.
  const overBody = Buffer.concat([
    entryFrame(EntryMarker.RecordHeader, Buffer.from('{}', 'utf8')),
    Buffer.from([0x00, EntryMarker.DiagBlob & 0xff, 0x00, 0x01, 0x00, 0x00]), // marker 0x0002, len 65536
    Buffer.alloc(10, 0x77),
  ]);
  const vOver = new EntryStreamValidator(overBody.length);
  for (let i = 0; i < overBody.length; i += 1) vOver.feed(overBody.subarray(i, i + 1));
  check(
    'U3',
    '逐字节碎片下仍能检出条目声明内容超出记录末尾',
    vOver.error?.code === 'entry-beyond-end',
    vOver.error?.message ?? 'no error',
  );

  // U4: unknown marker detected under 1-byte feeding.
  const badBody = Buffer.concat([
    entryFrame(EntryMarker.RecordHeader, Buffer.from('{}', 'utf8')),
    entryFrame(0xbEEF, Buffer.alloc(8)),
  ]);
  const vBad = new EntryStreamValidator(badBody.length);
  for (let i = 0; i < badBody.length; i += 1) vBad.feed(badBody.subarray(i, i + 1));
  check('U4', '逐字节碎片下仍能识别无法识别的条目标记', vBad.error?.code === 'unknown-marker', vBad.error?.message ?? 'no error');

  // U5: a near-4 MiB-class DATA frame with its short tail withheld streams the
  // received prefix to the validator, which must flag the unknown marker in
  // the entry header BEFORE the frame completes; the decoder must not emit
  // onDataEnd while the tail is missing.
  {
    const uhPayload = Buffer.from('{"ok":true}', 'utf8');
    const uh = Buffer.alloc(6 + uhPayload.length);
    uh.writeUInt16BE(EntryMarker.RecordHeader, 0);
    uh.writeUInt32BE(uhPayload.length, 2);
    uhPayload.copy(uh, 6);
    const umh = Buffer.alloc(6);
    umh.writeUInt16BE(0xbEEF, 0);
    umh.writeUInt32BE(4 * MiB >>> 0, 2);
    const bigBody = Buffer.concat([uh, umh, Buffer.alloc(256 * 1024, 0x5a)]);
    const bigFrame = encodeData(777, bigBody);
    const withhold = 64;
    const bigPrefix = bigFrame.subarray(0, bigFrame.length - withhold);
    const bigTail = Buffer.from(bigFrame.subarray(bigFrame.length - withhold));

    const vEarly = new EntryStreamValidator(bigBody.length + 4 * MiB);
    let earlyId = -1;
    let earlyBodyBytes = 0;
    let ends = 0;
    const dec = new StreamingFrameDecoder(
      {
        onDataStart: (sid) => {
          earlyId = sid;
        },
        onDataBody: (c) => {
          earlyBodyBytes += c.length;
          vEarly.feed(c);
        },
        onDataEnd: () => {
          ends += 1;
        },
      },
      {
        onControlFrame: () => {
          throw new Error('U5: no control frame expected inside a DATA frame test');
        },
      },
    );
    let off = 0;
    while (off < bigPrefix.length) {
      const n = Math.min(bigPrefix.length - off, 1 + ((off * 37) % 5000));
      dec.feed(bigPrefix.subarray(off, off + n));
      off += n;
    }
    const codeBeforeTail = vEarly.error?.code ?? null;
    const endsBeforeTail = ends;
    dec.feed(bigTail);
    check(
      'U5',
      '近 4MiB 传输块扣留短尾时：前缀中的未知标记头在补尾前即判 unknown-marker，且帧末回调只在补尾后发生',
      earlyId === 777 &&
        codeBeforeTail === 'unknown-marker' &&
        endsBeforeTail === 0 &&
        ends === 1 &&
        earlyBodyBytes === bigBody.length,
      `streamId=${earlyId} earlyCode=${codeBeforeTail} endsBeforeTail=${endsBeforeTail} body=${earlyBodyBytes}/${bigBody.length}`,
    );
  }

  // U6: byte-by-byte streaming decode of a normal DATA frame reassembles the
  // stream id and exact body and fires onDataEnd exactly once.
  {
    const body = Buffer.from('streaming-decoder-body', 'utf8');
    const frame = encodeData(888, body);
    let gotId = -1;
    const parts: Buffer[] = [];
    let ends = 0;
    const dec = new StreamingFrameDecoder(
      {
        onDataStart: (sid) => {
          gotId = sid;
        },
        onDataBody: (c) => {
          parts.push(Buffer.from(c));
        },
        onDataEnd: () => {
          ends += 1;
        },
      },
      { onControlFrame: () => undefined },
    );
    for (let i = 0; i < frame.length; i += 1) dec.feed(Buffer.from([frame[i]]));
    const gotBody = Buffer.concat(parts);
    check(
      'U6',
      '流式帧解码器逐字节到达时完整还原 DATA streamId/正文且 onDataEnd 恰一次',
      gotId === 888 && gotBody.toString('utf8') === body.toString('utf8') && ends === 1,
      `id=${gotId} body=${gotBody.length}/${body.length} ends=${ends}`,
    );
  }
}

/* ---------------- scenarios ---------------- */

async function runScenarioA(manifest: FixtureManifest): Promise<void> {
  const big = manifest.fixtures.filter((f) => f.kind === 'big');
  check(
    'A0',
    '本地夹具包含三台设备各一份恰好 80 MiB 的有效记录',
    big.length === 3 && big.every((f) => f.size === 80 * MiB),
    big.map((f) => `${f.deviceId}=${f.size}B`).join(' '),
  );

  const conn = new UploadConnection(tcpPortGlobal);
  await conn.ready();
  await conn.sendHello([1, 4096]);

  const gate = createGate();
  const midpoint = createGate();
  const specs: RunSpec[] = big.map((f, i) => ({
    ...f,
    file: path.join(FIXTURE_DIR, f.file),
    streamId: 101 + i,
  }));
  const uploadStart = Date.now();
  const uploadPromise = runInterleaved(conn, {
    specs,
    chaos: [1, 8192],
    readChunk: [16 * 1024, 256 * 1024],
    barrierPerStream: 40 * MiB,
    gate,
    onBarrier: () => midpoint.resolve(),
  });
  // Attach a handler now so a runner failure cannot become an unhandled
  // rejection; the promise is awaited again below to surface the error.
  uploadPromise.catch(() => undefined);

  await Promise.race([midpoint.promise, uploadPromise]);
  const midQueries = await Promise.all(specs.map((s) => getRecord(s.deviceId, s.recordId)));
  const midOk = midQueries.every(
    (q) => q.status === 200 && q.json.status === 'receiving' && q.json.receivedBytes >= 35 * MiB,
  );
  check(
    'A1',
    '上传中途经另一条 HTTP 连接按设备+记录查询: 三份均 receiving 且已有约 40MiB 进度',
    midOk,
    midQueries.map((q, i) => `${specs[i].deviceId}:${q.json?.status}/${q.json?.receivedBytes ?? '?'}B`).join(' '),
  );

  const partial = await fetch(`${BASE}/api/download?device=ctrl-1&record=diag-main`);
  check('A2', '未收齐记录的下载请求被拒绝 (HTTP 409)', partial.status === 409, `status=${partial.status}`);

  const missing = await getRecord('ctrl-missing', 'no-such-record');
  check('A3', '查询不存在的设备/记录返回 404', missing.status === 404, `status=${missing.status}`);

  gate.resolve();
  const handles = await uploadPromise;
  const uploadMs = Date.now() - uploadStart;
  check(
    'A4',
    '同一条连接上三轮交错上传完成并为每份记录发送 END 结束位置',
    handles.length === 3 && handles.every((h) => h.sent === h.spec.size),
    `上传+碎片写出耗时 ${(uploadMs / 1000).toFixed(1)}s`,
  );

  const finals = await Promise.all(
    specs.map((s) => waitStatus(s.deviceId, s.recordId, TERMINAL, 120_000)),
  );
  const byKey = new Map(manifest.fixtures.map((f) => [`${f.deviceId}/${f.recordId}`, f]));
  const allAvailable = finals.every(
    (r) =>
      r.status === 'available' &&
      r.size === r.declaredLength &&
      r.sha256 === byKey.get(`${r.deviceId}/${r.recordId}`)?.sha256,
  );
  check(
    'A5',
    '三份 80 MiB 记录全部收齐、条目结构与 sha256 验收通过后才 available',
    allAvailable,
    finals.map((r) => `${r.deviceId}/${r.recordId}=${r.status}${r.reason ? `:${r.reason}` : `/${r.size}B`}`).join(' '),
  );

  for (const f of big) {
    await verifyDownload(f, `A6-${f.deviceId}`);
  }

  const listCtrl2 = await apiJson('/api/records?device=ctrl-2');
  check(
    'A7',
    '按设备过滤查询只返回 ctrl-2 的记录',
    Array.isArray(listCtrl2.records) &&
      listCtrl2.records.length === 1 &&
      listCtrl2.records[0].deviceId === 'ctrl-2' &&
      listCtrl2.records[0].recordId === 'diag-main',
    `count=${listCtrl2.records?.length}`,
  );

  await conn.close();
}

async function runScenarioB(manifest: FixtureManifest): Promise<void> {
  const byKey = new Map(
    manifest.fixtures.map((f) => [`${f.deviceId}/${f.recordId}`, { ...f, file: path.join(FIXTURE_DIR, f.file) }]),
  );
  const get = (d: string, r: string): FixtureEntry => {
    const f = byKey.get(`${d}/${r}`);
    if (!f) throw new Error(`missing fixture ${d}/${r}`);
    return f;
  };

  const conn = new UploadConnection(tcpPortGlobal);
  await conn.ready();
  await conn.sendHello([1, 4096]);

  // Phase B1: a valid record and an unknown-marker record interleaved.
  const goodA = get('dev-ok-a', 'rec-good-a');
  const badMarker = get('dev-bad', 'rec-unknown-marker');
  await runInterleaved(conn, {
    specs: [
      { ...goodA, streamId: 201 },
      { ...badMarker, streamId: 202 },
    ],
    chaos: [1, 4096],
    readChunk: [4096, 65536],
  });

  const ga = await waitStatus('dev-ok-a', 'rec-good-a', AVAILABLE, 20_000);
  check('B1a', '同连接交错的有效记录 dev-ok-a/rec-good-a 先验收 available', ga.status === 'available', `${ga.status}`);
  const bm = await waitStatus('dev-bad', 'rec-unknown-marker', TERMINAL, 20_000);
  check(
    'B1b',
    '无法识别的条目标记按设备/记录报告 failed (unknown-marker)',
    bm.status === 'failed' && bm.reason === 'unknown-marker',
    `${bm.status}/${bm.reason ?? '-'}`,
  );
  await expectFailedDownload('dev-bad', 'rec-unknown-marker', 'B2', 'unknown-marker');
  await verifyDownload(goodA, 'B3');

  // Phase B2: SAME connection — the errored device's later valid record,
  // plus overrun, truncation and a byte-at-a-time fragmented valid record.
  const goodAfter = get('dev-bad', 'rec-good-after');
  const overrun = get('dev-over', 'rec-overrun');
  const trunc = get('dev-trunc', 'rec-truncated');
  const frag = get('dev-frag', 'rec-frag');
  await runInterleaved(conn, {
    specs: [
      { ...goodAfter, streamId: 203 },
      { ...overrun, streamId: 204 },
      { ...trunc, streamId: 205, sendLimit: trunc.sendLimit },
      { ...frag, streamId: 206, chaos: [1, 1], readChunk: [1, 64] },
    ],
    chaos: [1, 2048],
    readChunk: [8192, 65536],
  });

  const af = await waitStatus('dev-bad', 'rec-good-after', AVAILABLE, 30_000);
  check(
    'B4',
    '出错设备 dev-bad 在同一连接上的后续有效记录 rec-good-after 正常验收',
    af.status === 'available',
    `${af.status}/${af.reason ?? ''}`,
  );
  await verifyDownload(goodAfter, 'B5');

  const ov = await waitStatus('dev-over', 'rec-overrun', TERMINAL, 20_000);
  check(
    'B6',
    '条目声明内容超出本份记录末尾 → failed (entry-beyond-end)',
    ov.status === 'failed' && ov.reason === 'entry-beyond-end',
    `${ov.status}/${ov.reason ?? '-'}`,
  );
  await expectFailedDownload('dev-over', 'rec-overrun', 'B7', 'entry-beyond-end');

  const tr = await waitStatus('dev-trunc', 'rec-truncated', TERMINAL, 20_000);
  check(
    'B8',
    '记录截断 (END 结束位置与 BEGIN 声明长度不符) → failed (length-mismatch)',
    tr.status === 'failed' && tr.reason === 'length-mismatch',
    `${tr.status}/${tr.reason ?? '-'}`,
  );
  await expectFailedDownload('dev-trunc', 'rec-truncated', 'B9', 'length-mismatch');

  const fr = await waitStatus('dev-frag', 'rec-frag', AVAILABLE, 30_000);
  check(
    'B10',
    '帧字节逐字节写出 + 1~64B 条目切片的有效记录仍完整验收',
    fr.status === 'available',
    `${fr.status}/${fr.reason ?? ''}`,
  );
  await verifyDownload(frag, 'B11');

  const listBad = await apiJson('/api/records?device=dev-bad');
  check(
    'B12',
    '按设备查询 dev-bad 同时看到失败的旧记录与可用的后续记录',
    Array.isArray(listBad.records) &&
      listBad.records.length === 2 &&
      listBad.records.some((r: any) => r.recordId === 'rec-unknown-marker' && r.status === 'failed') &&
      listBad.records.some((r: any) => r.recordId === 'rec-good-after' && r.status === 'available'),
    JSON.stringify(listBad.records?.map((r: any) => `${r.recordId}:${r.status}`)),
  );

  // Phase B3: a slow device sends only 2 MiB of 5 MiB and stalls, no END.
  const slow = get('dev-slow', 'rec-slow');
  await runInterleaved(conn, {
    specs: [{ ...slow, streamId: 207, sendLimit: slow.sendLimit }],
    chaos: [1, 4096],
    readChunk: [16 * 1024, 128 * 1024],
    endMode: 'none',
  });
  await sleep(1500);
  const sq = await getRecord('dev-slow', 'rec-slow');
  check(
    'B13',
    '迟迟未发完的设备保持 receiving 且进度正确，不影响其他记录',
    sq.status === 200 &&
      sq.json.status === 'receiving' &&
      sq.json.receivedBytes >= (slow.sendLimit ?? slow.size) - 128 * 1024,
    `status=${sq.json?.status} received=${sq.json?.receivedBytes ?? '?'} / limit=${slow.sendLimit}`,
  );
  const slowDl = await fetch(`${BASE}/api/download?device=dev-slow&record=rec-slow`);
  check('B14', '慢设备未完成记录不可下载 (409)', slowDl.status === 409, `status=${slowDl.status}`);
  await verifyDownload(goodA, 'B15');

  // Phase B4: disconnect the shared connection.
  conn.destroy();
  await sleep(800);
  const sf = await waitStatus('dev-slow', 'rec-slow', FAILED, 10_000);
  check(
    'B16',
    '同一连接上传断开后，未收齐的慢记录报告 failed (connection-closed-incomplete)',
    sf.status === 'failed' && String(sf.reason).includes('connection-closed'),
    `${sf.status}/${sf.reason ?? '-'}`,
  );
  await expectFailedDownload('dev-slow', 'rec-slow', 'B17', 'connection-closed-incomplete');

  // Already validated records on that connection remain downloadable.
  await verifyDownload(goodA, 'B18');
  await verifyDownload(goodAfter, 'B19');
}

async function runScenarioC(manifest: FixtureManifest): Promise<void> {
  const byKey = new Map(
    manifest.fixtures.map((f) => [`${f.deviceId}/${f.recordId}`, { ...f, file: path.join(FIXTURE_DIR, f.file) }]),
  );
  const before = byKey.get('dev-disc/rec-before')!;
  const half = byKey.get('dev-disc/rec-half')!;

  const conn = new UploadConnection(tcpPortGlobal);
  await conn.ready();
  await conn.sendHello([1, 4096]);

  await runInterleaved(conn, {
    specs: [{ ...before, streamId: 301 }],
    chaos: [1, 4096],
    readChunk: [8192, 65536],
  });
  const bf = await waitStatus('dev-disc', 'rec-before', AVAILABLE, 20_000);
  check('C1', '独立连接上断开前完整上传的 rec-before 已 available', bf.status === 'available', `${bf.status}`);
  await verifyDownload(before, 'C2');

  await runInterleaved(conn, {
    specs: [{ ...half, streamId: 302, sendLimit: half.sendLimit }],
    chaos: [1, 4096],
    readChunk: [8192, 65536],
    endMode: 'none',
  });
  await sleep(500);
  const hq = await getRecord('dev-disc', 'rec-half');
  check('C3', '断开前半份记录处于 receiving', hq.json?.status === 'receiving', `status=${hq.json?.status}`);

  conn.destroy();
  const hf = await waitStatus('dev-disc', 'rec-half', FAILED, 10_000);
  check(
    'C4',
    '上传断开后未收齐记录按设备/记录报告失败',
    hf.status === 'failed' && hf.reason === 'connection-closed-incomplete',
    `${hf.status}/${hf.reason ?? '-'}`,
  );
  await expectFailedDownload('dev-disc', 'rec-half', 'C5', 'connection-closed-incomplete');
  await verifyDownload(before, 'C6');

  await conn.close().catch(() => undefined);
}

/* ---------------- E: 64 connections x >=3.5 MiB parked tail blocks ---------------- */

interface ParkedTailConn {
  i: number;
  cohort: 'fill' | 'drop';
  conn: UploadConnection;
  device: string;
  record: string;
  tail: Buffer;
  wireBytes: number;
}

async function fetchJsonStatus(device: string, record: string): Promise<{ status: number; json: any }> {
  const url = `${BASE}/api/download?device=${encodeURIComponent(device)}&record=${encodeURIComponent(record)}`;
  const res = await fetch(url);
  const json = await res.json().catch(() => null);
  return { status: res.status, json };
}

async function runScenarioE(manifest: FixtureManifest): Promise<void> {
  const eStart = Date.now();
  const byKind = new Map(manifest.fixtures.map((f) => [f.kind, f]));
  const badTpl = byKind.get('tail-bad-block');
  const goodTpl = byKind.get('tail-good-block');
  const nextTpl = byKind.get('tail-next');
  const sibTpl = byKind.get('tail-sibling');
  if (!badTpl || !goodTpl || !nextTpl || !sibTpl) throw new Error('E: tail64 fixtures missing from manifest');

  const badFile = path.join(FIXTURE_DIR, badTpl.file);
  const goodFile = path.join(FIXTURE_DIR, goodTpl.file);
  const badWhole = fs.readFileSync(badFile);
  const goodWhole = fs.readFileSync(goodFile);
  const badGiant = badWhole.subarray(TAIL64_PREFIX_BYTES, TAIL64_PREFIX_BYTES + TAIL64_GIANT_BODY);
  const goodGiant = goodWhole.subarray(TAIL64_PREFIX_BYTES, TAIL64_PREFIX_BYTES + TAIL64_GIANT_BODY);
  if (badGiant.length !== TAIL64_GIANT_BODY || goodGiant.length !== TAIL64_GIANT_BODY) {
    throw new Error('E: tail giant-region geometry mismatch');
  }

  let parked: ParkedTailConn[] = [];
  try {
    /**
     * Park one connection: HELLO + BEGIN, the 2 MiB prefix as complete DATA
     * frames (progress counts these), then one near-4 MiB DATA frame whose
     * final 512-byte tail is withheld. The giant block's first entry header
     * carries 0xBEEF (fill cohort) or a known DiagBlob marker (drop cohort).
     */
    const parkOne = async (i: number): Promise<ParkedTailConn> => {
      const fill = i < TAIL64_FILL_COUNT;
      const cohort: ParkedTailConn['cohort'] = fill ? 'fill' : 'drop';
      const ord = fill ? i : i - TAIL64_FILL_COUNT;
      const tag = String(ord).padStart(2, '0');
      const device = fill ? `etf-${tag}` : `etd-${tag}`;
      const record = fill ? 'bad-tail' : 'partial-block';
      const tpl = fill ? badTpl : goodTpl;
      const giant = fill ? badGiant : goodGiant;
      const file = path.join(FIXTURE_DIR, tpl.file);

      const conn = new UploadConnection(tcpPortGlobal);
      await conn.ready();
      await conn.sendHello([1, 4096]);
      await conn.sendBegin(
        { ...tpl, file, streamId: 1, deviceId: device, recordId: record } as RunSpec,
        [1, 4096],
      );
      const prefixSent = await sendBodyRegion(
        conn,
        1,
        file,
        0,
        TAIL64_PREFIX_BYTES,
        [1, 4096],
        [128 * 1024, 256 * 1024],
      );
      if (prefixSent !== TAIL64_PREFIX_BYTES) {
        throw new Error(`E: prefix sent ${prefixSent} != ${TAIL64_PREFIX_BYTES} on conn ${i}`);
      }

      const block = buildParkedDataFrame(1, giant, TAIL64_WITHHELD_TAIL);
      await conn.writeRaw(block.prefix);
      return {
        i,
        cohort,
        conn,
        device,
        record,
        tail: block.tail,
        wireBytes: conn.socket.bytesWritten,
      };
    };

    const parkStart = Date.now();
    parked = await Promise.all(
      Array.from({ length: TAIL64_CONNECTIONS }, (_, i) => parkOne(i)),
    );
    const parkMs = Date.now() - parkStart;
    const fillHandles = parked.filter((p) => p.cohort === 'fill');
    const dropHandles = parked.filter((p) => p.cohort === 'drop');

    const minWire = Math.min(...parked.map((p) => p.wireBytes));
    const maxWire = Math.max(...parked.map((p) => p.wireBytes));
    check(
      'E1',
      `64 条连接各发出 ≥3.5 MiB 后同时停在“扣留短尾的近 4MiB 传输块”上 (搭建 ${(parkMs / 1000).toFixed(1)}s)`,
      parked.length === TAIL64_CONNECTIONS &&
        fillHandles.length === TAIL64_FILL_COUNT &&
        dropHandles.length === TAIL64_DROP_COUNT &&
        parked.every((p) => !p.conn.socket.destroyed && p.wireBytes >= TAIL64_MIN_WIRE_BYTES),
      `bytesWritten min=${(minWire / MiB).toFixed(2)}MiB max=${(maxWire / MiB).toFixed(2)}MiB (门槛 3.5)；` +
        `fill=${fillHandles.length} drop=${dropHandles.length}；每块扣留=${TAIL64_WITHHELD_TAIL}B，` +
        `giantFrame=${(TAIL64_FRAME_LEN / MiB).toFixed(4)}MiB，完整前缀=${TAIL64_PREFIX_BYTES / MiB}MiB`,
    );

    // Wait for server-side convergence of the parked state.
    const convergeDeadline = Date.now() + 25_000;
    let queries: Array<{ status: number; json: any }> = [];
    let converged = false;
    while (Date.now() < convergeDeadline) {
      queries = await Promise.all(parked.map((p) => getRecord(p.device, p.record)));
      const ok = queries.every((q, idx) => {
        const p = parked[idx];
        if (q.status !== 200 || !q.json) return false;
        if (p.cohort === 'fill') {
          return (
            q.json.status === 'failed' &&
            q.json.reason === 'unknown-marker' &&
            q.json.receivedBytes === TAIL64_PREFIX_BYTES
          );
        }
        return q.json.status === 'receiving' && q.json.receivedBytes === TAIL64_PREFIX_BYTES;
      });
      if (ok) {
        converged = true;
        break;
      }
      await sleep(100);
    }

    const fillQueries = fillHandles.map((p) => queries[parked.indexOf(p)]);
    const dropQueries = dropHandles.map((p) => queries[parked.indexOf(p)]);
    const fillEarlyFailed = fillQueries.filter(
      (q) => q.json?.status === 'failed' && q.json?.reason === 'unknown-marker',
    ).length;
    const dropReceiving = dropQueries.filter((q) => q.json?.status === 'receiving').length;
    const sampleBad = fillHandles[0]
      ? await getRecord(fillHandles[0].device, fillHandles[0].record)
      : null;

    check(
      'E2',
      '补尾之前：32 条已收到未知标记条目头的坏块记录均可按设备+记录查到 failed/unknown-marker',
      converged && fillEarlyFailed === TAIL64_FILL_COUNT,
      `earlyFailed=${fillEarlyFailed}/${TAIL64_FILL_COUNT}；样例 ${fillHandles[0]?.device}/${fillHandles[0]?.record} ` +
        `=> ${sampleBad?.json?.status}/${sampleBad?.json?.reason ?? '-'}；${sampleBad?.json?.detail ?? ''}`,
    );

    // Collect the pre-tail download verdicts for both cohorts up front.
    const [preTailDownloads, parkedDropDownloads] = await Promise.all([
      Promise.all(fillHandles.map((p) => fetchJsonStatus(p.device, p.record))),
      Promise.all(dropHandles.map((p) => fetchJsonStatus(p.device, p.record))),
    ]);
    const preTail404 = preTailDownloads.filter(
      (d) => d.status === 404 && d.json?.error === 'record-failed' && d.json?.reason === 'unknown-marker',
    ).length;
    check(
      'E3',
      '补尾前 32 份未知标记坏记录的正文一律不可下载 (HTTP 404 record-failed)',
      preTail404 === TAIL64_FILL_COUNT,
      `404/unknown-marker=${preTail404}/${TAIL64_FILL_COUNT}`,
    );

    const progressValues = [...new Set(queries.map((q) => q.json?.receivedBytes))];
    check(
      'E4',
      '维修台接收进度仍只计完整块：半到的近 4MiB 块前缀不计入 receivedBytes（64 条均=完整前缀 2MiB）',
      progressValues.length === 1 && progressValues[0] === TAIL64_PREFIX_BYTES,
      `receivedBytes 取值={${progressValues.join(',')}} 期望=${TAIL64_PREFIX_BYTES}`,
    );

    const drop409 = parkedDropDownloads.filter((d) => d.status === 409).length;
    check(
      'E5',
      '中途断开组 32 条有效大块记录在同时等候期间保持 receiving，下载请求被 409 拒绝',
      dropReceiving === TAIL64_DROP_COUNT && drop409 === TAIL64_DROP_COUNT,
      `receiving=${dropReceiving}/${TAIL64_DROP_COUNT}；download 409=${drop409}/${TAIL64_DROP_COUNT}`,
    );

    // Simultaneous action: supplement every fill cohort's withheld tail and
    // abruptly destroy every drop cohort connection.
    const actionStart = Date.now();
    await Promise.all([
      ...fillHandles.map((p) => p.conn.writeRaw(p.tail)),
      ...dropHandles.map(async (p) => {
        p.conn.destroy();
      }),
    ]);
    const actionMs = Date.now() - actionStart;

    // Tail completion must not overwrite the early unknown-marker verdict.
    const afterTailQueries = await Promise.all(fillHandles.map((p) => getRecord(p.device, p.record)));
    const stillBad = afterTailQueries.filter(
      (q) => q.json?.status === 'failed' && q.json?.reason === 'unknown-marker',
    ).length;
    check(
      'E6',
      '坏块补齐（短尾到达、大块帧完整）后该记录仍为 failed/unknown-marker，失败结论不被补尾覆盖',
      stillBad === TAIL64_FILL_COUNT,
      `stillUnknownMarker=${stillBad}/${TAIL64_FILL_COUNT}；补尾+断开动作并发耗时=${(actionMs / 1000).toFixed(2)}s`,
    );

    // Disconnect cohort converges to connection-closed-incomplete.
    const dropDeadline = Date.now() + 15_000;
    let postDropQueries: Array<{ status: number; json: any }> = [];
    let dropClosed = false;
    while (Date.now() < dropDeadline) {
      postDropQueries = await Promise.all(dropHandles.map((p) => getRecord(p.device, p.record)));
      if (
        postDropQueries.every(
          (q) =>
            q.status === 200 &&
            q.json.status === 'failed' &&
            String(q.json.reason ?? '').includes('connection-closed-incomplete'),
        )
      ) {
        dropClosed = true;
        break;
      }
      await sleep(100);
    }
    const dropClosedCount = postDropQueries.filter(
      (q) => q.json?.status === 'failed' && String(q.json?.reason ?? '').includes('connection-closed'),
    ).length;
    check(
      'E7',
      '32 条等候中的连接中途断开后，未收尾大块记录全部按记录报告 failed/connection-closed-incomplete',
      dropClosed,
      `closedFailed=${dropClosedCount}/${TAIL64_DROP_COUNT}`,
    );

    const postDropDownloads = await Promise.all(
      dropHandles.map((p) => fetchJsonStatus(p.device, p.record)),
    );
    const postDrop404 = postDropDownloads.filter(
      (d) => d.status === 404 && d.json?.error === 'record-failed' && d.json?.reason === 'connection-closed-incomplete',
    ).length;
    check(
      'E8',
      '中途断开组 32 份记录的半到正文已删除，下载一律 404 (connection-closed-incomplete)',
      postDrop404 === TAIL64_DROP_COUNT,
      `404/connection-closed=${postDrop404}/${TAIL64_DROP_COUNT}`,
    );

    // Same connections now carry the sibling record and the errored device's
    // NEXT record; upload both (interleaved per connection) concurrently.
    const followStart = Date.now();
    await Promise.all(
      fillHandles.map(async (p) => {
        const tag = String(p.i).padStart(2, '0');
        const sibDevice = `etp-${tag}`;
        const sibSpec: RunSpec = {
          ...sibTpl,
          file: path.join(FIXTURE_DIR, sibTpl.file),
          streamId: 2,
          deviceId: sibDevice,
          recordId: 'sibling-ok',
        };
        const nextSpec: RunSpec = {
          ...nextTpl,
          file: path.join(FIXTURE_DIR, nextTpl.file),
          streamId: 3,
          deviceId: p.device,
          recordId: 'good-next',
        };
        await runInterleaved(p.conn, {
          specs: [sibSpec, nextSpec],
          chaos: [1, 4096],
          readChunk: [8192, 65536],
        });
      }),
    );
    const followMs = Date.now() - followStart;

    const sibDtos = await Promise.all(
      fillHandles.map((p) =>
        waitStatus(`etp-${String(p.i).padStart(2, '0')}`, 'sibling-ok', AVAILABLE, 30_000),
      ),
    );
    const nextDtos = await Promise.all(
      fillHandles.map((p) => waitStatus(p.device, 'good-next', AVAILABLE, 30_000)),
    );
    const sibAvailable = sibDtos.filter(
      (r) => r.status === 'available' && r.size === sibTpl.size && r.sha256 === sibTpl.sha256,
    ).length;
    const nextAvailable = nextDtos.filter(
      (r) => r.status === 'available' && r.size === nextTpl.size && r.sha256 === nextTpl.sha256,
    ).length;
    check(
      'E9',
      `补尾后的 32 条连接上，同一连接的其他记录 etp-*/sibling-ok 全部 available 且 sha256 匹配 (并发上传 ${(followMs / 1000).toFixed(1)}s)`,
      sibAvailable === TAIL64_FILL_COUNT,
      `sibling available=${sibAvailable}/${TAIL64_FILL_COUNT} bytes=${sibTpl.size}`,
    );
    check(
      'E10',
      '出错设备 etf-* 的下一份记录 good-next 在同一连接上全部 available 且 sha256 匹配',
      nextAvailable === TAIL64_FILL_COUNT,
      `next available=${nextAvailable}/${TAIL64_FILL_COUNT} bytes=${nextTpl.size}`,
    );

    // Byte-exact downloads for all 64 follow-up records (per-record lines).
    let downloadFailures = 0;
    for (const p of fillHandles) {
      const tag = String(p.i).padStart(2, '0');
      const sibEntry: FixtureEntry = { ...sibTpl, deviceId: `etp-${tag}`, recordId: 'sibling-ok' };
      if (!(await verifyDownload(sibEntry, `E9S${tag}`))) downloadFailures += 1;
      const nextEntry: FixtureEntry = { ...nextTpl, deviceId: p.device, recordId: 'good-next' };
      if (!(await verifyDownload(nextEntry, `E10N${tag}`))) downloadFailures += 1;
    }

    // The early-failed bodies stay 404 after all later activity/downloads.
    const finalBadDownloads = await Promise.all(
      fillHandles.map((p) => fetchJsonStatus(p.device, p.record)),
    );
    const finalBad404 = finalBadDownloads.filter(
      (d) => d.status === 404 && d.json?.reason === 'unknown-marker',
    ).length;
    check(
      'E11',
      '本轮查询与全部下载结束后，32 份坏块记录正文仍 404（归档目录无其正文）',
      finalBad404 === TAIL64_FILL_COUNT && downloadFailures === 0,
      `badStill404=${finalBad404}/${TAIL64_FILL_COUNT}；后续下载比对失败=${downloadFailures}/64`,
    );

    const eMs = Date.now() - eStart;
    check(
      'E12',
      '64 连接同时等候 + 补尾 + 断开 + 64 份后续下载的 E 场景在 60 秒内完成',
      eMs < 60_000,
      `E 场景耗时=${(eMs / 1000).toFixed(1)}s（park=${(parkMs / 1000).toFixed(1)}s，后续上传=${(followMs / 1000).toFixed(1)}s）`,
    );
  } finally {
    // Ensure every harness-side socket is released even if an assertion threw.
    await Promise.all(
      parked.map(async (p) => {
        try {
          if (!p.conn.socket.destroyed) p.conn.destroy();
        } catch {
          /* ignore */
        }
      }),
    );
  }
}

/* ---------------- main ---------------- */

async function main(): Promise<number> {
  fs.rmSync(RUN_DIR, { recursive: true, force: true });
  fs.mkdirSync(DL_DIR, { recursive: true });

  process.stdout.write('DREC 本地诊断归档接收服务 — 复测开始\n');
  process.stdout.write(`工作目录: ${RUN_DIR}\n`);
  process.stdout.write(`Node: ${process.version}  平台: ${process.platform}/${process.arch}\n`);

  runUnitChecks();

  // Generate fixtures (also exercised by `npm run fixtures`).
  const genStart = Date.now();
  const manifest = generateFixtures(FIXTURE_DIR);
  const fixtureBytes = manifest.fixtures.reduce((a, f) => a + f.size, 0);
  check(
    'F1',
    '本地归档夹具已生成 (含 3×80MiB、全部故障样本与 64 连接尾块模板)',
    manifest.fixtures.length === 16 && fixtureBytes >= 3 * 80 * MiB + 2 * TAIL64_PREFIX_BYTES,
    `${manifest.fixtures.length} 份 / ${(fixtureBytes / MiB).toFixed(1)} MiB / ${((Date.now() - genStart) / 1000).toFixed(1)}s`,
  );

  let child: ChildProcess | null = null;
  let sampler: MemorySampler | null = null;
  let mem: { rssPeakBytes: number; hwmBytes: number } | null = null;

  try {
    const started = await startServer();
    child = started.child;
    tcpPortGlobal = started.tcpPort;
    BASE = `http://127.0.0.1:${started.httpPort}`;
    sampler = startMemorySampler(child.pid ?? 0);

    // Wait for HTTP readiness (ready line is printed after both listen()).
    let httpReady = false;
    for (let attempt = 0; attempt < 100 && !httpReady; attempt += 1) {
      try {
        const h = await fetch(`${BASE}/healthz`);
        if (h.ok) httpReady = true;
      } catch {
        await sleep(100);
      }
    }
    const health = await apiJson('/healthz');
    check('S1', '服务进程健康检查可用且为单个 Node 服务进程', health.ok === true && health.pid === child.pid, `pid=${health.pid}`);

    await runSection('A', '三台设备 × 80 MiB 同连接交错上传', () => runScenarioA(manifest));
    await runSection('B', '同连接失败隔离 / 截断 / 越界 / 未知标记 / 慢设备 / 断开', () => runScenarioB(manifest));
    await runSection('C', '独立连接断开场景', () => runScenarioC(manifest));
    await runSection(
      'E',
      '64 连接 ×≥3.5MiB 同时等候：未知标记短尾补尾 / 中途断开 / 同连接与出错设备后续记录下载',
      () => runScenarioE(manifest),
    );

    // Stop the peak-RSS sampler only after E's queries AND downloads finish,
    // so VmHWM covers the full 64-connection load ("服务启动到本轮查询和下载结束").
    mem = sampler.stop();
    sampler = null;

    await runSection('D', '归档落盘 / 计数 / 内存 / 耗时', async () => {
      const archiveRoot = path.join(DATA_DIR, 'archive');
      const allFiles = fs.existsSync(archiveRoot)
        ? (fs.readdirSync(archiveRoot, { recursive: true }) as string[]).filter((f) =>
            fs.statSync(path.join(archiveRoot, f)).isFile(),
          )
        : [];
      const drecs = allFiles.filter((f) => f.endsWith('.drec'));
      const metas = allFiles.filter((f) => f.endsWith('.meta.json'));
      check(
        'D1',
        '归档目录恰有 71 份可用正文与 71 份元数据 (A/B/C 7 份 + E 补尾组 64 份后续记录；失败正文均未落盘)',
        drecs.length === 71 && metas.length === 71,
        `drec=${drecs.length} meta=${metas.length}`,
      );

      const spoolFiles = fs.existsSync(path.join(DATA_DIR, 'spool'))
        ? fs.readdirSync(path.join(DATA_DIR, 'spool'))
        : [];
      check('D2', 'spool 临时文件已全部清理 (提交改名或失败删除)', spoolFiles.length === 0, `remaining=${spoolFiles.join(',') || 'none'}`);

      const stats = await apiJson('/api/stats');
      check(
        'D3',
        '服务进程峰值驻留内存 ≤ 192 MiB (单进程流式落盘设计)',
        (mem?.hwmBytes ?? Number.MAX_SAFE_INTEGER) <= RSS_LIMIT_BYTES,
        `VmHWM 峰值=${((mem?.hwmBytes ?? 0) / MiB).toFixed(1)} MiB; /proc VmRSS 采样峰值=${((mem?.rssPeakBytes ?? 0) / MiB).toFixed(1)} MiB; ` +
          `服务端 process.memoryUsage.rss=${((stats.memory?.rss ?? 0) / MiB).toFixed(1)} MiB; 上限=192 MiB`,
      );

      check(
        'D4',
        '查询统计计数正确: 71 available / 69 failed / 0 receiving (A/B/C: 7/5；E: 64 后续可用 + 64 尾块失败)',
        stats.counts?.available === 71 && stats.counts?.failed === 69 && stats.counts?.receiving === 0,
        JSON.stringify(stats.counts),
      );

      const elapsedMs = Date.now() - t0;
      check(
        'D5',
        '复测命令在 80 秒内输出全部逐项结果',
        elapsedMs < BUDGET_MS,
        `harness 总耗时=${(elapsedMs / 1000).toFixed(1)}s (预算 80s; 不含 tsc 构建)`,
      );
    });
  } catch (err) {
    check('FATAL', '复测启动/主流程失败', false, (err as Error).stack ?? String(err));
  } finally {
    if (sampler) sampler.stop();
    if (child) await stopServer(child);
  }

  const elapsedMs = Date.now() - t0;
  const summary = {
    generatedAt: new Date().toISOString(),
    elapsedMs,
    pass: passCount,
    fail: failCount,
    memory: mem ? { rssPeakBytes: mem.rssPeakBytes, hwmBytes: mem.hwmBytes } : null,
    items,
  };
  fs.writeFileSync(RESULT_FILE, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

  process.stdout.write(
    `\n================ 复测汇总: ${passCount} PASS / ${failCount} FAIL / ${(elapsedMs / 1000).toFixed(1)}s ================\n`,
  );
  process.stdout.write(`夹具清单: ${path.join(FIXTURE_DIR, 'manifest.json')}\n`);
  process.stdout.write(`服务日志: ${LOG_FILE}\n`);
  process.stdout.write(`逐项结果: ${RESULT_FILE}\n`);
  if (failCount > 0) {
    process.stdout.write('\n--- server.log 末尾 60 行 ---\n');
    try {
      process.stdout.write(fs.readFileSync(LOG_FILE, 'utf8').split('\n').slice(-60).join('\n'));
    } catch {
      /* no log */
    }
  }
  return failCount === 0 ? 0 : 1;
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err) => {
    process.stderr.write(`retest harness fatal: ${(err as Error).stack ?? err}\n`);
    process.exit(2);
  });
