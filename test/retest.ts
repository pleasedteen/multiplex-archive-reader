/**
 * One-command retest harness for the DREC archive receiver.
 *
 *   npm run retest   (builds with tsc first; or: ./retest.sh)
 *
 * It generates local fixtures, spawns the single Node server process on
 * ephemeral loopback ports, and exercises every requirement:
 *   U  codec/validator fragmentation unit checks (incl. StreamingFrameDecoder)
 *   A  3 controllers x 80 MiB interleaved on ONE connection + mid-upload
 *      queries + byte-exact downloads + RSS cap
 *   B  same-connection isolation: unknown marker, overrun, truncation,
 *      byte-at-a-time fragmentation, slow device stall, disconnect
 *   C  dedicated disconnect: pre-committed record stays downloadable
 *   E  two-round 64-connection x ~4 MiB block fleet, simultaneous 3 MiB
 *      pause: live cumulative progress incl. the partial block; round 1
 *      exact fill (64/64 byte-exact), round 2 one-byte overrun fails before
 *      the block body (early block-length+ownership detection) while sibling
 *      records on the bad connection and the errored device's next record
 *      download byte-exact; per-round single-server VmHWM <= 192 MiB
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
  UploadConnection,
  runInterleaved,
  createGate,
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
import {
  generateBlockFleet,
  startBlockFleet,
  uploadCompanions,
  BLOCK_CONN_COUNT,
  BLOCK_PAUSE_BYTES,
  type BlockFleetPlan,
  type BlockFixture,
  type FleetHandles,
  type FleetOutcome,
} from './blocks';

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

function startServer(
  dataDir: string = DATA_DIR,
  logFile: string = LOG_FILE,
): Promise<{ tcpPort: number; httpPort: number; child: ChildProcess }> {
  fs.mkdirSync(dataDir, { recursive: true });
  const logStream = fs.createWriteStream(logFile, { flags: 'w' });
  const child = spawn(
    process.execPath,
    [path.join(REPO_ROOT, 'dist', 'src', 'server.js'), `--tcp-port=0`, `--http-port=0`, `--data-dir=${dataDir}`],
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

  // U5: StreamingFrameDecoder delivers a multi-KiB DATA frame incrementally
  // with byte-at-a-time feeds and reconstructs the exact payload + header.
  const bigChunk = Buffer.alloc(5000, 0x5a);
  const bigFrame = encodeData(909, bigChunk);
  const sdec = new StreamingFrameDecoder();
  const payloadParts: Buffer[] = [];
  let starts = 0;
  let ends = 0;
  let startType = -1;
  let startLen = -1;
  for (let i = 0; i < bigFrame.length; i += 1) {
    sdec.feed(Buffer.from([bigFrame[i]]), {
      onFrameStart: (t, l) => {
        starts += 1;
        startType = t;
        startLen = l;
      },
      onPayload: (p) => payloadParts.push(Buffer.from(p)),
      onFrameEnd: () => {
        ends += 1;
      },
    });
  }
  const reconstructed = Buffer.concat(payloadParts);
  // Payload of a DATA frame = u32 streamId + chunk.
  const expectedPayload = bigFrame.subarray(5, 4 + startLen);
  check(
    'U5',
    '流式帧解码器逐字节到达时增量还原 DATA 块 (块头长度/归属先于块正文)',
    starts === 1 && ends === 1 && startType === FrameType.Data &&
      startLen === 1 + 4 + bigChunk.length &&
      reconstructed.equals(expectedPayload) &&
      reconstructed.readUInt32BE(0) === 909 &&
      reconstructed.subarray(4).equals(bigChunk),
    `starts=${starts} ends=${ends} frameLen=${startLen} payload=${reconstructed.length}`,
  );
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

/* ---------------- E: two-round 64-connection block fleet ---------------- */

interface RoundReport {
  round: number;
  label: string;
  ok: boolean;
  durationMs: number;
  hwmBytes: number | null;
  rssPeakBytes: number | null;
  pauseExact: number;
  pauseTotal: number;
  downloaded: number;
  downloadTotal: number;
  badEarly: boolean;
  errors: string[];
}

const BLOCK_FLEET_DIR = path.join(RUN_DIR, 'block-fleet');

async function waitReceivedExact(
  device: string,
  record: string,
  expected: number,
  timeoutMs: number,
): Promise<any> {
  const deadline = Date.now() + timeoutMs;
  let last: unknown = null;
  while (Date.now() < deadline) {
    const q = await getRecord(device, record);
    last = q.json;
    if (q.status === 200 && q.json?.status === 'receiving' && q.json.receivedBytes === expected) {
      return q.json;
    }
    await sleep(80);
  }
  throw new Error(
    `waitReceivedExact ${device}/${record} expected=${expected} timed out; last=${JSON.stringify(last)}`,
  );
}

function withTimeout<T>(p: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new Error(`timeout waiting for ${label} after ${ms}ms`)), ms);
  });
  return Promise.race([p, timeout]).finally(() => clearTimeout(timer));
}

async function verifyBytes(
  f: { deviceId: string; recordId: string; size: number; sha256: string },
  dest: string,
  checkId: string,
  label?: string,
): Promise<boolean> {
  const r = await downloadToFile(f.deviceId, f.recordId, dest);
  return check(
    checkId,
    label ?? `下载 ${f.deviceId}/${f.recordId} 与打包前正文逐字节一致 (sha256)`,
    r.httpStatus === 200 && r.size === f.size && r.sha256 === f.sha256,
    r.httpStatus === 200
      ? `bytes=${r.size} sha256=${(r.sha256 ?? '').slice(0, 24)}…`
      : `http=${r.httpStatus} size=${r.size} sha=${r.sha256 ?? '-'} json=${JSON.stringify(r.json ?? {})}`,
  );
}

async function runBlockRound(round: 1 | 2, plan: BlockFleetPlan): Promise<RoundReport> {
  const label = round === 1 ? 'R1 恰好填满' : 'R2 越界一字节';
  const badIndex = round === 2 ? plan.badIndex : -1;
  const dataDir = path.join(RUN_DIR, `round${round}-server-data`);
  const dlDir = path.join(RUN_DIR, `round${round}-downloads`);
  const logFile = path.join(RUN_DIR, `round${round}-server.log`);
  fs.mkdirSync(dlDir, { recursive: true });

  const tStart = Date.now();
  const report: RoundReport = {
    round,
    label,
    ok: false,
    durationMs: 0,
    hwmBytes: null,
    rssPeakBytes: null,
    pauseExact: 0,
    pauseTotal: BLOCK_CONN_COUNT - (round === 2 ? 1 : 0),
    downloaded: 0,
    downloadTotal: 0,
    badEarly: false,
    errors: [],
  };

  let child: ChildProcess | null = null;
  let sampler: MemorySampler | null = null;
  let fleet: FleetHandles | null = null;
  const prevBase = BASE;

  try {
    const started = await startServer(dataDir, logFile);
    child = started.child;
    BASE = `http://127.0.0.1:${started.httpPort}`;
    sampler = startMemorySampler(child.pid ?? 0);

    for (let attempt = 0; attempt < 50; attempt += 1) {
      try {
        const h = await fetch(`${BASE}/healthz`);
        if (h.ok) break;
      } catch {
        /* server still starting */
      }
      await sleep(100);
    }
    check(
      `E-R${round}-S`,
      `${label}: 本轮独立启动单个服务进程 (上传 ${started.tcpPort} / HTTP ${started.httpPort})`,
      true,
      `pid=${child.pid}`,
    );

    fleet = await startBlockFleet(started.tcpPort, plan, badIndex);

    /* ---- Round 2: the +1 record must fail from block length+ownership
       at the 15-byte block head, before any block payload byte is written. ---- */
    if (round === 2) {
      await withTimeout(fleet.badHeadReady, 15_000, 'bad block head');
      const badDto = await waitStatus(plan.bad.deviceId, plan.bad.recordId, FAILED, 15_000);
      report.badEarly =
        badDto.status === 'failed' &&
        badDto.reason === 'entry-beyond-end' &&
        /by 1 byte/.test(badDto.detail ?? '');
      check(
        'E-R2-EARLY',
        '越界块仅凭块长+归属即可判定越过记录末尾: 块正文发来前维修端已查到 failed (entry-beyond-end, 越界 1 字节)',
        report.badEarly,
        `${badDto.status}/${badDto.reason ?? '-'} :: ${badDto.detail ?? ''}`,
      );
      const earlyDl = await downloadToFile(
        plan.bad.deviceId,
        plan.bad.recordId,
        path.join(dlDir, 'early-forbidden.bin'),
      );
      check(
        'E-R2-EARLY-404',
        '越界记录在块正文发送前即不可下载 (HTTP 404 record-failed)',
        earlyDl.httpStatus === 404 &&
          earlyDl.json?.error === 'record-failed' &&
          earlyDl.json?.reason === 'entry-beyond-end',
        `http=${earlyDl.httpStatus} error=${earlyDl.json?.error ?? '-'} reason=${earlyDl.json?.reason ?? '-'}`,
      );
      // Now let the bad worker stream its 3 MiB (server drains the failed stream).
      fleet.releaseEarly();
    }

    /* ---- All 64 workers are parked at exactly 3 MiB of block body. ---- */
    await withTimeout(fleet.allPaused, 30_000, 'all 64 connections paused at 3 MiB');

    const goodFixtures: BlockFixture[] = plan.blocks.filter((b) => b.index !== badIndex);
    const progress = await Promise.all(
      goodFixtures.map(async (b) => {
        try {
          const dto = await waitReceivedExact(b.deviceId, b.recordId, b.pauseReceived, 12_000);
          return { b, dto, err: null as string | null };
        } catch (err) {
          return { b, dto: null, err: (err as Error).message };
        }
      }),
    );
    const exactCount = progress.filter(
      (p) => p.dto && p.dto.status === 'receiving' && p.dto.receivedBytes === p.b.pauseReceived,
    ).length;
    report.pauseExact = exactCount;
    const sample = progress
      .slice(0, 3)
      .map((p) => `${p.b.deviceId}=${p.dto?.receivedBytes ?? '?'}（期望 ${p.b.pauseReceived}）`)
      .join(' ');
    check(
      `E-R${round}-PAUSE-PROGRESS`,
      `${label}: 64 条连接各传接近 4 MiB 的块、块正文到 3 MiB 同时暂停时，维修端查到累计正文量且含当前块已收部分`,
      exactCount === goodFixtures.length,
      `${exactCount}/${goodFixtures.length} 精确 (首条目 ${''}头+6B 块头+${BLOCK_PAUSE_BYTES}B 块正文); 样例 ${sample}` +
        (progress.find((p) => p.err) ? `; 异常=${progress.find((p) => p.err)!.err}` : ''),
    );

    const pauseCodes = await Promise.all(
      goodFixtures.map(async (b) => {
        const r = await fetch(
          `${BASE}/api/download?device=${encodeURIComponent(b.deviceId)}&record=${encodeURIComponent(b.recordId)}`,
        );
        return r.status;
      }),
    );
    const conflictCount = pauseCodes.filter((c) => c === 409).length;
    check(
      `E-R${round}-PAUSE-409`,
      `${label}: 暂停中的 ${goodFixtures.length} 份记录下载请求一律 409（半成品不可下载）`,
      conflictCount === goodFixtures.length,
      `${conflictCount}/${goodFixtures.length} 返回 409`,
    );

    if (round === 2) {
      const bp = await getRecord(plan.bad.deviceId, plan.bad.recordId);
      check(
        'E-R2-PAUSE-BAD',
        '3 MiB 暂停点: 越界记录保持 failed，进度查询不会使其复活',
        bp.status === 200 && bp.json?.status === 'failed' && bp.json?.reason === 'entry-beyond-end',
        `${bp.json?.status ?? '?'} / ${bp.json?.reason ?? '-'}`,
      );
      const pauseBadDl = await downloadToFile(
        plan.bad.deviceId,
        plan.bad.recordId,
        path.join(dlDir, 'pause-forbidden.bin'),
      );
      check(
        'E-R2-PAUSE-BAD-404',
        '3 MiB 暂停点: 越界记录始终不可下载 (404)',
        pauseBadDl.httpStatus === 404 && pauseBadDl.json?.reason === 'entry-beyond-end',
        `http=${pauseBadDl.httpStatus} reason=${pauseBadDl.json?.reason ?? '-'}`,
      );
    }

    /* ---- Resume the fleet. ---- */
    fleet.releasePause();
    const outcomes: FleetOutcome[] = await withTimeout(fleet.done, 60_000, 'fleet upload finish');
    const workerErrors = outcomes.filter((o) => o.error);
    const offsetsOk = outcomes.every((o) => {
      const bf = o.index === badIndex ? plan.bad : plan.blocks[o.index];
      return !o.error && o.totalBodySent === bf.actualSize && o.endOffset === bf.actualSize;
    });
    check(
      `E-R${round}-RESUME-WORKERS`,
      `${label}: 放行续传后 64 个块全部发完，END 结束偏移与实际正文一致`,
      workerErrors.length === 0 && offsetsOk && outcomes.length === BLOCK_CONN_COUNT,
      workerErrors.length
        ? `worker 错误=${workerErrors.slice(0, 2).map((o) => o.error).join(' | ')}`
        : `64/64 完成，偏移与夹具长度一致`,
    );

    /* ---- Terminal acceptance. ---- */
    if (round === 1) {
      const finals = await Promise.all(
        plan.blocks.map((b) => waitStatus(b.deviceId, b.recordId, AVAILABLE, 45_000)),
      );
      const bad = finals
        .map((d, i) => ({ d, b: plan.blocks[i] }))
        .filter(({ d, b }) => d.status !== 'available' || d.size !== b.declaredSize || d.sha256 !== b.sha256);
      check(
        'E-R1-AVAILABLE',
        '恰好填满轮: 64 份接近 4 MiB 的记录续传后全部通过结构+sha256 验收并 available',
        bad.length === 0,
        bad.length
          ? bad.slice(0, 5).map(({ d, b }) => `${b.deviceId}:${d.status}/${d.reason ?? d.size ?? '?'}`).join(' ')
          : '64/64 available 且 sha256 与夹具一致',
      );
    } else {
      const good = plan.blocks.filter((b) => b.index !== badIndex);
      const finals = await Promise.all(
        good.map((b) => waitStatus(b.deviceId, b.recordId, AVAILABLE, 45_000)),
      );
      const bad = finals
        .map((d, i) => ({ d, b: good[i] }))
        .filter(({ d, b }) => d.status !== 'available' || d.size !== b.declaredSize || d.sha256 !== b.sha256);
      check(
        'E-R2-GOOD-AVAILABLE',
        '越界轮: 其余 63 份有效块续传后全部 available 且摘要一致（记录级失败不株连）',
        bad.length === 0,
        bad.length
          ? bad.slice(0, 6).map(({ d, b }) => `${b.deviceId}:${d.status}/${d.reason ?? ''}`).join(' ')
          : '63/63 available 且 sha256 与夹具一致',
      );

      // Same connection: a peer record and the errored device's next record.
      await uploadCompanions(fleet.badConn!, plan);
      const peerDto = await waitStatus(plan.peer.deviceId, plan.peer.recordId, AVAILABLE, 30_000);
      check(
        'E-R2-PEER-AVAILABLE',
        '续传后同一连接上的其他有效记录 blk-peer/rec-peer-ok 正常验收',
        peerDto.status === 'available',
        `${peerDto.status}/${peerDto.reason ?? ''}`,
      );
      const nextDto = await waitStatus(
        plan.nextAfterBad.deviceId,
        plan.nextAfterBad.recordId,
        AVAILABLE,
        30_000,
      );
      check(
        'E-R2-NEXT-AVAILABLE',
        '出错设备 blkdev-07 的下一份有效记录 rec-next-good 在同一连接上正常验收',
        nextDto.status === 'available',
        `${nextDto.status}/${nextDto.reason ?? ''}`,
      );
    }

    /* ---- Byte-exact downloads of every block. ---- */
    const downloadList: Array<{ bf: BlockFixture; id: string }> =
      round === 1
        ? plan.blocks.map((b) => ({ bf: b, id: `E-R1-DL-${String(b.index).padStart(2, '0')}` }))
        : plan.blocks
            .filter((b) => b.index !== badIndex)
            .map((b) => ({ bf: b, id: `E-R2-DL-${String(b.index).padStart(2, '0')}` }));
    report.downloadTotal = downloadList.length;
    let downloaded = 0;
    await Promise.all(
      downloadList.map(async ({ bf, id }) => {
        const dest = path.join(dlDir, `${bf.deviceId}__${bf.recordId}__${bf.index}.bin`);
        const ok = await verifyBytes(
          { deviceId: bf.deviceId, recordId: bf.recordId, size: bf.actualSize, sha256: bf.sha256 },
          dest,
          id,
        );
        if (ok) downloaded += 1;
      }),
    );
    report.downloaded = downloaded;
    check(
      `E-R${round}-DL-AGG`,
      `${label}: ${downloadList.length} 份块下载均与打包前正文逐字节一致`,
      downloaded === downloadList.length,
      `${downloaded}/${downloadList.length} sha256+长度一致`,
    );

    if (round === 2) {
      await verifyBytes(
        plan.peer,
        path.join(dlDir, 'peer-ok.bin'),
        'E-R2-DL-PEER',
        '同一连接上的其他有效记录 blk-peer/rec-peer-ok 下载逐字节一致',
      );
      await verifyBytes(
        plan.nextAfterBad,
        path.join(dlDir, 'bad-next-good.bin'),
        'E-R2-DL-NEXT',
        '出错设备的下一份有效记录 blkdev-07/rec-next-good 下载逐字节一致',
      );
      await expectFailedDownload(
        plan.bad.deviceId,
        plan.bad.recordId,
        'E-R2-BAD-404-FINAL',
        'entry-beyond-end',
      );
    }

    /* ---- Per-round single-process peak RSS (start -> last download). ---- */
    const sampled = sampler.stop();
    sampler = null;
    report.hwmBytes = sampled.hwmBytes;
    report.rssPeakBytes = sampled.rssPeakBytes;
    check(
      `E-R${round}-RSS`,
      `${label}: 从本轮服务启动到最后一次下载完成，单个服务进程峰值 RSS ≤ 192 MiB`,
      sampled.hwmBytes <= RSS_LIMIT_BYTES,
      `VmHWM=${(sampled.hwmBytes / MiB).toFixed(1)} MiB；/proc 采样峰值=${(sampled.rssPeakBytes / MiB).toFixed(1)} MiB；上限=192 MiB`,
    );
    report.ok = true;
  } catch (err) {
    report.errors.push((err as Error).stack ?? String(err));
    check(`E-R${round}-FATAL`, `${label} 轮次执行抛出异常`, false, (err as Error).stack ?? String(err));
  } finally {
    if (sampler) {
      try {
        const sampled = sampler.stop();
        report.hwmBytes = sampled.hwmBytes;
        report.rssPeakBytes = sampled.rssPeakBytes;
      } catch {
        /* ignore */
      }
    }
    if (fleet) {
      await Promise.all(fleet.conns.map((c) => c.close().catch(() => undefined)));
    }
    if (child) await stopServer(child);
    BASE = prevBase;
    report.durationMs = Date.now() - tStart;
  }
  return report;
}

async function runScenarioE(): Promise<RoundReport[]> {
  const plan = generateBlockFleet(BLOCK_FLEET_DIR);
  const blockEntryBytes = 6 + plan.blocks[0].payloadBytes;
  const e0Ok =
    plan.blocks.length === BLOCK_CONN_COUNT &&
    blockEntryBytes >= 4 * MiB - 256 &&
    blockEntryBytes <= 4 * MiB &&
    plan.blocks.every((b) => b.actualSize === b.declaredSize) &&
    plan.bad.actualSize === plan.bad.declaredSize + 1 &&
    plan.peer.size === 128 * 1024 &&
    plan.nextAfterBad.size === 256 * 1024;
  check(
    'E0',
    '两轮块夹具已生成: 64 份接近 4 MiB 的恰好填满块(块条目≈4MiB-64B) + 1 份越界一字节变体 + 同连接陪伴/后续记录',
    e0Ok,
    `块条目=${blockEntryBytes}B (${(blockEntryBytes / MiB).toFixed(4)}MiB) 整记录=${plan.blocks[0].actualSize}B; bad=${plan.bad.actualSize}B declared=${plan.bad.declaredSize}(+1); peer=${plan.peer.size} next=${plan.nextAfterBad.size}`,
  );

  const r1 = await runBlockRound(1, plan);
  const r2 = await runBlockRound(2, plan);
  const reports = [r1, r2];

  process.stdout.write('\n── E 两轮对照结论 ─────────────────────────────────────\n');
  for (const r of reports) {
    process.stdout.write(
      `  ${r.label}: ok=${r.ok} 暂停进度精确=${r.pauseExact}/${r.pauseTotal} ` +
        `下载一致=${r.downloaded}/${r.downloadTotal}` +
        (r.round === 2 ? ` 坏记录块正文前早失败=${r.badEarly}` : '') +
        ` RSS HWM=${r.hwmBytes !== null ? (r.hwmBytes / MiB).toFixed(1) : '?'}MiB 耗时=${(r.durationMs / 1000).toFixed(1)}s\n`,
    );
    if (r.errors.length) process.stdout.write(`    errors: ${r.errors.join(' | ').slice(0, 500)}\n`);
  }
  check(
    'E-BUDGET',
    '一条复测命令的两轮场景在 80 秒总预算内完成（含既有 A–D 场景）',
    Date.now() - t0 < BUDGET_MS,
    `harness 总耗时=${((Date.now() - t0) / 1000).toFixed(1)}s / 预算 80s`,
  );
  return reports;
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
    '本地归档夹具已生成 (含 3×80MiB 与全部故障样本)',
    manifest.fixtures.length === 12 && fixtureBytes >= 3 * 80 * MiB,
    `${manifest.fixtures.length} 份 / ${(fixtureBytes / MiB).toFixed(1)} MiB / ${((Date.now() - genStart) / 1000).toFixed(1)}s`,
  );

  let child: ChildProcess | null = null;
  let sampler: MemorySampler | null = null;
  let mem: { rssPeakBytes: number; hwmBytes: number } | null = null;
  let blockRounds: RoundReport[] = [];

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
        '归档目录恰有 7 份可用正文与 7 份元数据 (5 份失败正文未落盘)',
        drecs.length === 7 && metas.length === 7,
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
        '查询统计计数正确: 7 available / 5 failed / 0 receiving',
        stats.counts?.available === 7 && stats.counts?.failed === 5 && stats.counts?.receiving === 0,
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

    await runSection('E', '两轮对照: 64 连接 × 接近 4MiB 块 / 3MiB 同时暂停 / 越界 1 字节早失败 / 续传逐字节下载', async () => {
      blockRounds = await runScenarioE();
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
    blockRounds,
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
