/**
 * One-command retest harness for the DREC archive receiver.
 *
 *   npm run retest   (builds with tsc first; or: ./retest.sh)
 *
 * It generates local fixtures, spawns the single Node server process on
 * ephemeral loopback ports, and exercises every requirement:
 *   U  codec/validator fragmentation unit checks
 *   A  3 controllers x 80 MiB interleaved on ONE connection + mid-upload
 *      queries + byte-exact downloads + RSS cap
 *   B  same-connection isolation: unknown marker, overrun, truncation,
 *      byte-at-a-time fragmentation, slow device stall, disconnect
 *   C  dedicated disconnect: pre-committed record stays downloadable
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
  FrameType,
  parseData,
  encodeData,
  EntryMarker,
  type FrameStreamSink,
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
let samplerRef: MemorySampler | null = null;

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
  snapshot: () => { rssPeakBytes: number; hwmBytes: number };
  stop: () => { rssPeakBytes: number; hwmBytes: number };
}

function readHwmKb(pid: number): number {
  try {
    const text = fs.readFileSync(`/proc/${pid}/status`, 'utf8');
    const m = /^VmHWM:\s+(\d+)\s+kB/m.exec(text);
    return m ? Number(m[1]) : 0;
  } catch {
    return 0;
  }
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

  const snapshot = (): { rssPeakBytes: number; hwmBytes: number } => {
    const hwmKb = Math.max(rssPeakKb, readHwmKb(pid));
    return { rssPeakBytes: rssPeakKb * 1024, hwmBytes: hwmKb * 1024 };
  };

  return {
    snapshot,
    stop() {
      clearInterval(timer);
      return snapshot();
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

  // U5: the streaming decoder forwards DATA payload bytes before the whole
  // frame is present. Feed a large DATA frame whose body begins with a full
  // 6-byte unknown-marker entry header, stop mid-frame, and confirm the
  // validator already reports the failure while `onFrameEnd` has NOT fired.
  const markerBody = Buffer.concat([
    Buffer.from([0xbe, 0xef, 0x00, 0x00, 0x00, 0x07]), // unknown marker + len 7
    Buffer.from('PAYLOAD', 'utf8'),
  ]);
  const bigChunk = Buffer.alloc(3 * MiB + 123, 0x33);
  const dataFrame = encodeData(4243, Buffer.concat([markerBody, bigChunk]));
  // Send only length+type+streamId+markerBody (~half the would-be frame); the
  // frame is deliberately left incomplete.
  const partialLen = 5 + 4 + markerBody.length + 16;
  const vStream = new EntryStreamValidator(4 * MiB);
  let frameEnded = false;
  let bodyBytes = 0;
  const sink: FrameStreamSink = {
    onFrameStart: () => undefined,
    onPayloadChunk: () => undefined,
    onFrameEnd: () => {
      frameEnded = true;
    },
  };
  const dec = new FrameDecoder();
  let dataOff = 0;
  dec.feedStreaming(dataFrame.subarray(0, partialLen), {
    onFrameStart: (t) => sink.onFrameStart(t, dataFrame.length),
    onPayloadChunk: (p) => {
      bodyBytes += p.length;
      // Skip the 4-byte streamId, which may itself straddle chunk boundaries.
      let off = 0;
      if (dataOff < 4) {
        const take = Math.min(4 - dataOff, p.length);
        dataOff += take;
        off = take;
      }
      if (off < p.length) vStream.feed(p.subarray(off));
    },
    onFrameEnd: () => sink.onFrameEnd(),
  });
  check(
    'U5',
    '传输块未收齐(半帧)时，已到达的完整条目头即可判定 unknown-marker 失败',
    vStream.error?.code === 'unknown-marker' && !frameEnded && bodyBytes > 6,
    `error=${vStream.error?.code ?? 'none'} frameEnded=${frameEnded} chunkBytes=${bodyBytes} buffered=${dec.bufferedBytes}`,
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

/* ---------------- E: 64 connections stalled mid near-4 MiB block -------- */

async function runScenarioE(manifest: FixtureManifest): Promise<void> {
  const STRESS_DEVICES = 64;
  const bad = manifest.fixtures.filter((f) => f.kind === 'stress-fault');
  check(
    'E0',
    '压力夹具包含 64 份停在近 4 MiB 块中途的坏记录 (未知标记/越界各半)',
    bad.length === STRESS_DEVICES &&
      bad.every((f) => (f.sendLimit ?? 0) < 4 * MiB && (f.sendLimit ?? 0) > 3 * MiB),
    `${bad.length} 份; sendLimit 范围 ${Math.min(...bad.map((f) => f.sendLimit ?? 0))}~${Math.max(...bad.map((f) => f.sendLimit ?? 0))}B`,
  );

  const conns = Array.from({ length: STRESS_DEVICES }, () => new UploadConnection(tcpPortGlobal));
  await Promise.all(conns.map((c) => c.ready()));
  await Promise.all(conns.map((c) => c.sendHello([1, 4096])));

  const devices = Array.from({ length: STRESS_DEVICES }, (_, i) => `stress-${String(i).padStart(2, '0')}`);
  const byKey = new Map(manifest.fixtures.map((f) => [`${f.deviceId}/${f.recordId}`, f]));

  // Send every stall frame concurrently. Each connection opens one near-4 MiB
  // DATA frame (declared length close to the 4 MiB transport ceiling) but
  // writes only up to the bad entry header, so all 64 frames are left
  // unfinished at once — the worst case for a receiver that buffers whole
  // frames.
  await Promise.all(
    conns.map(async (conn, i) => {
      const f = byKey.get(`${devices[i]}/rec-bad`)!;
      await conn.sendBegin(
        {
          ...f,
          streamId: 400,
        },
        [1, 4096],
      );
      const frameBody = f.frameBody ?? f.sendLimit ?? 0;
      await conn.sendPartialDataFrame(
        400,
        path.join(FIXTURE_DIR, f.file),
        frameBody,
        f.sendLimit ?? 0,
      );
    }),
  );

  await sleep(600);

  // Every bad record must already be `failed` with its reason queryable via
  // the repair console, even though not one ~4 MiB block was ever completed.
  const queries = await Promise.all(
    devices.map((d) => getRecord(d, 'rec-bad')),
  );
  const reasons = queries.map((q) => q.json?.reason);
  const unknownCount = reasons.filter((r) => r === 'unknown-marker').length;
  const beyondCount = reasons.filter((r) => r === 'entry-beyond-end').length;
  check(
    'E1',
    '块未收齐时即可按设备/记录查到失败原因 (未知标记/越界), 状态 failed',
    queries.every((q) => q.status === 200 && q.json.status === 'failed') &&
      unknownCount === STRESS_DEVICES / 2 &&
      beyondCount === STRESS_DEVICES / 2,
    `failed=${queries.filter((q) => q.json?.status === 'failed').length}/${STRESS_DEVICES} ` +
      `unknown-marker=${unknownCount} entry-beyond-end=${beyondCount}`,
  );

  const incomplete = queries.filter((q) => q.json?.status !== 'failed' || !q.json?.reason);
  check(
    'E2',
    '未收齐的块不计入查询进度 (receivedBytes 只统计完整传输块, 本例为 0)',
    incomplete.length === 0 && queries.every((q) => q.json.receivedBytes === 0),
    `receivedBytes=${[...new Set(queries.map((q) => q.json?.receivedBytes))].join(',')} ` +
      `未失败=${incomplete.length}`,
  );

  const downloads = await Promise.all(
    devices.map((d) => fetch(`${BASE}/api/download?device=${d}&record=rec-bad`)),
  );
  check(
    'E3',
    '坏件正文始终不可下载 (HTTP 404, 带失败原因)',
    downloads.every((r) => r.status === 404),
    `状态集合=${[...new Set(downloads.map((r) => r.status))].join(',')}`,
  );

  // Complete the stalled blocks: deliver the rest of each near-4 MiB DATA
  // frame plus END on the same connection. The record stays failed (its
  // reason is already final), but the connection must remain in sync and
  // usable for the valid record that follows on that very connection.
  await Promise.all(
    conns.map(async (conn, i) => {
      const f = byKey.get(`${devices[i]}/rec-bad`)!;
      const frameBody = f.frameBody ?? f.sendLimit ?? 0;
      await conn.finishPartialDataFrame(400, path.join(FIXTURE_DIR, f.file), frameBody, f.sendLimit ?? 0, [1, 4096]);
    }),
  );

  // On the SAME still-open connections, send one complete valid record each.
  // The earlier failed stream must not disturb framing or the sibling record.
  const goodHashes = await Promise.all(
    conns.map(async (conn, i) => {
      const d = devices[i];
      const good = byKey.get(`${d}/rec-good`)!;
      await runInterleaved(conn, {
        specs: [{ ...good, file: path.join(FIXTURE_DIR, good.file), streamId: 500 }],
        chaos: [1, 4096],
        readChunk: [4096, 65536],
      });
      return `${d}/rec-good`;
    }),
  );
  const goodFinal = await Promise.all(
    devices.map((d) => waitStatus(d, 'rec-good', AVAILABLE, 20_000)),
  );
  check(
    'E5',
    '同连接补齐块后，该连接上补传的有效记录全部验收 available',
    goodHashes.length === STRESS_DEVICES &&
      goodFinal.every((r) => r.status === 'available'),
    `available=${goodFinal.filter((r) => r.status === 'available').length}/${STRESS_DEVICES}`,
  );

  // Byte-exact download of every one of those valid records.
  let goodDownloadOk = true;
  const badDl: string[] = [];
  for (const d of devices) {
    const f = byKey.get(`${d}/rec-good`)!;
    const r = await downloadToFile(d, 'rec-good', path.join(DL_DIR, `stress-${d}__rec-good.bin`));
    if (r.httpStatus !== 200 || r.size !== f.size || r.sha256 !== f.sha256) {
      goodDownloadOk = false;
      badDl.push(`${d}(http=${r.httpStatus},size=${r.size})`);
    }
  }
  check(
    'E6',
    '同连接上的有效记录仍可逐字节下载 (sha256+长度比对)',
    goodDownloadOk,
    goodDownloadOk ? `${STRESS_DEVICES} 份逐字节一致` : `失败=${badDl.slice(0, 5).join(',')}`,
  );

  // Now disconnect every connection. The stalled block's reason must remain.
  for (const c of conns) c.destroy();
  await sleep(500);
  const afterClose = await Promise.all(devices.map((d) => getRecord(d, 'rec-bad')));
  check(
    'E4',
    '随后断线仍保留原失败原因 (不被 connection-closed-incomplete 覆盖)',
    afterClose.every(
      (q, i) => q.json?.status === 'failed' && q.json.reason === reasons[i],
    ),
    `变更=${afterClose.filter((q, i) => q.json?.reason !== reasons[i]).length}`,
  );
  const goodStill = await Promise.all(devices.slice(0, 8).map((d) => getRecord(d, 'rec-good')));
  check(
    'E7',
    '断线后已可用的同连接有效记录仍 available 且可下载',
    goodStill.every((q) => q.json?.status === 'available'),
    `available=${goodStill.filter((q) => q.json?.status === 'available').length}/${goodStill.length}`,
  );

  // Peak RSS must have stayed under the cap throughout this burst.
  const snap = samplerRef!.snapshot();
  check(
    'E8',
    '单进程峰值 RSS 在 64 条停住块的连接下仍 ≤ 192 MiB',
    snap.hwmBytes <= RSS_LIMIT_BYTES,
    `VmHWM=${(snap.hwmBytes / MiB).toFixed(1)} MiB (上限 192 MiB)`,
  );

  // A representative good record from the earlier scenarios must still work.
  const trip = byKey.get('ctrl-1/diag-main');
  if (trip) {
    const r = await downloadToFile('ctrl-1', 'diag-main', path.join(DL_DIR, 'stress-ctrl-1__diag-main.bin'));
    check(
      'E9',
      '压力场景后先前的可用记录仍逐字节一致下载',
      r.httpStatus === 200 && r.size === trip.size && r.sha256 === trip.sha256,
      `bytes=${r.size}`,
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
    '本地归档夹具已生成 (含 3×80MiB 与全部故障样本)',
    manifest.fixtures.length === 140 && fixtureBytes >= 3 * 80 * MiB,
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
    samplerRef = sampler;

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
    await runSection('E', '64 条连接各停住一个近 4 MiB 的块', () => runScenarioE(manifest));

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
        '归档目录恰有 71 份可用正文与 71 份元数据 (93 份失败正文未落盘)',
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
        '查询统计计数正确: 71 available / 69 failed / 0 receiving',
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
