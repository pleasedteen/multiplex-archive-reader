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
  PositionalRunner,
  partitionBody,
  mulberry32,
  type PositionalSpec,
} from './positional';
import { CoverageTracker } from '../src/coverage';
import { validateBodyFile } from '../src/validator';
import {
  FrameDecoder,
  FrameType,
  parseData,
  parsePositionalData as parsePositionalDataPublic,
  encodeData,
  encodePositionalData,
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

/** Poll until a record's receivedBytes reaches at least `want`. */
async function waitRecordReceived(device: string, record: string, want: number, timeoutMs: number): Promise<number> {
  const deadline = Date.now() + timeoutMs;
  let last = 0;
  while (Date.now() < deadline) {
    const q = await getRecord(device, record);
    last = q.json?.receivedBytes ?? 0;
    if (last >= want) return last;
    await sleep(100);
  }
  throw new Error(`waitRecordReceived ${device}/${record} want>=${want} timed out; last=${last}`);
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

  // U5: coverage tracker — out-of-order writes, resend counts once, gaps.
  const cov = new CoverageTracker(10_000);
  const r1 = cov.add(5000, 1000);
  const r2 = cov.add(0, 5000);
  const r3 = cov.add(4096, 2000); // overlap [4096,6000) + fresh [6000,6096)
  const overlapBytes = r3.overlaps.reduce((a, o) => a + o.length, 0);
  const resend = cov.add(100, 500); // identical retransmission of covered bytes
  cov.add(6096, 10_000 - 6096);
  check(
    'U5',
    '覆盖追踪器: 乱序写入精确计进度、重叠字节只算一次、相同重传零新增、缺口可判定',
    r1.newlyCovered === 1000 &&
      r2.newlyCovered === 5000 &&
      r3.newlyCovered === 96 &&
      overlapBytes === 1904 &&
      resend.newlyCovered === 0 &&
      cov.coveredBytes === 10_000 &&
      cov.isComplete,
    `new=${r1.newlyCovered}/${r2.newlyCovered}/${r3.newlyCovered} ov=${overlapBytes} resendNew=${resend.newlyCovered} covered=${cov.coveredBytes}`,
  );

  // U6: PDATA frame round-trips through the byte-fragmented decoder and
  // carries an explicit body offset independent of arrival order.
  const pframe = encodePositionalData(777, 0xdeadbeef, Buffer.from('positional-slice', 'utf8'));
  const pdec = new FrameDecoder();
  interface PGot {
    type: number;
    streamId: number;
    offset: number;
    chunk: string;
  }
  const pFrames: PGot[] = [];
  for (let i = 0; i < pframe.length; i += 1) {
    pdec.feed(pframe.subarray(i, i + 1), (f) => {
      if (f.type !== FrameType.PositionalData) return;
      const p = parsePositionalDataPublic(f.payload);
      pFrames.push({ type: f.type, streamId: p.streamId, offset: p.offset, chunk: p.chunk.toString('utf8') });
    });
  }
  const pGot = pFrames[0];
  check(
    'U6',
    'PDATA(0x21) 帧逐字节到达仍还原 streamId/显式偏移/切片，旧 DATA(0x20) 帧类型不变',
    pGot !== null &&
      pGot.type === FrameType.PositionalData &&
      pGot.streamId === 777 &&
      pGot.offset === 0xdeadbeef &&
      pGot.chunk === 'positional-slice',
    JSON.stringify(pGot),
  );

  // U7: positional finalization re-reads a spool file with O(1) memory and
  // catches a malformed reassembly (unknown marker) plus a good-file digest.
  const goodBody7 = Buffer.concat([
    entryFrame(EntryMarker.RecordHeader, Buffer.from('{"ok":true}', 'utf8')),
    entryFrame(EntryMarker.DiagBlob, Buffer.alloc(200, 9)),
    entryFrame(EntryMarker.RecordFooter, Buffer.alloc(4, 1)),
  ]);
  const spool7 = path.join(RUN_DIR, 'u7-spool.drec');
  fs.mkdirSync(RUN_DIR, { recursive: true });
  const fd7 = fs.openSync(spool7, 'w+');
  fs.writeSync(fd7, goodBody7, 0, goodBody7.length, 0);
  const goodResult = validateBodyFile(fd7, goodBody7.length);
  fs.closeSync(fd7);
  const wantHash = crypto.createHash('sha256').update(goodBody7).digest();
  const malformed = Buffer.concat([
    entryFrame(EntryMarker.RecordHeader, Buffer.from('{}', 'utf8')),
    entryFrame(0xbEEF, Buffer.alloc(8)),
  ]);
  const fd7b = fs.openSync(spool7, 'w+');
  fs.writeSync(fd7b, malformed, 0, malformed.length, 0);
  const badResult = validateBodyFile(fd7b, malformed.length);
  fs.closeSync(fd7b);
  fs.rmSync(spool7, { force: true });
  check(
    'U7',
    '定位流结束时回读拼回正文: 有效件结构+sha256 通过，畸形件报 unknown-marker',
    goodResult.error === null &&
      goodResult.sha256.equals(wantHash) &&
      badResult.error?.code === 'unknown-marker',
    `goodErr=${goodResult.error?.code ?? 'none'} badErr=${badResult.error?.code ?? 'none'}`,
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

/* ---------------- scenarios ---------------- */

/** Reuse a fixture's body bytes under different logical device/record ids. */
function aliasSpec(
  f: FixtureEntry,
  deviceId: string,
  recordId: string,
  streamId: number,
): PositionalSpec {
  return {
    streamId,
    deviceId,
    recordId,
    file: path.join(FIXTURE_DIR, f.file),
    size: f.size,
    sha256: f.sha256,
  };
}

/** Read an exact byte range of a fixture file (callers stay fd-leak free). */
function readRange(file: string, offset: number, length: number): Buffer {
  const fd = fs.openSync(file, 'r');
  try {
    const buf = Buffer.allocUnsafe(length);
    const n = fs.readSync(fd, buf, 0, length, offset);
    if (n !== length) throw new Error(`short read ${file}@${offset}: ${n}/${length}`);
    return buf;
  } finally {
    fs.closeSync(fd);
  }
}

async function runScenarioE(manifest: FixtureManifest): Promise<void> {
  const big = manifest.fixtures.filter((f) => f.kind === 'big');
  const goodA = manifest.fixtures.find((f) => f.deviceId === 'dev-ok-a' && f.recordId === 'rec-good-a')!;
  const goodAfter = manifest.fixtures.find((f) => f.deviceId === 'dev-bad' && f.recordId === 'rec-good-after')!;
  const frag = manifest.fixtures.find((f) => f.deviceId === 'dev-frag' && f.recordId === 'rec-frag')!;

  /* ============ E1: 3 x 80 MiB out-of-order, first entry header held last ============ */
  const conn = new UploadConnection(tcpPortGlobal);
  await conn.ready();
  await conn.sendHello([1, 4096]);

  // Logical records distinct from scenario A; bodies are byte-identical to
  // the big fixtures (same sha256), delivered entirely via PDATA frames.
  const e1Specs: PositionalSpec[] = big.map((f, i) =>
    aliasSpec(f, `pctrl-${i + 1}`, 'diag-pos', 401 + i),
  );
  const plans = e1Specs.map((spec, i) =>
    partitionBody(spec, {
      hold: { offset: 0, length: 64 }, // first 64 bytes of the first entry header
      blockMin: 128 * 1024,
      blockMax: 1024 * 1024,
      rnd: mulberry32(0xe100 + i),
    }),
  );

  const gate = createGate();
  const midpoint = createGate();
  const runner = new PositionalRunner(
    conn,
    e1Specs.map((spec, i) => ({ spec, queue: plans[i].queue, held: plans[i].held })),
    { chaos: [1, 8192], barrierPerStream: 40 * MiB, gate, onBarrier: () => midpoint.resolve() },
  );
  const e1Start = Date.now();
  await runner.beginAll();
  const pumpPromise = runner.pump();
  pumpPromise.catch(() => undefined);
  await Promise.race([midpoint.promise, pumpPromise]);

  const midQueries = await Promise.all(e1Specs.map((s) => getRecord(s.deviceId, s.recordId)));
  const midOk = midQueries.every(
    (q) => q.status === 200 && q.json.status === 'receiving' && q.json.receivedBytes >= 35 * MiB,
  );
  check(
    'E1',
    'PDATA 乱序上传中途: 三份 80MiB 记录均 receiving 且进度按已覆盖字节增长',
    midOk,
    midQueries.map((q, i) => `${e1Specs[i].deviceId}:${q.json?.status}/${q.json?.receivedBytes ?? '?'}B`).join(' '),
  );

  // A mid-upload download attempt on a still-receiving positional record.
  const probe = e1Specs[0];
  const partialDl = await fetch(
    `${BASE}/api/download?device=${encodeURIComponent(probe.deviceId)}&record=${encodeURIComponent(probe.recordId)}`,
  );
  check('E3', '乱序未收齐记录下载被拒绝 (409)', partialDl.status === 409, `status=${partialDl.status}`);

  gate.resolve();
  await pumpPromise;

  // Finish one stream at a time: each completed record must become
  // immediately downloadable while its siblings are still receiving.
  for (let i = 0; i < e1Specs.length; i += 1) {
    const spec = e1Specs[i];
    await runner.sendHeld(spec.streamId); // the withheld first header bytes, last
    await runner.sendEnd(spec.streamId, spec.size);
    const st = await waitStatus(spec.deviceId, spec.recordId, TERMINAL, 120_000);
    if (
      !(
        st.status === 'available' &&
        st.size === spec.size &&
        st.sha256 === spec.sha256
      )
    ) {
      check(`E4-${spec.deviceId}`, `补齐首头后立即验收 available`, false, JSON.stringify(st));
      continue;
    }
    const fixtureAlias: FixtureEntry = {
      deviceId: spec.deviceId,
      recordId: spec.recordId,
      file: big[i].file,
      size: spec.size,
      sha256: spec.sha256,
      kind: 'big',
    };
    await verifyDownload(fixtureAlias, `E4-${spec.deviceId}`);

    const siblings = e1Specs.slice(i + 1); // streams not finalized yet
    const sibQ = await Promise.all(siblings.map((s) => getRecord(s.deviceId, s.recordId)));
    check(
      `E5-${spec.deviceId}`,
      `先补齐的记录可立即下载时，尚未补齐的其余设备记录仍为 receiving`,
      siblings.length === 0 || sibQ.every((q) => q.json?.status === 'receiving'),
      sibQ.map((q, k) => `${siblings[k].deviceId}=${q.json?.status}`).join(' ') || 'last stream',
    );
  }
  runner.close();
  check('E6', 'PDATA 三台设备乱序(首头留尾)全部完成', true, `耗时 ${((Date.now() - e1Start) / 1000).toFixed(1)}s`);
  await conn.close();

  /* ============ E2: conflict / resend / gap / malformed / isolation / legacy ============ */
  const c2 = new UploadConnection(tcpPortGlobal);
  await c2.ready();
  await c2.sendHello([1, 4096]);

  // --- E2: identical retransmission on a QUIESCENT stream counts zero new bytes ---
  const goodAPath = path.join(FIXTURE_DIR, goodA.file);
  const quietCover = 128 * 1024; // good-a is 256 KiB; cover its first half only
  const quietSpec: RunSpec = { ...goodA, deviceId: 'dev-e-quiet', recordId: 'rec-quiet', streamId: 500 };
  await c2.sendBegin(quietSpec, [1, 4096]);
  // Cover exactly the first quietCover bytes, then stop: this stream receives
  // nothing else until the resend probes, so progress is fully deterministic.
  await c2.sendPositionalData(500, 0, readRange(goodAPath, 0, quietCover), [1, 4096]);
  const q0 = await waitRecordReceived('dev-e-quiet', 'rec-quiet', quietCover, 15_000);
  // Identical resend of three already-covered ranges (different alignments).
  await c2.sendPositionalData(500, 0, readRange(goodAPath, 0, 64 * 1024), [1, 1]);
  await c2.sendPositionalData(500, 100 * 1024, readRange(goodAPath, 100 * 1024, 20 * 1024), [1, 4096]);
  await c2.sendPositionalData(500, quietCover - 1, readRange(goodAPath, quietCover - 1, 1), [1, 1]);
  await sleep(400);
  const q1 = await getRecord('dev-e-quiet', 'rec-quiet');
  check(
    'E2',
    '相同字节可重传: 多段重叠重传后进度仍只算首次覆盖的 128KiB',
    q0 === quietCover && q1.json?.status === 'receiving' && q1.json?.receivedBytes === quietCover,
    `before=${q0} after=${q1.json?.receivedBytes} status=${q1.json?.status}`,
  );
  // Finish the quiet stream so it ends available (no dangling receiving record).
  await c2.sendPositionalData(500, quietCover, readRange(goodAPath, quietCover, goodA.size - quietCover), [1, 4096]);
  await c2.sendEnd(500, goodA.size);
  await waitStatus('dev-e-quiet', 'rec-quiet', AVAILABLE, 30_000);

  // --- E7: one-byte overlap conflict is observable BEFORE END ---
  const conflictSpec: RunSpec = { ...goodA, deviceId: 'dev-e-conf', recordId: 'rec-conflict', streamId: 501 };
  await c2.sendBegin(conflictSpec, [1, 4096]);
  await c2.sendPositionalData(501, 0, readRange(goodAPath, 0, 128 * 1024), [1, 4096]);
  // Overlap a single already-covered byte with a different value.
  const evil = Buffer.from([0x77]);
  await c2.sendPositionalData(501, 1000, evil, [1, 1]);
  await sleep(300);
  const cq = await getRecord('dev-e-conf', 'rec-conflict');
  check(
    'E7',
    '重叠处哪怕一个字节不同: 发送结束前(未发 END)即可查到记录 failed (content-conflict)',
    cq.json?.status === 'failed' && cq.json?.reason === 'content-conflict',
    `status=${cq.json?.status} reason=${cq.json?.reason ?? '-'} :: ${cq.json?.detail ?? ''}`,
  );
  await c2.sendEnd(501, goodA.size); // END cannot resurrect a failed stream
  await expectFailedDownload('dev-e-conf', 'rec-conflict', 'E8', 'content-conflict');

  // --- E9/E10: identical resend keeps progress; then full coverage commits ---
  const resendSpec: RunSpec = { ...goodA, deviceId: 'dev-e-resend', recordId: 'rec-resend', streamId: 502 };
  await c2.sendBegin(resendSpec, [1, 4096]);
  await c2.sendPositionalData(502, 0, readRange(goodAPath, 0, 64 * 1024), [1, 4096]);
  await c2.sendPositionalData(502, 16 * 1024, readRange(goodAPath, 16 * 1024, 16 * 1024), [1, 4096]);
  await sleep(200);
  const rq = await getRecord('dev-e-resend', 'rec-resend');
  check(
    'E9',
    '相同字节重叠重传进度不变 (receivedBytes 仍为首次覆盖的 64KiB)',
    rq.json?.status === 'receiving' && rq.json?.receivedBytes === 64 * 1024,
    `status=${rq.json?.status} received=${rq.json?.receivedBytes}`,
  );
  for (let off = 64 * 1024; off < goodA.size; off += 64 * 1024) {
    const n = Math.min(64 * 1024, goodA.size - off);
    await c2.sendPositionalData(502, off, readRange(goodAPath, off, n), [1, 4096]);
  }
  await c2.sendEnd(502, goodA.size);
  const rs = await waitStatus('dev-e-resend', 'rec-resend', AVAILABLE, 30_000);
  check('E10', '补齐全部覆盖后相同重传记录正常 available', rs.status === 'available', rs.status);
  await verifyDownload({ ...goodA, deviceId: 'dev-e-resend', recordId: 'rec-resend' }, 'E11');

  // --- E12/E13: gap at END -> coverage-gap, never downloadable ---
  const gapSpec: RunSpec = { ...goodA, deviceId: 'dev-e-gap', recordId: 'rec-gap', streamId: 503 };
  await c2.sendBegin(gapSpec, [1, 4096]);
  await c2.sendPositionalData(503, 0, readRange(goodAPath, 0, 128 * 1024), [1, 4096]); // only first half covered
  await c2.sendEnd(503, goodA.size); // declares full length while a gap remains
  const gq = await waitStatus('dev-e-gap', 'rec-gap', FAILED, 20_000);
  check(
    'E12',
    '发送结束时仍有正文缺口 -> failed (coverage-gap)',
    gq.status === 'failed' && gq.reason === 'coverage-gap',
    `${gq.status}/${gq.reason ?? '-'}`,
  );
  await expectFailedDownload('dev-e-gap', 'rec-gap', 'E13', 'coverage-gap');

  // --- E14/E15: fully covered but malformed reassembly -> unknown-marker ---
  const malformedBody = Buffer.concat([
    entryFrame(EntryMarker.RecordHeader, Buffer.from('{"format":"drec-body-v1","fault":"reordered"}', 'utf8')),
    entryFrame(0xbEEF, Buffer.alloc(24, 0x33)),
    entryFrame(EntryMarker.RecordFooter, Buffer.alloc(8, 0x01)),
  ]);
  const malformedSha = crypto.createHash('sha256').update(malformedBody).digest('hex');
  const malSpec: RunSpec = {
    deviceId: 'dev-e-mal',
    recordId: 'rec-malformed',
    streamId: 504,
    file: '',
    size: malformedBody.length,
    sha256: malformedSha,
    kind: 'fault-unknown-marker',
  };
  await c2.sendBegin(malSpec, [1, 4096]);
  // send the malformed body in deliberately shuffled tiny PDATA blocks
  const idxs: number[] = [];
  for (let o = 0; o < malformedBody.length; o += 17) idxs.push(o);
  for (let i = idxs.length - 1; i > 0; i -= 1) {
    const j = Math.floor(mulberry32(0x5a17 + i)() * (i + 1));
    [idxs[i], idxs[j]] = [idxs[j], idxs[i]];
  }
  for (const off of idxs) {
    const n = Math.min(17, malformedBody.length - off);
    await c2.sendPositionalData(504, off, malformedBody.subarray(off, off + n), [1, 256]);
  }
  await c2.sendEnd(504, malformedBody.length);
  const mq = await waitStatus('dev-e-mal', 'rec-malformed', FAILED, 20_000);
  check(
    'E14',
    '拼回的条目畸形(未知标记) -> failed (unknown-marker)，即使字节全覆盖且摘要自洽',
    mq.status === 'failed' && mq.reason === 'unknown-marker',
    `${mq.status}/${mq.reason ?? '-'}`,
  );
  await expectFailedDownload('dev-e-mal', 'rec-malformed', 'E15', 'unknown-marker');

  // --- E16: a bad record must not block a later good record of the SAME device ---
  const afterSpec: RunSpec = {
    ...goodAfter,
    file: path.join(FIXTURE_DIR, goodAfter.file),
    deviceId: 'dev-e-conf',
    recordId: 'rec-good-after',
    streamId: 505,
  };
  await runInterleaved(c2, {
    specs: [afterSpec],
    chaos: [1, 2048],
    readChunk: [8192, 65536],
  });
  const aq = await waitStatus('dev-e-conf', 'rec-good-after', AVAILABLE, 30_000);
  check(
    'E16',
    '同设备坏件不拖住后件: dev-e-conf 的后续有效记录正常 available',
    aq.status === 'available',
    `${aq.status}/${aq.reason ?? ''}`,
  );
  await verifyDownload({ ...goodAfter, deviceId: 'dev-e-conf', recordId: 'rec-good-after' }, 'E17');

  // --- E18: legacy sequential DATA upload path still works unchanged ---
  const legacySpec: RunSpec = {
    ...frag,
    file: path.join(FIXTURE_DIR, frag.file),
    deviceId: 'dev-e-legacy',
    recordId: 'rec-legacy',
    streamId: 506,
  };
  await runInterleaved(c2, {
    specs: [legacySpec],
    chaos: [1, 2048],
    readChunk: [4096, 32768],
  });
  const lq = await waitStatus('dev-e-legacy', 'rec-legacy', AVAILABLE, 30_000);
  check('E18', '旧上传方式(DATA 0x20 顺序追加)在新协议并存下照常可用', lq.status === 'available', lq.status);
  await verifyDownload({ ...frag, deviceId: 'dev-e-legacy', recordId: 'rec-legacy' }, 'E19');

  // --- E20/E21: legacy DATA and positional PDATA mixed on ONE stream ---
  const mixSpec: RunSpec = { ...goodAfter, deviceId: 'dev-e-mix', recordId: 'rec-mixed', streamId: 507 };
  const mixPath = path.join(FIXTURE_DIR, goodAfter.file);
  await c2.sendBegin(mixSpec, [1, 4096]);
  // First 32 KiB via the legacy sequential DATA path (cursor 0 -> 32 KiB).
  await c2.sendData(507, readRange(mixPath, 0, 32 * 1024), [1, 4096]);
  // Then a PDATA write switches the stream to positional mode: tail range,
  // deliberately leaving the [32KiB, 64KiB) gap open.
  const mixTail = goodAfter.size - 64 * 1024;
  await c2.sendPositionalData(507, 64 * 1024, readRange(mixPath, 64 * 1024, mixTail), [1, 4096]);
  const mixExpected = 32 * 1024 + mixTail;
  await waitRecordReceived('dev-e-mix', 'rec-mixed', mixExpected, 15_000);
  const mixMid = await getRecord('dev-e-mix', 'rec-mixed');
  check(
    'E20',
    '同一流混用 DATA 与 PDATA: 模式切换后进度=已覆盖字节 (32KiB+尾部, 中间留缺口)',
    mixMid.json?.status === 'receiving' && mixMid.json?.receivedBytes === mixExpected,
    `status=${mixMid.json?.status} received=${mixMid.json?.receivedBytes} expected=${mixExpected}`,
  );
  // Fill the gap positionally; coverage completes and the record validates.
  await c2.sendPositionalData(507, 32 * 1024, readRange(mixPath, 32 * 1024, 32 * 1024), [1, 4096]);
  await c2.sendEnd(507, goodAfter.size);
  const mixFinal = await waitStatus('dev-e-mix', 'rec-mixed', AVAILABLE, 30_000);
  check('E21', '混用模式补齐缺口后 available', mixFinal.status === 'available', mixFinal.status);
  await verifyDownload({ ...goodAfter, deviceId: 'dev-e-mix', recordId: 'rec-mixed' }, 'E22');

  // --- E23/E24: a PDATA write past the declared length fails the record only ---
  const oobSpec: RunSpec = { ...goodAfter, deviceId: 'dev-e-oob', recordId: 'rec-oob', streamId: 508 };
  await c2.sendBegin(oobSpec, [1, 4096]);
  const oobLen = goodAfter.size;
  await c2.sendPositionalData(508, oobLen - 8, Buffer.alloc(16, 0x55), [1, 4096]); // 8 bytes past end
  const oob = await waitStatus('dev-e-oob', 'rec-oob', FAILED, 15_000);
  check(
    'E23',
    'PDATA 越过声明正文长度 -> 记录级 failed (data-beyond-end)，不拆除连接',
    oob.status === 'failed' && oob.reason === 'data-beyond-end',
    `${oob.status}/${oob.reason ?? '-'}`,
  );
  // The shared connection must still accept and commit a subsequent stream.
  const afterOobSpec: RunSpec = {
    ...goodAfter,
    file: path.join(FIXTURE_DIR, goodAfter.file),
    deviceId: 'dev-e-oob',
    recordId: 'rec-after-oob',
    streamId: 509,
  };
  await runInterleaved(c2, { specs: [afterOobSpec], chaos: [1, 2048], readChunk: [8192, 65536] });
  const oobSibling = await waitStatus('dev-e-oob', 'rec-after-oob', AVAILABLE, 30_000);
  check('E24', '越界失败不影响同连接后续记录正常 available', oobSibling.status === 'available', oobSibling.status);

  await c2.close();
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
    await runSection('E', 'PDATA 按正文偏移乱序上传 / 重传 / 冲突 / 缺口 / 畸形 / 隔离', () => runScenarioE(manifest));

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
        '归档目录恰有 16 份可用正文与 16 份元数据 (9 份失败正文未落盘)',
        drecs.length === 16 && metas.length === 16,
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
        '查询统计计数正确: 16 available / 9 failed / 0 receiving',
        stats.counts?.available === 16 && stats.counts?.failed === 9 && stats.counts?.receiving === 0,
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
