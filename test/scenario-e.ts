/**
 * Scenario E — the headline large-block visibility / 64-connection control
 * comparison.
 *
 * 64 TCP connections each open one record and send ONE DATA frame carrying a
 * body close to 4 MiB. Every connection writes only the same coordinated
 * prefix (~2 MiB of body + frame overhead) and then stops INSIDE the block,
 * leaving the frame tail and END late. While all 64 blocks are stalled:
 *
 *   - every record is queryable over HTTP and reports `receivedBytes` plus
 *     `lastValidEntryEnd`;
 *   - the server values are compared row-by-row against the independent
 *     `walkBodyPrefix` oracle computed from the generated fixture files;
 *   - 4 unknown-marker and 4 entry-beyond-end blocks are already judged and
 *     reported failed on their own records (with the last good boundary
 *     preserved), before any block tail/END arrives;
 *   - the single service process peak HWM is checked against 192 MiB.
 *
 * After the barrier the harness resumes every block (remaining frame bytes +
 * END): the 56 good records become available and download byte-exact
 * (sha256 + length), the 8 bad records stay 404 forever, and small valid
 * follow-up records on the first good connection and on every bad connection
 * are uploaded on the SAME connection and verified byte-exact.
 *
 * The scenario is runner-agnostic: `test/echeck.ts` is the standalone one
 * command and `test/retest.ts` embeds it as section E.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import * as crypto from 'node:crypto';
import { pipeline } from 'node:stream/promises';
import { Readable } from 'node:stream';
import type { Socket } from 'node:net';

import { encodeBegin, encodeData, FrameDecoder, IncrementalFrameDecoder } from '../src/protocol';
import { EntryStreamValidator } from '../src/validator';
import { runInterleaved, UploadConnection } from './uploader';
import { walkBodyPrefix, type PrefixWalkResult } from './e-walk';
import {
  E_CONNECTION_COUNT,
  E_GOOD_COUNT,
  E_BAD_MARKER_COUNT,
  E_BAD_OVERRUN_COUNT,
  E_BLOCK_BODY_BYTES,
  type EManifest,
  type EBlockSpec,
} from './fixtures';

const MiB = 1024 * 1024;
const DEFAULT_MEMORY_LIMIT = 192 * MiB;
const STALL_POLL_MS = 120;
const STALL_CONVERGE_TIMEOUT_MS = 25_000;
const TERMINAL_TIMEOUT_MS = 45_000;
const DOWNLOAD_CONCURRENCY = 8;

export type EReport = (id: string, name: string, ok: boolean, detail?: string) => void;

export interface ECompareRow {
  index: number;
  kind: string;
  deviceId: string;
  recordId: string;
  /** Oracle: body bytes present in the sent prefix. */
  expectedReceived: number;
  /** Server DTO receivedBytes at convergence. */
  actualReceived: number | null;
  /** Oracle: last complete legal entry end in the prefix. */
  expectedLastValidEntryEnd: number;
  /** Server DTO lastValidEntryEnd. */
  actualLastValidEntryEnd: number | null;
  expectedStatus: string;
  actualStatus: string | null;
  expectedReason?: string;
  actualReason?: string;
  httpStatus: number | null;
  /** true when every compared field matches the oracle/expectation. */
  match: boolean;
}

export interface EScenarioResult {
  ok: boolean;
  checksPassed: number;
  checksFailed: number;
  rows: ECompareRow[];
  stallConvergedMs: number;
  elapsedMs: number;
  goodAvailable: number;
  goodDownloaded: number;
  goodDownloadBytes: number;
  badStillForbidden: number;
  followUpsVerified: number;
  hwmAtStallBytes: number | null;
  comparePath?: string;
}

export interface EScenarioOptions {
  tcpPort: number;
  httpBase: string;
  manifest: EManifest;
  dlDir: string;
  /** Optional machine-readable per-row comparison output. */
  comparePath?: string;
  /** Server child pid; when given, VmHWM is sampled at the stall peak. */
  serverPid?: number;
  memoryLimitBytes?: number;
  report: EReport;
}

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

function readVmHwmBytes(pid: number | undefined): number | null {
  if (!pid) return null;
  try {
    const text = fs.readFileSync(`/proc/${pid}/status`, 'utf8');
    const m = /^VmHWM:\s+(\d+)\s+kB/m.exec(text);
    return m ? Number(m[1]) * 1024 : null;
  } catch {
    return null;
  }
}

async function getRecord(
  base: string,
  device: string,
  record: string,
): Promise<{ httpStatus: number; json: any }> {
  const url = `${base}/api/record?device=${encodeURIComponent(device)}&record=${encodeURIComponent(record)}`;
  const res = await fetch(url);
  let json: any = null;
  try {
    json = await res.json();
  } catch {
    /* non-json body */
  }
  return { httpStatus: res.status, json };
}

async function waitRecord(
  base: string,
  device: string,
  record: string,
  want: ReadonlySet<string>,
  timeoutMs: number,
): Promise<any> {
  const deadline = Date.now() + timeoutMs;
  let last: any = null;
  while (Date.now() < deadline) {
    const q = await getRecord(base, device, record);
    last = q.json;
    if (q.httpStatus === 200 && want.has(q.json?.status)) return q.json;
    await sleep(150);
  }
  throw new Error(
    `waitRecord ${device}/${record} want=[${[...want].join(',')}] timed out; last=${JSON.stringify(last)}`,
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
  base: string,
  device: string,
  record: string,
  dest: string,
): Promise<{ httpStatus: number; size?: number; sha256?: string; json?: any }> {
  const url = `${base}/api/download?device=${encodeURIComponent(device)}&record=${encodeURIComponent(record)}`;
  const res = await fetch(url);
  if (res.status !== 200) {
    const json = await res.json().catch(() => null);
    return { httpStatus: res.status, json };
  }
  await fs.promises.mkdir(path.dirname(dest), { recursive: true });
  await pipeline(
    Readable.fromWeb(res.body as unknown as Parameters<typeof Readable.fromWeb>[0]),
    fs.createWriteStream(dest),
  );
  const stat = fs.statSync(dest);
  const sha256 = await hashFile(dest);
  return { httpStatus: 200, size: stat.size, sha256 };
}

/** Write a whole Buffer to a socket; the callback fires after flush. */
function writeExact(socket: Socket, buf: Buffer): Promise<void> {
  return new Promise((resolve, reject) => {
    socket.write(buf, (err) => (err ? reject(err) : resolve()));
  });
}

async function poolMap<T, R>(
  items: T[],
  concurrency: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    for (;;) {
      const i = next++;
      if (i >= items.length) return;
      out[i] = await fn(items[i], i);
    }
  });
  await Promise.all(workers);
  return out;
}

interface EHandle {
  block: EBlockSpec;
  conn: UploadConnection;
  frame: Buffer;
}

function expectedReasonFor(kind: EBlockSpec['kind']): string | undefined {
  if (kind === 'unknown-marker') return 'unknown-marker';
  if (kind === 'entry-beyond-end') return 'entry-beyond-end';
  return undefined;
}

function summarizeRows(rows: ECompareRow[]): string {
  return rows.map((r) => `${r.deviceId}:${r.actualStatus}/${r.actualReceived}/${r.actualLastValidEntryEnd}`).join(' ');
}

async function resumeAll(handles: EHandle[], framePrefix: number): Promise<string[]> {
  const errors: string[] = [];
  await Promise.all(
    handles.map(async (h) => {
      try {
        await writeExact(h.conn.socket, h.frame.subarray(framePrefix));
        await h.conn.sendEnd(h.block.streamId, h.block.size, [1, 4096]);
      } catch (err) {
        errors.push(`${h.block.deviceId}: ${(err as Error).message}`);
      }
    }),
  );
  return errors;
}

async function closeHandles(handles: EHandle[]): Promise<void> {
  await Promise.allSettled(handles.map((h) => h.conn.close().catch(() => undefined)));
}

/**
 * Controlled before/after contrast on IDENTICAL bytes: take one real good
 * E block's encoded DATA frame and feed exactly the coordinated stall
 * prefix to (a) the legacy whole-frame `FrameDecoder` (the pre-fix receive
 * path that only dispatched a DATA frame once its tail arrived) and
 * (b) the new `IncrementalFrameDecoder` + `EntryStreamValidator`.
 */
function runCodecContrast(m: EManifest, report: EReport): void {
  const good = m.blocks.find((b) => b.kind === 'good');
  if (!good) {
    report('E-CTRL', '机制对照: 找不到好块样本', false);
    return;
  }
  const body = fs.readFileSync(path.join(m.fixtureDir, good.file));
  const frame = encodeData(good.streamId, body);
  const prefix = frame.subarray(0, m.framePrefixBytes);
  const bodyPrefix = prefix.subarray(9); // strip u32 len + u8 type + u32 streamId
  const walk = walkBodyPrefix(bodyPrefix, good.size);

  // (a) Legacy path: arbitrary small chunks, whole-frame emit only.
  const legacy = new FrameDecoder();
  let legacyFrames = 0;
  let off = 0;
  let chunkSeed = 0;
  while (off < prefix.length) {
    const n = Math.min(prefix.length - off, 3000 + ((chunkSeed * 7919) % 4096));
    legacy.feed(prefix.subarray(off, off + n), () => {
      legacyFrames += 1;
    });
    off += n;
    chunkSeed += 1;
  }

  // (b) New path: incremental payload streaming + same validator semantics.
  const inc = new IncrementalFrameDecoder();
  const validator = new EntryStreamValidator(good.size);
  let streamedBody = 0;
  let dataStarts = 0;
  let dataEnds = 0;
  inc.feed(prefix, {
    onFrame: () => {
      throw new Error('unexpected control frame while feeding a DATA prefix');
    },
    onDataStart: () => {
      dataStarts += 1;
    },
    onDataBody: (_streamId, chunk) => {
      streamedBody += chunk.length;
      validator.feed(chunk);
    },
    onDataEnd: () => {
      dataEnds += 1;
    },
  });

  const legacyBlind = legacyFrames === 0 && legacy.bufferedBytes === prefix.length;
  const incrementalExact =
    dataStarts === 1 &&
    dataEnds === 0 &&
    streamedBody === m.stallBodyOffset &&
    validator.pos === m.stallBodyOffset &&
    validator.lastValidEntryEnd === walk.lastValidEntryEnd;
  report(
    'E-CTRL',
    '同一块停块前缀的机制对照: 旧整帧解码器等块尾 (0 帧发出、整段前缀滞留缓冲, 维修端无进展) ' +
      'vs 增量解码器即时产出 receivedBytes 与最后完整合法条目结束位置',
    legacyBlind && incrementalExact,
    `旧路径: emittedFrames=${legacyFrames} buffered=${legacy.bufferedBytes}B → 查询不到进度; ` +
      `新路径: body=${streamedBody}B validator.pos=${validator.pos} lastValidEntryEnd=${validator.lastValidEntryEnd} ` +
      `(oracle=${walk.lastValidEntryEnd}) dataStart=${dataStarts} frameEnd=${dataEnds}`,
  );
}

export async function runScenarioE(opts: EScenarioOptions): Promise<EScenarioResult> {
  const startedAt = Date.now();
  const m = opts.manifest;
  const eDir = m.fixtureDir;
  const stallBody = m.stallBodyOffset;
  const framePrefix = m.framePrefixBytes;
  const memoryLimit = opts.memoryLimitBytes ?? DEFAULT_MEMORY_LIMIT;

  let checksPassed = 0;
  let checksFailed = 0;
  const report: EReport = (id, name, ok, detail = '') => {
    if (ok) checksPassed += 1;
    else checksFailed += 1;
    opts.report(id, name, ok, detail);
  };

  const rows: ECompareRow[] = [];
  const handles: EHandle[] = [];
  let hwmAtStall: number | null = null;
  let stallConvergedMs = 0;

  const baseResult = (ok: boolean): EScenarioResult => ({
    ok,
    checksPassed,
    checksFailed,
    rows,
    stallConvergedMs,
    elapsedMs: Date.now() - startedAt,
    goodAvailable: 0,
    goodDownloaded: 0,
    goodDownloadBytes: 0,
    badStillForbidden: 0,
    followUpsVerified: 0,
    hwmAtStallBytes: hwmAtStall,
    comparePath: opts.comparePath,
  });

  try {
    /* ------------------------------------------------------------ */
    /* Oracle: walk each fixture's stall prefix independently        */
    /* ------------------------------------------------------------ */
    const oracle = new Map<number, PrefixWalkResult>();
    let oracleShapeOk = true;
    const shapeDetails: string[] = [];
    for (const b of m.blocks) {
      const abs = path.join(eDir, b.file);
      const fd = fs.openSync(abs, 'r');
      try {
        const prefix = Buffer.alloc(stallBody);
        const got = fs.readSync(fd, prefix, 0, stallBody, 0);
        if (got !== stallBody) throw new Error(`short read of ${b.file}: ${got}/${stallBody}`);
        const walk = walkBodyPrefix(prefix, b.size);
        oracle.set(b.index, walk);

        if (b.kind === 'good') {
          const shape = walk.verdict === 'good-prefix' && walk.lastValidEntryEnd < stallBody;
          if (!shape) oracleShapeOk = false;
          shapeDetails.push(`${b.deviceId}:lastEnd=${walk.lastValidEntryEnd}<${stallBody}/${walk.verdict}`);
        } else {
          const want = b.kind === 'unknown-marker' ? 'unknown-marker' : 'entry-beyond-end';
          const shape = walk.verdict === want && walk.lastValidEntryEnd > 0;
          if (!shape) oracleShapeOk = false;
          shapeDetails.push(
            `${b.deviceId}:${walk.verdict}@${walk.faultEntryOffset ?? '?'} lastEnd=${walk.lastValidEntryEnd}`,
          );
        }
      } finally {
        fs.closeSync(fd);
      }
    }

    report(
      'E0',
      `E 夹具对照基线: ${m.counts.connections} 条连接各一份 ${(m.blockBodyBytes / MiB).toFixed(3)} MiB 块 ` +
        `(${m.counts.good} 好 / ${m.counts['unknown-marker']} 未知标记 / ${m.counts['entry-beyond-end']} 越界), ` +
        `统一在正文偏移 ${stallBody} (帧前缀 ${framePrefix}B) 停块`,
      m.blocks.length === E_CONNECTION_COUNT &&
        m.counts.good === E_GOOD_COUNT &&
        m.counts['unknown-marker'] === E_BAD_MARKER_COUNT &&
        m.counts['entry-beyond-end'] === E_BAD_OVERRUN_COUNT &&
        m.blockBodyBytes === E_BLOCK_BODY_BYTES &&
        m.blockBodyBytes + 5 <= 4 * MiB, // frameLen (type+streamId+body) ≤ MAX_FRAME_LEN
      `oracle 形状${oracleShapeOk ? '正确' : '异常'}; 例: ${shapeDetails.slice(0, 3).join(' | ')}`,
    );
    if (!oracleShapeOk) {
      report('E0-oracle', '独立条目遍历器对停块前缀的形状判定与夹具设计一致', false, shapeDetails.join(' | '));
      return baseResult(false);
    }

    /* ------------------------------------------------------------ */
    /* Mechanism contrast: legacy whole-frame decoder vs incremental */
    /* ------------------------------------------------------------ */
    runCodecContrast(m, report);

    /* ------------------------------------------------------------ */
    /* Open 64 connections, BEGIN + one giant DATA frame prefix       */
    /* ------------------------------------------------------------ */
    const openResults = await Promise.allSettled(
      m.blocks.map(async (b): Promise<EHandle> => {
        const conn = new UploadConnection(opts.tcpPort);
        await conn.ready();
        await conn.sendHello([1, 4096]);
        await conn.writeChaos(
          encodeBegin({
            streamId: b.streamId,
            deviceId: b.deviceId,
            recordId: b.recordId,
            declaredLength: b.size,
            sha256: Buffer.from(b.sha256, 'hex'),
          }),
          [1, 4096],
        );

        const body = fs.readFileSync(path.join(eDir, b.file));
        if (body.length !== b.size) throw new Error(`${b.file} size ${body.length} != manifest ${b.size}`);
        const frame = encodeData(b.streamId, body);
        if (frame.length !== b.size + 9) throw new Error(`encoded E frame length ${frame.length} != body+9`);

        // Coordinated stall: only the first `framePrefix` bytes of the single
        // near-4 MiB DATA frame go out; the frame tail stays late.
        await writeExact(conn.socket, frame.subarray(0, framePrefix));
        return { block: b, conn, frame };
      }),
    );

    const openFailures: string[] = [];
    for (const r of openResults) {
      if (r.status === 'fulfilled') handles.push(r.value);
      else openFailures.push((r.reason as Error)?.message ?? String(r.reason));
    }
    handles.sort((a, b) => a.block.index - b.block.index);

    report(
      'E1',
      '64 条连接并发建立、各发 BEGIN 与同一个近 4 MiB DATA 块的前缀后同时停在块内 (连接保持打开)',
      handles.length === m.blocks.length && openFailures.length === 0,
      `stalled=${handles.length}/${m.blocks.length}${openFailures.length ? `; failures=${openFailures.slice(0, 3).join(' | ')}` : ''}`,
    );
    if (handles.length !== m.blocks.length) {
      await closeHandles(handles);
      return baseResult(false);
    }

    /* ------------------------------------------------------------ */
    /* Stall-phase queries: converge to the oracle row-by-row        */
    /* ------------------------------------------------------------ */
    const stallStart = Date.now();
    let lastQueries: Array<{ httpStatus: number; json: any }> = [];
    let converged = false;
    const stallDeadline = Date.now() + STALL_CONVERGE_TIMEOUT_MS;

    while (Date.now() < stallDeadline) {
      lastQueries = await Promise.all(m.blocks.map((b) => getRecord(opts.httpBase, b.deviceId, b.recordId)));
      rows.length = 0;
      for (let i = 0; i < m.blocks.length; i += 1) {
        const b = m.blocks[i];
        const walk = oracle.get(b.index)!;
        const q = lastQueries[i];
        const json = q.json;
        const expectedStatus = b.kind === 'good' ? 'receiving' : 'failed';
        const expectedReason = expectedReasonFor(b.kind);
        const actualLastEnd = typeof json?.lastValidEntryEnd === 'number' ? (json.lastValidEntryEnd as number) : null;
        const actualReceived = typeof json?.receivedBytes === 'number' ? (json.receivedBytes as number) : null;
        const match =
          q.httpStatus === 200 &&
          json?.status === expectedStatus &&
          actualReceived === stallBody &&
          actualLastEnd === walk.lastValidEntryEnd &&
          (b.kind === 'good' || json?.reason === expectedReason);
        rows.push({
          index: b.index,
          kind: b.kind,
          deviceId: b.deviceId,
          recordId: b.recordId,
          expectedReceived: stallBody,
          actualReceived,
          expectedLastValidEntryEnd: walk.lastValidEntryEnd,
          actualLastValidEntryEnd: actualLastEnd,
          expectedStatus,
          actualStatus: (json?.status as string) ?? null,
          expectedReason,
          actualReason: json?.reason ?? undefined,
          httpStatus: q.httpStatus,
          match,
        });
      }
      if (rows.every((r) => r.match)) {
        converged = true;
        break;
      }
      await sleep(STALL_POLL_MS);
    }
    stallConvergedMs = Date.now() - stallStart;
    hwmAtStall = readVmHwmBytes(opts.serverPid);

    const queriedAll =
      lastQueries.length === m.blocks.length && lastQueries.every((q) => q.httpStatus === 200);
    report(
      'E2',
      '停块期间经另一条 HTTP 连接按 设备+记录 查询: 64/64 均 200 且携带 receivedBytes / lastValidEntryEnd',
      converged && queriedAll,
      `converged=${converged} in ${stallConvergedMs}ms; 样例=${summarizeRows(rows.slice(0, 3))}`,
    );

    const goodRows = rows.filter((r) => r.kind === 'good');
    const goodExact =
      goodRows.length === E_GOOD_COUNT &&
      goodRows.every(
        (r) =>
          r.match &&
          r.actualReceived === r.expectedReceived &&
          r.actualLastValidEntryEnd === r.expectedLastValidEntryEnd &&
          r.expectedLastValidEntryEnd < r.expectedReceived,
      );
    const goodExample = goodRows[0];
    report(
      'E3',
      '56 个好块: 服务端已收正文字节数与最后完整合法条目结束位置和独立遍历对照逐记录完全一致',
      goodExact,
      goodExample
        ? `例 ${goodExample.deviceId}/${goodExample.recordId}: received=${goodExample.actualReceived}/${goodExample.expectedReceived} ` +
          `lastValidEntryEnd=${goodExample.actualLastValidEntryEnd}/${goodExample.expectedLastValidEntryEnd} (64 行明细见 e-compare.json)`
        : 'no good rows',
    );

    const midEntry = goodRows.every((r) => r.expectedLastValidEntryEnd < r.expectedReceived);
    report(
      'E4',
      '56 个好块的停点都落在某个条目内部: lastValidEntryEnd 严格小于已收正文字节数 (不是只报总字节)',
      midEntry,
      goodRows
        .slice(0, 4)
        .map((r) => `${r.deviceId}:${r.expectedLastValidEntryEnd}<${r.expectedReceived}`)
        .join(' '),
    );

    const markerRows = rows.filter((r) => r.kind === 'unknown-marker');
    const markerOk = markerRows.length === E_BAD_MARKER_COUNT && markerRows.every((r) => r.match);
    report(
      'E5',
      '4 个未知标记块在块尾/END 到达前即按对应记录报错 failed (unknown-marker)，并保留前一合法条目结束位置',
      markerOk,
      markerRows.map((r) => `${r.deviceId}:${r.actualStatus}/${r.actualReason} lastEnd=${r.actualLastValidEntryEnd}`).join(' '),
    );

    const overRows = rows.filter((r) => r.kind === 'entry-beyond-end');
    const overOk = overRows.length === E_BAD_OVERRUN_COUNT && overRows.every((r) => r.match);
    report(
      'E6',
      '4 个条目越界块一经判定即在对应记录上报错 failed (entry-beyond-end)，并保留前一合法条目结束位置',
      overOk,
      overRows.map((r) => `${r.deviceId}:${r.actualStatus}/${r.actualReason} lastEnd=${r.actualLastValidEntryEnd}`).join(' '),
    );

    const hwmMiB = hwmAtStall === null ? null : hwmAtStall / MiB;
    report(
      'E7',
      '64 连接 × 近 4 MiB 块同时停在块内的高峰时刻，单个服务进程 VmHWM 峰值 ≤ 192 MiB',
      hwmAtStall !== null && hwmAtStall <= memoryLimit,
      hwmMiB === null
        ? '/proc/<pid>/status 不可读'
        : `VmHWM=${hwmMiB.toFixed(1)} MiB; 上限=192 MiB (块体随帧流式落盘/校验, 不累积整帧缓冲)`,
    );

    if (!converged) {
      await resumeAll(handles, framePrefix);
      await closeHandles(handles);
      return baseResult(false);
    }

    /* ------------------------------------------------------------ */
    /* Resume: send the late frame tails + END for all 64          */
    /* ------------------------------------------------------------ */
    const resumeErrors = await resumeAll(handles, framePrefix);
    report(
      'E8-pre',
      '恢复发送: 64 条连接补齐块尾字节并发送 END 结束位置',
      resumeErrors.length === 0,
      resumeErrors.length ? resumeErrors.slice(0, 3).join(' | ') : '64/64 resumed',
    );

    // Wait for all block records to reach their terminal state with the
    // expected verdict / checksum.
    const terminalDeadline = Date.now() + TERMINAL_TIMEOUT_MS;
    let terminalOk = false;
    let finalDtos = new Map<number, any>();
    while (Date.now() < terminalDeadline) {
      const qs = await Promise.all(m.blocks.map((b) => getRecord(opts.httpBase, b.deviceId, b.recordId)));
      finalDtos = new Map(m.blocks.map((b, i) => [b.index, qs[i].json]));
      const ok = m.blocks.every((b) => {
        const j = finalDtos.get(b.index);
        if (!j) return false;
        if (b.kind === 'good') return j.status === 'available' && j.sha256 === b.sha256 && j.size === b.size;
        return j.status === 'failed' && j.reason === expectedReasonFor(b.kind);
      });
      if (ok) {
        terminalOk = true;
        break;
      }
      await sleep(200);
    }
    const goodAvailable = m.blocks.filter(
      (b) => b.kind === 'good' && finalDtos.get(b.index)?.status === 'available',
    ).length;
    report(
      'E8',
      '恢复后 56 个好块全部验收 available (size/sha256 与夹具一致); 8 个坏块维持 failed',
      terminalOk && goodAvailable === E_GOOD_COUNT,
      `goodAvailable=${goodAvailable}/56; ` +
        m.blocks
          .filter((b) => b.kind !== 'good')
          .map((b) => `${b.deviceId}=${finalDtos.get(b.index)?.status}/${finalDtos.get(b.index)?.reason ?? '-'}`)
          .join(' '),
    );

    /* ------------------------------------------------------------ */
    /* Downloads: good byte-exact, bad always 404                   */
    /* ------------------------------------------------------------ */
    const goodBlocks = m.blocks.filter((b) => b.kind === 'good');
    const dlResults = await poolMap(goodBlocks, DOWNLOAD_CONCURRENCY, async (b) => {
      const dest = path.join(opts.dlDir, 'e', `${b.deviceId}__block.bin`);
      const r = await downloadToFile(opts.httpBase, b.deviceId, b.recordId, dest);
      return { b, r, ok: r.httpStatus === 200 && r.size === b.size && r.sha256 === b.sha256 };
    });
    const goodDownloaded = dlResults.filter((x) => x.ok).length;
    const goodDownloadBytes = dlResults.reduce((a, x) => a + (x.r.size ?? 0), 0);
    const firstBadDl = dlResults.find((x) => !x.ok);
    report(
      'E9',
      '恢复后同一批连接上的 56 个好件经 HTTP 逐字节下载比对全部一致 (sha256+长度)',
      goodDownloaded === E_GOOD_COUNT,
      goodDownloaded === E_GOOD_COUNT
        ? `${goodDownloaded}/56 文件, 共 ${(goodDownloadBytes / MiB).toFixed(1)} MiB, 例 ${goodBlocks[0].deviceId} sha=${dlResults[0]?.r.sha256?.slice(0, 20)}…`
        : `失败例 ${firstBadDl?.b.deviceId}: http=${firstBadDl?.r.httpStatus} size=${firstBadDl?.r.size} sha=${firstBadDl?.r.sha256 ?? '-'}`,
    );

    const badBlocks = m.blocks.filter((b) => b.kind !== 'good');
    const badDl = await poolMap(badBlocks, 8, async (b) => {
      const r = await downloadToFile(
        opts.httpBase,
        b.deviceId,
        b.recordId,
        path.join(opts.dlDir, 'e', 'forbidden', `${b.deviceId}__block.bin`),
      );
      return {
        b,
        r,
        ok:
          r.httpStatus === 404 &&
          r.json?.error === 'record-failed' &&
          r.json?.reason === expectedReasonFor(b.kind),
      };
    });
    const badStillForbidden = badDl.filter((x) => x.ok).length;
    report(
      'E10',
      '8 个坏件 (未知标记/越界) 恢复发送后始终不可下载: 下载接口 404 record-failed 且原因正确',
      badStillForbidden === E_BAD_MARKER_COUNT + E_BAD_OVERRUN_COUNT,
      badDl.map((x) => `${x.b.deviceId}:http=${x.r.httpStatus}/${x.r.json?.reason ?? '-'}`).join(' '),
    );

    /* ------------------------------------------------------------ */
    /* Same-connection follow-up good records (incl. bad devices)    */
    /* ------------------------------------------------------------ */
    const byDevice = new Map<string, EHandle>();
    for (const h of handles) byDevice.set(h.block.deviceId, h);

    let followOk = 0;
    const followDetails: string[] = [];
    for (let k = 0; k < m.followUps.length; k += 1) {
      const f = m.followUps[k];
      const h = byDevice.get(f.deviceId);
      if (!h) {
        followDetails.push(`${f.deviceId}/${f.recordId}: no stalled connection`);
        continue;
      }
      try {
        const spec = { ...f, file: path.join(eDir, f.file), streamId: 8000 + k };
        await runInterleaved(h.conn, {
          specs: [spec],
          chaos: [1, 4096],
          readChunk: [4096, 65536],
        });
        const dto = await waitRecord(opts.httpBase, f.deviceId, f.recordId, new Set(['available']), 30_000);
        const dest = path.join(opts.dlDir, 'e', 'follow', `${f.deviceId}__${f.recordId}.bin`);
        const r = await downloadToFile(opts.httpBase, f.deviceId, f.recordId, dest);
        const ok = dto.status === 'available' && r.httpStatus === 200 && r.size === f.size && r.sha256 === f.sha256;
        if (ok) followOk += 1;
        followDetails.push(`${f.deviceId}/${f.recordId}:${dto.status}/${r.httpStatus}${ok ? '' : ' MISMATCH'}`);
      } catch (err) {
        followDetails.push(`${f.deviceId}/${f.recordId}: ${(err as Error).message}`);
      }
    }
    report(
      'E11',
      '恢复后的同一连接上, 首个好连接与 8 个坏设备各自的后续有效记录均正常验收并逐字节下载',
      followOk === m.followUps.length,
      `${followOk}/${m.followUps.length}; ${followDetails.slice(0, 4).join(' ')}`,
    );

    await closeHandles(handles);

    const ok =
      checksFailed === 0 &&
      converged &&
      terminalOk &&
      goodDownloaded === E_GOOD_COUNT &&
      badStillForbidden === E_BAD_MARKER_COUNT + E_BAD_OVERRUN_COUNT &&
      followOk === m.followUps.length;
    const result = baseResult(ok);
    result.goodAvailable = goodAvailable;
    result.goodDownloaded = goodDownloaded;
    result.goodDownloadBytes = goodDownloadBytes;
    result.badStillForbidden = badStillForbidden;
    result.followUpsVerified = followOk;

    if (opts.comparePath) {
      fs.mkdirSync(path.dirname(opts.comparePath), { recursive: true });
      fs.writeFileSync(
        opts.comparePath,
        `${JSON.stringify(
          {
            generatedAt: new Date().toISOString(),
            stallBodyOffset: stallBody,
            framePrefixBytes: framePrefix,
            hwmAtStallBytes: hwmAtStall,
            rows,
          },
          null,
          2,
        )}\n`,
        'utf8',
      );
    }
    return result;
  } catch (err) {
    report('E-EXC', 'E 场景执行抛出异常', false, (err as Error).stack ?? String(err));
    await closeHandles(handles);
    return baseResult(false);
  }
}
