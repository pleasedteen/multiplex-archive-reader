/**
 * Standalone one-command E 对照 runner.
 *
 *   npm run e        (builds first)
 *   ./echeck.sh      (compile + run this)
 *
 * Generates only the E fixtures (64 × ~4 MiB blocks), spawns the single
 * DREC service process on ephemeral loopback ports, runs scenario E
 * (mid-block progress oracle comparison, immediate per-record errors,
 * 64-connection RSS bound, resume + byte-exact downloads), and prints every
 * PASS/FAIL line plus the peak RSS and total wall time. Writes
 * `.run-e/e-result.json` and `.run-e/e-compare.json`. Exits 0 only when
 * every E assertion passes and the whole command stays within 80 s.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { spawn, type ChildProcess } from 'node:child_process';

import { generateEFixtures, type EManifest } from './fixtures';
import { runScenarioE } from './scenario-e';

const MiB = 1024 * 1024;
const BUDGET_MS = 80_000;
const RSS_LIMIT_BYTES = 192 * MiB;

const REPO_ROOT = path.join(__dirname, '..', '..');
const RUN_DIR = process.env.DREC_E_RUN_DIR ?? path.join(REPO_ROOT, '.run-e');
const FIXTURE_E_DIR = path.join(RUN_DIR, 'e-fixtures');
const DATA_DIR = path.join(RUN_DIR, 'server-data');
const DL_DIR = path.join(RUN_DIR, 'downloads');
const LOG_FILE = path.join(RUN_DIR, 'server.log');
const RESULT_FILE = path.join(RUN_DIR, 'e-result.json');
const COMPARE_FILE = path.join(RUN_DIR, 'e-compare.json');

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
  process.stdout.write(
    `${ok ? 'PASS' : 'FAIL'}  ${id.padEnd(12)} ${name}${detail ? `  — ${detail}` : ''}  [${elapsedSec()}s]\n`,
  );
  return !!ok;
}

/* ---------------- server lifecycle + memory ---------------- */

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
            resolve({ tcpPort: j.tcpPort as number, httpPort: j.httpPort as number, child });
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

async function stopServer(child: ChildProcess): Promise<number | null> {
  // Read the kernel high-water mark one last time before shutdown; VmHWM is
  // monotonic and covers the whole run up to exit.
  let hwmBytes: number | null = null;
  if (child.pid) {
    try {
      const text = fs.readFileSync(`/proc/${child.pid}/status`, 'utf8');
      const m = /^VmHWM:\s+(\d+)\s+kB/m.exec(text);
      if (m) hwmBytes = Number(m[1]) * 1024;
    } catch {
      /* exiting */
    }
  }
  if (child.exitCode !== null || child.signalCode !== null) return hwmBytes;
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
  return hwmBytes;
}

function startRssSampler(pid: number): { stop: () => number } {
  let peakKb = 0;
  const timer = setInterval(() => {
    try {
      const text = fs.readFileSync(`/proc/${pid}/status`, 'utf8');
      const m = /^VmRSS:\s+(\d+)\s+kB/m.exec(text);
      if (m) peakKb = Math.max(peakKb, Number(m[1]));
    } catch {
      /* process gone */
    }
  }, 25);
  return {
    stop() {
      clearInterval(timer);
      return peakKb * 1024;
    },
  };
}

/* ---------------- main ---------------- */

async function main(): Promise<number> {
  fs.rmSync(RUN_DIR, { recursive: true, force: true });
  fs.mkdirSync(DL_DIR, { recursive: true });

  process.stdout.write('DREC 场景 E — 64 连接 × 近 4 MiB 大块中段可见性对照\n');
  process.stdout.write(`运行目录: ${RUN_DIR}\n`);
  process.stdout.write(`Node: ${process.version}  平台: ${process.platform}/${process.arch}\n\n`);

  const genStart = Date.now();
  const manifest: EManifest = generateEFixtures(FIXTURE_E_DIR);
  const blockBytes = manifest.blocks.reduce((a, b) => a + b.size, 0);
  check(
    'E-FIX',
    `生成 E 夹具: 64 块 (56 好/4 未知标记/4 越界) + ${manifest.followUps.length} 同连接后续件, 块体合计 ${(blockBytes / MiB).toFixed(1)} MiB`,
    manifest.blocks.length === 64 && blockBytes >= 64 * (4 * MiB - 2048),
    `生成耗时 ${((Date.now() - genStart) / 1000).toFixed(1)}s; 停块正文偏移=${manifest.stallBodyOffset}; 帧前缀=${manifest.framePrefixBytes}B`,
  );

  let child: ChildProcess | null = null;
  let sampler: { stop: () => number } | null = null;
  let finalHwm: number | null = null;
  let rssPeak = 0;

  try {
    const started = await startServer();
    child = started.child;
    sampler = startRssSampler(child.pid ?? 0);
    const base = `http://127.0.0.1:${started.httpPort}`;

    for (let attempt = 0; attempt < 100; attempt += 1) {
      try {
        const h = await fetch(`${base}/healthz`);
        if (h.ok) break;
      } catch {
        await sleep(100);
      }
      await sleep(100);
    }
    const health: any = await (await fetch(`${base}/healthz`)).json();
    check('E-SRV', '单个服务进程健康检查可用', health.ok === true && health.pid === child.pid, `pid=${health.pid}`);

    const result = await runScenarioE({
      tcpPort: started.tcpPort,
      httpBase: base,
      manifest,
      dlDir: DL_DIR,
      comparePath: COMPARE_FILE,
      serverPid: child.pid,
      memoryLimitBytes: RSS_LIMIT_BYTES,
      report: check,
    });

    rssPeak = sampler.stop();
    sampler = null;
    finalHwm = await stopServer(child);
    child = null;

    const hwmForCheck = Math.max(finalHwm ?? 0, result.hwmAtStallBytes ?? 0);
    check(
      'E-MEM',
      '单个服务进程从启动到退出峰值 RSS (VmHWM) ≤ 192 MiB',
      hwmForCheck <= RSS_LIMIT_BYTES,
      `VmHWM=${((finalHwm ?? 0) / MiB).toFixed(1)} MiB; 停块时刻 HWM=${((result.hwmAtStallBytes ?? 0) / MiB).toFixed(1)} MiB; ` +
        `25ms 采样 VmRSS 峰值=${(rssPeak / MiB).toFixed(1)} MiB; 上限=192 MiB`,
    );

    const elapsedMs = Date.now() - t0;
    check(
      'E-BUDGET',
      '一条本地命令在 80 秒内给出对照结果',
      elapsedMs < BUDGET_MS,
      `echeck 总耗时=${(elapsedMs / 1000).toFixed(1)}s (预算 80s, 含 tsc 之外的全部步骤)`,
    );

    const summary = {
      generatedAt: new Date().toISOString(),
      elapsedMs,
      pass: passCount,
      fail: failCount,
      memory: { hwmBytes: finalHwm, hwmAtStallBytes: result.hwmAtStallBytes, rssSamplePeakBytes: rssPeak },
      scenario: {
        ok: result.ok,
        stallConvergedMs: result.stallConvergedMs,
        goodAvailable: result.goodAvailable,
        goodDownloaded: result.goodDownloaded,
        goodDownloadBytes: result.goodDownloadBytes,
        badStillForbidden: result.badStillForbidden,
        followUpsVerified: result.followUpsVerified,
      },
      items,
    };
    fs.writeFileSync(RESULT_FILE, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

    process.stdout.write(
      `\n================ 场景 E 对照汇总: ${passCount} PASS / ${failCount} FAIL / ${(elapsedMs / 1000).toFixed(1)}s ================\n`,
    );
    process.stdout.write(`逐记录对照: ${COMPARE_FILE}\n`);
    process.stdout.write(`机器可读结果: ${RESULT_FILE}\n`);
    process.stdout.write(`服务日志: ${LOG_FILE}\n`);
    if (failCount > 0) {
      process.stdout.write('\n--- server.log 末尾 40 行 ---\n');
      try {
        process.stdout.write(fs.readFileSync(LOG_FILE, 'utf8').split('\n').slice(-40).join('\n'));
      } catch {
        /* no log */
      }
    }
    return failCount === 0 ? 0 : 1;
  } catch (err) {
    check('E-FATAL', 'echeck 主流程失败', false, (err as Error).stack ?? String(err));
    if (sampler) sampler.stop();
    if (child) await stopServer(child);
    const elapsedMs = Date.now() - t0;
    fs.writeFileSync(
      RESULT_FILE,
      `${JSON.stringify({ elapsedMs, pass: passCount, fail: failCount, items, fatal: String(err) }, null, 2)}\n`,
      'utf8',
    );
    return 2;
  }
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err) => {
    process.stderr.write(`echeck fatal: ${(err as Error).stack ?? err}\n`);
    process.exit(2);
  });
