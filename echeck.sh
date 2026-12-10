#!/usr/bin/env bash
#
# DREC 场景 E —— 一条本地对照命令（80 秒内）。
#
# 编译 TypeScript，生成 64 × 近 4 MiB 块夹具，启动单个服务进程，
# 验证：大块停在帧内时按记录可查 receivedBytes / lastValidEntryEnd
# （与独立遍历器逐行对照）、未知标记/越界即时按记录报错、
# 64 连接停块高峰峰值 RSS ≤ 192 MiB、恢复后好件逐字节下载、坏件恒 404、
# 同一连接后续好件可下载。
#
# 退出码 0 表示全部断言通过。完整 A–E 回归请运行 ./retest.sh。
#
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -d node_modules/typescript ]; then
  echo "[echeck] 未发现依赖，请先执行: npm install" >&2
  exit 2
fi

echo "[echeck] 编译 TypeScript ..."
./node_modules/.bin/tsc -p tsconfig.json

echo "[echeck] 运行场景 E 对照 ..."
exec node dist/test/echeck.js "$@"
