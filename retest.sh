#!/usr/bin/env bash
#
# DREC 归档接收服务 —— 一条复测命令。
# 前置：已在本目录执行过 `npm install`（安装 typescript 与 @types/node）。
# 本脚本会编译 TypeScript，生成本地夹具，启动单个服务进程并逐项断言，
# 80 秒内输出每项 PASS/FAIL。退出码 0 表示全部通过。
#
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -d node_modules/typescript ]; then
  echo "[retest] 未发现依赖，请先执行: npm install" >&2
  exit 2
fi

echo "[retest] 编译 TypeScript ..."
./node_modules/.bin/tsc -p tsconfig.json

echo "[retest] 运行复测 ..."
exec node dist/test/retest.js "$@"
