# DREC — 本地诊断记录归档接收服务（TypeScript + Node.js，零运行时依赖）

多台控制器通过**同一条 TCP 连接**交错上传二进制诊断记录片段；服务端流式
落盘、增量校验，收齐并验收通过后才在 HTTP 查询接口中显示 `available`，
随后可下载与打包前正文**逐字节一致**的完整记录。任意一条记录失败都按
`设备/记录` 独立报告，不影响同一连接上其他设备或该设备后续记录。

## 一条复测命令

```bash
npm install        # 只需一次（安装 typescript / @types/node）
npm run retest     # 编译 + 生成夹具 + 启动服务 + 逐项断言，80 秒内输出结果
# 等价方式：
./retest.sh
```

只想跑本次新增的 **E 场景对照**（64 连接 × 近 4 MiB 块同时停在块内）：

```bash
npm run e          # 或 ./echeck.sh；编译 + E 夹具 + 单服务 + 18 项断言，约 5 秒
```

E 命令输出每行 `PASS/FAIL`、逐记录对照 `.run-e/e-compare.json`、机器可读
`.run-e/e-result.json`、服务日志 `.run-e/server.log`，结束打印
`18 PASS / 0 FAIL`、服务进程 VmHWM 与总耗时（预算 80 s）。

复测输出形如 `PASS  A6-ctrl-1      下载 ctrl-1/diag-main ... — bytes=83886080 sha256=...`，
结束时打印 `N PASS / M FAIL`、服务进程峰值 RSS（VmHWM）与总耗时。
产物在 `.run/`：`fixtures/`（夹具 + `manifest.json`，含 `e/` 64 个 E 块）、
`server-data/`（归档）、`downloads/`（下载比对文件）、`server.log`、
`result.json`（机器可读逐项结果）、`e-compare.json`（E 场景 64 行期望/实际对照）。

单独生成夹具：`npm run fixtures`（输出到 `.run/fixtures`，可传目录参数）。
手工启动服务：`npm start`（默认 `127.0.0.1:19100` 上传、`127.0.0.1:19101` HTTP、
数据目录 `./data`；可用 `--tcp-port=0 --http-port=0 --data-dir=...` 或
`DREC_TCP_PORT / DREC_HTTP_PORT / DREC_DATA_DIR` 覆盖）。

## 归档格式（自行设计，版本 DREC body v1）

上传通道是长度前缀帧多路复用协议；每份记录的**正文**是独立的条目流：

```
RecordBody := Entry*                      # 长度必须恰好等于 BEGIN 声明的字节数
Entry      := u16BE marker | u32BE payloadLength | payload[payloadLength]
```

已知标记（未知标记即 `unknown-marker` 失败）：

| marker | 名称 | 载荷 |
|---|---|---|
| `0x0001` | `RecordHeader` | UTF-8 JSON 元数据（设备、记录、格式版本） |
| `0x0002` | `DiagBlob` | 原始诊断二进制块（80 MiB 记录由约 80 个 1 MiB 块组成） |
| `0x0003` | `Event` | 事件载荷 |
| `0x0004` | `RecordFooter` | 结束元数据 |

验收规则（全部满足才 `available`）：

1. 每个条目标记可识别；
2. 每个条目 `6 + payloadLength` 的头部与内容都落在本份记录声明长度之内
   （声明越界 → `entry-beyond-end`）；
3. END 携带的结束偏移 = 实际收到字节数 = BEGIN 声明长度，且条目流在记录
   末尾完整结束（截断 → `length-mismatch` / `incomplete-entry`）；
4. 流式 SHA-256 与 BEGIN 中上传方给出的正文摘要一致（`checksum-mismatch`）；
5. 连接断开时仍未收尾的流 → `connection-closed-incomplete`。

正文字节从第一个 DATA 帧起原样写入 spool 文件，验收通过后 `rename` 到
`archive/<deviceId>/<recordId>.drec`，**不做任何重编码**，因此下载字节与
打包前夹具逐字节相同（复测用 sha256 + 长度双重比对）。失败记录的 spool
立即删除，归档目录中不存在其正文，下载接口永远返回 404。

## 上传线协议（TCP，默认 19100）

```
Frame := u32BE frameLen | u8 type | payload[frameLen-1]
```

`frameLen` 含 type 字节；上限 4 MiB。接收端维护累积缓冲区，半帧/半条目
跨 `read` 边界均无影响。服务端数据通道使用 `IncrementalFrameDecoder`：
控制帧整帧解析，DATA 帧在解析出 u32 streamId 后把**已到达的正文切片**
即时交给落盘/校验管线（不等待该帧 4 MiB 块尾），故大块停在帧内时进度
仍可查询。一条连接内每个 BEGIN 分配一个连接本地 `streamId`
（u32），DATA/END 都携带它，从而把交错片段准确归属到 `(deviceId, recordId)`。

| type | 名称 | payload |
|---|---|---|
| `0x01` | HELLO | u16 协议版本（=1） |
| `0x10` | BEGIN | u32 streamId；u16 devLen + deviceId(utf8)；u16 recLen + recordId(utf8)；u64BE 正文长度；u8 digestLen(=32)；sha256 正文 |
| `0x20` | DATA | u32 streamId + 任意长度正文切片 |
| `0x30` | END | u32 streamId + u64BE endOffset（本份记录结束位置） |
| `0x40` | ABORT | u32 streamId + u8 reasonCode |

ID 字符集 `^[A-Za-z0-9._:-]{1,128}$`。协议级违例（非法帧长、未知帧类型、
未知 streamId 等）才会拆除整条连接；**记录级**错误只把对应流置为 failed，
后续帧对该流丢弃，同连接其他流与该设备的后续记录不受影响。

## HTTP 查询/下载接口（另一条连接，默认 19101）

所有响应为 JSON（下载除外）。

| 方法与路径 | 说明 |
|---|---|
| `GET /healthz` | 进程与记录计数健康检查 |
| `GET /api/stats` | `{counts:{receiving,available,failed}, memory}` |
| `GET /api/records?device=<id>` | 列出记录（可按设备过滤），按开始时间排序 |
| `GET /api/record?device=<id>&record=<id>` | 单份记录状态：`receiving` / `available` / `failed` 及进度、大小、sha256、失败原因 |
| `GET /api/download?device=<id>&record=<id>` | 仅 `available` 返回 `200 application/octet-stream`，带 `Content-Length`、`X-Record-Sha256`；`receiving` → `409`；`failed`/不存在 → `404` |

记录 DTO 示例：

```json
{
  "deviceId": "ctrl-1",
  "recordId": "diag-main",
  "status": "available",
  "declaredLength": 83886080,
  "receivedBytes": 83886080,
  "lastValidEntryEnd": 83886080,
  "lastCompleteEntryEnd": 83886080,
  "size": 83886080,
  "sha256": "<hex>",
  "startedAt": "...", "updatedAt": "...", "committedAt": "..."
}
```

**大块中段可见性**：上传通道的 DATA 帧最大接近 4 MiB。旧的整帧解码要等
整个帧（含块尾）到齐才派发 `onData`，块尾迟到时维修端只能看到 0 进度。
服务端现在使用 `IncrementalFrameDecoder`：帧头/类型/streamId 解析后，DATA
帧的**正文切片随 TCP 到达即时**写入 spool、更新 SHA-256 并喂入增量条目
校验器，绝不累积整帧。因此在一个近 4 MiB 块只到了一半、块尾与 END 都
迟到时，`GET /api/record` 仍可按记录查到：

- `receivedBytes`：该记录已到达并计入的正文字节数（失败流被排空的尾部
  字节同样计入，进度不回退）；
- `lastValidEntryEnd`（别名 `lastCompleteEntryEnd`）：**最后一个已完整
  到达且判定合法的条目的结束偏移（排他）**，随每个条目收尾即时推进；
  停点落在下一个条目内部时它严格小于 `receivedBytes`；
- 未知标记 / 条目越界在 6 字节条目头解析完成的当刻即判定，记录立刻转为
  `failed` 并带 `reason`，同时保留故障前最后一个合法条目的
  `lastValidEntryEnd`（E5/E6 断言）。

失败时额外含 `"reason": "unknown-marker | entry-beyond-end | length-mismatch |
incomplete-entry | checksum-mismatch | connection-closed-incomplete | ..."`
与人类可读 `detail`。`receiving` 的下载 409 响应体同样带
`receivedBytes` 与 `lastValidEntryEnd`。

## 复测覆盖与内存保证

- **A**：`ctrl-1/2/3` 各一份恰好 80 MiB 有效记录，在**同一条 TCP 连接**上
  按轮询交错（每流 16–256 KiB 切片），帧字节再被随机切成 1–8192 字节的
  裸写；每流发到 40 MiB 时挂起，复测经 HTTP 断言三者均 `receiving` 且有
  进度、半成品下载被 409 拒绝，放行后全部验收并逐份下载比对 sha256。
- **B**：同一连接上交错 `dev-ok-a` 有效记录与 `dev-bad/rec-unknown-marker`
  未知标记记录；随后在**同一连接**上传该出错设备的后续有效记录
  `dev-bad/rec-good-after`，以及越界记录 `dev-over/rec-overrun`、截断记录
  `dev-trunc/rec-truncated`（发一半后 END 偏移不符）、1 字节级碎片的
  `dev-frag/rec-frag`；再让 `dev-slow/rec-slow` 只发 2 MiB/5 MiB 并挂起，
  断言其始终 receiving 而其他记录可下载；最后 `destroy()` 连接，慢记录转为
  `connection-closed-incomplete`，已可用记录仍可下载。
- **C**：独立连接上先完成 `dev-disc/rec-before` 并下载校验，再上传
  `dev-disc/rec-half` 半份后断连，断言半份失败、先前记录仍可下载。
- **E**（本次新增，`./echeck.sh` / `npm run e` 独立成令，也内嵌在
  `npm run retest` 的 E 段）：**64 条 TCP 连接各传一个恰好 4 MiB−1 KiB
  正文（编码帧 ≈ 3.999 MiB，贴近 4 MiB 帧上限）的单个 DATA 块，全部只发
  统一前缀（正文偏移 2 109 497）后同时停在块内**。其中 56 个好块、
  4 个 `unknown-marker` 块（坏标记在已发前缀内、位于一个 128 KiB 好条目
  之后）、4 个 `entry-beyond-end` 块（已知标记头声明 32 MiB 载荷）。
  停块期间经 HTTP 轮询全部 64 条记录：服务端 `receivedBytes` 与
  `lastValidEntryEnd` 和 `test/e-walk.ts` 的**独立前缀遍历器**逐行精确
  一致（56 个好块的停点均在条目内部，`lastValidEntryEnd < receivedBytes`；
  8 个坏块在块尾/END 到达前即 `failed` 且保留前一合法条目边界）；
  `E-CTRL` 还用同一前缀对照旧 `FrameDecoder`（0 帧发出、整段 2.1 MiB
  滞留缓冲、维修端无进度）与新 `IncrementalFrameDecoder`（即时产出同一
  边界）。停块高峰直接读 `/proc/<pid>/status` VmHWM 断言 ≤ 192 MiB
  （实测约 90–96 MiB）。随后 64 连接补齐块尾 + END：56 个好块全部
  `available` 并以 8 并发流式下载、sha256+长度逐字节比对（共 223.9 MiB）；
  8 个坏块始终 404；首个好连接与 8 个坏设备在**同一连接**上的 9 份后续
  有效小记录全部验收并逐字节下载。E 命令全程约 4–6 s（含 tsc），远低于
  80 s 预算；完整 `./retest.sh`（A–E 共 61 项断言）约 13 s。
- **U**：进程内用 1 字节边界喂入帧解码器与条目校验器，确认半传输块/半条目
  下归属与校验正确。
- **内存**：服务端不缓存整份记录——正文以固定小切片 `writeSync` 写入
  per-stream spool（显式文件偏移），校验器只保留 6 字节条目头，增量帧
  解码器只保留 4/6 字节级状态与控制帧小载荷，**不为半到达的大 DATA 帧
  累积缓冲区**（64 × 4 MiB 停块时每连接驻留 O(1)）；HTTP 下载用文件流
  管道。复测通过 `/proc/<pid>/status` 的 `VmHWM` 断言单个服务进程
  峰值驻留 ≤ 192 MiB（A–E 全流程实测见 `.run/result.json` 与控制台
  D3/E-MEM 行，约 94–96 MiB）。

目录结构：

```
src/protocol.ts    线协议编解码 + DREC 条目标记 + FrameDecoder(整帧)
                   + IncrementalFrameDecoder(大帧正文增量流式派发)
src/validator.ts  增量条目校验器（O(1) 每流内存，产出 lastValidEntryEnd）
src/store.ts      注册表 + spool/archive 布局（DTO 进度字段）
src/server.ts     TCP 上传服务 + HTTP API（单进程双监听，增量落盘/校验）
test/fixtures.ts  确定性夹具生成器（含 manifest 与 64 个 E 块 e-manifest）
test/uploader.ts  混沌分片 + 多路交错上传客户端
test/e-walk.ts    E 场景独立前缀条目遍历器（对照 oracle）
test/scenario-e.ts E 场景编排（64 连接停块对照 / 恢复下载 / 机制对照）
test/echeck.ts    E 场景独立一条命令 runner（npm run e / ./echeck.sh）
test/retest.ts    复测编排与逐项断言（U/A/B/C/E/D 全量）
retest.sh         全量一条复测命令（A–E，80 秒内）
echeck.sh         E 对照一条命令（约 5 秒）
```
