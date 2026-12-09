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

复测输出形如 `PASS  A6-ctrl-1      下载 ctrl-1/diag-main ... — bytes=83886080 sha256=...`，
结束时打印 `N PASS / M FAIL`、服务进程峰值 RSS（VmHWM）与总耗时。
产物在 `.run/`：`fixtures/`（夹具 + `manifest.json`）、`server-data/`（归档）、
`downloads/`（下载比对文件）、`server.log`、`result.json`（机器可读逐项结果）。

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

规则 1/2 是**到达即判定**的：DATA 载荷按网络到达顺序逐片交给增量校验器，
只要完整的 6 字节条目头出现，就立即判定 `unknown-marker` / `entry-beyond-end`
并把该流置为 `failed`——不必等整个传输块（帧）收齐，也不必等 END。因此上传
方停在传输块末尾（帧未完成）时，维修员即可在查询接口看到失败原因；随后即使
连接断开，原因也保留（已 `failed` 的流不会被 `connection-closed-incomplete`
覆盖）。

查询进度（`receivedBytes`）只统计**完整传输块**（已收齐的 DATA 帧）中的正
文；仍在到达、停在块中途的未完整块不计入，避免把半块误报为已收。失败记录的
进度同样只反映完整块。

正文字节从第一个 DATA 帧起原样写入 spool 文件，验收通过后 `rename` 到
`archive/<deviceId>/<recordId>.drec`，**不做任何重编码**，因此下载字节与
打包前夹具逐字节相同（复测用 sha256 + 长度双重比对）。失败记录的 spool
立即删除，归档目录中不存在其正文，下载接口永远返回 404。

## 上传线协议（TCP，默认 19100）

```
Frame := u32BE frameLen | u8 type | payload[frameLen-1]
```

`frameLen` 含 type 字节；上限 4 MiB。接收端**不整帧缓冲**：长度前缀与 type
字节解析后，DATA 载荷按到达的切片直接交给对应流（控制帧很小，整帧缓冲）。
半帧/半条目跨 `read` 边界均无影响，且每条连接的常驻内存与帧大小无关。一条
连接内每个 BEGIN 分配一个连接本地 `streamId`（u32），DATA/END 都携带它，从
而把交错片段准确归属到 `(deviceId, recordId)`。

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
  "size": 83886080,
  "sha256": "<hex>",
  "startedAt": "...", "updatedAt": "...", "committedAt": "..."
}
```

失败时额外含 `"reason": "unknown-marker | entry-beyond-end | length-mismatch |
incomplete-entry | checksum-mismatch | connection-closed-incomplete | ..."`
与人类可读 `detail`。`unknown-marker` / `entry-beyond-end` 会在坏条目头到达
后立刻出现（即使所在传输块尚未收齐），并在随后断线时保持不变。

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
- **U**：进程内用 1 字节边界喂入帧解码器与条目校验器，确认半传输块/半条目
  下归属与校验正确；并确认流式解码器在**帧未收齐**时已把完整条目头交给
  校验器并判出 `unknown-marker`（不会等整帧）。
- **E**：64 条连接各打开一个声明长度接近 4 MiB 的 DATA 帧，却只写到**块中途**
  （完整坏条目头已送达、帧未完成）即停住。断言：64 份坏记录立即 `failed`
  且原因可查（未知标记/越界各 32），`receivedBytes` 为 0（未完整块不计进
  度），坏件下载 404；随后在**同一连接**补齐该块并上传一份有效记录，64 份
  均 `available` 且逐字节下载校验；最后断线，坏记录原因仍保留、可用记录仍
  可下载。整个过程中单服务进程峰值 RSS ≤ 192 MiB。
- **内存**：服务端不缓存整份记录，也不缓存整帧——正文以固定小切片
  `writeSync` 写入 per-stream spool（显式文件偏移），校验器只保留 6 字节条目
  头，HTTP 下载用文件流管道。复测通过 `/proc/<pid>/status` 的 `VmHWM` 断言
  单个服务进程峰值驻留 ≤ 192 MiB（实测约 95 MiB；若退回整帧缓冲，E 场景下
  会升到约 330 MiB 并超限）。

目录结构：

```
src/protocol.ts   线协议编解码 + DREC 条目标记（含流式帧解码器）
src/validator.ts  增量条目校验器（O(1) 每流内存）
src/store.ts      注册表 + spool/archive 布局
src/server.ts     TCP 上传服务 + HTTP API（单进程双监听，DATA 载荷流式接收）
test/fixtures.ts  确定性夹具生成器（含 manifest 与 E 场景压力源）
test/uploader.ts  混沌分片 + 多路交错上传客户端（支持中途停帧/补齐）
test/retest.ts    复测编排与逐项断言
retest.sh         一条复测命令
```
