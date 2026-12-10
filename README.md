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
E 段结束时打印两轮对照结论（`R1 恰好填满 ... 64/64 ... RSS HWM=...`、
`R2 越界一字节 ... 坏记录块正文前早失败=true ...`），最后打印
`N PASS / M FAIL`、各服务进程峰值 RSS（VmHWM）与总耗时。
产物在 `.run/`：`fixtures/`（A–D 夹具 + `manifest.json`）、`server-data/`（主场景归档）、
`downloads/`（主场景下载比对文件）、`block-fleet/`（E 的 64+1 块夹具与
`fleet-manifest.json`）、`round1-server-data/`·`round2-server-data/`·
`round1-downloads/`·`round2-downloads/`·`round1-server.log`·`round2-server.log`
（E 两轮各自独立的服务产物）、`server.log`、`result.json`（机器可读逐项结果，
含 `blockRounds` 两轮指标）。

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

### 块中途暂停的进度可见性与越界早判定

接收端使用**流式帧解析器**（`StreamingFrameDecoder`）：DATA 帧的长度前缀、
类型与 `u32 streamId` 一旦解析完成，帧体内的记录字节就按到达切片增量执行
写 spool / sha256 / 条目校验 / `receivedBytes` 记账，不必等整个 4 MiB 帧到齐。
因此控制器在一个接近 4 MiB 的块正文传到 3 MiB 时暂停（帧仍半开），维修端
`GET /api/record` 查到的 `receivedBytes` 仍精确包含“已完整收到的前置条目 +
当前块 6 字节条目头 + 已到的 3 MiB 块正文”。

另一方面，仅凭**块长**（DATA 帧 `frameLen` 推出的本帧正文字节数，或 DREC
条目头中的 `payloadLength`）与**归属**（帧内 `streamId → (deviceId,recordId)`），
即可在块正文处理前判定该块是否越过 BEGIN 声明的记录末尾：

- 传输块级：`ctx.received + (frameLen - 1 - 4) > declaredLength`；
- 条目级：校验器解析完 6 字节条目头后 `pos + 6 + payloadLength > totalLength`。

命中即把该流置为 `failed`（`reason=entry-beyond-end`，detail 给出越界字节数
与判定依据），随后到达的同一帧剩余字节与后续帧一律丢弃但保持帧同步；该记录
在块正文发出前就可经 HTTP 查到失败，且任何时候下载均为 404。记录级失败不
拆除连接：同一连接上的其他有效记录、以及出错设备之后的新记录照常验收与下载。

## 上传线协议（TCP，默认 19100）

```
Frame := u32BE frameLen | u8 type | payload[frameLen-1]
```

`frameLen` 含 type 字节；上限 4 MiB。接收端维护累积缓冲区，半帧/半条目
跨 `read` 边界均无影响。一条连接内每个 BEGIN 分配一个连接本地 `streamId`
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
  "size": 83886080,
  "sha256": "<hex>",
  "startedAt": "...", "updatedAt": "...", "committedAt": "..."
}
```

失败时额外含 `"reason": "unknown-marker | entry-beyond-end | length-mismatch |
incomplete-entry | checksum-mismatch | connection-closed-incomplete | ..."`
与人类可读 `detail`。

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
  下归属与校验正确（U5 额外验证 `StreamingFrameDecoder` 逐字节增量还原
  多 KiB DATA 块）。
- **E（两轮对照，64 连接负载）**：`test/blocks.ts` 生成 64 份“前置
  RecordHeader 条目 + 单个约 4 MiB 的 DiagBlob 块条目（块条目 = 4 MiB − 64 B）”
  夹具；每轮**另起一个单服务进程**（独立数据目录与 `/proc` VmHWM 采样），
  用 **64 条 TCP 连接**各传一份，所有 worker 在各自块正文恰好传到 **3 MiB**
  时经同一屏障同时暂停（承载大块的 DATA 帧保持半开）：
  - **R1 恰好填满**（`badIndex=-1`）：暂停点经 HTTP 逐份断言
    `receiving` 且 `receivedBytes == 头条目字节 + 6 + 3 MiB`（64/64 精确，
    含当前块已收部分），暂停中下载全部 409；放行续传后 64 份全部
    `available`，64 份下载 sha256+长度逐字节一致。
  - **R2 越界一字节**（连接 7 的块 `payloadLength` 与实际载荷均 +1，BEGIN
    仍声明恰好填满的长度）：该连接只写出 15 字节块头（帧长/类型/streamId/
    6 字节条目头）后，复测即在**块正文发出前**轮询到
    `failed/entry-beyond-end`（detail 明示累计 4194385 越过声明 4194384
    恰 1 字节）且下载 404；随后该 worker 仍参与 3 MiB 同步暂停（服务端排空
    失败流字节）。暂停点其余 63/63 进度精确、下载 409，坏记录保持 failed；
    续传完成后 63 份好块全部 available 并逐字节下载一致；坏连接上随后上传的
    同连接其他有效记录 `blk-peer/rec-peer-ok` 与出错设备 `blkdev-07` 的下一份
    有效记录 `rec-next-good` 均 available 且逐字节下载一致，坏记录最终仍 404。
  - 每轮从服务启动到该轮最后一次下载完成，该轮**单个服务进程**的
    `VmHWM` 均断言 ≤ 192 MiB（实测约 98–101 MiB）。两轮结论与每轮
    `{pauseExact, downloaded, hwmBytes, durationMs, badEarly}` 写入
    `.run/result.json` 的 `blockRounds`；全部 A–E 共 200 项断言在一条
    `./retest.sh` 内约 12–15 秒完成（预算 80 秒）。
- **内存**：服务端不缓存整份记录——正文以固定小切片 `writeSync` 写入
  per-stream spool（显式文件偏移），流式帧解析器不整帧累积半开的 4 MiB
  块，校验器只保留 6 字节条目头，HTTP 下载用文件流管道。复测通过
  `/proc/<pid>/status` 的 `VmHWM` 断言单个服务进程峰值驻留 ≤ 192 MiB
  （主场景 D3 与 E 两轮各自独立采样；实测见 `.run/result.json` 与控制台
  D3 / E-Rx-RSS 行）。

目录结构：

```
src/protocol.ts   线协议编解码 + DREC 条目标记 + FrameDecoder/StreamingFrameDecoder
src/validator.ts  增量条目校验器（O(1) 每流内存）
src/store.ts      注册表 + spool/archive 布局
src/server.ts     TCP 上传服务（流式帧路由 + 块越界早判定）+ HTTP API（单进程双监听）
test/fixtures.ts  确定性夹具生成器（含 manifest，A–D 场景）
test/uploader.ts  混沌分片 + 多路交错上传客户端
test/blocks.ts    E 场景：64 连接 × ~4MiB 块两轮夹具与同步暂停/续传驱动
test/retest.ts    复测编排与逐项断言（U/A/B/C/D/E）
retest.sh         一条复测命令
```
