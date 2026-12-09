# DREC — 本地诊断记录归档接收服务（TypeScript + Node.js，零运行时依赖）

多台控制器通过**同一条 TCP 连接**交错上传二进制诊断记录片段；服务端流式
落盘、增量校验，收齐并验收通过后才在 HTTP 查询接口中显示 `available`，
随后可下载与打包前正文**逐字节一致**的完整记录。任意一条记录失败都按
`设备/记录` 独立报告，不影响同一连接上其他设备或该设备后续记录。每条上传
连接同时留有**原始字节录制**，失败的未知标记/越界长度字段可按 DTO 给出的
正文偏移与连接偏移在录制中逐字节核对，且失败在 offending 字段末字节到达的
同一时刻即可查询（无需等当前传输块到齐）。

## 一条复测命令

```bash
npm install        # 只需一次（安装 typescript / @types/node）
npm run retest     # 编译 + 生成夹具 + 启动服务 + 逐项断言，80 秒内输出结果
# 等价方式：
./retest.sh
```

复测输出形如 `PASS  A6-ctrl-1      下载 ctrl-1/diag-main ... — bytes=83886080 sha256=...`，
结束时打印 `N PASS / M FAIL`、服务进程峰值 RSS（VmHWM）与总耗时。
产物在 `.run/`：`fixtures/`（夹具 + `manifest.json`）、`server-data/`（`archive/`
归档正文、`spool/` 临时文件、`recordings/conn-<id>.bin` 整条连接原始录制）、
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

正文字节从第一个 DATA 帧起原样写入 spool 文件，验收通过后 `rename` 到
`archive/<deviceId>/<recordId>.drec`，**不做任何重编码**，因此下载字节与
打包前夹具逐字节相同（复测用 sha256 + 长度双重比对）。失败记录的 spool
立即删除，归档目录中不存在其正文，下载接口永远返回 404。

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
| `GET /api/record?device=<id>&record=<id>` | 单份记录状态：`receiving` / `available` / `failed` 及进度、大小、sha256、失败原因；失败于未知标记/越界长度时另带 `faultField` 字段字节定位（见下） |
| `GET /api/download?device=<id>&record=<id>` | 仅 `available` 返回 `200 application/octet-stream`，带 `Content-Length`、`X-Record-Sha256`；`receiving` → `409`；`failed`/不存在 → `404` |
| `GET /api/connections` | 列出本进程接受过的全部上传连接（含已断开）：连接号、起止时间、对端、录制字节数、其上各流 `(streamId,device,record,state)` 与 `recordingUrl` |
| `GET /api/connection?connection=<n>`（或 `/api/connections/<n>`） | 单条连接的录制元数据 |
| `GET /api/recording?connection=<n>`（或 `/api/recordings?connection=<n>`、`/api/recording/<n>`） | 原样下载该连接的**整条原始字节录制**（`application/octet-stream`，`Content-Length`=录制字节数，`X-Connection-Id`） |
| `GET /api/recording?device=<id>&record=<id>` | 按设备+记录解析其所在连接并返回同一份录制 |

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
与人类可读 `detail`；并带 `connectionId` / `streamId` / `recordingUrl` /
`recordingPath`，指向承载该记录的那条上传连接的原始录制。

### 坏件字段定位与连接录制（维修核对）

服务端对每条 TCP 上传连接把**收到的每一个原始字节**（u32 帧长前缀、type、
streamId、正文切片，按到达顺序）以位置写流式落盘到
`server-data/recordings/conn-<connectionId>.bin`，不做任何重编码或缓存整段。
连接关闭后文件与 `/api/connections` 元数据仍保留，可供维修员下载核对。

条目校验器在字节流上做字段级即时判定：u16BE `marker` 的最后一个字节（条目
头第 2 字节）一到即可判 `unknown-marker`；u32BE `payloadLength` 的最后一个
字节（条目头第 6 字节）一到即可判 `entry-beyond-end`——判定发生在流式帧泵
（`src/pump.ts`）把半帧中的 DATA 正文范围直接喂给校验器之时，**不必等整个
传输帧/传输块到齐**。失败一旦在某个 `data` 事件内置位，下一次 HTTP 查询即可
读到 `failed`（复测 E1/E4 实测首见延迟为几毫秒级）；同一 DATA 帧剩余字节与
后续帧对该流仅做排空，帧同步与同连接其他流不受影响。

`unknown-marker` / `entry-beyond-end` 的记录 DTO 额外携带 `faultField`
（同时以 `field` 与 `fieldPositions` 别名输出），逐字节给出该字段在两个地址
空间中的位置：

```json
{
  "reason": "unknown-marker",
  "connectionId": 4,
  "streamId": 401,
  "recordingUrl": "/api/recording?connection=4",
  "faultField": {
    "code": "unknown-marker",
    "field": "marker",
    "fieldName": "entry.marker",
    "entryBodyOffset": 0,
    "fieldBodyOffset": 0,
    "value": 48879,
    "hex": "beef",
    "byteLength": 2,
    "bytes": [
      { "index": 0, "value": 190, "hex": "be", "bodyOffset": 0, "connectionOffset": 94 },
      { "index": 1, "value": 239, "hex": "ef", "bodyOffset": 1, "connectionOffset": 95 }
    ]
  }
}
```

其中 `bodyOffset` 是相对记录正文起点的偏移；`connectionOffset` 是相对
`conn-<id>.bin` 整条连接录制起点（含全部帧封装字节）的偏移。用
`GET /api/recording?connection=<id>` 下载录制后，`recording[connectionOffset]`
应恰为该字节；复测 E13 对标记 `beef` 与越界长度 `00010000` 逐字节核对。
失败记录的 per-stream spool 仍按既有规则立即删除、归档中不存在正文、下载
永远 404；连接录制只用于核对，不构成可下载的坏件正文。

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
- **E**：在同一条新连接上构造两个“字段最后一个字节到达时传输块仅半程”的
  场景——`dev-e-bad/rec-marker-half`（标记 `0xBEEF`，只发到标记末字节）与
  `dev-e-over/rec-length-half`（长度字段声明 65536，只发到长度末字节）；
  在**不补发块尾**的情况下高频轮询，断言即刻 `failed` 且 `faultField.bytes`
  的正文/连接偏移精确；随后补发两个半帧的块尾与 END，再在同一连接上传
  `dev-e-ok/rec-other-good` 与出错设备的后续有效记录
  `dev-e-bad/rec-good-after-tail`，断言二者 available 且下载 sha256/长度
  逐字节一致；最后经 `/api/connections`、`/api/connection`、
  `/api/recording`（按连接号与按设备+记录两种方式）下载整条连接录制，
  断言录制长度等于客户端实际写入字节数，并按 DTO 连接偏移逐字节核对
  `beef` / `00010000`。
- **U**：进程内用 1 字节边界喂入帧解码器与条目校验器，确认半传输块/半条目
  下归属与校验正确。
- **内存**：服务端不缓存整份记录——正文以固定小切片 `writeSync` 写入
  per-stream spool（显式文件偏移），校验器只保留 6 字节条目头（字段定位
  信息为 O(1) 小对象），连接录制同样按到达块位置写盘、不保留整段，HTTP
  下载/录制用文件流管道。复测通过 `/proc/<pid>/status` 的 `VmHWM` 断言
  单个服务进程峰值驻留 ≤ 192 MiB（实测约 90 MiB；见 `.run/result.json`
  与控制台 D3 行）。

目录结构：

```
src/protocol.ts    线协议编解码 + DREC 条目标记 + 整帧 FrameDecoder
src/pump.ts        流式帧泵：半帧内即把 DATA 正文范围增量投递（字段级即时失败）
src/validator.ts   增量条目校验器（O(1) 每流内存）+ 故障字段正文/连接字节定位
src/recording.ts   单连接原始字节录制（位置写盘，内存有界）
src/store.ts       注册表 + spool/archive 布局
src/server.ts      TCP 上传服务 + HTTP API（单进程双监听 + 录制查询/下载）
test/fixtures.ts   确定性夹具生成器（含 manifest）
test/uploader.ts   混沌分片 + 多路交错上传客户端
test/retest.ts     复测编排与逐项断言（U/A/B/C/E/D）
retest.sh          一条复测命令
```
