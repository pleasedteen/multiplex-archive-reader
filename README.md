# DREC — 本地诊断记录归档接收服务（TypeScript + Node.js，零运行时依赖）

多台控制器通过**同一条 TCP 连接**交错上传二进制诊断记录片段；支持两种上传
方式并存：旧的 `DATA` 顺序追加，以及新的 `PDATA` **按正文偏移乱序上传**（可
任意顺序、可重传、可重叠）。服务端流式落盘、增量/回读校验，收齐并验收通过后
才在 HTTP 查询接口中显示 `available`，随后可下载与打包前正文**逐字节一致**的
完整记录。任意一条记录失败都按 `设备/记录` 独立报告，不影响同一连接上其他设备
或该设备后续记录。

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

正文字节按到达帧（顺序 `DATA` 或定位 `PDATA`）以显式偏移原样写入 spool 文件，
验收通过后 `rename` 到 `archive/<deviceId>/<recordId>.drec`，**不做任何重编码**，
因此下载字节与打包前夹具逐字节相同（复测用 sha256 + 长度双重比对）。失败记录
的 spool 立即删除，归档目录中不存在其正文，下载接口永远返回 404。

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
| `0x20` | DATA | u32 streamId + 任意长度正文切片（**顺序追加**到该流游标，旧上传方式，行为不变） |
| `0x21` | PDATA | u32 streamId + u64BE bodyOffset + 正文切片（**定位写**：按显式正文偏移落盘，可乱序、可重叠、可重传） |
| `0x30` | END | u32 streamId + u64BE endOffset（本份记录结束位置） |
| `0x40` | ABORT | u32 streamId + u8 reasonCode |

ID 字符集 `^[A-Za-z0-9._:-]{1,128}$`。协议级违例（非法帧长、未知帧类型、
未知 streamId 等）才会拆除整条连接；**记录级**错误只把对应流置为 failed，
后续帧对该流丢弃，同连接其他流与该设备的后续记录不受影响。

### 乱序 / 重传语义（PDATA）

- 每个 BEGIN 起始为顺序模式，只收 `DATA`；收到首个 `PDATA` 后该流切换为
  定位模式，此前 `DATA` 已写入的 `[0, seqCursor)` 自动计入覆盖。两种帧之后
  可在同一流上混用（`DATA` 仍按当前游标追加，`PDATA` 按显式偏移写入）。
- 服务端为每条定位流维护**字节覆盖追踪器**（4 KiB 块位图 + 部分块区间，
  内存有界、与写入次数无关）：进度 `receivedBytes` 只统计**已覆盖的不同字节**，
  相同字节重传永不重复计数。
- 每次定位写在覆盖前先与 spool 中已落盘的重叠区逐字节比对（复用一块固定
  64 KiB 暂存缓冲，内存与记录大小无关）：**哪怕只有一个字节不同**，该流立即
  置 `failed (content-conflict)`，无需等待 END，HTTP 查询当场可查；完全相同
  的重传则被接受且不改变进度。
- 写入偏移越出 BEGIN 声明长度 → 记录级 `data-beyond-end`（不拆除连接）。
- END 时定位流必须满足：endOffset = 声明长度且每个声明字节都被覆盖过，
  否则 `coverage-gap`；覆盖完整后服务端以 64 KiB 定长切片**回读拼回的 spool**，
  复用同一个条目状态机做结构校验并流式计算 SHA-256（O(1) 额外内存）：
  条目畸形（如未知标记、越界、截断）或摘要不符一律失败，永不进入归档。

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
incomplete-entry | checksum-mismatch | content-conflict | coverage-gap |
data-beyond-end | connection-closed-incomplete | ..."`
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
- **E**：全部走新 `PDATA` 定位帧。E1 在同一条连接上让 `pctrl-1/2/3` 各传
  80 MiB，块顺序随机打乱，并把每份**首个条目头的前 64 字节留到最后**才发；
  中途断言三者 `receiving` 且进度按已覆盖字节增长、半成品下载 409；随后逐流
  补齐，先补齐并通过校验的记录立即原样可下载，其余仍 `receiving`。E2 在静默
  流上多段相同重传，断言进度零增长；E7 用**单字节**重叠差异在 END 之前查到
  `content-conflict`；E12 留缺口到 END → `coverage-gap`；E14 全覆盖但拼回
  畸形 → `unknown-marker`；E16 同设备坏件后的后续好件正常验收；E18 旧 `DATA`
  路径照常可用；E20 同一流混用 `DATA`/`PDATA`；E23 定位写越界 →
  `data-beyond-end` 且不拖垮同连接后续记录。
- **U**：进程内用 1 字节边界喂入帧解码器与条目校验器，确认半传输块/半条目
  下归属与校验正确；另含覆盖追踪器的乱序/重传/缺口断言（U5）、PDATA 帧逐字节
  编解码（U6）与定位流回读验收器的好/坏件断言（U7）。
- **内存**：服务端不缓存整份记录——正文以固定小切片 `writeSync` 按显式偏移
  写入 per-stream spool；顺序模式校验器只保留 6 字节条目头，定位模式的覆盖
  追踪器仅占块位图（约每 4 KiB 正文 1 字节）加少量区间，冲突比对与 END 回读
  各复用一块 64 KiB 定长缓冲，HTTP 下载用文件流管道。复测通过
  `/proc/<pid>/status` 的 `VmHWM` 断言单个服务进程峰值驻留 ≤ 192 MiB
  （实测见 `.run/result.json` 与控制台 D3 行，当前约 96–99 MiB）。

目录结构：

```
src/protocol.ts   线协议编解码 + DREC 条目标记（含 PDATA 0x21）
src/coverage.ts   字节覆盖追踪器（块位图 + 部分块区间，内存有界）
src/validator.ts  增量条目校验器 + 定位流 END 回读验收（O(1) 每流内存）
src/store.ts      注册表 + spool/archive 布局
src/server.ts     TCP 上传服务 + HTTP API（单进程双监听）
test/fixtures.ts  确定性夹具生成器（含 manifest）
test/uploader.ts  混沌分片 + 多路交错上传客户端（DATA/PDATA）
test/positional.ts 乱序定位上传运行器（分块打乱/留尾/重传/原始覆盖）
test/retest.ts    复测编排与逐项断言
retest.sh         一条复测命令
```
