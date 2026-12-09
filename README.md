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
结束时打印 `N PASS / M FAIL`、服务进程峰值 RSS（VmHWM）与总耗时
（当前全套 125 项断言、harness 约 9–11 s；`./retest.sh` 含 tsc 全流程约 12 s）。
产物在 `.run/`：`fixtures/`（夹具 + `manifest.json`，含 `tail64/` 尾块模板）、
`server-data/`（归档）、`downloads/`（下载比对文件）、`server.log`、
`result.json`（机器可读逐项结果）。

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

`frameLen` 含 type 字节；上限 4 MiB。接收端的 `StreamingFrameDecoder` 是状态机：
5 字节帧头（u32 长度 + type）凑齐后，DATA 帧的载荷片段**边到边分发**
（只另行拼 4 字节 streamId），正文切片同步写入 spool / 更新 sha256 / 喂给
条目校验器，解码器自身不缓存整帧；HELLO/BEGIN/END/ABORT 等小控制帧仍整帧
累积后派发。因此半帧/半条目跨 `read` 边界均无影响，即使控制器把一个接近
4 MiB 的传输块留下短短一截（帧尾未发），已到达前缀里的 6 字节条目头若含
未知标记，记录也能在补尾前立即按 `设备/记录` 查到 `failed(unknown-marker)`，
正文不会进入归档、下载返回 404。`receivedBytes`（维修台进度）只在一个
DATA 帧**完整收齐**时累加本帧正文长度——被扣尾的半块前缀不计进度。
一条连接内每个 BEGIN 分配一个连接本地 `streamId`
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
- **E（64 连接尾块压测，本轮需求）**：一条复测命令同时拉起 **64 条 TCP
  连接**，每条先以若干完整 DATA 帧发送恰好 2 MiB 合法前缀（进度只计这些
  完整块），再发一个 `frameLen = 4 MiB - 256`（3.9998 MiB）的巨型 DATA
  块、并扣住帧末 512 字节短尾不发；此时每条连接已在客户端发出
  **6.00 MiB ≥ 3.5 MiB**，64 条连接同时挂起等候。
  - 前 32 条（补尾组 `etf-00..31/bad-tail`）的巨块起始条目头即标记
    `0xBEEF`：补尾**之前** HTTP 逐记录查询全部为
    `failed/unknown-marker` 且 `receivedBytes=2 MiB`（半块前缀不计进度），
    下载全部 404；随后并发补写 512 字节尾，巨块完整后失败结论不变，
    同一连接上的其他记录 `etp-*/sibling-ok`（128 KiB）与出错设备的下一份
    记录 `etf-*/good-next`（256 KiB）仍全部 `available` 并逐份
    sha256+长度比对通过（E9S/E10N 共 64 条逐记录下载断言）。
  - 后 32 条（断开组 `etd-00..31/partial-block`）巨块为已知标记的合法
    大块、尾未补：等候期间查询均 `receiving`、下载 409；动作阶段与补尾
    并发地 `destroy()` 这 32 条连接，记录全部转为
    `connection-closed-incomplete`、下载 404。
  - 收尾计数：归档 71 份可用正文/元数据（A/B/C 7 份 + E 64 份后续记录），
    注册表 `71 available / 69 failed / 0 receiving`，spool 全清。
- **U**：进程内用 1 字节边界喂入帧解码器与条目校验器，确认半传输块/半条目
  下归属与校验正确；U5/U6 另用“近 4 MiB 帧扣留短尾”验证流式解码器在帧未
  结束时就把前缀交给校验器并提前报 `unknown-marker`，且 `onDataEnd` 只在
  补尾后触发一次。
- **内存**：服务端不缓存整份记录、也不缓存未完成的大帧——正文以固定小切片
  `writeSync` 写入 per-stream spool（显式文件偏移），流式帧解码器只保留
  5 字节帧头与 4 字节 streamId，校验器只保留 6 字节条目头，HTTP 下载
  用文件流管道；64 条连接各自挂着约 4 MiB 的半到巨块时服务端内存依然平稳
  （E 场景实测 VmHWM 约 93–96 MiB）。复测从服务启动起每 100 ms 采样
  `/proc/<pid>/status` 的 `VmRSS`，并在 E 的全部查询与下载结束后读取
  `VmHWM`，断言**单个服务进程**峰值驻留 ≤ 192 MiB（实测见
  `.run/result.json` 与控制台 D3 行）；整套复测 harness 约 9–11 s，
  D5 断言 80 s 预算。

目录结构：

```
src/protocol.ts   线协议编解码 + DREC 条目标记 + 整帧/流式两种帧解码器
src/validator.ts  增量条目校验器（O(1) 每流内存）
src/store.ts      注册表 + spool/archive 布局
src/server.ts     TCP 上传服务 + HTTP API（单进程双监听，DATA 流式落盘/校验）
test/fixtures.ts  确定性夹具生成器（含 manifest 与 64 连接尾块几何常量/模板）
test/uploader.ts  混沌分片 + 多路交错上传客户端 + 扣留尾块驻车 helper
test/retest.ts    复测编排与逐项断言（U/A/B/C/E/D）
retest.sh         一条复测命令
```
