# Relavia VMess G6 性能哨兵与 G7 回退演练记录

日期：2026-12-30

规格依据：`docs/自研协议路线-03-vmess.md` §4.6 门禁表 G6/G7 两行。

## G5 最终事实（本记录的前置）

四目标各 28,800 秒 / 48 轮 / 0 crash，总 115,200 秒：

| 目标 | 累计秒数 | 轮数 | Crash |
|---|---|---|---|
| FuzzReadResponseStream | 28800 | 48 | 0 |
| FuzzParseResponseHeader | 28800 | 48 | 0 |
| FuzzReadUDPPackets | 28800 | 48 | 0 |
| FuzzValidateConfig | 28800 | 48 | 0 |
| 合计 | 115200 | — | 0 |

来源：`~/workspace/relavia-vmess-g5-fuzz/checkpoint.txt`（2026-12-30 核对）。

## G6 性能哨兵（TestVMessRigPerfSentinelG6）

方法：与 Trojan G6 同口径——交错成对采样、中位数判定、记录原始样本与 loadavg；门线只 Log 判定不 Fatal，Fatal 只留台架损坏/回声损坏/拨号失败。普通组共同服务端为 sing-box VMess 入站（startVMessServerB）；自研组为复合适配器 PolicySelfdev 起 VMess 节点（aes-128-gcm、alterId 0）；对照组为 sing-box VMess 出站（startVMessControlClient）。

实测（本机，loadavg 起始约 0.74 0.55 0.97）：

| 项目 | 自研中位 | 对照中位 | 比值/劣化 | 门线 | 判定 |
|---|---|---|---|---|---|
| 吞吐（32 MiB 回声，15 对交错） | 177.8 MiB/s | 247.0 MiB/s | ratio 0.720（成对中位 0.711） | ≥对照 70% | 达线 |
| 延迟（64B ping-pong，已建连，31 对，每样本 50 次取中位） | 0.056 ms | 0.057 ms | 劣化 -1.8%（成对中位 0.982） | 中位劣化 ≤10% | 达线 |
| TLS 建连（25 对，SOCKS CONNECT 起到首字节回声） | 3.613 ms | 3.929 ms | 劣化 -8.0%（成对中位 0.933） | 劣化 ≤15% | 达线 |

载荷说明：吞吐取 32 MiB——沿用 Trojan 教训，4 MiB 样本过短（约 11 ms）、在共享 CPU 配额下按先后顺序双峰化；32 MiB 使每样本落在数百毫秒量级、配额周期被平均掉。延迟取 31 对——沿用 Trojan 教训，7 样本中位在数十微秒量级承载不了 10% 门线。

TLS 组说明：服务端为 sing-box VMess+TLS 入站（自建 helper startVMessTLSServerB，makeRigCerts 证书，tls.enabled + certificate_path/key_path），本机首试即通，未退到 v2ray 路线；自研节点 Security{Type:"tls", ServerName:"localhost", AllowInsecure:true}；对照组为自建 sing-box VMess 出站带 tls{enabled, insecure:true, server_name:"localhost"} 的 mixed 客户端 helper（startVMessTLSControlClient）。度量口径与 Trojan 同：SOCKS CONNECT 起到首字节回声。

结果：PASS，耗时 6.09s（与 G7 同跑时 diffrig 包总 16.327s）。三项均达线，无需未达线原因分析。

## G7 回退演练（TestVMessRigFallbackDrillG7 + TestVMessG7InternalErrorNoBackendSwap）

PolicyAuto + g7Comp（复用 Trojan 演练的 g7Logs/g7Comp，同包未重定义）。每项断言 backend 与日志理由原文，不只看布尔。

| 项目 | 结果 | 证据要点 |
|---|---|---|
| legacy alterId（AlterId=64）钉 sing-box | PASS | 死端口跑两次决策点，均 backend=sing-box，理由含原文 `legacy alterId (MD5 authentication) is out of scope`，无 backend=selfdev，探针均失败（结果而非 Go error） |
| zero cipher 钉 sing-box | PASS | 同上，理由含 `cipher zero is out of scope` |
| 传输出局钉 sing-box（ws/grpc/http/httpupgrade 四形） | PASS | 四形均两次 backend=sing-box，理由分别为 `transport ws/grpc/http/httpupgrade is out of scope`；grpc 形 sing-box 探针耗时较长（约 10s，g7Comp 5s 探针界外加其内部重试），其余约 0.03s |
| fp 出局钉 sing-box | PASS | Security tls + Fingerprint=chrome，指向死端口 + 理由断言（路由决策在网络活动之前发生；VMess TLS 真服务端形态已在 G6 TLS 组实证，但本项按任务允许口径用死端口），理由含 `uTLS fingerprint (fp) is out of scope`，无 backend=selfdev |
| 错 UUID 钉节点 | PASS | 对 startVMessServerB 真服务端：首次 selfdev 探针失败（响应长度段读取遇 connection reset——服务端对错 UUID 静默丢弃/断开，无 Trojan 回落站形态），日志含 backend=selfdev 与 `pinned to sing-box`；第二次 backend=sing-box、理由含 `node pinned after selfdev failure`、探针仍失败（sing-box 侧错误为 probe through node failed: unexpected EOF，与实测一致）、无 backend=selfdev。回退不改变错 UUID 的事实，未写成「回退后恢复」 |
| 内部错误不偷换后端（Start 腿） | PASS | planeStartFault 注入 → StartNode 整体失败 KindInternal、状态 failed、MixedAddr 空、日志无 backend=sing-box、sing-box 后端未进入 running/starting |
| 内部错误不偷换后端（测活腿） | PASS | 畸形 ProbeURL `://not-a-url` → KindInternal 原样以 Go error 返回、不钉节点（a.pinned 为假）、route 仍 selfdev、无 backend=sing-box/pinned 日志 |

结果：TestVMessRigFallbackDrillG7 PASS，耗时 10.21s；TestVMessG7InternalErrorNoBackendSwap PASS（start-kindinternal、handshake-kindinternal-not-pinned 两子项均 PASS，约 0.00–0.02s）。

实现注记：内部测活/Start 腿的节点 ID 须为合法 UUID 形态，否则 ValidateSpec 先以 invalid_config 拦下（adapter_test.go 的 vmessNode 用 ID "n3" 只供资格判定测试，不可直接用于 Start/Handshake 路径）——本演练在 vmess_g7_internal_test.go 内自建 g7VMessNode（合法 UUID ID），未改 adapter_test.go。

## 回归

- `go test ./selfdev/ ./selfdev/vmess/`：PASS（selfdev 0.013s、vmess 0.048s，含新增内部腿）。
- diffrig 既有 VMess 测试：TestVMessRigPlane PASS（0.01s）；TestVMessRigG4Errors SKIP——本机无 v2ray 二进制（`v2ray binary not found (set RELAVIA_V2RAY): server A legs skip`），为该测试既有的环境跳过口径，非本次新增腿。

## 环境限定

- 本机无 v2ray 二进制：受影响的只有依赖 server A（v2ray）的既有腿（如 TestVMessRigG4Errors 整测跳过、TestVMessRigG1ServerA 等）。本次 G6/G7 全部腿均以 sing-box 服务端 B / sing-box 对照组完成，不依赖 v2ray；其中 G6 TLS 组按要求先试 sing-box VMess+TLS 入站且首试即通，未以 v2ray skip 作为唯一腿。
- 本机 1.5 共享 CPU：G6 数字为本机回环量级，原始样本与 loadavg 已全量记入运行日志，跨机不可直接比。
- 运行日志：`~/workspace/relavia-vmess-g5-fuzz/g6g7-run.log`（G6/G7 -v 全量输出，后附内部腿与回归输出）。

## 新增文件

- `core/selfdev/diffrig/vmess_g6_test.go`（TestVMessRigPerfSentinelG6 + vmessSpecNode + TLS 服务端/对照 helper）
- `core/selfdev/diffrig/vmess_g7_test.go`（TestVMessRigFallbackDrillG7）
- `core/selfdev/vmess_g7_internal_test.go`（TestVMessG7InternalErrorNoBackendSwap + g7VMessNode）
- 本记录文档。

未改引擎代码；未改默认 backend（默认切换不在本任务授权内，Beta 灰度、Shadowsocks 先行裁定未变）；未推送仓库、未 git commit——三份测试与本记录均只留工作区，待主代理复核。

## CI 复核（2026-12-31，run 52878956955）

三份测试与本记录后经主代理提交为 `a2e80e1`，连同 G5 目标
`176b155` 与切片交付报告 `c9bf73c` 于 2026-12-31 经用户批准
推送。CI run **52878956955**（`c9bf73c`）**9/9 作业 success**，
core 作业日志逐项核对如下（CI 为独立 runner，loadavg 起始
1.01 1.41 0.65）：

**G6（TestVMessRigPerfSentinelG6 PASS，2.12s）**

| 项目 | 自研中位 | 对照中位 | 比值/劣化 | 判定 |
|---|---|---|---|---|
| 吞吐（32 MiB 回声，15 对） | 546.7 MiB/s | 730.4 MiB/s | 0.749（成对中位 0.731） | 达线 |
| 延迟（64 B ping-pong，31 对） | 0.018 ms | 0.018 ms | 劣化 0.0% | 达线 |
| TLS 建连（25 对） | 1.641 ms | 1.719 ms | 劣化 -4.5% | 达线 |

与本机同量级（本机吞吐比 0.720 → CI 0.749；延迟 -1.8% →
0.0%；TLS -8.0% → -4.5%），本机「三项达线、吞吐压线」结论
经 CI 复核成立，不重判。

**G7**：`TestVMessRigFallbackDrillG7` PASS（10.22s，全部子项
含 legacy/zero/四传输出局/fp/错 UUID 钉节点）+
`TestVMessG7InternalErrorNoBackendSwap` PASS——CI 真跑非跳过。

**G4**：本机因无 v2ray 二进制 SKIP 的 `TestVMessRigG4Errors`
在 CI 真跑 PASS（18.07s）；`TestVMessRigG1ServerA`、
`TestVMessRigG4CorruptResponse`、`TestVMessRigTLS`、
`TestVMessRigUDPEmission`、`TestVMessRigUDPRoundtrip`、
`TestVMessRigPlane` 均 PASS。VMess 四 fuzz 目标
（FuzzReadResponseStream / FuzzParseResponseHeader /
FuzzReadUDPPackets / FuzzValidateConfig）种子语料在 CI 随
`go test` 全过；规格 §4.5 的 CI 每目标短跑仍未落地（CI 现有
短跑步仅覆盖 Shadowsocks 六目标各 30s），此缺口不变。
既有 Shadowsocks / Trojan 台架在同轮 core 日志 0 FAIL，无
回归。
