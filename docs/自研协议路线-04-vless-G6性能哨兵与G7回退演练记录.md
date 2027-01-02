# Relavia VLESS G6 性能哨兵与 G7 回退演练记录

日期：2027-01-02

规格依据：`docs/自研协议路线-04-vless.md` §4.6 门禁表 G6/G7 两行（G5 见 §4.5）。

## G5 最终事实（本记录的前置）

四目标各 28,800 秒 / 48 轮 / 0 崩溃，总 115,200 秒：

| 目标 | 累计秒数（ACC） | 轮数（ROUNDS） | 崩溃（CRASHES） | 状态 |
|---|---|---|---|---|
| FuzzParseResponseHeader | 28800 | 48 | 0 | done |
| FuzzReadResponseStream | 28800 | 48 | 0 | done |
| FuzzReadUDPPackets | 28800 | 48 | 0 | done |
| FuzzValidateConfig | 28800 | 48 | 0 | done |
| 合计 | 115200 | — | 0 | — |

来源：`~/workspace/relavia-vless-g5-fuzz/checkpoint.txt` 与 `state/*.env`（2027-01-02 核对，四目标 STATUS 均为 done）。

## G6 性能哨兵（TestVLESSRigPerfSentinelG6）

方法：与 Trojan/VMess G6 同口径——交错成对采样、中位数判定、记录原始样本与 loadavg；门线只 Log 判定不 Fatal，Fatal 只留台架损坏/回声损坏/拨号失败。普通组共同服务端为 sing-box VLESS 入站（startVLESSServerB）；自研组为复合适配器 PolicySelfdev 起 VLESS 节点（基础形态、security=none）；对照组为 sing-box VLESS 出站（startVLESSControlClient）。TLS 组服务端为 sing-box VLESS+TLS 入站（本记录新增 helper startVLESSTLSServerB，makeRigCerts 证书）；自研节点 Security{Type:"tls", ServerName:"localhost", AllowInsecure:true}；对照组为 sing-box VLESS 出站带 tls{enabled, insecure:true, server_name:"localhost"} 的 mixed 客户端 helper（startVLESSTLSControlClient）。度量口径与 Trojan/VMess 同：吞吐为 32 MiB 回声、延迟为已建连 64B ping-pong、TLS 建连为 SOCKS CONNECT 起到首字节回声。

实测（本机，loadavg 起始约 1.31 0.61 0.72）：

| 项目 | 自研中位 | 对照中位 | 比值/劣化 | 门线 | 判定 |
|---|---|---|---|---|---|
| 吞吐（32 MiB 回声，15 对交错） | 1048.0 MiB/s | 1417.3 MiB/s | ratio 0.739（成对中位 0.735） | ≥对照 70% | 达线（压线） |
| 延迟（64B ping-pong，已建连，31 对，每样本 50 次取中位） | 0.049 ms | 0.049 ms | 劣化 0.0%（成对中位 1.000） | 中位劣化 ≤10% | 达线 |
| TLS 建连（25 对，SOCKS CONNECT 起到首字节回声） | 3.719 ms | 3.778 ms | 劣化 -1.6%（成对中位 0.977） | 劣化 ≤15% | 达线 |

结果：PASS，耗时 1.88s。三项均达线。

压线原因分析（吞吐）：比值 0.739 距 0.70 门线余量不大。原始样本离散度很高（自研 531–1304 MiB/s、对照 408–2106 MiB/s），本机为 1.5 共享 CPU、采样期间 loadavg 约 1.3，配额抖动同时压两组；中位比值（0.739）与成对中位比值（0.735）互相印证，故该比值不是采样顺序假象。自研侧的恒定差距来源是数据面结构性开销：自研转发层逐连接做请求头组装与流拷贝，对照组 sing-box 为成熟数据面实现。此项属「达线但余量薄」，不放宽门线、不判负；后续 CI 复跑若跌破 0.70，按规格 §4.6 给原因分析并优先查自研拷贝路径。延迟与 TLS 建连两项自研与对照基本持平（TLS 项自研中位略快，成对中位 0.977 与之同向），无异常。

## G7 回退演练（TestVLESSRigFallbackDrillG7 + TestVLESSG7InternalErrorNoBackendSwap）

PolicyAuto + g7Comp（复用 Trojan/VMess 演练的 g7Logs/g7Comp，同包未重定义）。出局项每项断言两个决策点：backend=sing-box、日志理由原文、无 backend=selfdev、探针永不成功（失败结果或如实记录的 Go error 均可，成功不可）。

| 项目 | 结果 | 证据要点 |
|---|---|---|
| flow 出局钉 sing-box（两值 × tls/reality，共 4 组合） | PASS | 四组合均两次 backend=sing-box，理由含原文 `flow is out of scope for the self-developed engine: xtls-rprx-vision` / `…: xtls-rprx-vision-udp443`，无 backend=selfdev。注意：flow+reality 组合的钉定理由是 **flow**（资格判定先查 flow 后查 security），与 reality 的出局理由分开表述，不混为一条 |
| security=reality 钉 sing-box（flow 为空） | PASS | 两次 backend=sing-box，理由含 `security type reality is out of scope`，与 fp 理由分开 |
| 传输出局钉 sing-box（ws/grpc/http/httpupgrade 四形） | PASS | 四形均两次 backend=sing-box，理由分别为 `transport ws/grpc/http/httpupgrade is out of scope` |
| fp 出局钉 sing-box | PASS | Security tls + Fingerprint=chrome，两次 backend=sing-box，理由含 `uTLS fingerprint (fp) is out of scope`——fp 的出局理由（tls/none 下不自研 uTLS）与 reality 的出局理由（security.type 本身）分开表述 |
| 错 UUID 钉节点（无 fallbacks，服务端 B sing-box 入站） | PASS | 首次 selfdev 探针失败（服务端对错 UUID 断开连接，响应头读取遇 connection reset），日志含 backend=selfdev 与 `pinned to sing-box`；第二次 backend=sing-box、理由含 `node pinned after selfdev failure`、探针仍失败（unexpected EOF）、无 backend=selfdev。回退不改变错 UUID 的事实 |
| 错 UUID 钉节点（有 fallbacks，服务端 A Xray + 回落站） | PASS | 首次 selfdev 探针失败的直接证据是响应头严格校验：回落站 HTTP 应答首字节 0x48（'H'）被判 `response version byte 0x48, want 0x00`——§3.2 的假阳性谓词按设计工作，未报成功；第二次钉 sing-box 后探针仍失败。本腿本机以 RELAVIA_XRAY 指向既有 Xray v26.12.22 二进制真跑，非跳过 |
| encryption 非 none 双侧拒绝（单列，非回退项） | PASS（含表面口径差如实记录） | 自研引擎直连（vless.NewClient）对 `mlkem768x25519plus.native` 与未知串 `auto-unknown-string` 均以 KindUnsupported 拒绝；复合适配器 selfdev 档同为 KindUnsupported Go error。auto 档下节点以理由 `vless encryption is not supported by either backend (only empty/none)` 钉 sing-box 后，对照组同样拒绝、从未按 none 跑通：其编译层拒绝为 KindUnsupported，但 TestHandshake 表面把编译错误包装为 KindInternal（错误链实测 [internal, unsupported]）——即 S0 第 7 条已登记的对照侧表面口径不一致，双侧拒绝的实质成立、表面 Kind 不一致如实保留，不为凑「双侧同 Kind」改任何代码 |
| 内部错误不偷换后端（Start 腿） | PASS | planeStartFault 注入 → StartNode 整体失败 KindInternal、状态 failed、MixedAddr 空、日志无 backend=sing-box、sing-box 后端未进入 running/starting |
| 内部错误不偷换后端（测活腿） | PASS | 畸形 ProbeURL `://not-a-url` → KindInternal 原样以 Go error 返回、不钉节点（a.pinned 为假）、route 仍 selfdev、无 backend=sing-box/pinned 日志 |

结果：TestVLESSRigFallbackDrillG7 PASS（权威跑次 2.47s，全部子项含 fallbacks 腿真跑）；TestVLESSG7InternalErrorNoBackendSwap PASS（start-kindinternal、handshake-kindinternal-not-pinned 两子项均 PASS）。

跑批注记（诚实记录）：G7 首跑（日志 18:40 段）断言全过，但 assertPinnedTwice 的一条日志文案把「失败结果」误标为「Go error <nil>」；文案已修正并整测重跑，修正后跑次为权威记录，首跑段与更正说明一并保留在运行日志中。

## 回归

- `go vet`（四构建标签）`./selfdev/ ./selfdev/diffrig/`：净。
- `go test ./selfdev/ ./selfdev/vless/`（四标签）：PASS。
- 既有 VLESS 台架腿 TestVLESSRigG1ServerB / TestVLESSRigG2Wire / TestVLESSRigPlane：PASS（无回归）。

## 环境限定

- 本机 1.5 共享 CPU：G6 数字为本机回环量级，原始样本与 loadavg 已全量记入运行日志，跨机不可直接比；吞吐压线结论待 CI 独立 runner 复核（复核结果见文末「CI 复核」节：CI 0.758，结论成立）。
- 服务端 A（Xray v26.12.22）二进制在本机 `~/workspace/relavia-vless-s0/xray`，fallbacks 腿经 RELAVIA_XRAY 真跑；无该二进制的环境下该子项按既有口径大声跳过、在 CI 跑。

## 新增文件

- `core/selfdev/diffrig/vless_g6_test.go`（TestVLESSRigPerfSentinelG6 + vlessSpecNode + TLS 服务端/对照 helper）
- `core/selfdev/diffrig/vless_g7_test.go`（TestVLESSRigFallbackDrillG7 + vlessKindChain）
- `core/selfdev/vless_g7_internal_test.go`（TestVLESSG7InternalErrorNoBackendSwap + g7VLESSNode）
- 本记录文档。

未改引擎/策略代码；未改默认 backend（仍 sing-box，默认切换不在授权内）；未放宽任何门线或断言。

运行日志：`~/workspace/relavia-vless-g5-fuzz/g6g7-run.log`（内部腿、G7 首跑+更正重跑、G6、回归全量输出）。

## CI 复核（2027-01-02，用户批准推送后）

推送链：`ed8cc92`（G5 目标）、`5fbf6c3`（本记录与 G6/G7 测试）、`3ac8f59`（切片交付报告）经用户 2027-01-02 批准推送。CI 三轮均 9/9 success、零红灯：

| Run | 头 | 结果 |
|---|---|---|
| [53227801272](https://github.com/relavia/relavia/actions/runs/53227801272) | `3ac8f59` | 9/9 success（API 逐作业核） |
| [53229981874](https://github.com/relavia/relavia/actions/runs/53229981874) | `6073595` | 9/9 success（API 逐作业核） |
| [53231775031](https://github.com/relavia/relavia/actions/runs/53231775031) | `dcc5c85` | 9/9 success（API 逐作业核）；**决定性证据轮** |

**G6 CI 实测**（run 53231775031，core 作业 rig 证据 annotation 优先块逐行；CI loadavg after 0.93 1.85 0.91）：

| 项目 | 本机 | CI | 门线 | 判定 |
|---|---|---|---|---|
| 吞吐比 | 0.739（1048.0/1417.3，成对 0.735） | **0.758**（1316.6/1736.9，成对 0.774） | ≥0.70 | 达线 |
| 延迟劣化 | 0.0%（0.049/0.049 ms） | **0.0%**（0.048/0.048 ms，成对 1.000） | ≤10% | 达线 |
| TLS 建连劣化 | -1.6%（3.719/3.778 ms） | **-3.3%**（2.021/2.090 ms，成对 0.966） | ≤15% | 达线 |

三项与本机同量级、全部达线：本机「达线但吞吐压线」结论经 CI 复核成立，不重判。压线性质如实保留：吞吐余量仍薄（0.758 对 0.70），后续代码变更须防该项回归。

**G7 CI 真跑**（run 53231775031 annotation 逐项）：`TestVLESSRigFallbackDrillG7` 全部子项 PASS、无一 SKIP——flow 四组合、reality、传输四形、fp、错 UUID 无 fallbacks（0.02s）与**有 fallbacks（0.07s，CI 装有 Xray v26.12.22 二进制，该腿真跑非跳过）**、encryption 双侧拒绝（0.00s）；`TestVLESSG7InternalErrorNoBackendSwap` PASS（0.00s）。

**G5 种子语料**：core 作业 Test 步（`go test -v ./...`）在三轮均通过，四目标种子语料随 `go test` 全过（只证语料不漂移；CI 每目标短跑仍未落地，缺口不变，见交付报告 §5/§6）。

**既有协议无回归**：同轮 annotation 中 Trojan 全套（G6 吞吐比 0.989、G7、互通、Plane 等）与 VMess 全套（G6、G7、G1/G2/G4、TLS、UDP 发射/往返）均 PASS，Shadowsocks fuzz 短跑随 core 作业 success。

**证据通道补口（仅摘录，两笔）**：首轮 run 53227801272 的 rig 证据 annotation 未收 VLESS G6 数字行（摘录正则只匹配 Trojan/VMess 的 `G6 … median:` 格式，VLESS 为 `G6 VLESS … median:`），且 G7 子项裁决未收；`6073595` 补收 VLESS G7 子项与内部错误测试裁决行后，run 53229981874 又证数字行被 annotation 中段截断埋掉；`dcc5c85` 再把 VLESS G6 median/verdict 行改为优先块置顶，run 53231775031 方逐项列明。两笔只改 `scripts/ci-annotation.py` 的摘录，不动任何测试、断言、门线；引擎与默认后端零改动。中段一度 GitHub 未认证 API 撞共享出口 IP 限额，证据改经 Actions 网页 annotation 与 badge 通道获取，作业级结论最终经 API 逐项核实。
