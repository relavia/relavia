# Trojan G5 裁定落档与 G6 性能哨兵跑批记录

- **日期**：2026-12-17
- **基线**：commit `556b58d`（Trojan G5 fuzz 目标，本地未推）
- **范围**：G5 长时 fuzz 的最终事实与用户裁定落档；G6 性能哨兵
  （规格《自研协议路线-02-trojan.md》§4.6）。Trojan 默认化不在本段，
  另行裁定。
- **对照组**：sing-box v1.14.4 出站（现行适配器黑盒）；服务端 A
  trojan-go v0.10.6（测试用二进制，不链接、不进产品、不读其源码；
  对照组源码同样不读，NO-PEEKING 照旧）。测试证书每轮现制，
  密码为本批专用测试值。

## 1. G5 裁定落档（原标记保留）

原四目标（每目标门禁量 ≥28,800 秒、0 真 crash；判定规则：真 crash
只认 panic 或本轮新增 Go 失败样本，跑满 fuzztime 才计账）：

| 目标 | 计账 | 轮数 | crash | 状态 |
|---|---|---|---|---|
| FuzzDecodeUDPPacket | 28,800s | 16 | 0 | done |
| FuzzReadUDPStream | 0s | 1 | 1 | **crashed（原标记保留，未清除）** |
| FuzzParseAddr | 28,800s | 16 | 0 | done |
| FuzzBuildRequestHeader | 28,800s | 16 | 0 | done |
| 原计账合计 | **86,400/115,200s** | | | 不是干净的满分通过 |

事故（2026-12-15）：FuzzReadUDPStream 原第 1 轮为环境 CPU 饿死、
不是引擎或 harness 挂起——失败样本 `b7bc7573f62dbf18` 连跑 51/51
干净通过，无 panic，自家代码任意有限输入无无限循环路径；事发时
本机 1.5 共享 CPU 上有并发 Gradle/Kotlin 守护进程，fuzz 速度一分钟
内崩到 0 后被 Go 判定挂起。原 crashed 状态、日志、样本全部保留，
中断的 628 秒未计账，引擎与 harness 未改。

独立重跑（单独计账，从 0 起，GOMAXPROCS=2，原四目标全部落定后
才启动；后段改 600 秒一块以界定机器重启的作废量，总秒数与计账
规则不变）：

| 目标 | 计账 | 轮数 | crash | 状态 |
|---|---|---|---|---|
| FuzzReadUDPStream（重跑） | 28,800s | 26 | 0 | done（2026-12-17T03:01:06+00:00） |

**用户裁定（2026-12-17）**：「按重跑证据记 G5 通过，继续 G6」。
即四个目标各有一份跑满 8 小时、零真崩溃的证据（其中一份来自
独立重跑），G5 记通过；原 crashed 标记与事故记录保留在案，
不改写成原四目标 115,200/115,200s、0 crash 的干净通过。

事故样本按规格 §4.5「新发现的崩溃样本必须先入回归集」随本段
提交入回归集（`core/selfdev/trojan/testdata/fuzz/FuzzReadUDPStream/b7bc7573f62dbf18`），
普通 `go test` 每轮都会跑它；它当时与现在都干净通过，留它是为了
让这条输入永远在回归面里，不是引擎还有未修缺陷。

## 2. G6 方法

台架：`core/selfdev/diffrig/trojan_g6_test.go`
（`TestTrojanRigPerfSentinelG6`），沿用 Shadowsocks G6 的口径框架
（环回 echo、中位数、未达线交分析不自动判负），三处按 Trojan 与
本机实测调整并登记：

1. **两组都走数据面**：自研复合适配器（selfdev 档）与对照组
   sing-box 适配器各起 mixed SOCKS 入站，同服务端 A、同 echo 目标，
   谁也不少一跳。Shadowsocks 一期的引擎直连口径不复用。
2. **交错采样**：每项指标两组交替顺序成对跑（自,控 / 控,自…），
   判中位数并同时报成对比值中位。本机 1.5 共享 CPU、内存紧张、
   还有别的项目在构建，分块跑（全自研再全对照）会让负载变化
   冒充实现差异。每阶段记录 loadavg，原始样本全部留档（附录）。
3. **吞吐样本 32 MiB**（Shadowsocks 为 4 MiB）：首个 4 MiB 探针
   每样本只约 11 ms，自研组按跑序双峰（先跑 271–456 MiB/s、后跑
   76–88 MiB/s），是共享 CPU 配额周期在主导，不是实现信号；
   32 MiB 把样本拉到数百毫秒让配额周期平均掉。探针批原始数
   同样在附录，不丢弃。

三项指标的观测定义：

- **吞吐**：新连接 32 MiB echo 全量回读并逐字节核对，15 对/批。
- **延迟**：已建立连接上 64 B 乒乓 50 次的中位 RTT，7 对/批
  （建连成本不混进来，那是下一项）。
- **TLS 建连哨兵**：SOCKS CONNECT 发起到首个回显字节，25 对/批。
  对照组是黑盒，无法只切它的 TLS 握手段，所以测用户实际感知的
  可观测：本地 SOCKS 交换 + TLS 握手 + Trojan 请求头 + 服务端
  拨目标，两组同构成，环回上 TLS 握手占主导。自研引擎未设
  ClientSessionCache，每连接都是完整握手；对照组是否复用会话
  是其栈行为，本就在被测面里。

环境限制照旧：本沙箱禁 UDP 回环发送，G6 主体是 TCP/TLS，UDP
不在本哨兵内（UDP 回环正确性已由 CI 闭合，见一期记录 CI 节）。
真实网络长肥管道表现不在环回口径内，属真机/灰度事项。

## 3. G6 结果

门线（规格 §4.6）：吞吐 ≥ 对照组 70%、中位延迟劣化 ≤10%、
TLS 建连中位耗时劣化 ≤15%；未达线不直接判负，须给原因分析。

共跑 5 批，全部留档、不挑批：第 1 批是 4 MiB 探针（方法作废，
见上）；第 2 批 32 MiB × 9 对；第 3–5 批 32 MiB × 15 对。
loadavg（1 分钟）在跑批期间 1.25–1.91，别项目构建在场。

逐批中位比值（吞吐为自/控，越高越好；延迟与建连为劣化%，负=自研更快）：

| 批 | 吞吐比（中位之比 / 成对中位） | 延迟劣化 | TLS 建连劣化 |
|---|---|---|---|
| 1（4 MiB 探针，作废） | 0.737 / 0.819 | -1.5% | -11.8% |
| 2（9 对） | 0.698 / 0.917 | -1.7% | -9.9% |
| 3（15 对） | 0.980 / 1.069 | -1.3% | -10.2% |
| 4（15 对） | 0.980 / 1.020 | +2.4% | -4.0% |
| 5（15 对） | 1.093 / 1.126 | -1.9% | -1.6% |

第 2 批吞吐中位之比 0.698 压线、成对中位 0.917——9 对样本在
这个噪声面（单样本两组都在 150–340 MiB/s 漂移）上中位之比
不稳定，这正是扩到 15 对 × 3 批的原因，如实保留不删。

全部 32 MiB 批次汇总（第 2–5 批，不挑）：

| 指标 | 样本对 | 自研中位 | 对照中位 | 中位之比 | 成对比值中位 | 门线 | 判定 |
|---|---|---|---|---|---|---|---|
| 吞吐 | 54 | 277.1 MiB/s | 279.5 MiB/s | 0.992 | 1.062 | ≥0.70 | **过** |
| 延迟 RTT | 28 | 0.077 ms | 0.086 ms | 0.895 | 1.000 | 劣化 ≤10% | **过** |
| TLS 建连到首字节 | 100 | 3.694 ms | 3.811 ms | 0.969 | 0.966 | 劣化 ≤15% | **过** |

噪声如实说明：吞吐单样本自研 169–339、对照 155–331 MiB/s，
两组同幅漂移且成对看自研不落下风；建连有离群值（自研最高
28.4 ms、对照 10.0 ms，负载尖峰），中位不受影响。结论不靠
任何单批：54 对吞吐的中位之比 0.992 距 0.70 门线有四成余量，
延迟与建连自研中位均不劣于对照。**G6 本机判定：三项均过线**，
无未达线项需要原因分析，也没有查出实现问题，引擎未改。
限定：这是共享 CPU 环回口径；本测试随 diffrig 在 CI 以 -v 运行，
推送后 CI 日志即独立环境复测，届时拾取对照——若 CI 数字与本机
量级不符，以 CI 为准重判。

## 4. 回归确认

- `go test ./selfdev/...`：全过（含事故样本入回归集后的 trojan 包）。
- `go test -tags "with_quic with_utls with_wireguard with_gvisor" -run TestTrojanRig ./selfdev/diffrig/`：
  全过（18.1s，含 G6 哨兵本身；UDP 回环腿本地照旧大声跳过）。
- 引擎代码零改动；本段只加台架测试、回归样本与本文档。

复现：

```sh
export RELAVIA_TROJANGO=$HOME/workspace/relavia-trojan-rig/bin/trojan-go
cd core
go test -tags "with_quic with_utls with_wireguard with_gvisor" -run TestTrojanRigPerfSentinelG6 -count=1 -v ./selfdev/diffrig/
```

## 5. CI 独立环境复核（2026-12-17）

用户批准推送后，三轮 CI 均为 9/9 作业 success，过程如实留档：

1. run 49976022391（b6a5515，G5/G6/G7 三笔首推）：9/9 success，
   G6/G7/UDP 测试均 PASS，但公开 annotation 只拾取测试名、不含
   G6 实测数，无法复核数字。修 `scripts/ci-annotation.py` 拾取
   G6 三项中位行（c58fb61），不改门线与判定。
2. run 49977919568（c58fb61）：9/9 success。吞吐自研 840.8 /
   对照 865.0 MiB/s，比值 0.972（成对中位 1.001，门线 ≥0.70）；
   TLS 建连 1.719 / 1.761 ms，劣化 -2.4%（门线 ≤15%）；**延迟
   7 对样本中位 0.079 / 0.050 ms，劣化 57.0%，未达 ≤10% 线**，
   但成对比值中位 1.026——几十微秒 RTT 上 7 个连接中位撑不起
   10% 线，中位之比与成对中位互相矛盾即样本不稳定的证据。
   照规格未达线不自动判负；处置是加大样本（31 对，9547857），
   门线、统计量、引擎全不变，这一轮数字保留不删。
3. run 49980448617（9547857，决定性轮）：9/9 success。吞吐
   501.1 / 493.5 MiB/s，比值 **1.015**（成对 1.029）；延迟 31 对
   **0.082 / 0.083 ms，劣化 -1.2%**（成对 0.988；原始值自研
   0.075–0.086、对照 0.077–0.093 ms，两组同带）；TLS 建连
   2.226 / 2.393 ms，劣化 **-7.0%**（成对 0.928）。三项均过线。

与本机对照：吞吐比本机 0.992、CI 两轮 0.972 / 1.015；延迟本机
无劣化、CI 31 对 -1.2%；TLS 本机无劣化、CI -2.4% / -7.0%。
CI 吞吐绝对值轮间漂移大（对照 865.0 vs 493.5 MiB/s，runner
噪声），比值稳定，正是交错成对设计要隔离的。**G6 CI 复核
结论：三项过线，与本机量级一致**；第 2 轮 7 样本延迟 57.0%
按上登记为样本量问题，不掩盖。G7 演练与 UDP 腿同批真跑
PASS（见 G7 记录 CI 节），无跳过。

## 附录：每批原始数（测试日志原文）

### 第 1 批（4 MiB 探针，方法作废）

```
G6 rig: server A trojan-go at 127.0.0.1:45739, echo 127.0.0.1:41875, loadavg at start: 1.53 1.31 1.10
G6 throughput loadavg before: 1.53 1.31 1.10
G6 throughput raw MiB/s self=[271.8 87.6 377.7 77.7 314.3 76 426.8 86 455.5]
G6 throughput raw MiB/s control=[308.1 328.9 344.6 403.4 383.8 394.5 346.2 368.7 410]
G6 throughput median: self=271.8 control=368.7 ratio=0.737 (gate >=0.70), paired-ratio median=0.819, loadavg after: 1.53 1.31 1.10
G6 latency loadavg before: 1.53 1.31 1.10
G6 latency raw median-RTT ms self=[0.064 0.064 0.066 0.064 0.065 0.065 0.063]
G6 latency raw median-RTT ms control=[0.066 0.064 0.065 0.102 0.064 0.065 0.071]
G6 latency median: self=0.064ms control=0.065ms degradation=-1.5% (gate <=10%), paired-ratio median=0.992, loadavg after: 1.53 1.31 1.10
G6 tls-connect loadavg before: 1.53 1.31 1.10
G6 tls-connect raw ms self=[3.43 3.377 4.166 3.49 3.736 3.964 3.595 4.299 3.773 4.086 3.572 3.361 3.284 3.425 3.356 3.567 3.28 3.52 3.192 3.88 3.583 3.575 3.472 3.187 3.119]
G6 tls-connect raw ms control=[3.707 3.559 4.579 3.989 4.303 4.544 3.995 4.501 4.682 4.141 4.295 4.516 3.329 3.788 4.136 3.793 4.273 4.089 3.687 3.992 3.653 3.475 3.513 3.457 3.374]
G6 tls-connect median: self=3.520ms control=3.992ms degradation=-11.8% (gate <=15%), paired-ratio median=0.910, loadavg after: 1.53 1.31 1.10
```

### 第 2 批（32 MiB，9 对）

```
G6 rig: server A trojan-go at 127.0.0.1:45461, echo 127.0.0.1:37619, loadavg at start: 1.25 1.26 1.09
G6 throughput loadavg before: 1.25 1.26 1.09
G6 throughput raw MiB/s self=[194.9 283.8 177.4 260.8 169 293.4 193.3 184.3 257.4]
G6 throughput raw MiB/s control=[279.3 184.6 154.7 205.7 184.3 300.1 291.4 288 285.1]
G6 throughput median: self=194.9 control=279.3 ratio=0.698 (gate >=0.70), paired-ratio median=0.917, loadavg after: 1.63 1.34 1.11
G6 latency loadavg before: 1.63 1.34 1.11
G6 latency raw median-RTT ms self=[0.068 0.073 0.073 0.089 0.087 0.088 0.087]
G6 latency raw median-RTT ms control=[0.087 0.072 0.088 0.089 0.09 0.083 0.089]
G6 latency median: self=0.086ms control=0.088ms degradation=-1.7% (gate <=10%), paired-ratio median=0.972, loadavg after: 1.63 1.34 1.11
G6 tls-connect loadavg before: 1.63 1.34 1.11
G6 tls-connect raw ms self=[3.657 4.027 4.08 3.76 5.636 3.863 3.77 4.149 3.97 4.034 3.505 4.101 4.176 6.568 5.252 4.735 4.405 5.538 8.845 11.02 12.537 8.976 5.592 4.436 4.462]
G6 tls-connect raw ms control=[4.138 4.069 3.732 5.548 3.795 3.968 3.907 3.806 6.731 6.516 3.521 3.774 4.018 4.454 4.459 5.083 5.265 5.474 8.007 6.352 10.008 8.075 7.156 4.889 5.158]
G6 tls-connect median: self=4.405ms control=4.889ms degradation=-9.9% (gate <=15%), paired-ratio median=0.995, loadavg after: 1.63 1.34 1.11
```

### 第 3 批（32 MiB，15 对）

```
G6 rig: server A trojan-go at 127.0.0.1:35595, echo 127.0.0.1:32855, loadavg at start: 1.46 1.31 1.11
G6 throughput loadavg before: 1.46 1.31 1.11
G6 throughput raw MiB/s self=[338.7 277.5 333.7 196.7 269.3 326.4 312.3 183.1 251.9 313.1 275.2 325.4 280.3 210.5 281.5]
G6 throughput raw MiB/s control=[311 186.8 331.1 307.5 311.3 293.2 292.3 183.1 238.6 183.3 211 286.2 215.2 248.8 297.1]
G6 throughput median: self=280.3 control=286.2 ratio=0.980 (gate >=0.70), paired-ratio median=1.069, loadavg after: 1.66 1.35 1.12
G6 latency loadavg before: 1.66 1.35 1.12
G6 latency raw median-RTT ms self=[0.071 0.076 0.066 0.075 0.077 0.112 0.118]
G6 latency raw median-RTT ms control=[0.089 0.071 0.068 0.077 0.077 0.092 0.099]
G6 latency median: self=0.076ms control=0.077ms degradation=-1.3% (gate <=10%), paired-ratio median=1.000, loadavg after: 1.66 1.35 1.12
G6 tls-connect loadavg before: 1.66 1.35 1.12
G6 tls-connect raw ms self=[3.796 4.591 3.718 3.475 3.72 3.613 3.536 28.375 5.481 4.04 4.253 4.045 5.698 6.229 3.707 20.258 3.869 4.136 3.722 3.282 3.23 3.248 3.333 3.874 3.422]
G6 tls-connect raw ms control=[4.357 4.371 5.123 4.034 4.662 3.815 5.516 4.106 4.171 3.777 5.719 5.314 6.837 5.13 5.754 6.332 3.824 5.155 4.227 3.317 3.412 3.671 3.344 3.227 3.647]
G6 tls-connect median: self=3.796ms control=4.227ms degradation=-10.2% (gate <=15%), paired-ratio median=0.938, loadavg after: 1.66 1.35 1.12
```

### 第 4 批（32 MiB，15 对）

```
G6 rig: server A trojan-go at 127.0.0.1:45447, echo 127.0.0.1:45193, loadavg at start: 1.64 1.36 1.13
G6 throughput loadavg before: 1.64 1.36 1.13
G6 throughput raw MiB/s self=[273.7 274.5 185.5 273.5 310.1 276.6 191.3 278.1 276.7 282.8 200.5 189.4 295.8 284.6 314.4]
G6 throughput raw MiB/s control=[173.7 181.9 292.7 194 299.1 214.2 282.1 276.3 186.2 293.5 300.1 310.7 328.5 188.9 308.1]
G6 throughput median: self=276.6 control=282.1 ratio=0.980 (gate >=0.70), paired-ratio median=1.020, loadavg after: 1.91 1.42 1.15
G6 latency loadavg before: 1.91 1.42 1.15
G6 latency raw median-RTT ms self=[0.064 0.073 0.078 0.089 0.089 0.087 0.087]
G6 latency raw median-RTT ms control=[0.065 0.065 0.088 0.078 0.089 0.089 0.085]
G6 latency median: self=0.087ms control=0.085ms degradation=2.4% (gate <=10%), paired-ratio median=1.000, loadavg after: 1.91 1.42 1.15
G6 tls-connect loadavg before: 1.91 1.42 1.15
G6 tls-connect raw ms self=[4.296 3.516 3.559 3.514 3.392 3.519 4.631 3.681 3.8 3.439 3.329 3.334 3.283 5.738 3.668 3.391 3.311 3.346 3.222 3.26 3.203 3.519 3.58 3.28 3.588]
G6 tls-connect raw ms control=[3.635 4.336 3.662 4.142 3.76 4.198 4.165 3.675 3.726 3.857 3.376 3.55 3.514 4.529 3.563 3.572 3.335 3.868 3.352 3.446 3.493 3.662 3.774 3.595 3.658]
G6 tls-connect median: self=3.514ms control=3.662ms degradation=-4.0% (gate <=15%), paired-ratio median=0.949, loadavg after: 1.91 1.42 1.15
```

### 第 5 批（32 MiB，15 对）

```
G6 rig: server A trojan-go at 127.0.0.1:45749, echo 127.0.0.1:42287, loadavg at start: 1.78 1.41 1.15
G6 throughput loadavg before: 1.78 1.41 1.15
G6 throughput raw MiB/s self=[290.1 283.1 271.4 196.8 296.4 220.9 314.9 295.6 329.7 270.8 311.3 324.4 326.6 273.7 315.6]
G6 throughput raw MiB/s control=[303.3 204.9 194.7 270.3 306.9 284.3 279.6 189.3 305.8 193 177.9 302.3 210.4 315.3 194.6]
G6 throughput median: self=295.6 control=270.3 ratio=1.093 (gate >=0.70), paired-ratio median=1.126, loadavg after: 1.78 1.41 1.15
G6 latency loadavg before: 1.78 1.41 1.15
G6 latency raw median-RTT ms self=[0.073 0.087 0.075 0.073 0.077 0.087 0.076]
G6 latency raw median-RTT ms control=[0.066 0.072 0.075 0.077 0.087 0.087 0.088]
G6 latency median: self=0.075ms control=0.077ms degradation=-1.9% (gate <=10%), paired-ratio median=0.993, loadavg after: 1.78 1.41 1.15
G6 tls-connect loadavg before: 1.78 1.41 1.15
G6 tls-connect raw ms self=[3.486 4.848 3.496 4.18 3.578 4.027 3.431 3.549 4.107 4.162 3.384 3.53 3.535 3.256 3.186 3.177 3.245 3.584 3.475 3.539 4.1 3.171 3.516 3.381 3.344]
G6 tls-connect raw ms control=[3.608 3.997 3.755 4.369 3.511 3.61 4.191 3.448 4.239 3.667 4.658 3.635 3.573 3.458 3.361 3.401 3.339 3.385 3.679 3.422 3.442 3.356 3.672 3.439 3.385]
G6 tls-connect median: self=3.516ms control=3.573ms degradation=-1.6% (gate <=15%), paired-ratio median=0.971, loadavg after: 1.78 1.41 1.15
```
