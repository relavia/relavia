# Trojan 一期差分跑批记录（S1）

- **日期**：2026-12-11
- **基线**：commit `37180b6`（Trojan 规格 + S0 核对报告）
- **范围**：S1——向量集、Trojan 引擎、复合适配器接线、差分台架 G1–G4。**G5 模糊与 G6 哨兵不在本段**，不宣称通过；Shadowsocks G5 按用户 2026-12-10 裁定记未通过，Trojan 默认化另行裁定，本文不涉及。
- **对照组**：sing-box v1.14.4 出站；服务端 A trojan-go v0.10.6（测试用二进制，不链接、不进产品、不读其源码），服务端 B sing-box v1.14.4 入站；测试证书每轮现制（CA + 叶证书/过期/错主机名）。
- **测试密码**：一律本批专用生成值，仅用于测试，不可用于生产。

## 环境限制（先说明，再读结果）

本沙箱禁 UDP 回环发送（`sendto: operation not permitted`，与 01 号 Shadowsocks 台架同一限制）。因此**所有 UDP 回环腿本地跳过**（测试内大声跳过，日志留痕），须在 CI 复跑：`TestTrojanRigInteropUDP`（双向回环 512 B / 8192 B）、`TestTrojanRigPlane` 的 UDP 腿与 `udp=false` 丢包样本。UDP 的服务端侧行为改用 trojan-go 日志裁决（见 G2 与 §6 第 2/4 条），不属「未测」。

复现命令（trojan-go 二进制由环境变量指入，未设则服务端 A 腿大声跳过）：

```sh
export RELAVIA_TROJANGO=$HOME/workspace/relavia-trojan-rig/bin/trojan-go
cd core
go test -tags "with_quic with_utls with_wireguard with_gvisor" -run 'TestTrojanRig' -count=1 ./selfdev/diffrig/
go test ./selfdev/...
```

## 交付物

| 件 | 位置 | 说明 |
|---|---|---|
| 向量集 | `core/selfdev/trojan/testdata/`（`genvectors/main.go`、`vectors.json`、`crosscheck.py`、`README.md`） | 30 条（29 P0 + 1 P1），Python hashlib.sha224 双源核对 30/30，生成器重跑字节一致 |
| 引擎 | `core/selfdev/trojan/trojan.go`、`udp.go` | Go 标准库 `crypto/tls` + SHA224；v1 只做裸 TLS 直连 |
| 接线 | `core/selfdev/{adapter.go,client.go,forward.go,dns.go}` | 复合适配器 + 转发层泛化（`packetConn`/`engineClient` 接口） |
| 台架 | `core/selfdev/diffrig/trojan_rig_test.go` | 6 个测试函数（见下） |

## 逐门结果

### G1 互通 — 通过（本地可跑部分）

`TestTrojanRigInteropTCP`：2 服务端 × 3 目标（IPv4 / 域名 localhost / IPv6）= 6 子测试全过。载荷 0 B / 1 B / 1 KiB / 64 KiB / 1 MiB 双向回环字节一致；同一连接 3 次连续请求后半关闭，响应完整到达。两组握手延迟同量级（自研约 3.3–5.2 ms，对照组约 3.6–6.3 ms，本地回环，仅作记录）。

### G2 差分·结果 — 通过（TCP 部分）；UDP 回环腿待 CI

- `TestTrojanRigPlaintext`：录制服务端收到的两组请求头逐字节一致；线上字节与冻结向量 H-01（CONNECT 203.0.113.7:443）一致。
- TCP 结果层：两组在 6 个子测试中握手成功率均为 100%，差为 0。
- UDP 结果层：本地未跑回环（环境限制）。服务端侧证据见 `TestTrojanRigUDPServerSide`：自研与对照组的 UDP ASSOCIATE 数据报均被 trojan-go 读取并计入连接统计（自研 5 字节包计 16 线上字节、对照组 11 字节包计 22 线上字节），成帧到达服务端已证；回包方向待 CI。

### G3 差分·结构 — 通过

- 向量：单元层 30/30（`vectors_test.go`）；P1 向量为 H-10（端口 0），通过。
- TLS 协商不变量（`TestTrojanRigClientHello`，录制服务端抓 ClientHello）：两组均为 TLS 1.3；ALPN 为空时两组均不发送；SNI 规则两组一致（见 §6 第 5/6 条回写）；证书校验结论一致（G4 证书样本）。

### G4 差分·错误 — 通过（已跑样本）；两样本待 CI

`TestTrojanRigErrors` 全过，样本与裁决如下：

| 样本 | 自研 | 对照组 | 裁决 |
|---|---|---|---|
| 错密码 + 回落开启（trojan-go） | 失败（响应身份校验未过） | **成功** | **对照组缺陷**：对照组测活无身份校验，任意合法 HTTP 响应即判成功。G4 一票否决项于自研侧成立；该样本不计入一致率分母，登记并向上游反馈，不迁就 |
| 错密码 + 回落开启（sing-box 入站） | 失败 | **成功** | 同上（两端复现） |
| 错密码 + 无回落（两端） | 失败 | 失败 | 一致 |
| 过期证书 + allowInsecure=false | 失败 | 失败 | 一致 |
| 错主机名证书 + allowInsecure=false | 失败 | 失败 | 一致 |
| 自签证书 + allowInsecure=false | 失败 | 失败 | 一致 |
| ALPN 错配（客户端 h2 / 服务端 http/1.1） | 失败 | 失败 | 一致 |
| TLS 1.1-only 服务端 | 失败 | 失败 | 一致（TLS 下限 1.2 守住） |
| 截断流（服务端验头后无应答关闭） | 失败 | 失败 | 一致 |
| 畸形 UDP 应答（长度 100、实发 3 字节） | 解码器报错，无 panic、无错位续读 | —（解码器为自研面，无对照组样本） | 通过 |
| 出局节点 auto 档（ws / fp / 裸 TCP 带 path） | 走 sing-box 并留痕 | — | 路由与日志正确 |
| 出局节点 selfdev 档（ws / fp） | `KindUnsupported` | — | 按 §4.4：强制自研档下出局即报错，不静默回退 |
| 裸 TCP 带 path，selfdev 档 | `KindInvalidConfig` | — | 配置矛盾，拒绝而非忽略 |
| security 缺失 | Go 层报错（校验拒绝） | — | 与对照组对齐（S0 C-1） |
| `udp=false` 平面丢包 | **本地未跑** | — | CI 腿（回环被禁，无法区分丢包与回包被禁） |

### 平面集成 — 通过（TCP 腿）

`TestTrojanRigPlane`：复合适配器 selfdev 档、手动模式下 Trojan 节点起平面，SOCKS5 CONNECT 经平面到回环目标，1024 B 回环字节一致；UDP 腿与 `udp=false` 样本因回环被禁而本地跳过（CI 腿）。

## §6 实测尾巴（已回写规格 §6 / §2.2 / C-2）

- **第 2 条（UDP 空包）**：裁决为**接受**。trojan-go v0.10.6 在成帧层接受长度 0 数据报（以 11 线上字节被读取并计入统计）；关联随后关闭只因沙箱禁 UDP 转发，正常包发完首包后同样关闭，非空包所致。长度字段仅计载荷亦由同批统计佐证（5 字节包计 16、11 字节包计 22）。
- **第 4 条（Trojan UDP 实际行为 / C-2）**：服务端侧已证——对照组 Trojan 出站确发 UDP ASSOCIATE，自研引擎同路可达。但完整回环待 CI；按「能力自报不得多于实测已证者」，`kernel.Capabilities()` 与 spec 支持表的 Trojan UDP 标注**本次不改**，待 CI 回环通过后再回写。
- **第 5 条（ALPN 缺省）**：alpn 为空时两组均不发送 ALPN，无分歧；非空时均按其值发送，错配时两组同告失败。
- **第 6 条（SNI 缺省）**：serverName 为空时，server 为 IP 字面量两组均不发 SNI，server 为域名两组均以该域名为 SNI；非空时均发该值。自研的 `tls.Dial` 语义与对照组实测一致，无分歧。
- **第 9 条（证书钉扎预研，结论供 v2，不实现）**：机制以标准库 `VerifyPeerCertificate` 为准（回调在常规链校验之后运行；常规校验失败则回调不运行；`InsecureSkipVerify` 置位时回调仍运行但 `verifiedChains` 为 nil）。v2 口径：钉扎取叶证书 SHA-256 在回调内比对；叠加顺序为链校验先、钉扎后；allowInsecure 与钉扎同置时链校验跳过但钉扎仍强制。立项前须先实测 `certificatePinSha256` 的确切语义（哈希对象是整张 DER 证书还是 SPKI、编码是 base64 还是 hex）与对照组的钉扎定位（附加约束还是链校验替代品）。

## 跑批中发现并修正的问题（台架侧，非产品缺陷）

1. sing-box Trojan 入站不接受顶层 `"password"` 字段（配置解析报错 `unknown field "password"`），须用 `users[].password`。台架已改。
2. trojan-go 对无效 Trojan 头的回落目标是 `remote_addr`，不是 `fallback_addr`（后者只服务普通 TLS 浏览器式连接）。G4 回落样本的回落站须设为 remote 目标，否则两组均读 EOF、假阳性无法复现。台架已改；两端复现后自研失败、对照组成功。
3. sing-box TLS `min_version` 是下限不是上限，强制旧版本须用 `max_version`。G4 的 TLS 1.1-only 样本初版误用 `min_version: "1.1"`，两组均成功（仍可协商 1.3）；改 `max_version: "1.1"` 后两组均失败。台架已改。

## 未通过 / 未闭合项（诚实清单）

1. **UDP 回环腿本地未跑**（`TestTrojanRigInteropUDP`、`TestTrojanRigPlane` 的 UDP 腿与 `udp=false` 样本）：环境禁 UDP 回环，非产品问题；CI 复跑前 G2/G4 的 UDP 部分不算闭合。
2. **能力自报未改**（见 §6 第 4 条）：Trojan UDP 标注待 CI 回环通过后再回写。
3. **G5 / G6 不在本段**：未跑，未宣称。
4. **Shadowsocks 未收尾**：G5 按用户裁定记未通过；Trojan 默认化排在 Shadowsocks 之后且另行裁定。

## 检查

- `gofmt` 净；`go vet`（`-tags "with_quic with_utls with_wireguard with_gvisor"`）净；`go build ./...` 通过；`go test ./selfdev/...` 全过；`go test -run 'TestTrojanRig' ./selfdev/diffrig/` 全过（UDP 腿大声跳过）。

## CI 复跑与 UDP 闭合（2026-12-12）

### 最终结论

- **最终全绿 run：[48990443350](https://github.com/relavia/relavia/actions/runs/48990443350)**，head `c5dadfa`，2026-12-12T15:16:58Z 创建、15:32:26Z 完成，结论 `success`。9/9 作业成功：core、app、spec、plugins、openvpn、openvpn3 loopback、openvpn3 Android、android、repro，无跳过作业。
- core 作业的公开 annotation 直接留下了 Trojan 台架证据，不是靠作业变绿推定：`TestTrojanRigInteropUDP` 通过（0.14s），其中 `trojan-go` 子测试通过（0.06s）、`singbox-inbound` 子测试通过（0.02s）；两端均由自研与对照组各跑 512 B / 8192 B UDP 回环并逐字节核对。`TestTrojanRigPlane` 通过（3.25s），含平面 512 B UDP 回环，且日志明示 `udp=false plane dropped the datagram as specified`。`TestTrojanRigUDPServerSide` 通过（2.77s）。其余 `InteropTCP`、`Plaintext`、`Errors`、`ClientHello` 亦全部通过；没有 UDP loopback unavailable、plane UDP legs skipped 或 server A leg skipped。
- 据此，本文上节第 1 项 UDP 回环腿**已闭合**：G2 的 UDP 结果层与 G4 的 `udp=false` 平面样本均在 CI 真跑通过。第 2 项能力自报已按实测范围回写：仅 Trojan raw TCP 标 `UDP: true`；ws/grpc/http 未做完整 UDP 回环，继续不标。G5/G6 仍不在本段；Shadowsocks G5 仍按用户裁定记未通过，Trojan 默认化仍未裁定。

### 空包结论的 CI 修正

本地记录曾把空包后关联关闭归因于沙箱禁 UDP。CI 证明这个归因不完整：trojan-go v0.10.6 仍把长度 0 数据报按 11 线上字节读取并计入统计，但不回显（自研读到 EOF），其后的正常包也不再计入；sing-box 入站则回显长度 0 数据报。准确口径是：**trojan-go 在成帧层读取/计数空包，但该关联随后结束且不回包；sing-box 回显空包。** 这是服务端行为差异的实测记录，不改自研判定口径凑一致。

### 往返过程与根因

1. **初始推送 `a01df29`，run 48985622529：失败。** core 成功，但原 workflow 没有安装 trojan-go，服务端 A 腿会跳过，且非 verbose 日志不能证明 UDP 腿真跑；openvpn3 Android 失败，android/repro 因依赖被跳过。故未把这次 core 绿当 UDP 闭合。
2. **`f281bf3` / `6d729e0`，runs 48986454791 / 48986913321：失败。** CI 改为校验 SHA-256 后安装 trojan-go v0.10.6、verbose 跑自研台架，并把决定性结果写成公开 annotation。UDP 互通与平面腿已真跑通过；同时暴露台架的沙箱假设和 OpenVPN 3 环境漂移：runner 的 CMake 4.5.1 拒绝固定 vcpkg baseline 中 xxhash 的 pre-3.5 policy minimum。
3. **`23e091b`，run 48987401588：失败。** OpenVPN 3 Android 固定 CMake 3.31.6 后成功，android/repro 也成功；core 却在普通 Test 步失败，当轮尚无失败 annotation，未臆测原因。
4. **`f13fbfe`，run 48989630553：失败。** core Test 与台架失败上下文入 annotation 后，确切抓到台架问题：CI UDP 可用时，`TestTrojanRigUDPServerSide` 对照连接两个 16 线上字节包合计 **32**，旧断言按沙箱转发被禁、只计首包写死 **16**；空包连接为 11。引擎 UDP 互通、平面与 `udp=false` 当轮均已通过，故定性为台架环境假设，不是 Trojan 引擎缺陷。
5. **`4331fbc`，run 48990087732：失败。** 台架改为先探测 UDP 环境（可用期望 32、被禁期望 16）、等待服务端关闭摘要、并关闭 SOCKS 控制连接促使摘要落盘；门禁标准未放宽。core 转而在既有偶发 `TestAuthFailureClassification` 失败：`kind = network, want handshake_failed`，子进程已退出且无管理状态。
6. **`c5dadfa`，run 48990443350：全绿。** 自家代码测量定位为 OpenVPN 子进程输出竞速：原代码先 `cmd.Wait()` 再等输出泵，而 `Wait` 会关闭 Stdout/Stderr pipe，可丢掉快速退出进程最后的 `AUTH_FAILED` 行。改为先排空两条 pipe、再 `Wait` 回收；本地 auth-failure 与 sleeper 测试 `-count=50` 通过，CI 随后 9/9 成功。这是产品分类缺陷的根因修复，不是重试或放宽断言。
