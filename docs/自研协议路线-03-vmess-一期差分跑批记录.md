# VMess 自研 S1 一期差分跑批记录 — 向量、引擎、接线与 G1–G4 本地跑批

> 日期：2026-12-28
> 范围：`docs/自研协议路线-03-vmess.md`（7406b1b，含 S0 回写）S1 段：冻结向量 → 引擎 `core/selfdev/vmess` → 复合适配器/转发层/DNS 接线 → diffrig 对服务端 A（v2ray-core v5.53.0）/B（sing-box v1.14.4 入站）跑 G1/G2/G3/G4。S0 三条半核实挂账经用户 2026-12-28 裁定接受后开工，本记录逐条交代其去向。
> 纪律：NO-PEEKING（对照组与服务端只黑盒运行，未读任何第三方实现源码）；密码学原语只用标准库与 x/crypto；默认后端未改（仍 sing-box）；本记录只记实测，不宣称未跑过的门。

---

## 1. 本段最重要的发现：KDF 的确切嵌套语义（规格 §2.2 已回写）

S1 先向量阶段即撞上定版级分歧，如实记录过程与裁决证据：

- 按协议页伪代码的「摘要接力」读法（每级 HMAC 以前级输出为密钥、路径分量为消息，末级以主密钥为消息）实现的两份独立代码（Go 向量生成器、Python crosscheck），其 EAuID 被真实 v2ray-core v5.53.0 以 `invalid user` 拒绝（完整请求、独立日志、单次试验，判据干净）；同一读法亦无法开封任何真实抓包流（sing-box 对照客户端与 v2ray 客户端的流均试过，CRC 判据在数十万组候选密钥/布局组合下无一命中，含表达式树深度 ≤3 的系统枚举）。
- 地面真值锚点：抓包回放证明 sing-box 客户端流被 v2ray 服务端接受并回送正经响应（两实现 EAuID 格式共享）；截取真流前 16 B + 零填充可通过服务端用户门、死在 ALength 阶段——EAuID 位置与形态无误，错只在密钥派生。
- 定版语义（公开协议内幕文档对伪代码 `HMAC(hmac_creator, p)` 的语义澄清 + 黑盒实测定案）：**每一级 HMAC 以前一级 HMAC 本身为哈希函数**（RFC 2104 构造，块长 64；第 0 级为以 `"VMess AEAD KDF"` 为密钥的标准 HMAC-SHA256；主密钥为最后一级的消息）。按此实现的解码器完整开封真实 sing-box 流：EAuID CRC ✓、时间戳与抓包时刻吻合 ✓、ALength/AHeader AES-GCM 开封 ✓、指令 FNV ✓、Opt=0x05/Sec=0x03 与 S0 实测一致 ✓、数据分块（Shake 掩码 + AES-GCM）解出原始载荷逐字节相同 ✓。随后 Python 完整请求被服务端 A 接受并完成回声往返（响应 V 对齐、载荷往返一致）。
- S0 报告 §12 对 KDF 的一句文字描述（「每级新 HMAC 以前级 creator 为密钥、路径分量为消息」）不足以复现其测量解码器的实际构造——S0 解码器本身是对的（其三重互证成立），文字层丢了信息。本段以实测语义回写规格 §2.2，S0 报告原文不改（历史记录）。

同段第二处实测修正：**响应长度段的 2 B 值是内容明文长度**（密文段 = 该值 + 16 B Tag）。向量生成器与 crosscheck 初版均按密文长组装，被对 v2ray 的活体实测否决（4 B 明文对应长度值 4），已改并重生向量，规格 §2.2 已回写。

## 2. 向量（规格 §5，先向量后实现）

- 冻结集 `core/selfdev/vmess/testdata/vectors.json`：**30 条**（K-01..06 KDF/CmdKey、E-01 EAuID、I-01..05 指令、R-01..04 完整请求头、D-01..06 数据分块、S-01..04 响应、N-01..04 负向量）。
- 双源核对：独立 Go 生成器（`testdata/genvectors`，与引擎零共享组装代码）与 Python 第二实现（`testdata/crosscheck.py`，hashlib/hmac/zlib + `cryptography`）逐期望重算：**52 个期望全数一致**（`crosscheck OK: 30 vectors, 52 expectations recomputed`）。
- 引擎侧第三重：`TestVectors` 对 30 条逐条以引擎组装/开封核对，全过。
- 上述 KDF 与响应长度两处修正均发生在向量集首次提交之前（本段工作区内），不存在已提交期望被静默改写；自本提交起向量集冻结，后续改期望走新 ID + supersedes 纪律（testdata/README.md 已载）。

## 3. 引擎与接线

- 引擎 `core/selfdev/vmess`：AEAD-only（alterId 归一 0 由适配器资格判定保证）、raw/tcp 直连（none/tls 外层）、cipher auto/aes-128-gcm/chacha20-poly1305/none（auto 按官方文档口径 amd64/arm64/s390x→AES-GCM；Opt 加密 cipher 恒 0x05、none 恒 0x00 裸流，均按 S0 实测）；发送侧块上限 15000 B、接收侧容忍至协议上限 16384 B；分块 nonce 计数大端、IV[2:12]；ChaCha 密钥 MD5 链；响应头开封强制校验响应 V（规格 §3.2）；动态端口指令解析后忽略（S0 第 7 条）；时间戳取本机当前秒、无偏移（测试缝 `Config.Now`/`Config.Rand` 仅供台架，生产不设）；UDP 为 Cmd 0x02 单连接会话（首报定目标、一报一块，`DialUDP` 在节点 udp=false 时以 KindUnsupported 拒绝）。
- 引擎内独立假服务端往返测试（`engine_test.go`，规格组装的第二份 Go 实现）：四 cipher × {0,1,100,65536} B 回声、坏 V 拒绝、UDP 会话模型、配置错误分类，全过。
- 接线（与 SS/Trojan 同体例）：`selfdevEligible` 新增 vmess 分支（出局形态：legacy alterId、zero、枚举外 cipher、ws/grpc/http/httpupgrade、http 伪装头、fp、证书钉扎、reality 等 security 类型——一律回退 sing-box 并留痕）；裸 TCP 携带传输字段为硬无效（selfdev 档 KindInvalidConfig，与 Trojan 同纪律）；`engineFor`、`nodeFingerprint`（含 VMess 字段）、`vmessHandshake`（响应 V 由引擎读路径校验，错 UUID 无回落假阳性面，S0 第 13 条）均已落地；转发层与 DNS 经既有 `engineClient`/`packetConn` 接口复用，台架 Plane 用例已证（见 §4）。能力自报未多报：Capabilities 仍取 sing-box 矩阵（组合层口径不变）。

## 4. 差分跑批结果（本地已跑，逐门）

台架：`core/selfdev/diffrig/vmess_rig_test.go`。服务端 A 经 `RELAVIA_V2RAY` 定位（缺失时响亮 skip）；服务端 B 为进程内 sing-box 入站；对照客户端为 sing-box 出站（mixed 入站驱动）。

| 门 | 内容 | 结果 |
|---|---|---|
| G1 互通·A | 引擎 × {aes-128-gcm, chacha20-poly1305, none, auto} × {100 B, 200 KiB} 回声 + 域名目标 + 对照组基线 | ✅ 全过 |
| G1 互通·B | 引擎 × 四 cipher × 64 KiB 回声 + 对照组基线 | ✅ 全过 |
| G1 互通·TLS | 引擎（TLS 外层、CA 校验、SNI=localhost）× 服务端 A（TLS 入站）回声 | ✅ 全过 |
| G2 字节/语义 | 中继抓包双流（引擎/对照）经台架第三份解码器开封：Opt/Sec/Cmd/目标语义一致、载荷重组逐字节同、块明文 ≤15000、结束块存在 | ✅ 全过 |
| G3 向量 | 30 条向量引擎侧核对 + Python 双源 52 期望（§2） | ✅ 全过 |
| G4 错误样本 | 错 UUID 对 A/B 均静默丢弃（读失败、无响应）；时钟 +119 s 接受、+121 s / −121 s 拒绝（对 A，引擎注入时钟）；响应首字节篡改被引擎拒绝；适配器测活好 UUID OK / 错 UUID 不 OK | ✅ 全过 |
| UDP 发射侧 | Cmd 0x02 单连接、指令目标 = 首报目标、一报一块 + 结束块，抓包解码核对（S0 第 6 条发射侧模型） | ✅ 全过 |
| UDP 往返 | 本机沙箱 `sendto` EPERM（`udpEchoServer` 自探针失败），用例响亮 skip；CI run [52236157913](https://github.com/relavia/relavia/actions/runs/52236157913)（提交 d00b076）core 作业日志中 `TestVMessRigUDPRoundtrip` 真跑 PASS（0.06s，非 SKIP），对 A/B 双服务端 512 B 回声逐字节一致、来源地址 = 会话目标 | ✅ 全过（CI） |
| Plane 集成 | 复合适配器 selfdev 档 StartNode（VMess 节点）→ mixed 入站 SOCKS5 TCP 回声 8192 B | ✅ 全过 |

全仓回归：`go vet ./...` 干净；`go test ./...`（无标签）除 killswitch 一条 netlink 环境失败外全过（见 §6）；diffrig 全套件（含 SS/Trojan 既有台架）在二进制缺失腿 skip 下连续三轮全绿（首轮曾出现一次未复现的 FAIL，见 §6）。

## 5. S0 三条半核实挂账的去向

| 条 | 状态 |
|---|---|
| ③ auto 的 arm64 解析 | **仍挂账**：本机与 CI 均为 amd64，无 arm64 运行环境；引擎按官方文档口径实现（arm64→AES-GCM），待 arm64 环境复测，不宣称已证 |
| ⑥ UDP 回程 | **CI 已关闭（2026-12-28）**：往返用例 `TestVMessRigUDPRoundtrip` 在 CI run [52236157913](https://github.com/relavia/relavia/actions/runs/52236157913) 真跑 PASS（非 SKIP），对 A/B 双服务端完成 512 B UDP 回声往返、逐字节一致、回程来源地址呈现为会话目标；发射侧本段已本地实测全过。残余：32768 B 大报的往返未被该用例覆盖（用例为 512 B），其发射侧未定性截断现象仍未定性，留后续复核，不挡本条回程关闭 |
| ⑩ TLS ClientHello 腿 | **本地已补**：功能腿对服务端 A（TLS 入站）回声全过；ClientHello 腿以台架 TLS 录制端实测自研引擎缺省——IP 宿主不发 SNI、无 ALPN 扩展；显式 SNI/ALPN 原样发出；域名宿主缺省 SNI = 域名（与 Trojan 切片在同一 stdlib 上的实测一致）。本条自此关闭 |

## 6. 环境与诚实注记

- 本机 exec 沙箱两处环境限制（与实现无关）：UDP `sendto` EPERM（UDP 往返腿本地不可跑）；netlink 被拒使 `core/killswitch` 的 `TestCompiledRulesetKernelAcceptance` 失败——该失败在本段改动面之外（killswitch 包未动），属既有环境性失败，原样记录。
- diffrig 全套件首轮跑批曾出现一次 FAIL（当时 trojan-go/shadowsocks-rust 二进制不在本机、其服务端 A 腿 skip；失败点未及定位），随后三轮全套件连续全绿、未复现；VMess 全部用例在每一轮均通过。
- 共享 CPU 机器上 G4 的静默丢弃类样本以读超时判失败，单轮台架总时长约 21 s（VMess 部分），无超时放宽造假。

## 7. 未做 / 待后续（不属本段宣称）

- G5 模糊、G6 性能、G7 回退演练（VMess 专项）：未跑，按 Trojan 切片的后续节奏另行立项；默认化（auto 成为默认）更在其后，且排在 Shadowsocks/Trojan 默认化之后（规格 §3.3）。
- CI 首跑已完成（2026-12-28，run [52236157913](https://github.com/relavia/relavia/actions/runs/52236157913)，提交 d00b076）：9/9 作业全 success。v2ray v5.53.0 安装步成功，日志中 `sha256sum -c` 输出 `/tmp/v2ray.zip: OK`（SHA2-256 `6bbb8aee…b4fa`，与 S0 登记一致）；core 作业日志中 VMess 全腿真跑 PASS（G1 对 A/B、G2、G4、TLS、UDP 发射、UDP 往返、Plane），SS/Trojan 既有台架无回归（core 作业 success、日志无 FAIL）。⑥ UDP 回程据此关闭（§5）；③ arm64 仍挂账不变。
- TUN / 系统代理形态下 VMess 仍走 sing-box（规格 §3.2 既定），本段未改。
- 真机实网证据：无（与 Trojan 切片同一缺口等级）。

## 8. 交付物

- 引擎：`core/selfdev/vmess/{vmess,stream,udp}.go` + `vectors_test.go` + `engine_test.go`
- 向量：`core/selfdev/vmess/testdata/{vectors.json, genvectors/, crosscheck.py, README.md}`
- 接线：`core/selfdev/{adapter,client}.go`、`core/selfdev/adapter_test.go`（VMess 资格矩阵）
- 台架：`core/selfdev/diffrig/vmess_rig_test.go`（一次性诊断文件 `zz_diag_test.go` 已删）
- CI：`.github/workflows/ci.yml`、`scripts/ci-annotation.py`
- 文档：规格 §2.2 两处实测回写（KDF 语义、响应长度段）、本记录
