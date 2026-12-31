# VLESS 自研 S1 一期差分跑批记录 — 向量、引擎、接线与 G1–G4 本地跑批

> 日期：2026-12-31
> 范围：`docs/自研协议路线-04-vless.md`（9344558，含 S0 回写）S1 段：冻结向量 → 引擎 `core/selfdev/vless` → 复合适配器/转发层接线 → diffrig 对服务端 A（Xray-core v26.12.22）/B（sing-box v1.14.4 入站）跑 G1/G2/G3/G4。前置：S0 14/14 已核实（用户 2026-12-31 裁定两条半核实全补完再开 S1、不挂账；补测关闭后计数 14/14，eb5c515）。
> 纪律：NO-PEEKING（对照组与服务端只黑盒运行，未读任何第三方实现源码）；协议本体无密码学可自研（基础形态无 KDF/AEAD），外层 TLS 只用标准库；默认后端未改（仍 sing-box）；本记录只记实测，不宣称未跑过的门。

---

## 1. 向量（规格 §5，先向量后实现）

- 冻结集 `core/selfdev/vless/testdata/vectors.json`：**26 条**（U-01..03 UUID 解析、H-01..10 请求头、F-01..04 UDP 分帧、S-01..04 响应头正向量、N-01..05 响应负向量），全 P0。
- 双源核对：独立 Go 生成器（`testdata/genvectors`，仅用标准库、与引擎零共享组装代码）与 Python 第二实现（`testdata/crosscheck.py`，纯标准库——基础形态无协议密码学，不需要 `cryptography`）逐期望重算：**26 个期望全数一致**（`crosscheck OK: 26 vectors, 26 expectations recomputed`）。
- 引擎侧第三重：`TestVectors` 对 26 条逐条以引擎组装/解析核对，全过。
- 向量钉死的 S0 事实：版本字节 0（N-01 钉版本 1 拒绝、N-02 钉回落站首字节 `H`=0x48 的拒绝形态）；Port 在地址之前、地址类型 0x01/0x02/0x03（H 家族，含域名长度 1/255、端口 0/65535 边界）；UDP 2 B 长度计载荷本身、空包为裸零长度（F-01）；响应 Addons 按长度跳过（S-02/S-04 非空 Addons、N-04 钉长度夸大截断）。

## 2. 引擎与接线

- 引擎 `core/selfdev/vless`（vless.go / stream.go / udp.go）：仅基础形态（flow 空、encryption 空/none）、raw/tcp 直连（none/tls 外层）、TCP（Cmd 0x01）裸流 + UDP（Cmd 0x02 原生）单连接会话（首报定目标、无逐包地址、回程来源 = 会话目标，与 VMess 会话模型同构）。
  - 请求头独立首写（S0 第 4 条实测形态）；响应头在首读时严格校验（版本 = 0、Addons 按长度跳过，`ParseResponseHeader`）且失败粘性——这是规格 §3.2 身份谓词的协议半边，不许降格为「有字节回来」。
  - UDP 帧整帧单写（S0 第 1 条补测：服务端 B 的包读取器对长度前缀/载荷分段写敏感、判 `short buffer` 关会话）；单包上限只受 2 B 帧长约束（65535），超限本地以 `KindInvalidConfig` 拒绝。**两服务端的回程上限差（A 8190 静默丢弃 / B 16382 截断）是服务端属性，引擎不代为收敛、不假装可靠**：不拆包、不填充、不承诺上限内到达，口径写在包注释与 `MaxUDPPayload` 文档里。
  - 配置校验在 `NewClient` 校验层即拒（S0 第 7 条对自研的定版口径）：坏 UUID → `KindInvalidConfig`；flow 非空 → `KindUnsupported`；encryption 非空非 `none`（含未知串如 `auto`、乱码串）→ `KindUnsupported`，绝不静默当 none 跑（冲突 C-5 的一票否决形态，引擎单测钉死三条样本）。
  - `DialUDP` 在节点 udp=false 时以 `KindUnsupported` 拒绝（规格 §2.2）。
- 引擎内独立假服务端往返测试（`engine_test.go`，规格组装的第二份 Go 实现）：TCP 回声 {0,1,100,65536} B、坏响应版本拒绝、响应 Addons 跳过交付、错 UUID 静默丢弃、UDP 会话（异目标同会话、空包、8190 B 大包）、配置错误分类，全过。
- 接线（与 SS/Trojan/VMess 同体例）：`selfdevEligible` 新增 vless 分支（出局形态：flow 两值、security=reality、ws/grpc/http/httpupgrade、http 伪装头、fp、证书钉扎、未知 security 类型——一律回退 sing-box 并留痕；encryption 非 `none` 的理由明示「两后端均不支持」）；两类配置矛盾为硬无效（裸 TCP 携带传输字段、非 reality 携带 reality 专有字段，selfdev 档 `KindInvalidConfig`，`vlessHardInvalid`）；`engineFor`、`nodeFingerprint`（含 VLESS 字段）、`vlessHandshake` 均已落地；资格矩阵单测新增 19 条（`adapter_test.go`，含原「非自研协议」样本改指 hysteria2）。转发层与 DNS 经既有 `engineClient`/`packetConn` 接口复用，台架 Plane 用例已证（见 §3）。能力自报未多报：Capabilities 仍取 sing-box 矩阵（组合层口径不变，C-2）。
- **测活谓词的 VLESS 形态**（规格 §3.2 + S0 第 13 条定版）：`vlessHandshake` 的成功 = 引擎响应头严格校验通过（读路径强制）∧ 探测目标的 HTTP 响应确经会话返回。未叠加 Trojan 的标记谓词——§3.2 给 VLESS 的具体形态就是这两半：回落站的 HTTP 回答首字节 `H` 过不了版本校验（协议半边），目标响应确回证明数据面通到探测目标（身份半边）。G4 的 fallbacks 样本实测见 §3。
- **TLS SNI 的一处有意分歧（如实登记）**：S0 第 9 条实测对照组在 serverName 为空时不发 SNI（域名/IP 宿主均然）；自研用标准库 `crypto/tls`，校验需要 ServerName，空时以拨号宿主为校验名——IP 字面量宿主时标准库本就不发 SNI（与对照组线上行为一致），**域名宿主时自研会多发一条 SNI=宿主名**。分歧只此一格，校验本身从不放宽（`allowInsecure` 只消费其值）；ALPN 缺省不发与对照组一致。此项登记待后续裁决，不在本段擅自处理（不引入 uTLS、不自研校验旁路）。

## 3. 差分跑批结果（本地已跑，逐门）

台架：`core/selfdev/diffrig/vless_rig_test.go`。服务端 A 经 `RELAVIA_XRAY` 定位本机 Xray-core v26.12.22 二进制（缺失时响亮 skip）；服务端 B 为进程内 sing-box 入站；对照客户端为 sing-box 出站（mixed 入站驱动）。本地结果：

| 门 | 内容 | 结果 |
|---|---|---|
| G1 互通·A | 引擎 × {100 B, 200 KiB} 回声 + 域名目标 + 对照组基线 | ✅ 全过 |
| G1 互通·B | 引擎 × 64 KiB 回声 + 对照组基线 | ✅ 全过 |
| G1 互通·TLS | 引擎（TLS 外层、rig CA 校验、SNI=localhost）× 服务端 A（TLS 入站）回声；过期证书/错宿主证书在严格校验下均以 `KindHandshakeFailed` 失败；过期证书 + allowInsecure=true 成功（§4.4 唯一放行组） | ✅ 全过 |
| G2 差分·字节 | 中继抓包双流经台架第三份解码器开封：引擎头部字段（版本 0/Addons 0/Cmd/UUID/目标）全对、头部长 26 B 公式成立、载荷重组逐字节同；**对照组头部字节与引擎逐字节相等**（VLESS 头无随机量，§4.3 第 3 层不降格为语义等价） | ✅ 全过 |
| G3 向量 | 26 条向量引擎侧核对 + Python 双源 26 期望（§1） | ✅ 全过 |
| G4 错误样本·错 UUID | 错 UUID（末字节翻转，遵 S0 第 8 条选值规则）对 A/B 均无任何响应（读失败）；适配器测活好 UUID OK / 错 UUID 不 OK | ✅ 全过 |
| G4 错误样本·fallbacks（一票否决） | 错 UUID + 服务端 A fallbacks 回落组：自研测活判**失败**（响应头严格校验拒绝回落站页面）；好 UUID 对同一 fallbacks 服务端仍 OK；对照组同一样本实测同判失败（日志取证：`OK=false`，经其出站的偶然版本校验挡住，与 S0 第 13 条一致——自研靠自家明文谓词、对照靠偶然，结论同、依据不同，如实并记） | ✅ 全过 |
| G4 错误样本·响应篡改 | 台架伪造对端：版本字节改 1 → 引擎以版本错误拒绝；Addons 长度夸大（200 仅跟 3 B）→ 跳过失败、不交付；合法非空 Addons → 正确跳过、载荷完整交付 | ✅ 全过 |
| UDP 往返（引擎腿） | 本机沙箱 UDP 回环探针失败（`udpEchoServer` 自探针读超时），`TestVLESSRigUDPRoundtrip` 响亮 SKIP；**CI 已关闭**：run 52912939222 的 core 证据 annotation 中 `--- PASS: TestVLESSRigUDPRoundtrip (0.06s)`，真跑非 SKIP（详 §8）。注：原始字节口径的同一往返已由 S0 补测台架在 CI 闭环（A/B 阶梯、批量、空包，run 52898523233 等）；本腿证的是引擎分帧实现，不以 S0 证据冒充 | ✅ CI 真跑 PASS |
| Plane 集成 | 复合适配器 selfdev 档 StartNode（VLESS 节点）→ mixed 入站 SOCKS5 TCP 回声 8192 B | ✅ 全过 |

全仓回归：`go vet ./...` 干净；`go test ./...`（无标签）除 killswitch 一条 netlink 环境失败外全过（见 §5）；diffrig 全套件本地跑批：VLESS 新腿如上表，SS/Trojan/VMess 既有腿在二进制缺失处响亮 skip（v2ray、ssserver 不在本机），无新增失败（唯一 FAIL 为 §5 的既有环境腿）。

跑批中修掉的一处台架问题（非引擎缺陷）：G2 初版用带半关闭的回声助手经抓包中继跑 40000 B 时读到 EOF——中继在客户端半关闭时即拆双向转发、掐断回程；G2 改为不半关闭的写读往返（回声目标按到达字节即回，不依赖半关闭）后全过。引擎对真实服务端 A/B 的半关闭回声（G1）无此问题。

## 4. S0 实测事实在 S1 的落点（逐条对账）

| S0 条 | S1 落点 |
|---|---|
| 1 UDP 模型/上限/分段敏感 | 引擎原生 Cmd=0x02 全量；整帧单写；台架阶梯按服务端分别取（A ≤8190、B ≤8192 在断言内）；回程上限差不由引擎收敛（§2） |
| 2 版本字节 0 | 引擎常量 + 向量 H/N 家族钉死；响应版本 ≠0 即 `ErrProtocol` |
| 3 Addons 形态 | 请求恒 M=0；响应按长度跳过（向量 S-02/S-04、台架篡改组、引擎单测三重） |
| 4 发送时序 | 请求头独立首写；响应解析走缓冲读（头与首包合并到达不丢字节） |
| 5/6 flow/reality 出局基线 | 资格判定 + 理由分开（reality 以 security.type 判、fp 独立判）；G7 演练不在本段（§6） |
| 7 encryption 口径 | 引擎校验层即拒、全表面 `KindUnsupported`（§2）；现行 sing-box 适配器的表面 Kind 不一致是既有缺陷，不在本段修 |
| 8 UUID 等价语义 | 错 UUID 样本一律末字节翻转（引擎单测与台架同值）；引擎本身恒发节点 UUID 原字节，不利用 A 的宽松 |
| 9 TLS 缺省 | ALPN 缺省不发；SNI 一格分歧如实登记（§2）；钉扎/fp 出局在资格层 |
| 10 明文生态 | 自研不擅自拒绝（与对照组实测一致）；交付口径的明文标注在切片交付报告处理，不在本段 |
| 11 服务端选版 | A = Xray-core v26.12.22、B = sing-box v1.14.4、C 未用（可选加分项，缺了不扣门禁） |
| 13 测活口径 | 谓词 VLESS 形态定版实现（§2）；fallbacks 否决样本实测（§3） |
| 14 零新增模块 | 引擎只用标准库 + 既有仓库内包，`core/go.mod` 无新增 require |

## 5. 环境与诚实注记

- 本机 exec 沙箱三处环境限制（与实现无关）：① UDP 回环被封（往返腿本地不可跑，挂 CI，见 §3）；② netlink 被拒使 `core/killswitch` 的 `TestCompiledRulesetKernelAcceptance` 失败——既有环境性失败（VMess 跑批记录 §6 同载），本段未动该包；③ 非回环流量被出口代理改写，使 S0 补测台架的 `TestVLESSS0PlaintextNonLoopback` 在本地 FAIL（连往沙箱合成地址 198.19.0.2 的连接被改写至代理 198.19.0.1:3128 并重置）——该腿属 S0 补测、已在 CI 关闭（run 52892848157），且经摘除本段新增台架文件复跑验证失败形态完全一致，**确认为既有环境腿、非本段回归**；S0 报告 §10 的本地不可测声明即指此象。
- 服务端 C（v2ray-core）未进本段台架：规格 §4.1 定其为可选（做了加分、缺了不扣门禁），基础形态的第三方参照已由 A（Xray，与对照组无谱系关系）承担。
- 共享 CPU 机器上 G4 的静默丢弃类样本以 6 s 读超时判失败，无超时放宽。

## 6. 未做 / 待后续（不属本段宣称）

- G5 模糊、G6 性能哨兵、G7 回退演练（VLESS 专项）：未跑，按规格 §7 的 S2/S3 节奏另行立项；默认化（auto 成为默认）更在其后，且排在 Shadowsocks/Trojan/VMess 默认化之后（规格 §3.3）。
- CI 首跑：已做（用户 2026-12-31 批准推送），引擎 UDP 往返腿关闭、G1/G2/G4 全腿 CI 真跑、既有协议无回归，详 §8。
- TUN / 系统代理形态下 VLESS 仍走 sing-box（规格 §3.2 既定），本段未改。
- 真机实网证据：无（与前三切片同一缺口等级）。

## 7. 交付物

- 引擎：`core/selfdev/vless/{vless,stream,udp}.go` + `vectors_test.go` + `engine_test.go`
- 向量：`core/selfdev/vless/testdata/{vectors.json, genvectors/, crosscheck.py, README.md}`（26 条，双源 26 期望）
- 接线：`core/selfdev/{adapter,client}.go`、`core/selfdev/adapter_test.go`（VLESS 资格矩阵 19 条）
- 台架：`core/selfdev/diffrig/vless_rig_test.go`
- 文档：本记录（规格正文未动——S1 无实测修正需要回写，SNI 分歧登记在本记录 §2）

## 8. CI 复核（2026-12-31 推送后补记）

- **首跑**：run [52910245421](https://github.com/relavia/relavia/actions/runs/52910245421)（`381d946`，S1 本体）：**9/9 作业 success**（core / app / android / repro / spec / plugins / openvpn / openvpn3×2），零红灯。但该轮的公开证据通道（core 作业的 rig evidence annotation）只收 Trojan + VMess 裁决行，**VLESS 裁决行不在其中**——core 作业 success 只能推出 VLESS 台架「PASS 或 SKIP」，分不出引擎 UDP 腿到底真跑没跑。
- **证据通道补口（非测试改动）**：提交 `5789528` 扩展 `scripts/ci-annotation.py` 的 trojan 模式，新增收录 `TestVLESSRig*` 与 `TestVLESSS0*` 顶层裁决行（PASS/FAIL/SKIP 一律收），标题更新为「Trojan + VMess + VLESS」。只改证据摘录，不动任何测试、断言与门禁（与 VMess 当年并入同一 annotation 的做法同例）。
- **决定性一轮**：run [52912939222](https://github.com/relavia/relavia/actions/runs/52912939222)（`5789528`）：**9/9 作业 success**。core 证据 annotation 逐项列明（全 PASS、无一 SKIP）：
  - **引擎 UDP 往返腿关闭**：`--- PASS: TestVLESSRigUDPRoundtrip (0.06s)`——真跑通过，非跳过。§3 挂账正式关闭，引擎口径的 UDP 证据自此独立成立（不再只靠 S0 原始字节口径）。
  - G1：`TestVLESSRigG1ServerA (0.06s)`、`TestVLESSRigG1ServerB (0.01s)`、`TestVLESSRigG1TLS (0.40s)`；G2：`TestVLESSRigG2Wire (0.41s)`；G4：`TestVLESSRigG4Errors (0.13s)`、`TestVLESSRigG4CorruptResponse (2.00s)`；Plane：`TestVLESSRigPlane (0.00s)`——全 PASS。
  - G3（26 条向量）：在 core 的无标签 `go test ./...` 步内随 `core/selfdev/vless` 包跑，两轮均随该步 PASS（annotation 的 gotest 模式只在失败时发证据，无消息即无失败）。
  - S0 补测腿同轮复跑：`TestVLESSS0UDPRoundtripA (20.07s)`、`TestVLESSS0UDPRoundtripB (0.01s)`、`TestVLESSS0PlaintextNonLoopback (0.20s)` 全 PASS。
  - **既有协议无回归**：Trojan 全套 PASS（G6 本轮吞吐比 1.040、G7、互通、错误样本、Plane、服务端侧）；VMess 全套 PASS（G6、G7、G1 A/B、G2、G4、TLS、UDP 发射/往返、Plane）；Shadowsocks 六个 fuzz 目标 CI 短跑在 core 的 fuzz 步内随作业 success。
- 中间修复：无（两轮均首过；唯一改动是上面的证据摘录扩展，引擎、门线、默认后端零改动）。默认后端仍 sing-box。
- 本回写提交推送后的一轮 CI 为最终确认轮，其编号与结果以仓库 Actions 为准（回写文档无法自记本轮，口径同 VMess 切片）。
