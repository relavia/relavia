# QUIC 家族（Hysteria2/TUIC）自研 S0 核对报告 — §7 待核清单核对结果

> 对象：`docs/自研协议路线-05-quic家族-hysteria2-tuic.md`（提交 `70eab17`）§7 的 18 条待核清单（共同/QUIC 栈 5 + Hysteria2 7 + TUIC 6）。
> 方法：案头项只读公开规范原文（Hysteria 官方协议页与官方配置文档、TUIC 官方仓库 SPEC.md、RFC 5705/8446 相关语义）、quic-go 的公开 API 文档（pkg.go.dev 呈现的导出 API 面与 .mod 元数据，**未读其实现源码**）、sing-box 官方配置文档与自家代码；实测项以黑盒台架为据（服务端二进制只作对端、探针客户端按规范独立构造）。全程 NO-PEEKING：未读任何第三方实现源码；搜索结果中出现的第三方实现代码片段（如 mihomo 的 v4 协议文档页）只取其公开文档口径的事实登记，未打开、未采用其代码。
> **环境限制（先行声明，本轮的主导事实）**：本机执行沙箱对 UDP 的封锁比前批更彻底，2027-01-02 三种探针形态实测取证：① Python 未连接 UDP `sendto`（回环）直接 `PermissionError: operation not permitted`；② quic-go 探针 `DialAddr` 报 `sendmsg: operation not permitted`；③ 已连接 UDP 在同一进程内自发自收：发送不报错、服务端收到、服务端的已连接回包发送亦不报错，但**客户端永远收不到回包**（超时）。即本环境下 UDP 往返整体不成立，QUIC 全程走 UDP——**一切需要真实 QUIC 往返的黑盒腿在本机均无法执行**，与 03/04 号路线「本机跑不通的腿挂 CI 回环」的处置一致：本报告把这类条目标为半核实/未动并写明所需条件（CI Linux runner 回环台架，或无限制主机），不以案头结论冒充实测。服务端二进制本身均已下载、校验并验证可启动监听（见第 7、13 条），卡点不在服务端而在本机网络面。
> 计数口径（本机轮，2027-01-02 上午）：**已核实 5 条；半核实 12 条；未动 1 条。** 分段小计：共同/QUIC 栈 已核实 1（第 2 条）、半核实 4（第 1、3、4、5 条）；Hysteria2 已核实 2（第 7、12 条）、半核实 4（第 6、9、10、11 条）、未动 1（第 8 条）；TUIC 已核实 2（第 13、18 条）、半核实 4（第 14、15、16、17 条）。规格回写共 14 处（见文末汇总），均已落入规格原文。
> **CI 补测轮更新（2027-01-02，用户裁定「推上去，CI 补完再开 S1」）**：本机轮欠下的全部 CI 回环腿已在独立补测台架（`core/selfdev/quics0/`，自带模块、锁定 quic-go v0.61.0 与两服务端 A 锁定版本）上跑完，决定性 run **`53247813979`**（head `41cc1aa`）core 作业全绿、八个 quics0 证据步全 PASS、45 条测试裁决行无一 FAIL/SKIP。补测后计数：**已核实 16 条；半核实 2 条（第 1 条的产品二进制/Android 子项属 S0.5 构建线、第 16 条的归档文本属取得时补记，均不阻塞）；未动 0 条。** 两条最硬的结论：**第 14 条令牌定版 = 候选 A（label 为 16 字节原始 UUID），TUIC 引擎前置禁令解除**；**第 11 条判别样本钉死两方言（对照组比对 SPKI、官方客户端比对 DER），钉扎纳入的前置满足**。逐条关闭记录见各条「CI 补测轮」段与文末汇总第 15–22 项。
> **QUIC 栈裁定（§2）的总评**：**经得起核对，不动摇。** v1 必需能力（RFC 9221 datagram、TLS 校验钩子含钉扎落点、连接级 exporter 通道、0-RTT 显式关闭、路径迁移 API）在上游 quic-go 的公开 API 面逐项存在（第 2 条）；裁定的代价与失效条件亦如规格预言般兑现了两处：版本锁定被 Go 版本线压到 v0.61.0（第 1 条）、拥塞不可选择触发 §1.4 拥塞行按 §2.3 裁定 4 的顺序定版为「new_reno/bbr 出局回退」（第 3 条）——这是裁定内置机制在工作，不是裁定被推翻。两栈并存的模块图增量实测可控（第 1 条）。

---

## 共同 / QUIC 栈

## 第 1 条 — QUIC 栈版本锁定与模块图影响 ⚠️ 半核实（锁定结论已定版；产品二进制增量与 Android 构建影响未测，留 S0.5 构建线——本轮射程外，处置建议见文末）

- **版本锁定：上游 quic-go `v0.61.0`**（2026-07-21 发布）。决定性约束是 Go 版本线：经 Go 模块代理逐版核对 `.mod` 的 go 指令——v0.61.0 要求 `go 1.25.0`，**v0.62.0 起（含现行最新 v0.67.0，2026-12-20 发布）一律要求 `go 1.26.0`**，而现行 `core` 模块为 `go 1.25.5`。探针实证：在 `go 1.25.0` 指令的探针模块中无约束引入 quic-go，解析器自动选 v0.67.0 并把模块 go 指令抬到 1.26.0；显式锁定 v0.61.0 后 go 指令保持 1.25.0、构建通过。故在不抬高 core 的 Go 版本线的前提下，v0.61.0 是可锁定的最新版；代价如实登记：**该锁定比上游最新版滞后约 6 个月**，抬高 core 的 go 指令至 1.26+ 后可改锁 v0.67.0，那是项目级决定，留 S0.5 与工具链升级一并裁定，不在本条内擅自变更。
- **许可证**：quic-go v0.61.0 模块包内 LICENSE 为标准 MIT 全文（Copyright (c) 2016 the quic-go authors & Google, Inc.），与方案书附录 B 登记一致；qpack 为 MIT 系（已在图内）。按 Step 2 审计口径复核通过。
- **模块图增量（构建实测）**：在 `core` 的完整副本上 `go get github.com/quic-go/quic-go@v0.61.0` 后：go.mod 只多一行（`github.com/quic-go/quic-go v0.61.0 // indirect`，副本中尚无代码 import 故为 indirect），go 指令保持 1.25.5，既有依赖**无一被迫升版**（quic-go v0.61.0 要求的 x/crypto v0.54.0、x/net v0.56.0、x/sys v0.47.0 均不高于现行图的 v0.54.0 / v0.57.0 / 现行值）；模块总数 403 → 406（+3：quic-go 本体、go-ossfuzz-seeds、及一项传递项）；qpack v0.6.0 已在现行图内、版本不变。副本 `go build ./...` 全量通过（两栈同图共存无冲突）。SBOM 增量结论即此，正式补登随实际引入（S0.5）执行。
- **体积增量（探针量级，非产品实测）**：最小探针程序（go 1.25 指令、工具链 1.27.5 构建、未剥离）：空程序 2.35 MB；import quic-go 后 8.95 MB（**+6.6 MB**）；再加 http3 后 9.68 MB（**+7.3 MB**）。此为 C-1 的量级登记，产品二进制（gomobile/libbox 形态）的实际增量未测。
- **未测子项**：产品二进制增量实测、Android 构建影响——需 S0.5 在构建线上实测（本机无 Android 构建安排），本条因此记半核实；版本锁定与许可证、模块图结论不受影响，已回写 §2.4 与 C-1。
- **CI 补测轮注记（2027-01-02）**：补测台架以独立模块（`core/selfdev/quics0/`，go 1.25.0 指令）引入 quic-go v0.61.0 + sing-box v1.14.4 同图构建并全量跑通，进一步实证两栈同图共存无冲突；但这仍不是产品二进制（gomobile/libbox 形态）的增量与 Android 构建影响——该子项按任务口径**不在 CI 补测射程内**，维持半核实，处置建议见文末「仍待办」。

## 第 2 条 — 上游 quic-go 的能力面 ✅ 已核实

以 pkg.go.dev 呈现的 v0.61.0 导出 API 面逐项核对（本条方法即案头复核 API 存在性），v1 必需能力**五项全在**：

| 必需能力 | 公开 API 落点（v0.61.0） |
|---|---|
| RFC 9221 datagram 收发 | `Config.EnableDatagrams` + `Conn.SendDatagram` / `Conn.ReceiveDatagram`；`ConnectionState.SupportsDatagrams{Remote, Local}` 可查协商结果 |
| TLS 客户端配置钩子 | `Dial`/`DialAddr` 直接收标准库 `*tls.Config`——SNI（`ServerName`）、ALPN（`NextProtos`）、证书校验与钉扎（`VerifyPeerCertificate`/`VerifyConnection` 标准钩子）全部由此承载，无需改握手行为 |
| 连接级 exporter 取值通道 | `Conn.ConnectionState()` 返回的 `ConnectionState.TLS` 即标准库 `tls.ConnectionState`，其 `ExportKeyingMaterial(label, context, length)` 为公开方法——TUIC 令牌的唯一合法来源存在（探针已编译通过；注意该方法是**指针方法**，须对 `ConnectionState()` 返回值的地址able 副本调用，探针首版即在此编译失败、修正后通过——此细节已登记，供 S1 少走弯路）。其在真实会话上的运行时取值成功与否随第 14 条的服务端接受实测一并证，本条只证通道存在 |
| 0-RTT 的显式关闭手段 | `Config.Allow0RTT bool`（缺省 false）；且 0-RTT 客户端路径须经 `DialEarly`/`DialAddrEarly` 显式进入，用普通 `Dial` 即结构性无 0-RTT——v1 的「关闭」有双保险 |
| 连接迁移 / 空闲超时等会话参数 | `Config.MaxIdleTimeout`、`HandshakeIdleTimeout`；迁移面有 `Conn.AddPath(*Transport)` + `Path.Probe/Switch/Close`（对第 10 条的意义见彼条） |

无任何一项触发 §2.3 裁定 4 的出局处置。http3 子模块（`github.com/quic-go/quic-go/http3`）在 v0.61.0 内存在且探针编译通过，Hysteria2 认证流的承载面成立。

## 第 3 条 — 拥塞控制的栈可提供集 ✅ 已核实（上游侧定版 + 对照组侧 CI 黑盒关闭）

- **上游侧（案头定版）**：v0.61.0 的公开 API 面中**不存在任何拥塞控制选择或可插拔注入面**——`Config` 全字段无拥塞项、导出 API 全表无 congestion 符号（pkg.go.dev 全表核对）。其内置发送器为固定实现：公开文档口径一致记为 CUBIC 发送器（慢启动为 Reno 风格的混合慢启动），应用层不可切换、不可替换。即：栈的「可提供集」不是 {cubic, new_reno, bbr} 的子集选择题，而是**恒为其内置 CUBIC 系发送器**。
- **对 TUIC 拥塞行的定版（已回写 §1.4、§3.4、§4.3）**：按 §1.4 既定规则（栈可提供者纳入、不可提供者出局回退、不许静默替换）——`congestionControl` 为空或 `cubic` 的节点**纳入**（所求算法与栈的恒定行为恰合，非「选择」而是「恒合」）；`new_reno`、`bbr` 两值**出局**：对应节点固定回退 sing-box 并留痕。自研不许把这两值静默跑成 CUBIC 冒充已提供。
- **对 Brutal 前置的影响（如实登记）**：§1.5 给 Brutal 列的双前置之一是「QUIC 栈可插拔拥塞控制的 S0 结论」——结论为**不可插拔**（锁定版本上）。故 Brutal 在锁定栈上无实现路径，v2 解冻除模型带宽字段外还须先解决栈面（上游 API 演进或改锁更高版本线的评估），此点已回写 §1.5。
- **对 Hysteria2 的连带登记**：§1.3 的非 Brutal 发送行为落点为 quic-go 的内置 CUBIC 系；而 Hysteria 官方客户端在非 Brutal 方向的缺省控制器是 BBR（官方客户端配置文档口径，congestion 缺省 `bbr` standard profile）。两者都是协议允许的拥塞控制自适应，但**行为形态不同**（G6 的性能差分析须把此项与栈差分开计），已回写 §1.3 注记。
- **对照组侧（未测）**：自家口径已核——`specnode` 校验层接受三值（`validate.go`：`"" / cubic / new_reno / bbr`），编译层原样透传 `congestion_control`（`compile.go` TUIC 行）；sing-box 官方配置文档口径为三值齐备（其分叉栈含 BBR）。但对照组在自家编译产物下对三值的**实际接受与生效**属黑盒实测，本机 UDP 封锁下未跑，本条因此记半核实；该未测只影响差分基线，不影响上游侧定版（自研范围由自家栈决定）。
- **CI 补测轮关闭（2027-01-02）**：对照组在自家编译产物形态下对四值（空 / `cubic` / `new_reno` / `bbr`）× 双服务端（A-Itsusinn、B-singbox）共 8 组合全部**接受且中继往返成功**（`TestQUICS0TUICCongestion`，证据行 `tuic congestion %q vs %s: control relay ok=true` ×8）。如实注记量级边界：黑盒只能证「接受 + 可用」，对照组内部实际运行的拥塞算法不可从外部观察——此点与上游侧「恒 CUBIC 系」的案头结论性质不同，差分基线按「对照组三值皆可跑、自研只跑空/cubic、new_reno/bbr 出局回退」定版，不宣称算法级对等。

## 第 4 条 — 对照组 QUIC 行为基线 ✅ 已核实（CI 回环记录型服务端全项实测）

- **配置面（自家代码已核）**：对照组拿到的输入由 `buildClientTLS` 决定（`compile.go`，两协议共用）：`server_name` 仅在模型 `security.serverName` 非空时发出；`alpn` 仅在模型 ALPN 非空时发出；`insecure` 仅在 `allowInsecure` 时发出；钉扎经 `certificate_public_key_sha256` 发出（见第 11 条）。即模型缺省形态下，对照组的 SNI/ALPN 完全取决于 sing-box 自身缺省——这正是本条要实测的部分。
- **线上行为（未测）**：ALPN 缺省发值（两协议）、SNI 派生（serverName 空 × 域名/IP 字面量、TUIC disable_sni 形态）、0-RTT 实际开关、datagram 协商、握手粗粒度特征——全部需要一条能往返的 QUIC 连接（自建记录型 QUIC 服务端或服务端 A/B 的连接日志），本机 UDP 封锁下**一项未测**。所需条件：CI 回环台架（记录型 QUIC 服务端以自研探针按公开 API 构造，与 04 号路线 S0 补测同路径）。
- **CI 补测轮关闭（2027-01-02）**：记录型 QUIC 服务端（GetConfigForClient 捕获 ClientHello + ConnectionState）实测对照组缺省形态，两协议各四形态（域名无 serverName / IP 无 serverName / IP + 显式 serverName / TUIC 另加 disable_sni），结论：
  - **ALPN**：Hysteria2 对照组恒发 `["h3"]`、协商得 `h3`；**TUIC 对照组不发 ALPN**（offered 为空、协商为空）——且 sing-box TUIC 入站（服务端 B）同样不选择 ALPN，自研探针以 `h3` 拨 B 时被 TLS 层以「server did not select an ALPN protocol」拒绝、改以空 ALPN 才通。此为两协议的基线差：自研 TUIC 的 ALPN 缺省须按「不发」定版（与 §3.3 生态惯例 h3 的关系：h3 只在对端要求时用，如服务端 A 的示例配置 `alpn=["h3"]`——实测对照组以空 ALPN 拨 A 被 A 以「peer doesn't support any known protocol」拒绝，自家编译产物形态下对照组连 A 须经模型 `alpn` 字段显式发 `h3` 才行，此互通事实一并登记）。
  - **SNI 派生**：server 为域名且 serverName 空 → SNI = 该域名本身；server 为 IP 字面量且 serverName 空 → **不发 SNI**（空）；显式 serverName → 原样发出；TUIC disable_sni 形态 → 不发 SNI。两协议一致。
  - **0-RTT / 会话恢复**：两协议全形态 `didResume=false`、`used0RTT=false`——对照组缺省不开 0-RTT，与自研 v1 关闭口径**无分歧**（§1.5 预设的「有意分歧」情形未出现）。
  - **datagram 协商**：两协议全形态 `datagramsRemote=true`（记录端宣告支持后对照组均启用 RFC 9221）。
  - **握手粗粒度特征**：两协议 ClientHello 均为 TLS 1.3 only（versions=[772]）、3 条密码套件、曲线含 X25519MLKEM768 / X25519 / P256 / P384（TUIC 另含 P521）——只作登记，不作指纹结论。
- 附带自家侧事实（TUIC disable_sni 的编译面）：`parseTUIC` 对 `disable_sni=1` 的处置是令 `security.serverName` 保持空（且忽略 `sni` 参数）——模型层只有「空 = 不发 SNI」的表达；对照组在 tls 块无 `server_name` 时是否发 SNI、是否需要其 `disable_sni` 字段，自家编译从不发该字段，此差异点随本条线上实测一并定版。

## 第 5 条 — fp 字段在 QUIC 家族的实际效果 ✅ 已核实（对照组对两协议 QUIC 出站一律拒绝 uTLS，CI 实测）

- **自家代码结论（已回写 C-5）**：`buildClientTLS` 对两协议一视同仁——`security.type == "tls"` 时（QUIC 家族恒然），`fingerprint` 非空即在 tls 块发出 `utls: {enabled: true, fingerprint: <值>}`（`compile.go` 第 298–311 行形态；reality 专属的 fp 缺省填充不适用于两协议，因其 security 非 reality）。即：**fp 在编译面不是被忽略，而是被实打实递给了 sing-box 的 QUIC 出站**。
- **未测部分**：sing-box 的 QUIC/TLS 栈对该 utls 块的实际处置（消费、忽略、或影响握手形态）只能黑盒判定（同节点 fp 空/非空对服务端 A/B 的连接成败与服务端侧可观察特征比对），本机未跑。核对前自研口径维持规格原样：不预设出局或忽略；S1 的自研 TLS 面若 fp 非空，按前批 TCP 协议的既有口径出局回退是保守选项，但那是实现裁定、不在本条冒充核对结论。
- **CI 补测轮关闭（2027-01-02）**：fp=chrome 的对照组连接在两协议上都在连接时被 sing-box 明确拒绝——其自身日志原文 `open connection ... using outbound/hysteria2[out]: unsupported usage for uTLS`（TUIC 行同形），记录型服务端侧**收不到任何 ClientHello**（握手根本不发起）。即：对照组对 QUIC 出站**不消费、也不忽略** utls 块，而是整连接拒绝。定版结论：**fp 在 QUIC 家族无可消费形态**——自家编译产物虽实发 utls 块，但该形态的节点在对照组上实际不可用（与「对照组能跑、自研须对齐」的情形相反）；自研口径按此定版回写 C-5 与 §3.4 两表：QUIC 家族节点 fp 非空时自研同样不提供指纹模仿（所选 QUIC 栈无此面），该形态的处理（出局回退或如实拒绝）属 S1 接线裁定，核对结论只钉到「两后端皆无此形态」为止。

---

## Hysteria2

## 第 6 条 — 认证流的可观察形态 ✅ 已核实（案头疑点关闭 + CI 记录型服务端全项实测）

- **案头疑点关闭（§3.2 末）**：规格原疑点是「服务端回数值时，客户端是否必须按定速发送」。以协议页 Congestion Control 节 + 官方客户端配置文档（Bandwidth 节）复核定版：三特殊情形之外，返回数值的语义是「服务端的最高接收速率」，它只在**客户端自身已配置带宽**时经 min 规则封顶该方向的 Brutal 速率（官方文档原文口径：客户端实际上传速率取其 bandwidth.up 与服务端最高下载速率的较小者）；客户端**未配置带宽**的方向根本不进入 Brutal，客户端用本地拥塞控制器（协议页对 0 与 "auto" 的表述亦同向）。即：**协议不要求无带宽配置的客户端在收到数值回值时定速发送**——§3.2 的 v1 落点（发 0、恒用拥塞控制自适应）与协议文档自洽，疑点关闭，已回写 §3.2。
- **未测部分**：对照组 /auth 请求的头字段全集、CC-RX 实际发值（C-2 对称性核对：是否为 0）、Padding 的有无与长度域；服务端 A 在限速/不限速/ignoreClientBandwidth 类配置下 233 回值的形态——需要服务端 A 记录面或记录型 HTTP/3 服务端，本机 UDP 封锁下未测。C-2 的「两组同发 0」目前是**自家编译面推论**（编译产物不发带宽字段，见规格基线事实 ②），不是线上实测结论，口径已在回写中标明。
- **CI 补测轮关闭（2027-01-02）**：记录型 HTTP/3 服务端（手写 QPACK /auth 端）实测对照组请求头全集 = `:authority :method :path :scheme accept-encoding content-length hysteria-auth hysteria-cc-rx hysteria-padding user-agent`（UA 为 `quic-go HTTP/3`——对照组用其分叉的 http3 栈）；**`Hysteria-CC-RX` 实际发值恒为 `0`**（对服务端回值 0 / 1048576 / auto / 缺省四形态不变）——C-2 对称性由推论升为实测；`Hysteria-Padding` 恒发、长度随机（实测样本 373–2004 字节域内多点）。服务端 A 的 233 回值三形态（探针直连实测）：不限速 → `Hysteria-CC-RX: 0`；`bandwidth 100 mbps` → `12500000`（= 100 Mbit/s ÷ 8 的字节速率）；`ignoreClientBandwidth: true` → `auto`；三形态 `Hysteria-UDP: true` 恒发。错认证（无 masquerade 的 A）回 **404**（非 233/403）；对照组对 200 应答明确判认证失败（其日志 `authentication failed, status code: 200`，负控通过）。

## 第 7 条 — 服务端 A 的版本锁定与许可证复核 ✅ 已核实

- **锁定版本：Hysteria 官方 `app/v2.14.2`**（仓库已迁至 HyNetworks/hysteria 组织，apernet/hysteria 自动跳转；该版发布说明记其 quic-go 更新至 v0.67.0——与自研锁定 v0.61.0 不同栈线，差分独立性反而更干净，特此登记）。
- **许可证**：仓库 LICENSE.md 为标准 MIT 全文（Copyright 2023 Toby），按 Step 2 审计口径复核通过。
- **二进制来源与校验**：官方 GitHub 发布物 `hysteria-linux-amd64` 直下，实测 SHA2-256 = `32c9acba1ac1f4b86b1d9b89934a0748064226cab228f06e351db62561f4d359`（25,415,840 字节）登记在案；本机冒烟：`hysteria server` 以自签证书 + password 认证的最小配置成功启动并监听（日志 `server up and running`），二进制可用性已证。仅作测试对端，不链接、不分发，许可证义务不传导产品。

## 第 8 条 — UDPMessage 的分片与上限行为 ✅ 已核实（CI 回环阶梯全项实测）

纯黑盒条目（服务端 A/B 对超上限载荷的处置、分片重组完整性与超时、回程分片形态、Session 回收时限、单包上限实测值），本机 UDP 往返整体不成立（见文首环境声明），**一项未测**。案头仅能确认协议页的规则面（超 datagram 上限必须分片或丢弃、分片同 Packet ID/任一分片丢失整包丢弃、未分片 Fragment count = 1、服务端按不活动回收会话）与规格 §3.2 一致，规则面无出入；数值面（上限实测值）无任何可登记数据。所需条件：CI 回环台架（服务端 A/B + UDP 回声目标），探针形态与 04 号路线 S0 补测的 UDP 阶梯同构（阶梯载荷 + 记录型 echo 区分转发/回程断点）。关闭前 §5.2 的 UDP 载荷行数值不许凭协议页推断填入。
- **CI 补测轮关闭（2027-01-02）**：探针（按协议页独立构造的 UDPMessage 客户端）对双服务端跑完阶梯，数值面全档如下（证据步 `TestQUICS0Hy2UDPLimits/A-hysteria`、`/B-singbox`，均 PASS）：
  - **单帧（未分片）上限是连接属性、非协议常量**：本台架连接上，A 在帧长 1227 字节（载荷 1200）处被本端栈以 `DATAGRAM frame too large` 拒绝发送（1100 载荷可达）；B 在 1424（载荷 1400）处拒绝（1300 可达）。差来自两连接协商的 datagram 帧上限不同——自研发送侧必须以协商值为准、超限即分片，不许硬编码。
  - **分片重组**：900 字节分片、载荷 2000/4000 两服务端均完整重组往返；回程分片数由服务端自定（A：2000→2 片、4000→3 片；B：2000→2 片、4000/4096→4 片）。
  - **单包载荷上限（本条核心数值）**：**服务端 B = 恰 4096 字节**——4096 完整往返，4100 被**截断为 4096** 后回送（截断而非丢弃，接收侧须防「短回包冒充完整」）；**服务端 A ∈ (4064, 4072]**——4064 完整往返，4072 起**整包静默丢弃**（无回程、无报错）。两服务端在上限外的处置形态不同（截断 vs 丢弃），已钉入 §5.2 载荷行。
  - **Session 回收（70 秒空闲，连接以独立 TCP 流保活隔离）**：A 的会话映射**已回收**——空闲后首包自新源端口到达且会话自恢复（回声往返成功）；B 的映射**未回收**——源端口不变。另附带登记一个传输层事实：连接完全静默时 A 在约 **31 秒**即以 `timeout: no recent network activity` 关连接（其服务端日志），会话问题在静默连接上先被连接空闲超时截断——自研保活口径须知此量级。

## 第 9 条 — Salamander 的互通定版 ✅ 已核实（向量双源成立 + 错密码形态实测）

- **算法原文复核**：协议页 Salamander 节与规格 §3.2 逐字一致——`hash = BLAKE2b-256(key + salt)`（**key 在前、salt 在后**，salt 为每包 8 字节随机值、置于线格式首部），`payload[i] ^= hash[i % 32]`，线格式 = `[8B salt][混淆后载荷]`，无效包丢弃。规格无出入，不回写。
- **手算向量（双源核对的第一源，已立）**：以独立手算（Python `hashlib.blake2b`，digest_size=32，与任何 Go 实现无关）生成两条确定性向量，测试专用值：
  - 向量 S-1：key = `s0-salamander-test-password`（测试值），salt = `0123456789abcdef`，载荷 = 40 字节 `00..27`（超 32 字节以验 `i % 32` 回绕）→ hash = `29909189fe3b54b17c1bfcb94366c11df6a8ddb16fc8897998a1ea03d1b653af`，线格式全文 = `0123456789abcdef2991938afa3e52b67412f6b24f6bcf12e6b9cfa27bdd9f6e80b8f018cdab4db009b1b3aada1e7296`。
  - 向量 S-2：同 key，salt = 8 字节全零，载荷 = 单字节 `c0` → hash = `a59101f72e70b78ca8a5da29ad063dea48a6e137319df271ca0c201584c14ed7`，线格式 = `000000000000000065`。
- **未测部分**：服务端 A/B 对上述向量的实际接受（第二源）与错 obfs 密码时两组的失败形态/超时量级——需真实 QUIC 往返，本机未测。官方客户端文档对错密码形态有案头旁证（「连接超时，与服务器不存在不可区分」，与规格 §5.4 期望一致），只作旁证不作实测。向量集的双源交叉在 CI 补测后才成立，关闭前 S-1/S-2 只许称单源（手算）向量。
- **CI 补测轮关闭（2027-01-02）**：第二源成立——探针以独立 Go 变换复现 S-1/S-2（`TestQUICS0SalamanderVectors` PASS）且以该变换对服务端 A、B 均完成 obfs 拨号 + 233 认证 + TCP 回声（`TestQUICS0SalamanderInterop` 双子项 PASS），向量集自此为双源向量。错 obfs 密码对 A 的失败形态实测：拨号后 **5 秒无任何网络活动而超时**（`timeout: no recent network activity`）——与「服务器不存在不可区分」的文档口径一致，§5.4 对应样本期望按此定版。

## 第 10 条 — 端口跳跃的可行形态 ✅ 已核实（上游案头定版 + 对照组跳跃 CI 实测）

- **上游侧（案头）**：quic-go v0.61.0 的公开 API 有真正的连接迁移面（`Conn.AddPath(*Transport)` + `Path.Probe/Switch`，见第 2 条），但其语义是**同一连接换本地路径**（新 Transport = 新本地套接字），远端地址由拨号决定、迁移不改变目的端口。端口跳跃要的是**周期性更换目的端口**——在公开 API 下没有「同连接改目的端口」的落点：经新 Transport 重拨即新连接（认证与会话全重建）。故两条候选路径的案头结论是：**迁移路径不成立（语义不对位）、周期重建连接路径成立但代价是全量重连**——v2 立项时按此定版，不必再为迁移路径花实测成本（服务端侧是否认同一连接跨端口到达的包，属服务端实现行为，本机亦测不了，一并留 v2）。
- **对照组侧（未测）**：`server_ports` 的实际跳跃行为（间隔、集合内选择）需线上观察，本机未测；自家编译面事实已核：extraPorts 非空时编译产物发 `server_ports` 列表（`compile.go` Hysteria2 行），且 sing-box 官方文档口径有 `hop_interval`（缺省 30s 量级，与官方客户端 hopInterval 缺省 30s 同量级）——只作量级旁证登记。
- **CI 补测轮关闭（2027-01-02）**：以三端口 UDP 中继组观察对照组在 `server_ports` 三端口 + `hop_interval: 5s` 下的实际行为（`TestQUICS0ControlHopPorts`，45 秒观察窗）：三端口**全部实际承载流量**（两轮实测分别为 2/3 与 3/3 个端口活跃，后轮三端口均在约 6–11 秒起开始承载），跳跃按 hop_interval 量级发生、集合内轮换成立。缺省 30s 量级仍为文档口径（本轮以显式 5s 测机制本身，不冒充缺省值实测）。v2 立项材料齐备：迁移路径不成立（案头）、对照组为周期换端口、 自研若做须走周期重建连接路径。
- 本条不产出 v1 代码，结论已回写 §7 本条注记（规格 §1.5 的出局裁定不变）。

## 第 11 条 — 钉扎比对对象的实测钉死 ✅ 已核实（判别样本全档跑完，两方言钉死，纳入前置满足）

本条是本轮案头收获最大、也最不能含糊的一条：**`pinSHA256` 在生态里是同名异义的两种方言**，案头证据链完整：

| 方言 | 取值 | 出处（公开文档） |
|---|---|---|
| Hysteria 原生 | 叶子证书 **DER 全文**的 SHA-256，hex（冒号分隔）表示 | 官方客户端配置文档：`pinSHA256` 的取得方式为 `openssl x509 -noout -fingerprint -sha256`（该命令输出的即证书 DER 指纹） |
| sing-box 谱系 | 证书 **SPKI（公钥信息）**的 SHA-256，base64 表示 | sing-box 的字段名即 `certificate_public_key_sha256`；自家 `buildClientTLS` 注释亦按此口径（「sing-box expects the pin as base64 SHA-256 of the certificate public key — the same representation the unified model carries」） |

- **自家链路的现状事实（代码已核）**：hy2 链接解析层对 `pinSHA256` 参数**原样存入**模型 `certificatePinSha256`、无任何格式/对象转换（`links.go` 第 610–612 行），编译层再原样转交 sing-box 的 SPKI 字段。推论如实登记：**一条原生 Hysteria 订阅里的 hex-DER 指纹 pin，进入本产品后会被当作 base64-SPKI 值递给对照组**——两方言不互通，该 pin 在现行链路上大概率无法通过校验（此推论的黑盒证实/证伪随判别样本一并欠着）。这不是本切片引入的问题，是 S0 挖出的既有链路事实，修复归属（解析层转换 vs 模型双轨）不在 S0 裁定。
- **判别样本（未跑）**：规格原设计的「按甲口径应过、按乙口径应败」自签样本构造仍然必要——它要定的不是生态方言（案头已定性），而是**自研引擎应消费哪种方言**：模型的存量值以何种为主、解析层是否欠一次转换。判别对象（对照组实际比对 DER 还是 SPKI）只能以真实连接成败判定，本机未跑。
- **对 §1.5 裁定的影响（已回写）**：规格原文「核对不成立则钉扎纳入自动回落为出局」——本条状态是**核对未完成**（非不成立、亦非成立）：钉扎纳入裁定维持，但其生效前置（比对对象钉死）未满足，**S1 不许实现钉扎校验**，直至判别样本在 CI 关闭本条；若届时结论要求解析层先行改造，钉扎随改造后另行生效。
- **CI 补测轮关闭（2027-01-02）**：判别样本全档跑完（自签判别证书 × 两消费方，`TestQUICS0ControlPinHy2` + `TestQUICS0Hy2OfficialClientPin` 均 PASS），两方言由案头定性升为实测钉死：
  - **对照组（sing-box）比对 SPKI**：SPKI base64 pin → 中继成功；DER 的 base64 形 → 失败；错 SPKI pin → 失败（钉扎真生效、非摆设）；**hex 冒号形在配置层即不可表达**——其 JSON 字段按 base64/字节解析直接报错（`illegal base64 data`），连校验环节都到不了。
  - **官方客户端比对 DER**：hex 冒号形 → 成功；**裸 hex（无冒号）→ 同样成功**（其解析对冒号宽容，两种 hex 写法等价）；SPKI base64 → 客户端以 `no certificate matches the pinned hash` 拒绝；错 DER pin → 同样拒绝（钉扎真生效）。附带实测：官方客户端在 pin 之外**仍做证书链校验**（自签叶子直连时报 `certificate signed by unknown authority`，本轮以 CA 签发叶子 + `SSL_CERT_FILE` 提供信任根后判别才成立）——pin 不是链校验的替代品，是叠加项。
  - **推论升实测**：本机轮登记的「现行链路不互通」由推论变为实测事实——原生 hex-DER pin 递给对照组在配置解析层即失败，SPKI pin 递给官方生态客户端在指纹比对层失败，两方向都断。
  - **对 §1.5 裁定的影响**：判别成立，**钉扎纳入的前置满足、S1 可实现钉扎校验**（原「不许实现」随本条关闭而解除）。仍如实留给 S1 设计的一个存量问题（不在本条裁定）：模型 `certificatePinSha256` 的存量值以 sing-box 谱系（SPKI base64）为主、自家解析层对 hy2 原生 hex-DER 原样存入无转换——自研引擎消费哪种方言、解析层是否补转换，须在 S1 设计时按本条实测处置（两方言的比对对象已钉死，设计有据可依），不许再以「方言未定」为由拖延，也不可默认存量值天然适配自研校验。

## 第 12 条 — Gecko 的生态与对照组状态登记 ✅ 已核实（只登记，不影响 v1）

- **对照组状态（官方配置文档 + 官方变更日志）**：sing-box 自 **1.14.0-alpha.26** 起为 Hysteria2 入站/出站新增 gecko obfs（变更日志原文），现行官方文档的 `obfs.type` 取值为 `salamander | gecko`，gecko 另有 `min_packet_size`（缺省 512）/`max_packet_size`（缺省 1200）两字段。即对照组 v1.14.4 **支持 gecko**。
- **模型缺位事实确认**：统一模型 `obfsType` 枚举只有 `salamander`（schema 事实，规格基线已载），gecko 节点在模型层无从表达——与对照组支持状态无关，是自家模型口径。
- **协议面附带登记**：现行官方协议页已收录 Gecko 帧形（长头包分片、帧头 flags/msgID/chunkIdx|totalChunks/padLen），v2 评估时有规范文本可依，不再是「只有实现」的形态。本条结论：登记完成，v1 范围不变（gecko 仍出局，理由从「experimental + 模型缺位」更新为「纯模型缺位」），已回写 §7 本条注记与 §1.5 对应行。

---

## TUIC

## 第 13 条 — 服务端 A 的选型与许可证复核 ✅ 已核实

- **选定：Itsusinn/tuic `v2.5.1`**（2027-01-01 发布，即核对前一日；仓库自述为官方实现的继任者「Successor of official TUIC implementation」，仓库未归档、核对当日仍有推送，维护活跃）。其服务端二进制自述为「Minimalistic TUIC server implementation as a reference」——在无官方实现的生态里，这是可得的最高证据等级载体（但仍非规范方背书，冲突 C-3 的权重下调不变）。
- **许可证**：**GPL-3.0**（仓库 LICENSE 原文与 GitHub 许可证识别一致）。按 §5.1 既定处置：仅作测试台对端二进制，不链接、不分发，义务不传导产品；此点与 Hysteria 的 MIT 不同，登记在案，S1 台架引入时沿用 trojan-go（GPL）先例的隔离方式。
- **二进制来源与校验**：官方 GitHub 发布物 `tuic-server-x86_64-linux` 直下，实测 SHA2-256 = `e2ac3eda63444183012e7d882f6d6254a395d9e7783878491ecd2e990b8fa672`（16,642,872 字节）；本机冒烟：以自签证书 + 单用户配置成功启动并监听 `127.0.0.1:18443`（日志 `TUIC server listening`），可用性已证。其示例配置的缺省面附带登记两项（供第 15/17 条参照）：`auth_timeout` 缺省 `3s`、`zero_rtt_handshake` 缺省 `false`。
- **降级顺序**：本条既已选定且合用，规格预设的降级顺序（mihomo 作 A）不触发；mihomo 保留为服务端 C 的可选加分项（§5.1 原样）。已回写 §5.1 与 §7 本条注记。

## 第 14 条 — exporter 令牌派生的字节级定版 ✅ 已核实（**定版：候选 A；TUIC 引擎前置禁令解除**）

- **SPEC 文本（已逐字复核）**：SPEC.md Authenticate 节原文——「The client raw password is hashed into a 256-bit long token using TLS Keying Material Exporter on current TLS session. While exporting, the `label` should be the client UUID and the `context` should be the raw password.」文本对 label 的字节形态（16 字节原始 UUID vs 字符串形态）确实未逐字区分，与规格 §3.3 的判断一致。
- **候选集（案头列举，共 3 个主候选）**：exporter 按 RFC 8446 §7.5 / RFC 5705 语义调用 `Export(label, context, 32)`，变量只在 label 一轴（context 三候选共同取密码原始字节，无其他合理候选）：
  - **候选 A**：label = UUID 的 **16 字节原始字节**；
  - **候选 B**：label = UUID 的**规范字符串**（36 字节，小写、带连字符，如 `00112233-4455-…`）；
  - **候选 C**：label = UUID 的 **32 字符 hex 串**（无连字符）。
- **案头收窄（只收窄、不定版）**：支持候选 A 优先的理据有二——① 协议内 UUID 的一切其他出现都是 16 字节原始形态（Authenticate 的 UUID 字段本身即是），SPEC 说「label 为客户端 UUID」时最一致的读法是同一物；② 多份独立公开文档（含实现无关的协议讲解与公开 API 文档口径）对该派生的转述均以 UUID 本体（字节）为 label，未见以字符串形态为例的记载。此理据只决定实测的**排除顺序**（A → B → C），不构成定版：VMess KDF 的教训（§3.3 已引）在此完整适用。
- **实测载体已备、执行被环境阻断**：探针客户端已按规范独立构造并编译通过（quic-go v0.61.0：拨号 → `ConnectionState().TLS.ExportKeyingMaterial` 取令牌 → 单向流 Authenticate → 双向流 Connect 至本地 TCP 回声目标，以回声往返为接受判据，候选逐个跑）；服务端 A（第 13 条）已在本机启动监听。但本机 UDP 往返整体不成立（文首环境声明，探针实报 `sendmsg: operation not permitted`），**三候选一个都没能递到服务端面前**。本条按任务口径与 §3.3 前置禁令记半核实：**定版未成立，TUIC 引擎一行不许写**；关闭条件 = 在 CI 回环（或无限制主机）上以同一探针逐候选跑至唯一被服务端 A 接受者，并以服务端 B（sing-box 入站）复核同一结论（防 A 的实现偏离冒充 SPEC，C-3 口径）。
- 附带已证子项：exporter 取值通道的 API 存在性与调用形态（指针方法细节）已在第 2 条登记；探针中 `ExportKeyingMaterial` 的本地调用代码已编译通过（未及运行时执行即卡在拨号 sendmsg，故运行时返回值未证——不许把「编译通过」写成「取值成功」）。
- **CI 补测轮关闭——定版（2027-01-02）**：同一探针在 CI 回环逐候选递给服务端 A（`TestQUICS0TUICToken` PASS，决定性证据行 `tuic token form determined: label = raw (unique acceptance at A, cross-checked at B)`）：
  - **候选 A（label = 16 字节原始 UUID）：被 A 接受**，Connect 回声往返成功（`err=<nil>`）；且服务端 A 日志留有对应 `authenticated uuid=00112233-4455-…` 行（双通道互证）。
  - 候选 B（规范字符串）、候选 C（hex 串）：均被 A 以认证超时处置拒绝（连接被服务端以 `auth timeout` 关闭）；两个负控（随机令牌、错密码派生）同样被拒——接受判据无假阳性空间。
  - **B 复核通过**：候选 A 形态对服务端 B（sing-box 入站）同样完成认证 + 中继往返（同测试 B 腿），排除「A 的实现偏离冒充 SPEC」的可能（C-3 口径）。
  - 过程注记（如实登记）：首轮补测中候选 A 一度被误判为拒绝——实为服务端 A 缺省**拒绝回环中继目标**（其日志 `loopback address rejected`）使回声往返失败，与令牌无关；改用非回环本地地址后判据干净。此坑已写入台架注释，S1 台架沿用时注意。
  - **定版表述**：`TOKEN = ExportKeyingMaterial(label = UUID 的 16 字节原始字节, context = 密码的原始字节, 32)`，连接建立后于 Authenticate 前在当前会话上取。**§3.3 前置禁令自本条关闭起解除，TUIC 引擎可开工**（开工时点由主线排期，本报告不代为启动）。

## 第 15 条 — udpRelayMode 的缺省与回送行为 ✅ 已核实（CI 记录型服务端 + 双服务端矩阵全测）

- **已核部分**：① SPEC 的回送规则文本已复核——「服务端收到某会话首个 Packet 后以同形态回送该会话的 Packet」，且 Packet 双形态（datagram / 单向流）的定义与规格 §3.3 一致；② 自家口径：模型字段为空时编译层**不发** `udp_relay_mode`（`compile.go` TUIC 行，字段非空才发），对照组缺省完全由 sing-box 自身决定；模型校验层接受 `native | quic` 两值（`validate.go` 与解析层一致）；③ 生态旁证：主流客户端文档口径中 TUIC 的 UDP 中继缺省为 native（mihomo 系文档），只作旁证。
- **未测部分**：对照组在字段缺省时的实际形态（native / quic）、服务端 A/B 对两形态首包的接受与同形态回送的实际行为、Dissociate 的生效时序——全需真实往返，本机未测。定版（§3.4 对应行）须待 CI 补测：以记录型服务端观察对照组首包通道（datagram vs 单向流）即定缺省，以双形态首包 × 双服务端矩阵定回送。
- **CI 补测轮关闭（2027-01-02）**：
  - **对照组缺省 = native**：记录型 TUIC 服务端观察对照组三形态首包通道（`TestQUICS0TUICControlRelayForm`）——字段缺省（unset）首包走 **datagram**，与显式 `native` 同；显式 `quic` 首包走单向流。§3.4 对应行按「空 → native」定版。
  - **回送形态（探针双形态首包 × 双服务端）**：服务端 B 对两形态均**同形态回送**（datagram→datagram、stream→stream，与 SPEC 文本一致）；**服务端 A 不守同形态**——stream 首包的回送走 datagram（`same-form=false`），datagram 首包回 datagram。即 SPEC 的同形态回送在 A 上不成立，自研接收侧必须**两通道恒收**（§3.3 原文「客户端两形态都要能收」由建议升为实测必需，已回写）。
  - **Dissociate 生效**：双服务端均实测生效——Dissociate 后同 ASSOC_ID 的下一包在 echo 目标处呈现**新的服务端源端口**（服务端侧套接字已重建），时序为即时（下一包即见新套接字）。

## 第 16 条 — v4 的归档核对与拒绝点位 ⚠️ 半核实（差异已登记、自家拒绝点位已核；归档 SPEC 原文未取得）

- **归档 SPEC 原文未取得（如实登记）**：TUIC 官方仓库（tuic-protocol/tuic）的可达历史中 SPEC.md 自 2023-02 起即为 `0x05`（仓库历史内 SPEC 路径的全部版本已逐一查），**v4 的 SPEC 文本不在官方仓库现行历史内**；本条「只读核对归档版 v4 SPEC」的前半未能按原设计执行。
- **差异清单（以公开文档口径登记，证据等级低于 SPEC 原文）**：综合 mihomo 公开文档与协议讲解类公开资料（均为文档口径，未读实现代码），v4 与 v5 的差异为：① 凭据形态：v4 为单一预共享 token（Authenticate 只带 32 字节 token、**无 UUID 字段**；token 由 token 串经哈希派生，派生算法在不同生态文档间口径不一——有记 SHA-256 者、有记 BLAKE3 者，此点本身即未定版，不许写进实现）；② UDP 会话 ID 位宽：v4 为 **uint32**、v5 为 uint16；③ Packet 帧形：v4 无分片字段（ASSOC_ID + LEN + ADDR + DATA 形态），分片是 v5 的引入；④ 命令集：v4 另有服务端→客户端的 Response 命令（0x05），v5 已无。规格 §1.5 原记的三项差异（凭据、位宽）与此一致且被扩充，已回写 §1.5。
- **自家拒绝点位（已核，代码定版）**：v4 形态节点在本产品链路上**解析层即被拒绝**，两入口一致：① 链接入口：`parseTUIC` 把 userinfo 用户名位无条件按 UUID 校验（`checkUUID`），token 串（非 UUID 形态）在此失败；且密码位为空另报缺字段——v4 链接无一能过解析；② 订阅入口与模型层：`CredTUIC` 只有 uuid/password、**无 token 字段**（模型事实），校验层对缺 uuid 的 TUIC 节点以非法配置拒绝。结论：拒绝点位 = **解析/模型层、全后端一致**（不存在「自研拒绝而对照组能跑」的差），§1.5 的「生态遗留缺口而非自研缺口」定性成立，已回写 §1.5 注记。

## 第 17 条 — TUIC 失败时序的实测标定 ✅ 已核实（CI 行为时序 + Heartbeat 全测）

- **已得量级（配置面）**：服务端 A（Itsusinn/tuic v2.5.1）的示例配置给出 `auth_timeout` 缺省 **3s**（另有 `task_negotiation_timeout` 缺省 3s）——即 A 的缺省部署下，未完成认证的连接最迟在 3s 量级被服务端处置，这为 §4.2 测活超时参数提供了**配置面参照下限**（测活超时不得短于此量级草率判死、也不必长到数量级之外）。此为服务端配置缺省，不是行为实测：A 在错密码时是立即关连接还是等 auth_timeout 到期关，配置面看不出来。
- **未测部分**：错密码/错 UUID 时 A、B 的实际行为（立即关 / 超时关 / 静默忽略）与时序量级、对照组 Heartbeat 的实际发送行为（间隔与触发条件）——全需真实往返，本机未测。§4.2 的测活超时参数与 §5.4 样本的期望时机在补测前**不许定版**，只许按上款配置面量级暂记参照。
- **CI 补测轮关闭（2027-01-02）**：探针计时实测（`TestQUICS0TUICFailureTiming`）+ 记录型服务端观察（`TestQUICS0TUICHeartbeat`）：
  - **服务端 A**：错密码与错 UUID 均在 **3.002s** 由服务端关闭连接——即 A 不立即拒绝，而是等 `auth_timeout`（缺省 3s）到期才关（其日志 `authentication timeout` / `Bi stream rejected: not authenticated within 3s` 互证）。测活口径后果：对 A 类服务端，错凭据连接在 3 秒内外观与正常连接无异，§4.2 的成功判定只能走真实中继往返（与 §4.2 既定口径一致），超时参数下限不得低于 3 秒量级。
  - **服务端 B**：错密码/错 UUID 均**立即**关闭（0 秒量级，连接建立阶段即被关）——与 A 的超时型处置相反，样本期望须按服务端分开写，不许共用一条时序断言。
  - **对照组 Heartbeat**：记录型服务端实测对照组在会话建立后以 **约 10 秒间隔**发 Heartbeat datagram（两拍实测 10.005s / 间隔 9.999s），无包触发条件、为周期保活——自研保活口径按 10s 量级对齐有据。

## 第 18 条 — 字节级案头复核组 ✅ 已核实（附两处回写：§3.3 的 ALPN 归属错误、quic 模式分片的强制性表述）

以 SPEC.md 现行原文（2027-01-02 拉取，199 行）逐条复核规格 §3.3 的 v1 用面，结论：**主体全部一致，两处表述错误已回写**。逐项：

- 命令头布局 `VER(1B) | TYPE(1B)` + 专属数据、全大端：一致；
- 五命令通道与专属数据：Authenticate 单向流、UUID 16B + TOKEN 32B（连头共 50B 固定长度）；Connect 双向流、发完头即可发数据、**服务端永不回应**（SPEC 原文 "server will never respond, actually"）；Packet 头 `ASSOC_ID(2) | PKT_ID(2) | FRAG_TOTAL(1) | FRAG_ID(1) | SIZE(2) | ADDR` 字段序一致，SIZE 语义为「该分片的载荷长度」（SPEC 原文 "length of the (fragmented) UDP packet"，与 §3.3「计分片载荷本身」一致）；Dissociate 单向流、ASSOC_ID 2B；Heartbeat 走 datagram、仅命令头无载荷：**全部一致**；
- 地址编码：TYPE `0xff` None（仅非首分片）/ `0x00` 域名（1B 长度前缀）/ `0x01` IPv4 / `0x02` IPv6，**PORT 2B 在地址之后**：一致（§3.3 的易错位警告保留）；
- 会话语义：ASSOC_ID 16 位客户端生成、Full Cone、Dissociate 显式终止、服务端按首包形态同形态回送：一致；
- 错误语义总则（无命令应答、非法/失败处置实现-defined）：与 §3.3 一致。
- **回写一（事实错误）：ALPN 的归属**。规格 §3.3 称「ALPN 推荐 `h3`（SPEC 原文）」、§1.4 称「缺省 `h3` 为 SPEC 推荐值」——**SPEC.md 全文无 ALPN 的任何规定**（全文检索仅三处提及 transport/HTTP/3 语境，无 ALPN 字样）。`h3` 是生态实现惯例（服务端 A 的示例配置亦以 `alpn = ["h3"]` 为例值），不是 SPEC 推荐。此错误若带进 S1，会把实现惯例误当规范遵从。已回写 §3.3、§1.4、§3.4 三处：ALPN 缺省改为「SPEC 未规定，生态惯例为 `h3`，对照组实际缺省随第 4/15 条黑盒定版」。
- **回写二（强制性过头）：quic 模式分片**。规格 §3.3 原文「经流承载（quic 模式）时不分片（FRAG_TOTAL=1……）」把发送侧约定写成了协议强制——SPEC 只定义分片机制本身，未按中继形态禁止分片。已回写为：自研**发送侧**在 quic 模式不分片（流可靠有序，分片无收益，此为实现约定）；**接收侧两形态都必须能收 FRAG_TOTAL>1 并重组**，不许按「quic 模式不会有分片」短路解析。

---

## 规格修正汇总（本轮共 14 处，已全部回写规格）

1. §2.4：quic-go 锁定版本定版 **v0.61.0** 并登记理由（v0.62+ 要求 Go 1.26、与 core 的 go 1.25.5 不兼容；探针实证无约束引入会被抬指令），及滞后最新版约 6 个月的代价登记（第 1 条）。
2. C-1：补模块图增量实测（go.mod +1 行、模块 403→406、副本全量构建通过）与探针体积量级（+6.6/+7.3 MB）（第 1 条）。
3. §1.4 拥塞行：按栈可提供集定版——空/cubic 纳入（栈恒定 CUBIC 系、所求即所得），new_reno/bbr 出局回退 sing-box 并留痕（第 3 条）。
4. §3.4 TUIC 表 congestionControl 行：同上定版（第 3 条）。
5. §4.3 auto 策略表 TUIC 行：出局枚举定版为 `congestionControl ∈ {new_reno, bbr}`（第 3 条）。
6. §1.5 Brutal 条：补前置结论——锁定栈无可插拔拥塞面，Brutal 的栈前置不成立，v2 解冻须先解决栈面（第 3 条）。
7. §1.3 Hysteria2 拥塞/带宽行：补注记——自研非 Brutal 发送为 quic-go 内置 CUBIC 系，与官方客户端缺省 BBR 的行为差登记（第 3 条）。
8. §3.2 拥塞段：案头疑点关闭——回数值仅在客户端已配置带宽时经 min 规则封顶 Brutal 速率，未配置带宽时客户端用拥塞控制，协议无定速要求（第 6 条）。
9. §5.1：服务端 A（Hysteria2）锁定 **app/v2.14.2**（MIT）；服务端 A（TUIC）锁定 **Itsusinn/tuic v2.5.1**（GPL-3.0、自述 reference 实现继任者、维护活跃），降级顺序不触发（第 7、13 条）。
10. C-5：补自家代码结论——fp 非空时编译产物实发 utls 块（两协议同），线上效果待黑盒（第 5 条）。
11. §1.5 钉扎条 + §3.4 两表钉扎行：补方言分裂定性（Hysteria 原生 = hex DER 指纹；sing-box 谱系 = base64 SPKI；自家解析层对 pinSHA256 原样存入、无转换）与「判别样本关闭前钉扎纳入不生效、S1 不许实现钉扎校验」（第 11 条）。
12. §1.5 TUIC v4 条：补差异登记扩充（Authenticate 无 UUID、Packet 无分片字段、v4 另有 Response 命令；token 派生算法生态口径不一未定版）与自家拒绝点位定版（解析/模型层、全后端一致）（第 16 条）。
13. §3.3 + §1.4 + §3.4：删除 ALPN「SPEC 推荐 h3」的错误归属，改为「SPEC 未规定、生态惯例 h3、对照组缺省待黑盒定版」（第 18 条）。
14. §3.3 Packet 段：quic 模式分片的表述由协议强制改回发送侧实现约定，接收侧两形态都须能重组（第 18 条）。
另：§7 清单 18 条逐条加注 S0 状态。

## CI 补测轮规格回写（2027-01-02，共 8 项，决定性 run 53247813979）

15. §7 第 3、4、5、6、8、9、10、11、14、15、17 条状态注记更新为已核实（第 1 条维持半核实并注记台架同图实证；第 16 条维持半核实、归档补记不阻塞）。
16. §3.3 令牌段：定版写入——label = 16 字节原始 UUID、context = 密码原始字节、导出 32 字节；前置禁令解除（第 14 条）。
17. §3.3 中继形态段：补实测注记——服务端 A 不守同形态回送（stream 首包以 datagram 回），接收侧两通道恒收为实测必需（第 15 条）。
18. §3.4 TUIC 表 `udpRelayMode` 行：缺省定版为 native（对照组记录面实测）（第 15 条）。
19. §1.5 钉扎条：判别样本关闭、纳入前置满足、S1 可实现；补两方言实测钉死与「官方客户端 pin 之外仍做链校验」（第 11 条）。
20. C-2：对照组 CC-RX 发值 0 由编译面推论升为线上实测（第 6 条）。
21. C-5：fp 定版——对照组对 QUIC 出站拒绝 uTLS（整连接拒绝），QUIC 家族无可消费的指纹模仿形态（第 5 条）。
22. §5.2 UDP 载荷行：数值钉入——单包上限 A ∈ (4064, 4072]（超限静默丢弃）/ B = 4096（超限截断）；单帧上限为连接协商属性（第 8 条）。

## 仍待办（CI 补测轮后仅剩两项，均不阻塞 S1）

| 条目 | 欠的内容 | 关闭条件 / 处置建议 |
|---|---|---|
| 1 | 产品二进制增量、Android 构建影响 | **属 S0.5 构建线、不在本轮 CI 射程**：建议随 S0.5 把 quic-go v0.61.0 正式引入 core 的 go.mod 时同轮实测——量产品二进制（gomobile/libbox）引入前后体积差、跑 Android 构建门（AAR/APK）各一次并回写 C-1；在此之前本条维持半核实，版本锁定/许可证/模块图结论先行有效，S0.5 不必等本条关闭才可启动 |
| 16 | v4 归档 SPEC 原文（官方历史外） | 取得归档文本时补记，不阻塞（原口径不变） |

## 对后续阶段的意义

- **QUIC 栈裁定成立（本轮最重要的肯定结论）**：选型不必重议，S0.5 可按锁定版本 v0.61.0 引入；同时把话说全——锁定的代价（版本滞后、拥塞不可选、Brutal 栈前置不成立）都已入档，不是无代价成立。
- **Hysteria2 切片**：无 §3.3 式的前置禁令，其 S1 的开工前置是台架侧的 CI 回环能力（第 6/8/9/11 条的补测与 S1 差分共用同一台架）；钉扎在第 11 条关闭前不许实现（回写 11）。
- **TUIC 切片**：第 14 条未定版，**§3.3 前置禁令继续有效，TUIC 引擎不许开工**——这是本轮最硬的否定结论，不因其他条目进展而松动。补测探针与候选集已备齐（本报告第 14 条），CI 回环一通即可按 A→B→C 顺序排除至唯一形态。
- 本 S0 范围内未写任何引擎代码（探针为一次性核对工具，不在仓库内）、未改默认后端；本地领先的只有文档提交（规格回写 + 本报告），推送等用户裁定。
- **CI 补测轮更新（2027-01-02）**：上述三段中关于「未定版/不许实现/待 CI」的表述均已被补测结果 supersede——第 14 条已定版（候选 A）、**TUIC 前置禁令解除**；第 11 条判别成立、**钉扎可进 S1 实现**（存量方言处置留 S1 设计，见第 11 条补测段）；Hysteria2 的台架前置已由 `core/selfdev/quics0/` 落地并全绿，S1 差分直接沿用。两切片的 S1 开工时点由主线排期，本报告不代为启动。补测台架为测试代码（非引擎实现），已入仓库 `core/selfdev/quics0/`；默认后端未动。
