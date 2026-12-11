# Trojan 自研 S0 核对报告 — §6 待核清单核对结果

> 核对日期：2026-12-11（周五上午）
> 核对范围：`docs/自研协议路线-02-trojan.md` §6 待核清单第 1–8 条
> 核对方式：代码侧只读自家仓库（`core/singbox/`、`core/specnode/`、`core/parsers/`、`core/kernel/`），未读任何上游/第三方实现源码；规范侧只读 trojan-gfw 协议页原文与 trojan-go LICENSE 原文，未打开任何实现源码文件。
> 结论总览：9 条中 5 条已完全核实（1、3、7 全条，2、8 带限定），3 条半核实（4、5、6 的"适配器侧"已核实、"线上实际行为"待实测），1 条未动（9）。
> 规格文档已按本报告回写（§2.2 SNI 段、§2.2 长度语义、§2.3 C-1、§2.3 C-2、§3.2、§4.1、§6 各条）。

---

## 第 1 条 — 请求头逐字节布局：与规格 §2.2 全部一致 ✅ 可勾除

- 规范出处：trojan-gfw 文档站协议页 https://trojan-gfw.github.io/trojan/protocol.html（2026-12-11 抓取）。
- 逐项一致：认证串 SHA224 hex 56 字符；认证串后 CRLF（0x0D0A）；CMD CONNECT=0x01 / UDP ASSOCIATE=0x03；ATYP 0x01 IPv4 / 0x03 域名 / 0x04 IPv6；端口 2 字节大端（网络字节序）；请求头尾 CRLF。
- 域名编码细节：规范页正文只说 Trojan Request 是 "SOCKS5-like request"，未写明"1 字节长度 + 域名"，但该页明确引用 SOCKS5（指向 RFC 1928），规格 §2.2 的写法与 SOCKS5 编码一致，无冲突。
- §4.3 结构层请求头总长公式（56 + 2 + 1 + 地址编码长 + 2 + 2）与逐项相加一致。
- 规格影响：正文不用改写；已在 §2.1 登记规范页 URL 以便日后复核。

## 第 2 条 — UDP 包长度字段语义：长度仅计载荷可保留，但规范原文未给文字定义；长度 0 空包规范未明言 ⚠️ 勾除时附限定

- 规范出处：同一协议页 UDP 部分：`| ATYP | DST.ADDR | DST.PORT | Length | CRLF | Payload |`，Length 列宽 2，未附任何文字定义；全文无一句解释 Length 计什么。
- 长度仅计载荷（不含 CRLF）：规范表格结构支持——Length 列位于 DST.PORT 之后、CRLF 与 Payload 之前，只能描述其后的 Payload；同仓库协议文档的派生摘要（DeepWiki，标注来源 `docs/protocol.md 39-47`）写明 "Length of the payload in network byte order"，但那是第三方派生摘要，证据等级低于表格结构本身。
- 结论：规格 §2.2「长度字段 = 其后载荷的字节数（不含 CRLF 本身）」可以保留；但措辞已改写为"规范原文未给文字定义，按表格结构裁定"，不得写成"规范原文明确规定"。
- 长度为 0 的空载荷包：规范全文无任何关于长度 0、空包的字句，既无"长度可为 0"，也无"禁止空包"。发送侧是否产生、接收侧是否接受，规范原文均无答案。
- 规格影响：§2.2 / §4.2 不得写入"长度为 0 的空包合法/不合法"的断言；已在 §6 第 2 条增加待实测项——"长度字段为 0 且无载荷的 UDP 包，发送/接收行为以服务端 A（trojan-go v0.10.6）实测裁决（走 G4 裁决路径），不得在规格中预设结论"。§4.4 已有的"长度字段为 0 而带载荷"畸形样本保留，与本项不冲突。

## 第 3 条 — `security` 缺失的 Trojan 节点：对照组实际拒绝，不是归一为 tls ✅ 已核实

- 证据：`core/specnode/specnode.go:333-338`（`SecurityType()`：`Security == nil` 或 `Type == ""` 时返回 `"none"`）；`core/singbox/capabilities.go:130-140`（Trojan 在 `specSupportBase` 中只含 `"tls"` 行，`st == "none"` 找不到匹配 → `KindUnsupported`）；门禁在 `ValidateSpec` 与两条 `TestHandshake` 入口均先行（`singbox.go:205,217,232`、`handshake.go:50,60`）。即便绕过门禁，`buildClientTLS`（`compile.go:276-280`）对 `"none"` 也返回 nil，不发 tls 块——不存在"静默按明文编出站"的路径。
- 模型层不拦：`validateSecurity`（`core/specnode/validate.go:139-141`）对 `Security == nil` 直接放行，所以缺 security 的 Trojan 节点是合法模型节点，到适配器才被拒。
- "缺省 TLS"只存在于解析入口：`parseTrojan`（`core/parsers/links.go:373`，缺省即 tls）与订阅 JSON 导入（`subscription.go:404-405,460-462`）；手动构造 / 绕过解析的节点无此补齐。
- 规格影响：§2.3 C-1 已改写——原裁定"自研在 `ValidateConfig` 对 security 缺失按 tls 归一"作废；新裁定：自研同样拒绝，与对照组对齐。原 C-1 会使自研比对照组更宽松（对照组拒绝、自研接受），且与 §1.3"明文 Trojan"行（security 非 tls 以 `KindUnsupported` 拒绝）自相矛盾；改写后两者一致。

## 第 4 条 — Trojan UDP：适配器侧已核实（未标 UDP、未发任何 UDP 相关字段、未测试）；线上是否真支持 UDP ASSOCIATE 未确定 ⚠️ 半核实

- 证据：`compile.go:139-142`——Trojan 分支只设 `type`/`password` + TLS/传输，不读 `n.UDP`，不发 `network` 字段（对比 Shadowsocks 分支 `compile.go:136-138`：`!n.UDP` 时才发 `"network": "tcp"`）。即 Trojan 的 `udp=false` 在适配器层完全不起作用。
- `capabilities.go:224-229`——`Capabilities()` 中 Trojan 四个传输行均为 `{Security: tlsOnly}`，无 `UDP: true`；而 VMess TCP、VLESS TCP 明确标了 `UDP: true`。`Features.UDP = true`（277 行）是全局特征（"any protocol can carry UDP"），不是 Trojan 的承诺。
- 测试覆盖：`loopback_test.go:325-352` 只有 `trojan-tls`、`trojan-ws-tls` 两个 TCP 用例，无 Trojan UDP 用例。
- 规格影响：§2.3 C-2 已加注——"sing-box 的 Trojan 出站本身支持 UDP ASSOCIATE"这一前提在自家代码中无任何证据，只能靠 §6 第 4 条要求的实测来定，不能当作已证事实；若实测对照组不支持，则能力自报现状（未标 UDP）即为真，自研规格须相应收敛。另注意：自研 §2.2 "udp=false 时 UDP ASSOCIATE 以 `KindUnsupported` 拒绝"在对照组侧无对应行为（对照组根本不看该开关），差分时该样本天然不一致，需按对照组缺陷/有意分歧登记，而非当作实现缺陷。

## 第 5 条 — ALPN 为空：适配器不发 alpn 字段已核实；线上实际发送什么未确定 ⚠️ 半核实

- 证据：`compile.go:289-291`——`buildClientTLS` 仅 `len(sec.ALPN) > 0` 时才写 `tls["alpn"]`；为空时生成的 sing-box JSON 里根本没有 alpn 键；全包 grep 确认无任何其他地方补 ALPN 默认值。
- 线上 ClientHello 是否带 ALPN、带什么，取决于 sing-box 对缺失 alpn 字段的缺省处理——这是上游行为，自家代码无从得知，须按 §6 第 5 条原计划抓包实测，不得以"适配器没发"直接写成"对照组不发送 ALPN"。
- 规格影响：§2.2 ALPN 段无需改写（它本身已是正确的待核写法）。

## 第 6 条 — serverName 为空：适配器不发 server_name 字段已核实；域名 / IP 两种形态的实际 SNI 取值均未确定 ⚠️ 半核实

- 证据：`compile.go:283-284`——`buildClientTLS` 仅 `sec.ServerName != ""` 时写 `tls["server_name"]`；为空时不发该字段；全包 grep 确认自家代码中没有任何地方用 `n.Server` 回退补 SNI（仅此一处出现 `server_name`）。
- 因此 server 为域名时 sing-box 是否用 server 作 SNI、为 IP 字面量时是否发空 SNI 或 IP SNI，均属上游缺省行为，未确定，须实测。
- 规格影响：§2.2 SNI 段已改写——原句"为空时按现行 sing-box 适配器行为回退为节点 server 的域名形态"把"回退为 server 域名"写成了已知的对照组行为，但适配器并没有这条回退逻辑，它只是把字段留空交给 sing-box 缺省。现改为待核表述："为空时适配器不发 `server_name` 字段，sing-box 缺省的 SNI 取值（server 为域名 / IP 字面量两种形态）按 §6 第 6 条实测后固化，核对完成前不得自行假定回退规则。"

## 第 7 条 — 对照组 `TestHandshake`：不校验响应身份；错密码 + 回落开启会报假阳性成功 ✅ 已核实

- 证据：`handshake.go:109-134`（`testHandshake`：`fetchViaSOCKS5` 只要返回无错即 `res.OK = true`，原注释：`_ = status // any well-formed HTTP response proves the data path; the code itself is the probe target's business`）；`handshake.go:246-283`（`fetchViaSOCKS5`：只校验状态行以 `"HTTP/"` 开头且状态码可解析，不读响应体、不比对任何身份标识；探测目标 `DefaultProbeURL = "http://connectivitycheck.gstatic.com/generate_204"`）。
- 因此错密码 + 服务端回落开启时，回落站返回的任意合法 HTTP 响应（如 200 网页）都会使 `res.OK = true`——假阳性由代码逻辑直接蕴含，无需实测即可判定。对照组无任何回落假阳性防护。
- 规格影响：§3.2 已改写——"现行 sing-box 适配器的 Trojan 测活是否已有等价防护列 §6 待核；若对照组无此防护……"改为肯定表述：已核实无防护。§4.4 星号组与 §4.6 G4 的"对照组缺陷预登记"成立：错密码 + 回落样本上对照组预期报成功（假阳性），自研（按 §3.2 身份校验）报失败，两组不一致是**对照组缺陷**，按 G4 裁决路径处理、不计入一致率、不许自研迁就。§6 第 7 条可勾除。

## 第 8 条 — trojan-go 许可证与稳定版 ✅ 已核实（附限定）

- LICENSE 原文：https://github.com/p4gefau1t/trojan-go/blob/master/LICENSE（2026-12-11 读取）。35,149 字节、674 行，逐字 FSF GPL-3.0 全文（blob SHA `f288702d2fa16d3cdf0035b15a9fcbc552cd88e7`）。
- -only 还是 -or-later：结论 **GPL-3.0-only**。"later version" 在全文中仅出现 3 处，没有一处是 trojan-go 本程序的授权声明：第 572、574 行（§14 条件句"如果程序如此声明"）、第 587、640 行（附录模板示例文字，带占位符）。全文 0 处提及 `p4gefau1t` 或 `trojan-go`。佐证：Homebrew 公式登记 `GPL-3.0-only`；MacPorts 登记 `GPL-3`；GitHub API 的 `spdx_id` 为旧式通用标识 `"GPL-3.0"`，不区分 -only/-or-later，不能作为区分依据。
- 限定：-only/-or-later 的最终判定在法律上取决于程序全部版权声明；本次只读了 LICENSE 文本与 release/tag 信息，未打开源码文件核查文件头。LICENSE 文本内无 "or later" 授权是确定的；Step 2 审计要 100% 封口时需扫源码头确认。
- 稳定版：**v0.10.6**（2021-09-14 发布，commit `2dc60f5`，25 个资产），releases 页标 `Latest`，其后无更新的正式 release；Homebrew / MacPorts / Debian / Termux 打包均为 0.10.6。注意：gfw.report 博客提到的 v0.10.7–v0.10.10 是该博客作者自己的 fork 构建，不是上游 release，不得用作锁定版本。
- 规格影响：§4.1 "trojan-go 为 **GPL-3.0**"已精确改写为"**GPL-3.0-only**"（附上述限定）；兼容性结论不变（仅作测试台对端二进制、不链接进产品、不随产品分发，GPL 义务不传导；即便未来随测试工具分发，也与本项目 GPL-3.0-or-later 同族兼容）。§4.1 与 §6 第 8 条已填入 v0.10.6（2021-09-14，commit 2dc60f5）。

---

## 仍待办（不在本次核对内）

1. **§6 第 5 条线下半段**：sing-box 对缺失 alpn 字段的缺省行为，须抓包（TLS ClientHello 解析）实测。
2. **§6 第 6 条线下半段**：serverName 为空时 sing-box 缺省的 SNI 取值（域名 / IP 两种形态），须实测后固化。
3. **§6 第 4 条线下半段**：现行适配器 Trojan UDP 的实际行为实测（经自研/对照两路各发 UDP ASSOCIATE 并回环验证），结论回写 C-2 并修正能力自报。
4. **§6 第 9 条**：证书钉扎（`certificatePinSha256`）在标准库 TLS 下以 VerifyPeerCertificate 实现的口径预研（只出结论供 v2 立项，不在本切片实现）——本次未核对。
5. **§6 第 2 条空包项**：长度字段为 0 且无载荷的 UDP 包，发送/接收行为以服务端 A（trojan-go v0.10.6）实测裁决（G4 裁决路径）。
6. **§6 第 8 条限定收尾**：Step 2 审计要 100% 封口时，扫 trojan-go 源码头确认无 "or later" 声明。

## 对 S1 的意义

- 向量可先行：请求头布局已与规范原文逐项核对一致，§5 向量集的 P0 向量（固定密码 → 认证串 → 请求头字节）可以开始生成与双源交叉，不必等 S1。
- 四处规格改写已落到文档（见文首），S1 写握手编解码代码时按改写后的口径执行：security 缺失拒绝（与对照组对齐）、SNI 空值不假定回退、错密码样本按对照组缺陷登记、UDP 长度语义按表格结构裁定。
- 抓包实测（ALPN/SNI 缺省、Trojan UDP）与 trojan-go v0.10.6 对端台架是 S1 的前置实测项，与引擎编写并行，不挡向量生成。
