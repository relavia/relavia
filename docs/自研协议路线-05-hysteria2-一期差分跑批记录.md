# 自研协议路线 05 · Hysteria2 一期差分跑批记录（S1）

状态：S1 本地交付（QUIC 基础层 + Hysteria2 引擎 + 复合适配器接线 +
差分台架）。QUIC 往返腿本机全部 SKIP 待 CI（本机沙箱封 UDP，既定
口径，不冒充通过）；G5/G6/G7 不在本段交付内（照前四切片体例，
CI 确认 G1–G4 后另行推进）。TUIC 为第二刀，本记录不涉。

依据：规格 `自研协议路线-05-quic家族-hysteria2-tuic.md`（§1 定版
范围、§3.4 资格、§4 接线、§5 门禁、§6 向量）；字节事实以
`自研协议路线-05-quic家族-S0核对报告.md`（CI 补测后 16 已核实 /
2 半核实非阻塞 / 0 未动）为准。

环境：本机 Linux 沙箱（UDP 三形态全封，S0 已测）；Go 1.27.5
（GOTOOLCHAIN=local，core go 1.25.5）；quic-go 锁 v0.61.0（S0
裁定）。服务端 A = 官方 hysteria app v2.14.2（CI 以
RELAVIA_HYSTERIA 提供）；服务端 B = sing-box Hysteria2 入站；
对照组 = sing-box Hysteria2 出站（mixed 入站后）。

## 1. 交付物

| 件 | 位置 |
|---|---|
| QUIC 基础层 | `core/selfdev/quicbase/`（quicbase.go 连接/会话、pin.go 钉扎双语方言） |
| Hysteria2 引擎 | `core/selfdev/hysteria2/`（hysteria2.go 认证/会话、stream.go TCP 流、udp.go UDP 会话、frames.go 帧层、salamander.go） |
| 冻结向量集 | `core/selfdev/hysteria2/testdata/`（vectors.json 26 条、genvectors 独立生成器、crosscheck.py、README） |
| 复合适配器接线 | `core/selfdev/adapter.go`（hysteria2Eligible / engineFor / hysteria2Handshake / 指纹）、`client.go`（hy2Engine） |
| 差分台架 | `core/selfdev/diffrig/hysteria2_rig_test.go`（构建标签 with_quic/with_utls/with_wireguard） |

## 2. 向量集（规格 §6）

26 条，全 P0。构成：Salamander 3（S-1/S-2 为 S0 手算向量原样
冻结，S-3 新生成）、QUIC varint 边界 8、TCPRequest 3、
TCPResponse 2 + 负例 2、UDPMessage 3 + 负例 4、/auth 头集结构 1。

三重核对全部通过：

- 生成器（独立 Go，从协议页文本重写组装）产出 vectors.json；
- crosscheck.py（独立 Python，stdlib）逐条重算：**26/26 一致**；
- 引擎 `TestVectors` 以引擎自家组装/解析代码对同一冻结字节
  第三重核对：通过。

/auth 的 Padding 为随机长（S0 第 7 条：服务端恒发随机长），
向量只钉其长度域 [128, 512) 与头字段集（CC-RX 恒 "0"），
属规格 §6 的「结构定值」类，不钉随机值本身。

## 3. QUIC 基础层（quicbase，两协议共用设计）

- 连接建立：`quic.Transport.Dial`（普通 Dial 路径，0-RTT 结构性
  关闭——只用不接受 0-RTT 的拨号形态）；TLS ≥1.3；ALPN 由协议层
  给（Hy2 缺省 h3）；SNI 空时取拨号 host（S0 第 4 条派生口径）。
- 会话空闲行为（S0 第 8 条实测如实处理）：服务端 A 在连接完全
  静默约 31 秒即以 no recent network activity 关连接——基础层
  设 KeepAlivePeriod 15 秒（小于该量级）+ MaxIdleTimeout 60 秒；
  这是保活，不是可靠性承诺。
- datagram 收发：SendDatagram/ReceiveDatagram 直封；帧上限是
  连接协商属性（S0：A 帧长 1227 / B 1424），基础层导出
  `DatagramCeiling(err)` 从栈的 too-large 信号读协商上限，引擎
  据此学习（见 §4）。A 单包上限区间 (4064, 4072] 超限静默丢弃、
  B 恰 4096 超限截断是**服务端属性**：引擎不收敛、不假装，
  只保证自家分片不越协商帧上限、发送错误如实上抛。
- 拥塞：栈（quic-go v0.61.0）无拥塞选择公开面（S0 第 3 条），
  发送恒为栈内置 CUBIC 系——非 Brutal 的实现形态即此；引擎不
  发送任何带宽宣称（CC-RX 恒 0）。与官方客户端缺省 BBR 的行为
  差已在 S0 登记，属已知差异非缺陷。

## 4. 引擎（core/selfdev/hysteria2）

- 认证：POST https://hysteria/auth，Hysteria-Auth 原样、
  Hysteria-CC-RX 恒 "0"、Hysteria-Padding 随机串；**状态码
  233 为唯一成功判据**——错认证对无 masquerade 的 A 回 404、
  masquerade 回 200 均判失败（S0 第 7 条，对照组同判）。
  Hysteria-CC-RX 应答只记录、永不据此定速。
- 会话模型：一节点一连接（懒建立、认证一次），TCP 流与 UDP
  会话共用；连接死亡后整体重建（UDP 会话 ID 空间随连接重置，
  不静默沿用旧 ID）。服务端 Hysteria-UDP=false 时 UDP 面以
  KindUnsupported 如实拒绝，TCP 不受影响（不许把 UDP 塞进 TCP
  流冒充）。
- TCP 流：TCPRequest 组装（0x401 + 地址串 + padding）；响应头
  在首读时严格解析，Error 状态粘性报错、绝不当载荷（结果层
  终止纪律）。
- UDP 会话：多目标会话表（目标→随机 Session ID）、分片发送
  （初始块 1000 字节，低于 S0 最小帧上限量级；遇 too-large
  信号按协商上限学到新块长并整包重分片，上限 3 轮）、分片
  重组（状态有界：单包 ≤1MiB、待组 ≤256，溢出淘汰最旧；
  fragID≥count、count=0、count 中途不一致、地址长度夸大一律
  丢弃不 panic）；回程地址取回程消息地址字段（中继源地址，
  规格 §3.2 方向语义）。
- Salamander：BLAKE2b-256（密码字节在前、salt 在后），线格式
  [8B salt][XOR 载荷]，keystream 32 字节回绕——经
  quicbase 的 WrapPacketConn 钩子注入承载层，引擎帧层无感。
- 配置校验（构造期拒绝，理由分开）：auth 空（invalid）、
  salamander 无密码（invalid）、gecko 及其它 obfs 类型
  （unsupported，消息点名类型）、pin 两方言皆不合（invalid）。

## 5. 证书钉扎方言处置（S0 第 11 条，S1 设计定版）

事实：`pinSHA256` 同名异义——Hysteria 原生 = 叶子证书 DER 的
SHA-256（hex，冒号可有可无）；sing-box 谱系 = SPKI 的 SHA-256
（base64）。模型存量值多为 SPKI 谱系（经自家 sing-box 编译面
以 certificate_public_key_sha256 发出）；hy2 链接导入的原生值
为 hex-DER。静默混用 = 全部钉扎节点必挂。

处置（已实现于 quicbase/pin.go，引擎与 TUIC 第二刀共用）：
**按编码形式判别，不按来源猜测**——

- 恰 64 个 hex 字符（可带冒号分隔）→ DER 方言，比对
  sha256(leaf.Raw)；
- base64 解出恰 32 字节 → SPKI 方言，比对
  sha256(leaf.RawSubjectPublicKeyInfo)；
- 两者皆不合 → 配置错误（KindInvalidConfig），构造期拒绝。

判别无歧义：64 字符 hex 串按 base64 解为 48 字节 ≠ 32，
不可能同时落入两方言。pin 是链校验之外的叠加项（与官方客户端
实测一致）：allowInsecure 时跳过链校验但 pin 仍强制。
跨方言陷阱（SPKI 哈希以 hex 形态携带）按 DER 判读必失败——
这是构造性拒绝，不是静默兼容。单元测试（quicbase
TestPinDialects）与 rig pin-forms 腿双覆盖。

## 6. 复合适配器接线

- 资格（hysteria2Eligible，规格 §3.4）：基础形态入围；出局
  钉 sing-box 且理由分开——端口跳跃（extraPorts）、gecko
  obfs、fp（附注对照组对 QUIC 出站同样拒绝 utls，S0 第 5
  条）、reality 系安全类型/字段、非 raw 传输。new_reno/bbr
  在现行模型无字段可承载（拥塞字段不存在），资格层无从判，
  引擎层以栈缺省发送——与 S0 第 3 条的出局口径差异在于：
  这两个值今天根本进不了模型，不是被静默吞掉。
- PolicySelfdev 档对不合格 hy2 节点报 KindUnsupported 错误
  （不静默回落），与前四协议同纪律；Start 路径同。
- 测活（hysteria2Handshake）：两腿——/auth 233 裁决（独立
  连接）+ 经 TCP 流抓 ProbeURL 要求真实 HTTP 应答。任一腿
  失败即失败；233 唯一成功口径杜绝 masquerade 假阳性。
- 数据面：hy2Engine 实现 engineClient（DialTCP/DialUDP），
  手动模式平面与其他引擎共用；TUN/系统代理仍归 sing-box
  （复合层既定口径）。默认后端不变（sing-box），策略档不变。

## 7. 逐门本地状态

| 门 | 本地状态 | 说明 |
|---|---|---|
| 向量（§6） | ✅ 通过 | 26/26 三重核对（§2） |
| 单元（引擎/基础层/接线） | ✅ 通过 | hysteria2、quicbase、selfdev 三包全绿；资格矩阵 12 例 |
| G1 互通 | ✅ CI 真跑通过 | rig 全矩阵已写（A/B × plain/obfs × 自研/对照；TCP 100B/64KiB/1MiB + 域名目标；UDP 等值梯 100/1000/3000，超 A 上限的大包为定性腿，见 §11），本机 UDP 封锁经探针响亮 SKIP；CI 复核见 §11 |
| G2 终止层 | ✅ CI 真跑通过 | 结果层：TCPResponse Error 表面化腿（tcp-to-closed-target-errors）CI PASS；结构层即向量集（已过） |
| G3 结构层 | ⚠️ 降级登记（CI 同 SKIP） | 两服务端均无字节计数仪表，终止字节层无从对照——rig 以显式 SKIP 测试留痕（TestHy2RigG3StructuralDegraded），CI 同为 SKIP，不虚构仪表 |
| G4 负例 | ✅ CI 真跑通过 | 全腿 CI PASS：错认证 A（断言 404 形态）/B、masquerade 200 判失败、证书组（链验证唯一放行、过期/错宿主/无根拒绝、allowInsecure 唯一放行组）、pin 组（两方言对值过、错值拒、跨方言拒）、obfs 错密码（超时型失败）、UDP 关节点拒绝 |
| 构建门 | ✅ 通过 | go build ./... / go vet ./... 全绿；core 全量测试 14 包 ok，唯一 FAIL 为 killswitch 净链接权限（沙箱环境问题， pristine 树同败，已核非回归）；diffrig 带标签全量通过（45s，含既有四协议腿无回归） |

## 8. 体积与模块图（S0 第 1 条 S0.5 处置）

同口径探针（临时 main 包 import openproxy/core/selfdev，
量完已删）：

- 引入前：27,426,629 字节；引入后：27,525,553 字节；
  **差 +98,924 字节（+0.36%）**。
- 模块图：403 → 406（go.mod +1 行 direct require；
  go.sum +8 行）。

口径说明：S0 探针的 +6.6MB 是「空 main + quic-go」的绝对量；
产品二进制早已经 sing-box 传递依赖携带 quic-go（其 QUIC 出站
即用同栈），故正式引入的增量只有自研引擎与 http3 消费面的
差额。Android 影响：纯 Go 交叉编译 GOOS=android/arm64 对
quicbase、hysteria2、selfdev 三包均通过；gomobile/libbox 全量
绑定构建不在本机工具链内（应用构建线的事），本机无法完成，
如实标注待应用构建线复核——S0 第 1 条的 Android 子项因此仍
记半核实，关闭点在应用构建线。

## 9. 待 CI 腿清单（已全部关闭，见 §11）

1. G1 全矩阵（A/B × plain/obfs × 自研/对照，TCP + UDP 梯）。
2. G2 结果层腿（tcp-to-closed-target-errors）。
3. G4 全部子腿（404 形态断言、masquerade 200、证书组、
   pin 组、obfs 错密码、wrong-auth-B）。
4. B-ceiling-characterisation（5000 字节定性腿，只记形态
   不设等值门）；A 侧同型定性腿（20000 字节）在 CI 首轮
   后补入，见 §11。
5. CI 侧 quics0 证据步不受影响；本切片 rig 与 S0 台架并存。

## 10. 挂账（转后续门/切片）

- G5 长时 fuzz、G6 吞吐、G7 回落：照切片体例在 CI 确认
  G1–G4 后推进，本段未做，不冒充。
- 服务端 Hysteria-UDP=false 的 rig 腿未建：官方服务端无简单
  关 UDP 开关形态，引擎拒绝逻辑已由单元层覆盖（DialUDP 的
  udpOK 判读在认证应答上），服务端侧实测腿待有可关形态时补。
- Android 全量构建复核（§8）——已由 CI android 作业
  success 关闭构建面，见 §11。
- TUIC 第二刀复用 quicbase 时，pin 方言与基础层空闲口径
  直接继承本记录 §3/§5。

## 11. CI 复核（2027-01-02）

首轮 run 53254832262（提交 3e2fb81）：9 作业中 5 成功、
4 失败，两类根因，均已真修：

1. **app 模块缺 quic-go 求和条目**（app/android/repro 三
   作业同因）：自研 hysteria2 引入上游
   `github.com/quic-go/quic-go v0.61.0` 后，app 模块（replace
   本地 core）的 go.mod 缺该 require 行、go.sum 缺两条哈希，
   构建报 missing go.sum entry。修复提交 26bfcb4：仅补该
   require 行与两条哈希（与 core/go.sum 逐字一致）；本机以
   CI 同口径验证（app build/vet、全量 test 带
   -checklinkname=0、Windows 带标签交叉构建）全过。注：全量
   `go mod tidy` 因 gopkg.in/check.v1 不在本机缓存无法离线
   完成，`tidy -e` 会顺带改动无关条目（check.v1 版本、
   x/image 标记），故弃用，改为 -mod=mod 构建驱动的最小
   补齐，diff 仅限 quic-go 两处。
2. **G1 的 A 侧 20000 字节等值腿超时**（core 作业）：
   TestHy2RigInteropUDP/A 在 read 20000 处 i/o timeout。
   该期望与 S0 第 8 条实测的服务端 A 属性冲突——A 单包
   上限 (4064, 4072]、超限静默丢弃，任何客户端都不可能
   经 A 等值往返 20000 字节；同轮 100/1000/3000 三档与
   TCP 全矩阵均 PASS，引擎分片/重组在上限内工作正常，
   非引擎缺陷。修复提交 dc4cfa7：A 等值梯封顶 3000（与
   其余各腿一致），20000 字节改为定性腿
   A-ceiling-characterisation，与既有 B-ceiling 腿同型：
   只记形态（全回/截断前缀/丢失），断言仅「绝不损坏」。
   引擎代码、门线、对引擎行为的断言均未动。同一提交把
   TestHy2Rig 裁决行并入 rig 证据 annotation（此前只能靠
   失败上下文片段判读），rig 模式预算 3600→8000。

决定性轮 run 53256262659（提交 dc4cfa7）：**9/9 作业
success**。core 证据 annotation 逐项列明（PASS/SKIP 可分）：

- G1 TCP：TestHy2RigInteropTCP PASS，A-plain / A-obfs /
  B-plain / B-obfs 四变体全 PASS。
- G1 UDP：TestHy2RigInteropUDP PASS，A / A-obfs / B /
  control-A 全 PASS；A-ceiling-characterisation PASS
  （耗时 8.40s，与 8s 读截止吻合，形态为丢失，与 S0 的
  A 超限静默丢弃一致；该腿的 HY2-EVIDENCE 日志行本身不
  在 annotation 摘录内，此处形态判断依据耗时与 PASS
  裁决）；B-ceiling-characterisation PASS（首轮证据行
  记录其形态为 4096 字节截断前缀回送）。
- G2 结果层：tcp-to-closed-target-errors PASS（在
  G4Negatives 子腿内）。
- G3：TestHy2RigG3StructuralDegraded SKIP——按规格降级
  登记的预期形态，不计失败。
- G4：TestHy2RigG4Negatives 8 子腿全 PASS（wrong-auth-A
  404 形态、masquerade-200、wrong-auth-B、cert-forms、
  pin-forms、obfs-wrong-password、tcp-to-closed-target-
  errors、udp-disabled-node-refused）。
- 既有协议无回归：Trojan 全套 PASS（G6 吞吐比 0.971）；
  VLESS G7 PASS；VLESS G6 两轮样本如实并记——首轮
  0.614（门下，规格口径只记不判负）、决定性轮 0.740
  PASS，压线波动与既往记录同性质；VMess 裁决行未出现
  在本次 annotation 摘录内（摘录经头尾截断），但 rig 步
  退出码为 success，覆盖 ./selfdev/... 全量。
- §8 的 Android 子项：CI android 作业（libbox AAR +
  merged APK + gio logic APK）success，构建面复核就此
  关闭；S0 第 1 条余下仅产品体积差实测（已在 §8 本机
  同口径量得 +0.36%）。

G5 长时 fuzz、G6、G7 仍按 §10 挂账，待主线按体例启动。
默认后端未动（sing-box）。
