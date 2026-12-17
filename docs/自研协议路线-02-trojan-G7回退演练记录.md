# Trojan G7 回退演练记录

- **日期**：2026-12-17
- **基线**：commit `141a694`（G5 裁定与 G6 性能哨兵，本地未推）
- **范围**：规格《自研协议路线-02-trojan.md》§4.6 门 G7，纪律原文在
  §3.3。Trojan 默认化不在本段，默认后端未动（仍 singbox）。
- **对照组**：sing-box v1.14.4（现行适配器黑盒）；服务端 A trojan-go
  v0.10.6（测试用二进制，不链接、不进产品、不读其源码；对照组源码
  同样不读，NO-PEEKING 照旧）。测试证书每轮现制，密码为本批专用
  测试值。

G7 原文：`auto` 策略下逐项演练通过——传输出局钉节点、fp 出局钉
节点、错密码握手失败钉节点（钉后该节点后续连接走 sing-box 且仍
失败——回退不改变错密码的事实，只改变执行后端，演练断言到「后端
与日志正确」为止，不许把钉节点写成「回退后恢复连接」）、内部错误
注入时整体失败不偷换后端。

## 1. 核查结论：原有覆盖不够，逐项补齐

Shadowsocks 的 `TestRigFallbackDrill` 不能冒充 Trojan（出局形态、
钉节点触发面、回落陷阱都不同）。Trojan 侧原有材料只有：资格判定
单测（`TestSelfdevEligible` 的 ws/fp 两例，只判 eligible 布尔值）、
G4 异常集 `out-of-scope-nodes`（auto 下 ws 一条路由日志；fp 只测了
selfdev 档报错）。即传输出局只有 ws 一形、fp 无 auto 演练、错密码
钉节点与内部错误注入 Trojan 侧全无。本段新增：

- `core/selfdev/diffrig/trojan_g7_test.go`：`TestTrojanRigFallbackDrillG7`
  （前三项 + 回落站形态的诚实半边，见 §2 第 3 项）；
- `core/selfdev/g7_internal_test.go`：`TestTrojanG7InternalErrorNoBackendSwap`
  （第 4 项；Start 故障注入缝未导出，故住在 selfdev 包内）。

## 2. 逐项证据

每项都断言后端与日志原文，不只断言结果布尔值；日志行随测试 -v
输出，CI 的 selfdev 作业以 -v 跑 `./selfdev/...`，推送后同一批
断言在 CI 复跑。

### 第 1 项 传输出局钉节点：过（本机）

ws / grpc / http / httpupgrade 四形各跑两次决策点（固定走 sing-box
不是一次性改道）。路由在任何网络活动之前决定（§3.3 决策点），故
四形都指向死端口：sing-box 探针失败即回，断言的是后端与原因——
两次均为 `backend=sing-box (policy=auto, node ineligible: transport
<形> is out of scope for the self-developed engine)`，日志中从未
出现 `backend=selfdev`，auto 回退是结果不是 Go 错误。这些传输的
互通本身是 sing-box 的事，不在本门。

### 第 2 项 fp 出局钉节点：过（本机）

fp=chrome 节点对真实服务端 A 跑两次：两次均
`backend=sing-box (policy=auto, node ineligible: uTLS fingerprint
(fp) is out of scope for the self-developed engine)`，自研引擎从未
接触该节点；sing-box 探针两次 ok=true（它有 uTLS 栈，这是出局
回退的本意，不是自研的功劳）。

### 第 3 项 错密码握手失败钉节点：无回落站形态过（本机，双服务端）；回落站形态后端/日志正确、「仍失败」被已知对照组缺陷挡住

无回落站，服务端 A 与 B 各一遍：首次探针 `backend=selfdev
ok=false`，随即 `pinned to sing-box after selfdev handshake
failure`；下一次决策点 `backend=sing-box (policy=auto, node
pinned after selfdev failure)`，探针**仍失败**
（`handshake_failed: probe through node failed: read probe
response: EOF`），日志无 `backend=selfdev`。回退只换了执行后端，
错密码照旧是错密码。

回落站形态（服务端 B + 真实回落网页）单独演练并如实登记：自研
探针经响应身份校验判失败并钉节点，下一次走 sing-box、日志同上
正确——但 sing-box 探针报 ok=true，因为它无身份校验、回落网页
算成功。这是 G4 已登记的对照组缺陷（§4.6 G4 一票否决项的对照
侧），不是连接恢复，也不是本形 G7 通过。测试按实测断言该假阳性：
对照组哪天修好，此测试会红，强制回写 G4/G7 记录，而不是缺陷
悄悄变形。默认化讨论必须带上这条：auto 下错密码 + 回落站节点，
钉后 sing-box 测活会报假成功；要不要在自家适配器探针层给 Trojan
加身份校验（会改变对照组口径、需重跑 G4 并回写规格），是裁定项，
本段不擅自改对照组定义。

### 第 4 项 内部错误注入整体失败不偷换后端：过（本机）

- **Start 腿**（§3.3 原文形态）：未导出故障缝 `planeStartFault`
  在自研 plane 缺陷会浮现的位置注入错误（生产永不设置）。auto 档
  Trojan 节点启动整体失败，错误 `kernel: selfdev.Start [internal]:
  self-developed plane failed: injected plane defect (G7 drill)`，
  复合状态 failed 且 LastError 为 internal 如实上报，sing-box
  后端未启动、日志无 `backend=sing-box`、MixedAddr 为空。
- **测活腿**（真 KindInternal，无需缝）：畸形 ProbeURL。错误
  `kernel: selfdev.TestHandshake [internal]: invalid probe URL…`
  原样返回；不改道 sing-box，**也不钉节点**——钉是给握手失败的
  节点的，不是给自家缺陷的，否则缺陷会躲到钉后面；节点随后仍
  路由 selfdev，缺陷保持可见。

## 3. 演练抓到的真缺陷与修复

**sing-box 适配器探针内部超时冒充调用方取消**（自家代码，
`core/singbox/handshake.go`）：grpc/http 传输指向死服务器时
sing-box 探针挂满内部 20 秒界，界到后返回 Go 错误
`context deadline exceeded`，而不是失败的 HandshakeResult——
接口契约规定 Go 错误只留给调用方自己的取消，自研侧一直是分开
判的（parentCtx），对照适配器没分。任何挂住探针的节点在产品里
都会这样误报，不止本演练。

修复：探针保存 parentCtx，仅调用方上下文结束才返回 Go 错误；
内部界到期落入 `KindHandshakeFailed` 结果。顺带给
`singbox.Options` 加 `ProbeTimeout`（零值仍 20 秒，与自研侧同形），
演练设 5 秒，不为每个死形付 20 秒。修复后全量重跑受影响门
（见 §4），不只重跑失败用例。

引擎（Trojan 协议实现）零改动；生产代码改动只有上述探针修复与
未导出的 G7 故障缝。

## 4. 回归与环境限定

- `TestTrojanRigFallbackDrillG7`：PASS（20.5s，四子项全过）。
- `TestTrojanG7InternalErrorNoBackendSwap`：PASS（两腿）。
- 受影响门全量重跑：`TestRigFallbackDrill`（Shadowsocks G7）、
  `TestTrojanRigInteropTCP`（G1/G2）、`TestTrojanRigErrors`（G4）、
  `TestTrojanRigPlane` 与本演练同批 PASS（26.8s）。
- 普通 `go test ./selfdev/ ./selfdev/trojan/ ./singbox/`：全过。
- **沙箱限定**：G7 四项全是 TCP 决策点演练，本机回环真跑，无
  UDP 腿，不受本沙箱 UDP 回环禁令影响；服务端 A 腿依赖
  trojan-go 二进制（本机有，CI 装 v0.10.6）。故本门没有
  「只有 CI 才算数」的腿，但推送后 CI 以 -v 复跑同一批断言，
  是独立环境复核，届时拾取。

复现：

```sh
export RELAVIA_TROJANGO=$HOME/workspace/relavia-trojan-rig/bin/trojan-go
cd core
go test -tags "with_quic with_utls with_wireguard with_gvisor" -run TestTrojanRigFallbackDrillG7 -count=1 -v ./selfdev/diffrig/
go test -run TestTrojanG7InternalErrorNoBackendSwap -count=1 -v ./selfdev/
```

## 5. 离默认化讨论还差什么（照规格，不在本段裁定）

1. **推送与 CI 复核**：✅ 已闭合（2026-12-17，用户批准推送）。
   决定性 run 49980448617（9547857）9/9 作业 success：
   `TestTrojanRigFallbackDrillG7` PASS（20.69s，真跑非跳过），
   UDP 腿 `TestTrojanRigInteropUDP`（trojan-go / singbox-inbound
   双子项）、`TestTrojanRigPlane`、`TestTrojanRigUDPServerSide`
   均 PASS 无跳过，空包裁决与 C-2 证据行与本机一致；G6 CI
   数字见 G6 记录 §5。首推 run 49976022391 与 annotation 修复轮
   49977919568 同为 9/9 success，G7 两轮均 PASS。
2. **灰度周期**（§3.3）：默认化前置是 §4.6 全部门禁通过 + 至少
   一个 Beta 版本周期的 `singbox` 默认灰度无 P0/P1 事故；回退开关
   默认化后至少保留两个正式版本。灰度尚未开始计。
3. **顺序**（§3.3）：Shadowsocks 至今未默认化，Trojan 排在其后，
   两协议共用一个 backend 策略字段、按协议粒度分别裁定，不捆绑
   一次切换。
4. **回落站假阳性裁定**（§2 第 3 项）：✅ 2026-12-17 用户裁定
   选项 A 并已实施，见 §6。
5. **交付报告**（§4.7 / S3）：✅ 已出（切片交付报告，`24cc1f8`
   起，选项 A 结果已回写）。

## 6. 选项 A 实施与重跑（2026-12-17）

用户裁定 A：自家探针层加身份校验，真修。实施：身份谓词移入
`core/singbox`（`TrojanProbeIdentityOK`：204 空体或身份标记），
sing-box 适配器探针对全部 Trojan 节点套用（所有形态都经同一
mixed 入口取回探针响应，传输无关），自研探针调用同一函数，
两路不可能漂移；非 Trojan 协议口径不变。自定义 ProbeURL 无
豁免：须答 204 空体或带标记，否则如实失败并在错误里写明。
对照组定义自此为「sing-box + 自家探针校验」（规格 §3.2 已
回写）；§2 第 3 项的假阳性是修复前事实，保留不改写。

重跑（本机真跑）：

- G7 `TestTrojanRigFallbackDrillG7` 全过，回落形这次真过
  「仍失败」：钉后 sing-box 探针以身份校验判失败（断言到错误
  含 identity check），不是 EOF 凑的失败。G7 四项至此全过
  （本机；CI 独立复核见本节末）。
- 全形态 `TestTrojanRigProbeIdentityShapes`：raw（含自定义
  204 与普通页）、fp 错密码+回落、ws/grpc/http/httpupgrade
  各对真实入站证明标记成功、普通页以身份校验失败。证书钉扎
  无真跑腿：钉扎字段确切语义仍未实测（规格 §6 第 9 条），不
  猜钉；代码路径为同一探针，如实登记。
- G4 `TestTrojanRigErrors`：回落一票否决两端两组均以身份校验
  失败；一致率 8/8 = 100.00%（成对样本结果+Kind，探针接口
  粒度；否决与自研单侧样本不进分母；更细失败时机两探针都不
  暴露，不宣称）。
- 回归：diffrig 全套 PASS（50.5s，含 SS G7、Trojan G1/G2/G6/
  平面；UDP 回环腿本机沙箱跳过，CI 已真跑，见本节末）、
  singbox/selfdev/
  trojan/shadowsocks 普通测试全过；core 全包仅 killswitch
  netlink 沙箱禁令失败，与本次无关。普通回环测试的探针端点
  已按自定义 ProbeURL 口径带标记（Trojan 两例曾因此红，正是
  口径生效的证据）。

CI 独立复核（2026-12-17，用户批准推送）：run 49994534973
（`389cf71`）9/9 作业 success，无红灯、中间无修复。
`TestTrojanRigFallbackDrillG7` PASS（20.56s，真跑非跳过，
回落形「仍失败」断言在内）、`TestTrojanRigProbeIdentityShapes`
PASS（0.52s）、G4 `TestTrojanRigErrors` PASS（2.78s；一致率
8/8 = 100.00% 的断言在测试内，同轮 trojan-go 腿真跑在场）。
本机沙箱跳过的 UDP 回环腿在 CI 真跑：`TestTrojanRigInteropUDP`
PASS（0.22s，trojan-go / singbox-inbound 双子项均 PASS，空包
裁决一致）、`TestTrojanRigPlane` PASS（3.15s，含 udp=false
丢包行）、`TestTrojanRigUDPServerSide` PASS（2.71s，C-2
证据行在）。选项 A 这批待 CI 项至此闭合；证书钉扎形态仍无
真跑腿（语义未实测），默认后端未动。
