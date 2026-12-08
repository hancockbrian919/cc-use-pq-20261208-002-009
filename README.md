# 遥测外发台

车间安全值守人员在发送趋势预测样本前，可以用外发台核验数据字段、目的线路及连线证明。系统将获准的最小载荷占用、正式授权凭证和后续交付结果分别记录。程序在单机以两个 SQLite 数据库演练中心与搬运方的业务交接。示例只接受 `.example.invalid`，TLS 见证来自可信的本地合成观察。程序不连接外部端点，也不启动分析模型。

## 运行方式

使用 Node.js 22.23.4，测试和运行仅使用内置模块。 `npm test` 运行测试，`npm run build` 检查语法，`npm run acceptance` 运行单中心 CLI 演练，`npm run acceptance:outage` 运行同一中心与两处独立现场的失联授权/恢复合并完整演练。执行 `node bin/egress.js --help` 查看命令参数。命令读取 UTF-8 JSON 并输出 JSON，业务拒绝以非零退出码和结构化错误返回。文件时间使用 UTC Unix 毫秒。测试可通过 `--now` 注入时间。

## 办理一次外发

1. 用 `keygen` 分别为值守台和搬运方生成密钥目录。公钥可交接，私钥只供相应本地进程使用。用 `init` 安装值守台的 `issuerKey`，用 `relay-init` 在另一个数据库安装 `issuerKey` 及 `witnessKey`。两个身份必须不同。
2. 用 `activate` 安装策略。策略由连续的整数 `version` 和 `routes` 构成。线路设置标识 `id`、现场分区 `zone`、用途 `purpose`、合成端点 `endpoint`、端口 `port`、该对端 SPKI 的 SHA-256 指纹 `pin` 及搬运见证公钥 `witness`。线路的 `fields` 描述每个可用字段的 `name`、处理方式 `use`（`copy` 或 `rounded`）和小数位数 `places`。还需提供 UTC 当日的 `startMinute`、`endMinute`、每日字节额度 `dailyBytes`、最长许可时间 `permitMinutes` 和样本可用年龄 `maxSampleAgeMinutes`。时段左闭右开，不能跨日。同一线路标识跨策略版本累计当日用量。改前可运行 `preview` 比较目标、字段、旧预留和剩余容量。
3. 外发请求包含 `id`、`route`、`zone`、`purpose`、预测必需指标 `required` 和 `measurements`，样例位于 `examples/sample.json`。每份样本携带 `sensor`、`at` 和 `metrics`。 `estimate` 不写入数据库，可查看用于结算的实际字节数和剔除的指标。 `reserve` 预留额度并固定净化后载荷的摘要。重试同一请求得到现有状态。已用编号无法更换原始内容。并发请求不能把同一可用额度占用两次。
4. 将本地可信握手观察交给 `relay-attest`，签出与此预留关联的见证。观察包含 `id`、`route`、`version`、`payloadHash`、`endpoint`、`port`、`pin`、`tls`、`verified`、`observedAt` 和连接摘要 `channel`。`depart` 验证见证者、对端、连接、载荷和窗口后返回 `permit` 及最小化的 `payload`。将这两个字段交给 `relay-claim`。搬运端在首次申请时持久占用此许可，重复申请只返回此前占用信息，以免再次释放载荷。
5. 搬运方明确知道已完整交付或完全未交付后，可用 `relay-record` 对 `result`（`delivered` 或 `absent`）及实际 `observedAt` 签名，用 `settle` 或 `collect` 回收。 `collect` 接受 `observations` 数组，分别处理成功和业务拒绝。未能查实结果时，值守员可在许可截止后登记 `uncertain`，额度继续保留。后来拿到原见证的可信结果仍可归账。改变字段、线路或见证公钥的策略更新会撤回尚未发出的旧预留，已经发出的记录及其后续证据仍按原策略核验。
6. `cancel` 可撤销尚未发出的预留。过期预留不参与实时额度查询，`sweep` 将其归档为过期。 `worklist` 区分待发、应回收、逾期未明和可清理事项。 `status`、`quota`、`day-report`、`events` 和 `as-of` 分别供状态、当前额度、分日汇总、事件和历史查询。

## 两处厂区的失联有限授权与恢复合并

两处厂区各有一个独立的外发值守端（各自的 `site` SQLite 库与值守 Ed25519 钥），分析服务只有一条通信线路；策略线路可用可选的 `zones` 列出共享同一 `id`/`dailyBytes` 的多个现场分区（缺省仍为单个 `zone`，旧策略与旧测试不变）。合计日额度在中心被拆成若干**独立可核验的份额授权**，而不是给两边各装一份完整额度。 `tools/acceptance-outage.js` 用真实子进程和 SQLite 文件演完下面整条链路，`tests/outage.test.js` 覆盖其不变量。

1. 中心仍用 `keygen` 生成中心签发钥、线路见证钥和两个现场值守钥；`init`、`activate` 安装含 `zones:['plant-a','plant-b']` 的共享线路策略，`policy-identity` 留存 `{issuerKey, policyHash}`。
2. 中心用 `grant-issue --key <中心私钥>` 为每个现场签发 `grant` 签名凭证。申请含 `grantId`、`route`、`zone`、`siteKey`（该现场值守公钥）、`bytes`（份额）、可选 `day`（默认当前 UTC 日）与 `fields`（资料范围，必须是线路字段子集）。凭证正文绑定策略版本与 `policyHash`，并内嵌当时的线路快照（对端、SPKI 钉扎、见证公钥、字段变换、时段与许可参数）。同一线路当日所有份额的保守占用与中心在线用量之和不得超过 `dailyBytes`，超额返回 `quota_exceeded`；分区不在 `zones` 内返回 `zone_not_listed`；现场钥不得等于中心钥或线路见证钥。授权文档本身就是可离线核验的能力凭证，可用 `verifyDocument('grant', ..., 中心公钥, readGrantBody)` 复查。
3. 每个现场用 `site-init` 安装 `{siteKey, centerKey}`，再用 `grant-install` 安装发给自己的授权；签名或 `siteKey` 不符返回 `grant_not_for_site`/`bad_signature`，重复安装同编号同内容幂等。现场另有自己的搬运库（`relay-init` 的 `issuerKey` 填**本现场值守公钥**，`witnessKey` 填共享线路见证公钥）。
4. 失联期间现场照常办理缩减样本：`site-reserve` 按授权的分区/用途/字段范围投影载荷（授权 `fields` 之外的线路字段一律剔除），并只按**本授权**的已占用校验 `grant.bytes`，超额返回 `grant_quota_exceeded`；请求编号幂等、内容冲突报错，语义与中心 `reserve` 相同。随后 `relay-attest` 取得线路 TLS 见证，`site-depart --key <本现场私钥>` 仍逐项核验见证者、对端 `endpoint/port/pin/verified`、载荷摘要、连接标签、窗口与新鲜度，并签出与既有 `permit` 契约同形的现场许可（签名用途仍为 `permit`，由现场值守钥签发，正文额外的授权绑定保存在现场台账的 `grant_id` 与事件中）。 `relay-claim`、`relay-record`、`site-collect`、`site-uncertain`、`site-cancel`、`site-sweep`、`site-status`、`site-quota` 的用法与中心对应命令一致；搬运端重复领取、篡改载荷、晚到结果冲突等保证不变。
5. 恢复时现场用 `site-export --key <本现场私钥>` 导出**完整签名台账包**：`site-ledger` 检查点覆盖事件链尾的序号/摘要/时间与全部授权、请求清单，包内附带全部中心授权文档、逐条请求（含许可、握手证明、结果证据）和完整事件链。中心用 `merge-site --input <包>` 合并：先验检查点签名与事件哈希链，再验包内授权确由本中心签发、登记在册且绑定已激活策略；然后逐条重验 `grant → 现场 permit → channel 见证 → result` 整条链，并与该请求的原始 `reserved` 事件投影交叉核对。整包哈希相同的重复上传直接 `replayed`；记录按现场事件链位置单调合并，更旧的快照记为 `stale`，同一位置不同证据报 `receipt_conflict`，单条坏证据进入 `rejected` 且**该授权不切换合并水位**、整份份额继续保守保留。
6. `share-board [--day] [--route] [--now]` 是值守员的份额核对台：每条授权给出 `granted`、`used`（有送达证明的字节）、`undetermined`（已外发/已登记未明但终局未回的字节）、`activeReserved`、`reallocatable`（完整台账合并后有证明的未用份额）、`reported`、`hold`，以及使用该份额的实际凭证 `vouchers`（请求号、状态、观察结论、字节、许可摘要）。线路级还给出 `onlineUsed`（中心在线申请）、`siteHeld`（全部现场份额的保守占用）、`capacity` 与 `available`。
7. 额度口径对在线与离线完全统一：中心 `reserve`/`estimate` 的可用额度 = 线路 `dailyBytes − 在线预留占用 − 现场保守占用`。尚未收到台账包的授权按整份 `bytes` 保留（中心无从证明其用量）；已合并授权按经核验记录投影——`delivered` 与 `departed/uncertain` 都继续占用，只有 `absent/cancelled/expired` 与授权未用余数转为 `reallocatable`。因此证据齐全的 A 现场合并后，其证明未用份额可立刻用于中心在线申请或 `grant-issue` 再分配，不必等待 B 现场未回的搬运结果；而 B 仍在途/未明的字节始终计入 `siteHeld`，把它们也算进可分配量的申请会被 `quota_exceeded` 拒绝。晚到的终局结果经现场补归账、重新 `site-export`、再次 `merge-site` 后只向前更新投影；旧包、重复包、旧快照都不能把保留额度再次发给别人。
8. `site-evidence --id <请求号> [--grant <授权号>]` 从中心已归并记录导出单条完整证据包（中心身份、中心授权文档、现场记录），`verify-site --input <包> --trust <policy-identity 留存>` 离线独立复核整条签名链、策略摘要绑定与载荷完整性；`audit` 额外校验全部授权签名、台账包链/检查点和已归并记录的证据投影，输出 `outage: {grants, bundles, records}` 计数，任一不一致 `ok:false`。

## 独立复核

`policy-identity` 给出原策略摘要与签发公钥，可在受信通道独立留存。 `evidence` 导出某一请求的清单、原策略、签名许可及结果证明，供 `verify` 离线复查。可信配置从独立来源取得。单份证据包不携带原始测量。签名用途各异，连接、策略版本和载荷摘要均纳入相应的签名材料。见证者必须如实报告观察；密码签名只能证明哪一身份作出了声明。

`audit` 查业务状态投影、原许可、台账事件链接和载荷完整性。 `seal` 产生外部可保存的签名检查点，`compare-seal` 可检查本地前缀与检查点是否相符、是否缺尾。检查点比较和本地完整性审计相互补充，应同时核查。文件与数据库访问由运行环境限制。单个搬运数据库负责一个持久领取域，多个互不共享状态的搬运副本不提供全局一次性领取承诺。

## 实现位置

- `lib/policy` 负责线路规则、版本接替及变更影响；线路支持 `zones` 多分区共享同一额度。
- `lib/intake` 负责验证请求、按政策投影样本、预检字节及许可上限。
- `lib/dispatch` 负责额度、预留、可信外发授权、结果归账和待办；`quota.js` 的统一线路压力同时计入中心在线申请与现场份额占用。
- `lib/relay` 独立保存已领取的签发许可，并依据本方观察产生见证。
- `lib/journal` 负责时间线、审计、检查点和独立证据核验；`audit.js` 追加校验失联授权与恢复合并投影。
- `lib/outage/contract.js` 定义中心份额授权（`grant`）、现场台账检查点（`site-ledger`）与恢复包契约。
- `lib/outage/schema.js` 定义中心追加表（`site_grants/site_records/site_bundles`）与现场库 903 schema。
- `lib/outage/center.js` 负责中心签发份额、`share-board` 份额看板与 `merge-site` 恢复合并；`projection.js` 计算保守占用与已用/可再分配/未确定投影。
- `lib/outage/site.js` 是两处独立现场值守库：初始化、安装授权、失联预留/外发/撤销/归账/导出签名台账包。
- `lib/outage/verify.js` 与 `lib/outage/audit.js` 分别负责单条现场证据的离线链核验和审计追加检查。
- `tools/acceptance-outage.js` 是同一中心与两处现场的端到端 CLI 演练；`tests/outage.test.js` 覆盖分配、失联、合并、幂等、晚到/旧包与审计不变量。
