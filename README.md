# Lab Time Chronicle 实训网时间证明

实训工位需要在独立审核的时窗内申请访问指定的只读练习服务。工位的壁钟可能不准确，单份授时应答也不足以支持准入。Chronicle 由可信中心发出随机挑战，取得多个相互独立的时钟站签名读数，计算覆盖所有合格重叠区间的保守上下界，再结合工位的随机请求签发短期时间证明。只有当前的整个区间完全落在实训授权内，才给出准入决定。系统生成可复算的历史证据，不配置操作系统时钟、修改防火墙或读取设备数据。

## 运行方式

项目使用 Node.js 22.23.4、npm 10.9.9 及内置 SQLite 和 Ed25519。`npm test` 执行业务用例（含 `test/route.test.js` 两段路线），`npm run build` 检查 JavaScript，`npm run acceptance` 以本地合成站点和工位实办签名授时、边界判定、停用、重启、离线复算，以及两段路线的正式审批、完成认证、乱序送达、间隔上限、单次兑现和路线离线核验。验收无需外部服务。

使用 `npm start` 启动中心。设置 `CHRONICLE_KEY_FILE` 为中心 Ed25519 PEM 私钥路径，`CHRONICLE_AUDIT_KEY` 为独立的随机 32 字节 base64url 审计密钥，`CHRONICLE_ADMIN_TOKEN` 为至少 32 字符的随机 base64url 凭据。数据库路径由 `CHRONICLE_DB` 设置，默认 chronicle.sqlite，端口由 `CHRONICLE_PORT` 设置，默认 8080。每次通过可信配置提供同一数据库的原密钥及管理员凭据。服务只监听 127.0.0.1，跨主机接入应使用受信 HTTPS 代理，勿在代理记录请求凭据或正文。数据库、备份、申请与答复归档须分别按角色保护。

## 签名与时间边界

UTC 字段以 Unix 毫秒表达。到达、期限和持续时间由单调计数获得，中心进程重新启动即分配新世代，旧证明不能生成新业务决定。历史签名、轮次材料及已接受的精准重试仍可供核对。相同活动请求的重试结果标记 repeated，仅说明原先当时的决定。

管理员应为具有独立参考、网络与管理边界的时钟站登记不同 domain。每轮同一信任域只使用一个站。每站声明误差必须不少于部署时核实的下界。协议把从中心发出挑战到收到签名回应期间的全部时间作为可能网络和等待延迟，并加计固定误差和保守的短期漂移量。适用前提是配置中有至少 quorum 个独立可信物理时钟的声明包络实际 UTC，其余来源可不一致。域名称是管理员确认的边界，软件不能单凭不同域名证明时钟独立性。部署方需要独立监测时钟质量及平台的单调计数特性。

达到阈值的重叠范围可能不相连。签发区间覆盖全部有足够支持的点，而不挑一个最窄片段。宽度超过轮次要求或无重叠，轮次以拒绝终结。可信站被停用后，引用它的估计不同于历史证据，不可用于新的签发或准入，直到使用独立新来源封存新轮。

签名封装是 body 和 signature。签名字节为 UTF-8 的 `chronicle/v1/<域>`、换行和规范 JSON（对象键递归排序，数组顺序保留）。签名域分别为 sample、estimate、proof-request、time-proof、exercise-access、decision，以及两段路线的 route-complete、route-access、route-decision、route-ack。公钥采用 Ed25519 SPKI DER 的 base64url 编码；签名使用无填充的 base64url；随机挑战、来件及承诺摘要使用小写十六进制。凭据经 `Authorization: Bearer` 提交，JSON 请求使用 application/json。

## 正常办理入口

| 角色 | 方法及路径 | 行为 |
| --- | --- | --- |
| 管理员 | POST /v1/staff | id、role（operator、reviewer 或 auditor） |
| 管理员 | POST /v1/endpoints | id、kind（station 或 terminal）、publicKey。站点另填 domain 和 maxError |
| 管理员 | POST /v1/endpoints/{id}/disable | 退出来源或工位的现行业务 |
| 运维 | POST /v1/rounds | quorum、windowMs、maxRtt、maxWidth |
| 运维 | POST /v1/rounds/{id}/challenge | station，为轮次内一个独立域建立挑战 |
| 运维 | POST /v1/rounds/{id}/seal | 验证区间提交后封存轮次 |
| 站点 | GET /v1/station/challenges | 本站仍可回应的挑战 |
| 站点 | POST /v1/station/readings | 签名正文含 round、station、challenge、utc、error、epoch |
| 工位 | POST /v1/terminal/proofs | 签名正文含 terminal、round、nonce、maxWidth，申请绑定该工位的短时证明 |
| 运维 | POST /v1/exercises | id、terminal、service、starts、ends。窗口左闭右开，最长 1 小时 |
| 审核员 | POST /v1/exercises/{id}/approve、/revoke | 独立批准或取消演练 |
| 工位 | POST /v1/terminal/access | 签名正文含 exercise、service、request、proof，证明只能用于一项新决定 |

运维、审核及审计可通过 GET /v1/rounds、/v1/rounds/{id}、/v1/rounds/{id}/preview、/v1/rounds/{id}/readiness/{terminal}、/v1/stations/{id}/history 查询当前证据及预计是否可签发。GET /v1/exercises/{id}/decisions 支持 limit 和按请求标识继续的 after 查询。审批状态可用 GET /v1/exercises/{id} 核实。准入结果可能为 admitted、before_window、after_window 或 uncertain_overlap。最后一个状态表示可能在窗也可能不在，调用方应等待新的、足够准确的证明。凭据错误、旧轮次和权限撤销用 HTTP 错误表示。

工位代码在收到答复后核对中心固定公钥、原申请摘要、新鲜随机值及保守往返耗时。已经过期的本地证明不重新使用；响应丢失时，同一客户端可安全重试原签名申请。启动新进程时重新申请新证明。受保护服务应组成自己的访问控制链，用当前准入结果办理特定请求并保持请求幂等，历史结果只用于查询原请求。

## 两段路线（Route Chain）

单次演练把“测量工位读取基线”和“另一工位打开对照服务”作为一条**正式审批的两段路线**办理，而不是两张互不关联的普通准入回执。路线由运维登记、审核员独立批准，绑定第一段认证工位 `firstTerminal`、第二段办理工位 `secondTerminal`（必须不同）、第一段任务名 `firstTask`（如 `baseline`）、第二段服务 `service`、两段各自的左闭右开时窗 `firstWindow/secondWindow`（各最长 1 小时）以及跨段间隔上限 `maxGapMs`（1..3600000 毫秒）。路线批准或撤销与演练同一套 staff 角色和审计链；未批准或已撤销的路线不能提交完成或办理准入（`ROUTE_INACTIVE`）。

第一段完成由**对应的测量工位自己的 Ed25519 密钥**签名认证（域 `route-complete`，正文含 `route、terminal、task、taskRef、nonce、proof`）。`taskRef` 是该次基线产物的十六进制承诺，把完成绑定到本次路线指定的任务；`proof` 是该工位为某一授时轮次申请的当前 `time-proof`，其签名区间就是完成时刻的保守 UTC 证据区间 C，可经轮次证据包和证明归档离线复算。中心不把完成确认的到达时钟当作完成时间：`route_completions.received` 只供审计，间隔判定只使用签名区间 C。完成回执按路线主键保存，相同信封重试返回 `repeated`，不同完成内容冲突为 `COMPLETION_CONFLICT`；一枚完成证明不能在多条完成中复用。

第二段请求使用**当前的** time-proof（可来自与第一段不同的授时轮次），以域 `route-access` 签名，正文为 `route、service、request、proof`，并由路线的第二个工位凭据办理。中心在请求到达时把证明区间沿单调计数推进到该原始请求时刻，得到第二段时刻区间 N，并固定保存。判定依次为：C 必须整体落在第一段时窗（否则 `before_window/after_window/uncertain_overlap`，阶段 `first-window`）；N 必须整体落在第二段时窗（同样四态，阶段 `second-window`，语义与普通演练一致）；跨段可能间隔为 `[N.lower-C.upper, N.upper-C.lower]`，其最坏上界 `N.upper-C.lower` 必须不超过 `maxGapMs`，否则决定为 `gap_exceeded`。全部满足才是 `admitted`。每个决定由中心以域 `route-decision` 签名，正文同时记录 C、N、gap 范围、上限、阶段和原始 `observedAt`。

**乱序送达**：第二段请求可能先于第一段完成确认到达。此时中心先核验第二段签名与当前证明、保存 `pending` 行（返回 `status:'pending'、outcome:'awaiting_completion'` 及当时区间 N），不产生决定。完成确认到达后，中心在同一事务里用保存的 C 与 N 续办原请求并签发决定；若完成先到，则第二段请求当场决定。客户端对同一 `(route,request)` 的相同签名重试始终取回原决定并标记 `repeated`，`observedAt` 保持为最初请求时刻；这与响应丢失后的安全重试一致。一枚完成回执最多兑现一次第二段访问：结算后 `route_completions.redeemed_request` 与 `route_accesses.completion_digest` 互相绑定，并有部分唯一索引保证同一完成不会支撑第二条已决定请求；不同请求再用该完成会得到 `COMPLETION_ALREADY_REDEEMED`，同一请求的精准重试不受影响。

**班组复核**：`GET /v1/routes` 列出路线；`GET /v1/routes/{id}` 返回路线审批状态、完成凭证（摘要、证明、轮次、C、第一段判定、兑现到哪个请求）、全部第二段请求及 `linkage`（`completionDigest → supportedRequest/admittedRequest`）。`GET /v1/routes/{id}/requests` 分页列出每个请求的 `status`（`pending` 尚未获准 / `decided` 已有签名决定）、`outcome`、所用证明、完成摘要、区间、原始时刻、决定时刻、重试次数和 `acknowledgedAt`。已决定但 `acknowledgedAt` 为空表示中心已获准而工位尚未确认收到答复；工位核对决定绑定后可用域 `route-ack` 签名 `{route,request,digest}` 调用 `POST /v1/routes/{id}/ack` 记录送达确认（重复确认幂等）。`GET /v1/routes/{id}/evidence`（admin/auditor）导出路线、完成信封及其证明归档与轮次证据包、每个第二段请求的信封、决定证书和各自上下游证据；`node chronicle/cli.js verify-route <evidence.json> <authority.json> <roster.json>` 离线重算两条授时链、全部签名、C/N 区间、窗口与间隔判定及单次兑现绑定。综合完整性检查在启动和 `GET /v1/integrity` 时校验全部路线表；篡改路线决定会使中心以 `INTEGRITY_FAILURE` 拒绝启动。

路线相关入口：

| 角色 | 方法及路径 | 行为 |
| --- | --- | --- |
| 运维 | POST /v1/routes | 登记两段路线及两个时窗、maxGapMs |
| 审核员 | POST /v1/routes/{id}/approve、/revoke | 独立批准或撤销路线 |
| 运维/审核/审计/管理员 | GET /v1/routes、/v1/routes/{id}、/v1/routes/{id}/requests | 路线状态、完成与准入 linkage、请求生命周期 |
| 管理员/审计 | GET /v1/routes/{id}/evidence | 导出可离线复算的路线证据 |
| 第一段工位 | POST /v1/routes/{id}/complete | 提交 route-complete 完成认证（内嵌当前 time-proof） |
| 第二段工位 | POST /v1/routes/{id}/access | 提交 route-access 办理第二段；缺完成时返回 pending，可同信封重试 |
| 第二段工位 | POST /v1/routes/{id}/ack | 确认已收到并核对决定 |

CLI 增加 `route-propose <参数文件>`、`route-approve <id>`、`route-revoke <id>`、`route-status <id>`、`route-evidence <id>`、`route-complete <参数文件>`（用 `CHRONICLE_CLIENT_KEY` 中第一段工位私钥，参数含 `id、authority、route、task、taskRef、round、maxWidth`）和 `route-admit <参数文件>`（第二段工位，参数含 `id、authority、round、maxWidth、route、service、request`，遇 pending 会在同进程内按 `pollTries/pollDelayMs` 重试同一签名请求，成功后 best-effort 发送 ack）。联网动作同样读取 `CHRONICLE_URL` 与 `CHRONICLE_TOKEN`，因此完成与准入分别使用各自工位的凭据。

## 本地客户端和审计

通过 `node chronicle/cli.js` 使用客户端。联网动作读取 CHRONICLE_URL 和 CHRONICLE_TOKEN。open 需要参数文件，字段为 options（轮次请求）和 stations（站点 ID 列表）。status 和 seal 后接轮次 ID。station 后接站点 ID 与认证的毫秒误差，使用 CHRONICLE_CLIENT_KEY 中的 Ed25519 私钥并从本地可信 UTC 采样。admit 读取工位参数文件，包含 id、authority（固定中心公钥）、round、maxWidth、exercise、service、request，也需要 CHRONICLE_CLIENT_KEY。命令只返回经验证的数据，秘密由进程管理器传入。

管理员或审计员可查询 GET /v1/audit（after、limit 分页）、/v1/integrity、/v1/rounds/{id}/evidence 和 /v1/proofs/{id}/archive。verify 动作离线读取三份 JSON，依次为轮次证据、含 publicKey 的中心信任文件、以站点标识为键且值含 publicKey、domain、maxError 的历史信任表。可以在最后增加证明归档文件，复算它的上游区间及已签名的准入决定。`verify-route` 动作读取 `GET /v1/routes/{id}/evidence` 导出的路线证据、中心信任文件和信任表（除时钟站外还须包含两个路线工位的 `publicKey`），复算两段各自的授时链、完成区间、第二段区间、窗口与跨段间隔判定、签名决定及单次兑现 linkage。离线核验只证明历史记录的签名与推导一致，不把它当作现行许可。审计链末端承诺应另行留存，用来核对整个尾部丢失；综合完整性检查验证实际签名、证据来源、时间及判定，包含全部路线完成与路线准入记录。
