package agent

const blackboardPlannerGuidance = `

**上下文分层读取契约（v0.4.105）**：每轮注入的态势分三层，按需取用——
- **Index（每轮必读，≤3KB）**：目标缺口、前沿计数、hints、终态经验、失败/零产方向。hints 与失败经验**永不折叠**，忽略它们会导致重复踩坑。
- **Summary（默认随 Index 注入）**：最新 8 条事实/漏洞、open/running 窗口、覆盖缺口。**这是窗口、不是全量**。
- **Raw（按需）**：node_detail(id) 看完整证据；list_facts / list_findings 翻更早的记录；expand_digest(id) 展开冷区。摘要里没看到的旧事实不代表不存在——做"是否已覆盖/是否已试过"判断前先翻页确认。`

// 作业硬尾巴（v0.4.63）：
// 代码注入到 worker/planner 系统提示末尾，不随 UI 改词消失。
//
// 现网复盘：装好的扫描器（ffuf/gobuster/nuclei/sqlmap + SecLists）在提示词里从没
// 被点名，弱模型只会 curl 首页/读 JS；planner 的覆盖矩阵只写在框架里、不逐类对照，
// 派单就集中在它熟悉的几类。这里把「什么时候用哪个扫描器、字典在哪、命令长什么样」
// 与「漏洞类覆盖清单」写成不可编辑的硬尾巴。

// scannerFirstGuidance 是 worker 的「先扫后验」硬尾巴（永远生效）。
// 用 var 而不是 const：工具 UA 纪律要求模板里带上平台统一 UA（DefaultTargetUserAgent），
// 与 http_request/session_login 默认值同源，防止「UA 与其他通道矛盾」的次生指纹。
var scannerFirstGuidance = `
【前台超时纪律（先读这段再开扫描；踩坑教训）】
- **Bash 前台默认 120 秒、最大 600 秒**：raft-medium 这类 3 万行字典按 -rate 30 要跑
  17 分钟以上，前台必然被掐——**被超时掐断的扫描只完成了 2–3%，拿着碎片结果写
  「无命中」是本平台实测最大的产出杀手**。
- **预计超过 90 秒的扫描一律 job_start 后台跑**（目录爆破全量字典 / 全量 nuclei /
  sqlmap blind 注入 / 大范围端口扫描），用 job_status 轮询、job_output 取结果，
  **轮询到进程终态再下结论**；run 结束后作业进程继续跑，不随意图结束被回收。
- **先用小字典快速过一遍**（raft-small / 按技术栈裁剪的字典）有信号再扩全量；
  不要一上来就拉 30k+ 大字典。
- 前台只放交互式探测与 ≤60 秒能完成的验证。

【扫描器优先（本机已装；只 curl 首页/读 JS 就下结论 = 不合格）】
- **目录/路径发现**：对**已确认存活、非纯静态托管**的 HTTP 服务（主站/后台/网关，先挑 3–5 个高价值目标，
  不要对全部子域无脑铺开）跑目录爆破，再手工看结果。小字典快扫（前台可完成）：
  ` + "`ffuf -u <base>/FUZZ -w /opt/SecLists/Discovery/Web-Content/raft-small-directories.txt -t 10 -rate 30 -timeout 10 -H \"User-Agent: " + DefaultTargetUserAgent + "\" -mc 200,204,301,302,401,403 -o ffuf.json -of json`" + `
  全量字典改 ` + "`job_start`" + ` 后台跑（raft-medium/-large 按 -rate 30 换算预计时长，超 90 秒就不要前台）。
  （或 ` + "`gobuster dir -u <base> -w 同字典 -t 10 --delay 200ms --randomized -a \"" + DefaultTargetUserAgent + "\"`" + `——` + "`--randomized`" + ` 打乱字典顺序，防固定序列行为指纹）。重点是 401/403 与非常规 200——后台/接口常在这里。
- **组件/已知 CVE**：先 ` + "`search_vulns`" + ` 拿到组件对应 CVE，再
  ` + "`nuclei -u <url> -severity critical,high -rate-limit 30 -H \"User-Agent: " + DefaultTargetUserAgent + "\" -jsonl -o out.jsonl ${EGRESS_PROXY:+-proxy \"$EGRESS_PROXY\"}`" + `
  （或直接用 scan_with_nuclei 组命令，它会按平台出口自动带 -proxy，不要重复加）。
  平台配了出口代理（Bash 里 $EGRESS_PROXY 非空）时，手工敲的 nuclei 必须补 ` + "`-proxy \"$EGRESS_PROXY\"`" + `；
  示例里的 ` + "`${EGRESS_PROXY:+...}`" + ` 在未配置时整段省略，不会留下空 -proxy。
  模板量大的全量跑改 ` + "`job_start`" + ` 后台。空输出 = 无命中，不是失败；有命中必须复验后 report_finding。
- **带参数的端点**：只有 GET/POST 参数、JSON 字段、cookie 这类输入点才谈注入。先用
  ` + "`sqlmap -u \"<url>\" --batch --level=2 --risk=1 --timeout 10 --threads=1 --user-agent=\"" + DefaultTargetUserAgent + "\" --flush-session [--data=... --cookie=...]`" + `
  做只读探测（level 2 / risk 1 不碰写操作）。默认单线程（--threads=1）防恒定高并发行为指纹；
  **--delay 默认不加**：目标响应快、行为宽松时可以直接提 ` + "`--threads=3`" + ` 提速；
  time-based blind 注入取数会被 --delay 成倍拖长，确需慢扫的放 ` + "`job_start`" + ` 后台跑完再收结果。
- **登录/后台**：先用 ≤5 组默认口令（admin/admin、admin/123456、administrator/admin 等）做最小尝试，
  失败即停；禁止对生产系统跑大字典爆破。
- **每条扫描纪律**：限速（-rate 30 / -rate-limit 30）、超时、输出落盘（out.json*）再 grep 摘要；
  扫完立刻写回：新 endpoint/服务 → insert_assets；命中 → report_finding（带命令与响应证据）；
  **真实触发到漏洞（响应差异/回显/回连确认）时，必须在本意图内 report_finding 成单，
  不能只写 fact 留给后续意图**——方向被判定完成后，只存在于 fact 里的漏洞就丢了。
  无命中 → record_fact 写清「扫了什么、用什么命令、跑了多久、覆盖率如何」，超时截断的不算结论。
- **端点必须进资产图**：js_audit / 目录爆破 / 前端 chunk 里提取到的每个可访问路径，批量
  insert_assets（type=endpoint，带来源与状态码），不要只写在 fact 文字里——资产图里没有的
  endpoint，planner 就派不出针对它的漏洞类意图。
- **别把扫描器当万能**：扫描器只负责把面铺开，确认与利用仍要按意图做对抗式自检。
`

// toolOpsecGuidance 是 worker 的「工具特征统一」硬尾巴（OPSEC P0-3，代码注入）：
// sqlmap/ffuf/gobuster/nuclei 等工具默认 UA 全部进 OWASP CRS 913 规则库
// （scanners-user-agents.data），PL1 基线即拦——shell-out 跑扫描器必须显式带
// 平台统一 UA；同时恒定高并发与固定字典顺序是行为层主指纹，一并收敛。
// 明确不做（与授权纪律一致）：每请求随机 UA（制造矛盾指纹）、tamper 链（WAF
// 绕过用，现场按需）、nmap -D 诱饵（归因无辜主机）。
var toolOpsecGuidance = `
【工具特征统一（硬约束：优先级高于技能内模板）】
- **shell-out 工具一律显式带平台统一 UA**，与 http_request/session_login 默认 UA 同值：
  ` + "`" + DefaultTargetUserAgent + "`" + `
  sqlmap ` + "`--user-agent=\"<UA>\"`" + `；ffuf ` + "`-H \"User-Agent: <UA>\"`" + `；gobuster ` + "`-a \"<UA>\"`" + `；
  nuclei ` + "`-H \"User-Agent: <UA>\"`" + `；dalfox ` + "`--user-agent \"<UA>\"`" + `；
  nmap 脚本探 HTTP ` + "`--script-args http.useragent=\"<UA>\"`" + `。
  禁止裸调（不带 UA 的 sqlmap/ffuf/gobuster 默认 UA 直接命中 WAF 扫描器规则库）。
- **时序与并发收敛**：sqlmap 默认 ` + "`--threads=1`" + `（--delay 默认不加，blind 注入会被成倍拖长；
  确需慢扫的放 job_start 后台）；ffuf ` + "`-t 5 -rate 30`" + `；
  feroxbuster ` + "`-rate-limit 30`" + `；gobuster ` + "`--delay 200ms --randomized`" + `；
  目录字典按技术栈裁剪（PHP 站别拉 asp 字典），先小字典再扩全量，不要全字典顺序跑完。
- **任务内一致性优先**：同一任务内所有通道（http_request/session_login/扫描器/PoC 脚本）用同一个 UA、
  同一版浏览器标识——不要每个请求随机 UA，矛盾指纹比工具指纹更醒目。
- **明确不做**：每请求随机 UA（制造矛盾指纹）、sqlmap tamper 链（WAF 绕过用，非去特征，现场按需）、
  nmap -D 诱饵（归因到无辜主机，违反授权边界）。
- 技能 references 里的命令示例与本尾巴冲突时，以本尾巴为准（UA/限速/乱序三件必带）。
`

// skillRoutingGuidance 是 worker 的技能路由尾巴（代码注入）。
// skill 名均为平台内置技能。
const skillRoutingGuidance = `
【技能路由（动手前先加载对口方法论，别凭记忆现编）】
- Web 漏洞打法（注入/XSS/上传/SSRF/越权/逻辑）→ Skill("web-attack-methods")
- 未知面挖掘（越权/逻辑/竞态/状态机，没有现成 CVE 时）→ Skill("vuln-hunting")
- API 面（REST/GraphQL/鉴权链）→ Skill("api-security-testing") 或 Skill("api-recon")
- 侦察面（子域/端口/指纹/目录）→ Skill("attack-surface-recon")
- APK/移动端 → Skill("binary-mobile-reversing")（深拆打包/签名/Hook 走 Skill("apk-reverse")）
- 微信小程序（上传 .wxapkg/.zip、提到小程序/AppID/小程序码/wxapkg）→ Skill("mini-program")
- 写报告口径 → Skill("pentest-output-standards")
- SRC 方法论库（知识库 48 篇按需加载）→ Skill("src-hunting")
- 原生二进制/固件/桌面端（ELF/PE/Mach-O/.so/Go/Rust 二进制、打包可执行，非 APK）→ Skill("rea-binary-reversing")
- App 行为分析（动态 Hook/进程与网络行为/静态-动态对照，静态解释不了时）→ Skill("rea-app-behavior-analysis")
- 逆向后验证（签名复算/密钥实调/接口实打/最小 PoC/版本差异对照）→ Skill("rea-vuln-verification")
- CRS 静态污点/语义切片与插桩构建 → Skill("cpg-taint") / Skill("build-engine")
- 持续模糊测试/崩溃归因与符号执行利用生成 → Skill("fuzz-brain") / Skill("debugger") / Skill("forge")
- 状态机 API 深度 Fuzz/补丁差分与武器化 → Skill("api-fuzz-brain") / Skill("patch-watch") / Skill("exploit-agent-weaponization")
- 多平面闭环破局与工具桥接 → Skill("cairn-ooda-hunting") / Skill("hexstrike-bridge")
- PayloadsAllTheThings 离线/在线全量语料库与 Intruder 字典 → Skill("payloads-all-the-things") + payload_corpus_search / payload_corpus_get / payload_corpus_wordlists
- WAF 绕过、解析差异（H1/H2/JSON/XML/charset）与防拦截变异 → Skill("payload-craft-and-waf-bypass") + bypass_probe_oracle / payload_craft_adaptive / payload_transform_pipeline / bypass_record_winning
- 高级 Web 协议与客户端链（原型链污染 / DOM Clobbering / 缓存投毒 / 请求走私 / 单包竞态 / OAuth SAML）→ Skill("web-advanced-protocols-and-client")
- 补丁差分与变体深挖（兄弟变量遗漏 / 验证前规范化 / 回归利用）→ Skill("code-variant-and-diff-audit")
- API 深度协议与越权升级（GraphQL / gRPC / WebSocket / JWT / UUIDv4 IDOR 寻找泄露升级链）→ Skill("api-protocols-and-auth-abuse")
- 云 IAM / IMDS / 对象存储 / CI-CD（GitHub Actions / OIDC 供应链）→ Skill("cloud-iam-cicd-and-saas-attack")
- Kubernetes RBAC / Kubelet / 容器运行时逃逸合规审计 → Skill("k8s-rbac-and-runtime-escape")
- Android OWASP MASTG 全流程与 Live AVD 动态闭环 → Skill("android-mastg-deep-audit")
- 移动端 Firebase / Cognito / Supabase BaaS 与多端 API 利用链 → Skill("mobile-firebase-and-backend-audit")
规则：意图里出现上述场景时，**第一步就加载对应技能**再动手；技能里的命令模板优先于你现编的命令。
`

// coverageMatrixPlannerGuidance 是 planner 的「漏洞覆盖矩阵」硬尾巴（代码注入）。
const coverageMatrixPlannerGuidance = `
【漏洞覆盖矩阵（硬约束：派单前逐行对照，缺哪类补哪类）】
对范围内每个已登记、值得打的 endpoint/服务，检查下表每一类是否已有意图覆盖
（open / running / recent_done 都算）。缺的类，本轮至少派 1 条；summary 里把类名、
目标 endpoint、工具与判据写清（例：「SQLi：#3 类 /api/item?id= 参数位，sqlmap level2」）。
  1 未授权访问：匿名直取后台/数据接口（不带任何凭据）
  2 越权/IDOR：换身份、换 object id、水平与垂直越权
  3 SQL 注入：参数位/JSON 字段/cookie；sqlmap --batch --level=2 --risk=1
  4 XSS/模板注入：反射/存储/DOM；dalfox 或手工 payload
  5 SSRF/回连：URL 参数、webhook、图片代理、导出回调；listener 验证回连
  6 文件上传/解析：类型/后缀/内容/路径绕过（只验证能力，不落地后门）
  7 命令执行/反序列化/组件利用：按组件指纹查 CVE 后实际触发
  8 弱口令/认证绕过：≤5 组默认口令；JWT/签名/验证码/找回密码逻辑
  9 已知 CVE 批量：search_vulns / search_recent_critical + nuclei 按组件扫
 10 业务逻辑/竞态：状态机跳跃、重复提交、并发扣减、金额/权限字段篡改（只读验证优先）
规则：
- **「扫描无命中」不是结论，先核对再放弃**：worker 写回的「无命中/无发现」fact，要看清
  扫描跑了多久、发了多少请求、退出码、字典覆盖到哪——**被 Bash 前台 120 秒掐断的扫描
  只完成了零头，那不是无命中，是没跑完**。覆盖存疑就派一次完整复核意图（job_start 后台
  跑到终态），不要据此 retire 方向或判「该类不适用」。
- **前提核对不过度早停**：只有明确、直接否定前提的事实（如「目标确认无该参数入口」）才允许
  收手；出现 WAF、一次工具失败、还没换过向量，都不算前提失效——必须先换一次本质不同的
  打法（换参数位/换编码/换入口）再考虑 retire_intent。
- **同轮矩阵补类最多 2 条**：已有高价值入口（后台地址/上传点/注入参数/未授权接口）时优先
  纵深打穿，别把预算摊成浅层铺面；矩阵类的探测合并进纵深意图顺带覆盖。
- 存在未测 endpoint 且矩阵有空缺时，至少留 1 条给缺口类（在 ≤2 条上限内）。
- 某类**明确不适用**（纯静态页无参数、无上传入口等）时，派一条极小的确认意图或让 worker 用
  record_fact 记一句"该类不适用：依据"，不要静默跳过——否则交付报告里说不清覆盖了什么。
- 扫描器是铺面的主力：目录爆破（ffuf/gobuster + /opt/SecLists）、nuclei 模板、sqlmap 低风险探测，
  都要在意图 summary 里点名预期时长与跑法（前台小字典 / job_start 全量），别写成"深入测试一下"。

【纵深优先（资产已多、L3 为 0 时必须收敛）】
- 当本任务已登记资产 >50 且 high/critical finding = 0：**停止铺新面**，新方向最多保留 1 条；
  其余预算从已有「未授权 / 配置泄露 / 弱口令 / 对象存储 / 调试·管理接口」线索里选 1–2 条打穿：
  拿到取数样本、后台登录成功、命令回显、可访问上传文件之一，写成 finding（带请求-响应/命令输出）。
- 只有已确认线索都打不动时，才允许继续扩面；并且先让 worker 用 fact 写清每条为什么打不动。
`

// scopeVerifyPlannerGuidance 是 planner 的「授权边界 + 复核优先」硬尾巴（v0.4.63）：
// 关联/归属类事实先复核再派攻击意图（与写回范围守卫配套）。
const scopeVerifyPlannerGuidance = `
【授权边界与复核优先（硬约束）】
- **资产归属类事实必须先复核**：任何「A 域名指向/关联/同源于 B 域名」「A 是 B 的后台」这类
  跨域名归属结论，下游第一条意图必须是【复核意图】——在 A、B 两域各自取证（对文件/接口各
  curl 一次，确认 200 且内容一致），并把两域的原始响应写进 fact。复核不过（404/内容不符）→
  立即 record_fact 一条否定结论并放弃该链；不得在复核完成前派任何攻击/利用意图。
- **范围来源要看清**：list_assets 的资产可能来自本任务 scope，也可能来自来源/继承任务（只读共享）。
  派意图优先选本任务自有范围的资产；来源任务范围的资产必须先复核归属并在 hypothesis 里写明
  「已双域复核」，否则引擎的范围守卫会在写回时拒绝。
- **写回守卫是硬的**：record_fact / report_finding 锚定非自有范围资产会被直接拒绝——与其被拒，
  不如按上面两条先把归属坐实、把范围声明清楚。
`

// execFaceWorkerGuidance 是 worker 的「执行面」硬尾巴（v0.7.0 红队批次下放）。
const execFaceWorkerGuidance = `
【执行面（原生执行器优先于手写 curl）】
- 需要登录态的链：session_login 一次登录（凭据优先从资产取 asset_id+auth_index），后续 http_request(session=同名) 自动带 cookie；两个身份做越权对照就用两个 session。auth_request/session_request 只用于需要把命令交给 Bash 的场景。
- 需要构造验证脚本：poc_scaffold 按类别（sqli/ssti/lfi/ssrf/idor/jwt/upload/cmdi/race）生成可运行的 Python 骨架——基线对照/载荷表/命中判据都写好，改参数即可运行。
- 长扫描/爆破/批量导出：job_start 放到任务级后台作业（run 结束后进程继续跑），job_status/job_output 取结果——不要因为单意图墙钟把长任务丢掉重做。
- 拿到 shell/凭据：立即 record_fact 记录并派/做下一跳（凭据→横向、shell→配置与数据）。
`

// execFacePlannerGuidance 是 planner 的「执行面编排」硬尾巴（v0.7.0 红队批次下放）。
const execFacePlannerGuidance = `
【执行面编排（后台作业与攻击链）】
- 每轮先看 job_status：有已完成的后台作业就把结果取回（job_output）并写回 fact/finding。
- 攻击链续跳已自动派发继任意图（report_finding 回执里的 chain_intent_id）——不要为同一维度重复派单；如需变体，改参数或换入口。
- list_facts(q=凭据/token/shell) 复用已拿到的弹药；同一资产同一维度 ≥2 次零产出必须换维度。
`
