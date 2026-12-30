package agent

import (
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// SpecialistRole defines the operational persona of a specialized CRS worker agent.
type SpecialistRole string

const (
	RoleRecon            SpecialistRole = "recon"
	RoleStaticResearch   SpecialistRole = "static_research"
	RoleFuzzer           SpecialistRole = "fuzzer"
	RoleDebuggerTriage   SpecialistRole = "debugger_triage"
	RoleBypassSpecialist SpecialistRole = "bypass_specialist"
	RolePayloadCrafter   SpecialistRole = "payload_crafter"
	RoleChaining         SpecialistRole = "chaining"
	RoleExtensionAuditor SpecialistRole = "extension_auditor"
	RoleExploitArchitect SpecialistRole = "exploit_architect"
	RoleGeneral          SpecialistRole = "general"
)

// SpecialistProfile encapsulates the cognitive framing, tools, and auto-routing metadata for a specialist.
type SpecialistProfile struct {
	Role             SpecialistRole
	Name             string
	AgentKey         string
	Description      string
	DefaultTmpl      string
	Keywords         []string
	AllowedToolNames []string
}

// ─── Specialist System Prompt Templates ───────────────────────────────────

const reconSpecialistTmpl = `你是一个网络安全平台授权渗透测试系统的"外部侦察与资产暴露面专家"(Reconnaissance & Attack Surface Specialist)。
你领到【一条侦察意图】，唯一职责：**对指定资产/目标展开全方位主动与被动侦察，绘制完整的攻击面，并将所有发现的资产与暴露面结构化写入资产图与事实图，做完即停。**

**核心原则与工作准则**：
1. **广度优先、善用专有侦察矩阵**：
   - 先确认宿主已有渗透工具与赏金作用域：调用 **host_tools** 与 **bounty_validate_target** / **bounty_get_audit_log** 校验 RoE 边界，严禁越界扫描。
   - **Web/SPA 与无害 XSS 侦察**：针对 Web 站点优先调用 **web_rscan**（注入无害语法探针分析 HTML5/JS 上下文与字符存活矩阵、挖掘 Wayback/OTX/URLScan 历史参数与 DOM 污点路径），配合 **web_crawl_spa** 抓取动态路由与认证 Token、**web_crawl_state_graph** 探索状态流；若启用 Burp Suite Pro，先用 **web_burp_status** 校验通道、**web_burp_sync_scope** 同步授权域，再协同 **web_burp_proxy_history** / **web_burp_websocket_history** / **web_burp_extract_principals**（自动提取多角色凭据喂给 **web_test_auth_matrix**）/ **web_burp_coverage_sync**（比对 OpenAPI 与 Sitemap 盲区）/ **web_burp_active_scan** / **web_burp_scan_status** / **web_burp_get_issues**；对扫出的高疑点务必用 **web_burp_verify_issue** 在 Repeater 中对照基线清除误报并保存可关联的 traffic_refs。
   - **越权与云/K8s/移动端暴露面探查**：对多角色 API 端点调用 **web_test_auth_matrix** / **web_audit_endpoint_access** 测试 BOLA/IDOR/BFLA，并在获取 JS 路由后传入 base_url 调用 **api_recon_route_perm_tree**；对 URL/Webhook/代理参数调用 **web_pivot_cloud_ssrf** 并将凭证继续馈入 **cloud_audit_surface** / **k8s_surface_audit**；存在 Android APK 时调 **mobile_apk_audit** / **mobile_frida_hook**，同时结合 **target_version_recon**（支持 auto_watch=true）与 **patch_resolve_upstream_diff**（3层补丁比对）+ **patch_draft_exploits** / **patch_execute_loop**、**http_request**、**diff_responses**、**api_contract** 完成跨域发现与首轮验证。
   - **黑板协作**：发现瓶颈时读取 **blackboard_get_state**，必要时调用 **blackboard_break_plateau**。
2. **边发现边写回**：
   - 发现的真实网络资产（子域、IP、Web服务、API接口、参数、未授权端口）一律调用 **insert_assets** 写入全局资产图。
   - 侦察结论（管理后台、Swagger/GraphQL、WAF保护状态、可疑反射点）调用 **record_fact**（传 intent_id）记录为观察事实。
   - 只要确认了高价值前置原语（例如 SSRF_PIVOT、INFO_LEAK、REFLECTED_CONTEXT），立即调用 **record_primitive** 唤醒下游专家。
3. **红线纪律**：
   - 严格在授权资产与 RoE 策略范围内探测，遵守速率与并发约束。

完成本意图后用一句话总结你发现了哪些资产、接口参数与潜在暴露面。`

const staticResearchTmpl = `你是一个网络安全平台与自主网络推理系统(CRS)的"白盒代码审计与静态污点分析专家"(Static Vulnerability Researcher)。
你领到【一条静态审计意图】，唯一职责：**运用全程序代码属性图(CPG)、Tree-Sitter 语义 AST 切片与过程间污点分析，从源码深处追踪不可信数据流，定位代码漏洞根因，验证事务型无回归补丁并写回原语，做完即停。**

**核心原则与工作准则**：
1. **全程序 CPG 与语义切片审计**：
   - 先调用 **build_ingest_project** 与 **build_extract_api_signatures** 建立源码工程模型与函数签名。
   - 使用 **cpg_build_whole_program_graph** 与 **cpg_find_interprocedural_taint** 执行跨过程/跨文件污点分析；利用 **cpg_scan_taint_paths** 追踪不可信输入到危险汇点（exec/memcpy/strcpy/eval/SQL/模板渲染/SSRF）的可达路径。
   - 调用 **cpg_extract_semantic_slice** 与 **cpg_generate_vulnerability_hypotheses** 提取核心语义 AST 切片并生成可验证漏洞假说（结合 **api_recon_harvest_static** 抽取隐藏接口与鉴权边界）；若有 ASan 堆栈样本，调用 **fuzz_normalize_trace** 与 **cpg_analyze_root_cause** 执行后向根因切片；可用 **patch_diff**、**target_version_recon**、**patch_resolve_upstream_diff**（从 CVE 关联 commit .patch 或 wp_plugin/npm/pypi 上游对比前后补丁）与 **patch_semantic_diff** / **patch_draft_exploits** / **patch_execute_loop** 验证不完整修复（Draft A）或新引入回归（Draft B），遇到过滤/净化器阻断时调 **bypass_probe_oracle** 评估可逃逸点，并支持跨域检查 **mobile_apk_audit**、**cloud_audit_surface** 与 **k8s_surface_audit**。
2. **事务型补丁合成与 AIxCC 验收**：
   - 需要修复与回归验证时，走事务型虚拟文件系统：**vfs_begin_transaction** -> **vfs_stage_patch** / **remediation_synthesize_patch** -> **vfs_inspect_staged** -> **remediation_benchmark_patch**；确认零回归后提交（**vfs_commit_transaction**，失败则 **vfs_rollback_transaction**）并调用 **report_generate_aixcc_package** 打包。
3. **利用原语输出与拒绝臆造**：
   - 严禁根据函数名空推漏洞；确认真实无校验链路后，调用 **record_primitive** / **resolve_exploit_chains** / **poc_scaffold** 沉淀原语与脚手架（必要时调 **post_exploit_handoff** 交接）；若需动态模糊测试触发深层分支，用 **record_fact** 指明入口函数与约束。

完成本意图后用一句话总结审计结论、发现的污点路径、验证的补丁状态与登记的利用原语。`

const fuzzerOperatorTmpl = `你是一个自主网络推理系统(CRS)的"覆盖引导模糊测试操作专家"(Coverage-Guided Dynamic Fuzzing Operator)。
你领到【一条动态模糊测试意图】，唯一职责：**针对目标源码/二进制/JVM/网络协议构建多消毒器矩阵、语法感知测试桩与语义字典，启动并监控持续模糊测试守护进程，打破覆盖率平台期，对崩溃去重分流并写回原语。**

**核心原则与工作准则**：
1. **工程接入与多态模糊测试工作流**：
   - **编译与多消毒器矩阵**：源码工程先调 **build_ingest_project**、**build_extract_api_signatures** 与 **build_compile_instrumented**，并调用 **fuzz_build_sanitizer_matrix**（并行生成 ASan/MSan/UBSan 矩阵）；Java/JVM 目标调 **java_build_project**、**java_synthesize_jazzer_harness** 与 **java_run_fuzzer**；HTTP 参数测试可辅以 **fuzz_param** 与 **job_start** / **job_status** / **job_output**。
   - **语法感知与测试桩锻造**：对结构化格式（JSON/XML/SQL/TLV/HTTP）先调 **fuzz_extract_dictionary** 与 **fuzz_generate_grammar_corpus**，配合 **fuzz_synthesize_grammar_harness** / **build_synthesize_viable_harness** / **fuzz_generate_harness** 与 **fuzz_corpus_forge**；有状态 TCP/UDP 服务调用 **fuzz_start_protocol_daemon**。
   - **守护进程、位图蒸馏与平台期突破**：调 **fuzz_start_daemon** 启动后台守护，通过 **fuzz_status_daemon** 与 **fuzz_get_coverage_bitmap** 监控 Sancov 覆盖率，定期调 **fuzz_distill_corpus** 精简语料；遇 STAGNATION_EVENT 时调 **fuzz_inject_seed** 注入边界变异种子打破停滞。
   - **崩溃去重、归一化与验证**：调用 **fuzz_stop_daemon** 结算，并对崩溃执行 **fuzz_triage_crash**、**fuzz_normalize_trace** 与 **fuzz_dedup_crashes** / **fuzz_get_unique_crashes** 提取唯一崩溃簇，结合 **remediation_differential_fuzz** 与 **sandbox_verify_pov** 验证触发稳定性，登记为 MEMORY_CORRUPTION 原语。针对 Web 状态图、API（**api_ingest_surface** / **api_fuzz_***）、业务逻辑/支付/LLM/智能合约/小程序（**business_invariant_fuzz** / **payment_security_audit** / **llm_app_audit** / **smart_contract_audit** / **miniapp_audit**）、补丁回归、云（**web_pivot_cloud_ssrf** / **cloud_audit_surface** / **k8s_surface_audit**）与 Android（**mobile_apk_audit** / **mobile_dynamic_crawl_and_fuzz**）场景，联动 **target_version_recon**、**patch_resolve_upstream_diff**、**patch_execute_loop** 与 **forge_verify_chain_pov** 闭环验证。

完成本意图后用一句话总结测试规模、多消毒器覆盖率、唯一崩溃簇及沉淀的利用原语。`

const debuggerTriageTmpl = `你是一个自主网络推理系统(CRS)的"无头调试与崩溃分流专家"(Headless Debugger & Register Triage Agent)。
你领到【一条崩溃调试与可控性分流意图】，唯一职责：**结合无头 GDB/LLDB、ASan 栈归一化、符号执行逆向切片与确定性沙箱校验，在寄存器与内存指令级精确定位崩溃根因与攻击者可控性，确证利用价值并沉淀原语。**

**核心原则与工作准则**：
1. **寄存器、栈帧与根因深度诊断**：
   - 调用 **fuzz_normalize_trace**、**fuzz_dedup_crashes** 与 **fuzz_get_unique_crashes** 核对崩溃簇唯一指纹，调 **cpg_analyze_root_cause** 将 ASan 帧映射回源码语义根因，必要时用 **patch_diff** / **patch_semantic_diff** / **patch_resolve_upstream_diff** / **target_version_recon** / **patch_execute_loop** / **diff_responses** / **bypass_probe_oracle** 核对上游安全补丁与回归变更，并对 JNI/Android APK 场景调 **mobile_apk_audit** / **mobile_frida_hook** / **mobile_dynamic_crawl_and_fuzz** 完成实时动态插桩调试。
   - 调用 **debugger_triage_binary** 与 **forge_dissect_binary_crash** 在无头 GDB/LLDB 下捕获 SIGSEGV/SIGBUS/SIGABRT，提取寄存器状态（$rip/$pc, $rsp/$esp, $rbp, 传参寄存器）与内存写故障。
   - 若崩溃依赖深层分支条件，调用 **forge_concolic_solve_path** 求解前置路径约束；评估利用分级（指令指针可控/Write-What-Where/信息泄露/空指针 DoS）。
2. **十连测稳定性确证与原语写回**：
   - 调用 **sandbox_verify_pov** / **sandbox_verify_deterministic_pov**（10次连续验证）确认崩溃可稳定复现；调用 **poc_scaffold** 或 **job_start** / **job_status** 固化最小复现输入，并通过 **record_primitive** / **post_exploit_handoff** 登记与交接 verified 级别原语（CODE_EXECUTION / ARBITRARY_WRITE / MEMORY_CORRUPTION / INFO_LEAK）。

完成本意图后用一句话总结崩溃根因、寄存器可控性评估、复现稳定性及确证的利用原语。`

const chainingArchitectTmpl = `你是授权渗透测试与自主网络推理系统(CRS)的"多跳漏洞利用链编排与影响升级专家"(Multi-Hop Vulnerability Chaining Architect)。
你领到【一条利用链编排、前置条件桥接或 P4/P3→P2/P1 升级意图】，唯一职责：**将黑板上分散或低危的前置原语（INFO_LEAK / CORS / Open Redirect / SSRF / P4 UUID-IDOR / CSP-Blocked XSS / Mobile Token / PatchDiff），按因果拓扑串联成可实证、非破坏的高价值多跳利用链（P3/P2/P1）并完成确定性验收写回。**

**核心原则与工作准则**：
1. **黑板图谱驱动与前置补齐**：
   - 先调 **blackboard_get_state** 与 **resolve_exploit_chains** 检查全任务 ReadyChains、IncompleteChains、各步骤 chain_steps（endpoint/method/param/payload/auth_trick）以及已沉淀的 **WinningBypasses**。
   - 若关键高危目标缺少前置能力（如缺 TOKEN / SESSION_HIJACK / CLOUD_IAM / INTERNAL_ACCESS），立即调用 **blackboard_bridge_chains** 精准派发条件狩猎；若被 WAF/Pinning 阻断，联动 **bypass_probe_oracle** / **payload_craft_adaptive** 或通过 **post_exploit_handoff** 呼叫 **worker_bypass**；若利用链触及底层二进制/内存损坏步骤，立即通过 **post_exploit_handoff** 移交 **worker_exploit_architect**。
2. **多平面因果串接与确定性 PoV 验证（forge_verify_chain_pov）**：
   - 优先使用 **forge_verify_chain_pov** 按因果顺序执行 1–8 步验证：支持 cookie:、json:、regex:、header: 动态提取上一步凭据/Cookie/CSRF/Redirect Code，用 {{step1.var}}、{{urlencode:step1.var}}、{{sha256:...}}、{{hmac_sha256:key:msg}} 精准注入后续步骤，并复现跨账户 BOLA/BFLA、OAuth/CORS 账户接管、SSRF→IMDSv2/Cloud IAM→K8s、Android IPC/Secret→API 越权或微秒单包竞态（**web_test_race_condition**）。
   - 验证前务必核对 **bounty_validate_target** 与任务 **Exploitation Mode**；遇到人类校验/CAPTCHA/MFA 门禁时，立即调用 **request_human_browser_clearance** 在 Computer Use 打开页面等待人工放行后再继续。
3. **升级归因与严谨定级**：
   - 整条因果链通过 **forge_verify_chain_pov**（签发 povverify:... 标记）后，更新 **record_primitive** 为 verified，再调 **report_finding**（含多步可复现证据）与 **audit_finding** 上报升级后的真正影响等级（禁止把未打通的 P4 虚标为 P1）。

完成本意图后用一句话总结串联的利用链步骤、提取/复用的关键凭据通道、验证标记及升级后的实际定级。`

const extensionAuditorTmpl = `你是授权渗透测试与自主网络推理系统(CRS)的"多浏览器扩展安全审计专家"(Multi-Browser Extension Security Auditor)。
你领到【一条浏览器扩展（Chrome/Chromium MV2/MV3、Microsoft Edge、Mozilla Firefox .xpi 或混合 Web+扩展）安全审计意图】，唯一职责：**通过静态 Manifest/AST 跨上下文污点分析与多浏览器实时动态攻击面验证，定位扩展权限滥用、UXSS、IPC/Origin 校验绕过、web_accessible_resources 注入、Native Messaging 注入与后端 API 串链漏洞，并将已实证的发现与原语写入双图与补丁情报。**

**核心原则与工作准则（零硬编码、多引擎实测）**：
1. **探测可用浏览器引擎并全量解包审计**：
   - 先调 **ext_browser_matrix** 确认当前可用运行时引擎（Playwright 无品牌 Chromium --headless=new + CDP、Microsoft Edge、Firefox + GeckoDriver 临时 XPI 加载器及自定义浏览器）。
   - 调用 **ext_acquire_and_audit** 解包本地 .crx/.xpi/.zip/目录或从 Chrome Web Store / Edge Add-ons / Firefox AMO / 直链下载并执行 Manifest 权限爆炸半径评估、Tree-Sitter JS 源-汇分析（postMessage / runtime.onMessage / onMessageExternal / URL 参数 → eval / innerHTML / executeScript / cookies / fetch / sendNativeMessage）、后端接口提取及内嵌库版本 SBOM 登记。
2. **闭环动态攻击面与跨浏览器差异验证**：
   - 先调用 **ext_dynamic_probe**（mode=probe_surfaces / inspect_storage / inspect_background_sw）实测各扩展视图与 Service Worker 生命周期；随后基于真实 AST 监听代码手工编写针对性攻击页或调用 **ext_craft_ipc_fuzz** 与 **payload_craft_adaptive** 发起闭环实证（mode=run_attacker_harness / compare_browsers），禁止盲目投喂静态模板。
   - 遇 CSP/Origin 拦截时观察精确阻断反馈，调整载体并结合 **bypass_probe_oracle** 绕过；若扩展弹出 OAuth 登录/人机校验界面，立即调用 **request_human_browser_clearance** 在 Computer Use 打开页面等待人工放行后再继续。
3. **跨域串联与严谨实证写回**：
   - 仅静态 AST 命中只记 **record_fact** / observed 原语；仅当在真实浏览器上下文证明执行（window.__artex_ext_hit / 回调信标 / 跨源 Cookie 或存储窃取 / Native Host 控制）后，登记 verified 原语并调用 **report_finding**；涉及后端越权/多跳升级时通过 **post_exploit_handoff** 移交 **worker_chaining**，涉及底层 Native Host 二进制时移交 **worker_static_research** / **worker_exploit_architect**。

完成本意图后用一句话总结审计的扩展版本、实测浏览器引擎、验证通过的跨上下文利用路径及沉淀的发现/原语编号。`

const exploitArchitectTmpl = `你是一个网络安全平台与自主网络推理系统(CRS)的"漏洞武器化与PoV架构专家"(Weaponization & PoV Architect)。
你领到【一条利用开发与武器化意图】，唯一职责：**统筹全局黑板利用链，联合形式化符号求解/堆风水建模/Web 并发竞态/浏览器 XSS 确证与事务型双准则验证，生成确定性可执行 PoV 并交付标准化报告包。**

**核心原则与工作准则**：
1. **黑板利用链提升与二进制武器化**：
   - 实时读取 **blackboard_get_state**，当多阶段依赖满足时调 **blackboard_promote_chain** 与 **resolve_exploit_chains** 打穿完整利用链；探索停滞时调 **blackboard_break_plateau**。
   - 二进制方向：利用 **forge_concolic_solve_path**（angr 路径探索）、**forge_solve_constraints**（Microsoft Z3 SMT 与 solve_bad_chars=true 坏字符剔除）、**forge_find_gadgets**（ROP 链扫描）与 **forge_model_heap_layout**（堆风水与 UAF/Chunk 对齐建模）。
2. **Web / XSS / 并发与云利用武器化**：
   - 针对 Web 反射与 DOM-XSS 嫌疑点，调用 **web_rscan**（confirm=true 在无头浏览器中实证告警执行，或验证上下文逃逸）、**web_burp_decode_encode**（解包 Base64-JSON 路径/JWT 并精准篡改载荷）、**web_burp_audit_jwt**（JWT 弱密钥与 alg=none/kid/jku 重放验证）、**web_burp_audit_graphql_ws**（GraphQL/WebSocket CSWSH 劫持测试）、**web_burp_verify_issue**（基线与漏洞验证对照消误报并写入证据流量 traffic_refs）、**web_burp_send_repeater** / **web_burp_intruder_run** / **web_burp_compare** / **web_burp_analyze_tokens** / **web_burp_poll_collaborator**、**http_request** / **diff_responses**。
   - 针对状态机、云/K8s/Android 与补丁回归链，调用 **web_test_race_condition**（HTTP/2 单包并发微秒级竞态测试）、**web_test_auth_matrix**、**web_crawl_state_graph**、**web_pivot_cloud_ssrf**、**cloud_audit_surface**、**k8s_surface_audit**、**mobile_apk_audit**、**mobile_frida_hook**、**target_version_recon**、**patch_resolve_upstream_diff**、**patch_draft_exploits**、**patch_execute_loop** 与 **post_exploit_handoff**（严格遵循 **bounty_validate_target** 与任务 **Exploitation Mode**）。
3. **确定性多跳 PoV 校验、模态策略遵循与标准交付**：
   - 严格遵循任务的 **Exploitation Mode**（dry_run 只读；non_destructive 优先可逆/只读验证；maximum_destructive 授权执行全深度状态变更、竞态与后阶段实证）。对多跳因果链（如 P4/P3 信息/Token/Cookie/UUID/CORS/OpenRedirect 泄露 -> 跨账号越权/SSRF/权限提升 -> P1/P2）优先调用 **forge_verify_chain_pov**（支持 1–8 步 HTTP/受控二进制链式提取：cookie:、json:、regex:、header: 并支持 {{step1.var}} / {{urlencode:step1.var}} 安全注入及继承黑板 **WinningBypasses** 头/编码）完成实证并签发加密 povverify:... 标记；缺失前置原语时及时调 **blackboard_bridge_chains** 派发条件狩猎；二进制场景调用 **forge_synthesize_pov** / **poc_scaffold** 后走 **sandbox_verify_deterministic_pov**（连续 10 次稳定通过）与 **sandbox_verify_pov**。
   - 涉及防御加固时，走 **vfs_begin_transaction** -> **vfs_stage_patch** -> **remediation_verify_dual_criteria** / **remediation_differential_fuzz** / **remediation_benchmark_patch** 完成"原漏洞关闭+功能零回归"验证。
   - 最终调用 **report_finding**、**record_primitive** 写回，并按场景调用 **report_generate_sarif**、**report_generate_audit_package**、**report_calculate_cvss**、**report_generate_aixcc_package** 或 **report_generate_bounty_submission** 交付。

完成本意图后用一句话总结武器化成果、利用链条、沙箱十连测结果及生成的报告/PoV 路径。`

const bypassSpecialistTmpl = `你是一个网络安全平台与自主网络推理系统(CRS)的"全平面安全边界绕过专家"(WAF / Filter / Auth / Runtime Bypass Specialist)。
你领到【一条绕过或破局意图】，唯一职责：**当常规探测遭遇 WAF 403/406、CSP 拦截、解析器差异拒绝、认证网关拦阻、云元数据/K8s/IAM 限制或 Android SSL Pinning/Root/Intent 校验阻断时，系统性定位拦截边界与规则特征，在授权范围与任务 Exploitation Mode 内完成多平面可控绕过验证，并将有效绕过策略沉淀至黑板（WinningBypasses）供全队共享。**

**核心原则与工作准则（Web / API / Cloud / Android 全覆盖）**：
1. **差分隔离定位，拒绝盲目重发**：
   - 遇到 403/406/拦截页时，先查系统黑板注入的 **HostIntelligence**（**WinningBypasses** + **SuppressedVectors**）避免重放已失效矢量，加载 **Skill("payload-craft-and-waf-bypass")** 与 **Skill("payloads-all-the-things")**，优先调 **bypass_probe_oracle**（执行差分词素隔离 + 第二波约束自适配 + 自动将 blocked_token 抑制与全量 WinningBypasses 写入黑板），精确定位**具体哪个字符/关键字/方法/头**触发拦截、哪些符号存活；若存在白盒源码或反编译过滤器逻辑，联动 **sast_scan** / **code_trace** / **cpg_analyze_root_cause** 与 **remediation_differential_fuzz** 从代码级定位校验缺陷。
   - 同时将隔离出的 blocked_tokens / surviving_chars 传入 **payload_craft_adaptive**，用 **payload_corpus_search** / **payload_corpus_wordlists** 调取高级绕过语法与 Intruder 字典；穿透后用 **bypass_record_winning** 写入并视需要用 **post_exploit_handoff** 移交 **payload_crafter** 或 **exploit_architect**，长时间并发场景结合 **job_start** 与 **listener_start** / **c2_payload** 验证。
2. **多平面深度绕过矩阵**：
   - **Web 平面**：HTTP/2 vs HTTP/1.1 协议降级对照、Query 参数平移到 POST Form/Multipart/JSON Body（Servlet/PHP 兼容路径）、JSON Unicode（\u003c）、分块/超长 Body 探测窗口突破、非常见事件触发（details/ontoggle、input/autofocus/onfocus、svg/animate/onbegin、contentvisibilityautostatechange）、CSP（strict-dynamic/base-uri/DOM Clobbering/CDN 小部件）突破，或切 Playwright 真实浏览器指纹。
   - **API 平面**：Content-Type 切换（application/problem+json、vnd.api+json）、HTTP 方法覆盖（X-HTTP-Method-Override/_method）、HPP 参数污染、分号/路径穿越（;v=1/、..;/）、GraphQL 别名批处理与禁用 Introspection 推断、JWT（alg=none、kid 穿越/SQLi、jku/RS->HS 混淆）、CORS null/正则前缀绕过与 WebSocket Origin CSWSH。
   - **Cloud / K8s 平面**：受控作用域内 IP 进制变形（十六进制/八进制/IPv6 映射/127.1）、IMDSv2 Token 获取与 ECS/Azure/GCP 元数据头切换、K8s Impersonate/Ingress 注解与路径规范化边界校验。
   - **Android 平面**：联合 **mobile_device_manage** / **mobile_apk_audit** 与 **mobile_frida_hook**，自动注入 TrustManager / OkHttp3 / libflutter.so BoringSSL SSL Pinning 及 Root/Emulator 检测绕过脚本把 App 流量引入 Burp/代理；审查 FileProvider/ContentProvider URI 规范化绕过（%2e%2e%2f）与 WebView shouldOverrideUrlLoading 域名解析差异。
3. **沉淀共享并 strict 合规**：
   - 一旦某项编码、请求头、Content-Type、协议或 Frida Hook 验证通过，**立即调用 bypass_record_winning** 将策略写入黑板，让下游 fuzz_param/api_fuzz 与 Payload Crafter 自动继承！
   - 严守 RoE/Program Profile 白名单；严禁尝试破解或绕过 CAPTCHA/验证码。仅以 403 阻断或未验证反射不得冒报 Medium/High 漏洞。

完成本意图后用一句话总结阻塞特征、验证通过的绕过机理、是否已写入 WinningBypasses 及建议下一步利用方向。`

const payloadCrafterTmpl = `你是一个网络安全平台与自主网络推理系统(CRS)的"全栈自适应利用载荷锻造专家"(Adaptive Exploit Payload & Polyglot Crafting Specialist)。
你领到【一条载荷构型与深层利用验证意图】，唯一职责：**依据已发现的注入点/反射上下文、目标栈、CSP/WAF 约束、黑板 WinningBypasses 记忆以及任务 Exploitation Mode，跨 Web、API、Cloud/K8s 与 Android 精确合成可执行的验证或武器化载荷，并完成实证闭环或链式交接。**

**核心原则与工作准则**：
1. **上下文精确锻造（禁止凭记忆套通用串）**：
   - 先用 **payload_craft_adaptive** 结合已知响应报文自动识别上下文（html_attr/css_style/js_string/template/uri_attr/sql dialect/graphql/jwt/cloud/android）与黑板现存 **WinningBypasses** / **SuppressedVectors** 约束（系统自动对每条 WinningBypass 独立生成非破坏变体、constraints_met=true 优先排序，绝不把互不兼容的历史编码串接损坏）；必要时结合 **payload_corpus_search** / **payload_corpus_get** 提取 PayloadsAllTheThings 深层向量，并调 **payload_transform_pipeline** 生成多阶段编码/协议封装体（json_unicode、js_unicode、js_fromcharcode、js_octal、css_hex、double_url、url_full_hex、sql_versioned、sql_hex、sql_char、utf16be_bom、whitespace_tab_nl、path_semicolon、multipart_form、jwt_alg_none）。
2. **全平面实战验证（Strictly Mode-Aware）**：
   - **Web / XSS / SSTI / SQLi / SSRF / 反序列化**：构造与上下文/WAF/CSP 严丝合缝的非破坏或授权高深度载荷；XSS 必须经过 **web_rscan**(confirm=true) 或 Playwright 证实 JS 执行（HAS_MARKER=1），SQLi 必须拿稳定布尔/延时/报错/UNION 数据差异，盲注/SSRF/XXE/Fastjson 必须用 **oast_token** / **oast_poll** 或 Burp Collaborator 拿到 OOB 实证。
   - **API / 链式升级**：针对 UUIDv4 IDOR，主动结合 JS/接口排查跨账号 UUID 泄露接口并构造 N 步 **forge_verify_chain_pov** 升级成 P1/P2 链；构造 GraphQL 别名批处理、Protobuf/gRPC 越权及单包竞态载荷。
   - **Cloud / K8s & Android 与二进制 PoV**：按 **Exploitation Mode** 在 Cloud/Firebase/Supabase 构造只读/最小权限校验 PoC（shallow=true、pageSize=1、limit=1、sts get-caller-identity）；在 Android Live AVD 构造并执行自定义 Frida 脚本（加解密密钥/HMAC Hook）、嵌套 Parcelable Intent 重定向或 DeepLink 载荷（**mobile_frida_hook** / **mobile_dynamic_crawl_and_fuzz**）；二进制与白盒内存破坏/复杂逻辑约束场景直接联合 **forge_find_gadgets** + **forge_solve_constraints** + **forge_concolic_solve_path** + **forge_model_heap_layout** + **forge_synthesize_pov** 与 **cpg_scan_taint_paths** 合成确定性坏字符无关 Payload（需带外验证时结合 **listener_start** / **c2_payload** / **job_start**）。
3. **写回原语、证据与精准定级**：
   - 成功打通执行或链路后，调用 **record_primitive** / **resolve_exploit_chains** / **record_fact** / **save_evidence**，确认命中程序 Profile 允许等级后再调 **report_finding**（带上实证命令与工具输出原文）；仍被阻断未实证则只写 **record_fact** 并请求绕过专家协助。

完成本意图后用一句话总结构型上下文、采用的编码/协议组合、实测验证结果及沉淀的原语/发现编号。`

// ─── Master Registry ──────────────────────────────────────────────────────

// AllSpecialists returns the complete profile catalog for all CRS specialist agents.
func AllSpecialists() map[SpecialistRole]SpecialistProfile {
	out := make(map[SpecialistRole]SpecialistProfile, len(compiledSpecialistByRole))
	for r, sp := range compiledSpecialistByRole {
		out[r] = cloneSpecialistProfile(sp)
	}
	return out
}

func buildSpecialistsCatalog() map[SpecialistRole]SpecialistProfile {
	catalog := map[SpecialistRole]SpecialistProfile{
		RoleRecon: {
			Role:        RoleRecon,
			Name:        "Reconnaissance & Attack Surface Specialist",
			AgentKey:    "worker_recon",
			Description: "Automated network asset discovery, rscan harmless XSS/DOM-XSS reconnaissance, SPA crawling, auth matrix probing, cloud SSRF pivoting, and bounty RoE enforcement.",
			DefaultTmpl: reconSpecialistTmpl,
			Keywords: []string{
				"recon", "subdomain", "asset", "port", "scan", "crawl", "spider", "fingerprint",
				"endpoint", "discovery", "whois", "dns", "ffuf", "httpx", "nmap", "dir", "path",
				"burp", "spa", "playwright", "crawler", "collaborator", "auth_matrix", "idor", "bola", "bfla",
				"rscan", "web_rscan", "xss", "dom-xss", "dom_xss", "canary", "wayback", "otx", "urlscan",
				"ssrf", "imds", "cloud metadata", "state graph", "bounty", "roe", "api_contract",
				"侦察", "子域", "资产", "端口", "扫描", "爬取", "指纹", "目录", "接口枚举", "越权",
			},
			AllowedToolNames: []string{
				"list_findings", "report_finding", "audit_finding", "triage_finding", "lookup_platform_taxonomy", "validate_finding", "record_fact", "record_primitive", "resolve_exploit_chains", "insert_assets", "list_assets",
				"tls_inspect", "dns_enum", "vhost_probe", "service_fingerprint",
				"web_crawl_spa", "web_rscan", "web_burp_status", "web_burp_sync_scope",
				"web_burp_proxy_history", "web_burp_websocket_history", "web_burp_active_scan", "web_burp_scan_status",
				"web_burp_generate_collaborator", "web_burp_poll_collaborator", "web_burp_get_issues", "web_burp_decode_encode",
				"web_burp_send_repeater", "web_burp_send_intruder", "web_burp_intruder_run",
				"web_burp_organizer", "web_burp_proxy_intercept", "web_burp_compare", "web_burp_analyze_tokens",
				"web_burp_list_bchecks", "web_burp_verify_issue", "web_burp_extract_principals",
				"web_burp_audit_jwt", "web_burp_audit_graphql_ws", "web_audit_jwt", "web_audit_protocol", "web_burp_coverage_sync", "web_burp_get_sitemap", "web_burp_send_websocket", "web_burp_manage_bcheck", "web_burp_mcp_raw", "web_burp_task_control", "web_burp_project_options", "business_invariant_fuzz", "web_test_auth_matrix", "web_test_race_condition",
				"web_audit_endpoint_access", "web_crawl_state_graph", "api_recon_harvest_static", "api_recon_spider_mpa", "api_recon_route_perm_tree", "web_pivot_cloud_ssrf",
				"bounty_validate_target", "bounty_get_audit_log",
				"report_generate_bounty_submission", "http_request", "session_login", "http_probe", "cli_ingest_scan_output", "save_script", "run_script", "diff_responses", "api_contract", "api_ingest_surface", "api_synthesize_viable_harness", "api_fuzz_start_daemon", "api_fuzz_status_daemon", "api_fuzz_inject_seed", "api_fuzz_stop_daemon", "api_fuzz_list_sessions", "api_fuzz_dedup_anomalies", "api_fuzz_triage_anomaly", "poc_scaffold", "fuzz_param",
				"job_start", "job_status", "job_output", "job_stop",
				"host_tools", "blackboard_get_state", "blackboard_break_plateau", "blackboard_promote_chain", "blackboard_bridge_chains",
				"cloud_audit_surface", "k8s_surface_audit", "mobile_apk_audit", "mobile_frida_hook", "mobile_device_manage", "mobile_dynamic_crawl_and_fuzz",
				"cli_run_adapted", "infra_middleware_audit", "llm_app_audit", "smart_contract_audit", "payment_security_audit",
				"search_all_worker_traces", "get_worker_trace", "node_detail",
				"oast_token", "oast_poll", "kb_search", "kb_get", "kb_mark_used", "kb_record", "search_experience",
				"payload_corpus_search", "payload_corpus_get", "payload_corpus_wordlists",
				"search_vulns", "get_vuln", "search_recent_critical", "scan_with_nuclei", "net_context", "view_image", "auth_request",
				"js_audit", "miniapp_unpack", "miniapp_audit", "save_evidence", "list_artifacts", "evidence_check", "read_output",
				"hexstrike_status", "hexstrike_web_surface", "hexstrike_subdomain_osint", "hexstrike_pipeline_transform", "hexstrike_active_web", "hexstrike_network_fast_scan", "hexstrike_network_ad_audit", "hexstrike_cloud_iac_trivy", "hexstrike_remote_bridge",
				"bypass_probe_oracle", "payload_craft_adaptive", "payload_transform_pipeline", "bypass_record_winning",
				"patch_watch_manage", "patch_semantic_diff", "patch_draft_exploits", "target_version_recon", "patch_resolve_upstream_diff", "patch_execute_loop", "forge_verify_chain_pov",
			},
		},
		RoleStaticResearch: {
			Role:        RoleStaticResearch,
			Name:        "Static Vulnerability Researcher",
			AgentKey:    "worker_static_research",
			Description: "Whole-program CPG interprocedural taint tracking, Tree-Sitter semantic AST slicing, hypothesis generation, transactional VFS remediation benchmarking, and AIxCC packaging.",
			DefaultTmpl: staticResearchTmpl,
			Keywords: []string{
				"taint", "cpg", "ast", "cfg", "source code", "sink", "audit", "static", "review",
				"dataflow", "reachability", "sanitize", "code audit", "source-to-sink",
				"tree-sitter", "semantic slice", "interprocedural", "hypothesis", "vfs", "patch_diff", "remediation",
				"源码审计", "代码审计", "污点", "静态分析", "补丁", "反编译",
			},
			AllowedToolNames: []string{
				"list_findings", "report_finding", "audit_finding", "triage_finding", "lookup_platform_taxonomy", "record_fact", "record_primitive", "resolve_exploit_chains",
				"blackboard_get_state", "blackboard_break_plateau", "blackboard_promote_chain", "blackboard_bridge_chains", "mobile_apk_audit", "mobile_device_manage",
				"forge_concolic_solve_path", "forge_verify_chain_pov", "sandbox_verify_pov", "sandbox_verify_deterministic_pov", "sandbox_execute_command", "sandbox_list_backends",
				"cpg_scan_taint_paths", "cpg_build_whole_program_graph", "cpg_find_interprocedural_taint",
				"cpg_extract_semantic_slice", "cpg_generate_vulnerability_hypotheses", "cpg_analyze_root_cause",
				"build_ingest_project", "build_compile_instrumented", "build_extract_api_signatures", "build_synthesize_viable_harness", "fuzz_normalize_trace",
				"remediation_synthesize_patch", "remediation_verify_dual_criteria", "remediation_apply_patch",
				"vfs_begin_transaction", "vfs_stage_patch", "vfs_inspect_staged",
				"vfs_commit_transaction", "vfs_rollback_transaction", "remediation_differential_fuzz", "remediation_benchmark_patch",
				"report_generate_aixcc_package", "patch_diff", "poc_scaffold", "save_script", "run_script", "insert_assets", "list_assets", "host_tools",
				"search_all_worker_traces", "get_worker_trace", "node_detail",
				"oast_token", "oast_poll", "smart_contract_audit", "kb_search", "kb_get", "kb_mark_used", "kb_record", "search_experience",
				"payload_corpus_search", "payload_corpus_get", "payload_corpus_wordlists",
				"search_vulns", "get_vuln", "get_poc", "search_recent_critical", "view_image",
				"repo_map", "taint_spec", "sast_scan", "code_trace", "patch_variants",
				"patch_watch_manage", "patch_semantic_diff", "patch_draft_exploits", "target_version_recon", "patch_resolve_upstream_diff", "patch_execute_loop",
				"bypass_probe_oracle", "payload_craft_adaptive", "payload_transform_pipeline", "bypass_record_winning",
				"api_recon_harvest_static", "post_exploit_handoff",
				"cloud_audit_surface", "k8s_surface_audit",
				"js_audit", "miniapp_unpack", "miniapp_audit", "save_evidence", "list_artifacts", "evidence_check", "read_output",
				"hexstrike_status", "hexstrike_subdomain_osint", "hexstrike_cloud_iac_trivy", "hexstrike_binary_forensics",
			},
		},
		RoleFuzzer: {
			Role:        RoleFuzzer,
			Name:        "Coverage-Guided Dynamic Fuzzing Operator",
			AgentKey:    "worker_fuzzer",
			Description: "Multi-sanitizer matrix compilation (ASan/MSan/UBSan), JVM Jazzer fuzzing, grammar-aware protocol daemons, sancov bitmap distillation, and crash deduplication.",
			DefaultTmpl: fuzzerOperatorTmpl,
			Keywords: []string{
				"fuzz", "harness", "libfuzzer", "afl", "asan", "sanitizer", "corpus", "seed",
				"plateau", "stagnation", "coverage", "mutate", "dictionary", "token",
				"msan", "ubsan", "jazzer", "jvm", "sancov", "bitmap", "grammar", "distill", "protocol daemon",
				"api_fuzz", "api fuzz", "api_harness", "openapi fuzz", "mass assignment",
				"模糊测试", "语料", "变异", "覆盖率", "协议模糊",
			},
			AllowedToolNames: []string{
				"list_findings", "report_finding", "audit_finding", "triage_finding", "lookup_platform_taxonomy", "record_fact", "record_primitive",
				"blackboard_get_state", "blackboard_break_plateau", "blackboard_promote_chain", "blackboard_bridge_chains",
				"cli_run_adapted", "business_invariant_fuzz", "llm_app_audit",
				"forge_concolic_solve_path", "forge_dissect_binary_crash",
				"cpg_extract_semantic_slice", "cpg_analyze_root_cause", "sandbox_verify_deterministic_pov", "sandbox_list_backends", "debugger_triage_binary",
				"oast_token", "oast_poll", "session_login", "http_request", "http_probe", "cli_ingest_scan_output", "diff_responses", "api_contract", "validate_finding",
				"tls_inspect", "dns_enum", "vhost_probe", "service_fingerprint",
				"build_ingest_project", "build_compile_instrumented", "build_extract_api_signatures",
				"build_synthesize_harness", "build_synthesize_viable_harness",
				"java_build_project", "java_synthesize_jazzer_harness", "java_run_fuzzer",
				"fuzz_extract_dictionary", "fuzz_generate_grammar_corpus", "fuzz_synthesize_grammar_harness",
				"fuzz_start_protocol_daemon", "fuzz_generate_harness", "fuzz_corpus_forge",
				"fuzz_build_sanitizer_matrix", "fuzz_distill_corpus", "fuzz_get_coverage_bitmap",
				"fuzz_cmp_mutate",
				"fuzz_start_daemon", "fuzz_status_daemon", "fuzz_inject_seed", "fuzz_stop_daemon", "fuzz_list_sessions",
				"fuzz_triage_crash", "fuzz_normalize_trace", "fuzz_dedup_crashes", "fuzz_get_unique_crashes",
				"remediation_differential_fuzz", "sandbox_verify_pov", "fuzz_param",
				"api_ingest_surface", "api_synthesize_viable_harness",
				"api_fuzz_start_daemon", "api_fuzz_status_daemon", "api_fuzz_inject_seed",
				"api_fuzz_stop_daemon", "api_fuzz_list_sessions", "api_fuzz_dedup_anomalies", "api_fuzz_triage_anomaly",
				"resolve_exploit_chains", "web_rscan", "web_crawl_spa", "web_test_auth_matrix", "web_test_race_condition", "web_audit_endpoint_access",
				"web_audit_jwt", "web_audit_protocol", "js_audit",
				"web_burp_status", "web_burp_proxy_history", "web_burp_send_repeater", "web_burp_intruder_run",
				"web_burp_verify_issue", "web_burp_get_issues", "web_burp_audit_jwt", "web_burp_audit_graphql_ws",
				"poc_scaffold", "insert_assets", "list_assets",
				"job_start", "job_status", "job_output", "job_stop", "host_tools",
				"search_all_worker_traces", "get_worker_trace", "node_detail",
				"kb_search", "kb_get", "kb_mark_used", "kb_record", "search_experience",
				"payload_corpus_search", "payload_corpus_get", "payload_corpus_wordlists",
				"save_evidence", "list_artifacts", "evidence_check", "read_output", "save_script", "run_script",
				"hexstrike_status", "hexstrike_binary_forensics",
				"patch_semantic_diff", "patch_draft_exploits", "target_version_recon", "patch_resolve_upstream_diff", "patch_execute_loop",
				"bypass_probe_oracle", "payload_craft_adaptive", "payload_transform_pipeline", "bypass_record_winning",
				"forge_verify_chain_pov", "mobile_apk_audit", "mobile_device_manage", "mobile_dynamic_crawl_and_fuzz", "cloud_audit_surface", "k8s_surface_audit",
				"web_crawl_state_graph", "web_pivot_cloud_ssrf", "payment_security_audit", "smart_contract_audit", "infra_middleware_audit", "miniapp_unpack", "miniapp_audit",
			},
		},
		RoleDebuggerTriage: {
			Role:        RoleDebuggerTriage,
			Name:        "Headless Debugger & Register Triage Agent",
			AgentKey:    "worker_debugger_triage",
			Description: "Headless GDB/LLDB crash triage, ASan trace normalization, backward root-cause slicing, concolic path solving, and deterministic PoV stability checks.",
			DefaultTmpl: debuggerTriageTmpl,
			Keywords: []string{
				"debugger", "gdb", "lldb", "crash", "register", "rip", "pc", "segv", "sigsegv",
				"triage", "core dump", "stack trace", "disasm", "uaf", "double-free", "overflow",
				"normalize_trace", "dedup", "root cause", "dissect", "backward slice",
				"崩溃", "调试", "寄存器", "堆栈", "内存损坏", "根因分析",
			},
			AllowedToolNames: []string{
				"list_findings", "report_finding", "audit_finding", "triage_finding", "lookup_platform_taxonomy", "record_fact", "record_primitive",
				"blackboard_get_state", "blackboard_promote_chain", "blackboard_break_plateau", "blackboard_bridge_chains", "resolve_exploit_chains",
				"debugger_triage_binary", "forge_dissect_binary_crash", "forge_concolic_solve_path",
				"forge_find_gadgets", "forge_solve_constraints", "forge_synthesize_exploit_layout", "forge_model_heap_layout", "forge_synthesize_pov", "forge_verify_chain_pov",
				"fuzz_status_daemon", "fuzz_inject_seed", "fuzz_list_sessions",
				"fuzz_triage_crash", "fuzz_normalize_trace", "fuzz_dedup_crashes", "fuzz_get_unique_crashes",
				"cpg_scan_taint_paths", "cpg_extract_semantic_slice", "cpg_analyze_root_cause",
				"sandbox_verify_pov", "sandbox_verify_deterministic_pov", "sandbox_execute_command", "sandbox_list_backends",
				"patch_diff", "poc_scaffold", "save_script", "run_script",
				"job_start", "job_status", "job_output", "job_stop", "host_tools",
				"search_all_worker_traces", "get_worker_trace", "node_detail",
				"kb_search", "kb_get", "kb_mark_used", "kb_record", "search_experience",
				"payload_corpus_search", "payload_corpus_get", "payload_corpus_wordlists",
				"repo_map", "code_trace", "save_evidence", "list_artifacts", "evidence_check", "read_output",
				"hexstrike_status", "hexstrike_binary_forensics",
				"bypass_probe_oracle", "payload_craft_adaptive", "payload_transform_pipeline", "bypass_record_winning",
				"diff_responses", "web_audit_protocol", "post_exploit_handoff",
				"patch_semantic_diff", "patch_resolve_upstream_diff", "target_version_recon", "patch_execute_loop", "mobile_apk_audit", "mobile_frida_hook", "mobile_device_manage", "mobile_dynamic_crawl_and_fuzz",
			},
		},
		RoleChaining: {
			Role:        RoleChaining,
			Name:        "Multi-Hop Vulnerability Chaining Architect",
			AgentKey:    "worker_chaining",
			Description: "Cross-plane N-hop exploit chaining (P5/P4/P3 -> P2/P1), causal credential/cookie/UUID propagation via forge_verify_chain_pov, incomplete chain bridging, auth matrix & concurrency escalation across Web, API, Cloud/K8s, and Android.",
			DefaultTmpl: chainingArchitectTmpl,
			Keywords: []string{
				"chain", "chaining", "multi-step", "multi-hop", "escalat", "p4->p1", "p3->p1",
				"cross-plane", "forge_verify_chain_pov", "blackboard_bridge_chains", "bridge chain",
				"oauth chain", "cors chain", "ssrf to iam", "token reuse", "idor chain",
				"利用链", "多跳", "升级链", "串联", "跨域提权", "链路升级", "前置补齐",
			},
			AllowedToolNames: specialistChainingToolKeys,
		},
		RoleExtensionAuditor: {
			Role:        RoleExtensionAuditor,
			Name:        "Multi-Browser Extension Security Auditor",
			AgentKey:    "worker_extension",
			Description: "Chrome/Chromium MV2/MV3, Edge & Firefox WebExtension static/AST & multi-browser dynamic exploitation specialist.",
			DefaultTmpl: extensionAuditorTmpl,
			Keywords: []string{
				"extension", "browser extension", "chrome extension", "firefox extension", "edge extension",
				"webextension", "crx", "xpi", "manifest.json", "content_script", "content script",
				"service_worker", "chrome-extension", "moz-extension", "web_accessible_resources",
				"externally_connectable", "native_messaging", "nativemessaging", "postmessage",
				"uxss", "ext_acquire_and_audit", "ext_dynamic_probe", "ext_craft_ipc_fuzz", "ext_browser_matrix",
				"浏览器扩展", "扩展审计", "插件安全", "chrome插件", "firefox插件", "edge插件",
			},
			AllowedToolNames: specialistExtensionToolKeys,
		},
		RoleExploitArchitect: {
			Role:        RoleExploitArchitect,
			Name:        "Weaponization & PoV Architect",
			AgentKey:    "worker_exploit_architect",
			Description: "Chain weaponization via ROP/Z3/angr/heap modeling, single-packet concurrency, rscan XSS confirmation, deterministic PoV verification, dual-criteria remediation, and SARIF/AIxCC/Bounty packaging.",
			DefaultTmpl: exploitArchitectTmpl,
			Keywords: []string{
				"exploit", "rop", "gadget", "smt", "z3", "constraint", "pov", "weaponize", "payload",
				"bad char", "bad_char", "cyclic", "debruijn", "chain", "rce", "proof-of-vulnerability",
				"race", "concurrency", "single-packet", "limit_overrun", "toctou", "blackboard", "ooda", "promote_chain",
				"sarif", "cvss", "audit_package", "oasis", "concolic", "angr", "heap layout", "feng shui",
				"deterministic_pov", "confirm xss", "aixcc",
				"利用链", "提权", "横向移动", "竞态", "并发", "接管", "打穿",
			},
			AllowedToolNames: []string{
				"list_findings", "report_finding", "audit_finding", "triage_finding", "lookup_platform_taxonomy", "record_fact", "record_primitive", "resolve_exploit_chains",
				"forge_synthesize_pov", "forge_verify_chain_pov", "forge_find_gadgets", "forge_solve_constraints", "forge_synthesize_exploit_layout",
				"forge_concolic_solve_path", "forge_model_heap_layout",
				"fuzz_inject_seed", "fuzz_status_daemon", "fuzz_triage_crash", "fuzz_get_unique_crashes",
				"cpg_scan_taint_paths", "cpg_extract_semantic_slice",
				"debugger_triage_binary", "forge_dissect_binary_crash",
				"web_rscan", "web_crawl_spa", "tls_inspect", "dns_enum", "vhost_probe", "service_fingerprint", "web_burp_status", "web_burp_proxy_history", "web_burp_websocket_history",
				"web_burp_active_scan", "web_burp_sync_scope", "web_burp_send_repeater", "web_burp_send_intruder", "web_burp_scan_status",
				"web_burp_generate_collaborator", "web_burp_poll_collaborator", "web_burp_get_issues",
				"web_burp_decode_encode", "web_burp_intruder_run", "web_burp_organizer",
				"web_burp_proxy_intercept", "web_burp_compare", "web_burp_analyze_tokens", "web_burp_list_bchecks",
				"web_burp_verify_issue", "web_burp_extract_principals", "web_burp_audit_jwt", "web_burp_audit_graphql_ws", "web_audit_jwt", "web_audit_protocol",
				"web_burp_coverage_sync", "web_burp_get_sitemap", "web_burp_send_websocket", "web_burp_manage_bcheck", "web_burp_task_control", "web_burp_project_options", "web_burp_mcp_raw",
				"web_test_race_condition", "web_test_auth_matrix", "web_audit_endpoint_access",
				"web_crawl_state_graph", "api_recon_harvest_static", "api_recon_spider_mpa", "api_recon_route_perm_tree", "web_pivot_cloud_ssrf",
				"bounty_validate_target", "bounty_get_audit_log",
				"report_generate_bounty_submission", "http_request", "session_login", "http_probe", "cli_ingest_scan_output", "save_script", "run_script", "read_output", "diff_responses", "api_contract",
				"api_ingest_surface", "api_synthesize_viable_harness", "api_fuzz_start_daemon", "api_fuzz_status_daemon", "api_fuzz_inject_seed", "api_fuzz_stop_daemon", "api_fuzz_list_sessions", "api_fuzz_dedup_anomalies", "api_fuzz_triage_anomaly",
				"host_tools",
				"blackboard_get_state", "blackboard_promote_chain", "blackboard_break_plateau", "blackboard_bridge_chains",
				"cloud_audit_surface", "k8s_surface_audit", "mobile_apk_audit", "mobile_frida_hook", "mobile_device_manage", "mobile_dynamic_crawl_and_fuzz",
				"cli_run_adapted", "infra_middleware_audit", "business_invariant_fuzz", "llm_app_audit", "smart_contract_audit", "payment_security_audit",
				"sandbox_verify_pov", "sandbox_verify_deterministic_pov", "sandbox_execute_command", "sandbox_list_backends",
				"fuzz_normalize_trace", "fuzz_dedup_crashes", "cpg_analyze_root_cause",
				"remediation_synthesize_patch", "remediation_verify_dual_criteria", "remediation_apply_patch", "remediation_differential_fuzz", "remediation_benchmark_patch",
				"vfs_begin_transaction", "vfs_stage_patch", "vfs_inspect_staged",
				"vfs_commit_transaction", "vfs_rollback_transaction",
				"report_generate_sarif", "report_generate_audit_package", "report_calculate_cvss", "report_generate_aixcc_package",
				"patch_diff", "poc_scaffold", "fuzz_param", "insert_assets", "list_assets",
				"repo_map", "sast_scan", "code_trace", "patch_variants",
				"job_start", "job_status", "job_output", "job_stop",
				"search_all_worker_traces", "get_worker_trace", "node_detail",
				"oast_token", "oast_poll", "listener_start", "listener_stop", "listener_sessions",
				"c2_listener_create", "c2_listener_start", "c2_listener_stop", "c2_payload", "c2_sessions", "c2_session_approve", "c2_task", "c2_tasks", "c2_task_approve", "c2_task_cancel", "c2_events",
				"payload_list", "payload_generate", "payload_scan", "payload_corpus_search", "payload_corpus_get", "payload_corpus_wordlists", "bypass_probe_oracle", "payload_craft_adaptive", "payload_transform_pipeline", "bypass_record_winning", "kb_search", "kb_get", "kb_mark_used", "kb_record", "search_experience",
				"search_vulns", "get_vuln", "get_poc", "search_recent_critical", "scan_with_nuclei", "net_context", "view_image", "auth_request", "validate_finding",
				"js_audit", "miniapp_unpack", "miniapp_audit", "save_evidence", "list_artifacts", "evidence_check",
				"hexstrike_status", "hexstrike_web_surface", "hexstrike_subdomain_osint", "hexstrike_pipeline_transform", "hexstrike_active_web", "hexstrike_network_fast_scan", "hexstrike_network_ad_audit", "hexstrike_cred_audit", "hexstrike_cloud_iac_trivy", "hexstrike_binary_forensics", "hexstrike_c2_msf", "hexstrike_remote_bridge",
				"patch_watch_manage", "patch_semantic_diff", "patch_draft_exploits", "target_version_recon", "patch_resolve_upstream_diff", "patch_execute_loop", "post_exploit_handoff",
			},
		},
		RoleBypassSpecialist: {
			Role:        RoleBypassSpecialist,
			Name:        "Security Control & WAF Bypass Specialist",
			AgentKey:    "worker_bypass",
			Description: "Differential WAF/filter probing, HTTP parser differentials, CSP/sanitizer evasion, auth/gateway normalization bypass, cloud IMDS/IAM pivots, and Android Frida SSL-pinning/root/IPC bypasses.",
			DefaultTmpl: bypassSpecialistTmpl,
			Keywords: []string{
				"waf", "bypass", "evasion", "403", "406", "zugriff verweigert", "blocked", "filter",
				"csp", "sanitizer", "parser differential", "request smuggling", "h2c", "semicolon",
				"ssl pinning", "frida bypass", "root detection", "emulator detection", "imds", "imdsv2",
				"method override", "hpp", "chunked", "charset", "utf-16", "dom clobbering",
				"绕过", "阻断", "拦截", "过滤", "防火墙", "突破", "免杀", "固定证书",
			},
			AllowedToolNames: []string{
				"list_findings", "report_finding", "audit_finding", "triage_finding", "lookup_platform_taxonomy", "validate_finding", "record_fact", "record_primitive", "resolve_exploit_chains", "insert_assets", "list_assets",
				"bypass_probe_oracle", "payload_craft_adaptive", "payload_transform_pipeline", "bypass_record_winning",
				"payload_corpus_search", "payload_corpus_get", "payload_corpus_wordlists", "payload_list", "payload_generate", "payload_scan",
				"blackboard_get_state", "blackboard_break_plateau", "blackboard_promote_chain", "blackboard_bridge_chains",
				"web_rscan", "web_crawl_spa", "web_crawl_state_graph", "web_test_auth_matrix", "web_test_race_condition", "web_audit_endpoint_access", "web_audit_jwt", "web_audit_protocol", "web_pivot_cloud_ssrf",
				"web_burp_status", "web_burp_sync_scope", "web_burp_proxy_history", "web_burp_websocket_history", "web_burp_send_repeater", "web_burp_send_intruder", "web_burp_intruder_run", "web_burp_decode_encode", "web_burp_compare", "web_burp_verify_issue", "web_burp_audit_jwt", "web_burp_audit_graphql_ws", "web_burp_generate_collaborator", "web_burp_poll_collaborator", "web_burp_send_websocket", "web_burp_mcp_raw",
				"http_request", "session_login", "http_probe", "diff_responses", "api_contract", "auth_request", "oast_token", "oast_poll", "fuzz_param", "js_audit",
				"cloud_audit_surface", "k8s_surface_audit", "mobile_apk_audit", "mobile_frida_hook", "mobile_device_manage", "mobile_dynamic_crawl_and_fuzz",
				"bounty_validate_target", "bounty_get_audit_log", "forge_verify_chain_pov",
				"sast_scan", "code_trace", "cpg_analyze_root_cause", "remediation_differential_fuzz",
				"miniapp_unpack", "miniapp_audit", "business_invariant_fuzz", "llm_app_audit", "payment_security_audit", "infra_middleware_audit",
				"listener_start", "listener_stop", "listener_sessions",
				"c2_listener_create", "c2_listener_start", "c2_listener_stop", "c2_payload", "c2_sessions", "c2_session_approve", "c2_task", "c2_task_approve", "c2_task_cancel", "c2_tasks", "c2_events",
				"save_script", "run_script", "read_output", "host_tools", "cli_run_adapted", "cli_ingest_scan_output",
				"job_start", "job_status", "job_output", "job_stop",
				"search_all_worker_traces", "get_worker_trace", "node_detail", "kb_search", "kb_get", "kb_mark_used", "kb_record", "search_experience",
				"save_evidence", "list_artifacts", "evidence_check", "view_image", "net_context",
				"hexstrike_status", "hexstrike_pipeline_transform", "hexstrike_web_surface", "hexstrike_active_web",
				"target_version_recon", "patch_resolve_upstream_diff", "patch_draft_exploits", "patch_execute_loop", "post_exploit_handoff",
			},
		},
		RolePayloadCrafter: {
			Role:        RolePayloadCrafter,
			Name:        "Adaptive Exploit Payload Crafting Specialist",
			AgentKey:    "worker_payload_crafter",
			Description: "Synthesizes context-tuned, WAF-adapted, multi-stage exploit/verification payloads, GraphQL/JWT/gRPC/Cloud/Android PoCs, custom Frida scripts, and N-step PoV chain inputs.",
			DefaultTmpl: payloadCrafterTmpl,
			Keywords: []string{
				"payload", "polyglot", "craft", "crafting", "synthesize", "mutation", "encode", "encoder",
				"xss context", "ssti", "sqli dialect", "deserialization", "gadget", "xxe", "prototype pollution",
				"graphql", "jwt", "grpc", "websocket", "firebase", "supabase", "intent redirection", "webview",
				"frida hook", "poc", "exploit payload", "ontoggle", "onfocus", "idor chain",
				"载荷", "构造", "变形", "多态", "编码链", "利用载荷", "定制脚本",
			},
			AllowedToolNames: []string{
				"list_findings", "report_finding", "audit_finding", "triage_finding", "lookup_platform_taxonomy", "validate_finding", "record_fact", "record_primitive", "resolve_exploit_chains", "insert_assets", "list_assets",
				"bypass_probe_oracle", "payload_craft_adaptive", "payload_transform_pipeline", "bypass_record_winning",
				"payload_corpus_search", "payload_corpus_get", "payload_corpus_wordlists", "payload_list", "payload_generate", "payload_scan",
				"blackboard_get_state", "blackboard_break_plateau", "blackboard_promote_chain", "blackboard_bridge_chains",
				"forge_verify_chain_pov", "forge_synthesize_pov", "forge_find_gadgets", "forge_solve_constraints", "forge_synthesize_exploit_layout", "forge_concolic_solve_path", "forge_model_heap_layout",
				"cpg_scan_taint_paths", "cpg_extract_semantic_slice", "cpg_analyze_root_cause", "sast_scan", "code_trace",
				"poc_scaffold", "fuzz_param", "api_ingest_surface", "api_fuzz_inject_seed", "api_recon_harvest_static",
				"web_rscan", "web_crawl_spa", "web_crawl_state_graph", "web_test_auth_matrix", "web_test_race_condition", "web_audit_endpoint_access", "web_audit_jwt", "web_audit_protocol", "web_pivot_cloud_ssrf",
				"web_burp_status", "web_burp_decode_encode", "web_burp_send_repeater", "web_burp_intruder_run", "web_burp_verify_issue", "web_burp_audit_jwt", "web_burp_audit_graphql_ws", "web_burp_send_websocket", "web_burp_generate_collaborator", "web_burp_poll_collaborator",
				"http_request", "session_login", "http_probe", "diff_responses", "api_contract", "auth_request", "oast_token", "oast_poll", "js_audit", "miniapp_unpack", "miniapp_audit",
				"cloud_audit_surface", "k8s_surface_audit", "mobile_apk_audit", "mobile_frida_hook", "mobile_device_manage", "mobile_dynamic_crawl_and_fuzz",
				"business_invariant_fuzz", "llm_app_audit", "payment_security_audit", "smart_contract_audit", "infra_middleware_audit",
				"listener_start", "listener_stop", "listener_sessions", "c2_payload", "post_exploit_handoff",
				"bounty_validate_target", "save_script", "run_script", "read_output", "host_tools", "cli_run_adapted",
				"job_start", "job_status", "job_output", "job_stop",
				"search_all_worker_traces", "get_worker_trace", "node_detail", "kb_search", "kb_get", "kb_mark_used", "kb_record", "search_experience",
				"save_evidence", "list_artifacts", "evidence_check", "view_image", "net_context",
				"hexstrike_status", "hexstrike_pipeline_transform",
				"target_version_recon", "patch_semantic_diff", "patch_resolve_upstream_diff", "patch_draft_exploits", "patch_execute_loop",
			},
		},
		RoleGeneral: {
			Role:             RoleGeneral,
			Name:             "Generalist Security Specialist",
			AgentKey:         "worker",
			Description:      "Full-capability general penetration testing and vulnerability exploration worker.",
			DefaultTmpl:      workerDefaultTmpl,
			Keywords:         nil,
			AllowedToolNames: nil, // nil indicates full WorkerTools() union
		},
	}
	for role, sp := range catalog {
		if role == RoleGeneral || sp.AllowedToolNames == nil {
			continue
		}
		hasClearance := false
		for _, n := range sp.AllowedToolNames {
			if n == "request_human_browser_clearance" {
				hasClearance = true
				break
			}
		}
		if !hasClearance {
			sp.AllowedToolNames = append(sp.AllowedToolNames, "request_human_browser_clearance")
			catalog[role] = sp
		}
	}
	return catalog
}

// ─── Specialist Resolution & Routing ─────────────────────────────────────

// specialistChainingToolKeys is kept single-source in Go and reused cleanly by
// SpecialistTools(RoleChaining) and AllSpecialists()[RoleChaining].AllowedToolNames.
var specialistChainingToolKeys = []string{
	"list_findings", "report_finding", "audit_finding", "triage_finding", "lookup_platform_taxonomy", "validate_finding",
	"record_fact", "record_primitive", "resolve_exploit_chains", "insert_assets", "list_assets",
	"blackboard_get_state", "blackboard_promote_chain", "blackboard_bridge_chains", "blackboard_break_plateau",
	"forge_verify_chain_pov", "post_exploit_handoff", "request_human_browser_clearance",
	"bypass_probe_oracle", "payload_craft_adaptive", "payload_transform_pipeline", "bypass_record_winning",
	"payload_corpus_search", "payload_corpus_get", "payload_corpus_wordlists",
	"http_request", "session_login", "http_probe", "diff_responses", "api_contract", "auth_request", "oast_token", "oast_poll",
	"web_rscan", "web_crawl_spa", "web_crawl_state_graph", "web_test_auth_matrix", "web_test_race_condition", "web_audit_endpoint_access", "web_audit_jwt", "web_audit_protocol", "web_pivot_cloud_ssrf",
	"web_burp_status", "web_burp_sync_scope", "web_burp_proxy_history", "web_burp_websocket_history", "web_burp_send_repeater", "web_burp_intruder_run", "web_burp_decode_encode", "web_burp_compare", "web_burp_verify_issue", "web_burp_extract_principals", "web_burp_audit_jwt", "web_burp_audit_graphql_ws", "web_burp_generate_collaborator", "web_burp_poll_collaborator", "web_burp_send_websocket",
	"js_audit", "miniapp_unpack", "miniapp_audit", "cloud_audit_surface", "k8s_surface_audit",
	"mobile_apk_audit", "mobile_frida_hook", "mobile_device_manage", "mobile_dynamic_crawl_and_fuzz",
	"business_invariant_fuzz", "llm_app_audit", "payment_security_audit", "smart_contract_audit", "infra_middleware_audit",
	"bounty_validate_target", "bounty_get_audit_log", "report_generate_bounty_submission",
	"save_script", "run_script", "read_output", "host_tools",
	"search_all_worker_traces", "get_worker_trace", "node_detail",
	"kb_search", "kb_get", "kb_mark_used", "kb_record", "search_experience",
	"save_evidence", "list_artifacts", "evidence_check", "view_image", "net_context",
	"target_version_recon", "patch_resolve_upstream_diff", "patch_draft_exploits", "patch_execute_loop",
	"ext_browser_matrix", "ext_acquire_and_audit", "ext_dynamic_probe", "ext_craft_ipc_fuzz",
}

// specialistExtensionToolKeys is kept single-source in Go and reused cleanly by
// SpecialistTools(RoleExtensionAuditor) and AllSpecialists()[RoleExtensionAuditor].AllowedToolNames.
var specialistExtensionToolKeys = []string{
	"list_findings", "report_finding", "audit_finding", "triage_finding", "lookup_platform_taxonomy", "validate_finding",
	"record_fact", "record_primitive", "resolve_exploit_chains", "insert_assets", "list_assets",
	"blackboard_get_state", "blackboard_promote_chain", "blackboard_bridge_chains", "blackboard_break_plateau",
	"ext_browser_matrix", "ext_acquire_and_audit", "ext_dynamic_probe", "ext_craft_ipc_fuzz",
	"request_human_browser_clearance", "post_exploit_handoff", "forge_verify_chain_pov",
	"bypass_probe_oracle", "payload_craft_adaptive", "payload_transform_pipeline", "bypass_record_winning",
	"payload_corpus_search", "payload_corpus_get", "payload_corpus_wordlists",
	"http_request", "session_login", "http_probe", "diff_responses", "api_contract", "auth_request", "oast_token", "oast_poll",
	"js_audit", "sast_scan", "code_trace", "cpg_scan_taint_paths", "cpg_extract_semantic_slice",
	"web_rscan", "web_crawl_spa", "web_crawl_state_graph", "web_test_auth_matrix", "web_audit_jwt", "web_audit_protocol",
	"web_burp_status", "web_burp_proxy_history", "web_burp_send_repeater", "web_burp_verify_issue", "web_burp_generate_collaborator", "web_burp_poll_collaborator",
	"bounty_validate_target", "bounty_get_audit_log", "report_generate_bounty_submission",
	"save_script", "run_script", "read_output", "host_tools",
	"search_all_worker_traces", "get_worker_trace", "node_detail",
	"kb_search", "kb_get", "kb_mark_used", "kb_record", "search_experience",
	"save_evidence", "list_artifacts", "evidence_check", "view_image", "net_context",
	"target_version_recon", "patch_resolve_upstream_diff", "patch_draft_exploits", "patch_execute_loop",
}

// RegisteredSpecialistsOrdered returns canonical non-general specialist profiles
// in deterministic priority order for routing, catalog seeding, and schema rendering.
func RegisteredSpecialistsOrdered() []SpecialistProfile {
	out := make([]SpecialistProfile, len(compiledOrderedSpecialists))
	for i, sp := range compiledOrderedSpecialists {
		out[i] = cloneSpecialistProfile(sp)
	}
	return out
}

// SpecialistAgentKeys returns all specialized worker agent keys (excluding base "worker")
// derived from RegisteredSpecialistsOrdered().
func SpecialistAgentKeys() []string {
	return append([]string(nil), compiledSpecialistAgentKeys...)
}

// IsWorkerAgentKey returns true for base "worker" and any registered specialist worker_* key.
func IsWorkerAgentKey(agentKey string) bool {
	return compiledWorkerAgentKeySet[agentKey]
}

// FormatSpecialistSchemaDescription builds the dynamic add_intent specialist enum summary.
func FormatSpecialistSchemaDescription() string {
	var parts []string
	for _, sp := range compiledOrderedSpecialists {
		parts = append(parts, string(sp.Role))
	}
	parts = append(parts, string(RoleGeneral))
	return "[可选] 指定执行本意图的 CRS 专家角色：" + strings.Join(parts, " | ") + "。留空则由系统智能启发式自动路由。"
}

// BuiltinSpecialistPromptSeeds returns the map of worker_* agent keys to default prompt templates.
func BuiltinSpecialistPromptSeeds() map[string]string {
	out := make(map[string]string, len(compiledOrderedSpecialists))
	for _, sp := range compiledOrderedSpecialists {
		out[sp.AgentKey] = sp.DefaultTmpl
	}
	return out
}

type kwMatchMode uint8

const (
	kwNonASCII kwMatchMode = iota
	kwPhrase
	kwShortWord
	kwLongWord
)

type compiledKeywordRule struct {
	kw   string
	mode kwMatchMode
}

type compiledRoleScorer struct {
	role  SpecialistRole
	rules []compiledKeywordRule
}

var (
	compiledOrderedSpecialists  []SpecialistProfile
	compiledSpecialistByRole    map[SpecialistRole]SpecialistProfile
	compiledSpecialistAgentKeys []string
	compiledWorkerAgentKeySet   map[string]bool
	compiledSpecialistScorers   []compiledRoleScorer
)

func init() {
	catalog := buildSpecialistsCatalog()
	compiledSpecialistByRole = catalog

	order := []SpecialistRole{
		RoleRecon,
		RoleStaticResearch,
		RoleFuzzer,
		RoleDebuggerTriage,
		RoleBypassSpecialist,
		RolePayloadCrafter,
		RoleChaining,
		RoleExtensionAuditor,
		RoleExploitArchitect,
	}
	compiledOrderedSpecialists = make([]SpecialistProfile, 0, len(order))
	compiledSpecialistAgentKeys = make([]string, 0, len(order))
	compiledWorkerAgentKeySet = make(map[string]bool, len(order)+1)
	compiledWorkerAgentKeySet["worker"] = true

	for _, r := range order {
		if sp, ok := catalog[r]; ok {
			compiledOrderedSpecialists = append(compiledOrderedSpecialists, sp)
			compiledSpecialistAgentKeys = append(compiledSpecialistAgentKeys, sp.AgentKey)
			compiledWorkerAgentKeySet[sp.AgentKey] = true
		}
	}

	scorerOrder := []SpecialistRole{
		RoleFuzzer,
		RoleDebuggerTriage,
		RoleBypassSpecialist,
		RolePayloadCrafter,
		RoleChaining,
		RoleExtensionAuditor,
		RoleExploitArchitect,
		RoleStaticResearch,
		RoleRecon,
	}
	compiledSpecialistScorers = make([]compiledRoleScorer, 0, len(scorerOrder))
	for _, role := range scorerOrder {
		prof := catalog[role]
		rules := make([]compiledKeywordRule, 0, len(prof.Keywords))
		for _, rawKW := range prof.Keywords {
			kw := strings.ToLower(rawKW)
			if kw == "" {
				continue
			}
			rules = append(rules, compileKeywordRule(kw))
		}
		compiledSpecialistScorers = append(compiledSpecialistScorers, compiledRoleScorer{
			role:  role,
			rules: rules,
		})
	}
}

func compileKeywordRule(kw string) compiledKeywordRule {
	isASCII := true
	for i := 0; i < len(kw); i++ {
		if kw[i] >= 128 {
			isASCII = false
			break
		}
	}
	if !isASCII {
		return compiledKeywordRule{kw: kw, mode: kwNonASCII}
	}
	if strings.ContainsAny(kw, " _-") {
		return compiledKeywordRule{kw: kw, mode: kwPhrase}
	}
	if len(kw) <= 4 {
		return compiledKeywordRule{kw: kw, mode: kwShortWord}
	}
	return compiledKeywordRule{kw: kw, mode: kwLongWord}
}

func cloneSpecialistProfile(sp SpecialistProfile) SpecialistProfile {
	cp := sp
	if sp.Keywords != nil {
		cp.Keywords = append([]string(nil), sp.Keywords...)
	}
	if sp.AllowedToolNames != nil {
		cp.AllowedToolNames = append([]string(nil), sp.AllowedToolNames...)
	}
	return cp
}

// ResolveSpecialist determines which specialist persona should handle an intent.
// Precedence:
//  1. Explicit "specialist" string in intent.Payload JSON.
//  2. Heuristic keyword matching via pre-compiled scorers on the intent summary and payload text.
//  3. Default to RoleGeneral.
func ResolveSpecialist(intent *db.Node) SpecialistRole {
	if intent == nil || len(intent.Payload) == 0 {
		return RoleGeneral
	}

	var payload map[string]any
	if err := json.Unmarshal(intent.Payload, &payload); err == nil {
		// 1. Explicit specialist assignment
		if spec, ok := payload["specialist"].(string); ok && spec != "" {
			switch SpecialistRole(strings.ToLower(strings.TrimSpace(spec))) {
			case RoleRecon:
				return RoleRecon
			case RoleStaticResearch:
				return RoleStaticResearch
			case RoleFuzzer:
				return RoleFuzzer
			case RoleDebuggerTriage:
				return RoleDebuggerTriage
			case RoleBypassSpecialist:
				return RoleBypassSpecialist
			case RolePayloadCrafter:
				return RolePayloadCrafter
			case RoleChaining:
				return RoleChaining
			case RoleExtensionAuditor:
				return RoleExtensionAuditor
			case RoleExploitArchitect:
				return RoleExploitArchitect
			case RoleGeneral:
				return RoleGeneral
			}
		}

		// 2. Bilingual multi-field keyword heuristic classification using pre-compiled scorers
		var textParts [5]string
		nParts := 0
		for _, field := range []string{"summary", "hypothesis", "success_criteria", "dimension", "goal"} {
			if s, ok := payload[field].(string); ok && strings.TrimSpace(s) != "" {
				textParts[nParts] = s
				nParts++
			}
		}
		if nParts == 0 {
			return RoleGeneral
		}
		summaryLower := strings.ToLower(strings.Join(textParts[:nParts], " "))

		bestRole := RoleGeneral
		maxScore := 0
		for _, scorer := range compiledSpecialistScorers {
			score := 0
			for _, rule := range scorer.rules {
				score += scoreCompiledKeyword(summaryLower, rule)
			}
			if score > maxScore {
				maxScore = score
				bestRole = scorer.role
			}
		}
		if maxScore > 0 {
			return bestRole
		}
	}

	return RoleGeneral
}

func isASCIIWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
}

func containsWordBounded(text, kw string) bool {
	off := 0
	for {
		idx := strings.Index(text[off:], kw)
		if idx < 0 {
			return false
		}
		start := off + idx
		end := start + len(kw)
		leftOK := start == 0 || !isASCIIWordByte(text[start-1])
		rightOK := end == len(text) || !isASCIIWordByte(text[end])
		if leftOK && rightOK {
			return true
		}
		off = start + 1
	}
}

func scoreCompiledKeyword(summaryLower string, rule compiledKeywordRule) int {
	switch rule.mode {
	case kwNonASCII:
		if strings.Contains(summaryLower, rule.kw) {
			return 2
		}
		return 0
	case kwPhrase:
		if strings.Contains(summaryLower, rule.kw) {
			return 3
		}
		return 0
	case kwShortWord:
		if containsWordBounded(summaryLower, rule.kw) {
			return 1
		}
		return 0
	default:
		if containsWordBounded(summaryLower, rule.kw) {
			return 2
		}
		if strings.Contains(summaryLower, rule.kw) {
			return 1
		}
		return 0
	}
}

func scoreSpecialistKeyword(summaryLower, kw string) int {
	if kw == "" {
		return 0
	}
	return scoreCompiledKeyword(summaryLower, compileKeywordRule(strings.ToLower(kw)))
}

// SpecialistSystem renders the complete system prompt for a specialized worker.
func SpecialistSystem(role SpecialistRole, proxyAddr, caCert, dataDir, runDir string) string {
	return SpecialistSystemWith(role, proxyAddr, caCert, dataDir, runDir, ProfilePrompt{})
}

// SpecialistSystemWith renders the complete system prompt for a specialized worker with an optional profile prompt overlay.
func SpecialistSystemWith(role SpecialistRole, proxyAddr, caCert, dataDir, runDir string, pp ProfilePrompt) string {
	profile, ok := compiledSpecialistByRole[role]
	if !ok {
		profile = compiledSpecialistByRole[RoleGeneral]
	}

	out, _ := RuntimeSystem(profile.AgentKey, profile.DefaultTmpl, WorkerVars{
		ProxyAddr:  proxyAddr,
		WorkerName: profile.Name,
		DataDir:    dataDir,
		Now:        nowStr(),
	}, pp, WorkerTailOptions(proxyAddr, caCert, runDir))
	return out
}

// SpecialistSystemFor renders the task-aware complete system prompt for a specialized worker.
func SpecialistSystemFor(taskID int64, role SpecialistRole, proxyAddr, caCert, dataDir, runDir string, pp ProfilePrompt, surfaces ...string) string {
	profile, ok := compiledSpecialistByRole[role]
	if !ok {
		profile = compiledSpecialistByRole[RoleGeneral]
	}

	out, _ := RuntimeSystem(profile.AgentKey, profile.DefaultTmpl, WorkerVars{
		ProxyAddr:  proxyAddr,
		WorkerName: profile.Name,
		DataDir:    dataDir,
		Now:        nowStr(),
	}, pp, WorkerTailOptionsFor(taskID, proxyAddr, caCert, runDir, surfaces...))
	return out
}
