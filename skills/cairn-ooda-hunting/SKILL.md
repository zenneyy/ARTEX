---
name: cairn-ooda-hunting
description: Cairn 级自主持续 0-Day 挖掘工作流：基于 OODA（Observe-Orient-Decide-Act）持续变异循环，挖掘未知逻辑缺陷、未授权状态越界、内存/解析异常与全攻击链突破。
tags:
  cwe: [CWE-284, CWE-639, CWE-841, CWE-20, CWE-119]
  attack: [T1190, T1203, T1212]
  class: [0day, ooda, mutation-fuzz, logic-flaws, exploit-chain]
---

# Cairn 自主持续 0-Day 挖掘方法论

## 核心法则：严禁浅尝辄止，闭环 OODA 循环

标准扫描器（Nuclei、Sqlmap）只对已公开特征生效。真实未知 0-Day 与业务逻辑漏洞必须通过**持续状态探索与输入变异**发现。

```
[Observe 观察回显] → [Orient 结构与差分] → [Decide 形成假设] → [Act 靶向变异]
        ▲                                                          │
        └─────────────────── [持续循环迭代，直至攻破] ─────────────────┘
```

---

## 阶段一：Observe（全端点与全字段测绘）
1. 使用 `api_contract` 提取目标全部隐藏端点、参数名称与鉴权定义（OpenAPI/Swagger/GraphQL）。
2. 使用 `http_request` 对每个核心端点发送标准请求，捕获基线响应：
   - HTTP 状态码
   - 响应正文长度与关键结构
   - 响应头信息（Set-Cookie、CORS、Server、X-Powered-By）
   - 往返耗时（毫秒级基准）

---

## 阶段二：Orient（差分推断与信任边界分析）
1. **身份差分测试（挖掘 IDOR 与垂直越权）**：
   - 使用 `http_request(session="admin")` 与 `http_request(session="user")` 分别获取两个会话。
   - 使用 `diff_responses` 对比同一接口在不同身份下的回显：
     * 若普通用户回显包含管理字段、敏感数据或操作成功，判定存在越权。
2. **状态机与方法枚举**：
   - 对 405/403 接口枚举 POST、PUT、DELETE、PATCH 等方法。
   - 测试直接调用业务跳步接口（如未完成第一步直接调用激活/审核接口）。

---

## 阶段三：Decide（0-Day 漏洞假设构建）
针对观察到的异常线索，构建单点技术假设：
- 假设 A：`id` 参数传入负数、大整数或数组时，后端 ORM 抛出未处理异常。
- 假设 B：`redirect_url` 传入换行符 `%0d%0a` 或双重 URL 编码绕过主机名白名单。
- 假设 C：JSON 字段支持注入未公开属性（如 `"role": "admin"`, `"is_verified": true`）。

---

## 阶段四：Act（靶向变异与 PoC 闭环验证）
1. **参数变异**：
   - 调用 `fuzz_param` 对可疑参数注入边界载荷（长字符串、特殊符号跳出、空字节 `%00`、格式化字符串）。
   - 监测状态码突变（如 200 变为 500/502）、正文长度显著变化或堆栈信息回显。
2. **PoC 自动化构建与验证**：
   - 发现确认的异常或越权行为后，调用 `poc_scaffold` 生成 Python 验证脚本。
   - 使用 `Bash` 运行 PoC 脚本，验证触发结果是否稳定可复现。
3. **利用链与 CRS 全栈升级**：
   - 拿到只读或低阶原语后，通过 `record_primitive` 登记能力原语，用 `blackboard_get_state` / `blackboard_bridge_chains` / `blackboard_promote_chain` 与 `resolve_exploit_chains` 构建跨原语升级链，并调用 `forge_verify_chain_pov`（或 `validate_finding`）完成可复现因果链验证。
   - **API / 源码 / 二进制 CRS 管道衔接**：API 表面走 `api_ingest_surface` -> `api_synthesize_viable_harness` -> `api_fuzz_start_daemon`；源码/二进制资产按需接力 `cpg_build_whole_program_graph` -> `cpg_find_interprocedural_taint` -> `forge_concolic_solve_path` -> `build_synthesize_viable_harness` -> `fuzz_*` -> `debugger_triage_binary` -> `forge_*` -> `sandbox_verify_deterministic_pov`（10x）-> `remediation_verify_dual_criteria`，并配合 `hexstrike_*` 扩展侦察面。

---

## `ExploitationMode` 分层深度与授权边界
- 严格在 `task_scope`、`company_scope` 与 `ProgramProfile` 范围内操作，严禁越出授权资产或破坏无关第三方租户。
- **`dry_run`**：严格只读观察与基线对比，禁止写入、状态变更竞态与后渗透横向扩展。
- **`non_destructive`**：执行全深度多记录读取（`>= 10` 条去重记录或全量分页）、完整身份权限矩阵、自建测试对象写回读并清理、以及无害多跳利用链验证（`forge_verify_chain_pov`）。
- **`maximum_destructive`**：在完整 `non_destructive` 深度之上，通过 `post_exploit_handoff` 与 `forge_verify_chain_pov` 推进完整跨平面凭证升级、状态机篡改与后渗透串联实证，严禁不可逆销毁宿主或未授权生产库。
