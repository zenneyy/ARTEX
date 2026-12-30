---
name: zero-day-research
description: 要做补丁差分、堆栈/错误分析、协议 fuzz 或从行为异常推到 0day 时调用——假设驱动的研究路径、补丁比对方法、最小复现与影响面扩大。
tags:
  cwe: [CWE-20, CWE-787, CWE-125, CWE-416]
  attack: [T1203, T1211]
  class: [0day, patch-diff, fuzzing, research]
---

# 0-Day & N-Day 漏洞前沿挖掘与补丁差分方法论

## 1. 假设驱动的研究循环（Research Loop）

0-day 挖掘不是无目的的盲目扫描，必须建立在严密的逻辑推演与假设驱动之上：

```
[行为异常 / 补丁增量] → [形式化漏洞假设] → [确定性最小验证] → [根因与影响面评估] → [闭环沉淀 Fact]
```

### 1.1 假设公式规范
每条假设必须能够清晰表述为一个自包含的三元组：
$$\text{Hypothesis} = \langle \text{Trigger Precondition}, \text{Faulty State / Invariant Violation}, \text{Exploitable Consequence} \rangle$$
- *示例*：“在调用 `/api/v2/parse` 时，向 `Content-Type` 注入多重分号与编码畸形，解析器在处理边界长度计算时发生无符号整数下溢，导致分配过小堆块并引发堆越界写入。”
- 每条假设必须在验证后标记为 `CONFIRMED`、`REFUTED` 或 `INCONCLUSIVE`，严禁在无证据前提下凭空推论。

---

## 2. 补丁差分（Patch Diffing）与不完全修复挖掘

补丁比对是发现衍生 0-day 与深入理解安全边界最迅速的途径。

### 2.1 源码级差分分析
1. **获取精确差异**：
   ```bash
   git diff v1.4.2..v1.4.3 -- "*.c" "*.cpp" "*.go" "*.java" > security_patch.diff
   ```
2. **利用 ARTEX `patch_diff` 工具**：
   - 提取增量守卫条件（Guards）与敏感 Sink（执行点、内存写入点、权限校验点）。
   - 过滤无关变更：剔除注释、格式缩进重排、日志输出等噪音。
3. **寻找不完全修复（Incomplete Fixes）**：
   - **外围拦截而内核未修**：厂商仅在前端控制器（Controller）增加了参数黑名单，而后端服务层（Service）或内部 RPC 接口依然存在脆弱逻辑。
   - **编码转换顺序颠倒**：先执行安全过滤，再执行 URL 解码或 HTML 实体转义（二次解码漏洞）。
   - **多路径遗漏**：仅修复了主业务路由，未修备用路由、旧版本兼容端点或批处理接口。

### 2.2 二进制级差分（Binary Patch Diffing）
当没有源码仅有二进制文件或动态库时：
1. **符号与结构对比**：
   - 使用 `radiff2 -C bin_old bin_new` 快速列出发生修改的函数清单。
   - 使用 Ghidra Version Tracking 或 BinDiff 对比控制流图（CFG）的拓扑结构变动。
2. **定位关键汇编变动**：
   - 关注新增的 `cmp` / `test` 指令与条件跳转（`jz`、`jnz`、`jb`）。
   - 关注指针解引用前的判空检查（`test reg, reg`）。
   - 关注内存拷贝（`memcpy`、`memmove`、`strcpy`）前长度计算的边界保护。

---

## 3. 解析差异与状态机异常（Parser Differentials）

现代系统通常由反向代理、WAF、API 网关和后端服务多层级联组成。各层解析规范的细微差异是高价值逻辑漏洞的温床：

### 3.1 HTTP 协议解析差异
- **请求走私（Request Smuggling）**：
  - `CL-TE` 差异：前端依据 `Content-Length` 处理，后端依据 `Transfer-Encoding: chunked` 解析。
  - `TE-CL` 差异：前端依据 `Transfer-Encoding` 处理，后端按 `Content-Length` 读取。
  - `HTTP/2` 降级走私：前端 H2 接收请求，向后端转发转换为 H1.1 时由于头字段注入换行符（CRLF）造成请求走私。
- **URL 与路径规整化差异**：
  - 反向代理将 `/admin/..;/secret` 视为访问根路径，而后端 Spring Boot 视为访问 `/admin/secret` 并跳过网关鉴权。
  - 尾部斜杠、分号截断（`path;param=1`）、URL 双重编码（`%252e`）。

### 3.2 数据序列化解析差异
- **JSON 解析歧义**：
  - 重复键覆盖差异：前端取第一个键，后端取最后一个键，引发鉴权欺骗。
  - 字符转义差异：未正确解析 Unicode 转义序列（`\u002e`）导致过滤器绕过。
- **XML / YAML 规范差异**：
  - 实体扩展解析限制绕过（XXE）。
  - YAML 解析器类型推断漏洞（特定前缀识别为对象实例化）。

---

## 4. 定向 Fuzzing 与 Harness 脚手架

### 4.1 种子语料库构建（Corpus Engineering）
- 提取生产或历史正常流量中捕获的数据包作为基准种子。
- 语料极小化：使用 `afl-tmin` 或 `llvm-profdata` 剔除冗余请求，保留覆盖率最高的最小子集。

### 4.2 内存漏洞 Harness 构建规范
针对 C/C++/Rust 二进制或特定动态库，构建高性能内存模糊测试目标：
1. **编译插桩与 Sanitizer 矩阵**：
   ```bash
   clang -fsanitize=address,undefined -g -O1 -fno-omit-frame-pointer harness.c -o fuzzer
   ```
   - **ASan (AddressSanitizer)**：检测越界读写（OOB）、释放后使用（UAF）、双重释放（Double Free）。
   - **UBSan (UndefinedBehaviorSanitizer)**：检测有符号整数溢出、移位越界、空指针解引用。
   - **MSan (MemorySanitizer)**：检测未初始化内存读取。
2. **输入注入与持续运行**：
   - 采用持久化模式（Persistent Mode）减少进程创建开销。
   - 避免在 Harness 内部执行磁盘写或网络 I/O，全部转为内存缓冲区操作。

---

## 5. 崩溃分类与可利用性研判（Crash Triage）

一旦捕获崩溃或异常，必须运行判决引擎区分缺陷的可利用等级：

| 崩溃类型 / 异常特征 | 触发机理 | 可利用性等级 |
|---|---|---|
| **Write-What-Where** | 写入任意或受控地址的内存指令触发异常 | **Critical (RCE 级别)**：可覆盖函数指针或返回地址 |
| **Use-After-Free (UAF)** | 访问已释放堆块，且随后发生重分配 | **Critical / High**：可控内存重布局与虚表劫持 |
| **Out-of-Bounds Read (OOB Read)** | 越界读取邻近内存并在响应中反射 | **High (信息泄露)**：用于绕过 ASLR/PIE |
| **NULL Pointer Dereference** | 解引用零地址触发 SIGSEGV | **Low / Medium (DoS)**：绝大多数现代 OS 保护零页，仅限服务崩溃 |
| **Stack Overflow (Recursion)** | 无限递归爆栈 | **Low (DoS)**：无内存覆盖利用价值 |
| **Logic Exception / 500 Error** | 框架未捕获异常抛出全堆栈 | **Info / Medium**：代码结构与参数信息泄露 |

---

## 6. 报告标准与 `ExploitationMode` 分层验证原则

1. **确定性证据**：
   - 内存漏洞必须提供崩溃现场详细信息（ASan 堆栈报告、寄存器快照、最小触发 Payload 二进制文件、`debugger_triage_binary` + `cpg_analyze_root_cause` 根因切片与 `sandbox_verify_deterministic_pov` 10x 稳定性收据）。
   - 逻辑/API 漏洞必须提供对比维度的基准与攻击请求响应对，以及签名验证标记（`validate:` / `povverify:`）。
2. **`ExploitationMode` 分层授权深度（严守 `task_scope` 与 `ProgramProfile`）**：
   - **`dry_run`**：严格只读静态分析、CPG 污点检索、Gadget/符号审计与非侵入性观察，不执行破坏性/状态变更 payload。
   - **`non_destructive`**：在可控范围内执行深度多记录提取、自建测试对象写回读、LibFuzzer/ASan 崩溃复现、10x 确定性 PoV 校验（`sandbox_verify_deterministic_pov`）与多跳非破坏性链式验证（`forge_verify_chain_pov`）。
   - **`maximum_destructive`**：在完全授权靶场或 `maximum_destructive` 下，从 Crash/泄漏原语推进完整多 Gadget ROP/堆布局构造（`forge_find_gadgets` -> `forge_model_heap_layout` -> `forge_solve_constraints` -> `forge_synthesize_pov`）、后渗透串联（`post_exploit_handoff`）与全链路 PoV 实证，随后走双准则补丁修复验证（`remediation_*`）。
   - 验证脚本需封装为独立、自包含且零依赖的 PoC。

## 7. ARTEX 可执行工具路由（Live CRS Closed-Loop Binding）

- **静态 CPG 与跨函数假设生成**：源码/补丁差分调用 `patch_diff`、`cpg_build_whole_program_graph` -> `cpg_find_interprocedural_taint`（导出 `--target-sinks-json`）-> `cpg_scan_taint_paths` / `cpg_extract_semantic_slice` / `cpg_generate_vulnerability_hypotheses`；无源码二进制先调 `hexstrike_binary_forensics`（`checksec`/`radare2`/`binwalk`）与 `build_extract_api_signatures`。
- **闭环编译、混合模糊测试与符号求解**：
  - Native C/C++/Rust：`build_ingest_project` -> `build_synthesize_viable_harness`（双编译 LibFuzzer + CMPLog）-> `fuzz_build_sanitizer_matrix`（ASan/MSan/UBSan）-> `fuzz_extract_dictionary` / `fuzz_generate_grammar_corpus` -> `fuzz_start_daemon` / `fuzz_start_protocol_daemon`；遇平台期基于 `fuzz_get_coverage_bitmap` 联动 `fuzz_cmp_mutate`、`forge_concolic_solve_path`（`--target-sinks` + `--coverage-bitmap`）与 `fuzz_inject_seed`。
  - JVM / API：`java_synthesize_jazzer_harness` -> `java_run_fuzzer`；HTTP/API 走 `api_ingest_surface` -> `api_synthesize_viable_harness` -> `api_fuzz_start_daemon` -> `api_fuzz_triage_anomaly`，配合 `web_test_race_condition`、`web_audit_protocol`、`diff_responses`。
- **崩溃取证、Exploit Forge 与 10x PoV 闭环**：崩溃经 `fuzz_normalize_trace` -> `fuzz_dedup_crashes` -> `fuzz_triage_crash` -> `debugger_triage_binary` -> `cpg_analyze_root_cause` -> `forge_dissect_binary_crash` 定级后，走 `forge_find_gadgets` + `forge_model_heap_layout` + `forge_solve_constraints` + `forge_synthesize_exploit_layout` + `forge_synthesize_pov` -> `sandbox_verify_deterministic_pov`（10x）实证，并经 `record_primitive` + `resolve_exploit_chains` + `blackboard_promote_chain` + `forge_verify_chain_pov` 打穿全链。
- **双准则自动修复验证（Remediation）**：已确认 PoV 与根因交由 `remediation_synthesize_patch` -> `remediation_differential_fuzz` -> `remediation_benchmark_patch` -> `remediation_verify_dual_criteria` -> `remediation_apply_patch` 完成漏洞消除与回归门禁。
