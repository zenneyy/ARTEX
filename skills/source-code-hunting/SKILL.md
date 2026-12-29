---
name: source-code-hunting
description: 拿到目标源码/仓库（白盒或泄露源码）做代码审计时调用——危险 sink 定位、框架模式识别、git 历史挖掘、依赖 CVE、semgrep/gitleaks 用法与从代码到可利用性的验证路径。
tags:
  cwe: [CWE-89, CWE-78, CWE-502, CWE-22, CWE-798, CWE-287]
  attack: [T1552.001, T1213]
  class: [whitebox, code-audit, sast, secrets]
---

# 深度白盒源码审计与代码属性图（CPG）污点分析方法论

## 1. 源码审计三阶段飞轮

白盒代码审计的核心是从庞大的代码库中迅速分离出**可达（Reachable）且受控（Controllable）**的污点传播路径：

```
[仓库全貌与攻击面测绘] → [AST / Tree-Sitter 污点追踪] → [框架特性与安全边界审计] → [代码到 PoC 闭环验证]
```

### 1.1 初始三分钟极速测绘（比逐行读快 10 倍）
1. **识别语言与架构边界**：
   - 依赖清单：`pom.xml` (Java/Maven), `go.mod` (Go), `package.json` (Node.js), `requirements.txt` / `Pipfile` (Python), `composer.json` (PHP)。
   - 路由入口：Controller、Router 定义文件、API Blueprint。
2. **凭据与硬编码机密扫描**：
   ```bash
   gitleaks detect --source . -v --report-format json -r gitleaks_report.json
   semgrep --config "p/secrets" --json -o secrets_semgrep.json .
   ```
3. **Git 历史提交挖掘（Revoked Secrets in History）**：
   - 寻找已被开发者“删除”但在提交历史中持久存在的密钥：
     ```bash
     git log -p -S "BEGIN PRIVATE KEY" -- .
     git log -p -S "AKIA" -- .
     git log --all --full-history -- "*.env" "*.pem"
     ```

---

## 2. 基于代码属性图（CPG）与 Tree-Sitter 的污点分析

静态分析的核心是追踪数据流：$$\text{Source (输入源)} \xrightarrow{\text{Data Flow (传播路径)}} \text{Sanitizer / Guard (过滤校验)} \xrightarrow{\text{Sink (危险函数)}}$$

### 2.1 跨语言核心 Source / Sink 矩阵
| 漏洞类别 | 污点 Source（不可信输入源） | 典型防御 Sanitizer | 危险 Sink（敏感执行调用点） |
|---|---|---|---|
| **SQL 注入** | `@RequestParam`, `c.Query()`, `req.body.*`, `request.GET[]` | 参数化查询 (`?`, `:param`), ORM 强绑定 | `Statement.execute()`, `db.Raw()`, `cursor.execute(f"...")`, `whereRaw()` |
| **命令注入** | HTTP 请求参数、上传文件名、消息队列内容 | 严格枚举白名单、参数数组传参 | `Runtime.getRuntime().exec()`, `ProcessBuilder`, `exec.Command()`, `os.system()` |
| **代码/模板注入** | 用户可控的模板字符串、公式输入 | `SimpleEvaluationContext`, 禁用模板内反射 | `ExpressionParser.parseExpression()`, `eval()`, `render_template_string()` |
| **反序列化 RCE** | Base64 编码的 Cookie、二进制数据流、请求体 JSON | 允许类白名单、禁止动态类型推断 | `ObjectInputStream.readObject()`, `JSON.parseObject(,Feature.SupportNonPublicAttribute)`, `pickle.loads()` |
| **SSRF** | Webhook URL 参数、图片导入链接、抓取地址 | 内部 IP 黑名单 (防 DNS 重绑定), 仅限特定域名 | `http.Get()`, `requests.get()`, `new URL().openStream()`, `curl_exec()` |
| **路径穿越** | 下载文件名、解压路径、静态资源路由参数 | `Path.normalize()`, 严格校验前缀 | `new FileInputStream()`, `os.Open()`, `sendFile()`, `readfile()` |

### 2.2 Tree-Sitter 语法模式匹配示例
在 ARTEX 引擎中，编写精确的 Tree-Sitter S-Expression 定位不受控的危险调用：
```lisp
;; 匹配直接拼接字符串给 exec.Command 的 Go 代码
(call_expression
  function: (selector_expression
    operand: (identifier) @pkg (#eq? @pkg "exec")
    field: (field_identifier) @fn (#eq? @fn "Command"))
  arguments: (argument_list
    (binary_expression
      operator: "+"
      left: (_)
      right: (_)) @tainted_arg))
```

---

## 3. 主流框架深度安全蓝图

### 3.1 Java & Spring Boot 生态
1. **SpEL 表达式注入**：
   - 审计目标：`SpelExpressionParser.parseExpression(userInput)`。
   - 漏洞触发点：若上下文使用的是 `StandardEvaluationContext`，输入 `T(java.lang.Runtime).getRuntime().exec(...)` 可直接执行系统命令；仅使用 `SimpleEvaluationContext` 时安全。
2. **批量赋值 / 属性覆盖（Mass Assignment）**：
   - `@ModelAttribute` 或 `@RequestBody` 实体类中若包含 `isAdmin`、`roleId`、`tenantId` 属性且未配置 `@InitBinder` 黑名单，用户可通过在 JSON/Form 中传参直接提权。
3. **Spring Security 过滤器链放行缺陷**：
   - 检查 `SecurityConfig.java`：`/admin/**` 与 `/admin/` 的尾斜杠差异，或使用 `AntPathMatcher` 与后端控制器路由不一致导致的鉴权绕过。
4. **Spring Boot Actuator 未授权暴露**：
   - 重点检索 `management.endpoints.web.exposure.include=*`：
     - `/actuator/env`：环境变量提取（含解密的数据库密码、AK/SK）。
     - `/actuator/heapdump`：导出 JVM 内存堆转储，使用 `jhat` 或 MAT 分析敏感会话与密码。

### 3.2 Go (Gin / Fiber / 原生 HTTP)
1. **Goroutine 并发数据竞争（Data Races）**：
   - 在并发 Goroutine 中直接传递或修改 `*gin.Context`，导致请求上下文串号与变量脏读。
2. **默认 HTTP Client 重定向 SSRF**：
   - Go 原生 `http.Client` 默认自动跟随 10 次重定向。即使初次请求校验了内网 IP，目标若 302 跳转至 `http://169.254.169.254` 仍会引发元数据读取。
3. **Loop Variable 内存别名悬垂**：
   - Go 1.22 之前循环迭代变量共用内存地址：在循环内部启动 `go func() { use(val) }()` 导致并发引用同一变量。

### 3.3 Python (Django / FastAPI / Flask)
1. **Django ORM 注入**：
   - 审计 `extra(select={...})`、`raw("SELECT ... %s" % var)`，变量未通过参数元组传递。
2. **Pickle / PyYAML 动态加载**：
   - `yaml.load(stream, Loader=yaml.Loader)`（非 `SafeLoader`）反序列化任意 Python 对象。
3. **FastAPI `Depends()` 依赖越权**：
   - 路由装饰器未正确挂载全局鉴权依赖，仅依靠子函数的局部校验，导致未绑定用户上下文的接口裸奔。

### 3.4 Node.js (Express / Nest.js)
1. **原型链污染（Prototype Pollution）**：
   - 审计深拷贝或对象合并函数（如 `deepMerge`, `cloneDeep`），未对 `__proto__`, `constructor.prototype` 属性进行防护。
2. **NoSQL / MongoDB 注入**：
   - Express 的 `body-parser` 默认支持将 `{"username": {"$gt": ""}}` 解析为对象。若直接传入 `User.find(req.body)`，攻击者可直接绕过密码比对。

---

## 4. 从代码缺陷到确定性 PoC 闭环

审计发现潜在代码脆弱点后，必须完成“入口可达性”与“参数可控性”双重验证：

```
[确认 Controller 路由与前置 Filter] → [构造符合参数校验的 HTTP 请求] → [调用 http_request 发起实测] → [提取响应断言]
```

1. **入口可达性校验**：
   - 检查 Controller 类上的 `@RequestMapping` 与方法上的 `@PostMapping` 组合出完整 URI。
   - 检查前置中间件/拦截器（Interceptors）是否要求特定 Header（如 `X-Api-Key`）或特定 Session 状态。
2. **利用 ARTEX 生成验证脚本**：
   - 调用 `poc_scaffold` 将代码分析推导出的参数结构转换为确定性验证脚本。
   - 执行脚本并断言输出，将代码段与回显证据共同绑定至 Fact 实体。

---

## 5. 审计红线与证据质量标准

- **代码与回显双绑定**：提交的高危或严重级别漏洞报告，必须同时附带**源代码精确行号定位**与**线上/本地模拟环境的实际网络交互回显日志**。
- **按授权档位验证**：遵循 `exploitation_mode` 与 `PostExPosture`，通过确定性差异/OOB/无害执行或授权可读文件证明可达性与影响（不固定死板限于 `SLEEP(5)` 或 `robots.txt`），同时严禁破坏业务或删除数据表。

## 6. ARTEX 可执行工具路由（Closed-Loop Binding）

- **工程测绘与 AST 切片**：拿到源码后先调 `repo_map`、`sast_scan`、`taint_spec`、`code_trace` 建立入口→Sink 地图，并调用 `cpg_build_whole_program_graph`、`cpg_find_interprocedural_taint`、`cpg_extract_semantic_slice` 与 `cpg_generate_vulnerability_hypotheses` 完成跨过程 Tree-Sitter 污点追踪；前端 JS/TS 或小程序源码配合 `js_audit` 与 `miniapp_unpack`/`miniapp_audit`。
- **供应链、IaC 与二进制辅助**：组件漏洞匹配调 `search_vulns` / `get_vuln` / `get_poc`；容器/IaC 配置风险调 `hexstrike_cloud_iac_trivy`；Native 共享库或编译产物调 `hexstrike_binary_forensics`（`checksec`/`binwalk`/`radare2`）。
- **补丁验证与双准则闭环**：需要验证或修复时走 `build_ingest_project` -> `remediation_synthesize_patch` -> `remediation_verify_dual_criteria` -> `vfs_begin_transaction`/`vfs_stage_patch`/`remediation_benchmark_patch`；已验证链路通过 `record_primitive` 与 `resolve_exploit_chains` 纳入利用图。
