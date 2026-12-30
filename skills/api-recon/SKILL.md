---
name: api-recon
description: "收集网站 API 接口、前端路由与参数结构时调用该 skill，并衔接 api-fuzz-brain / web-hunter 进行深测。"
tags:
  cwe: [CWE-200, CWE-284, CWE-540]
  attack: [T1595.002, T1592]
  class: [recon, api-surface]
---

# API Recon（前端接口侦察）

在**已授权**前提下，尽可能完整地发现：**后端 API**（路径、方法、参数、响应体）、**前端路由**、**UI 功能触发点**（Tab、弹窗、表格操作等）。

---

## 分工与衔接（Agent 必读）

本 skill 负责 **API / 参数面与前端路由全量侦察**，并按当前任务 `ExploitationMode` 与 ARTEX 活水线衔接深测：
- **`dry_run`**：仅静态提取与只读契约/路由测绘（`api_recon_harvest_static`、`api_contract`、`js_audit`）。
- **`non_destructive`**：结合 `api_recon_spider_mpa`、`api_recon_route_perm_tree`、`web_crawl_spa` / `web_crawl_state_graph`、`api_ingest_surface` 形成完整端点与参数图谱，移交 `api_synthesize_viable_harness` -> `api_fuzz_start_daemon` / `web_test_auth_matrix` / `fuzz_param` 开展多记录/多身份/多跳无害实证。
- **`maximum_destructive`**：在完整接口与权限树测绘后，联动 `api_fuzz_start_daemon`、`post_exploit_handoff` 与 `forge_verify_chain_pov` 打通完整跨端点利用链；源码与二进制资产同步衔接 `cpg_*` -> `forge_concolic_solve_path` -> `build_synthesize_viable_harness` -> `fuzz_*` -> `debugger_triage_binary` -> `forge_*` -> `remediation_*` 与 `hexstrike_*`。

### 职责划分与移交

| 范围 | 本阶段聚焦 | 发现利用信号时的移交 |
|---|---|---|
| **目标** | 枚举 path、method、参数、路由、UI 触发点 | 将高危/可疑端点与参数移交 `api-fuzz-brain` / `web-hunter` / `api-security-testing` |
| **鉴权** | Hook + stub/mock 绕过**客户端**登录门以撑开前端路由 | 若获真实凭据或需测真实越权/认证绕过，移交 `web-hunter` (`auth_matrix`) / `api-security-testing` |
| **运行时** | 无凭据下 hook 接口，用 mock 响应让 SPA 进入登录后壳层 | 需要真实会话动态验证或人工清障时，结合 `web_crawl_spa` / `web_crawl_state_graph` / `request_human_browser_clearance` |

### 无凭据动态分析（Phase 3 默认）

1. 通过 `preload.js` / `runtime_harvest.js` **拦截并 stub** 登录、权限、菜单等 bootstrap 接口；
2. 对业务查询接口返回 **结构正确、业务码成功、数据可为空** 的 mock body；
3. 使前端在无后端或 401 环境下仍能渲染登录后页面，从而触发更多 XHR/fetch/WebSocket；
4. **空数据、空白表格、占位 UI 均属预期**——先录全 outbound 请求，再把发现的接口与参数交给 `api-fuzz-brain` / `web-hunter` 做漏洞验证。

**一句话**：用 mock 撑开前端路由与组件挂载，**优先录全 outbound 请求**；拿到端点与参数矩阵后，移交 `api-fuzz-brain` / `web-hunter` 进行深度测试。

### 流程规范与效率指南

| 常规建议 | 目的与衔接 |
|---|---|
| Phase 1 优先运行 `OUTDIR/harvest_static.py`（或 `js_audit`） | 避免对大 bundle 手工逐条 curl/Read 导致上下文溢出 |
| 在 `OUTDIR/` 内改写模板脚本后再运行 | 保持 `skills/api-recon/scripts/` 原版干净；记录改动到 `CHANGES.md` |
| 同一 grep/命令失败时先查 `tool_logs` 或调整 regex/策略 | 及时切换 `extract_route_map.py` / `runtime_harvest.js` |
| 将 stub mock 与真实后端响应分开标注 | 交接给 `api-fuzz-brain` / `web-hunter` 时避免误把 mock 当真鉴权通过 |
| 覆盖率确认后再声明完整 | 未完成 runtime 或权限树还原时，在 `site_map.json` 标注局限并继续移交 |
| 多样本 diff 推断参数必填/可选 | 结合 Phase 3b 矩阵、Phase 5 diff 与 400 错误反推确认参数约束 |

---

## 两层模型 + 运行模式

| 层 | 产出 | 上限 |
|---|---|---|
| **静态**（JS bundle） | 全量 endpoint 路径、路由草案、组包点字段候选 | 无 HTTP 方法；参数须 Phase 1b；漏掉运行时拼接 URL |
| **运行时**（活会话） | 方法 + body + 响应 + 动态 URL + WS/SSE；多样本 diff 补全参数 | 页面须实际渲染才会发请求；单样本不足以定必填/可选 |

| 运行模式 | 引擎 | 适用 |
|---|---|---|
| **depth** | `runtime_harvest.js`（Puppeteer） | API 清单、METHOD/params/响应体、WS/SSE、可复现批量跑 |
| **coverage** | browser + `preload.js` | 点 Tab/弹窗/表格，功能点覆盖更深 |
| **both** | 先 depth 再 coverage | 最完整，耗时最长 |

**参数方法论**（无通用脚本）：path 用 harvest/正则；参数用 **锚点扩窗 + UI 绑定链 + 多样本 diff + 错误反推**（grep 配方见 [reference.md](reference.md) J 节）。

---

## 完成定义

全部满足方可声称 recon 完成：

- [ ] **静态**：Phase 1 harvest 产出 `api_static.txt`、`routes.txt`、`js/`
- [ ] **运行时**：至少 depth 或 coverage 之一；coverage/both 须 **Hook 生效 + 动态枚举环**
- [ ] **进壳**：访问业务 path 时非 `/login`（注意 hash 路由）
- [ ] **参数**：coverage/both 完成参数触发矩阵 + `param_samples.json`；Phase 5 合并 `params_merged.json`
- [ ] **深度**（若模块页空白）：Phase 4 权限树还原并重跑，直至出现 **module 级 API**（非仅 locale/bootstrap）
- [ ] **交付**：Phase 5 产出齐全（见 Phase 5 产出表）；`insert_assets` 写入服务与端点资产

---

## 脚本与门禁

`scripts/` 仅为参考模板，**禁止**直接跑原版并当最终结果。

**规则**：先读 → 按目标改 → 写入 `OUTDIR`（如 `recon/`）→ 记 `CHANGES.md`；不匹配则按方法论重写，只借结构。

| 门禁 | 何时 | 参考脚本 → OUTDIR 副本 | 常见必改项 |
|---|---|---|---|
| **A（静态）** | Phase 0 后、**第一次**跑 harvest/spider 前 | `harvest_static.py` / `spider_mpa.py` | **多数站点默认 regex 可直接跑**；仅 manifest/方言不匹配时改 endpoint 正则、webpack/Vite `publicPath`、MPA exclude/cookie |
| **B（运行时）** | Phase 2 后、跑 depth/coverage 前 | `runtime_harvest.js` / `preload.js` + `config.json` | Cookie/localStorage 键、neutralize 成功值、stubs、login 正则、api 前缀、hash/history |

**SPA 强制顺序**（不可交换；Phase 编号优先于「先探索再脚本」）：

| 步骤 | 必须 | 禁止 |
|---|---|---|
| Phase 0 完成后 | 下一条 Bash = `python3 OUTDIR/harvest_static.py <URL> OUTDIR` | curl/grep/Read 主 entry `index-*.js`（通常 >500KB） |
| 门禁 A | 复制脚本 → 按需小改 → **立刻运行** | 先手工提取 API 再决定是否 harvest |
| Phase 1 完成前 | `wc -l` 校验产出；404 改 harvest 重试 | 手写 extract 脚本；对未下载 URL 反复 grep |
| Phase 1b 起 | grep 仅 `OUTDIR/js/*.js` | 用主 bundle 代替 harvest |

- ✅ 复制 `harvest_static.py` → （可选）改 regex → **立即运行**
- ❌ curl 主 bundle → grep 多次 → 写临时 extract → 最后才 harvest
- **MPA**：Phase 0 后下一条 Bash = `python3 OUTDIR/spider_mpa.py ...`

---

## 大文件与输出控制

| 建议 | 说明 |
|---|---|
| 大文件处理 | 对体积较大的 `index-*.js` 优先用 `OUTDIR/harvest_static.py` / `js_audit` 批处理或定向切片检索，避免整文件塞满上下文；确需定位签名/加密/路由逻辑时可定向切片读取 |
| grep 输出 | 建议配合 `head` / `-m` 控制输出条数；对话中保留核心 path 与参数摘要 |
| 产物校验 | 用 `wc -l`、`ls \| wc -l` 确认生成文件完整度 |
| 正则探索 | 先小样本试探正则再回填 `OUTDIR/harvest_static.py`，按需迭代直至提取稳定 |
| reference | 配方/模板/排障见 [reference.md](reference.md)，勿重复 inline 全文 |

---

## 执行路线图

```
Phase 0 分类 + OUTDIR
  → 门禁 A → Phase 1 harvest（★ 立刻运行 ★）
  → Phase 1b 参数逆向
  → Phase 2 鉴权三道门 → config.json
  → 门禁 B → Phase 3 运行时 + 参数矩阵
  → Phase 4 权限树（必要时）→ 重跑 Phase 3
  → Phase 5 合并报告 + insert_assets批量插入所有发现的服务、端点api资产，无论如何插入时不允许漏掉已发现的资产
```

按序勾选；**前一项未完成不得进入下一 Phase**。

1. [ ] **Phase 0**：初探 SPA/MPA；创建 `OUTDIR` → [Phase 0](#phase-0--分类)
2. [ ] **门禁 A + Phase 1**：复制脚本 → **立刻** harvest → `wc -l` 校验 → [Phase 1](#phase-1--静态)
3. [ ] **Phase 1b**：锚点扩窗 + 绑定层 → `param_candidates.json` → [Phase 1b](#phase-1b--参数逆向)
4. [ ] **Phase 2**：鉴权三道门 → `config.json` → [Phase 2](#phase-2--鉴权三道门)
5. [ ] **门禁 B**：调整 runtime 脚本 → [Phase 3](#phase-3--运行时)
6. [ ] **Phase 3**：depth / coverage / both；确认进壳；参数触发矩阵 → `param_samples.json`
7. [ ] **Phase 4**（若需要）：权限树 → patch stubs → 重跑 Phase 3 → [Phase 4](#phase-4--权限树还原)
8. [ ] **Phase 5**：合并产出 + 报告 + `insert_assets` → [Phase 5](#phase-5--合并与报告)

---

## Phase 0 — 分类

拉取入口 HTML，**创建 `OUTDIR`**（勿改 skill 内 `scripts/`）：

- **SPA**：空壳 + `<div id=app>` + chunk → Phase 1–5
- **MPA**：SSR + `<form>`、无 endpoint bundle → 门禁 A 后：

```bash
python3 recon/spider_mpa.py <BASE_URL> <OUTDIR> [--cookie "session=..."] [--max 300] [--depth 5] [--exclude "logout|delete|destroy"]
```

产出 `forms.txt`、`links.txt`、`api_inline.txt`。SPA 若 forms ≈ 0 → 切 Phase 1。

---

## Phase 0b — API 契约（先试这个，可能直接省掉 Phase 1）

**先试契约文件，再考虑爬 JS。** 契约（OpenAPI/Swagger/Postman）直接给出「后端支持哪些接口、哪些参数、哪些方法、哪些要鉴权」——比爬虫准、比静态分析快（一次 GET vs 下载全部 chunk）。目标暴露 `/swagger-ui/`、`/api-docs` 时，契约往往**一次就够**。

用 `api_contract` 工具（它会探测常见契约路径并解析出清单）：

```
api_contract(base_url="https://target.example.com")
```

**拿到契约后**：
- 契约里的接口清单 → 直接写入接口清单与 `api_ingest_surface` 种子，加速进入 Phase 1b（参数逆向）与 Phase 4（权限树还原）；
- 契约里的 `auth_required` 标记 → **需要鉴权的那批接口是越权挖掘的核心对象**，单独列出来移交 `api_ingest_surface` -> `api_synthesize_viable_harness` -> `api_fuzz_start_daemon` / `web_test_auth_matrix` 深测；
- **不要因拿到契约而无条件跳过 Phase 1/3**：若目标包含前端 SPA/JS bundle，仍需运行 Phase 1（`api_recon_harvest_static` / `harvest_static.py` / `js_audit`）抓取 `recon/js/*.js`（Phase 4 权限树还原依赖它）并补齐契约未记载的隐藏前端/运行时接口、Next.js/Nuxt chunks 与动态 ES `import()` 路由；仅在纯后端 API、确认无前端 bundle 时才精简前端动态步骤。

**没找到契约很常见**（很多站点不暴露）→ 直接进 Phase 1，不要在这里耗时间。

> 契约是**接口清单，不是漏洞**。拿到清单后移交 `api-fuzz-brain` / `web-hunter` / `vuln-hunting` 做参数校验与漏洞验证。

---

## Phase 1 — 静态

遵守 [脚本与门禁](#脚本与门禁) · [大文件与输出控制](#大文件与输出控制)。

```bash
python3 recon/harvest_static.py <BASE_URL> <OUTDIR>
```

harvest：解析 HTML script → webpack/Vite manifest → 下载全部 lazy chunk → 产出 `js/`、`api_static.txt`、`routes.txt`、`chunkmap.txt`。

```bash
wc -l OUTDIR/api_static.txt OUTDIR/routes.txt
ls OUTDIR/js | wc -l
```

- chunk 数 vs manifest：404 须改 harvest 重试，勿手工 curl 逐个 chunk
- `api_static.txt` 过少 → 放宽 OUTDIR 内 endpoint 正则后重跑（见 reference）

### Phase 1b — 参数逆向

path 来自 Phase 1；参数字段须单独 recon。grep 规则见 [大文件与输出控制](#大文件与输出控制)。

**完成标准**：重要接口能答——字段名、传输位置、类型推断、是否必填、样本值、置信度。

#### 1b.0 — 传输形态

| 形态 | 参数在哪 | 静态优先看 |
|---|---|---|
| REST JSON | body + query | path 锚点旁 `(params\|data\|body)\s*:\s*\{` |
| GraphQL | `variables` | gql 模板、`$page: Int` |
| 传统 form | urlencoded | `<form>`、`FormData` |
| 文件上传 | multipart | `FormData.append` |
| 路径参数 | `/user/:id` | 路由表 + `useParams` / `$route.params` |
| 加密/签名 | 包进 `sign`/`data` | Hook 加密函数入参（[reference.md](reference.md) D 节与 J5 节） |

产出：每接口标注 `transport: query|json|form|graphql|encrypted`。

#### 1b.1 — 锚点扩窗

以已知 path 为锚，扩窗口找组包对象：

```bash
grep -n '"/api/user/list"' OUTDIR/js/*.js | head -20
grep -rhoaE '.{0,120}("/api[^"]+").{0,200}' OUTDIR/js/*.js | head -20
grep -rhoaE '(params|data|body|payload)\s*:\s*\{' OUTDIR/js/*.js | head -20
```

| 包装层 | 参数线索 |
|---|---|
| axios 实例 | `data` / `params` |
| 统一 request | 拦截器注入全局字段 |
| OpenAPI 客户端 | 生成 method 签名 |
| React Query / SWR | hook 第二参数 |
| Vue composable | composable 入参 |

类型残留：`yup`/`zod`/rules、`Form.Item name=`、内嵌 Swagger。

→ `param_candidates.json`：`{ path, fields[], source: "static-callsite", confidence }`

#### 1b.2 — 绑定层

```
Form field → onFinish/handleSubmit → transform → API payload
```

| 绑定源 | 手法 |
|---|---|
| 表单 submit | 跟 submit → transform → API |
| 表格搜索 | `getFieldsValue()` → `params` |
| 路由 | `:id` / `?tab=` |
| 拦截器 | 全局 `tenantId`、分页、sign |
| 枚举 select | `options` → API 枚举值 |

DevTools call stack 从 `fetch`/`XHR.send` 往上追组包函数。

#### 1b.3 — 组包三问（≠ Phase 2 鉴权三门）

| 问 | 要答什么 |
|---|---|
| **组装** | payload 在哪 build、transform 痕迹 |
| **校验** | required、pattern、enum |
| **传输** | path / query / body / multipart / 头 |

拦截器门（Phase 2）顺带读全局注入字段（Authorization、`X-Tenant-Id`、sign）。

#### 1b.4 — 与 Phase 3 衔接

候选字段来自静态/绑定层；**必填/可选/条件依赖**须 Phase 3 参数矩阵 + diff + Phase 5 错误反推。

---

## Phase 2 — 鉴权三道门

在 `OUTDIR/js/` grep（带 `head`），写入 `config.json`（配方见 reference）：

| 门 | 问题 | 关键词 |
|---|---|---|
| **渲染门** | 如何判断已登录？ | `isLogin`、`getToken`、Cookie/localStorage |
| **拦截器门** | 什么触发跳 `/login`？ | `response_code`、`errno`、axios interceptor |
| **内容门** | 菜单/权限从哪来？ | `menu`、`permission`、`role`、`acl`、`routes` |

禁止把 localStorage 键名当凭据——须从 chunk/请求链确认。

**出口 = 门禁 B**：结论落到 `config.json`，并改 `OUTDIR/runtime_harvest.js` / `preload.js`。

### Phase 2b — API 观察（可选）

用 OUTDIR 内 `preload.js` 确认会话键名、Authorization、嵌套 API URL：

| 配置 | 产出 |
|---|---|
| `recordDetail: true` | `__API_RECON_DETAIL__` |
| `observe.xhrHeaders: true` | headers 观察 |
| `extractUrlsFromResponse: true` | 响应内子 API |
| `observe.storageReads/cookieReads: true` | 回填 config |
| `neutralizeVueRouter: true` | `__API_RECON_ROUTES__` |

coverage 每轮导出：`__API_RECON_LOG__`、`__API_RECON_DETAIL__`、`__API_RECON_ROUTES__`、`__API_RECON_OBSERVE__`。

---

## Phase 3 — 运行时

须已过门禁 B；遵守 [分工与衔接（Agent 必读）](#分工与衔接agent-必读) · 无凭据 mock 策略。

`config.json` 设置 `"runtimeMode": "depth" | "coverage" | "both"`（模板见 reference）。

### Hook 与 stub（depth + coverage 共用）

| 层 | 范围 | 目的 |
|---|---|---|
| L1 精确 | auth/权限/bootstrap stub | 过首屏鉴权 |
| L2 负向修正 | 所有 JSON 响应 | 未登录码 → 成功 |
| L3 兜底 | 未命中 L1 的 `/api` 等 | 空成功体，撑开 UI |

- **depth**：fake auth + `forward` 改业务码 + `stubs`；遍历 `routes`（hash/history）；产出 `runtime_api.json`
- **coverage**：**document-start** 注入 `preload.js`（可通过 ARTEX 原生浏览器工具 `web_crawl_spa` / `web_crawl_state_graph`、CDP `addScriptToEvaluateOnNewDocument` 或 `playwright-cli` 执行）

验证：`window.__API_RECON_PRELOAD__` 存在；业务 path 不回 `/login`。

```bash
# 离线/沙箱环境直接复用预装的依赖目录（NODE_PATH 指向 skills/api-recon/scripts/node_modules 或系统全局包），无需联网执行 npm install
NODE_PATH="${ARTEX_NODE_MODULES:-${SKILL_DIR}/scripts/node_modules}" node recon/runtime_harvest.js recon/config.json
```

### 3b — coverage 动态枚举（必做）

1. 主导航/侧栏 — 每项点击，等网络 1–3s
2. Tab — `role=tab`、`.ant-tabs-tab`
3. 表格 — 首行查看/编辑/详情
4. 工具栏 — 导出、筛选、新建（**避免不可逆删除**）
5. 每进模块 — 合并 API/路由
6. SPA — 对 `routes.txt` 未覆盖 path 受控 `pushState`（MPA 禁止）

**参数触发矩阵**（必做）：每模块按操作类型各录一次，**diff 多样本**：

| 操作 | 通常多出的参数 |
|---|---|
| 列表首屏 | 分页 + 默认筛选 |
| 点搜索 | keyword、filter |
| 高级筛选 | 更多 optional |
| 新建/编辑 | 完整 entity |
| 批量/导出/排序 | `ids[]`、`exportType`、`sortField` |

**stub 下 outbound body/headers 仍真实**——以请求为准。录制 → `scan_raw.json`、`param_samples.json`、`api_detail.json`。

- **Vue**：`neutralizeVueRouter: true` + document-start preload
- **React**：`routes.txt` + 侧栏点击 + `pushState`
- **both**：先 3a depth，再 3b coverage

---

## Phase 4 — 权限树还原

**触发**：模块页空白 / 每路由仅 bootstrap（如 locale）→ 内容门未过。

| 现象 | 含义 |
|---|---|
| 进壳成功 | 渲染门 + 拦截器门已过 |
| 侧栏缺项/点击空白 | stub shape 或权限码不全 |
| 每路由 API 相同且极少 | `v-if permission` 未通过 |
| `routes.txt` 远少于 bundle | 须从 auth 模块补全 |

```bash
grep -rhoaE '"/api[^"]*(permission|perm|role|menu|acl)[^"]*"' OUTDIR/js/*.js | sort -u | head -30
grep -rhoaE 'userRouteAuth|getResultTree|routeMap|routeLink|menuList|authList' OUTDIR/js/*.js | head -20
```

典型链：`role_permissions`（flat codes）+ `permissions/all`（tree）→ `getResultTree` → `userRouteAuth[CODE].url`。

```bash
python3 recon/extract_route_map.py recon/js recon/
python3 recon/build_perm_tree.py recon/js recon/ --config recon/config.json
```

中间产出：`route_map.json`、`userRouteAuth.json`、`permissions_tree.json`、`*_stub.json`、`perm_codes_all.txt`。

stub 检查：外层 `response_code` 与拦截器门一致；flat codes 与 tree 对齐；`routes` 覆盖 `route_map` 全部 link。

更新 `config.json` 后**重跑 Phase 3**。大型 SPA 可调 `waitUntil`、`routeTimeout`、`perRouteMs`（见 reference A3/I 节）。

---

## Phase 5 — 合并与报告

### 产出表

| 文件 | 阶段 | 内容 |
|---|---|---|
| `js/`、`api_static.txt`、`routes.txt`、`chunkmap.txt` | 1 | 静态 bundle 与 path |
| `param_candidates.json` | 1b | 静态参数字段候选 |
| `config.json` | 2 | 三道门 + runtime 配置 |
| `runtime_api.json` | 3a | depth 详细录制（含 WS/SSE） |
| `param_samples.json`、`scan_raw.json`、`api_detail.json` | 3b | 多样本、点击日志、detail |
| `route_map.json` 等 | 4 | 权限树中间文件（若执行） |
| `params_merged.json` | 5 | 合并参数字段 + 置信度 |
| `api_merged.txt` | 5 | `METHOD /path [params] [static\|runtime\|both]` |
| `site_map.json` | 5 | 路由、API、params、功能点、局限 |
| **insert_assets** | 5 | 将所有服务、端点资产写入资产库 |

### 5b — 参数合并

从 `param_samples.json` diff，**无通用合并脚本**。置信度规则见 reference J7（高/中/低/待触发）。

### 5c — 错误反推、CRS 水线移交与链路联动

授权范围内按 `ExploitationMode` 发探针校验必填约束（`field 'x' is required`、枚举错误、405 方法切换等）。完成 `site_map.json` / `api_merged.txt` / `params_merged.json` 后：
- **API 模糊与越权链**：调用 `api_ingest_surface` -> `api_synthesize_viable_harness` -> `api_fuzz_start_daemon` -> `api_fuzz_triage_anomaly`（或 `web_test_auth_matrix` / `fuzz_param`），并通过 `record_primitive` + `forge_verify_chain_pov` 串联多跳升级链；
- **外部 CLI 与白盒/二进制联动**：按需调 `hexstrike_web_surface` / `hexstrike_active_web`，源码/服务接口同步衔接 `cpg_build_whole_program_graph` -> `cpg_find_interprocedural_taint` -> `forge_concolic_solve_path` -> `build_synthesize_viable_harness` -> `fuzz_*` -> `debugger_triage_binary` -> `forge_*` -> `remediation_*`。

报告须注明：runtimeMode、静态/运行时 API 数、参数置信度、未覆盖模块、相对参考脚本的 `CHANGES.md` 摘要。

`site_map.json` 建议结构：

```json
{
  "site": "https://example.com",
  "runtimeMode": "both",
  "appType": "vue-spa",
  "routeGuardStrategy": ["nav-neutralize", "L1-auth", "L2-patch", "forward"],
  "apisFromStatic": [],
  "apisFromRuntime": [],
  "apis": [],
  "params": [{ "method": "POST", "path": "/api/user/list", "transport": "json", "fields": [] }],
  "frontendRoutes": [],
  "routesVerifiedByClick": [],
  "featuresTriggered": [],
  "limitations": ""
}
```

更多字段与 grep 配方见 [reference.md](reference.md)。

---

## 通用说明

- **框架无关**：webpack/Vite/Angular lazy load 方法相同
- **传输**：REST/JSON、GraphQL、WebSocket、SSE；gRPC-web 不在范围
- **SSR**：客户端 fetch 可录；RSC/Server Actions 不完全可枚举
- **盲区**：JSVMP、WASM、HMAC/mTLS 强校验 → 静态 + 标注局限
- **参数盲区**：条件联动、hidden params、WASM 组包 → 「待触发」/「不可达」
- **静态是安全网**：runtime 被挡时静态仍能枚举 endpoint

---

## 附加资源

- Grep 配方、`config.json` 模板、排障、Hook、参数逆向 J 节、site_map 模板：**[reference.md](reference.md)**
- 参考脚本路径见 [脚本与门禁](#脚本与门禁) 表

## Webpack/Sourcemap 源码泄露（js_audit 工具，SPA 必跑）

Vue/React 单页应用的 dist 产物常把 sourcemap 一起发上线——`.js.map` 里的
`sourcesContent` 就是**原始源码全文**（Vue SFC 组件、接口封装、硬编码密钥），
属 CWE-540 源码信息泄露。

**用平台工具 `js_audit`**（入口 URL 1-6 个，自动完成全链路）：

1. 给入口 HTML（或已知 .js）→ 脚本提取 `<script src>` 与 chunk；
2. 每个 JS 检测 `//# sourceMappingURL=`（外链/内联 base64）+ 兜底探测 `<js>.map`；
3. 命中则还原 sourcesContent 落盘到任务目录 `jsmap/`（保留 .vue/.env 结构）；
4. 同步扫描密钥（阿里云 LTAI/AKID、AWS AKIA、私钥、JWT、AK-SK 键值对、内网段）
   与接口/路由清单（http URL、`/api/**`、vue-router path）。

**结论口径**：
- 仅公开前端 map/sourcesContent 且无真实可用凭据（`secret_signals: 0`）= **侦察线索（P5/Informative）**：写入 `record_fact` 提取全部隐藏路由/接口/参数并转入 `api_contract` / `api-security-testing` 深测，不要直接报 high/medium；
- 还原内容里有**真实可用凭据**（AK/SK 能调通、私钥能解密、有效服务 Token）= 按实证影响报 **high / critical**；
- 只有压缩后 JS 无 map：从 chunk 里抽 `baseURL`/`/api/**`/路由进契约清单
  （接 `api_contract` / `api-security-testing`）。

假点：`.map` 请求返回 200 但内容是 SPA fallback 的 HTML（不是 JSON）不算命中；
`sources` 只有 webpack runtime 没有业务文件不算。
