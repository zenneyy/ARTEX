# 知识库索引

实战方法论 / 测试清单 / 场景矩阵。与 `../SKILL.md` 流程配合使用。

## 使用约定

- 进站先读 `打穿短表.md`；对得上再打开对应模块看细节。文件不长就整篇开；超长篇可先开点名节，不够就继续开。按需加载，避免每站无差别通读全目录
- 短表和「注入/SSRF/XSS/RCE」都不是上限。本站过全类型矩阵；四件套打在有差分面上（防空窗），不是只测这四类，也不是每个 path 喷 `'`。有会话时越权/逻辑与四件套同硬（`../rules/dig-scope-workflow.md` §4.2.3）
- 方便和能力优先；省 token 是顺带，不挡开模块
- 短表点名的手法用标题搜。各专项卡片与长文均聚焦可复现的验证与链式利用手法；手法行不删、算成不改矮。
- 篇内同目录跳转使用本目录真实文件名（如 `idor-test.md`）；跨目录跳转使用 `../rules/<名>.md`
- 与 `../rules/` 冲突时 **以 rules 为准**（挖什么 `../rules/src-value-hunting.md`；CORS 链式优先级 `../rules/cors-vuln-report-priority.md`；写不写 `../rules/vuln-report-format.md`）
- **`cors-test.md` / `llm-security-test.md`**：均采用链式利用优先原则（CORS 串联敏感读/凭据窃取/CSRF；LLM 串联工具执行/数据泄露/SSRF）。
- 正式 SRC 报告：`../rules/vuln-report-format.md`

## 文件清单

| 文件 | 说明 |
|------|------|
| `打穿短表.md` | 挖洞手法索引（一行/指针；正文仍在各模块） |
| `401-403-bypass.md` | 401/403 绕过卡片（路径规范化、方法覆写、来源头伪造与链式利用） |
| `api-gateway-test.md` | API 网关 |
| `agent-tool-exec-test.md` | 对话口工具真执行（不是越狱、不是云 IDE RPC） |
| `authbypass-test.md` | 认证绕过（未登录改密/IDaaS + 短表指针） |
| `cache-poisoning-test.md` | 缓存投毒/欺骗 |
| `clickjacking-test.md` | 点击劫持与敏感操作/OAuth 授权链式利用卡片 |
| `cloud-ide-codex-rce-chain.md` | 云 IDE/Codex 系：弱口令→RPC RCE→集群/API Key 链（短表有指针） |
| `cors-test.md` | CORS 信任绕过与敏感读/凭据窃取链式利用卡片 |
| `crlf-injection-test.md` | CRLF 注入与响应拆分/Session 固定/SSRF 链式利用卡片 |
| `csp-bypass-test.md` | CSP 绕过（JSONP/CDN/base-uri）与 XSS 串联卡片 |
| `csrf-test.md` | CSRF 专题 |
| `csv-formula-injection-test.md` | CSV/表格导出公式注入与越权导出链式利用卡片 |
| `dangling-markup-test.md` | 悬垂标记（Dangling Markup）窃取 Token/CSRF 卡片 |
| `dependency-confusion-test.md` | 依赖混淆与私有包名供应链验证卡片 |
| `dns-rebinding-test.md` | DNS Rebinding（TTL=0/双 A 记录/重绑定 SSRF 验证卡片） |
| `el-injection-test.md` | 表达式注入（EL/SpEL/OGNL） |
| `email-header-injection-test.md` | 邮件头注入与重置/邀请链式利用卡片 |
| `file-upload-test.md` | 文件上传（STS/列桶/分享鉴权等指针） |
| `ghost-bits-cast-test.md` | Ghost Bits 原理+常用字+公式 |
| `graphql-test.md` | GraphQL |
| `hpp-test.md` | HTTP 参数污染（HPP）与鉴权/WAF/逻辑绕过卡片 |
| `http-host-header-test.md` | Host 头攻击专题 |
| `http-smuggling-test.md` | 请求走私 |
| `http2-attacks-test.md` | HTTP/2 降级走私/伪头注入/单包并发卡片 |
| `idor-test.md` | 越权（中文主线 + 短表指针） |
| `info-leak-test.md` | 信息泄露 |
| `injection-test.md` | 注入（OR+total / 邮件订阅 iframe / SQLi / SSTI / CMDi 探测） |
| `insecure-scm-test.md` | 源码管理暴露专题 |
| `jndi-injection-test.md` | JNDI 注入与 Java 反序列化/Lookup 链专题 |
| `js-reverse-guide.md` | JS 逆向（对接 `js_audit` / `web_crawl_spa` / `api-recon`） |
| `llm-security-test.md` | LLM 安全与提示词注入/工具调用/上下文数据泄露串联卡片 |
| `logic-test.md` | 业务逻辑（支付/流程 + 商家促销绑定） |
| `oauth-jwt-test.md` | OAuth/JWT/SAML/OIDC |
| `open-redirect-test.md` | 开放重定向专题 |
| `path-traversal-lfi-test.md` | 路径穿越/LFI 专题 |
| `prototype-pollution-test.md` | 原型链污染专题 |
| `race-condition-test.md` | 竞态条件 |
| `recon-methodology.md` | 侦察方法论 |
| `ssrf-test.md` | SSRF（IMDS 路径差 / GOPROXY / 对象存储回源 / DNS Rebinding） |
| `subdomain-takeover-test.md` | 子域接管 |
| `type-juggling-test.md` | 类型混淆专题 |
| `waf-bypass.md` | WAF 绕过 |
| `websocket-test.md` | WebSocket 测试 |
| `xslt-injection-test.md` | XSLT 注入与 XXE/SSRF/代码执行链式利用卡片 |
| `xss-test.md` | XSS（中文开场 + 冷门事件 + XSS→RCE / 自定义协议） |
| `xxe-test.md` | XXE 专题 |

**合计：47 篇专题文件 + 本 `README.md` = 48 个文件**（Java 反序列化见 `jndi-injection-test.md` 与 `el-injection-test.md`）。SRC 报告版式见 `../rules/vuln-report-format.md`。定级只认 format，本库不定级。
