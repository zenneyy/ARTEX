# ARTEX 浏览器自动化工具统一指引

本规则统一浏览器相关操作与动态页面爬取的工具选型，优先使用 **ARTEX 原生 Go 浏览器工具**，按需配合 `playwright-cli` skill。

## 工具选型路由

当任务需要真实浏览器渲染、SPA 状态图遍历、人工清障（验证码/SSO 登录）或脚本化交互时，按以下顺序调用：

| 场景 | 首选工具 / 能力 | 说明 |
|---|---|---|
| SPA 前端爬取与接口发现 | `web_crawl_spa` | 自动抓取 JS bundle、监听 XHR/fetch、提取动态路由与接口 |
| 多状态交互与状态图遍历 | `web_crawl_state_graph` | 遍历按钮/Tab/表单状态转换，识别更多受保护路由 |
| 人机验证 / 登录清障 | `request_human_browser_clearance` | 遇到验证码/MFA/复杂 SSO 登录墙时请求人工介入接管并回传会话 |
| 细粒度脚本化浏览器操作 | `playwright-cli` skill / `api-recon` `runtime_harvest.js` | 仅在需要定制 CDP/DOM 注入或 `preload.js` hook 时配合使用 |

## 使用约定

1. **优先原生产物**：前端路由与接口枚举优先使用 `web_crawl_spa` / `web_crawl_state_graph` / `js_audit`，再补充手工抓包或 `burp_*` 重放。
2. **静态与纯 HTTP 探测**：无需 JS 渲染的接口与单包探测直接使用 `http_probe`、`auth_request`、`diff_responses`。
3. **会话与端点参数化**：涉及本地调试或 CDP 连接时，通过 `ARTEX_CDP_ENDPOINT` / `WorkDir` 参数化配置，避免写死本机端口或个人浏览器 Profile。
