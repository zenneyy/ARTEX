# 点击劫持（Clickjacking）与敏感交互链式利用卡片

> 单纯缺少 `X-Frame-Options` / `CSP frame-ancestors` 通常价值较低；仅当核心敏感状态变更或 OAuth 授权确认可被跨站嵌帧诱导触发时，构造完整链式 PoC 验证危害。

## 1. 可利用前提检查

1. 响应头缺失 `X-Frame-Options`（或仅设置可绕过的 `ALLOW-FROM`），且 CSP 未配置 `frame-ancestors 'none'` / `'self'`；
2. 会话 Cookie 未设置 `SameSite=Strict`（`Lax` 下在 `<iframe>` 顶层或同站/特定 GET 导航场景仍可能携带，非 `SameSite=None` 需实测浏览器实际是否带 Cookie）；
3. 页面存在**单次或少量点击即可完成的高危动作**（OAuth 授权确认、绑定第三方账号、API Key 生成、权限变更、转账/删除确认）。

## 2. 验证与链式手法

1. **基础嵌帧验证**：构造透明覆盖层 PoC HTML，确认目标页面成功加载且会话态有效。
2. **OAuth / SSO 授权劫持**：将授权确认页嵌入恶意页面，诱导用户点击「同意/授权」，配合 `redirect_uri` 完成账号绑定或 Code 窃取（见 [oauth-jwt-test.md](oauth-jwt-test.md)）。
3. **Drag-and-Drop / 文本拖拽与 CSRF 互补**：当敏感操作有 CSRF Token 防护而无防嵌帧保护时，利用点击劫持直接驱动已携带有效 CSRF Token 的原页面完成提交（见 [csrf-test.md](csrf-test.md)）。
4. **组合 XSS**：结合自触发或低交互自 XSS（Self-XSS）诱导受害者在受害上下文粘贴/点击触发执行（见 [xss-test.md](xss-test.md)）。

## 3. 交付要求

- 必须给出可运行的多层对齐 HTML PoC，并明确证明「携带受害者真实 Cookie 完成关键写操作或授权」，仅截缺头信息不作为高/中危提交。
