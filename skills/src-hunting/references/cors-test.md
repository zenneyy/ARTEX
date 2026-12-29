# CORS 信任绕过与链式利用卡片

> 遵循链式利用优先原则（见 [../rules/cors-vuln-report-priority.md](../rules/cors-vuln-report-priority.md)）：仅对公开无敏感数据接口返回 `ACAO: *` 且无凭据不孤立上报；一旦存在凭据共享或敏感接口信任缺陷，优先串联完整数据窃取或接管链。

## 1. 高价值触发特征

- 携带 Cookie / `Authorization` / 自定义会话头的敏感接口（`/api/me`、`/userinfo`、`/orders`、`/token`、`/export`）响应 `Access-Control-Allow-Credentials: true`
- 服务端动态反射 `Origin` 请求头，或按宽松正则校验后缀/前缀

## 2. 绕过与探测矩阵

1. **任意 Origin 反射**：发送 `Origin: https://evil.example`，观察响应是否原样回显 `ACAO` 且带 `ACAC: true`
2. **null Origin 信任**：`Origin: null`（对应沙箱 `<iframe sandbox="allow-scripts">` / `data:` 构造跨源请求）
3. **正则锚点/边界缺失**：`https://target.com.evil.example`、`https://eviltarget.com`、`https://target.com_.evil.example`（下划线/反引号等特殊子域字符）
4. **子域与协议降级信任**：`http://sub.target.com`（HTTP 明文信任）或结合 [subdomain-takeover-test.md](subdomain-takeover-test.md) / 子域 XSS 突破同源限制
5. **Pre-flight 缓存污染**：检查 `Vary: Origin` 缺失时是否可配合缓存投毒（[cache-poisoning-test.md](cache-poisoning-test.md)）

## 3. 链式放大与交付标准

- **敏感读取链**：构建可控 PoC 页面，确认带凭据跨域读取到 PII、API Key、CSRF Token、OAuth Code 或内部正文。
- **状态修改链**：结合跨域读取出的 CSRF Token 或接口凭据串联 [csrf-test.md](csrf-test.md) / [xss-test.md](xss-test.md) 实现账号接管，最终按 `ProgramProfile` / RoE 与 `../rules/vuln-report-format.md` 判定上报。
