# CRLF 注入与响应拆分 / 链式利用卡片

> 将可控输入注入 HTTP 响应头后，通过 `\r\n`（`%0d%0a`）或窄化截断注入任意响应头甚至响应体，从而放大为 Session 固定、缓存投毒、CORS/CSP 改写或 XSS。

## 1. 常见注入点与编码变体

- **入口**：302 重定向参数（`url=`、`next=`、`lang=`）、下载文件名（`filename=`）、回显进响应头的自定义参数/Cookie 写入点。
- **绕过变体**：`%0d%0a`、`%0a`、`%0d`、`%250d%250a`（二次解码）、UTF-8 窄化截断字符 Ghost Bits `瘍瘊`（`\u560d\u560a`，见 [ghost-bits-cast-test.md](ghost-bits-cast-test.md)）。

## 2. 链式放大方向

1. **Set-Cookie 会话固定**：`?next=https://target.com/%0d%0aSet-Cookie:%20JSESSIONID=attacker_fixed` 固定受害者会话或污染权限标志 Cookie（联动 [authbypass-test.md](authbypass-test.md)）。
2. **响应拆分 → 反射/缓存 XSS**：连续注入两个换行 `%0d%0a%0d%0a<script>...</script>` 写入响应体；若页面被 CDN 缓存则升级为全站存储级投毒（[cache-poisoning-test.md](cache-poisoning-test.md)）。
3. **覆写安全响应头**：注入 `Access-Control-Allow-Origin: https://evil.example` + `ACAC: true`（[cors-test.md](cors-test.md)）或放宽 `Content-Security-Policy`（[csp-bypass-test.md](csp-bypass-test.md)）。
4. **内部请求/SSRF 头注入**：在服务端二次发起的 HTTP/Redis/Memcached 请求参数中注入 CRLF，走私额外请求或命令（[ssrf-test.md](ssrf-test.md)、[http-host-header-test.md](http-host-header-test.md)）。

## 3. 判定标准

- 必须看到注入的响应头或拆分后的响应体出现在真实 HTTP 响应/下游协议流中，并完成至少一项上述危害闭环。
