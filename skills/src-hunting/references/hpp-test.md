# HTTP 参数污染（HPP）与网关/逻辑绕过卡片

> 当反向代理/WAF 与后端应用（ASP.NET、PHP、JSP、Express、Flask、Spring）对同名重复参数 `?id=1&id=2` 取值规则不一致（取首个、取末个、逗号拼接或转成数组）时，可用来绕过 WAF、鉴权检查或篡改支付/审批关键字段。

## 1. 常见后端解析差异速查

| 技术栈 | `?p=a&p=b` 解析结果 | 典型利用点 |
|---|---|---|
| PHP / Apache | 取最后一个 `b` | WAF 只检第一个参数 `a`，后端用 `b`（SQLi/SSRF/XSS） |
| JSP / Tomcat / Servlet | `getParameter()` 取第一个 `a` | 网关白名单检末个，Servlet 取首个 |
| ASP.NET / IIS | 逗号拼接 `a,b` | 分割注入负载（如 `q=select 1&q=from users` 绕过关键字检测） |
| Express / Node (`qs`) | 转成数组 `['a', 'b']` | 触发类型混淆（`.includes()` / `.length` / 原型链污染，见 [type-juggling-test.md](type-juggling-test.md)） |
| Python Flask / Django | `.get()` 取第一个；`.getlist()` 取全部 | 校验层用 `.get()`，业务层取列表末项或遍历 |

## 2. 链式实战切入点

1. **鉴权与越权绕过**：网关/权限拦截器校验 `?userId=self&userId=victim` 中的 `self`，而业务 DAO 层读取了 `victim`（串联 [idor-test.md](idor-test.md)）。
2. **WAF 规则绕过**：将 SQLi/XSS/命令注入拆入多个同名参数或 JSON 重复键（配合 [waf-bypass.md](waf-bypass.md)、[injection-test.md](injection-test.md)）。
3. **OAuth / 支付 / 回调篡改**：在 `redirect_uri`、`amount`、`productId` 处发送双参，测试验签/白名单组件与实际落库/跳转组件是否取值分裂（[logic-test.md](logic-test.md)、[oauth-jwt-test.md](oauth-jwt-test.md)）。

## 3. 判定标准

- HPP 仅作为绕过手段，报告必须落脚到实际打穿的鉴权越权、注入、SSRF、XSS 或业务金额/状态篡改。
