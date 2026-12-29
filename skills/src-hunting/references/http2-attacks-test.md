# HTTP/2 降级走私、伪头注入与单包并发卡片

> 当 CDN/负载均衡以 HTTP/2 接入客户端并降级为 HTTP/1.1 转发到源站时，伪头（`:method`、`:path`、`:authority`）校验不严或 `Content-Length` 冲突会导致严重请求走私与缓存投毒（完整走私机制详见 [http-smuggling-test.md](http-smuggling-test.md) 附件 H2 章节，高并发同步详见 [race-condition-test.md](race-condition-test.md)）。

## 1. 核心攻击向量

1. **H2.CL 与 H2.TE 降级走私**：
   - 在 HTTP/2 `HEADERS` 中携带与实际 `DATA` 帧长度不符的 `content-length` 或 `transfer-encoding: chunked`；若边缘节点未按 RFC 9113 拒绝并原样降级到 HTTP/1.1 源站，即触发帧边界分裂（详见 [http-smuggling-test.md](http-smuggling-test.md)）。
2. **HTTP/2 伪头与头名换行注入（CRLF via H2）**：
   - 在 `:path` 中嵌入空格与完整 HTTP/1.1 请求行（`/x HTTP/1.1\r\nHost: internal\r\n\r\n`），或向普通头名/头值注入 `\r\n`，降级为 HTTP/1.1 时直接分裂出第二条走私请求。
3. **HTTP/2 Single-Packet Attack（单包竞态）**：
   - 利用单条 TLS 连接多路复用特性，将多组 `HEADERS + 末字节 DATA` 并入同一 TCP 段发送，把并发窗口压缩至亚毫秒级（配合平台 `race_engine` 实施，见 [race-condition-test.md](race-condition-test.md)）。
4. **`:authority` 与 `Host` 冲突**：
   - 同时发送不同值的 `:authority` 与 `Host`，探测路由越权、缓存投毒或 Host 重置劫持（[http-host-header-test.md](http-host-header-test.md)、[cache-poisoning-test.md](cache-poisoning-test.md)）。

## 2. 判定标准

- 必须实证出现跨请求队列污染、未授权内部接口命中、缓存投毒、或高并发竞态超发/重复兑换等真实服务端影响。
