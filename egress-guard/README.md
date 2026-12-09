# egress-guard —— 出站流量白名单（Pojun 移植版）

基于 DNS 驱动的出站白名单，为 Pojun 平台提供「防敏感信息外传」的最后一道硬闸：
流量只允许去 **要评估的目标 + 常用工具站**，其余目的地全部掐断。即使有风险脚本混进
系统（例如恶意 PoC 想外传密钥），只要目标不在白名单内，数据就出不去。

> **仅 Linux + Docker 生效。** Windows/macOS 的 Docker Desktop 不支持 host 网络模式 +
> NET_ADMIN 管理宿主机防火墙，本组件在这些平台上是「不可用」而非「自动降级」——
> 详见 [部署文档](../docs/egress-guard-部署与运维.md)。

移植自上游仓库 BaaRai-ARTEX 的 egress-guard（entrypoint.sh / selftest.sh / report.sh /
域名与 CIDR 清单 + 204 行 dnsmasq+ipset 核心逻辑），针对 Pojun 做了如下适配：

1. **SIGUSR1 热重载**（新增）：`scripts/egress_guard_sync.sh` 改写任务范围清单后，
   向 guard 容器发 SIGUSR1（经 tini 转发给 entrypoint）即可重灌白名单，无需重启容器；
2. **pidfile**：dnsmasq PID 写入 `/run/egress-guard/dnsmasq.pid`，供同步脚本与
   compose healthcheck 使用；
3. **任务范围联动**：`lists/scope-domains.txt` / `lists/scope-cidrs.txt` 由同步脚本
   从 PostgreSQL 的 `task_scope` 表自动生成——评估哪个站，该站域名/CIDR 自动加白；
4. **base-domains.txt** 保留常用工具站并补充 Pojun 自身依赖（GitHub 更新源与镜像、
   LLM 供应商、漏洞情报源、nuclei-templates 下载源、通知渠道域名等），逐条注释用途。

## 工作原理

1. Pojun 容器的 DNS 指向本服务的 dnsmasq（compose 里 `dns: 172.31.250.1`）；
   发往其它 DNS 服务器（dnsx、bbot、`dig @8.8.8.8`）的查询也会被 iptables 重定向回来。
2. 命中 `lists/base-domains.txt` 或 `lists/scope-domains.txt` 后缀的域名，其解析出的
   IP 被加入 `artex_allow` ipset（自最后一次查询起 6 小时过期）。
3. 宿主机 `DOCKER-USER` 链：受保护网络的新出站连接，只有目的地在 `artex_allow` 或
   `lists/scope-cidrs.txt` 时才放行；其余一律记内核日志（`ARTEX-EGRESS-*`），
   enforce 模式下直接 REJECT。

## 模式（EGRESS_MODE，见 docker-compose.egress-guard.yml）

| 模式 | 效果 |
|---|---|
| `monitor`（默认） | **只观察**——记录「本会拦截」的流量，实际不拦 |
| `enforce` | 白名单真正生效，其余出站被拒绝 |
| `off` | 不装防火墙规则，仅提供 DNS |

**白名单只在 `enforce` 下限制出站。** 默认 `monitor` 是校准用的演练模式，不提供保护。
校准无误后在 compose override 里设 `EGRESS_MODE=enforce` 并重启该服务。enforce 下启动
是 **fail-closed**：先装「整网段出站全拒」，白名单建好后才撤掉；任何一步失败都会保留
全拒规则并以非零码退出（Docker 自动重启），Pojun 容器将失去出站能力（DNS 除外）直到
guard 干净地启动。

## 日常操作

- **评估新目标**：不用手动改清单。跑 `scripts/egress_guard_sync.sh`（或部署文档里的
  cron 定时），脚本从 PostgreSQL `task_scope` 读取所有未删除任务的域名/IP/CIDR 范围，
  写入 `lists/` 并热重载。
- **校准**：`sudo egress-guard/report.sh`（可带 `"48 hours ago"` 参数）。列出被防火墙
  标记的连接与白名单外被解析的域名。
- **切换拦截**：在 `docker-compose.egress-guard.yml` 里改 `EGRESS_MODE=enforce`，
  `docker compose -f docker-compose.yml -f docker-compose.egress-guard.yml up -d egress-guard`。
- 停服即撤规则；dnsmasq 意外死亡时规则保留（fail-closed）。

## 已知缺口（继承自上游设计）

- **IPv6 不过滤**：白名单仅 IPv4（ipset `hash:ip`/`hash:net`）。compose 网络保持 IPv4-only；
  若启用 IPv6 需设 `ARTEX_SUBNET6`，enforce 会装 ip6tables 全拒。
- **去往宿主机/网关的流量绕过过滤器**：容器→网关走宿主机 INPUT 链而非 DOCKER-USER。
  不要在网关 IP 上跑前向代理；或设 `EGRESS_FILTER_GATEWAY=1` 让 enforce 加一条
  INPUT 规则（默认关闭，会改宿主机 INPUT 链）。
- 经允许目的地外传（GitHub gist、OAST 服务器、攻击者控制的范围内主机）。
- 数据藏在 DNS 查询里（慢；可在 `logs/dnsmasq.log` 看到）。
- CDN 共享 IP：放行一个域名等于放行同 IP 上的其它站点。
- **出口代理与白名单的关系**：egress-guard 管「能去哪」（目的地 IP 白名单），出口代理
  （mihomo/代理池/SSH 跳板）管「从哪出」（出口身份与路径）。若代理在容器外（远端），
  guard 只看得见「到代理 IP」的连接，代理上的域名解析发生在远端——远端代理自身必须有
  白名单/审计能力；代理在容器内（录制 MITM/mihomo 本地节点）时，其上游解析出的 IP 同样
  受本 guard 约束。详见部署文档。

## 文件布局

```
entrypoint.sh           dnsmasq + ipset + iptables 核心（含 USR1 热重载）
selftest.sh             容器内自检（真实 ipset/iptables，不动宿主机防火墙）
report.sh               校准报告（内核日志拦截记录 + 白名单外解析域名）
test_entrypoint_shim.sh 离线回归测试（shim 掉 iptables/ipset/dnsmasq）
Dockerfile              alpine 3.20 + dnsmasq/iptables/ipset
lists/base-domains.txt  常用工具站 + Pojun 依赖（人工维护）
lists/scope-domains.txt 评估目标域名（由 scripts/egress_guard_sync.sh 自动生成）
lists/scope-cidrs.txt   评估目标 CIDR（由 scripts/egress_guard_sync.sh 自动生成）
logs/                   dnsmasq 查询日志（compose 挂载到宿主机）
```
