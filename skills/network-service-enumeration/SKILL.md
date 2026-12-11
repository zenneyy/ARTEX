---
name: network-service-enumeration
description: 端口/内网主机出现后逐服务枚举时调用——FTP/SSH/SMB/LDAP/Kerberos/MSSQL/MySQL/Redis/Mongo/ES/Docker/K8s/RDP/WinRM 的指纹、匿名/默认凭据与可读面判据。
tags:
  cwe: [CWE-306, CWE-521, CWE-284, CWE-1392]
  attack: [T1046, T1078, T1110, T1021]
  class: [network, service-enumeration, smb, ldap, database, lateral]
---

# 网络服务枚举

拿到端口/内网主机后，按服务逐项确认「能读到什么、能用什么身份、下一步能到哪」。

## 0. 先画服务面

```bash
nmap -sV -sC -Pn -p- --min-rate 2000 <host> -oN nmap_full.txt
nmap -sV -Pn -p 21,22,25,53,80,88,139,389,443,445,636,1433,1521,2375,2379,3306,3389,5432,5900,5985,6379,8080,8443,9200,10250,27017 <host>
nmap -sU -Pn --top-ports 50 <host>
```

优先看：banner/版本、匿名访问、默认凭据、无认证管理面、可读共享/数据库、可执行 API。
每项落 fact：host:port / 服务 / 版本 / 认证方式 / 读到的对象 / 命令输出。

## 1. 服务矩阵

| 服务 | 端口 | 先试 | 面打开判据 |
|---|---|---|---|
| FTP | 21 | `ftp <host>` → anonymous | 匿名列目录/下载；banner 版本 |
| SSH | 22 | `ssh -v` 看 auth methods；`nxc ssh` | 口令/密钥可登录；版本仅线索 |
| SMTP | 25/465/587 | `VRFY`/`EXPN`/`RCPT TO` | 用户枚举；开放中继 |
| DNS | 53 | `dig AXFR @host`、`dnsrecon` | 区域传送成功；递归/缓存投毒面 |
| SMB | 139/445 | `nxc smb --shares --users` | 空会话/guest 列共享；可读可写共享 |
| LDAP | 389/636 | `ldapsearch -x -H ldap://host -s base` | 匿名/空凭据读 namingContexts、用户 |
| Kerberos | 88 | `nxc kerberos`、`GetNPUsers` | 可枚举域用户/无预认证账号 |
| MSSQL | 1433 | `nxc mssql -u sa -p ''` | sa/弱口令登录；`xp_cmdshell` 可用 |
| MySQL | 3306 | `mysql -h host -u root` | root 空/弱口令；`FILE`/`sys_exec` 面 |
| PostgreSQL | 5432 | `psql -h host -U postgres` | 弱口令/trust；`COPY PROGRAM` 面 |
| Redis | 6379 | `redis-cli -h host INFO` | 无认证读写；`CONFIG GET dir` |
| MongoDB | 27017 | `mongosh mongodb://host` | 无认证列库/集合 |
| Elasticsearch | 9200 | `curl host:9200/_cat/indices` | 无认证索引/文档读取 |
| Docker API | 2375/2376 | `curl host:2375/version` | 列容器/镜像/exec |
| K8s API | 6443 | `/version`、`/api/v1/namespaces` | 匿名/SA token 可列资源 |
| Kubelet | 10250 | `/pods`、`/metrics` | 匿名列 pod |
| etcd | 2379 | `/v2/keys`、`etcdctl` | 无认证读 keys |
| IPMI | 623/UDP | `ipmitool -I lanplus -H host -U ADMIN -P ADMIN chassis status` | 默认凭据；SOL/电源控制 |
| SNMP | 161/UDP | `snmpwalk -v2c -c public host` | public/private 读系统/进程/接口 |
| RDP | 3389 | `nxc rdp`、`xfreerdp` | 弱口令登录；NLA 信息 |
| WinRM | 5985/5986 | `nxc winrm -u user -p pass -x whoami` | 口令/hash 可执行命令 |

逐服务命令与返回样例见 `references/services.md`。

## 2. 认证验证顺序

1. **匿名/空凭据**：FTP anonymous、SMB null/guest、LDAP anonymous、Redis 无认证、ES 无认证、Docker API。
2. **默认凭据**：产品默认口令（`admin/admin`、`root/root`、`sa/''`、`postgres/postgres`、`redis` 无密码）；
   先看 banner/版本对应的默认账号，不跑大字典。
3. **已有凭据复用**：从资产/配置/流量/其他服务拿到的用户名口令，按 `host:port` 逐个试；
   同一个口令在 SMB/LDAP/WinRM/MSSQL 之间常通用。
4. **口令策略**：先读锁定策略再决定尝试次数；方法见 `references/auth-lockout.md`。
5. **哈希/票据**：SMB/WinRM 用 PtH；Kerberos 用 TGS/TGT；数据库用 hash 认证（如 MSSQL）。

## 3. 从服务到下一步

| 读到的对象 | 下一步 |
|---|---|
| 共享目录 | 找配置/备份/脚本/凭据；`smbclient` 递归列表 |
| 数据库 | 列表/计数/字段；找用户表、token、配置；只读查询取样本 |
| Redis | `KEYS *`、`GET` session/token、`CONFIG GET *`；写面看 RDB/AOF 路径 |
| ES | `_cat/indices`、`_search` 取样本；找凭据/日志/用户索引 |
| Docker API | `containers/json`、`exec` 进容器；看挂载/环境变量 |
| K8s/Kubelet | 列 pod/secret；SA token 提权面见 `cloud-k8s-hunting` |
| IPMI/SNMP | 设备型号/固件/进程/接口；默认凭据可电源控制 |
| WinRM/RDP | 命令执行/桌面；横向到同域主机 |

## 4. 证据

- banner 原文（`nc host port` 或 nmap `-sV` 输出）；
- 认证成功/失败的请求与响应（不要只写“弱口令”）；
- 读到的对象清单：库/表/索引/共享/容器/密钥名，带数量与样本；
- 命令执行：`id`/`whoami`/`hostname` 原文；
- 大数据集 `save_evidence` 落盘 + sha256；流量用 `traffic_refs` 绑定。

## 5. 常见假点

- 端口开放但服务是蜜罐/代理/端口复用；banner 与行为不一致时看 `references/deception-signals.md`。
- Redis 返回 `NOAUTH` 不是未授权；ES 返回 401 不是开放；Docker 2375 可能只暴露 `/version`。
- SMB 可列共享但无读权限；LDAP 匿名只能读 schema。
- 数据库 `root` 登录成功但 `FILE` 权限被收回；能读库不等于能执行系统命令。

## 6. ARTEX 可执行工具路由（Closed-Loop Binding）

- **服务指纹与中间件面**：拿到主机与端口后优先调用 `service_fingerprint`、`tls_inspect`、`infra_middleware_audit`（Redis/AMQP/Spring/Nacos/Shiro/LDAP RootDSE/SMBv2 签名只读检测），命中的凭证与配置暴露自动写入 `PrimitiveGraph`（`ClassInfoLeak`/`ClassCredentialReuse`/`ClassLateralMovement`）。
- **AD / SMB / LDAP 深度枚举**：调 `hexstrike_network_ad_audit`（`enum4linux-ng`/`ldapsearch`/`smbmap`/`rpcclient` 只读审计）或将 BloodHound/NetExec 输出传入 `infra_middleware_audit` 计算最短域提权路径。
- **云与容器控制面**：遇到 `2375`/`2376`/`2379`/`6443`/`10250` 端口时立即切 `k8s_surface_audit` 与 `cloud_audit_surface`；IaC/镜像配置缺陷调 `hexstrike_cloud_iac_trivy`（`trivy`/`checkov`/`prowler`）。
- **闭环推进**：所有开放服务与失败锁定信号通过 `record_fact` / `record_primitive` 回写黑板，并用 `resolve_exploit_chains` 验证横向与提权链路。
