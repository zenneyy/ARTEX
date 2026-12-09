# 口令验证与锁定策略

## 1. 先读策略，再尝试

| 目标 | 命令/来源 | 读什么 |
|---|---|---|
| AD 域 | `nxc smb <dc> -u <user> -p <pass> --pass-pol` | 锁定阈值、观察窗口、锁定时长、密码策略 |
| 本地 Windows | `net accounts` | 同上（本机策略） |
| Linux | `pam_tally2`/`faillock` 配置、`/etc/pam.d/common-auth` | 失败计数与解锁时间 |
| 应用登录 | 响应文案/验证码/429/延迟 | 失败计数、IP/账号维度、验证码触发 |

把「阈值 / 窗口 / 锁定时间 / 计数维度（账号/IP/设备）」写进 fact，后续所有尝试按它算。

## 2. 低噪口令验证

1. **单账号少量**：同一账号在一个窗口内最多尝试 `阈值-1` 次；不确定阈值时先 1–2 次。
2. **多账号单口令**（密码喷洒）：每个账号 1 次，优先用季节/公司名/产品名变体；
   观察是否出现 `locked`、`disabled`、`must change` 差异。
3. **固定间隔**：请求间加 1–3 秒抖动；批量用 `nxc --delay` 或脚本 sleep。
4. **按响应分类**：
   - `STATUS_LOGON_FAILURE` = 口令错；
   - `STATUS_ACCOUNT_LOCKED_OUT` = 已锁，立刻停；
   - `STATUS_PASSWORD_EXPIRED` / `STATUS_PASSWORD_MUST_CHANGE` = 口令对但需改；
   - `STATUS_ACCOUNT_DISABLED` = 账号禁用。
5. **Kerberos 预认证**：`GetNPUsers` 只对“不需要预认证”的账号返回 AS-REP，不会触发锁定；
   适合先枚举。
6. **NTLM 哈希**：PtH 不触发口令失败计数（但会受账号禁用/保护组影响）。

## 3. 常见认证面

| 服务 | 工具 | 备注 |
|---|---|---|
| SMB | `nxc smb` | `--continue-on-success` 找同口令多主机 |
| WinRM | `nxc winrm` | 成功即可 `-x` 执行 |
| LDAP | `nxc ldap` | 可读描述字段里的口令提示 |
| MSSQL | `nxc mssql` | `sa` 空口令常见于内网 |
| MySQL | `nxc mysql` | root 空口令/只允许 localhost |
| SSH | `nxc ssh`/`hydra` | 优先密钥；口令尝试受 fail2ban 影响 |
| RDP | `nxc rdp` | NLA 错误与口令错误可区分 |
| Web | `http_request`/`session_login` | 看验证码/429/响应差异 |

## 4. 判定成功

- 服务返回明确的登录成功（SMB `Pwn3d!`、WinRM `whoami` 输出、SQL `SELECT` 结果）；
- 能读到该身份可见的对象（共享/库/表/命令）；
- 记录：账号、来源口令/哈希、目标、服务、成功响应、权限级别。

## 5. 失败也留证

- 记录尝试的账号/口令模式、次数、时间窗、响应分类；
- `locked/disabled/expired` 是不同结论，不要都写成“口令错误”；
- 同一口令在多个服务的结果可组成“口令复用”证据链。
