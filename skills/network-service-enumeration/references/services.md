# 逐服务命令与判据

> 只列常用命令；版本差异先 `--help`。所有命令替换 `<host>`、`<user>`、`<pass>`。

## FTP（21）

```bash
ftp -n <host> <<'EOF'
user anonymous anonymous@example.com
ls -la
bye
EOF
# 或
curl -sS --max-time 5 ftp://anonymous:anonymous@<host>/
nmap -Pn -p21 --script ftp-anon,ftp-syst <host>
```

判据：匿名列目录/下载成功；banner 见 `vsftpd 2.3.4` 等版本线索。
假点：仅 220 banner，登录 530；匿名可登录但目录为空。

## SSH（22）

```bash
ssh -vvv -o BatchMode=yes <user>@<host> 2>&1 | grep -i 'authentications that can continue'
nxc ssh <host> -u users.txt -p passwords.txt --continue-on-success
```

判据：口令/密钥登录成功；`auth methods` 只有 `publickey` 时先找密钥。
假点：banner 版本 ≠ 可利用；fail2ban 会封 IP。

## SMTP（25/465/587）

```bash
nc <host> 25
VRFY root
EXPN postmaster
MAIL FROM:<a@example.com>
RCPT TO:<b@example.com>
```

判据：VRFY/EXPN 返回用户；RCPT 对存在/不存在用户响应不同；开放中继（`nmap --script smtp-open-relay`）。
假点：25 关闭但 587 开；全部 250 是统一响应。

## DNS（53）

```bash
dig @<host> AXFR example.com
dig @<host> version.bind CH TXT
dnsrecon -d example.com -n <host>
```

判据：AXFR 返回完整区域；开放递归；版本泄露。
假点：AXFR 被 ACL 拒绝；只递归不传送。

## SMB（139/445）

```bash
nxc smb <host> -u '' -p '' --shares
nxc smb <host> -u guest -p '' --shares
nxc smb <host> -u <user> -p <pass> --users --groups --shares --pass-pol
smbclient -L //<host>/ -N
smbclient //<host>/<share> -N -c 'recurse ON; ls'
```

判据：空会话/guest 列共享；可读共享里有配置/备份/脚本；`--pass-pol` 读到锁定策略。
假点：可列共享但读 0 字节；SMB1 关闭；签名强制。

## LDAP（389/636）

```bash
ldapsearch -x -H ldap://<host> -s base namingContexts
ldapsearch -x -H ldap://<host> -b "dc=example,dc=com" "(objectClass=user)" sAMAccountName
nxc ldap <host> -u '' -p '' --users
```

判据：匿名读 namingContexts/用户；有凭据读全量用户/组/描述字段。
假点：匿名只能读 RootDSE；636 需要证书。

## Kerberos（88）

```bash
nxc kerberos <host> -u users.txt -p ''
impacket-GetNPUsers example.com/ -usersfile users.txt -no-pass -dc-ip <host>
```

判据：无预认证账号返回 AS-REP；用户枚举响应差异。
假点：时钟偏差 >5 分钟失败；账号不存在与禁用响应可能相同。

## MSSQL（1433）

```bash
nxc mssql <host> -u sa -p '' 
nxc mssql <host> -u sa -p <pass> -q 'SELECT @@version'
impacket-mssqlclient <user>:<pass>@<host> -windows-auth
```

判据：登录成功；`SELECT IS_SRVROLEMEMBER('sysadmin')` 为 1；`xp_cmdshell` 可用。
假点：登录成功但无 `xp_cmdshell`；只能读当前库。

## MySQL（3306）

```bash
mysql -h <host> -u root -p'' -e 'SELECT VERSION(); SHOW DATABASES;'
nxc mysql <host> -u root -p ''
```

判据：root 空/弱口令；`SHOW DATABASES` 多库；`FILE` 权限可读写文件。
假点：`root` 只允许 localhost；`FILE` 被收回。

## PostgreSQL（5432）

```bash
psql "host=<host> user=postgres password=<pass> dbname=postgres" -c 'SELECT version();'
nxc postgresql <host> -u postgres -p postgres
```

判据：弱口令/trust；`pg_read_file`/`COPY ... PROGRAM` 可用。
假点：`pg_hba.conf` 只允许内网；超级用户被限制。

## Redis（6379）

```bash
redis-cli -h <host> INFO
redis-cli -h <host> CONFIG GET dir
redis-cli -h <host> CONFIG GET dbfilename
redis-cli -h <host> KEYS '*'
redis-cli -h <host> GET <key>
```

判据：无认证 `INFO` 返回；可读写 key；`CONFIG SET dir` 可写（RDB 写文件面）。
假点：`NOAUTH`/`DENIED`；只读副本；protected-mode 拒绝远程。

## MongoDB（27017）

```bash
mongosh "mongodb://<host>:27017" --quiet --eval 'db.adminCommand({listDatabases:1})'
mongosh "mongodb://<host>:27017/<db>" --quiet --eval 'db.getCollectionNames()'
```

判据：无认证列库/集合/文档；有凭据读业务库。
假点：`unauthorized`；只能读 `admin` 的版本信息。

## Elasticsearch（9200）

```bash
curl -sS http://<host>:9200/
curl -sS http://<host>:9200/_cat/indices?v
curl -sS 'http://<host>:9200/<index>/_search?size=1'
```

判据：无认证返回集群信息/索引/文档；有凭据读业务索引。
假点：401/403；只开 `_cluster/health`。

## Docker API（2375/2376）

```bash
curl -sS http://<host>:2375/version
curl -sS http://<host>:2375/containers/json
curl -sS http://<host>:2375/images/json
docker -H tcp://<host>:2375 ps
docker -H tcp://<host>:2375 exec <id> id
```

判据：列容器/镜像；`exec` 成功；挂载宿主目录。
假点：只开 `/version`；2376 需要客户端证书；socket 代理限制路径。

## Kubernetes（6443/10250/2379）

```bash
curl -sk https://<host>:6443/version
curl -sk https://<host>:6443/api/v1/namespaces
curl -sk https://<host>:10250/pods
curl -sk https://<host>:10250/metrics
curl -sS http://<host>:2379/v2/keys
kubectl --server=https://<host>:6443 --token=<t> auth can-i --list
```

判据：列 namespace/pod/secret；Kubelet 匿名 `/pods`；etcd 读 keys。
假点：401/403；Kubelet 只开 `/metrics`；etcd 只开 `/health`。

## IPMI（623/UDP）

```bash
ipmitool -I lanplus -H <host> -U ADMIN -P ADMIN chassis status
ipmitool -I lanplus -H <host> -U ADMIN -P ADMIN user list
nmap -sU -p623 --script ipmi-cipher-zero <host>
```

判据：默认凭据登录；读用户/电源状态；SOL 可用。
假点：RMCP+ 认证失败；只响应 cipher 0。

## SNMP（161/UDP）

```bash
snmpwalk -v2c -c public <host>
snmpwalk -v2c -c private <host> 1.3.6.1.2.1.25.4.2.1.2
snmp-check <host> -c public
```

判据：public/private 读系统/进程/接口/软件；可写 OID。
假点：超时；只返回 sysDescr。

## RDP（3389）

```bash
nxc rdp <host> -u <user> -p <pass>
xfreerdp /v:<host> /u:<user> /p:<pass> /cert:ignore
nmap -p3389 --script rdp-enum-encryption <host>
```

判据：登录成功；NLA 关闭；证书信息泄露主机名/域。
假点：NLA 强制；账号锁定。

## WinRM（5985/5986）

```bash
nxc winrm <host> -u <user> -p <pass> -x whoami
nxc winrm <host> -u <user> -H <ntlm> -x hostname
evil-winrm -i <host> -u <user> -p <pass>
```

判据：命令执行成功；`whoami /priv` 看到高权限。
假点：5985 关闭；只允许 Kerberos；HTTP 被代理拦。
