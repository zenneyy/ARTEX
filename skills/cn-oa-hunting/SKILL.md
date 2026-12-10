---
name: cn-oa-hunting
description: 国产 OA/ERP/报表专项（致远、泛微、通达、蓝凌、若依、JeecgBoot、用友、金蝶、帆软、深信服、海康/大华）。当指纹命中这些产品、要判断未授权/上传/反序列化面时调用。
tags:
  cwe: [CWE-306, CWE-434, CWE-502, CWE-89]
  attack: [T1190, T1059]
  class: [cn, oa, erp, middleware]
---

# 国产 OA/ERP/报表专项

## 通用流程

1. **指纹**：登录页版权/静态资源/路径前缀（`/seeyon/`、`/wui/`、`/general/`、
   `/ekp/`、`/jeecg-boot/`、`/webroot/decision`）；记录产品与版本。
2. **未授权面**：登录/注册/找回密码/接口/文件下载/上传/定时任务/报表。
3. **版本匹配**：`search_vulns` 查厂商/产品/CVE；国产产品 NVD 覆盖不全，
   以厂商公告 + 行为验证为准。CVE 流程细节见 `component-vuln-intel`。
4. **行为验证**：未授权数据、上传解析、SQL 布尔/时间、反序列化 OOB；
   每类先最小请求，再按响应扩大。
5. **证据**：请求/响应、账号角色、时间、文件哈希；上传用带唯一 marker 的测试文件。

## 产品速查（先看这些入口）

| 产品 | 常见入口 | 优先验证 |
|---|---|---|
| 致远 | `/seeyon/`、`/seeyon/rest/`、`ajax.do` | 未授权接口、上传 |
| 泛微 | `/wui/`、`/weaver/`、`/mobile/plugin/` | 未授权、文件读取/上传 |
| 通达 | `/general/`、`/ispirit/`、`/module/upload` | 登录绕过、上传 |
| 蓝凌 | `/ekp/`、`/ekp/sys/`、`/ekp/interface/` | SSRF、上传、未授权 |
| 若依 | `/prod-api/`、`/druid/`、`/tool/gen` | Druid、接口未授权 |
| JeecgBoot | `/jeecg-boot/`、`/jmreport/`、`/sys/common/upload` | SQLi、上传、未授权 |
| 用友 | `/nc/`、`/portal/`、`/nccloud/` | 未授权、反序列化 |
| 金蝶 | `/eas/`、`/k3cloud/`、`/KDService/` | 未授权、上传 |
| 帆软 | `/webroot/decision/`、`/ReportServer` | 未授权系统信息/模板 |
| 深信服 | `/por/login_psw.csp`、`/cgi-bin/` | 版本 CVE、登录面 |
| 海康/大华 | `/ISAPI/`、`/cgi-bin/` | 未授权设备信息/快照 |

## 误报

- 路径 200 但返回统一登录页/网关页 → 不是未授权；
- 版本号可见但已热修 → 行为验证；
- 上传成功但不可访问/不解析 → 不是 RCE；
- 反序列化只有 DNS 回显、没有命令/文件影响 → 记录 OOB 证据，不直接写 RCE。

## 报告口径

产品 + 版本 + 入口 + 验证方式（未授权响应/上传标记/SQL 差异/OOB）+ 影响 + 修复
（升级版本/关闭接口/网络隔离）。国内 SRC 报告附可复现 curl 与账号角色。
