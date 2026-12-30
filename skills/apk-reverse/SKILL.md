---
name: apk-reverse
description: "Android APK 逆向。当目标只给了一个 APK/安装包，或需要分析 APP 的接口、签名算法、硬编码密钥、风控/证书校验/root 检测，以及重打包、Frida 动态 Hook、.so 分流时使用。覆盖 jadx/apktool/aapt/adb/frida/objection 的完整静态+动态链路；无真机时给出静态+流量模拟的替代路径。"
tags:
  cwe: [CWE-312, CWE-321, CWE-295, CWE-489, CWE-798, CWE-926, CWE-1104]
  attack: [T1409, T1426, T1430, T1516, T1521]
  class: [mobile, android, reverse, forensics]
---

# APK 逆向 · 内部版作业规范

黑灰产分发常只给一个 APK / 安装包。本技能负责把包拆开，拿到底层的东西：
**接口、签名算法、密钥、风控逻辑**，并把这些作为证据固定下来。

## 与本平台的衔接（先读这段）

| 场景 | 用平台能力 |
|---|---|
| 样本本身是证据 | `save_evidence` 存档原始 APK 并登记 SHA-256（先哈希，再解包） |
| 接口/密钥/结论 | `record_fact` / `record_primitive` 落库（类名、方法、算法、密钥位置、原语层级） |
| 后端接口测试与多跳链 | 逆向拿到接口与密钥后转 `http_request` / `web_test_auth_matrix` / `api_ingest_surface` -> `api_fuzz_start_daemon` / `diff_responses` / `validate_finding` / `forge_verify_chain_pov` |
| Native `.so` 与源码 CRS 管道 | 对 JNI / `.so` 或源码工程衔接 `hexstrike_binary_forensics`、`cpg_*` -> `forge_concolic_solve_path` -> `build_synthesize_viable_harness` -> `fuzz_*` -> `debugger_triage_binary` -> `forge_*` -> `remediation_*` |
| 流量还原 | 平台流量捕获（默认开）或 mitmproxy；`traffic_search` / `traffic_get` 里看请求 |
| 已知组件 CVE | `search_vulns` |

### `ExploitationMode` 分层验证深度（严守 `task_scope` 与授权边界）
- **`dry_run`**：仅静态 `mobile_apk_audit`、Manifest/Java/Smali/`.so` 审计与只读 `mobile_device_manage(action="status")`，禁止动态篡改与主动写请求。
- **`non_destructive`**：执行 `mobile_frida_hook`、`mobile_dynamic_crawl_and_fuzz`、`mobile_apk_audit(run_adb=true)`，并在授权后端接口上完成多记录取数（`>= 10` 条或全量分页）、双身份权限矩阵与无害多跳链验证（`forge_verify_chain_pov`）。
- **`maximum_destructive`**：在完整 `non_destructive` 深度之上，通过 `post_exploit_handoff` 与 `forge_verify_chain_pov` 推进移动端凭据/Token 跨平面复用、BaaS 越权扩展与全链路实证（严禁对未授权第三方资产或宿主产生不可逆破坏）。

## 环境事实（服务器形态）

- 工具链由 `install.sh` / Docker 镜像 / 宿主环境页装好：`java`、`apktool`、`aapt`、
  `adb`、`jadx`、`frida`、`objection`。
- **内置宿主 AOSP `x86_64` AVD 靶机支持（含 `libndk_translation` ARM64 转译、Magisk、Frida 与快照）**：
  - 先调用 `mobile_device_manage(action="status")` 检测已配置的 Android AVD Lab（或 Play Store URL 调用 `acquire_playstore` 拉取完整 split APK）；
  - 若设备在线：使用 `mobile_dynamic_crawl_and_fuzz`、`mobile_apk_audit(run_adb=true)` 与 `mobile_frida_hook` 执行完整动态评估（每一步自动同步到 `/function/android-lab` 实时教学屏）；
  - 无设备在线 → **静态为主 + 流量模拟**：`mobile_apk_audit` / jadx / apktool 分析逻辑，接口用平台工具验证，并在报告写清「未连接 AVD，动态验证待设备就绪」。

- **常用环境变量参数化**（避免硬编码地址/端口）：`ARTEX_FRIDA_HOST`（默认 `127.0.0.1:27042`）、`ARTEX_PROXY_PORT`（默认 `8788`）、`ARTEX_ADB_SERIAL`（如 `127.0.0.1:7555`）。

## 自带脚本（优先用）

| 脚本 | 用途 |
|---|---|
| `scripts/decode.sh` | 一次跑 jadx + apktool，输出 package/java_files/smali_dirs/so_files 摘要 |
| `scripts/frida-run.sh` | 设备/进程列举、spawn/attach 注入，避免 `-f/-n/-U` 混用出错 |
| `scripts/rebuild-sign-install.sh` | `apktool b` → zipalign → apksigner → 可选 `adb install` |

```bash
bash scripts/decode.sh /data/sample/app.apk --clean
bash scripts/frida-run.sh --usb --list-processes
bash scripts/frida-run.sh --remote "${ARTEX_FRIDA_HOST:-127.0.0.1:27042}" --package com.example.app --script hook.js
bash scripts/rebuild-sign-install.sh apktool_out --install --reinstall --device "${ARTEX_ADB_SERIAL:-127.0.0.1:7555}"
```

一行命令直接调用即可，不必封装：`adb devices`、`adb logcat`、`frida-ps -U`、
`jadx --version`、`apktool --version`。

## 工作流

### 1. Triage（先定性，不动手）

1. 原始包先 `sha256sum app.apk` → `save_evidence`（证据链起点）。
2. `jadx -d jadx_out app.apk` 出 Java；`apktool d app.apk -o apktool_out` 出 smali+资源。
3. 先看：`AndroidManifest.xml`（权限/导出组件/主入口/debuggable/allowBackup）、
   `package`、`application`、`lib/**/*.so` 是否存在、包名与签名（`apksigner verify --print-certs`）。
4. 威胁形态速查：透明/隐藏图标（`aapt dump badging` 看 label/icon）、
   Magisk/脚本格机特征、持久化路径（`service.d`/`priv-app`）——**特征与 URL 入证，不执行**。

### 2. Java 逻辑（jadx）

从 `jadx_out` 读：MainActivity/Application、登录、网络、加密、风控、SDK 初始化。
关键词：`login` `sign` `encrypt` `cipher` `token` `root` `certificate` `trust`
`okhttp` `retrofit` `webview` `baseUrl` `api` `secret` `accessKey`。

产出三样东西：**接口清单**（完整 URL/path/参数）、**签名/加密算法**（smali 级还原到可复算）、
**硬编码凭据**（AK/SK/token/appSecret，全文落 fact，报告里掩码）。

### 3. Smali 与资源层（apktool）

jadx 不完整/混淆重/需要 patch 时切 `apktool_out`：`smali*/`、`res/values/strings.xml`、
`AndroidManifest.xml`。可 patch：`android:exported`、`debuggable`、root 检测返回值、
登录校验、证书校验分支。

### 4. 重打包（仅在需要时）

```bash
apktool b apktool_out -o rebuilt.apk
# 对齐 + 签名 + 安装（调试 keystore 自动生成并复用）
bash scripts/rebuild-sign-install.sh apktool_out --install --reinstall
```

**边界**：重打包只用于授权样本的**分析验证**；改包后的产物不得用于投放/二次分发。

### 5. 动态 Hook（有设备才做）

先 Java 层，再 native：
- Hook 登录/签名/加密：`javax.crypto`、`MessageDigest`、`OkHttp`/`Retrofit` 拦截器；
- 绕过：root 检测、SSL pinning、调试检测（objection 一条命令先试：
  `objection -g com.example.app explore` → `android sslpinning disable`）；
- 原则：先打印参数与返回值，再决定是否改返回值。

脚本与可复用脚本模板见 `references/frida-cookbook.md`、`references/frida-bypass-kit.md`。

### 6. `.so` 分流

Java 只是 JNI 包装 / 核心签名在 native / `System.loadLibrary()` 后逻辑消失 / 校验在 `.so`
→ 立刻切 native：先调 `hexstrike_binary_forensics`（`checksec`/`radare2`/`binwalk`/`readelf`/`strings`）快速 triage，若带源码/可构建目标则接力 `cpg_build_whole_program_graph` -> `cpg_find_interprocedural_taint` -> `forge_concolic_solve_path` -> `build_synthesize_viable_harness` -> `fuzz_start_daemon` -> `debugger_triage_binary` -> `forge_synthesize_pov` -> `sandbox_verify_deterministic_pov`。APK 内的 `.so` 可 `unzip -j` 取出单独存档。

### 7. 后端接口验证（主战场）

逆向只是拿钥匙。拿到接口与签名算法后用 `http_request`、`web_test_auth_matrix`、`api_ingest_surface` -> `api_fuzz_start_daemon` 与 `validate_finding` 直接打授权域名：按当前 `ExploitationMode` 开展未授权/越权（双身份权限矩阵 + 多记录规模证明）、注入、状态机逻辑与多跳因果链（`forge_verify_chain_pov` / `post_exploit_handoff`），分批控速并调用 `save_evidence` 登记 SHA-256。

## 输出要求

至少说明：包名与签名、入口组件、关键逻辑在 Java/smali/`.so` 哪一层、
接口清单、签名/加密算法、硬编码凭据（掩码）、已确认的敏感点
（登录/签名/root/SSL/WebView/JNI）、patch 或 Hook 的具体位置、以及**没做成的事**
（例如无设备导致动态验证未做）。

## 禁止事项

- 不要一上来就改 smali；先看 manifest 与主入口。
- 不要把 jadx 反编译不完整等同于「逻辑不可分析」（换 smali/换工具再判）。
- 不要在 `.so` 明显承载核心逻辑时死磕 Java 层。
- 不逆向/测试授权外的 APP；不绕过付费与版权保护做非测试用途。
- 不执行样本里的任何命令/脚本（`curl|sh`、格机指令）——只提取特征入证。

## 参考文件（按需打开，聚焦当前问题）

| 文件 | 内容 |
|---|---|
| `references/apk-security-checklist.md` | 打包/组件/存储/网络/加密的检查清单 |
| `references/frida-cookbook.md` | 常用 Hook 脚本（Java/native/网络/加密） |
| `references/frida-bypass-kit.md` | 反调试/反 root/SSL pinning 绕过合集 |
| `references/android-advanced.md` | 加固、动态加载、JNI、脱壳等进阶主题 |

## 完成自检

- [ ] 原始 APK 已哈希并 `save_evidence`
- [ ] manifest/入口/导出组件已过一遍
- [ ] 接口清单、签名算法、密钥位置已落 fact
- [ ] 有设备则完成 Hook 验证；无设备则写明缺设备与替代验证
- [ ] patch/Hook 的位置与目的写清楚（可复现）

## 深度联动技能与 Live AVD / BaaS 测试

- **OWASP MASTG 全流程与 Live AVD 动态闭环**：需对导出组件、Intent 重定向、FileProvider、WebView、Frida SSL Pinning 绕过及 AVD 动态抓包联调做深度验证时，加载 `Skill("android-mastg-deep-audit")`。
- **Mobile BaaS (Firebase / Cognito / Supabase) 与多端利用链**：发现 `google-services.json`、Supabase anon key 或移动端专用 API 时，加载 `Skill("mobile-firebase-and-backend-audit")`，并用提取的接口与 Web/API 账号体系交叉验证越权链路。
