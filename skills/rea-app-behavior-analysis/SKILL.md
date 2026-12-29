---
name: rea-app-behavior-analysis
description: "需要观察目标 App 的运行时行为时使用——进程/文件/网络/调用行为、动态 Hook 与插桩、Android/iOS App 运行观察、Electron/浏览器 JS 运行行为、桌面端进程行为，以及「静态结论」与「运行事实」的对照验证。覆盖 frida/objection 动态插桩、流量捕获（平台 traffic/mitmproxy）、进程与系统调用观察（strace/gdb）、浏览器与 Electron 运行时观察（web_crawl_spa / playwright-cli / --inspect）。静态解释不了的问题（真分支、密钥运行值、域名真实调用）必须走本技能拿运行事实，不猜。"
tags:
  cwe: [CWE-321, CWE-312, CWE-295, CWE-798]
  attack: [T1059, T1120, T1518, T1409]
  class: [mobile, dynamic-analysis, runtime, reverse]
---

# App 行为分析 · rea 方法论翻译

> **出处**：本技能的方法论翻译并适配自 [morluto/rea](https://github.com/morluto/rea)
> （MIT License）的 `reverse-engineer-anything` 技能及其
> `references/runtime-observation.zh.md`（上游提交 eac728f39d5daa45654ba29363b13fe45a383973）。
> 只做方法论与工具链映射，不搬运 rea 代码。上游原文镜像在 `references/upstream/`，
> 由仓库根目录脚本 `scripts/sync-rea-skills.sh` 按 pin 版本维护。

## 触发条件

**用本技能**：静态拆解（`rea-binary-reversing` / `binary-mobile-reversing`）回答不了、
必须看运行事实的问题——某个分支真走哪边、签名/密钥的运行值、App 真实调用的域名/接口、
root/证书校验怎么过、Electron/浏览器页面的 JS 行为、进程写了哪些文件/连了哪些端口、
以及「静态说它会做 X」的真伪验证。

**不用本技能**：纯静态能回答的问题（字符串、导出表、常量）；没有设备/运行环境时，
写清「需设备/需运行环境」后回到静态 + 流量模拟路径。

## 与平台的衔接

| 场景 | 平台能力 |
|---|---|
| 流量行为 | 平台流量捕获（traffic_*，默认开）或 mitmproxy；抓到的接口进 `insert_assets` |
| 运行证据 | 关键输出（hook 日志、strace 片段、抓包文件）→ `save_evidence` 存档 |
| 行为结论 | `record_fact`（写清观察环境：设备/进程/注入方式/时间窗） |
| 后台长观察 | 长时间插桩/抓包 → `job_start` 后台作业 |
| 静态↔动态对照 | 与 `rea-binary-reversing` 结论互链：同一行为两边各留一条 fact |

## 核心纪律（rea 翻译）

1. **谁执行、就观察谁**：先确认执行者是哪个进程/页面/设备（adb 里可能是多进程，
   浏览器里可能是 service worker），再挂观察面——挂错进程拿到的全是噪声。
2. **运行观察是事实，静态解释是推断**：hook 到 `loadUrl("https://x")` 是事实；
   静态看到字符串 `https://x` 只是候选。两者都要记录，但结论只建立在事实侧。
3. **不扩大动作面**：观察就观察——注入、启动、附加本身会改变目标生命周期，
   记录你做了什么（spawn/attach、改了什么 hook），不要顺手改目标行为再拿改过的行为当结论。

## 工作流

### 1. 选观察面（按问题挑，不全家桶）

| 要回答的问题 | 观察面 |
|---|---|
| 调了哪些接口/域名、传了什么参数 | 流量捕获（平台 traffic 或 mitmproxy） |
| 某函数真参/返回值、分支走向 | frida hook（函数入口/出口打日志） |
| 校验怎么过（root/证书/签名/frida 检测） | frida hook 校验函数返回；按需 spawn 注入 |
| 进程行为（文件/网络/子进程） | `strace -f -e trace=file,network`（桌面）或 `adb logcat` |
| 浏览器/Electron 页面 JS 行为 | playwright-cli 场景回放 / Electron `--inspect` + CDP |
| 内存中的密钥/字符串 | frida `Memory.scan` / gdb `find` |

### 2. Android/iOS 动态链（真机或模拟器）

```bash
frida-ps -U                          # 先确认目标进程名/pid（谁执行）
frida -U -f <pkg> -l hook.js         # spawn 注入（要看启动早期行为用 spawn，否则 attach）
objection -g <pkg> explore           # 快速交互：内存/文件/ssl pinning 探测
adb logcat -s <tag>                  # 平台日志做交叉佐证
```

hook 模板（写进 hook.js，输入输出都打日志、带时间戳）：

```js
Java.perform(function () {
  const Sign = Java.use('<签名类全名>');
  Sign.<方法>.implementation = function () {
    console.log('[hook] in=' + JSON.stringify(Array.prototype.slice.call(arguments)));
    const r = this.<方法>.apply(this, arguments);
    console.log('[hook] out=' + r);
    return r;
  };
});
```

- **证书/root 校验**：在 `task_scope` 授权范围内按需做 hook 绕过（frida 脚本或 objection `ssl pinning`，亦可用 `mobile_frida_hook` / `mobile_dynamic_crawl_and_fuzz`），
  目的是读取授权流量并验证接口/漏洞影响，不得用于非授权破坏或分发。
- **无设备**：回到静态 + 流量模拟（`binary-mobile-reversing` 的替代路径），明确写
  「动态行为未确认，需设备」。

### 3. 桌面 / 原生进程

```bash
strace -f -e trace=file,network,execve -o trace.log ./target 2>&1
gdb -batch -ex 'break <sym>' -ex run -ex bt ./target     # 命中断点拿调用栈
frida -f ./target -l hook.js                             # 原生函数 hook（按符号/偏移）
```

### 4. 浏览器 / Electron

- SPA/登录态场景：优先使用 ARTEX 原生浏览器工具（`web_crawl_spa`、`web_crawl_state_graph`、`request_human_browser_clearance`）或 `playwright-cli` 做点击/导航/输入回放，配合平台流量
  捕获拿行为 + 接口两路证据；
- Electron：`--inspect` 或 CDP 读主进程 JS 行为；js_audit 拿静态面，运行行为用本链
  路确认（如 preload 里 IPC 是否真被调用）；
- 只观察页面行为，不修改 DOM 后把改过的行为当原行为记录。

### 5. 静态 ↔ 动态对照（rea 的 signature 工作流）

对同一结论做两侧记录：
- 静态侧：字节/字符串/反汇编事实（来自 `rea-binary-reversing` 的 fact）；
- 动态侧：hook/抓包/日志事实（本技能）；
- 对照结论：一致 → 升级置信度；不一致 → 以动态为准，静态侧 fact 注明「与运行事实冲突」。
- 版本对比（rea 的 compare 流程）：两个版本各取同函数 hook 输出/同路径抓包，
  差异按「事实差异」记录，不推断动机。

## 输出规范

- fact 必带：观察环境（设备/进程/页面）、注入方式（spawn/attach）、时间窗、原始日志摘录；
- hook 日志/抓包文件 → `save_evidence`（原样存，不加工）；
- 结论只写「观察到什么」；「为什么这样」单独标注为推断；
- 静态与动态冲突时，明确写谁覆盖谁，并保留两侧证据链接。

## 工具链映射（rea bridge → 平台现有能力）

| rea 能力 | 平台落地方式 | 决策 |
|---|---|---|
| frida 插桩（bridge/android） | Bash `frida`/`objection`（宿主环境，apk-reverse 自带脚本复用） | 直接映射 |
| mitmproxy 流量（bridge/mitmproxy） | 平台 traffic 捕获 / mitmproxy 宿主 | 直接映射，平台优先 |
| 进程捕获（bridge/process） | `strace`/`gdb`/`frida attach` | 直接映射 |
| 浏览器场景回放（`web_crawl_spa` / `capture_browser_scenario`） | `web_crawl_spa` / `web_crawl_state_graph` / `playwright-cli` skill | 平台工具优先，`playwright-cli` 补充 |
| Electron 运行观察（`list_electron_targets`） | `--inspect` + CDP + `js_audit` | 直接映射 |
| pwndbg/pwntools（bridge） | 宿主 gdb/pwntools，`rea-vuln-verification` 引用 | 复用宿主 |
| AgentEnv 环境打包（environments/desktop-build） | 不搬（rea 独有产品形态，平台无对应概念） | 不搬 |

## 参考索引

- [`references/runtime-observation.zh.md`](references/runtime-observation.zh.md)：运行时观察中文速查（Frida / 进程捕获 / 浏览器与 Electron / 静态↔动态对照）
- [`references/upstream/runtime-observation.md`](references/upstream/runtime-observation.md)：上游运行时观察原文镜像
- [`references/upstream/android-applications.md`](references/upstream/android-applications.md)：上游 Android 静态/JNI/JADX 观察原文镜像（平台工具映射见 `apk-reverse`）
- [`references/upstream/javascript-applications.md`](references/upstream/javascript-applications.md)：上游 JS / Electron / ASAR 分析原文镜像（平台工具映射见 `js_audit_*` 与 `web_crawl_spa`）
