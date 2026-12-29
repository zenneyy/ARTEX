# JS 逆向配合接口挖掘指南

> 进站强制步骤见 `dig-scope` §4.1：**不只抽 `/api/` path**。盐、密文 id 公钥、hidden/admin 路由、写死的演示号有就进清单，没有写「无」。演示号当钥匙，不是登录框字典。

## 使用场景

- 页面接口有加密参数，无法直接用 curl 重放
- 需要从前端 JS 发现隐藏 API 接口
- 需要了解签名/token 生成逻辑以构造任意请求
- 路由表里 hidden/admin、webpack 异步 chunk、写死演示号/测试租户

---

## 流程一：接口发现

### 1. 捕获网络请求与 SPA 路由

使用 ARTEX 原生浏览器/爬虫与代理工具发现动态接口：

```text
- 前端动态爬取与 XHR/fetch 捕获：调用 `web_crawl_spa` 或 `web_crawl_state_graph`（复杂 JS 站无凭据撑开路由可配合 `api-recon` 的 `runtime_harvest.js` / `preload.js`）
- 代理流量与重放分析：调用 `burp_get_proxy_history` / `burp_send_http_request` 筛选含业务参数的接口（`/user/`、`/api/`、`/order/`、`/account/`）
```

### 2. 从 JS 源码与 Sourcemap 批量提取接口

优先使用平台 **`js_audit`** 自动抽取 `<script src>`、还原 `.js.map` `sourcesContent`、识别硬编码密钥与接口/路由清单；或结合 `api-recon` 的 `harvest_static.py` 批量下载 chunk：

```bash
# 对已下载的 JS 目录 grep 接口路径与关键字段
grep -rhoE '"(/api/[^"]+)"' js/ | tr -d '"' | sort -u > discovered_apis.txt
grep -E "(userId|uid|token|sign|order|payment)" discovered_apis.txt
```

### 3. 在已提取的 JS 源码中检索关键字

对 `js_audit` 还原的 `jsmap/` 或本地提取的 `js/` 目录执行源码关键字检索：

```bash
grep -rnE "userId|/api/|Authorization|signature|encrypt|signRequest" js/ jsmap/
```

---

## 流程二：加密参数分析

适用于请求中有 `sign`/`_token`/`x-sign` 等加密参数。

### Step 1: 定位加密与组包调用点

1. 在 `js_audit` / `js/` 中搜索请求路径或签名头（如 `sign`、`x-sign`、`Authorization`、`setRequestHeader`）定位组包函数；
2. 若需运行时动态观测入参，可通过 `api-recon` 的 `preload.js` / `runtime_harvest.js`（或 `playwright-cli` 注入调试 hook）截获加密前明文参数与调用栈。

### Step 2: 分析调用栈与上下文源码

```text
典型调用栈（通过 Hook / DevTools 定位）：
  Frame 0: setRequestHeader (XMLHttpRequest)
  Frame 1: signRequest (utils.js:342)     ← 关注签名组装函数
  Frame 2: sendApiRequest (api.js:89)
  Frame 3: onClick (page.js:234)
```

读取本地提取的 `utils.js` 对应行区间（如 `sed -n '335,355p' js/utils.js`）还原算法与密钥来源。

### Step 3: 提取签名逻辑

常见签名算法模式：

```javascript
// 模式 1: 参数排序 + MD5
function signRequest(params) {
  const sorted = Object.keys(params).sort().map(k => `${k}=${params[k]}`).join('&');
  return md5(sorted + SECRET_KEY);
}

// 模式 2: timestamp + nonce + HMAC
function sign(data) {
  const ts = Date.now();
  const nonce = Math.random().toString(36).substr(2);
  return hmacSha256(ts + nonce + JSON.stringify(data), APP_SECRET);
}

// 模式 3: 固定 salt 拼接
const sign = md5(userId + ':' + timestamp + ':' + SALT);
```

### Step 4: 在 Node / 浏览器调试环境校验签名函数

```javascript
// 在抽取出的 JS 模块或受控运行时上下文中验证签名函数输出
const result = signRequest({ userId: "victim_id", action: "getInfo" });
```

### Step 5: Python 复现签名

```python
import hashlib
import hmac
import time
import random
import string

# MD5 签名复现
def sign_request(params: dict, secret_key: str) -> str:
    sorted_str = '&'.join(f"{k}={params[k]}" for k in sorted(params.keys()))
    return hashlib.md5((sorted_str + secret_key).encode()).hexdigest()

# HMAC-SHA256 签名复现
def sign_hmac(data: str, app_secret: str) -> str:
    ts = str(int(time.time() * 1000))
    nonce = ''.join(random.choices(string.ascii_lowercase, k=8))
    msg = ts + nonce + data
    return hmac.new(app_secret.encode(), msg.encode(), hashlib.sha256).hexdigest()

# 验证：Python 结果应与浏览器 JS 执行结果一致
```

---

## 流程三：隐藏接口发现

### 从 Webpack chunk 中提取

```bash
# 找 chunk 文件
curl -s "https://target.com" | grep -oP 'chunk\.[a-z0-9]+\.js'

# 下载所有 chunk
for chunk in $(curl -s "https://target.com" | grep -oP '"/static/js/[^"]+\.js"' | tr -d '"'); do
  curl -s "https://target.com$chunk" >> all_js.txt
done

# 提取路径
grep -oP '"(/[a-z]+){1,5}"' all_js.txt | sort -u | grep -v node_modules
```

### 从路由配置提取

```bash
# Vue/React 路由配置
grep -oP 'path:\s*["\x27][^"'\'']+' all_js.txt
grep -oP '"route":\s*["\x27][^"'\'']+' all_js.txt

# Axios 基础 URL
grep -oP 'baseURL:\s*["\x27][^"'\'']+' all_js.txt
grep -oP 'BASE_API\s*=\s*["\x27][^"'\'']+' all_js.txt
```

---

## 流程四：API 参数枚举

发现接口后，枚举参数找越权/注入点：

```python
import requests

# 对发现的接口逐个测试
discovered_apis = [
    "/api/v1/user/info",
    "/api/v1/order/list",
    "/api/v2/account/profile",
]

session = requests.Session()
session.headers.update({"Authorization": "Bearer YOUR_TOKEN"})

for api in discovered_apis:
    r = session.get(f"https://target.com{api}")
    print(f"[{r.status_code}] {api} - {len(r.text)} bytes")
    if r.status_code == 200:
        # 记录响应中的 ID 字段，用于后续越权测试
        data = r.json()
        print(f"  响应字段: {list(data.keys()) if isinstance(data, dict) else 'array'}")
```
