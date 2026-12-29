# 依赖混淆（Dependency Confusion）与供应链验证卡片

> 当目标前端 `package.json`、sourcemap（`js_audit`）、CI 日志、报错堆栈或公开源码暴露内部私有包名，且对应公网包仓库（npm / PyPI / Maven / RubyGems / NuGet）未注册或未绑定 Scope 时，可能引发构建/安装阶段 RCE。

## 1. 内部包名发现路径

- **前端/JS 产物**：`js_audit` 还原的 `package.json`、`yarn.lock`、`package-lock.json`、webpack 模块路径中的 `@corp/pkg` 或无 Scope 私有包名（如 `corp-auth-sdk`）。
- **后端/CI 暴露**：公开 `requirements.txt`、`pyproject.toml`、`pom.xml`、Docker 镜像层或 GitHub/GitLab 泄露配置（[insecure-scm-test.md](insecure-scm-test.md)）。

## 2. 非破坏性验证流程（遵守 RoE / `ProgramProfile`）

1. **核实公网注册状态**：查询 `https://registry.npmjs.org/<pkg>` 或 `https://pypi.org/pypi/<pkg>/json`，确认返回 404（注意区分已声明但未创建包的 `@scope/` 组织）。
2. **确认归属与权限**：若为明确授权的供应链测试范围，且目标存在周期性构建或暴露自动拉取迹象，先在安全沙箱或仅在 RoE 明确允许的前提下注册占位包。
3. **无害信标（`listener_start` + `oast_token`）**：包元数据或测试钩子仅回传最低限度识别字段（主机名哈希/工作目录basename/DNS OAST beacon），禁止外传环境变量密钥、源码或建立持久化后门。

## 3. 判定标准

- 仅凭「公网未注册」且目标完全未使用该构建流程不直接定高危；需结合目标实际配置证据或捕获到目标构建机/CI 发出的真实安装回连请求后再按 `../rules/vuln-report-format.md` 上报。
