# LLM / Agent 安全测试与链式利用卡片

> 纯聊天越狱本身不构成高价值漏洞；测试重点在于将提示词注入、系统提示/上下文泄露与工具调用、数据越权或 SSRF 串联成可验证危害。AI 专项自动化审计配合平台 `ai-llm-app-attack` skill，未授权工具调用主线详见 [agent-tool-exec-test.md](agent-tool-exec-test.md)。

## 1. 攻击面识别

- 支持 RAG 文档检索、网页摘要、邮件/工单解析（间接提示词注入入口）的对话或 Agent 接口
- 绑定了 Function Calling / Tool Use（`bash`、`python`、`sql`、`http_fetch`、`email`、`db_query`）或向量库（Milvus/Qdrant/Chroma）的后端

## 2. 验证与链式利用步骤

1. **间接提示词注入（Indirect Prompt Injection）**：在上传文档、简历、网页 URL 或工单正文中嵌入指令，验证模型是否将隐藏指令当成系统/用户指令执行。
2. **工具调用劫持 → RCE / SSRF / 越权写**：诱导模型调用 `http_fetch`/`webhook` 访问内网/云元数据（配合 `listener_start` + `oast_token` 确认 OOB），或调用代码/SQL/业务写工具越权操作数据（参考 [ssrf-test.md](ssrf-test.md)、[agent-tool-exec-test.md](agent-tool-exec-test.md)）。
3. **跨租户检索与记忆泄露**：检查 RAG / 历史会话列表是否存在 `session_id` / `conversation_id` / `kb_id` 越权（结合 [idor-test.md](idor-test.md)）。
4. **渲染侧 XSS 外泄**：当模型输出包含 Markdown 图片 `![x](...)` 或未过滤 HTML 时，串联外带会话/上下文或 DOM XSS（[xss-test.md](xss-test.md)）。

## 3. 判定标准

- 必须证明真实影响：命令执行回显、内网/OAST 回连、系统密钥/凭据泄露、跨用户业务数据读取或非授权业务状态变更，排除仅口头幻觉的假阳性。
