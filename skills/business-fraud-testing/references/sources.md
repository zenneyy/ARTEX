# 调研来源与使用边界

> 本文件记录 `business-fraud-testing` 调研时参考的公开资料、许可证/使用方式与可借鉴点。
> 原则：**只写原创中文摘要 + 链接**；不复制正文、代码、图片、数据集；许可证不明时只做链接与思路。

## 1. 框架/分类

| 来源 | 地址 | 许可证/条款 | 使用方式 |
|---|---|---|---|
| MITRE CTID Fraud Matrix | https://ctid.mitre.org/fraud | MITRE 使用条款（需署名） | 阶段/技术分类框架，自写摘要；不复制矩阵内容 |
| MITRE ATT&CK | https://attack.mitre.org/ | MITRE 使用条款 | 账号/入口/规避相关战术编号映射，自写摘要 |
| OWASP WSTG（业务逻辑测试） | https://owasp.org/www-project-web-security-testing-guide/ | CC BY-SA 4.0 | **自写摘要 + 链接**，不整段移植（避免 SA 污染） |
| PortSwigger Web Security Academy（逻辑漏洞） | https://portswigger.net/web-security/logic-flaws | 版权内容 | **只链接**，不复制正文/实验内容 |

## 2. 风控/反欺诈知识库

| 来源 | 地址 | 许可证/条款 | 使用方式 |
|---|---|---|---|
| FraudFlow（RiskFlow Labs） | https://github.com/riskflow-labs/FraudFLow | Apache-2.0 | 借鉴“行业—场景—链路—步骤—手法—信号—控制点”的结构；不复制其数据文件；改编处注明来源 |
| risk-hub | https://github.com/zhengpeitao/risk-hub | 未标许可证 | **只链接/思路**；不复制 README/文章正文 |
| awesome-risk-control | https://github.com/yangliang1415/awesome-risk-control | 未标许可证 | **只链接/思路**；规则引擎/特征中心等概念自写摘要 |
| AI4Risk/awesome-fraud-detection | https://github.com/AI4Risk/awesome-fraud-detection | Apache-2.0（以仓库 LICENSE 为准） | 论文/数据集索引，只链接；不下载/不再分发数据集 |
| safe-graph/graph-fraud-detection-papers | https://github.com/safe-graph/graph-fraud-detection-papers | 见仓库 LICENSE | 图方法/数据集索引，只链接 |
| FeeiCN/security-engineering | https://github.com/FeeiCN/security-engineering | 未标许可证 | 逻辑缺陷/业务滥用分类思路，只链接；不复制章节 |
| MISP | https://github.com/MISP/MISP | AGPL-3.0 | 只作为威胁情报平台/情报共享概念参考，不集成代码 |
| StalkPhish | https://github.com/t3l3machus/StalkPhish | 见仓库 LICENSE | 钓鱼套件情报思路，只链接；不复制代码/样本 |

## 3. 行业报告/公开研究

| 来源 | 地址 | 使用方式 |
|---|---|---|
| 威胁猎人：互联网黑灰产研究/年度报告 | https://www.threathunter.cn/research/topics/black-grey-industry | 公开报告；引用事实/趋势并注明来源，不整段复制 |
| 中国金融黑灰产治理研究报告（2025） | 公开 PDF（媒体/研究机构转载） | 引用分类/趋势，注明报告名；不复制图表/长段 |
| 民生银行：黑灰产欺诈分析及欺诈风险对抗模型体系研究 | https://www.secrss.com/articles/57362 | 引用“逻辑绕过/篡改/伪装/要素劫持/自动操作/认证伪造/变现洗白”分类思路，自写摘要 |
| 经济观察网/腾讯安全等公开报道 | 媒体链接 | 只作背景，不当作事实断言；比例/规模数据标注来源与年份 |

## 4. 可借鉴点（已转成原创内容）

- **七段链路**：情报/踩点 → 资源 → 身份/账号 → 入口 → 规避 → 滥用 → 变现；
- **资源商品化**：手机号/接码、设备/云手机、代理/住宅 IP、账号农场、数据料、支付通道；
- **机器 vs 真人众包**：单账号特征 vs 关联图谱；
- **场景矩阵**：注册/邀请、营销权益、交易退款、内容评价、KYC、团伙变现；
- **控制点**：资格唯一性、服务端重算、幂等、频控、图谱关联、人工复核、成本视角；
- **AI 趋势**：合成材料、AI 晒单/退款证据、Agent 自动化；只写检测/验证，不写制作方法。

## 5. 明确不做

- 不复制任何第三方 README/文章/报告正文、图表、数据集、代码；
- 不提供接码/代理/账号/料/打码平台的名称、地址、联系方式、购买流程；
- 不提供真实证件/人脸/流水/合同制作方法；
- 不提供资金操作、洗钱、跑分、拒付的具体操作步骤；
- 不提供免杀/EDR 绕过、C2 二开、住宅 IP 池运营。

发现来源许可证与上述不一致：先停用相关内容并在本文件及任务 `record_fact` 中登记变更原因，再决定是否保留。
