"use client";

import Link from "next/link";

import { BookOpenIcon, CircleHelpIcon, RadarIcon, ShieldCheckIcon, TerminalIcon } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

const FLOW = [
  {
    title: "1. 配 LLM",
    body: "系统 → LLM：填 Key 即用；保存后点「激活」。额度页签可看各供应商套餐/余额；视觉模型可用「测试视觉」确认。",
    href: "/system/llm",
    action: "去配置",
  },
  {
    title: "2. 建任务",
    body: "任务 → 新建任务：写清目标、范围、验收标准；目标公司/资产范围确定授权边界。",
    href: "/function/tasks",
    action: "去建任务",
  },
  {
    title: "3. 自主推进",
    body: "任务详情打开「自主推进」；planner 派意图、worker 执行、证据/流量自动留痕。需要纠偏时用顶部「规划纠偏」。",
    href: "/function/tasks",
    action: "打开任务",
  },
  {
    title: "4. 复核与报告",
    body: "发现：用 triage/复核确认证据；流量页可回看每条请求响应，工具执行页汇总全部命令。",
    href: "/function/findings",
    action: "看发现",
  },
];

const MAP = [
  { name: "任务与执行", desc: "planner/worker、意图、规划纠偏、工具执行留痕", href: "/function/tasks" },
  { name: "出口与代理", desc: "代理池、Clash 节点、SSH 跳板、严格出口", href: "/system/proxypool" },
  { name: "漏洞情报", desc: "CVE/KEV/PoC 检索、EPSS、nuclei 模板", href: "/system/vulnintel" },
  { name: "监听器 / C2", desc: "监听器与会话、Agent 上报与目标出口回执", href: "/system/c2" },
  { name: "知识库", desc: "沉淀方法论与任务经验，供 planner 引用", href: "/system/knowledge" },
  { name: "宿主环境", desc: "宿主工具安装/体检、任务凭据池", href: "/system/hostenv" },
];

export default function HelpPage() {
  return (
    <div className="mx-auto flex w-full max-w-5xl flex-col gap-4 p-4 md:p-6">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <CircleHelpIcon className="size-5" /> 快速开始与帮助
          </CardTitle>
          <p className="text-muted-foreground text-sm">
            破军 = AI 自主渗透测试平台：planner/worker 多 Agent 推进，证据与流量全程留痕。仅限书面授权的测试范围。
          </p>
        </CardHeader>
        <CardContent className="grid gap-3 sm:grid-cols-2">
          {FLOW.map((s) => (
            <div key={s.title} className="rounded-lg border p-3">
              <div className="mb-1 flex items-center justify-between gap-2">
                <span className="font-medium text-sm">{s.title}</span>
                <Button asChild size="sm" variant="ghost" className="h-7 px-2">
                  <Link href={s.href}>{s.action}</Link>
                </Button>
              </div>
              <p className="text-muted-foreground text-xs leading-relaxed">{s.body}</p>
            </div>
          ))}
        </CardContent>
      </Card>

      <Alert>
        <ShieldCheckIcon />
        <AlertTitle>安全与授权边界</AlertTitle>
        <AlertDescription>
          只对书面授权范围内的资产测试；任务范围（task_scope）是唯一授权边界。凭据进保险库、取值写审计；全部命令留痕。
          严格出口开启后，目标流量不会从真实 IP 直连漏出。不要把平台生成物投递到未授权目标。
        </AlertDescription>
      </Alert>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <RadarIcon className="size-4" /> 功能地图
          </CardTitle>
        </CardHeader>
        <CardContent className="grid gap-2 sm:grid-cols-2">
          {MAP.map((m) => (
            <Link key={m.name} href={m.href} className="rounded-md border p-3 transition-colors hover:bg-muted/50">
              <div className="font-medium text-sm">{m.name}</div>
              <div className="text-muted-foreground text-xs">{m.desc}</div>
            </Link>
          ))}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <BookOpenIcon className="size-4" /> 常见问题
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <Faq q="页面提示“尚未配置 LLM”">
            系统 → LLM 添加并激活一个配置；如果是模型报错，到「日志」看错误分类与故障转移记录。
          </Faq>
          <Faq q="代理池显示全部不可用">
            先看「系统 → 代理池」的最近错误/熔断剩余；健康检查目标可改。保存代理池不会清掉熔断状态；
            录制代理没起来时出口会自动回退池/全局，严格模式下无可用出口会失败而不是直连。
          </Faq>
          <Faq q="想改规划方向">
            任务详情 →「规划纠偏」：调优先级、暂停/恢复待领意图、纠偏/终止运行中意图；规划者仍是唯一意图写者。
          </Faq>
          <Faq q="LLM 额度卡片查不到数字">
            额度页签按预设与 base_url 自动识别模板（DeepSeek/OpenRouter/智谱/New API 等），也可手选； 需要
            OAuth/中转站令牌的模板在「额度设置」里粘贴，令牌只存保险库。查询失败不影响模型调用。
          </Faq>
        </CardContent>
      </Card>

      <p className="flex items-center gap-1 text-muted-foreground text-xs">
        <TerminalIcon className="size-3.5" /> 更多：仓库 `docs/` 下有部署手册与使用说明。
      </p>
    </div>
  );
}

function Faq({ q, children }: { q: string; children: React.ReactNode }) {
  return (
    <div className="rounded-md border p-3">
      <div className="mb-1 font-medium">
        <Badge variant="secondary" className="mr-2">
          Q
        </Badge>
        {q}
      </div>
      <div className="text-muted-foreground text-xs leading-relaxed">{children}</div>
    </div>
  );
}
