"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  CheckCircle2Icon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  ServerIcon,
  ShieldAlertIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { Agent, HexStrikeStatusResponse, MCPPreset, MCPServer, MCPTool } from "@/lib/types";

type Transport = "stdio" | "http" | "sse";
type FormState = {
  name: string;
  transport: Transport;
  command: string;
  args: string;
  url: string;
  env: string;
  insecure: boolean;
};
const emptyForm: FormState = {
  name: "",
  transport: "stdio",
  command: "",
  args: "",
  url: "",
  env: "",
  insecure: false,
};

// 离线/旧服务端兜底预设目录；运行时优先从 api.mcpPresets() 动态拉取宿主真实路径与端口。
const FALLBACK_MCP_PRESETS: MCPPreset[] = [
  {
    name: "playwright",
    title: "Playwright 浏览器",
    description: "浏览器自动化：真实渲染页面、截图、读取 DOM、填表单。",
    transport: "stdio",
    command: "npx",
    args: "@playwright/mcp@latest --headless --no-sandbox",
    requires: "镜像已内置；裸机需 node ≥ 20",
  },
  {
    name: "chrome-devtools",
    title: "Chrome DevTools",
    description: "Chrome 原生调试协议：性能追踪、网络请求、控制台与 DOM 检查。",
    transport: "stdio",
    command: "npx",
    args: "chrome-devtools-mcp@latest --headless",
    requires: "需本机 Chrome/Chromium",
  },
  {
    name: "burp",
    title: "Burp Suite 官方 MCP",
    description: "直连 Burp Suite Pro 官方 MCP 扩展（proxy history、Scanner、Repeater、Sitemap）。",
    transport: "sse",
    url: "http://127.0.0.1:9876/sse",
    requires:
      "需 Burp 安装官方 MCP 扩展并开启 9876 端口；亦可在「系统配置 → Burp Suite Pro」配置 Vault 密钥与自动级联代理",
  },
  {
    name: "burp-bridge",
    title: "Burp Suite Pro 智能桥 (REST+MCP)",
    description: "ARTEX 三通道桥接：主动扫描、BCheck 管理、Organizer 入队、JWT/GraphQL/Intruder 与双向作用域同步。",
    transport: "stdio",
    command: "python3",
    args: "skills/web-hunter/scripts/burp_mcp_server.py",
    requires: "镜像已内置；在「系统配置 → Burp Suite Pro」统一配置 :1337 REST / :9876 MCP / :8080 Proxy",
  },
  {
    name: "fetch",
    title: "Fetch 网页抓取",
    description: "抓取网页并把正文转成 Markdown 供分析（外部资料、文档）。",
    transport: "stdio",
    command: "uvx",
    args: "mcp-server-fetch",
    requires: "需 uv（pip install uv）",
  },
  {
    name: "sequential-thinking",
    title: "Sequential Thinking",
    description: "分步推理草稿板：把复杂问题拆成可回退的思考链。",
    transport: "stdio",
    command: "npx",
    args: "@modelcontextprotocol/server-sequential-thinking",
    requires: "需 node ≥ 18",
  },
  {
    name: "memory",
    title: "Memory 知识库",
    description: "跨会话持久化的实体/关系记忆（本地 JSON）。",
    transport: "stdio",
    command: "npx",
    args: "@modelcontextprotocol/server-memory",
    requires: "需 node ≥ 18",
  },
  {
    name: "filesystem",
    title: "Filesystem 文件访问",
    description: "读写指定目录下的文件（默认限定任务数据目录）。",
    transport: "stdio",
    command: "npx",
    args: "@modelcontextprotocol/server-filesystem /opt/artex/data",
    requires: "需 node ≥ 18；路径按需修改",
  },
  {
    name: "hexstrike",
    title: "HexStrike 工具桥",
    description: "桥接 150+ 安全工具（nmap/sqlmap/metasploit/nuclei/ghidra…），AI 统一调度。",
    transport: "stdio",
    command: "python3",
    args: "mcp-servers/hexstrike-ai/hexstrike_mcp.py --server http://127.0.0.1:8888",
    requires: "先把 hexstrike-ai 克隆到 mcp-servers/ 并启动 hexstrike_server.py（:8888）",
  },
  {
    name: "fofa",
    title: "FOFA 资产测绘",
    description: "按域名/证书/端口/指纹搜资产（内置 one-fox 通道与多账号轮换）。",
    transport: "stdio",
    command: "uv",
    args: "--directory mcp-servers/fofa run python fofa.py",
    requires: "需 uv（--with-tools 已装）；环境变量填 FOFA_EMAIL/FOFA_KEY",
  },
  // 以下三个为资产测绘/空间引擎的官方 MCP（issue #103）：
  // - Quake / Censys 是官方托管（Streamable HTTP），env 即认证请求头；
  // - ZoomEye 是官方 PyPI 包（zoomeye-ai/mcp_zoomeye），uvx 直接拉起。
  // 均只填 Key 即可用；预设只是表单模板，保存前不落库，不会覆盖用户已有配置。
  {
    name: "quake",
    title: "Quake 资产测绘",
    description: "360 Quake 官方 MCP：按 DSL 搜 IP/端口/域名/服务资产，聚合统计、企业与单位资产查询、扫描任务历史。",
    transport: "http",
    url: "https://quake.360.net/mcp/",
    requires: "请求头填 X-QuakeToken=<个人中心 API Token>；按平台积分计费",
    env: "X-QuakeToken=",
    tools: [
      "quake_service_data",
      "quake_service_aggregation",
      "compound_expand",
      "compound_expand_status",
      "compound_expand_result",
      "scan_task_history",
      "runtime_scan_result",
      "scan_target",
      "quake_company_asset_search",
      "quake_company_asset_aggregation",
      "quake_company_unit_search",
      "quake_company_unit_aggregation",
      "quake_company_business_info_search",
    ],
  },
  {
    name: "censys",
    title: "Censys 资产测绘",
    description: "Censys 官方托管 MCP：自然语言转 CenQL 搜互联网资产、主机暴露面分析、CVE 影响排查与查询语法辅助。",
    transport: "http",
    url: "https://mcp.platform.censys.io/platform/mcp/",
    requires:
      "请求头填 Authorization=Bearer <个人访问令牌> 与 X-Organization-ID=<组织ID>；该 server 列工具也要认证，填好后点「刷新」",
    env: "Authorization=Bearer \nX-Organization-ID=",
    tools: [
      "investigate_host",
      "discover_attack_surface",
      "retrieve_cve_details",
      "investigate_cve",
      "validate_censys_query",
      "generate_query",
      "generate_and_search_query",
      "search_field_help",
      "get_query_examples",
      "list_available_data_definition_groups",
      "list_available_data_definitions",
      "get_data_definition",
    ],
  },
  {
    name: "zoomeye",
    title: "ZoomEye 资产测绘",
    description: "知道创宇 ZoomEye 官方 MCP：按 dork 搜主机/Web 资产（IPv4/IPv6/网站），附漏洞库按编号或关键词查询。",
    transport: "stdio",
    command: "uvx",
    args: "mcp-server-zoomeye",
    requires: "需 uv（--with-tools 已装，首次 uvx 自动拉包）；环境变量填 ZOOMEYE_API_KEY",
    env: "ZOOMEYE_API_KEY=",
    tools: ["zoomeye_search", "zoomeye_vuldb_by_id", "zoomeye_vuldb_by_keyword"],
  },
  {
    name: "context7",
    title: "Context7 文档检索",
    description: "按库名检索最新官方文档与用法（写 PoC 时查 API）。",
    transport: "stdio",
    command: "npx",
    args: "@upstash/context7-mcp",
    requires: "需 node ≥ 18；高频使用可在环境变量填 API_KEY",
  },
];

// 旧库/未检查的服可能只有 mcp_tools_cache 没有 tool_count，两者取大值。
function mcpToolCount(server: MCPServer): number {
  const cached = server.tools ? server.tools.length : 0;
  return Math.max(server.tool_count ?? 0, cached);
}

// Shell-aware argument tokenizer preserving single/double quotes and backslash escapes.
function parseArgsInput(raw: string): string[] {
  const out: string[] = [];
  let cur = "";
  let inToken = false;
  let quote: "'" | '"' | null = null;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote) {
      if (ch === "\\" && quote === '"' && i + 1 < raw.length) {
        cur += raw[++i];
        inToken = true;
      } else if (ch === quote) {
        quote = null;
      } else {
        cur += ch;
        inToken = true;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      inToken = true;
    } else if (ch === "\\" && i + 1 < raw.length) {
      cur += raw[++i];
      inToken = true;
    } else if (/\s/.test(ch)) {
      if (inToken) {
        out.push(cur);
        cur = "";
        inToken = false;
      }
    } else {
      cur += ch;
      inToken = true;
    }
  }
  if (inToken) out.push(cur);
  return out;
}

function formatArgsInput(args: string[] | undefined): string {
  return (args ?? [])
    .map((a) => (/[\s"'\\]/.test(a) ? `"${a.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"` : a))
    .join(" ");
}

// McpHealthBadge 展示最近一次启动/手动检查的结果：已隔离 / 未检查 / 健康（延迟）/ 异常。
// 异常时 title 带脱敏错误，卡片正文还会显示一行错误摘要。
function McpHealthBadge({ server }: { server: MCPServer }) {
  if (server.quarantined) {
    return (
      <Badge variant="destructive" className="gap-1" title="工具描述触发 rug-pull / 提示注入隔离，需人工审批解除">
        <ShieldAlertIcon className="size-3" />
        已隔离
      </Badge>
    );
  }
  if (!server.enabled) {
    return <Badge variant="outline">已停用</Badge>;
  }
  if (server.last_ok == null) {
    return <Badge variant="outline">未检查</Badge>;
  }
  if (server.last_ok) {
    return (
      <Badge variant="secondary" className="gap-1" title={server.last_check_at}>
        <span className="size-1.5 rounded-full bg-emerald-500" />
        健康
        {server.last_latency_ms ? ` · ${server.last_latency_ms}ms` : ""}
      </Badge>
    );
  }
  return (
    <Badge variant="destructive" title={server.last_error ? server.last_error : "健康检查失败"}>
      异常
    </Badge>
  );
}

export default function MCPPage() {
  const [servers, setServers] = React.useState<MCPServer[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [visibility, setVisibility] = React.useState<Record<number, string[]>>({});

  const [open, setOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<MCPServer | null>(null); // null = add mode
  // 删除二次确认（对齐 tasks/skills 的标准交互：删除直接改 agent 可用的工具面，必须确认）
  const [pendingDelete, setPendingDelete] = React.useState<MCPServer | null>(null);
  const [deleting, setDeleting] = React.useState(false);
  const [tab, setTab] = React.useState<"config" | "tools">("config");
  const [form, setForm] = React.useState<FormState>(emptyForm);
  // 预设带来的 Key 变量名模板与官方工具清单（只在「从预设添加」时有值）。
  const [presetEnv, setPresetEnv] = React.useState("");
  const [presetTools, setPresetTools] = React.useState<string[]>([]);
  const [saving, setSaving] = React.useState(false);
  const [testingId, setTestingId] = React.useState<number | null>(null);
  const [approvingId, setApprovingId] = React.useState<number | null>(null);
  const [tools, setTools] = React.useState<MCPTool[]>([]);
  const [toolsLoading, setToolsLoading] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);
  const [hexstrike, setHexstrike] = React.useState<HexStrikeStatusResponse | null>(null);
  const [hexstrikeProbing, setHexstrikeProbing] = React.useState(false);
  const [hexstrikeUrl, setHexstrikeUrl] = React.useState("");
  const [presets, setPresets] = React.useState<MCPPreset[]>(FALLBACK_MCP_PRESETS);
  const [busyToggleId, setBusyToggleId] = React.useState<number | null>(null);
  const loadSeqRef = React.useRef(0);

  const loadHexstrike = React.useCallback(async (probe = false, customUrl?: string) => {
    setHexstrikeProbing(true);
    try {
      const res = await api.hexstrikeStatus({
        probe,
        url: customUrl?.trim() || undefined,
      });
      setHexstrike({
        ...res,
        available: Array.isArray(res.available) ? res.available : [],
        missing: Array.isArray(res.missing) ? res.missing : [],
      });
      if (probe && res.server_probe) {
        if (res.server_probe.reachable) {
          toast.success(`HexStrike 回环连通（HTTP ${res.server_probe.status_code ?? 200}）`);
        } else {
          toast.warning(`HexStrike 未连通：${res.server_probe.error ?? "连接失败"}`);
        }
      }
    } catch (e) {
      if (probe) {
        toast.error(`HexStrike 探测失败：${(e as Error).message}`);
      }
    } finally {
      setHexstrikeProbing(false);
    }
  }, []);

  const load = React.useCallback(() => {
    const seq = ++loadSeqRef.current;
    api
      .agents()
      .then((as) => {
        if (loadSeqRef.current === seq) setAgents(as);
      })
      .catch(() => {
        /* ignore */
      });
    api
      .mcpPresets()
      .then((res) => {
        if (loadSeqRef.current === seq && res?.presets?.length) setPresets(res.presets);
      })
      .catch(() => {
        /* keep fallback presets */
      });
    void loadHexstrike(false);
    api
      .mcpServers()
      .then((ss) => {
        if (loadSeqRef.current !== seq) return;
        setServers(ss);
        for (const s of ss) {
          void api
            .resourceVisibility("mcp", s.id)
            .then((ids) => {
              if (loadSeqRef.current === seq) setVisibility((v) => ({ ...v, [s.id]: ids }));
            })
            .catch(() => {
              /* ignore */
            });
        }
      })
      .catch(() => {
        /* ignore */
      });
  }, [loadHexstrike]);
  React.useEffect(() => {
    load();
  }, [load]);

  function setF(patch: Partial<FormState>) {
    setForm((f) => ({ ...f, ...patch }));
  }

  function parseEnv(text: string): Record<string, string> {
    const out: Record<string, string> = {};
    for (const line of text.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const idx = trimmed.indexOf("=");
      if (idx > 0) {
        const key = trimmed.slice(0, idx).trim();
        if (key) out[key] = trimmed.slice(idx + 1).trim();
      }
    }
    return out;
  }
  function envToText(env: Record<string, string> | undefined): string {
    return Object.entries(env ?? {})
      .map(([k, v]) => `${k}=${v}`)
      .join("\n");
  }

  function openAdd() {
    setEditing(null);
    setForm(emptyForm);
    setPresetEnv("");
    setPresetTools([]);
    setTools([]);
    setTab("config");
    setOpen(true);
  }

  function openPreset(p: MCPPreset) {
    setEditing(null);
    const t: Transport = p.transport === "http" || p.transport === "sse" ? p.transport : "stdio";
    setForm({
      name: p.name,
      transport: t,
      command: p.command ?? "",
      args: p.args ?? "",
      url: p.url ?? "",
      env: p.env ?? "",
      insecure: false,
    });
    // 记住该预设声明的 Key 变量名与官方工具清单，供表单下方提示展示。
    setPresetEnv(p.env ?? "");
    setPresetTools(p.tools ?? []);
    setTools([]);
    setTab("config");
    setOpen(true);
  }

  function openEdit(s: MCPServer) {
    setEditing(s);
    setForm({
      name: s.name,
      transport: s.transport,
      command: s.command ?? "",
      args: formatArgsInput(s.args),
      url: s.url ?? "",
      env: envToText(s.env),
      insecure: s.insecure ?? false,
    });
    setPresetEnv("");
    setPresetTools([]);
    setTab("config");
    setOpen(true);
    void loadTools(s.id);
  }

  async function loadTools(id: number) {
    setToolsLoading(true);
    try {
      setTools(await api.mcpTools(id));
    } catch {
      setTools([]);
    } finally {
      setToolsLoading(false);
    }
  }

  async function saveForm() {
    if (!form.name.trim()) {
      toast.error("请填写名称");
      return;
    }
    if (form.transport === "stdio" && !form.command.trim()) {
      toast.error("请填写命令");
      return;
    }
    if (form.transport !== "stdio" && !form.url.trim()) {
      toast.error("请填写远程 URL");
      return;
    }
    setSaving(true);
    try {
      const base =
        form.transport !== "stdio"
          ? {
              transport: form.transport,
              url: form.url.trim(),
              command: "",
              args: [] as string[],
              env: parseEnv(form.env), // 远程模式下 env 即请求头
              insecure: form.insecure,
            }
          : {
              transport: "stdio" as const,
              command: form.command.trim(),
              args: parseArgsInput(form.args),
              env: parseEnv(form.env),
              insecure: false,
            };
      await api.saveMcpServer({
        ...(editing ? { id: editing.id } : {}),
        name: form.name.trim(),
        enabled: editing ? editing.enabled : true,
        ...base,
      });
      toast.success(editing ? "已保存" : "已添加 MCP 服务器");
      if (!editing) setOpen(false);
      load();
    } catch (e) {
      toast.error(`保存失败：${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function refreshTools() {
    if (!editing) return;
    setRefreshing(true);
    try {
      const t = await api.refreshMcpServer(editing.id);
      setTools(t);
      toast.success(`发现 ${t.length} 个工具`);
      load();
    } catch (e) {
      toast.error(`刷新失败：${(e as Error).message}`);
    } finally {
      setRefreshing(false);
    }
  }

  async function removeServer(s: MCPServer) {
    setDeleting(true);
    try {
      await api.deleteMcpServer(s.id);
      toast.success(`已删除：${s.name}`);
      setOpen(false);
      load();
      setPendingDelete(null);
    } catch (e) {
      toast.error(`删除失败：${(e as Error).message}`);
    } finally {
      setDeleting(false);
    }
  }

  async function testServer(s: MCPServer) {
    setTestingId(s.id);
    try {
      const res = await api.testMcpServer(s.id);
      if (res.ok) {
        toast.success(
          `「${s.name}」连接正常 · ${res.latency_ms}ms · ${res.tool_count} 个工具${res.quarantined ? "（注意：触发隔离）" : ""}`,
        );
        if (editing?.id === s.id && res.tools) {
          setTools(res.tools);
        }
      } else {
        toast.error(`「${s.name}」连通性失败：${res.error || "未知错误"}`);
      }
      load();
    } catch (e) {
      toast.error(`测试失败：${(e as Error).message}`);
    } finally {
      setTestingId(null);
    }
  }

  async function approveServer(s: MCPServer) {
    setApprovingId(s.id);
    try {
      await api.approveMcpServer(s.id);
      toast.success(`已审批解除「${s.name}」隔离并确认工具指纹`);
      if (editing?.id === s.id) {
        setEditing({ ...s, quarantined: false, tools_changed: false });
      }
      load();
    } catch (e) {
      toast.error(`审批失败：${(e as Error).message}`);
    } finally {
      setApprovingId(null);
    }
  }

  async function toggleEnabled(s: MCPServer) {
    if (busyToggleId !== null) return;
    setBusyToggleId(s.id);
    try {
      await api.saveMcpServer({ ...s, enabled: !s.enabled });
      load();
    } catch (e) {
      toast.error(`操作失败：${(e as Error).message}`);
    } finally {
      setBusyToggleId(null);
    }
  }

  async function toggleVisibility(serverId: number, agentId: string, agentName: string) {
    const on = (visibility[serverId] ?? []).includes(agentId);
    try {
      await api.toggleVisibility(agentId, "mcp", serverId, !on);
      toast.success(`${on ? "取消" : "授予"}「${agentName}」可见`);
      load();
    } catch (e) {
      toast.error(`操作失败：${(e as Error).message}`);
    }
  }

  function renderForm() {
    return (
      <div className="grid gap-4 py-4">
        <div className="grid gap-2">
          <Label>传输方式</Label>
          <div className="flex gap-2">
            <Button
              type="button"
              variant={form.transport === "stdio" ? "default" : "outline"}
              onClick={() => setF({ transport: "stdio" })}
            >
              stdio（本地）
            </Button>
            <Button
              type="button"
              variant={form.transport === "http" ? "default" : "outline"}
              onClick={() => setF({ transport: "http" })}
            >
              http（远程）
            </Button>
            <Button
              type="button"
              variant={form.transport === "sse" ? "default" : "outline"}
              onClick={() => setF({ transport: "sse" })}
            >
              sse（旧版）
            </Button>
          </div>
        </div>
        <div className="grid gap-2">
          <Label htmlFor="m-name">名称</Label>
          <Input
            id="m-name"
            placeholder="filesystem"
            value={form.name}
            onChange={(e) => setF({ name: e.target.value })}
          />
        </div>
        {form.transport === "stdio" ? (
          <>
            <div className="grid gap-2">
              <Label htmlFor="m-cmd">命令</Label>
              <Input
                id="m-cmd"
                className="font-mono"
                placeholder="npx"
                value={form.command}
                onChange={(e) => setF({ command: e.target.value })}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="m-args">参数（空格分隔）</Label>
              <Input
                id="m-args"
                className="font-mono"
                placeholder="-y @modelcontextprotocol/server-filesystem /data"
                value={form.args}
                onChange={(e) => setF({ args: e.target.value })}
              />
            </div>
          </>
        ) : (
          <div className="grid gap-2">
            <Label htmlFor="m-url">远程 URL</Label>
            <Input
              id="m-url"
              className="font-mono"
              placeholder="https://mcp.example.com/mcp"
              value={form.url}
              onChange={(e) => setF({ url: e.target.value })}
            />
            <label htmlFor="m-insecure" className="flex items-center gap-2 text-sm">
              <Checkbox
                id="m-insecure"
                checked={form.insecure}
                onCheckedChange={(v) => setF({ insecure: v === true })}
              />
              跳过 TLS 证书校验（自签证书）
            </label>
          </div>
        )}
        <div className="grid gap-2">
          <Label htmlFor="m-env">
            {form.transport !== "stdio"
              ? "请求头（每行 KEY=VALUE，如 Authorization=Bearer xxx）"
              : "环境变量（每行 KEY=VALUE）"}
          </Label>
          <Textarea
            id="m-env"
            className="font-mono"
            placeholder={form.transport !== "stdio" ? "Authorization=Bearer xxxx" : "API_KEY=xxxx\nFOO=bar"}
            value={form.env}
            onChange={(e) => setF({ env: e.target.value })}
          />
          {presetEnv ? (
            <p className="text-muted-foreground text-xs">
              补全预设模板「<code className="font-mono">{presetEnv.trim()}</code>
              」的值即可；无需的变量行可删掉。
            </p>
          ) : null}
          {presetTools.length > 0 ? (
            <p className="text-muted-foreground text-xs leading-relaxed">
              官方工具（连接后以实际发现为准）：
              <span className="font-mono">{presetTools.join("、")}</span>
            </p>
          ) : null}
          {editing ? (
            <p className="text-muted-foreground text-xs">
              安全提示：保留 <code className="font-mono">****</code> 或 <code className="font-mono">__masked__</code>{" "}
              脱敏前缀的变量行在保存时会保留 Vault 密文，不会覆盖为掩码。
            </p>
          ) : null}
          {editing && (editing.quarantined || editing.tools_changed || (editing.tools_suspicious ?? 0) > 0) ? (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-destructive/40 bg-destructive/10 p-2.5 text-xs">
              <div className="flex items-center gap-1.5 text-destructive">
                <AlertTriangleIcon className="size-4 shrink-0" />
                <span>
                  {editing.quarantined
                    ? "该 MCP 因工具描述疑似注入被隔离（已禁止装配）。确认可信后可手动解除隔离。"
                    : "该 MCP 工具指纹发生变更，请确认工具列表后审批。"}
                </span>
              </div>
              <Button
                type="button"
                size="xs"
                variant="outline"
                disabled={approvingId === editing.id}
                onClick={() => void approveServer(editing)}
              >
                <CheckCircle2Icon className="mr-1 size-3.5" />
                {approvingId === editing.id ? "审批中…" : "确认并解除隔离"}
              </Button>
            </div>
          ) : null}
        </div>
      </div>
    );
  }

  function renderTools() {
    let toolsBody: React.ReactNode;
    if (toolsLoading) {
      toolsBody = <p className="text-muted-foreground text-sm">加载中…</p>;
    } else if (tools.length === 0) {
      toolsBody = <p className="text-muted-foreground text-sm">尚未发现工具，点击刷新重新获取。</p>;
    } else {
      toolsBody = (
        <div className="flex flex-col divide-y">
          {tools.map((t) => (
            <div key={t.name} className="py-2.5">
              <code className="font-mono text-sm">{t.name}</code>
              {t.description && <p className="mt-0.5 text-muted-foreground text-xs leading-relaxed">{t.description}</p>}
            </div>
          ))}
        </div>
      );
    }

    return (
      <div className="flex flex-col gap-3 py-4">
        <div className="flex items-center justify-between">
          <span className="text-muted-foreground text-sm">{tools.length} 个工具</span>
          <Button size="sm" variant="outline" disabled={refreshing} onClick={refreshTools}>
            <RefreshCwIcon className={refreshing ? "animate-spin" : ""} /> 刷新
          </Button>
        </div>
        {toolsBody}
      </div>
    );
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">MCP</h1>
        <p className="text-muted-foreground text-sm">外部 MCP 工具服务器 · 按 Agent 授权可见</p>
      </div>

      {hexstrike && (
        <Card className="gap-3">
          <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex flex-wrap items-center gap-2">
              <CardTitle className="text-base">HexStrike 工具集与回环探测</CardTitle>
              <Badge variant={(hexstrike.available?.length ?? 0) > 0 ? "secondary" : "outline"}>
                可用 {hexstrike.available?.length ?? 0}
              </Badge>
              {(hexstrike.missing?.length ?? 0) > 0 && (
                <Badge variant="outline" title={(hexstrike.missing ?? []).join(", ")}>
                  缺失 {hexstrike.missing?.length ?? 0}
                </Badge>
              )}
              {hexstrike.server_probe?.probed && (
                <Badge variant={hexstrike.server_probe.reachable ? "secondary" : "destructive"}>
                  {hexstrike.server_probe.reachable
                    ? `服务端可达 (${hexstrike.server_probe.status_code ?? 200})`
                    : `不可达: ${hexstrike.server_probe.error ?? "fail"}`}
                </Badge>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Input
                value={hexstrikeUrl}
                onChange={(e) => setHexstrikeUrl(e.target.value)}
                placeholder={hexstrike.default_mcp?.url || "http://127.0.0.1:8888"}
                className="h-8 w-56 font-mono text-xs"
              />
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={hexstrikeProbing}
                onClick={() => void loadHexstrike(true, hexstrikeUrl)}
              >
                <RefreshCwIcon className={`mr-1 size-3.5 ${hexstrikeProbing ? "animate-spin" : ""}`} />
                {hexstrikeProbing ? "探测中…" : "探测回环"}
              </Button>
              {hexstrike.default_mcp?.url && (
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  onClick={() => {
                    setEditing(null);
                    setPresetEnv("");
                    setPresetTools([]);
                    setForm({
                      ...emptyForm,
                      name: "hexstrike",
                      transport: (hexstrike.default_mcp.transport as Transport) || "http",
                      url: hexstrike.default_mcp.url,
                    });
                    setTab("config");
                    setOpen(true);
                  }}
                >
                  <PlusIcon className="mr-1 size-3.5" />
                  填入 MCP 表单
                </Button>
              )}
            </div>
          </CardHeader>
          <CardContent className="flex flex-wrap gap-2 text-muted-foreground text-xs">
            <span>
              默认地址：<code className="rounded bg-muted px-1 font-mono">{hexstrike.default_mcp?.url || "—"}</code>（
              {hexstrike.default_mcp?.transport || "http"}）
            </span>
            {Object.keys(hexstrike.groups ?? {}).length > 0 && (
              <span>分组：{Object.keys(hexstrike.groups).join(" / ")}</span>
            )}
          </CardContent>
        </Card>
      )}

      <div className="flex flex-col gap-2">
        <div className="flex items-baseline gap-2">
          <h2 className="font-medium text-sm">常用 MCP 预设</h2>
          <span className="text-muted-foreground text-xs">点击即填充配置，确认后再保存（依赖见每个预设的说明）</span>
        </div>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
          {presets.map((p) => (
            <button
              key={p.name}
              type="button"
              onClick={() => openPreset(p)}
              className="flex flex-col items-start gap-1 rounded-lg border bg-card p-3 text-left transition hover:border-primary/60 hover:shadow-sm"
            >
              <span className="flex items-center gap-2 font-medium text-sm">
                <ServerIcon className="size-4 text-muted-foreground" /> {p.title}
              </span>
              <span className="line-clamp-2 text-muted-foreground text-xs leading-relaxed">{p.description}</span>
              {p.requires ? <span className="text-[11px] text-muted-foreground/80">{p.requires}</span> : null}
              {p.tools?.length ? (
                <span className="text-[11px] text-muted-foreground/80">官方工具 {p.tools.length} 个</span>
              ) : null}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <button
          type="button"
          onClick={openAdd}
          className="flex min-h-[116px] flex-col items-center justify-center gap-2 rounded-xl border border-foreground/70 border-dashed text-foreground/70 transition hover:bg-muted/60 hover:shadow-sm"
        >
          <PlusIcon className="size-6" />
          <span className="text-sm">添加 MCP</span>
        </button>

        {servers.map((s) => (
          <Card key={s.id} className="relative gap-3 transition hover:border-primary/60 hover:shadow-sm">
            <CardHeader>
              <div className="flex items-center gap-2">
                <ServerIcon className="size-4 shrink-0 text-muted-foreground" />
                <CardTitle className="truncate text-base">{s.name}</CardTitle>
                <Badge variant="outline" className="uppercase">
                  {s.transport}
                </Badge>
                <McpHealthBadge server={s} />
                <div className="relative z-10 ml-auto flex items-center gap-1.5">
                  <Button
                    size="icon"
                    variant="outline"
                    aria-label="测试连通性"
                    title="非破坏性测试连接与工具指纹"
                    disabled={testingId === s.id}
                    onClick={() => void testServer(s)}
                  >
                    <PlayIcon className={testingId === s.id ? "size-3.5 animate-pulse" : "size-3.5"} />
                  </Button>
                  <Switch checked={s.enabled} onCheckedChange={() => toggleEnabled(s)} aria-label="启用" />
                  <Button size="icon" variant="outline" aria-label="删除" onClick={() => setPendingDelete(s)}>
                    <Trash2Icon className="text-destructive" />
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent className="grid gap-3">
              <p className="flex flex-wrap items-center gap-2 text-muted-foreground text-sm">
                {mcpToolCount(s) > 0 ? `${mcpToolCount(s)} 个工具` : "尚未发现工具"}
                {s.tools_changed ? (
                  <Badge
                    variant="outline"
                    className="border-amber-500/50 text-amber-600"
                    title={s.tools_hash_at || "工具描述与上次发现不同"}
                  >
                    描述已变更
                  </Badge>
                ) : null}
                {(s.tools_suspicious ?? 0) > 0 ? (
                  <Badge variant="destructive" title="工具描述命中提示注入话术；已隔离并记录安全事件">
                    疑似注入 {s.tools_suspicious}
                  </Badge>
                ) : null}
                {s.quarantined || s.tools_changed || (s.tools_suspicious ?? 0) > 0 ? (
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    className="relative z-10"
                    onClick={() => void approveServer(s)}
                    disabled={approvingId === s.id}
                  >
                    <CheckCircle2Icon className="mr-1 size-3" />
                    {approvingId === s.id ? "审批中…" : "解除隔离"}
                  </Button>
                ) : null}
              </p>
              {s.enabled && s.last_ok === false && s.last_error ? (
                <p className="line-clamp-2 break-all text-destructive text-xs" title={s.last_error}>
                  {s.last_error}
                </p>
              ) : null}
              <div className="relative z-10 grid gap-2">
                <span className="text-muted-foreground text-xs">可见性（按 Agent 授权）</span>
                <div className="flex flex-wrap gap-x-4 gap-y-2">
                  {agents.map((a) => {
                    const visId = `mcp-vis-${s.id}-${a.key}`;
                    return (
                      <label key={a.key} htmlFor={visId} className="flex items-center gap-2 text-sm">
                        <Checkbox
                          id={visId}
                          checked={(visibility[s.id] ?? []).includes(a.id)}
                          onCheckedChange={() => toggleVisibility(s.id, a.id, a.name)}
                        />
                        {a.name}
                      </label>
                    );
                  })}
                </div>
              </div>
            </CardContent>
            <button
              type="button"
              aria-label={`编辑 MCP 服务器 ${s.name}`}
              onClick={() => openEdit(s)}
              className="absolute inset-0 cursor-pointer rounded-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            />
          </Card>
        ))}
      </div>

      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent side="right" className="w-full data-[side=right]:sm:max-w-lg">
          <SheetHeader>
            <SheetTitle>{editing ? editing.name : "添加 MCP 服务器"}</SheetTitle>
            <SheetDescription>stdio（本地起进程）或 http（远程 Streamable HTTP）</SheetDescription>
          </SheetHeader>

          {editing ? (
            <Tabs
              value={tab}
              onValueChange={(v) => setTab(v as "config" | "tools")}
              className="flex min-h-0 flex-1 flex-col px-4"
            >
              <TabsList>
                <TabsTrigger value="config">配置</TabsTrigger>
                <TabsTrigger value="tools">工具列表{tools.length ? `（${tools.length}）` : ""}</TabsTrigger>
              </TabsList>
              <TabsContent value="config" className="min-h-0 flex-1 overflow-y-auto">
                {renderForm()}
                <div className="flex gap-2 pt-2 pb-6">
                  <Button onClick={saveForm} disabled={saving}>
                    保存
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    disabled={testingId === editing.id}
                    onClick={() => void testServer(editing)}
                  >
                    <PlayIcon className="mr-1 size-3.5" />
                    {testingId === editing.id ? "测试中…" : "测试连通性"}
                  </Button>
                </div>
              </TabsContent>
              <TabsContent value="tools" className="min-h-0 flex-1 overflow-y-auto">
                {renderTools()}
              </TabsContent>
            </Tabs>
          ) : (
            <div className="flex min-h-0 flex-1 flex-col overflow-y-auto px-4">
              {renderForm()}
              <div className="pt-2 pb-6">
                <Button onClick={saveForm} disabled={saving}>
                  <PlusIcon /> 添加
                </Button>
              </div>
            </div>
          )}
        </SheetContent>
      </Sheet>

      {/* ── 删除二次确认 ── */}
      <AlertDialog
        open={!!pendingDelete}
        onOpenChange={(o) => {
          if (!o) setPendingDelete(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除 MCP 服务器「{pendingDelete?.name}」？</AlertDialogTitle>
            <AlertDialogDescription>
              将移除该服务器及其全部工具发现结果；引用其工具的 Agent 会立即失去这些工具。此操作不可撤销。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>取消</AlertDialogCancel>
            <AlertDialogAction
              disabled={deleting}
              onClick={(e) => {
                e.preventDefault();
                if (pendingDelete) void removeServer(pendingDelete);
              }}
            >
              {deleting ? "删除中…" : "删除"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
