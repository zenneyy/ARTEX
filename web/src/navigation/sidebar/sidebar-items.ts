import {
  Activity,
  Ban,
  BellRing,
  BookOpen,
  Bot,
  Box,
  Brain,
  Cable,
  Bug,
  CircleHelp,
  ClipboardList,
  FolderOpen,
  FolderSync,
  GitCompare,
  Globe,
  LayoutDashboard,
  type LucideIcon,
  MessageSquare,
  Network,
  MonitorCog,
  Package,
  Plug,
  Radio,
  RadioTower,
  ScrollText,
  TerminalSquare,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Sparkles,
  Target,
  Terminal,
  Wrench,
} from "lucide-react";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "功能",
    items: [
      { id: "dashboard", title: "仪表盘", url: "/dashboard", icon: LayoutDashboard },
      { id: "chat", title: "对话", url: "/chat", icon: MessageSquare },
      { id: "tasks", title: "任务", url: "/function/tasks", icon: Target },
      { id: "findings", title: "发现", url: "/function/findings", icon: Bug },
      { id: "traffic", title: "流量", url: "/function/traffic", icon: Activity },
      { id: "commands", title: "工具执行", url: "/function/commands", icon: Terminal },
      { id: "llm-records", title: "LLM 录制", url: "/function/llm-records", icon: Radio },
      { id: "assets", title: "资产", url: "/function/assets", icon: Network },
      { id: "sync", title: "资产同步", url: "/function/sync", icon: FolderSync },
      { id: "patch-watch", title: "补丁雷达", url: "/function/patch-watch", icon: GitCompare, badge: "new" },
      { id: "android-lab", title: "Android 靶机", url: "/function/android-lab", icon: Smartphone, badge: "new" },
      { id: "playwright", title: "浏览器登录", url: "/function/playwright", icon: Globe, badge: "new", newTab: true },
      { id: "workspace", title: "工作空间", url: "/function/workspace", icon: FolderOpen },
    ],
  },
  {
    id: 2,
    label: "系统",
    items: [
      { id: "llm", title: "LLM", url: "/system/llm", icon: Brain },
      { id: "agents", title: "Agent", url: "/system/agents", icon: Bot },
      { id: "mcp", title: "MCP", url: "/system/mcp", icon: Plug },
      { id: "skills", title: "Skill", url: "/system/skills", icon: Sparkles },
      { id: "tools", title: "工具", url: "/system/tools", icon: Wrench },
      { id: "notify", title: "通知推送", url: "/system/notify", icon: BellRing },
      { id: "vulnintel", title: "漏洞情报", url: "/system/vulnintel", icon: ShieldCheck },
      { id: "knowledge", title: "知识库", url: "/system/knowledge", icon: BookOpen },
      { id: "help", title: "帮助", url: "/help", icon: CircleHelp },
      { id: "proxypool", title: "代理池", url: "/system/proxypool", icon: Network },
      { id: "clash-nodes", title: "Clash 节点管理", url: "/system/proxypool/clash", icon: Network, badge: "new" },
      { id: "egress", title: "SSH 跳板", url: "/system/egress", icon: Cable },
      { id: "hostenv", title: "宿主环境", url: "/system/hostenv", icon: MonitorCog },
      { id: "c2", title: "监听器 / C2", url: "/system/c2", icon: RadioTower },
      { id: "payload-lab", title: "载荷实验室", url: "/system/payload-lab", icon: Package },
      { id: "webshells", title: "WebShell 台账", url: "/system/webshells", icon: TerminalSquare },
      { id: "intercept", title: "拦截规则", url: "/system/intercept", icon: ShieldAlert },
      { id: "asset-intercept", title: "资产拦截", url: "/system/intercept/assets", icon: Ban },
      { id: "approvals", title: "拦截审批", url: "/system/intercept/approvals", icon: ClipboardList },
      { id: "sandbox", title: "沙箱容器", url: "/system/sandbox", icon: Box },
      { id: "logs", title: "日志", url: "/system/logs", icon: ScrollText },
      { id: "settings", title: "系统配置", url: "/system/settings", icon: Settings2 },
    ],
  },
];
