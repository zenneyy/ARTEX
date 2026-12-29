"use client";

import * as React from "react";

import { Loader2Icon, PlugZapIcon, PlusIcon, RotateCcwIcon, StarIcon, Trash2Icon, ZapIcon } from "lucide-react";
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
import { Card, CardContent } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectLabel,
  SelectSeparator,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { usePollingInterval } from "@/hooks/use-polling-interval";
import { api } from "@/lib/api";
import type { LLMPoolMember, LLMPoolStatus, LLMPreset, LLMProfile, LLMRetryOverride } from "@/lib/types";
import { cn } from "@/lib/utils";

import { ProfileSheet } from "./_components/profile-sheet";
import { LLMQuotaPanel } from "./_components/quota";
import { RetryPolicyPanel } from "./_components/retry";
import { humanizeTestError } from "./_components/shared";

// 卡片上协议徽章的配色：anthropic 橙 / openai 绿 / responses 蓝，一眼区分协议族。
const FORMAT_BADGE_CLS: Record<string, string> = {
  anthropic: "border-orange-500/40 text-orange-600 dark:text-orange-400",
  openai: "border-emerald-500/40 text-emerald-600 dark:text-emerald-400",
  "openai-responses": "border-sky-500/40 text-sky-600 dark:text-sky-400",
};

// 「视觉」徽标的 hover 说明：结论是怎么来的（实测 / 用户指定 / 预设 / 名字推断）。
const VISION_SOURCE_LABELS: Record<string, string> = {
  profile: "用户指定",
  probe: "已探测（测试视觉）",
  models_api: "模型接口元数据（/models）",
  preset: "厂商预设",
  name: "模型名推断",
  default: "默认",
};

function cooldownText(secs: number) {
  if (secs <= 0) return "";
  if (secs < 60) return `${secs}s`;
  return `${Math.ceil(secs / 60)}min`;
}

// 一个配置在卡片上显示的「是否正常」。没填 Key 的配置根本发不出请求，比熔断更该先说；
// 其余状态来自轮询的熔断记录（轮询关着时不会产生新记录，此时「正常」= 没有已知故障）。
type Health = { label: string; cls: string; hint?: string };
function healthOf(p: LLMProfile, m?: LLMPoolMember): Health {
  if (!p.api_key_hint) {
    return {
      label: "未配置 Key",
      cls: "border-muted-foreground/40 text-muted-foreground",
      hint: "未填 API Key，无法调用",
    };
  }
  if (m?.state === "tripped") {
    return {
      label: m.cooldown_secs > 0 ? `已熔断 · ${cooldownText(m.cooldown_secs)}` : "已熔断",
      cls: "border-destructive/50 text-destructive",
      hint: m.last_error,
    };
  }
  if (m?.state === "degraded") {
    return {
      label: `异常 · 失败 ${m.fails} 次`,
      cls: "border-amber-500/50 text-amber-600 dark:text-amber-400",
      hint: m.last_error,
    };
  }
  return { label: "正常", cls: "border-emerald-500/50 text-emerald-600 dark:text-emerald-400" };
}

// ─────────────────────────────────────────────────────────────────────────────
// 轮询配置抽屉
// ─────────────────────────────────────────────────────────────────────────────

function PoolSheet({
  open,
  onOpenChange,
  pool,
  onReload,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  pool: LLMPoolStatus | null;
  onReload: () => Promise<void>;
}) {
  const [busy, setBusy] = React.useState(false);

  // 冷却倒计时是后端算出的剩余秒数——抽屉开着且有配置不正常时才定时拉，让它走起来。
  usePollingInterval(onReload, 10_000, {
    enabled: Boolean(open && pool?.enabled && pool.chain.some((m) => m.state !== "ok")),
  });

  async function toggle(patch: { llm_pool_enabled?: boolean; llm_pool_bind_fallback?: boolean }) {
    if (busy) return;
    setBusy(true);
    try {
      await api.setSettings(patch);
      await onReload();
      if (patch.llm_pool_enabled !== undefined) {
        toast.success(patch.llm_pool_enabled ? "已开启 LLM 轮询" : "已关闭 LLM 轮询");
      } else {
        toast.success("已更新兜底设置");
      }
    } catch (e) {
      toast.error(`设置失败：${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  async function recover(id?: string) {
    if (busy) return;
    setBusy(true);
    try {
      await api.resetLLMPool(id);
      await onReload();
      toast.success(id ? "已恢复该配置" : "已恢复全部配置");
    } catch (e) {
      toast.error(`恢复失败：${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  const enabled = pool?.enabled ?? false;
  const chain = pool?.chain ?? [];
  // 参与轮询的成员（排除被标记「不参与轮询」的），顺序即后端实际的尝试顺序。
  const inChain = chain.filter((m) => m.active || !m.excluded);
  const tripped = chain.filter((m) => m.state === "tripped");

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex flex-col gap-0 p-0 data-[side=right]:sm:max-w-lg">
        <SheetHeader className="px-4">
          <SheetTitle className="flex items-center gap-2">
            <ZapIcon className="size-4" /> LLM 轮询 · 故障转移
          </SheetTitle>
          <SheetDescription>
            开启后，<b>未指定模型</b>的 Agent 在当前配置不可用（余额不足 / Key 失效 / 限流 /
            服务异常）时自动切到下一个配置。
          </SheetDescription>
        </SheetHeader>

        <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4 pb-6">
          <div className="flex items-center justify-between gap-4 rounded-lg border p-3">
            <div className="grid gap-0.5">
              <Label className="text-sm">启用轮询</Label>
              <p className="text-muted-foreground text-xs">默认关闭。关闭时始终只用激活配置，失败即失败。</p>
            </div>
            <Switch
              checked={enabled}
              disabled={busy}
              onCheckedChange={(v) => void toggle({ llm_pool_enabled: v })}
              aria-label="LLM 轮询开关"
            />
          </div>

          {enabled && (
            <>
              <div className="flex items-center justify-between gap-4 rounded-lg border p-3">
                <div className="grid gap-0.5">
                  <Label className="text-sm">指定模型失败时也兜底</Label>
                  <p className="text-muted-foreground text-xs">
                    默认关闭：Agent 或任务指定了某个配置就只用它，失败即失败（不会悄悄换成别的模型）。
                    开启后，指定的配置失败时也会回落到下面的轮询链。
                  </p>
                </div>
                <Switch
                  checked={pool?.bind_fallback ?? false}
                  disabled={busy}
                  onCheckedChange={(v) => void toggle({ llm_pool_bind_fallback: v })}
                  aria-label="绑定配置失败兜底开关"
                />
              </div>

              <Separator />

              <div className="grid gap-2">
                <div className="flex items-center justify-between">
                  <Label className="text-sm">轮询顺序</Label>
                  {tripped.length > 0 && (
                    <Button size="sm" variant="ghost" onClick={() => void recover()}>
                      <RotateCcwIcon /> 全部恢复
                    </Button>
                  )}
                </div>
                {inChain.length < 2 && (
                  <p className="text-muted-foreground text-xs">
                    当前只有 {inChain.length} 个可用配置，轮询不会生效——至少需要 2 个已填 API Key 且参与轮询的配置。
                  </p>
                )}
                {chain.map((m) => {
                  const excluded = m.excluded && !m.active;
                  const order = excluded ? null : inChain.findIndex((x) => x.profile_id === m.profile_id) + 1;
                  return (
                    <div
                      key={m.profile_id}
                      className={cn(
                        "grid gap-1 rounded-lg border p-2.5 text-sm",
                        excluded && "opacity-55",
                        m.state === "tripped" && "border-destructive/40",
                      )}
                    >
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                        <span className="w-5 shrink-0 text-center font-mono text-muted-foreground text-xs">
                          {order ?? "—"}
                        </span>
                        <span className="font-medium">{m.name}</span>
                        {m.active && (
                          <Badge variant="outline" className="border-amber-400/50 text-amber-500">
                            激活
                          </Badge>
                        )}
                        {excluded && <Badge variant="outline">不参与轮询</Badge>}
                        <div className="ml-auto flex items-center gap-2">
                          {m.state === "tripped" && m.cooldown_secs > 0 && (
                            <span className="text-muted-foreground text-xs">冷却 {cooldownText(m.cooldown_secs)}</span>
                          )}
                          {m.state === "degraded" && (
                            <span className="text-muted-foreground text-xs">连续失败 {m.fails} 次</span>
                          )}
                          {m.state !== "ok" && (
                            <Button
                              size="icon"
                              variant="ghost"
                              className="size-7"
                              aria-label="立即恢复"
                              title="立即恢复：清除熔断，下次调用重试该配置"
                              onClick={() => void recover(m.profile_id)}
                            >
                              <RotateCcwIcon className="size-3.5" />
                            </Button>
                          )}
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center gap-x-3 pl-7 text-muted-foreground text-xs">
                        <code className="truncate font-mono">{m.model}</code>
                        {!m.active && <span>优先级 {m.priority}</span>}
                      </div>
                      {m.last_error && (
                        <p className="truncate pl-7 font-mono text-muted-foreground text-xs" title={m.last_error}>
                          {m.last_error}
                        </p>
                      )}
                    </div>
                  );
                })}
                {chain.length === 0 && (
                  <div className="rounded-lg border border-dashed p-4 text-center text-muted-foreground text-sm">
                    暂无配置
                  </div>
                )}
              </div>

              <div className="rounded-lg border border-dashed p-3 text-muted-foreground text-xs leading-relaxed">
                激活配置恒为第 1 顺位，其余按优先级从高到低（在各配置里设置）。某个配置失败后进入冷却 （60s → 5min →
                30min），冷却期内被跳过，恢复后自动切回。上下文窗口装不下当前请求的配置会被跳过。 指定了模型的 Agent
                与任务默认不参与轮询。
              </div>
            </>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}

// ─────────────────────────────────────────────────────────────────────────────
// 模型配置抽屉（新建 / 编辑共用同一套表单）
export default function LLMPage() {
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [presets, setPresets] = React.useState<LLMPreset[]>([]);
  const [presetsOpen, setPresetsOpen] = React.useState(false);
  // 独立提示词上限由后端下发；0 = 未知（不预校验，保存时以后端文案为准）。
  const [promptMaxRunes, setPromptMaxRunes] = React.useState(0);
  const [pool, setPool] = React.useState<LLMPoolStatus | null>(null);
  const [poolOpen, setPoolOpen] = React.useState(false);
  // 抽屉的开关和内容分开存：关闭时 editing 保持不变，否则关闭动画期间标题会从
  // 「编辑 X」闪成「新建」。editing = null 表示新建。
  const [editOpen, setEditOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<LLMProfile | null>(null);
  // 删除二次确认：误删正在被任务引用的 LLM 配置会让进行中的任务直接断粮。
  const [pendingDelete, setPendingDelete] = React.useState<LLMProfile | null>(null);
  const [deleting, setDeleting] = React.useState(false);
  const [activatingId, setActivatingId] = React.useState<string | null>(null);
  const loadSeqRef = React.useRef(0);
  const poolSeqRef = React.useRef(0);
  const openEditor = React.useCallback((p: LLMProfile | null) => {
    setEditing(p);
    setEditOpen(true);
  }, []);

  const loadPool = React.useCallback(async () => {
    const seq = ++poolSeqRef.current;
    try {
      const nextPool = await api.llmPool();
      if (poolSeqRef.current === seq) setPool(nextPool);
    } catch {
      /* ignore */
    }
  }, []);

  const load = React.useCallback(async () => {
    const seq = ++loadSeqRef.current;
    try {
      const meta = await api.llmProfilesMeta();
      if (loadSeqRef.current !== seq) return;
      setProfiles(meta.profiles);
      setPromptMaxRunes(meta.promptMaxRunes);
    } catch {
      /* ignore */
    }
    await loadPool();
  }, [loadPool]);

  React.useEffect(() => {
    void load();
    api
      .llmPresets()
      .then((r) => setPresets(r.presets ?? []))
      .catch(() => setPresets([]));
  }, [load]);

  const openFromPreset = (preset: LLMPreset) => {
    const firstModel = preset.models?.[0];
    setPresetsOpen(false);
    openEditor({
      id: "",
      name: preset.name,
      format: preset.format,
      base_url: preset.base_url,
      model: firstModel?.id ?? "",
      context_window_k: firstModel?.context_k ?? 0,
      max_tokens: firstModel?.max_tokens ?? preset.max_tokens ?? 0,
      max_tokens_field: firstModel?.max_tokens_field ?? preset.max_tokens_field ?? "",
      thinking_type: firstModel?.thinking_type ?? preset.thinking_type ?? "",
      reasoning_effort: firstModel?.reasoning_effort ?? preset.reasoning_effort ?? "",
      session_header_key: preset.session_header_key ?? "",
      user_agent: firstModel?.user_agent ?? preset.user_agent ?? "",
      preset_id: preset.id,
      rate_per_second: 0,
      rate_per_minute: 0,
      is_default: false,
      streaming: true,
    });
  };

  // 卡片上的健康徽章按 profile id 取轮询状态。
  const health = React.useMemo(() => {
    const m = new Map<string, LLMPoolMember>();
    for (const c of pool?.chain ?? []) m.set(c.profile_id, c);
    return m;
  }, [pool]);

  async function activate(id: string, name: string) {
    if (activatingId) return;
    setActivatingId(id);
    try {
      await api.activateLLMProfile(id);
      toast.success(`已激活：${name}`);
      await load();
    } catch (e) {
      toast.error(`激活失败：${(e as Error).message}`);
    } finally {
      setActivatingId(null);
    }
  }

  // 卡片快捷测试（v0.4.91）：不必进编辑抽屉就能验证一个配置是否可用。
  // 只传 profile id，Key 由后端从库里取；失败按人话分类提示。
  const [quickTesting, setQuickTesting] = React.useState<string>("");
  async function quickTest(p: LLMProfile) {
    if (quickTesting) return;
    setQuickTesting(p.id);
    try {
      const c = await api.llmCheck(p.format, p.base_url ?? "", "", p.proxy ?? "", Number(p.id), p.user_agent ?? "");
      if (c.ok) {
        const t = await api.testLLM(
          p.format,
          p.model,
          p.base_url ?? "",
          "",
          p.proxy ?? "",
          p.thinking_type ?? "",
          p.reasoning_effort ?? "",
          Number(p.id),
          p.streaming ?? true,
          p.session_header_key ?? "",
          p.user_agent ?? "",
        );
        if (t.ok) toast.success(`「${p.name}」连通正常 · ${t.latency_ms ?? "?"}ms · ${t.model ?? p.model}`);
        else toast.error(`「${p.name}」实测失败：${humanizeTestError(t.error ?? "")}`, { duration: 10000 });
      } else {
        toast.error(`「${p.name}」连通检查：${c.error_human ?? c.error ?? "未知"}`, { duration: 10000 });
      }
    } catch (e) {
      toast.error(`测试出错：${(e as Error).message}`);
    } finally {
      setQuickTesting("");
    }
  }

  async function remove(p: LLMProfile) {
    if (p.is_default) {
      toast.error("无法删除当前激活的配置");
      return;
    }
    setDeleting(true);
    try {
      await api.deleteLLMProfile(p.id);
      toast.success(`已删除：${p.name}`);
      await load();
      setPendingDelete(null);
    } catch (e) {
      toast.error(`删除失败：${(e as Error).message}`);
    } finally {
      setDeleting(false);
    }
  }

  const poolOn = pool?.enabled ?? false;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="font-semibold text-xl tracking-tight">LLM</h1>
          <p className="text-muted-foreground text-sm">
            格式 / 模型 / 限速等运行参数由全 Agent 共享；独立提示词分「配置默认」与「(Agent × 配置) 覆盖」两层，
            后者在「全链路」页按 Agent 编辑。点击卡片编辑，星标为当前激活配置。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button size="sm" variant="outline" onClick={() => setPoolOpen(true)}>
            <ZapIcon /> 轮询配置
            {poolOn && (
              <Badge variant="outline" className="ml-1 border-emerald-500/50 text-emerald-600 dark:text-emerald-400">
                已开启
              </Badge>
            )}
          </Button>
          {presets.length > 0 && (
            <Popover open={presetsOpen} onOpenChange={setPresetsOpen}>
              <PopoverTrigger asChild>
                <Button size="sm" variant="outline">
                  预设模板 ({presets.length})
                </Button>
              </PopoverTrigger>
              <PopoverContent align="end" className="max-h-80 w-80 overflow-y-auto p-1">
                {presets.map((pr) => (
                  <button
                    key={pr.id}
                    type="button"
                    onClick={() => openFromPreset(pr)}
                    className="flex w-full flex-col gap-0.5 rounded-md px-2.5 py-2 text-left text-xs hover:bg-accent"
                  >
                    <div className="flex items-center justify-between gap-2 font-medium">
                      <span>{pr.name}</span>
                      <Badge variant="outline" className="text-[10px] uppercase">
                        {pr.format}
                      </Badge>
                    </div>
                    <span className="truncate font-mono text-[11px] text-muted-foreground">{pr.base_url}</span>
                    {pr.note && <span className="line-clamp-1 text-[11px] text-muted-foreground">{pr.note}</span>}
                  </button>
                ))}
              </PopoverContent>
            </Popover>
          )}
          <Button size="sm" variant="outline" onClick={() => openEditor(null)}>
            <PlusIcon /> 新建
          </Button>
        </div>
      </div>

      <Tabs defaultValue="profiles" className="flex-1">
        <TabsList>
          <TabsTrigger value="profiles">模型配置</TabsTrigger>
          <TabsTrigger value="retry">重试与退避</TabsTrigger>
          <TabsTrigger value="quota">额度</TabsTrigger>
        </TabsList>

        <TabsContent value="profiles" className="mt-4">
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
            {profiles.map((p) => {
              const h = healthOf(p, health.get(p.id));
              return (
                // biome-ignore lint/a11y/useSemanticElements: 卡片内含自己的操作按钮，用原生 <button> 会造成按钮嵌套（非法 HTML）
                <Card
                  key={p.id}
                  role="button"
                  tabIndex={0}
                  onClick={() => openEditor(p)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      openEditor(p);
                    }
                  }}
                  className={cn(
                    "cursor-pointer gap-0 py-4 outline-none transition-colors hover:border-foreground/30",
                    p.is_default && "border-amber-400/50 bg-amber-400/5",
                  )}
                >
                  <CardContent className="grid gap-2 px-4">
                    <div className="flex items-start gap-2">
                      <StarIcon
                        className={cn(
                          "mt-0.5 size-4 shrink-0",
                          p.is_default ? "fill-amber-400 text-amber-400" : "text-muted-foreground",
                        )}
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="truncate font-medium text-sm">{p.name}</span>
                          <Badge variant="outline" className={cn("uppercase", FORMAT_BADGE_CLS[p.format])}>
                            {p.format}
                          </Badge>
                          {p.prompt?.trim() && (
                            <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
                              独立提示词
                            </Badge>
                          )}
                          {p.vision && (
                            <Badge
                              variant="outline"
                              className="border-sky-500/40 px-1.5 py-0 text-[10px] text-sky-600 dark:text-sky-400"
                              title={`视觉：支持图片输入（${VISION_SOURCE_LABELS[p.vision_source ?? "default"] ?? p.vision_source}）`}
                            >
                              视觉
                            </Badge>
                          )}
                          <Badge variant="outline" className={cn("ml-auto", h.cls)} title={h.hint}>
                            {h.label}
                          </Badge>
                        </div>
                        <code className="mt-1 block truncate font-mono text-muted-foreground text-xs">{p.model}</code>
                      </div>
                    </div>

                    <div className="flex flex-wrap gap-x-3 gap-y-0.5 pl-6 text-muted-foreground text-xs">
                      {p.api_key_hint && <span>{p.api_key_hint}</span>}
                      <span>
                        {p.rate_per_second}/s · {p.rate_per_minute}/min
                      </span>
                      {(p.context_window_k ?? 0) > 0 && <span>{p.context_window_k}K 上下文</span>}
                      {p.proxy && <span className="truncate">代理 {p.proxy}</span>}
                      {p.thinking_type && (
                        <span>
                          思考{" "}
                          {p.thinking_type === "enabled"
                            ? "开启"
                            : p.thinking_type === "disabled"
                              ? "关闭"
                              : p.thinking_type}
                        </span>
                      )}
                      {p.reasoning_effort && (
                        <span>强度 {p.reasoning_effort === "off" ? "关" : p.reasoning_effort}</span>
                      )}
                      {/* 轮询相关的两个字段只在轮询开着时才有意义，关着时不占版面 */}
                      {poolOn &&
                        !p.is_default &&
                        (p.pool_exclude ? <span>不参与轮询</span> : <span>优先级 {p.priority ?? 0}</span>)}
                    </div>

                    <div className="mt-1 flex gap-2">
                      <Button
                        size="sm"
                        variant="outline"
                        className="flex-1"
                        disabled={p.is_default || activatingId === p.id}
                        onClick={(e) => {
                          e.stopPropagation();
                          void activate(p.id, p.name);
                        }}
                      >
                        {p.is_default ? "已激活" : activatingId === p.id ? "切换中…" : "设为激活"}
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={quickTesting === p.id}
                        onClick={(e) => {
                          e.stopPropagation();
                          void quickTest(p);
                        }}
                      >
                        {quickTesting === p.id ? <Loader2Icon className="animate-spin" /> : <PlugZapIcon />}
                        测试
                      </Button>
                      <Button
                        size="icon"
                        variant="outline"
                        aria-label="删除配置"
                        onClick={(e) => {
                          e.stopPropagation();
                          setPendingDelete(p);
                        }}
                      >
                        <Trash2Icon className="text-destructive" />
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              );
            })}
            {profiles.length === 0 && (
              <Empty className="col-span-full border border-dashed">
                <EmptyHeader>
                  <EmptyMedia variant="icon">
                    <PlugZapIcon />
                  </EmptyMedia>
                  <EmptyTitle>还没有模型配置</EmptyTitle>
                  <EmptyDescription>点右上角「新建」，选一个厂商预设、粘贴 Key 即可三步完成。</EmptyDescription>
                </EmptyHeader>
              </Empty>
            )}
          </div>
        </TabsContent>

        <TabsContent value="retry" className="mt-4">
          <RetryPolicyPanel />
        </TabsContent>

        <TabsContent value="quota" className="mt-4">
          <LLMQuotaPanel profiles={profiles} />
        </TabsContent>
      </Tabs>

      <ProfileSheet
        profile={editing}
        open={editOpen}
        onOpenChange={setEditOpen}
        onSaved={() => void load()}
        promptMaxRunes={promptMaxRunes}
      />
      <PoolSheet open={poolOpen} onOpenChange={setPoolOpen} pool={pool} onReload={loadPool} />

      {/* ── 删除二次确认 ── */}
      <AlertDialog
        open={!!pendingDelete}
        onOpenChange={(o) => {
          if (!o) setPendingDelete(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除 LLM 配置「{pendingDelete?.name}」？</AlertDialogTitle>
            <AlertDialogDescription>
              使用该配置的任务与会话会立即切换到其它可用通道；若它是轮询池成员，将同时从池中移除。此操作不可撤销。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>取消</AlertDialogCancel>
            <AlertDialogAction
              disabled={deleting}
              onClick={(e) => {
                e.preventDefault();
                if (pendingDelete) void remove(pendingDelete);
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
