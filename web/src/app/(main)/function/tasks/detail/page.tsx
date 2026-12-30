"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import {
  ArchiveIcon,
  ArrowLeftIcon,
  BotIcon,
  BrainIcon,
  CheckIcon,
  CircleAlertIcon,
  PauseIcon,
  PlayIcon,
  RotateCcwIcon,
  SlidersHorizontalIcon,
} from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { TaskLLMProfileChain } from "@/components/task-llm-profile-chain";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Popover,
  PopoverContent,
  PopoverDescription,
  PopoverHeader,
  PopoverTitle,
  PopoverTrigger,
} from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Slider } from "@/components/ui/slider";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { usePollingInterval } from "@/hooks/use-polling-interval";
import { api } from "@/lib/api";
import {
  CAPABILITY_LEVEL_FINITE_MAX,
  CAPABILITY_LEVEL_UNLIMITED,
  type CapabilityOverrides,
  capabilityLevelBadgeLabel,
  capabilityTierLabel,
  DEFAULT_STEALTH_PRESETS,
  normalizeGlobalCapabilityLevel,
  normalizeTaskCapabilityLevel,
  resolveCapabilityProfile,
  type TaskStealthOverride,
} from "@/lib/capability";
import type { LLMProfile, Task, TaskBrowserPendingChallenge } from "@/lib/types";

import { AndroidLiveTab } from "./_tabs/android-live-tab";
import { AssetsTab } from "./_tabs/assets-tab";
import { BroadcastTab } from "./_tabs/broadcast-tab";
import { ComputerTab } from "./_tabs/computer-tab";
import { CoverageGraphTab } from "./_tabs/coverage-graph-tab";
import { CRSTab } from "./_tabs/crs-tab";
import { FindingsTab } from "./_tabs/findings-tab";
import { GraphTab } from "./_tabs/graph-tab";
import { InterceptTab } from "./_tabs/intercept-tab";
import { OverviewTab } from "./_tabs/overview-tab";
import { PatchVersionTab } from "./_tabs/patch-version-tab";
import { ReportTab } from "./_tabs/report-tab";
import { RetestsTab } from "./_tabs/retests-tab";
import { SessionsTab } from "./_tabs/sessions-tab";
import { PlanReviewSheet } from "./plan-review-sheet";

const TABS = [
  { value: "sessions", label: "会话" },
  { value: "overview", label: "总览" },
  { value: "computer", label: "Computer" },
  { value: "android_live", label: "Android Live" },
  { value: "graph", label: "探索链路" },
  { value: "broadcast", label: "播报板" },
  { value: "findings", label: "发现" },
  { value: "retests", label: "复测" },
  { value: "assets", label: "测试资产" },
  { value: "patch_version", label: "版本与补丁" },
  { value: "coverage", label: "资产覆盖图" },
  { value: "crs", label: "CRS 利用链" },
  { value: "intercept", label: "拦截审批" },
  { value: "report", label: "报告" },
];

function taskProfileIDs(task: Task): string[] {
  if (task.llm_profile_ids && task.llm_profile_ids.length > 0) {
    return task.llm_profile_ids.map(String);
  }
  return task.llm_profile_id ? [String(task.llm_profile_id)] : [];
}

function TaskLLMControl({ task, profiles, onUpdated }: { task: Task; profiles: LLMProfile[]; onUpdated: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [profileIDs, setProfileIDs] = React.useState<string[]>(() => taskProfileIDs(task));
  const [activeProfileID, setActiveProfileID] = React.useState(
    task.active_llm_profile_id ? String(task.active_llm_profile_id) : (taskProfileIDs(task)[0] ?? ""),
  );
  const [saving, setSaving] = React.useState(false);
  const popoverContentRef = React.useRef<HTMLDivElement>(null);

  const chain = taskProfileIDs(task);
  const exhausted = task.llm_failover_state === "chain_exhausted";
  // 任何状态都可以改链,终态也不例外:任务结束后主 Agent 对话仍走这条链,
  // 链上模型出问题时必须能换掉,否则已完成任务就没法继续交互。
  const terminal = ["done", "failed", "timeout"].includes(task.status);
  // A null active profile on an exhausted, non-empty chain is a persisted end
  // cursor. Keep the status display honest; choosing the first profile is only
  // the editor's reset draft and does not mean it is currently active.
  let activeID = chain[0] ?? "";
  if (exhausted) activeID = "";
  if (task.active_llm_profile_id) activeID = String(task.active_llm_profile_id);
  const activeProfile = profiles.find((profile) => profile.id === activeID);
  const currentLabel = exhausted
    ? "配置链已耗尽"
    : (activeProfile?.name ?? (activeID ? `配置 #${activeID}` : "跟随默认配置"));
  const activeIndex = chain.indexOf(activeID);
  const backupCount = activeIndex >= 0 ? Math.max(0, chain.length - activeIndex - 1) : 0;
  const currentTitle = [currentLabel, activeProfile?.model, backupCount > 0 ? `${backupCount} 个备用` : ""]
    .filter(Boolean)
    .join(" · ");
  let editorDescription = "调整顺序或当前配置后，将从下一次 LLM 调用开始生效。";
  if (terminal) editorDescription = "任务已结束，改动只影响后续的主 Agent 对话。";
  let saveLabel = "保存";
  if (exhausted) saveLabel = "保存并重置";
  if (saving) saveLabel = "保存中";

  const syncDraft = React.useCallback(() => {
    const next = taskProfileIDs(task);
    setProfileIDs(next);
    setActiveProfileID(task.active_llm_profile_id ? String(task.active_llm_profile_id) : (next[0] ?? ""));
  }, [task]);

  const handleOpenChange = (next: boolean) => {
    setOpen(next);
    if (next) syncDraft();
  };

  const handleProfileIDsChange = (next: string[]) => {
    setProfileIDs(next);
    setActiveProfileID((current) => (next.includes(current) ? current : (next[0] ?? "")));
  };

  const save = async () => {
    setSaving(true);
    try {
      const result = await api.updateTaskLLMProfiles(
        task.id,
        profileIDs.map(Number),
        activeProfileID ? Number(activeProfileID) : undefined,
      );
      if (result.switch_event) {
        toast.info(result.switch_event.summary, { id: `task-${task.id}-llm-${result.switch_event.seq}` });
      } else {
        toast.success(
          result.reopened_intents > 0
            ? `LLM 配置已更新，并恢复 ${result.reopened_intents} 条额度阻塞意图`
            : "LLM 配置已更新",
        );
      }
      setOpen(false);
      onUpdated();
    } catch (error) {
      toast.error(`更新失败：${(error as Error).message}`);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Popover open={open} onOpenChange={handleOpenChange}>
      <PopoverTrigger asChild>
        <Button
          size="sm"
          variant={exhausted ? "destructive" : "outline"}
          aria-label="查看或切换任务 LLM 配置"
          title={currentTitle}
        >
          <BrainIcon data-icon="inline-start" />
          <span className="hidden max-w-36 truncate lg:inline">{currentLabel}</span>
          {backupCount > 0 && <span className="hidden text-muted-foreground xl:inline">+{backupCount}</span>}
        </Button>
      </PopoverTrigger>
      <PopoverContent ref={popoverContentRef} align="start" className="w-[min(28rem,calc(100vw-2rem))] gap-4 p-4">
        <PopoverHeader>
          <PopoverTitle>任务 LLM 配置链</PopoverTitle>
          <PopoverDescription>{editorDescription}</PopoverDescription>
        </PopoverHeader>

        {exhausted && (
          <Alert variant="destructive">
            <CircleAlertIcon />
            <AlertTitle>配置链额度已耗尽</AlertTitle>
            <AlertDescription>
              {task.llm_failover_reason ?? "所有已选配置均被判定为额度不足。保存配置链可重置故障状态。"}
            </AlertDescription>
          </Alert>
        )}

        <TaskLLMProfileChain
          profiles={profiles}
          value={profileIDs}
          onValueChange={handleProfileIDsChange}
          activeProfileId={activeProfileID}
          onActiveProfileChange={setActiveProfileID}
          inputId="task-llm-profiles"
          disabled={saving}
          portalContainer={popoverContentRef}
        />

        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" size="sm" onClick={() => setOpen(false)}>
            关闭
          </Button>
          <Button type="button" size="sm" onClick={save} disabled={saving}>
            {saving && <Spinner data-icon="inline-start" />}
            {saveLabel}
          </Button>
        </div>
      </PopoverContent>
    </Popover>
  );
}

function pickStealthField<T>(overrideVal: T | undefined, presetVal: T | undefined, fallback: string): string {
  if (overrideVal !== undefined) return String(overrideVal);
  if (presetVal !== undefined) return String(presetVal);
  return fallback;
}

function resolveCapabilityLevel(capChoice: string, sliderLvl: number): number {
  if (capChoice === "inherit") return 0;
  if (capChoice === "finite_max") return CAPABILITY_LEVEL_FINITE_MAX;
  if (capChoice === "unlimited") return CAPABILITY_LEVEL_UNLIMITED;
  return normalizeTaskCapabilityLevel(sliderLvl);
}

function TaskCapabilityControl({ task, onUpdated }: { task: Task; onUpdated: () => void }) {
  const [open, setOpen] = React.useState(false);
  const deriveChoice = (lvl?: number): "inherit" | "slider" | "finite_max" | "unlimited" => {
    if (!lvl || lvl <= 0) return "inherit";
    if (lvl === CAPABILITY_LEVEL_FINITE_MAX) return "finite_max";
    if (lvl === CAPABILITY_LEVEL_UNLIMITED) return "unlimited";
    return "slider";
  };
  const [capChoice, setCapChoice] = React.useState<"inherit" | "slider" | "finite_max" | "unlimited">(() =>
    deriveChoice(task.capability_level),
  );
  const [sliderLvl, setSliderLvl] = React.useState<number>(
    task.capability_level && task.capability_level > 0 && task.capability_level <= 22 ? task.capability_level : 20,
  );
  const [stealth, setStealth] = React.useState<TaskStealthOverride>(
    (task.stealth_mode && ["off", "balanced", "strict"].includes(task.stealth_mode)
      ? task.stealth_mode
      : "inherit") as TaskStealthOverride,
  );
  const [stealthMaxConcurrent, setStealthMaxConcurrent] = React.useState("");
  const [stealthMaxRps, setStealthMaxRps] = React.useState("");
  const [stealthJitterPct, setStealthJitterPct] = React.useState("");
  const [stealthBackoffMinMs, setStealthBackoffMinMs] = React.useState("");
  const [stealthBackoffMaxMs, setStealthBackoffMaxMs] = React.useState("");
  const [stealthSuppressBrute, setStealthSuppressBrute] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  const hydrateStealthFromTask = React.useCallback((mode: TaskStealthOverride, ov?: CapabilityOverrides | null) => {
    const preset = mode === "balanced" || mode === "strict" ? DEFAULT_STEALTH_PRESETS[mode] : null;
    setStealthMaxConcurrent(pickStealthField(ov?.stealth_max_concurrent, preset?.max_concurrent, ""));
    setStealthMaxRps(pickStealthField(ov?.stealth_max_rps, preset?.max_rps, ""));
    setStealthJitterPct(pickStealthField(ov?.stealth_jitter_pct, preset?.jitter_pct, ""));
    setStealthBackoffMinMs(pickStealthField(ov?.stealth_backoff_min_ms, preset?.backoff_min_ms, ""));
    setStealthBackoffMaxMs(pickStealthField(ov?.stealth_backoff_max_ms, preset?.backoff_max_ms, ""));
    let suppressBrute = false;
    if (ov?.stealth_suppress_brute !== undefined) suppressBrute = ov.stealth_suppress_brute;
    else if (preset) suppressBrute = preset.suppress_brute;
    setStealthSuppressBrute(suppressBrute);
  }, []);

  const handleOpenChange = (next: boolean) => {
    if (next) {
      setCapChoice(deriveChoice(task.capability_level));
      setSliderLvl(
        task.capability_level && task.capability_level > 0 && task.capability_level <= 22 ? task.capability_level : 20,
      );
      const st = (
        task.stealth_mode && ["off", "balanced", "strict"].includes(task.stealth_mode) ? task.stealth_mode : "inherit"
      ) as TaskStealthOverride;
      setStealth(st);
      hydrateStealthFromTask(st, task.capability_overrides);
    }
    setOpen(next);
  };

  const save = async () => {
    setSaving(true);
    try {
      const nextLevel = resolveCapabilityLevel(capChoice, sliderLvl);
      const nextOverrides: CapabilityOverrides = { ...(task.capability_overrides ?? {}) };
      if (stealth !== "inherit" && stealth !== "off") {
        if (stealthMaxConcurrent.trim() !== "")
          nextOverrides.stealth_max_concurrent = Math.max(0, Math.round(Number(stealthMaxConcurrent) || 0));
        else delete nextOverrides.stealth_max_concurrent;
        if (stealthMaxRps.trim() !== "") nextOverrides.stealth_max_rps = Math.max(0, Number(stealthMaxRps) || 0);
        else delete nextOverrides.stealth_max_rps;
        if (stealthJitterPct.trim() !== "")
          nextOverrides.stealth_jitter_pct = Math.max(0, Math.min(100, Math.round(Number(stealthJitterPct) || 0)));
        else delete nextOverrides.stealth_jitter_pct;
        if (stealthBackoffMinMs.trim() !== "")
          nextOverrides.stealth_backoff_min_ms = Math.max(0, Math.round(Number(stealthBackoffMinMs) || 0));
        else delete nextOverrides.stealth_backoff_min_ms;
        if (stealthBackoffMaxMs.trim() !== "")
          nextOverrides.stealth_backoff_max_ms = Math.max(0, Math.round(Number(stealthBackoffMaxMs) || 0));
        else delete nextOverrides.stealth_backoff_max_ms;
        nextOverrides.stealth_suppress_brute = stealthSuppressBrute;
      }
      await api.updateTaskCapability(task.id, {
        capability_level: nextLevel,
        stealth_mode: stealth,
        capability_overrides: Object.keys(nextOverrides).length > 0 ? nextOverrides : null,
      });
      toast.success("任务能力等级与潜行模式已实时更新");
      setOpen(false);
      onUpdated();
    } catch (e) {
      toast.error(`更新失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setSaving(false);
    }
  };

  const effLvl = task.effective_capability_level ?? 20;
  return (
    <Popover open={open} onOpenChange={handleOpenChange}>
      <PopoverTrigger asChild>
        <button
          type="button"
          className="inline-flex items-center gap-1"
          title="点击在线切换单任务能力档位（Finite Max / Unlimited）与 Stealth 模式"
        >
          <Badge
            variant={task.is_unlimited || effLvl === CAPABILITY_LEVEL_UNLIMITED ? "destructive" : "outline"}
            className="cursor-pointer font-mono text-xs hover:bg-muted"
          >
            <SlidersHorizontalIcon className="mr-1 size-3" />
            {capabilityLevelBadgeLabel(effLvl, task.capability_tier, task.is_unlimited)}
          </Badge>
          {task.effective_stealth_mode && task.effective_stealth_mode !== "off" && (
            <Badge variant="secondary" className="text-xs">
              Stealth:{task.effective_stealth_mode}
            </Badge>
          )}
        </button>
      </PopoverTrigger>
      <PopoverContent align="start" className="w-80 space-y-3 p-4">
        <PopoverHeader>
          <PopoverTitle>单任务闭环能力与潜行策略</PopoverTitle>
          <PopoverDescription>即时写入运行时并同步限速策略（下轮闭环及并发立即生效）。</PopoverDescription>
        </PopoverHeader>
        <div className="space-y-2">
          <Label className="text-xs">能力档位</Label>
          <Select
            value={capChoice}
            onValueChange={(v) => setCapChoice(v as "inherit" | "slider" | "finite_max" | "unlimited")}
          >
            <SelectTrigger className="h-8 text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="inherit">继承全局配置</SelectItem>
              <SelectItem value="slider">自定义等级（1–22 数值 / 滑块）</SelectItem>
              <SelectItem value="finite_max">Lv.21 · Finite Max（超高上限 + 防护）</SelectItem>
              <SelectItem value="unlimited">Lv.22 · ∞ Unlimited（无限制收敛 + 双平面防护）</SelectItem>
            </SelectContent>
          </Select>
          {capChoice === "slider" && (
            <div className="space-y-1.5 pt-1">
              <div className="flex items-center justify-between gap-2 text-xs">
                <span>等级</span>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-muted-foreground">
                    {capabilityTierLabel(resolveCapabilityProfile(sliderLvl).tier)}
                  </span>
                  <Input
                    type="number"
                    min={1}
                    max={22}
                    className="h-7 w-16 font-mono text-xs"
                    value={sliderLvl}
                    onChange={(e) => setSliderLvl(normalizeGlobalCapabilityLevel(Number(e.target.value) || 20))}
                  />
                </div>
              </div>
              <Slider
                min={1}
                max={22}
                step={1}
                value={[sliderLvl]}
                onValueChange={(v) => setSliderLvl(normalizeGlobalCapabilityLevel(v[0] ?? 20))}
              />
            </div>
          )}
        </div>
        <div className="space-y-1.5">
          <Label className="text-xs">Stealth Mode</Label>
          <Select
            value={stealth}
            onValueChange={(v) => {
              const next = v as TaskStealthOverride;
              setStealth(next);
              hydrateStealthFromTask(next, task.capability_overrides);
            }}
          >
            <SelectTrigger className="h-8 text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="inherit">继承全局</SelectItem>
              <SelectItem value="off">Off（全速全覆盖）</SelectItem>
              <SelectItem value="balanced">Balanced（2 RPS）</SelectItem>
              <SelectItem value="strict">Strict（0.5 RPS 低噪）</SelectItem>
            </SelectContent>
          </Select>
          {stealth !== "inherit" && stealth !== "off" && (
            <div className="grid grid-cols-2 gap-1.5 rounded border bg-muted/20 p-2 text-xs">
              <Input
                type="number"
                min={0}
                className="h-7 text-xs"
                value={stealthMaxConcurrent}
                onChange={(e) => setStealthMaxConcurrent(e.target.value)}
                placeholder="并发 (0=不限)"
              />
              <Input
                type="number"
                min={0}
                step="0.1"
                className="h-7 text-xs"
                value={stealthMaxRps}
                onChange={(e) => setStealthMaxRps(e.target.value)}
                placeholder="RPS (0=不限)"
              />
              <Input
                type="number"
                min={0}
                max={100}
                className="h-7 text-xs"
                value={stealthJitterPct}
                onChange={(e) => setStealthJitterPct(e.target.value)}
                placeholder="抖动 %"
              />
              <Input
                type="number"
                min={0}
                className="h-7 text-xs"
                value={stealthBackoffMinMs}
                onChange={(e) => setStealthBackoffMinMs(e.target.value)}
                placeholder="最小退避 ms"
              />
              <Input
                type="number"
                min={0}
                className="h-7 text-xs"
                value={stealthBackoffMaxMs}
                onChange={(e) => setStealthBackoffMaxMs(e.target.value)}
                placeholder="最大退避 ms"
              />
              <label htmlFor="stealth-suppress-brute" className="flex items-center gap-1.5 text-[11px]">
                <Checkbox
                  id="stealth-suppress-brute"
                  checked={stealthSuppressBrute}
                  onCheckedChange={(c) => setStealthSuppressBrute(!!c)}
                />
                抑制爆破
              </label>
            </div>
          )}
        </div>
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" size="sm" onClick={() => setOpen(false)}>
            取消
          </Button>
          <Button type="button" size="sm" disabled={saving} onClick={save}>
            {saving ? "保存中…" : "保存生效"}
          </Button>
        </div>
      </PopoverContent>
    </Popover>
  );
}

function TaskDetailInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const [task, setTask] = React.useState<Task | null>(null);
  const [paused, setPaused] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [tab, setTab] = React.useState(searchParams.get("tab") || "sessions");
  const [interceptPendingCount, setInterceptPendingCount] = React.useState(0);
  const [pendingChallenge, setPendingChallenge] = React.useState<TaskBrowserPendingChallenge | null>(null);
  const [resolvingChallenge, setResolvingChallenge] = React.useState(false);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [archiving, setArchiving] = React.useState(false);
  const [restarting, setRestarting] = React.useState(false);
  const [restartOpen, setRestartOpen] = React.useState(false);

  React.useEffect(() => {
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => setProfiles([]));
  }, []);

  // 任务不存在时停止**所有**与该任务相关的轮询。
  //
  // 为什么：任务被删/归档后，/api/tasks/{id} 一直返回 404，但页面仍每 5 秒
  // 拉一次 —— 实测一个已删除的任务详情页在 50 秒内发了 10 次 404（外加同样
  // 次数的 stats 404），全程没有任何信息量。UI 本来就能显示「任务已被删除」
  // （见下面的 !task 分支），所以停掉轮询不会丢任何用户可见的信息。
  //
  // 只在 404（资源确实不存在）时停：网络抖动、5xx 属于临时故障，继续重试。
  //
  // 这个标志是**共享**的：本页有两处与任务相关的轮询（任务本身 + 该任务的
  // 待审批数），两处都要停——漏一处就等于没修。
  // 用 state 而不是 ref：两个轮询（任务本身 + 该任务的待审批数）是两个独立
  // 的 effect，用 ref 的话「谁先拿到 404」就变成竞态——拦截那个 API 对不存在的
  // 任务返回的是 200 空列表（不是 404），它自己永远发现不了任务没了。
  // 做成 state 后，任务轮询一旦确认缺失，另一个 effect 立即重建并停掉。
  const [taskMissing, setTaskMissing] = React.useState(false);
  const taskIsTerminal = task ? ["done", "failed", "timeout"].includes(task.status) : false;

  const loadPending = React.useCallback(async () => {
    if (taskMissing || taskIsTerminal) return;
    await Promise.all([
      api
        .interceptTask(id)
        .then((rows) => {
          setInterceptPendingCount(rows.filter((r) => r.status === "pending").length);
        })
        .catch(() => {
          /* ignore */
        }),
      api
        .taskComputerState(id)
        .then((st) => {
          setPendingChallenge(st.pending_challenge ?? null);
        })
        .catch(() => {
          /* ignore */
        }),
    ]);
  }, [id, taskMissing, taskIsTerminal]);

  usePollingInterval(loadPending, !taskMissing && !taskIsTerminal ? 5000 : null, { immediate: true });

  const taskLoadInFlight = React.useRef<string | null>(null);
  const load = React.useCallback(() => {
    if (taskLoadInFlight.current === id) return;
    if (taskMissing) return;
    taskLoadInFlight.current = id;
    Promise.all([api.task(id), api.stats(id).catch(() => null)])
      .then(([task, s]) => {
        if (taskLoadInFlight.current !== id) return;
        const base = { ...task };
        const at = s?.active_task;
        if (at) {
          base.in_flight = at.in_flight;
          base.goals_total = at.goals_total;
          base.goals_met = at.goals_met;
          base.engine_mode = s?.engine_mode ?? at.engine_mode;
          if (typeof (at as { peak_hold?: boolean }).peak_hold === "boolean") {
            base.peak_hold = (at as { peak_hold?: boolean }).peak_hold;
          }
        }
        setTask(base);
        setPaused(Boolean(base.paused));
        setAutopilot(Boolean(base.autopilot));
      })
      .catch((err: unknown) => {
        const status = (err as { status?: number } | null)?.status;
        if (status === 404) {
          setTaskMissing(true);
        }
      })
      .finally(() => {
        if (taskLoadInFlight.current === id) {
          taskLoadInFlight.current = null;
          setLoaded(true);
        }
      });
  }, [id, taskMissing]);

  React.useEffect(() => {
    load();
  }, [load]);

  usePollingInterval(load, !taskMissing && !taskIsTerminal ? 5000 : null);

  const [autopilot, setAutopilot] = React.useState(false);
  const [togglingAutopilot, setTogglingAutopilot] = React.useState(false);
  const [planReviewOpen, setPlanReviewOpen] = React.useState(false);

  async function toggleAutopilot() {
    if (!task) return;
    const next = !autopilot;
    setTogglingAutopilot(true);
    try {
      // 开启时顺带 resume：暂停/排队中的任务一键继续，这就是「一键推进」。
      const r = await api.setTaskAutopilot(task.id, next, next);
      setAutopilot(next);
      if (r.resumed) setPaused(false);
      let autopilotMsg = "已关闭自主推进";
      if (next) autopilotMsg = r.resumed ? "已开启自主推进并恢复任务" : "已开启自主推进";
      toast.success(autopilotMsg);
    } catch (e) {
      toast.error(`操作失败：${(e as Error).message}`);
    } finally {
      setTogglingAutopilot(false);
    }
  }

  async function togglePause() {
    if (task && ["done", "failed", "timeout"].includes(task.status)) return;
    const next = !paused;
    try {
      await api.controlTask(id, next ? "pause" : "resume");
      setPaused(next);
      toast.success(next ? "已暂停探索" : "已恢复探索");
    } catch (e) {
      toast.error(`操作失败：${(e as Error).message}`);
    }
  }

  async function archiveTask() {
    if (!task || archiving) return;
    setArchiving(true);
    try {
      await api.archiveTask(task.id);
      toast.success("任务已加入归档队列");
      router.push("/function/tasks");
    } catch (error) {
      toast.error(`归档失败：${(error as Error).message}`);
      setArchiving(false);
    }
  }

  // 超时任务重启（issue #110）：timeout → running 续跑，图谱/发现保留。
  // 后端对非 timeout 状态返回 409 兜底重复点击，这里照常 load() 回显最新状态。
  async function restartTask() {
    if (!task || restarting) return;
    setRestarting(true);
    try {
      const result = await api.restartTask(task.id);
      toast.success(`任务已重新启动${result.reset_intents > 0 ? `，${result.reset_intents} 条残留意图已重置` : ""}`);
      setRestartOpen(false);
      load();
    } catch (e) {
      toast.error(`重新启动失败：${(e as Error).message}`);
    } finally {
      setRestarting(false);
    }
  }

  if (!task) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">{loaded ? `任务 ${id} 已被删除、归档或不存在` : "加载中…"}</p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href="/function/tasks">
              <ArrowLeftIcon /> 返回任务列表
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const completed = task.status === "done";
  const terminal = ["done", "failed", "timeout"].includes(task.status);
  const peakHoldOnly = Boolean(task.peak_hold && !paused);
  const archiveLifecycleEligible = terminal || paused;
  const canArchive = archiveLifecycleEligible && !task.archive_blocked_by_task_id;
  let archiveDisabledReason = task.queued ? "排队中的任务必须先暂停" : "运行中的任务必须先暂停";
  if (archiveLifecycleEligible && task.archive_blocked_by_task_id) {
    archiveDisabledReason = `任务被未归档任务 #${task.archive_blocked_by_task_id} 直接继承，请先归档依赖任务`;
  }
  const engineMode = paused || peakHoldOnly ? "paused" : (task.engine_mode ?? "idle");
  let controlVariant: "default" | "secondary" | "outline" = "outline";
  let controlIcon = <PauseIcon data-icon="inline-start" />;
  let controlLabel = peakHoldOnly ? "锁定暂停" : "暂停";
  if (terminal) {
    controlVariant = "secondary";
    controlIcon = <CheckIcon data-icon="inline-start" />;
    controlLabel = completed ? "已完成" : "已结束";
  } else if (paused) {
    controlVariant = "default";
    controlIcon = <PlayIcon data-icon="inline-start" />;
    controlLabel = "恢复";
  }
  const archiveTrigger = (
    <Button
      size="icon-sm"
      variant="ghost"
      disabled={!canArchive || archiving}
      aria-label={canArchive ? "归档任务" : archiveDisabledReason}
    >
      {archiving ? <Spinner /> : <ArchiveIcon />}
    </Button>
  );

  return (
    <Tabs value={tab} onValueChange={setTab} className="flex flex-1 flex-col gap-0">
      {/* Top fixed area */}
      <header className="sticky top-0 z-10 flex flex-col gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <div className="flex items-center gap-2">
          <SidebarTrigger className="-ml-1" />
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href="/function/tasks">
              <ArrowLeftIcon />
            </Link>
          </Button>
          <h1 className="min-w-0 flex-1 truncate font-semibold text-sm" title={task.name || task.description}>
            {task.name || task.description}
          </h1>
          <code className="hidden rounded bg-muted px-1.5 py-0.5 font-mono text-muted-foreground text-xs sm:inline">
            {task.id}
          </code>
          <Separator orientation="vertical" className="mx-1 hidden h-4 sm:block" />
          <span className="hidden sm:inline-flex">
            <TaskLLMControl task={task} profiles={profiles} onUpdated={load} />
          </span>
          {(() => {
            const pp = task.program_profile;
            const platKey = (pp?.platform ?? "").trim().toLowerCase();
            const platNames: Record<string, string> = {
              yeswehack: "YesWeHack",
              bugcrowd: "Bugcrowd",
              intigriti: "Intigriti",
              hackerone: "HackerOne",
              other: "Program",
            };
            const platLabel = platKey ? (platNames[platKey] ?? pp?.platform?.trim()) : "";
            const handleLabel = (pp?.handle ?? "").trim();
            const label = [platLabel, handleLabel].filter(Boolean).join(" · ");
            if (!label) return null;
            return (
              <button
                type="button"
                onClick={() => setTab("overview")}
                className="hidden sm:inline-flex"
                title={`Program Profile：${label}（点击前往概览配置）`}
              >
                <Badge variant="outline" className="max-w-44 truncate font-medium text-xs hover:bg-muted">
                  {label}
                </Badge>
              </button>
            );
          })()}
          <span className="hidden items-center gap-1 sm:inline-flex">
            <StatusBadge domain={terminal ? "task" : "engine"} value={terminal ? task.status : engineMode} dot />
            {task.peak_hold && (
              <Badge variant="secondary" className="text-[11px]" title="峰谷价高峰期自动暂停，低谷期自动恢复">
                峰谷暂停
              </Badge>
            )}
          </span>
          <span className="hidden items-center gap-1 md:inline-flex">
            <TaskCapabilityControl task={task} onUpdated={load} />
          </span>
          <span className="hidden sm:inline-flex">
            {canArchive ? (
              <AlertDialog>
                <AlertDialogTrigger asChild>{archiveTrigger}</AlertDialogTrigger>
                <AlertDialogContent>
                  <AlertDialogHeader>
                    <AlertDialogTitle>归档任务 #{task.id}？</AlertDialogTitle>
                    <AlertDialogDescription>
                      任务图谱、关联记录、独占资产与流量、工作文件和 LLM
                      历史将压缩到冷存储。归档完成后可在任务列表的“已归档”页还原。
                    </AlertDialogDescription>
                  </AlertDialogHeader>
                  <AlertDialogFooter>
                    <AlertDialogCancel>取消</AlertDialogCancel>
                    <AlertDialogAction onClick={() => void archiveTask()}>确认归档</AlertDialogAction>
                  </AlertDialogFooter>
                </AlertDialogContent>
              </AlertDialog>
            ) : (
              <Tooltip>
                <TooltipTrigger asChild>
                  <span className="inline-flex">{archiveTrigger}</span>
                </TooltipTrigger>
                <TooltipContent>{archiveDisabledReason}</TooltipContent>
              </Tooltip>
            )}
          </span>
          <Button
            size="sm"
            variant={autopilot ? "default" : "outline"}
            onClick={toggleAutopilot}
            disabled={terminal || togglingAutopilot}
            title="自主推进：停滞自动重规划、目标未达成不收尾、deadline 自动延长（审批门照常生效）"
          >
            <BotIcon className="size-4" />
            {autopilot ? "自主推进中" : "自主推进"}
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={() => setPlanReviewOpen(true)}
            title={
              terminal
                ? "查看规划历史与节点快照（终态任务只读）"
                : "规划纠偏：调整优先级、暂停/恢复待领意图、纠偏或终止运行中意图，并把新方向作为提案交给规划者"
            }
          >
            <BrainIcon className="size-4" />
            规划纠偏
          </Button>
          <Button size="sm" variant={controlVariant} onClick={togglePause} disabled={terminal}>
            {controlIcon}
            {controlLabel}
          </Button>
          {/* 超时任务重启（issue #110）：仅 timeout 渲染；AlertDialog 二次确认。 */}
          {task.status === "timeout" && (
            <AlertDialog open={restartOpen} onOpenChange={(next) => !restarting && setRestartOpen(next)}>
              <AlertDialogTrigger asChild>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={restarting}
                  aria-label={`重新启动超时任务 #${task.id}`}
                  title="重新启动：超时预算重置后继续探索，图谱与发现保留"
                >
                  <RotateCcwIcon data-icon="inline-start" />
                  重新启动
                </Button>
              </AlertDialogTrigger>
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>重新启动超时任务 #{task.id}？</AlertDialogTitle>
                  <AlertDialogDescription className="[overflow-wrap:anywhere]">
                    任务将从超时状态复位为运行中并重新开始探索：超时预算重新计时，残留的进行中意图会被重置为待领。
                    探索图谱、事实、漏洞与资产全部保留，重启原因与旧的超时预算会记入任务描述。
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel disabled={restarting}>取消</AlertDialogCancel>
                  <AlertDialogAction disabled={restarting} onClick={() => void restartTask()}>
                    {restarting && <Spinner data-icon="inline-start" />}
                    确认重启
                  </AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          )}
        </div>
        {/* 手机端第二行：状态/模型/归档（桌面在首行） */}
        <div className="flex flex-wrap items-center gap-2 sm:hidden">
          <StatusBadge domain={terminal ? "task" : "engine"} value={terminal ? task.status : engineMode} dot />
          {task.peak_hold && (
            <Badge variant="secondary" className="text-[11px]">
              峰谷暂停
            </Badge>
          )}
          <TaskLLMControl task={task} profiles={profiles} onUpdated={load} />
          <span className="inline-flex">{archiveTrigger}</span>
        </div>
        <p className="line-clamp-2 text-muted-foreground text-xs sm:truncate">{task.goal}</p>
        {pendingChallenge && (
          <Alert className="border-amber-500/60 bg-amber-500/10 py-2 text-amber-950 dark:text-amber-100">
            <CircleAlertIcon className="size-4 text-amber-500" />
            <AlertTitle className="flex flex-wrap items-center justify-between gap-2 font-semibold text-xs">
              <span>
                人工验证阻塞（{pendingChallenge.worker_role || "worker"}）：检测到{" "}
                {pendingChallenge.challenge_type || "CAPTCHA/验证页"}
              </span>
              <span className="flex items-center gap-1.5">
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  className="h-6 px-2 text-[11px]"
                  onClick={() => setTab("computer")}
                >
                  打开 Computer Use 完成验证
                </Button>
                <Button
                  type="button"
                  size="sm"
                  disabled={resolvingChallenge}
                  className="h-6 px-2 text-[11px]"
                  onClick={async () => {
                    setResolvingChallenge(true);
                    try {
                      const next = await api.taskComputerResolveChallenge(id, {
                        challenge_id: pendingChallenge.challenge_id,
                        action: "solved",
                      });
                      setPendingChallenge(next.pending_challenge ?? null);
                      toast.success(`已同步认证并恢复 ${pendingChallenge.worker_role || "worker"} 执行`);
                    } catch (err) {
                      toast.error(`恢复失败：${(err as Error).message}`);
                    } finally {
                      setResolvingChallenge(false);
                    }
                  }}
                >
                  Solved — Resume {pendingChallenge.worker_role || "Worker"}
                </Button>
              </span>
            </AlertTitle>
            <AlertDescription className="truncate font-mono text-[11px] opacity-90">
              {pendingChallenge.url}
              {pendingChallenge.reason ? ` — ${pendingChallenge.reason}` : ""}
            </AlertDescription>
          </Alert>
        )}
        {/* Tabs */}
        <div className="no-scrollbar min-w-0 overflow-x-auto max-sm:[mask-image:linear-gradient(to_right,#000_88%,transparent)]">
          <TabsList variant="default" className="min-w-max">
            {TABS.map((t) => (
              <TabsTrigger key={t.value} value={t.value}>
                {t.label}
                {t.value === "computer" && pendingChallenge && (
                  <span className="ml-1.5 inline-flex size-2 animate-pulse rounded-full bg-amber-500" />
                )}
                {t.value === "intercept" && interceptPendingCount > 0 && (
                  <span className="ml-1.5 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-amber-500 px-1 font-semibold text-[10px] text-white leading-none">
                    {interceptPendingCount > 99 ? "99+" : interceptPendingCount}
                  </span>
                )}
              </TabsTrigger>
            ))}
          </TabsList>
        </div>
      </header>

      {/* Tab content */}
      <div className="flex-1 p-4 lg:p-6">
        <TabsContent value="sessions" className="mt-0">
          <SessionsTab taskId={id} />
        </TabsContent>
        <TabsContent value="overview" className="mt-0">
          <OverviewTab taskId={id} />
        </TabsContent>
        <TabsContent value="computer" className="mt-0">
          <ComputerTab taskId={id} active={tab === "computer"} />
        </TabsContent>
        <TabsContent value="android_live" className="mt-0">
          <AndroidLiveTab taskId={id} active={tab === "android_live"} />
        </TabsContent>
        <TabsContent value="graph" className="mt-0">
          <GraphTab taskId={id} />
        </TabsContent>
        <TabsContent value="broadcast" className="mt-0">
          <BroadcastTab taskId={id} />
        </TabsContent>
        <TabsContent value="findings" className="mt-0">
          <FindingsTab taskId={id} />
        </TabsContent>
        <TabsContent value="retests" className="mt-0">
          <RetestsTab key={id} taskId={id} />
        </TabsContent>
        <TabsContent value="assets" className="mt-0">
          <AssetsTab taskId={id} />
        </TabsContent>
        <TabsContent value="patch_version" className="mt-0">
          <PatchVersionTab taskId={id} />
        </TabsContent>
        <TabsContent value="coverage" className="mt-0">
          <CoverageGraphTab taskId={id} coverageEnabled={task?.coverage_enabled !== false} />
        </TabsContent>
        <TabsContent value="crs" className="mt-0">
          <CRSTab taskId={id} />
        </TabsContent>
        <TabsContent value="intercept" className="mt-0">
          <InterceptTab taskId={id} />
        </TabsContent>
        <TabsContent value="report" className="mt-0">
          <ReportTab taskId={id} />
        </TabsContent>
      </div>
      <PlanReviewSheet taskId={id} open={planReviewOpen} onOpenChange={setPlanReviewOpen} terminal={terminal} />
    </Tabs>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function TaskDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <TaskDetailInner />
    </React.Suspense>
  );
}
