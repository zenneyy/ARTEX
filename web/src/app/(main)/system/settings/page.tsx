"use client";

import * as React from "react";

import {
  CpuIcon,
  DatabaseIcon,
  FlaskConicalIcon,
  GaugeIcon,
  KeyboardIcon,
  RadioTowerIcon,
  RotateCcwIcon,
  SearchIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  SlidersHorizontalIcon,
  WalletIcon,
} from "lucide-react";
import { toast } from "sonner";

import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Slider } from "@/components/ui/slider";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import {
  CAPABILITY_KNOB_GROUP_LABELS,
  CAPABILITY_KNOB_MAP,
  CAPABILITY_LEVEL_FINITE_MAX,
  CAPABILITY_LEVEL_UNLIMITED,
  type CapabilityKnobKey,
  type CapabilityKnobMeta,
  type CapabilityOverrides,
  capabilityLevelBadgeLabel,
  capabilityTierLabel,
  defaultProtectionGuardConfig,
  formatCapabilityKnobValue,
  type GuardMode,
  MAX_CAPABILITY_LEVEL,
  mergeCapabilityKnobsMeta,
  normalizeGlobalCapabilityLevel,
  normalizeProtectionGuardConfig,
  normalizeStealthMode,
  type ProtectionGuardConfig,
  resolveCapabilityProfileFull,
  resolveStealthPresetDefaults,
  type StealthMode,
} from "@/lib/capability";
import { CHAT_SEND_MODE_OPTIONS, type ChatSendMode, setChatSendMode, useChatSendMode } from "@/lib/chat-send-mode";
import type { CapabilitySchema, Settings, SettingsSchema } from "@/lib/types";

import { AndroidLabCard } from "./_components/android-lab-card";
import { BurpCard } from "./_components/burp-card";
import { PeakValleyCard } from "./_components/peak-valley-card";
import { ResourceCard } from "./_components/resource-card";
import { TLSCard } from "./_components/tls-card";
import { UpdateCard } from "./_components/update-card";

function trafficModeSummary(mode: "off" | "evidence" | "full"): string {
  if (mode === "off") return "已关闭 · 不记录、不注入代理";
  if (mode === "evidence") return "仅证据相关 · 未绑定证据的流量按短窗口清理";
  return "全量保存 · 按保留策略清理";
}

function capabilityBadgeVariant(isUnlimited: boolean, level: number): "destructive" | "default" | "secondary" {
  if (isUnlimited) return "destructive";
  if (level >= 18) return "default";
  return "secondary";
}

function capabilityLevelSummary(level: number, tier: string): string {
  if (level === CAPABILITY_LEVEL_UNLIMITED) return "Lv.22 · ∞ Unlimited";
  if (level === CAPABILITY_LEVEL_FINITE_MAX) return "Lv.21 · Finite Max";
  return `${level} / 20 (${capabilityTierLabel(tier)})`;
}

export default function SystemSettingsPage() {
  const [trafficMode, setTrafficMode] = React.useState<"off" | "evidence" | "full">("off");
  const [retentionCfg, setRetentionCfg] = React.useState({
    evidenceHours: 24,
    evidenceMaxGB: 2,
    llmKeepDays: 0,
    llmMaxRows: 0,
  });
  const [savingRetention, setSavingRetention] = React.useState(false);
  const [agentTrafficBinding, setAgentTrafficBinding] = React.useState(false);
  const [webSearch, setWebSearch] = React.useState(false);
  const [backend, setBackend] = React.useState("ddgs");
  const [braveKeySet, setBraveKeySet] = React.useState(false);
  const [braveKeyInput, setBraveKeyInput] = React.useState("");
  const [tavilyKeySet, setTavilyKeySet] = React.useState(false);
  const [tavilyKeyInput, setTavilyKeyInput] = React.useState("");
  const [savingTavilyKey, setSavingTavilyKey] = React.useState(false);
  const [proxyInput, setProxyInput] = React.useState("");
  const [savingProxy, setSavingProxy] = React.useState(false);
  const [globalProxyInput, setGlobalProxyInput] = React.useState("");
  const [savedGlobalProxy, setSavedGlobalProxy] = React.useState(""); // #33：状态提示跟已保存值，不跟草稿
  const [artMaxCount, setArtMaxCount] = React.useState("");
  const [artMaxBytes, setArtMaxBytes] = React.useState("");
  const [savingArtifactQuota, setSavingArtifactQuota] = React.useState(false);
  const [savingGlobalProxy, setSavingGlobalProxy] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  // 诊断包导出
  const [diagDetail, setDiagDetail] = React.useState(false);
  const [exportingDiag, setExportingDiag] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [savingKey, setSavingKey] = React.useState(false);
  const [pyInterp, setPyInterp] = React.useState("");
  const [workers, setWorkers] = React.useState("5");
  const [savingWorkers, setSavingWorkers] = React.useState(false);
  const [intentBudgetEnabled, setIntentBudgetEnabled] = React.useState(true);
  const [intentBudgetTokens, setIntentBudgetTokens] = React.useState("0");
  const [intentBudgetMinutes, setIntentBudgetMinutes] = React.useState("0");
  const [intentBudgetMode, setIntentBudgetMode] = React.useState("soft");
  const [savingIntentBudget, setSavingIntentBudget] = React.useState(false);
  // 任务级预算（v0.4.101）：0=不限；达到 warn_pct 提醒，100% 收尾。
  const [taskBudgetTokens, setTaskBudgetTokens] = React.useState("0");
  const [taskBudgetUSD, setTaskBudgetUSD] = React.useState("0");
  const [taskBudgetMinutes, setTaskBudgetMinutes] = React.useState("0");
  const [taskBudgetWarnPct, setTaskBudgetWarnPct] = React.useState("80");
  const [savingTaskBudget, setSavingTaskBudget] = React.useState(false);
  // 冷节点压缩的输出预算与墙钟上限。0=用默认值(65536 token / 20 分钟)。
  const [compactionTokens, setCompactionTokens] = React.useState("0");
  const [compactionTimeout, setCompactionTimeout] = React.useState("0");
  const [compactionMembers, setCompactionMembers] = React.useState("0");
  const [savingCompaction, setSavingCompaction] = React.useState(false);
  // B10:压缩器钉住的 LLM 配置。"0"=跟随规划器(历史行为)。选项来自 LLM 配置列表,
  // 加载失败时不挡页面,只显示「跟随规划器」一项。
  const [compactorProfile, setCompactorProfile] = React.useState("0");
  const [llmProfileOpts, setLlmProfileOpts] = React.useState<{ id: string; name: string }[]>([]);
  // 操作约束注入范围(默认都开)。
  const [injectPlanner, setInjectPlanner] = React.useState(true);
  const [injectWorker, setInjectWorker] = React.useState(true);
  // 实验功能:noa 上下文压缩(默认关)。
  const [noaCompaction, setNoaCompaction] = React.useState(false);
  // 闭环能力等级（1..20 + 21 Finite Max + 22 Unlimited）、31 项单参数覆盖、双平面防封禁策略与正交潜行模式
  const [capabilityLevel, setCapabilityLevel] = React.useState<number>(20);
  const [lastSliderLevel, setLastSliderLevel] = React.useState<number>(20);
  const [stealthMode, setStealthMode] = React.useState<StealthMode>("off");
  const [capOverrides, setCapOverrides] = React.useState<CapabilityOverrides>({});
  const [capProtection, setCapProtection] = React.useState<ProtectionGuardConfig>(() =>
    defaultProtectionGuardConfig(20),
  );
  const [showAllKnobs, setShowAllKnobs] = React.useState(false);
  const [savingCapability, setSavingCapability] = React.useState(false);
  const [evidenceVerify, setEvidenceVerify] = React.useState<"off" | "warn" | "block">("warn");
  const [injectionGuard, setInjectionGuard] = React.useState(true);
  const [autopilotDefault, setAutopilotDefault] = React.useState(false);
  const [autopilotRelentless, setAutopilotRelentless] = React.useState(true);
  const [autopilotStallMin, setAutopilotStallMin] = React.useState("15");
  const [autopilotMaxExt, setAutopilotMaxExt] = React.useState("10");
  const [autopilotExtendWaves, setAutopilotExtendWaves] = React.useState("10");
  const [autopilotMaxHours, setAutopilotMaxHours] = React.useState("0");
  const [depthNudge, setDepthNudge] = React.useState(true);
  const [playbookInject, setPlaybookInject] = React.useState(true);
  const [variantIntents, setVariantIntents] = React.useState(true);
  const [pattAutoSync, setPattAutoSync] = React.useState(false);
  const [directRecordFallback, setDirectRecordFallback] = React.useState(false);
  const [savingSecGuards, setSavingSecGuards] = React.useState(false);
  // 安全自检 posture & 手动 GC（W19）
  const [secAudit, setSecAudit] = React.useState<import("@/lib/types").SecurityAuditResponse | null>(null);
  const [loadingAudit, setLoadingAudit] = React.useState(false);
  const [gcBusy, setGcBusy] = React.useState(false);
  const [gcTtl, setGcTtl] = React.useState("86400");
  const [capSchema, setCapSchema] = React.useState<CapabilitySchema | null>(null);
  const capSchemaRef = React.useRef<CapabilitySchema | null>(null);
  capSchemaRef.current = capSchema;
  const [settingsSchema, setSettingsSchema] = React.useState<SettingsSchema | null>(null);
  // 纯前端偏好：不走 /api/settings，直接读写 localStorage。
  const sendMode = useChatSendMode();

  const apply = React.useCallback((s: Settings, workersDef = 5, schema?: CapabilitySchema | null) => {
    setTrafficMode(s.traffic_mode ?? (s.traffic_capture ? "full" : "off"));
    setRetentionCfg({
      evidenceHours: s.traffic_evidence_window_hours ?? 24,
      evidenceMaxGB: s.traffic_evidence_max_gb ?? 2,
      llmKeepDays: s.storage_llm_keep_days ?? 0,
      llmMaxRows: s.storage_llm_max_rows ?? 0,
    });
    setAgentTrafficBinding(!!s.agent_traffic_binding);
    setWebSearch(!!s.web_search_enabled);
    setBackend(s.web_search_backend || "ddgs");
    setBraveKeySet(!!s.brave_key_set);
    setTavilyKeySet(!!s.tavily_key_set);
    setProxyInput(s.web_search_proxy ?? "");
    setGlobalProxyInput(s.global_proxy ?? "");
    setSavedGlobalProxy(s.global_proxy ?? "");
    setArtMaxCount(String(s.artifact_max_count ?? ""));
    setArtMaxBytes(String(Math.round((s.artifact_max_bytes ?? 0) / (1024 * 1024)) || ""));
    setPyInterp(s.python_interpreter ?? "");
    setWorkers(String(s.workers ?? workersDef));
    setCompactionTokens(String(s.compaction_max_tokens ?? 0));
    setCompactionTimeout(String(s.compaction_timeout_seconds ?? 0));
    setCompactionMembers(String(s.compaction_max_members ?? 0));
    setCompactorProfile(String(s.compactor_profile_id ?? 0));
    setInjectPlanner(s.constraints_inject_planner !== false);
    setInjectWorker(s.constraints_inject_worker !== false);
    setNoaCompaction(!!s.noa_compaction);
    setIntentBudgetEnabled(s.intent_budget_enabled !== false);
    setIntentBudgetTokens(String(s.intent_budget_tokens ?? 0));
    setIntentBudgetMinutes(String(s.intent_budget_minutes ?? 0));
    setIntentBudgetMode(s.intent_budget_mode === "hard" ? "hard" : "soft");
    setTaskBudgetTokens(String(s.task_budget_tokens ?? 0));
    setTaskBudgetUSD(String(s.task_budget_usd ?? 0));
    setTaskBudgetMinutes(String(s.task_budget_minutes ?? 0));
    setTaskBudgetWarnPct(String(s.task_budget_warn_pct ?? 80));
    const capLvl = normalizeGlobalCapabilityLevel(s.capability_level ?? 20);
    setCapabilityLevel(capLvl);
    if (capLvl <= 20) setLastSliderLevel(capLvl);
    const nextStealth = normalizeStealthMode(s.stealth_mode ?? "off");
    setStealthMode(nextStealth);
    setCapOverrides(s.capability_overrides ?? {});
    const effectiveSchema = schema ?? capSchemaRef.current;
    setCapProtection(normalizeProtectionGuardConfig(capLvl, s.capability_protection, nextStealth, effectiveSchema));
    setEvidenceVerify(s.finding_evidence_verify ?? "warn");
    setInjectionGuard(s.tool_output_injection_guard !== false);
    setAutopilotDefault(!!s.autopilot_default);
    setAutopilotRelentless(s.autopilot_relentless !== false);
    setAutopilotStallMin(String(s.autopilot_stall_minutes ?? 15));
    setAutopilotMaxExt(String(s.autopilot_max_extensions ?? 10));
    setAutopilotExtendWaves(String(s.autopilot_extend_waves ?? 10));
    setAutopilotMaxHours(String(s.autopilot_intent_max_hours ?? 0));
    setDepthNudge(s.depth_nudge_enabled !== false);
    setPlaybookInject(s.playbook_inject_enabled !== false);
    setVariantIntents(s.variant_intents_enabled !== false);
    setPattAutoSync(!!s.patt_auto_sync);
    setDirectRecordFallback(!!s.traffic_direct_record_fallback);
  }, []);

  const updateCapabilityLevelChoice = (nextRaw: number) => {
    const nextLvl = normalizeGlobalCapabilityLevel(nextRaw);
    setCapabilityLevel(nextLvl);
    if (nextLvl <= 20) setLastSliderLevel(nextLvl);
    setCapProtection((prev) => normalizeProtectionGuardConfig(nextLvl, prev, stealthMode, capSchema));
  };

  const setKnobOverride = (key: CapabilityKnobKey, val: number | undefined) => {
    setCapOverrides((prev) => {
      const next = { ...prev };
      if (val === undefined) {
        delete next[key];
      } else {
        next[key] = val;
      }
      return next;
    });
  };

  const setStealthOverride = (key: keyof CapabilityOverrides, val: number | boolean | undefined) => {
    setCapOverrides((prev) => {
      const next = { ...prev };
      if (val === undefined) {
        delete next[key];
      } else {
        (next as Record<string, number | boolean>)[key] = val;
      }
      return next;
    });
  };

  const effectiveKnobsMeta = React.useMemo(() => mergeCapabilityKnobsMeta(capSchema), [capSchema]);
  const effectiveKnobMap = React.useMemo(
    () =>
      Object.fromEntries(effectiveKnobsMeta.map((m) => [m.key, m])) as Record<CapabilityKnobKey, CapabilityKnobMeta>,
    [effectiveKnobsMeta],
  );

  const saveCapabilityProfile = () => {
    const lvl = normalizeGlobalCapabilityLevel(capabilityLevel);
    const cleanedOverrides: CapabilityOverrides = {};
    for (const [k, rawV] of Object.entries(capOverrides)) {
      if (k.startsWith("stealth_")) {
        if (k === "stealth_suppress_brute" && typeof rawV === "boolean") {
          cleanedOverrides.stealth_suppress_brute = rawV;
        } else if (typeof rawV === "number" && Number.isFinite(rawV)) {
          (cleanedOverrides as Record<string, number>)[k] = k === "stealth_max_rps" ? rawV : Math.round(rawV);
        }
        continue;
      }
      const meta = effectiveKnobMap[k as CapabilityKnobKey] ?? CAPABILITY_KNOB_MAP[k as CapabilityKnobKey];
      if (!meta || typeof rawV !== "number" || !Number.isFinite(rawV)) continue;
      const v = Math.round(rawV);
      if (v === 0) {
        if (!meta.allowZero) {
          toast.error(`${meta.label} 不可设为 0（Unlimited），安全下限为 ${meta.minFinite}`);
          return;
        }
      } else if (v < meta.minFinite || (meta.maxFinite > 0 && v > meta.maxFinite)) {
        toast.error(
          meta.maxFinite > 0
            ? `${meta.label} 须在 ${meta.minFinite}..${meta.maxFinite} 之间（当前 ${v}）`
            : `${meta.label} 须 >= ${meta.minFinite}（当前 ${v}）`,
        );
        return;
      }
      cleanedOverrides[meta.key] = v;
    }
    const normProt = normalizeProtectionGuardConfig(lvl, capProtection, stealthMode, capSchema);
    setSavingCapability(true);
    api
      .setSettings({
        capability_level: lvl,
        stealth_mode: stealthMode,
        capability_overrides: Object.keys(cleanedOverrides).length > 0 ? cleanedOverrides : null,
        capability_protection: normProt,
      })
      .then((s) => {
        apply(s);
        const ovCnt = Object.keys(s.capability_overrides ?? {}).length;
        toast.success(
          `闭环策略 (${capabilityLevelBadgeLabel(lvl, s.capability_tier, s.is_unlimited)} · Stealth: ${stealthMode}${ovCnt > 0 ? ` · ${ovCnt} 项覆盖` : ""}) 已保存`,
        );
      })
      .catch((e) => toast.error(e instanceof Error ? e.message : String(e)))
      .finally(() => setSavingCapability(false));
  };

  const resolvedCapability = React.useMemo(
    () => resolveCapabilityProfileFull(capabilityLevel, stealthMode, capOverrides, capProtection, capSchema),
    [capabilityLevel, stealthMode, capOverrides, capProtection, capSchema],
  );
  const activeOverrideCount = Object.keys(capOverrides).length;
  const knobGroups = React.useMemo(() => {
    const groups: Record<CapabilityKnobMeta["group"], CapabilityKnobMeta[]> = {
      loop: [],
      validator: [],
      api_fuzz: [],
      param_intruder: [],
      crawl_patch: [],
      bypass_cli: [],
    };
    for (const m of effectiveKnobsMeta) groups[m.group].push(m);
    return groups;
  }, [effectiveKnobsMeta]);

  const saveWorkers = () => {
    const n = Number(workers);
    if (!Number.isInteger(n) || n <= 0) {
      toast.error("并发数必须是大于 0 的整数");
      return;
    }
    setSavingWorkers(true);
    api
      .setSettings({ workers: n })
      .then((s) => {
        apply(s);
        toast.success("已保存并发工作 agent 数（对之后启动的任务生效）");
      })
      .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
      .finally(() => setSavingWorkers(false));
  };

  const saveIntentBudget = () => {
    const b = settingsSchema?.budget_limits;
    const tokMin = b?.intent_tokens?.min ?? 500000;
    const tokMax = b?.intent_tokens?.max ?? 100000000;
    const minMin = b?.intent_minutes?.min ?? 0;
    const minMax = b?.intent_minutes?.max ?? 240;
    const tokens = Number(intentBudgetTokens);
    if (!Number.isInteger(tokens) || (tokens !== 0 && (tokens < tokMin || (tokMax > 0 && tokens > tokMax)))) {
      toast.error(`意图 token 预算必须为 0（不限）或 ${tokMin}–${tokMax} 之间`);
      return;
    }
    const mins = Number(intentBudgetMinutes);
    if (!Number.isInteger(mins) || mins < minMin || (minMax > 0 && mins > minMax)) {
      toast.error(`墙钟预算必须在 ${minMin}–${minMax} 分钟（0=关）`);
      return;
    }
    if (intentBudgetMode !== "soft" && intentBudgetMode !== "hard") {
      toast.error("预算模式仅支持 soft / hard");
      return;
    }
    setSavingIntentBudget(true);
    api
      .setSettings({
        intent_budget_enabled: intentBudgetEnabled,
        intent_budget_tokens: tokens,
        intent_budget_minutes: mins,
        intent_budget_mode: intentBudgetMode,
      })
      .then((s) => {
        apply(s);
        toast.success("已保存意图预算（对之后启动的意图生效）");
      })
      .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
      .finally(() => setSavingIntentBudget(false));
  };

  const saveTaskBudget = () => {
    const b = settingsSchema?.budget_limits;
    const tokMin = b?.task_tokens?.min ?? 100000;
    const tokMax = b?.task_tokens?.max ?? 2000000000;
    const usdMin = b?.task_usd?.min ?? 0;
    const usdMax = b?.task_usd?.max ?? 1000000;
    const minMin = b?.task_minutes?.min ?? 0;
    const minMax = b?.task_minutes?.max ?? 10080;
    const warnMin = b?.task_warn_pct?.min ?? 50;
    const warnMax = b?.task_warn_pct?.max ?? 95;
    const tokens = Number(taskBudgetTokens);
    if (!Number.isInteger(tokens) || (tokens !== 0 && (tokens < tokMin || (tokMax > 0 && tokens > tokMax)))) {
      toast.error(`任务 token 预算必须为 0（不限）或 ${tokMin}–${tokMax}`);
      return;
    }
    const usd = Number(taskBudgetUSD);
    if (!Number.isFinite(usd) || usd < usdMin || (usdMax > 0 && usd > usdMax)) {
      toast.error(`任务 USD 预算必须在 ${usdMin}–${usdMax}（0=不限）`);
      return;
    }
    const mins = Number(taskBudgetMinutes);
    if (!Number.isInteger(mins) || mins < minMin || (minMax > 0 && mins > minMax)) {
      toast.error(`任务墙钟预算必须在 ${minMin}–${minMax} 分钟（0=不限）`);
      return;
    }
    const warn = Number(taskBudgetWarnPct);
    if (!Number.isInteger(warn) || warn < warnMin || warn > warnMax) {
      toast.error(`预警阈值必须在 ${warnMin}–${warnMax}（%）`);
      return;
    }
    setSavingTaskBudget(true);
    api
      .setSettings({
        task_budget_tokens: tokens,
        task_budget_usd: usd,
        task_budget_minutes: mins,
        task_budget_warn_pct: warn,
      })
      .then((s) => {
        apply(s);
        toast.success("已保存任务级预算（每一轮规划前检查）");
      })
      .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
      .finally(() => setSavingTaskBudget(false));
  };

  const saveCompaction = () => {
    const t = Number(compactionTokens);
    const to = Number(compactionTimeout);
    const m = Number(compactionMembers);
    if (!Number.isInteger(t) || t < 0) {
      toast.error("输出预算必须是不小于 0 的整数（0 = 默认）");
      return;
    }
    if (!Number.isInteger(to) || to < 0) {
      toast.error("超时必须是不小于 0 的整数秒（0 = 默认）");
      return;
    }
    if (!Number.isInteger(m) || m < 0) {
      toast.error("单块节点数必须是不小于 0 的整数（0 = 默认）");
      return;
    }
    setSavingCompaction(true);
    api
      .setSettings({
        compaction_max_tokens: t,
        compaction_timeout_seconds: to,
        compaction_max_members: m,
      })
      .then((s) => {
        apply(s);
        toast.success("已保存压缩参数（对之后启动的任务生效）");
      })
      .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
      .finally(() => setSavingCompaction(false));
  };

  const savePython = () => {
    setSaving(true);
    api
      .setSettings({ python_interpreter: pyInterp.trim() })
      .then((s) => {
        apply(s);
        toast.success("已保存 Python 解释器配置");
      })
      .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
      .finally(() => setSaving(false));
  };
  const detectPython = () => {
    setSaving(true);
    api
      .detectPython()
      .then((r) => setPyInterp(r.python_interpreter))
      .catch(() => undefined)
      .finally(() => setSaving(false));
  };

  React.useEffect(() => {
    let alive = true;
    Promise.all([api.settings(), api.settingsSchema().catch(() => null), api.capabilitySchema().catch(() => null)])
      .then(([s, ss, cs]) => {
        if (!alive) return;
        if (ss) setSettingsSchema(ss);
        if (cs) {
          capSchemaRef.current = cs;
          setCapSchema(cs);
        }
        apply(s, ss?.workers_default ?? 5, cs);
      })
      .catch(() => undefined)
      .finally(() => {
        if (alive) setLoaded(true);
      });
    // B10:压缩器模型下拉需要配置列表。best-effort——失败只是少几个选项。
    api
      .llmProfiles()
      .then((ps) => {
        if (alive) setLlmProfileOpts(ps.map((p) => ({ id: p.id, name: p.name })));
      })
      .catch(() => {
        if (alive) setLlmProfileOpts([]);
      });
    return () => {
      alive = false;
    };
  }, [apply]);

  const changeTrafficMode = (mode: "off" | "evidence" | "full") => {
    const prev = trafficMode;
    setTrafficMode(mode); // optimistic
    setSaving(true);
    api
      .setSettings({ traffic_mode: mode })
      .then(apply)
      .catch(() => {
        setTrafficMode(prev);
      })
      .finally(() => setSaving(false));
  };

  const saveRetention = () => {
    const r = settingsSchema?.retention_limits;
    const evHMax = r?.traffic_evidence_window_hours?.max ?? 8760;
    const evGMax = r?.traffic_evidence_max_gb?.max ?? 4096;
    const llmDMax = r?.storage_llm_keep_days?.max ?? 3650;
    const llmRMax = r?.storage_llm_max_rows?.max ?? 10000000;
    const c = retentionCfg;
    if (!Number.isInteger(c.evidenceHours) || c.evidenceHours < 0 || (evHMax > 0 && c.evidenceHours > evHMax)) {
      toast.error(`证据模式保留窗口必须在 0–${evHMax} 小时之间（0=不按时间清理）`);
      return;
    }
    if (!Number.isInteger(c.evidenceMaxGB) || c.evidenceMaxGB < 0 || (evGMax > 0 && c.evidenceMaxGB > evGMax)) {
      toast.error(`证据模式容量上限必须在 0–${evGMax} GB 之间（0=不限）`);
      return;
    }
    if (!Number.isInteger(c.llmKeepDays) || c.llmKeepDays < 0 || (llmDMax > 0 && c.llmKeepDays > llmDMax)) {
      toast.error(`LLM 审计保留必须在 0–${llmDMax} 天之间（0=关闭）`);
      return;
    }
    if (!Number.isInteger(c.llmMaxRows) || c.llmMaxRows < 0 || (llmRMax > 0 && c.llmMaxRows > llmRMax)) {
      toast.error(`LLM 审计行数上限必须在 0–${llmRMax} 之间（0=不限）`);
      return;
    }
    setSavingRetention(true);
    api
      .setSettings({
        traffic_evidence_window_hours: c.evidenceHours,
        traffic_evidence_max_gb: c.evidenceMaxGB,
        storage_llm_keep_days: c.llmKeepDays,
        storage_llm_max_rows: c.llmMaxRows,
      })
      .then((s) => {
        apply(s);
        toast.success("已保存留存策略（由后台巡检执行，不会立即删除）");
      })
      .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
      .finally(() => setSavingRetention(false));
  };

  const toggleInjectPlanner = (v: boolean) => {
    setInjectPlanner(v); // optimistic
    api
      .setSettings({ constraints_inject_planner: v })
      .then(apply)
      .catch(() => setInjectPlanner(!v)); // revert on failure
  };

  const toggleAgentTrafficBinding = (v: boolean) => {
    setAgentTrafficBinding(v);
    setSaving(true);
    api
      .setSettings({ agent_traffic_binding: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "已开启 Agent 自动绑定流量" : "已关闭 Agent 自动绑定流量");
      })
      .catch((e) => {
        setAgentTrafficBinding(!v);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const toggleInjectWorker = (v: boolean) => {
    setInjectWorker(v); // optimistic
    api
      .setSettings({ constraints_inject_worker: v })
      .then(apply)
      .catch(() => setInjectWorker(!v)); // revert on failure
  };

  const toggleNoaCompaction = (v: boolean) => {
    setNoaCompaction(v); // optimistic
    api
      .setSettings({ noa_compaction: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "已开启 noa 上下文压缩（对之后启动的运行生效）" : "已关闭 noa 上下文压缩（恢复内置压缩）");
      })
      .catch((e) => {
        setNoaCompaction(!v); // revert on failure
        toast.error(`保存失败：${(e as Error).message}`);
      });
  };

  // B10:压缩器钉住的配置，onValueChange 即存（乐观更新）。对之后启动的任务与
  // 运行中任务的下一轮生效——后端会在保存时重建任务 agent 集合。
  const saveCompactorProfile = (v: string) => {
    const prev = compactorProfile;
    setCompactorProfile(v);
    api
      .setSettings({ compactor_profile_id: Number(v) })
      .then((s) => {
        apply(s);
        toast.success(Number(v) > 0 ? "已保存压缩器模型（对之后启动的任务生效）" : "已恢复压缩器跟随规划器");
      })
      .catch((e) => {
        setCompactorProfile(prev); // revert on failure
        toast.error(`保存失败：${(e as Error).message}`);
      });
  };

  // Persist a web-search patch (enable and/or backend). Optimistic with refetch.
  const saveWebSearch = (patch: Partial<Settings>) => {
    setSaving(true);
    api
      .setSettings(patch)
      .then((s) => {
        apply(s);
        toast.success("已保存网络搜索配置");
      })
      .catch((e) => {
        toast.error(`保存失败：${(e as Error).message}`);
        api
          .settings()
          .then(apply)
          .catch(() => undefined);
      })
      .finally(() => setSaving(false));
  };

  const saveBraveKey = () => {
    setSavingKey(true);
    api
      .setSettings({ brave_search_api_key: braveKeyInput })
      .then((s) => {
        apply(s);
        setBraveKeyInput("");
        toast.success("已保存 Brave API Key");
      })
      .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
      .finally(() => setSavingKey(false));
  };

  const saveTavilyKey = () => {
    setSavingTavilyKey(true);
    api
      .setSettings({ tavily_search_api_key: tavilyKeyInput })
      .then((s) => {
        apply(s);
        setTavilyKeyInput("");
        toast.success("已保存 Tavily API Key");
      })
      .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
      .finally(() => setSavingTavilyKey(false));
  };

  const saveProxy = () => {
    setSavingProxy(true);
    api
      .setSettings({ web_search_proxy: proxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(proxyInput.trim() ? "已保存出口代理" : "已清除出口代理（改为直连）");
      })
      .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
      .finally(() => setSavingProxy(false));
  };

  const saveGlobalProxy = () => {
    setSavingGlobalProxy(true);
    api
      .setSettings({ global_proxy: globalProxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(globalProxyInput.trim() ? "已保存全局代理" : "已清除全局代理（改为直连）");
      })
      .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
      .finally(() => setSavingGlobalProxy(false));
  };

  // #45/#50：证据附件限额（空值=恢复默认 300 件 / 500MB）。
  const saveArtifactQuota = () => {
    const cnt = parseInt(artMaxCount, 10);
    const mb = parseInt(artMaxBytes, 10);
    setSavingArtifactQuota(true);
    api
      .setSettings({
        artifact_max_count: Number.isFinite(cnt) && cnt > 0 ? cnt : 0,
        artifact_max_bytes: Number.isFinite(mb) && mb > 0 ? mb * 1024 * 1024 : 0,
      })
      .then((st) => {
        apply(st);
        toast.success("已保存证据附件限额");
      })
      .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
      .finally(() => setSavingArtifactQuota(false));
  };

  // Run a real "test" search ("test") against the CURRENT form values (backend +
  // proxy + entered key), falling back to saved values server-side. Toasts result.
  const runTest = () => {
    setTesting(true);
    api
      .testWebSearch({
        web_search_backend: backend,
        web_search_proxy: proxyInput.trim(),
        brave_search_api_key: braveKeyInput,
        tavily_search_api_key: tavilyKeyInput,
      })
      .then((r) => {
        if (r.ok) toast.success(`搜索测试成功 · ${r.backend} 返回 ${r.count} 条结果`);
        else toast.error(`搜索测试失败：${r.error || "未知错误"}`);
      })
      .catch((e) => toast.error(`搜索测试失败：${(e as Error).message}`))
      .finally(() => setTesting(false));
  };

  // brave-free selected but no key stored and none being entered → tool stays off.
  const braveNeedsKey = webSearch && backend === "brave-free" && !braveKeySet;

  async function exportDiagnostics() {
    if (exportingDiag) return;
    setExportingDiag(true);
    try {
      await api.exportDiagnostics({ detail: diagDetail });
      toast.success("诊断包已开始下载");
    } catch (e) {
      toast.error(`导出失败：${(e as Error).message}`);
    } finally {
      setExportingDiag(false);
    }
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <PageHeader
        title="系统配置"
        description="全局运行时开关：更新、执行并发、自主推进边界、网络与流量、模型上下文与维护。任务级覆盖在任务详情中设置。"
      />

      {/* 两列网格 + 分区标题（参考内部版）：卡片按语义分组、同行等高；
          分区标题本身是 col-span-2 的网格项，因此总在新区块行首。 */}
      <div className="grid grid-cols-1 items-stretch gap-4 md:gap-6 lg:grid-cols-2 [&_[data-slot=card-content]]:flex-1 [&_[data-slot=card]]:h-full">
        <div className="order-1 font-semibold text-muted-foreground text-xs uppercase tracking-wider lg:col-span-2">
          版本更新
        </div>
        <div className="order-2 lg:col-span-2 [&_[data-slot=card]]:h-full">
          <UpdateCard />
        </div>
        <div className="order-12 font-semibold text-muted-foreground text-xs uppercase tracking-wider lg:col-span-2">
          网络与流量
        </div>
        <div className="order-20 font-semibold text-muted-foreground text-xs uppercase tracking-wider lg:col-span-2">
          执行与并发
        </div>
        <div className="order-21 lg:col-span-1 [&_[data-slot=card]]:h-full">
          <PeakValleyCard />
        </div>
        <div className="order-30 font-semibold text-muted-foreground text-xs uppercase tracking-wider lg:col-span-2">
          模型与上下文
        </div>
        <div className="order-40 font-semibold text-muted-foreground text-xs uppercase tracking-wider lg:col-span-2">
          功能与偏好
        </div>
        <div className="order-50 font-semibold text-muted-foreground text-xs uppercase tracking-wider lg:col-span-2">
          系统维护
        </div>

        <Card className="order-13">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              流量捕获
            </CardTitle>
            <CardDescription>
              三段式：<b>完全关闭</b>（默认）不记录、不注入代理；<b>仅证据相关</b>正常抓取，但只长期保留已绑定到
              漏洞/证据的流量，其余按短窗口自动清理；<b>全量保存</b>按“系统维护 → 流量保留”的天数保存。 切换后即时重建
              Agent 生效。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-wrap items-center justify-between gap-4">
            <Label htmlFor="traffic-mode" className="font-normal text-muted-foreground text-sm">
              {trafficModeSummary(trafficMode)}
            </Label>
            <Select
              value={trafficMode}
              onValueChange={(v) => changeTrafficMode(v as "off" | "evidence" | "full")}
              disabled={!loaded || saving}
            >
              <SelectTrigger id="traffic-mode" className="w-44">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="off">完全关闭</SelectItem>
                <SelectItem value="evidence">仅证据相关</SelectItem>
                <SelectItem value="full">全量保存</SelectItem>
              </SelectContent>
            </Select>
          </CardContent>
        </Card>

        <Card className="order-16">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <DatabaseIcon className="size-4" />
              留存治理
            </CardTitle>
            <CardDescription>
              证据模式只清理<b>未绑定证据</b>的流量；绑定到漏洞/证据的记录始终保留。LLM 审计按天数/行数上限分批清理，
              0=关闭。策略由后台巡检执行（每 6 小时），保存后不会立即删除。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="grid grid-cols-2 gap-3">
              <label htmlFor="retention-evidence-hours" className="flex flex-col gap-1 text-sm">
                <span>证据模式保留（小时）</span>
                <Input
                  id="retention-evidence-hours"
                  type="number"
                  min={0}
                  max={8760}
                  className="font-mono text-sm"
                  value={retentionCfg.evidenceHours}
                  disabled={!loaded || savingRetention}
                  onChange={(e) => setRetentionCfg({ ...retentionCfg, evidenceHours: Number(e.target.value) })}
                />
              </label>
              <label htmlFor="retention-evidence-max-gb" className="flex flex-col gap-1 text-sm">
                <span>证据模式上限（GB，0=不限）</span>
                <Input
                  id="retention-evidence-max-gb"
                  type="number"
                  min={0}
                  max={4096}
                  className="font-mono text-sm"
                  value={retentionCfg.evidenceMaxGB}
                  disabled={!loaded || savingRetention}
                  onChange={(e) => setRetentionCfg({ ...retentionCfg, evidenceMaxGB: Number(e.target.value) })}
                />
              </label>
              <label htmlFor="retention-llm-keep-days" className="flex flex-col gap-1 text-sm">
                <span>LLM 审计保留（天，0=关）</span>
                <Input
                  id="retention-llm-keep-days"
                  type="number"
                  min={0}
                  max={3650}
                  className="font-mono text-sm"
                  value={retentionCfg.llmKeepDays}
                  disabled={!loaded || savingRetention}
                  onChange={(e) => setRetentionCfg({ ...retentionCfg, llmKeepDays: Number(e.target.value) })}
                />
              </label>
              <label htmlFor="retention-llm-max-rows" className="flex flex-col gap-1 text-sm">
                <span>LLM 审计行数上限（0=不限）</span>
                <Input
                  id="retention-llm-max-rows"
                  type="number"
                  min={0}
                  max={10000000}
                  className="font-mono text-sm"
                  value={retentionCfg.llmMaxRows}
                  disabled={!loaded || savingRetention}
                  onChange={(e) => setRetentionCfg({ ...retentionCfg, llmMaxRows: Number(e.target.value) })}
                />
              </label>
            </div>
            <div>
              <Button size="sm" onClick={saveRetention} disabled={!loaded || savingRetention}>
                {savingRetention ? "保存中…" : "保存留存策略"}
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="order-14">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Agent 自动绑定流量
            </CardTitle>
            <CardDescription id="agent-traffic-binding-description">
              默认关闭。开启后，漏洞入库时触发的报告 Agent 会核对已有 HTTP 请求/响应，关联对应流量后再编写报告。
              <b>查阅数据包及额外的工具调用会增加 Token 消耗。</b>
              <br />
              TCP、未抓包或没有匹配流量时仍可正常上报。此开关不影响流量捕获、人工绑定及已保存证据的查看。 对下一轮 Agent
              生效；关闭后会立即拒绝新的自动绑定。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="agent-traffic-binding" className="font-normal text-muted-foreground text-sm">
              {agentTrafficBinding ? "已开启 · 会增加 Token 消耗" : "已关闭 · 可继续人工绑定"}
            </Label>
            <Switch
              id="agent-traffic-binding"
              aria-describedby="agent-traffic-binding-description"
              checked={agentTrafficBinding}
              disabled={!loaded || saving}
              onCheckedChange={toggleAgentTrafficBinding}
            />
          </CardContent>
        </Card>

        <Card className="order-15">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              全局代理
            </CardTitle>
            <CardDescription>
              所有 Agent 的<b>目标流量</b>经此代理出网（隐藏源 IP / 走跳板）。支持 <b>http / https / socks5</b>，可带{" "}
              <code>user:pass</code> 认证。留空=直连。
              <br />
              开启<b>流量捕获</b>时，它作为记录代理的<b>上游</b>（流量仍全量落库，再经此代理出网）；关闭捕获时，直接注入
              Agent 的 bash / WebFetch 出网。与网络搜索代理、LLM 代理相互独立。
              检查和下载程序更新优先使用宿主环境中的「装机代理」，未配置时才使用全局代理。
              <br />
              <b>提示</b>：socks5 在<b>关闭捕获</b>时依赖各命令行工具对 <code>ALL_PROXY</code> 的支持（curl
              可用，部分工具可能忽略）； 若主要用 socks5，建议开启流量捕获——此路径由 MITM
              亲自拨号，工具无感知、稳定生效。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <Label htmlFor="global-proxy" className="font-normal text-muted-foreground text-sm">
              代理地址
            </Label>
            <div className="flex items-center gap-2">
              <Input
                id="global-proxy"
                autoComplete="off"
                placeholder="socks5://user:pass@host:1080 或 http://host:port（留空=直连）"
                value={globalProxyInput}
                disabled={!loaded || savingGlobalProxy}
                onChange={(e) => setGlobalProxyInput(e.target.value)}
              />
              <Button type="button" onClick={saveGlobalProxy} disabled={!loaded || savingGlobalProxy}>
                保存
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">
              {savedGlobalProxy.trim() ? "已配置 · 所有目标流量经此代理出网" : "未配置 · 目标流量直连出网"}
              {globalProxyInput.trim() !== savedGlobalProxy.trim() && (
                <span className="ml-2 rounded bg-amber-500/15 px-1.5 py-0.5 text-amber-600 dark:text-amber-400">
                  有未保存的更改 · 保存后生效
                </span>
              )}
            </p>
          </CardContent>
        </Card>

        <Card className="order-15">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <DatabaseIcon className="size-4" />
              证据附件限额
            </CardTitle>
            <CardDescription>
              每个任务的证据附件件数与总量上限（#45/#50）。留空/0 = 恢复默认（300 件 / 500MB）。长任务触顶后
              <code>save_evidence</code> 会失败，可在任务页删除旧附件释放配额，或在这里调高。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <div className="flex items-center gap-2">
              <Input
                className="w-40"
                inputMode="numeric"
                placeholder="件数（默认 300）"
                value={artMaxCount}
                disabled={!loaded || savingArtifactQuota}
                onChange={(e) => setArtMaxCount(e.target.value.replace(/[^0-9]/g, ""))}
              />
              <Input
                className="w-44"
                inputMode="numeric"
                placeholder="总量 MB（默认 500）"
                value={artMaxBytes}
                disabled={!loaded || savingArtifactQuota}
                onChange={(e) => setArtMaxBytes(e.target.value.replace(/[^0-9]/g, ""))}
              />
              <Button type="button" onClick={saveArtifactQuota} disabled={!loaded || savingArtifactQuota}>
                保存
              </Button>
            </div>
          </CardContent>
        </Card>

        {/* HTTPS 与证书：与「网络与流量」同区，跨两列；order-17 紧跟 order-16 的留存卡片。 */}
        <div className="order-17 lg:col-span-2">
          <TLSCard />
        </div>
        <div className="order-18 lg:col-span-2">
          <BurpCard />
        </div>
        <div className="order-19 lg:col-span-2">
          <AndroidLabCard />
        </div>

        <Card className="order-21">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              操作约束注入
            </CardTitle>
            <CardDescription>
              开启后，把每个任务的<b>操作约束</b>（在任务总览「操作约束」里维护的 allow/deny 条目）拼进对应 Agent
              的系统提示，用来框定探索边界（如「仅测当前端口」「禁止爆破」）。
              <br />
              可分别控制注入到 <b>规划者（planner）</b>与 <b>执行者（worker）</b>
              ；默认都开。切换即时生效（下一轮读取），无需重建 Agent。关闭后该 Agent 不再看到约束。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-planner" className="font-normal text-muted-foreground text-sm">
                注入规划者（planner）{injectPlanner ? " · 已开启" : " · 已关闭"}
              </Label>
              <Switch
                id="inject-planner"
                checked={injectPlanner}
                disabled={!loaded}
                onCheckedChange={toggleInjectPlanner}
              />
            </div>
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-worker" className="font-normal text-muted-foreground text-sm">
                注入执行者（worker）{injectWorker ? " · 已开启" : " · 已关闭"}
              </Label>
              <Switch
                id="inject-worker"
                checked={injectWorker}
                disabled={!loaded}
                onCheckedChange={toggleInjectWorker}
              />
            </div>
          </CardContent>
        </Card>

        <Card className="order-31">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <FlaskConicalIcon className="size-4" />
              实验功能
            </CardTitle>
            <CardDescription>
              尚在验证中的机制，默认关闭。可能改变 Agent 行为或影响稳定性，请在了解影响后启用。
              <br />
              <b>noa 上下文压缩</b>：由模型主动压缩长对话历史（norma v0.4.0）。开启后平台接入的四类 Agent（
              <b>规划者 / 执行者 / 主 Agent / 对话</b>）改用 noa 接管上下文，取代内置压缩，
              压缩原文会归档到任务工作目录下便于回溯。切换即时生效（对之后启动的运行生效），无需重建 Agent；
              关闭后立即恢复内置压缩。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="noa-compaction" className="font-normal text-muted-foreground text-sm">
              noa 上下文压缩{noaCompaction ? " · 已开启" : " · 已关闭"}
            </Label>
            <Switch
              id="noa-compaction"
              checked={noaCompaction}
              disabled={!loaded}
              onCheckedChange={toggleNoaCompaction}
            />
          </CardContent>
        </Card>

        <Card className="order-41">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <SearchIcon className="size-4" />
              网络搜索
            </CardTitle>
            <CardDescription>
              这是网络搜索的<b>总开关 + 来源配置</b>。开启后，才能在<b>每个 Agent 的配置</b>里单独选择是否启用
              <b>web_search</b>（仅返回标题/链接/摘要，不抓取正文；抓取由 WebFetch 负责）。网络搜索<b>不走</b>
              记录代理，独立于流量捕获。
              <br />
              来源可选 <b>DuckDuckGo（ddgs）</b>（无需 Key）、<b>Brave（免费版）</b>（需填写 Brave API Key）、{" "}
              <b>Tavily</b>（需填写 Tavily API Key）或 <b>DeepSeek</b>（复用当前 LLM 配置）。总开关关闭时，各 Agent
              的网络搜索开关不可用。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="web-search" className="font-normal text-muted-foreground text-sm">
                {webSearch ? "总开关已开启 · 可在各 Agent 配置里单独启用" : "已关闭 · 各 Agent 无法启用网络搜索"}
              </Label>
              <Switch
                id="web-search"
                checked={webSearch}
                disabled={!loaded || saving}
                onCheckedChange={(v) => {
                  setWebSearch(v); // optimistic
                  saveWebSearch({ web_search_enabled: v });
                }}
              />
            </div>

            {webSearch && (
              <div className="flex items-center justify-between gap-4">
                <Label className="font-normal text-muted-foreground text-sm">搜索来源</Label>
                <Select
                  value={backend}
                  disabled={!loaded || saving}
                  onValueChange={(v) => {
                    setBackend(v); // optimistic
                    saveWebSearch({ web_search_backend: v });
                  }}
                >
                  <SelectTrigger className="w-48 shrink-0">
                    <SelectValue placeholder="选择来源" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ddgs">DuckDuckGo（ddgs · 免费无 Key）</SelectItem>
                    <SelectItem value="brave-free">Brave（免费版 · 需 Key）</SelectItem>
                    <SelectItem value="tavily">Tavily（需 Key）</SelectItem>
                    <SelectItem value="deepseek">DeepSeek（官方）</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}

            {webSearch && backend === "deepseek" && (
              <div className="flex flex-col gap-2 rounded-md border border-border/60 bg-muted/30 p-3">
                <p className="font-medium text-sm">DeepSeek 官方联网搜索</p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  该来源直接复用<b>当前激活的 LLM 配置</b>。因此它
                  <b>仅支持 DeepSeek 官方模型</b>，且该配置<b>必须使用 anthropic 协议</b>
                  ——DeepSeek 的 OpenAI 协议端点不支持服务端搜索。切换 LLM 配置后此来源可能失效。
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  与其它来源不同，搜索由 <b>DeepSeek 服务端执行</b>：每次搜索会额外消耗一次模型调用（产生 Token
                  费用），搜索请求<b>不经过上面的出口代理</b>，也<b>不计入流量留痕</b>；返回结果<b>只有标题和链接</b>
                  （无摘要），需要正文时由 WebFetch 抓取。
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  是否满足上述条件由你自行确认，系统不做拦截；可用下方「测试搜索」按钮实际跑一次来验证。
                </p>
              </div>
            )}

            {webSearch && backend === "brave-free" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="brave-key" className="font-normal text-muted-foreground text-sm">
                  Brave Search API Key
                  {braveKeySet && <span className="ml-2 text-emerald-500 text-xs">已配置</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="brave-key"
                    type="password"
                    autoComplete="off"
                    placeholder={braveKeySet ? "已配置（留空则不变）" : "输入 Brave API Key"}
                    value={braveKeyInput}
                    disabled={!loaded || savingKey}
                    onChange={(e) => setBraveKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveBraveKey}
                    disabled={!loaded || savingKey || braveKeyInput.trim() === ""}
                  >
                    保存
                  </Button>
                </div>
                {braveNeedsKey && (
                  <p className="text-amber-500 text-xs">
                    已选择 Brave 但尚未配置 Key —— 在保存 Key 之前，搜索工具不会启用。
                  </p>
                )}
                <p className="text-muted-foreground text-xs">
                  免费版额度约 2,000 次/月。前往 https://brave.com/search/api/ 获取 Key。
                </p>
              </div>
            )}

            {webSearch && backend === "tavily" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="tavily-key" className="font-normal text-muted-foreground text-sm">
                  Tavily Search API Key
                  {tavilyKeySet && <span className="ml-2 text-emerald-500 text-xs">已配置</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="tavily-key"
                    type="password"
                    autoComplete="off"
                    placeholder={tavilyKeySet ? "已配置（留空则不变）" : "输入 Tavily API Key（tvly-…）"}
                    value={tavilyKeyInput}
                    disabled={!loaded || savingTavilyKey}
                    onChange={(e) => setTavilyKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveTavilyKey}
                    disabled={!loaded || savingTavilyKey || tavilyKeyInput.trim() === ""}
                  >
                    保存
                  </Button>
                </div>
                {webSearch && backend === "tavily" && !tavilyKeySet && (
                  <p className="text-amber-500 text-xs">
                    已选择 Tavily 但尚未配置 Key —— 在保存 Key 之前，搜索工具不会启用。
                  </p>
                )}
                <p className="text-muted-foreground text-xs">前往 https://tavily.com 注册并获取 API Key。</p>
              </div>
            )}

            {webSearch && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="ws-proxy" className="font-normal text-muted-foreground text-sm">
                  出口代理（可选）
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="ws-proxy"
                    autoComplete="off"
                    placeholder="http://host:port 或 socks5://host:port（留空=直连）"
                    value={proxyInput}
                    disabled={!loaded || savingProxy}
                    onChange={(e) => setProxyInput(e.target.value)}
                  />
                  <Button type="button" onClick={saveProxy} disabled={!loaded || savingProxy}>
                    保存
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs">
                  独立出口代理，仅用于访问搜索端点（VPN/SOCKS 等）。与记录流量的 MITM 代理无关；网络不通时经此代理访问。
                </p>
              </div>
            )}

            {webSearch && (
              <div className="flex items-center justify-between gap-4 border-t pt-4">
                <p className="text-muted-foreground text-xs">
                  用当前配置（来源 + 代理 + Key）实际搜索一次「test」，验证是否可用。
                </p>
                <Button
                  type="button"
                  variant="outline"
                  onClick={runTest}
                  disabled={!loaded || testing}
                  className="shrink-0"
                >
                  {testing ? "测试中…" : "测试搜索"}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="order-42">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              自定义脚本 · Python 解释器
            </CardTitle>
            <CardDescription>
              自定义 <b>script</b> 类型工具用它跑 Python。开机会自动检测（python3 优先）；此处可手填 venv /
              特定版本的绝对路径，留空则运行时自动检测。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                className="font-mono text-sm"
                placeholder="/usr/bin/python3（留空=自动检测）"
                value={pyInterp}
                disabled={!loaded || saving}
                onChange={(e) => setPyInterp(e.target.value)}
              />
              <Button variant="outline" onClick={detectPython} disabled={!loaded || saving}>
                重新检测
              </Button>
              <Button onClick={savePython} disabled={!loaded || saving}>
                保存
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="order-22">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <CpuIcon className="size-4" />
              工作并发 · Work Agent 数
            </CardTitle>
            <CardDescription>
              每个任务并发运行的工作 agent 数量（默认 {settingsSchema?.workers_default ?? 5}
              ）。数值越大并发探测越多、消耗也越高。修改后
              <b>对之后启动的任务生效</b>，正在运行的任务不受影响。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                type="number"
                min={1}
                className="w-32 font-mono text-sm"
                placeholder={String(settingsSchema?.workers_default ?? 5)}
                value={workers}
                disabled={!loaded || savingWorkers}
                onChange={(e) => setWorkers(e.target.value)}
              />
              <Button onClick={saveWorkers} disabled={!loaded || savingWorkers}>
                保存
              </Button>
            </div>
          </CardContent>
        </Card>

        <ResourceCard className="order-26 lg:col-span-2" schema={settingsSchema} />

        <Card className="order-23 lg:col-span-2">
          <CardHeader>
            <CardTitle className="flex flex-wrap items-center justify-between gap-2 text-base">
              <span className="flex items-center gap-2">
                <SlidersHorizontalIcon className="size-4" />
                闭环能力档位（1–20 / Finite Max / Unlimited ∞）、全参数覆盖与双平面防护
              </span>
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant={capabilityBadgeVariant(resolvedCapability.is_unlimited, resolvedCapability.level)}>
                  {capabilityLevelBadgeLabel(
                    resolvedCapability.level,
                    resolvedCapability.tier,
                    resolvedCapability.is_unlimited,
                  )}
                </Badge>
                {activeOverrideCount > 0 && (
                  <Badge variant="outline" className="font-mono text-xs">
                    覆盖 {activeOverrideCount} 项
                  </Badge>
                )}
                <Badge
                  variant={resolvedCapability.protection.provider_guard_enabled ? "secondary" : "outline"}
                  className="text-xs"
                >
                  Provider护盾: {resolvedCapability.protection.provider_guard_enabled ? "ON" : "OFF"}
                </Badge>
                <Badge
                  variant={resolvedCapability.protection.target_ban_guard_enabled ? "secondary" : "outline"}
                  className="text-xs"
                >
                  Target防封: {resolvedCapability.protection.target_ban_guard_enabled ? "ON" : "OFF"}
                </Badge>
                <Badge variant={stealthMode === "off" ? "outline" : "secondary"} className="gap-1">
                  <ShieldCheckIcon className="size-3" />
                  Stealth: {stealthMode}
                </Badge>
              </div>
            </CardTitle>
            <CardDescription>
              控制全链路 <b>Attempt → Observe → Adapt → Re-Execute</b> 闭环预算上限（保留 <b>1–20 四档</b>，新增{" "}
              <b>Lv.21 Finite Max</b> 与 <b>Lv.22 Unlimited (0 = ∞ 收敛停止)</b>）。31
              项闭环/绕过/爬虫/补丁雷达参数均支持单项精确覆盖；正交 <b>Stealth Mode</b> 仅调速与降噪，<b>永不削弱</b>
              测试深度。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="grid gap-4 md:grid-cols-2">
              <div className="flex flex-col gap-3 rounded-lg border p-3">
                <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
                  <Label className="font-medium">能力档位与等级（Tier 1–6）</Label>
                  <span className="font-mono text-muted-foreground text-xs">
                    {capabilityLevelSummary(capabilityLevel, resolvedCapability.tier)}
                  </span>
                </div>
                <div className="grid grid-cols-3 gap-1.5 sm:grid-cols-6">
                  {[
                    { label: "Fast", val: 5, active: capabilityLevel <= 5 },
                    { label: "Balanced", val: 12, active: capabilityLevel >= 6 && capabilityLevel <= 12 },
                    { label: "Deep", val: 17, active: capabilityLevel >= 13 && capabilityLevel <= 17 },
                    { label: "Max CRS", val: 20, active: capabilityLevel >= 18 && capabilityLevel <= 20 },
                    {
                      label: "Finite Max",
                      val: CAPABILITY_LEVEL_FINITE_MAX,
                      active: capabilityLevel === CAPABILITY_LEVEL_FINITE_MAX,
                    },
                    {
                      label: "Unlimited ∞",
                      val: CAPABILITY_LEVEL_UNLIMITED,
                      active: capabilityLevel === CAPABILITY_LEVEL_UNLIMITED,
                    },
                  ].map((preset) => (
                    <Button
                      key={preset.label}
                      type="button"
                      size="sm"
                      variant={preset.active ? "default" : "outline"}
                      className="h-7 px-2 text-xs"
                      disabled={!loaded || savingCapability}
                      onClick={() => updateCapabilityLevelChoice(preset.val)}
                    >
                      {preset.label}
                    </Button>
                  ))}
                </div>
                <div className="flex items-center gap-2">
                  <Label className="text-muted-foreground text-xs">直输级别 (1–{MAX_CAPABILITY_LEVEL})</Label>
                  <Input
                    type="number"
                    min={1}
                    max={MAX_CAPABILITY_LEVEL}
                    value={capabilityLevel}
                    disabled={!loaded || savingCapability}
                    onChange={(e) => updateCapabilityLevelChoice(Number(e.target.value) || 20)}
                    className="h-7 w-20 font-mono text-xs"
                  />
                </div>
                <div className="space-y-1.5">
                  <Slider
                    min={1}
                    max={20}
                    step={1}
                    value={[capabilityLevel <= 20 ? capabilityLevel : lastSliderLevel]}
                    disabled={!loaded || savingCapability || capabilityLevel > 20}
                    onValueChange={(v) => updateCapabilityLevelChoice(v[0] ?? 20)}
                  />
                  <div className="flex justify-between text-[11px] text-muted-foreground">
                    <span>1–5 Fast</span>
                    <span>6–12 Balanced</span>
                    <span>13–17 Deep</span>
                    <span>18–20 Max CRS</span>
                  </div>
                </div>
              </div>
              <div className="flex flex-col gap-2 rounded-lg border p-3">
                <Label className="font-medium text-sm">Stealth Mode（正交隐蔽调速 & 6 项独立参数覆盖）</Label>
                <Select
                  value={stealthMode}
                  disabled={!loaded || savingCapability}
                  onValueChange={(v) => setStealthMode(normalizeStealthMode(v))}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="off">Off（默认全速全覆盖）</SelectItem>
                    <SelectItem value="balanced">Balanced（并发 ≤ 3 · 2 RPS · 35% 抖动 · 抑制暴扫）</SelectItem>
                    <SelectItem value="strict">Strict（单并发 · 0.5 RPS · 50% 抖动 · 仅低噪精准探针）</SelectItem>
                  </SelectContent>
                </Select>
                <p className="text-muted-foreground text-xs">
                  开启后优先走被动流量、JS/Spec 静态解析与 Burp 历史；下方 6 项调速参数可脱离档位独立覆盖。
                </p>
                {(() => {
                  const stDef = resolveStealthPresetDefaults(stealthMode, capSchema);
                  const sb = capSchema?.stealth_bounds;
                  return (
                    <div className="grid grid-cols-2 gap-2 pt-1 text-xs sm:grid-cols-3">
                      <label htmlFor="stealth-max-concurrent" className="flex flex-col gap-1">
                        <span className="text-muted-foreground">并发上限 (0=∞)</span>
                        <Input
                          id="stealth-max-concurrent"
                          type="number"
                          min={sb?.max_concurrent_min ?? 0}
                          max={sb?.max_concurrent_max || undefined}
                          className="h-7 font-mono text-xs"
                          placeholder={String(stDef.max_concurrent)}
                          value={capOverrides.stealth_max_concurrent ?? resolvedCapability.stealth_max_concurrent}
                          disabled={!loaded || savingCapability}
                          onChange={(e) => {
                            const raw = e.target.value.trim();
                            setStealthOverride(
                              "stealth_max_concurrent",
                              raw === "" ? undefined : Math.max(0, Math.round(Number(raw) || 0)),
                            );
                          }}
                        />
                      </label>
                      <label htmlFor="stealth-max-rps" className="flex flex-col gap-1">
                        <span className="text-muted-foreground">Max RPS (0=∞)</span>
                        <Input
                          id="stealth-max-rps"
                          type="number"
                          min={sb?.max_rps_min ?? 0}
                          max={sb?.max_rps_max || undefined}
                          step={0.1}
                          className="h-7 font-mono text-xs"
                          placeholder={String(stDef.max_rps)}
                          value={capOverrides.stealth_max_rps ?? resolvedCapability.stealth_max_rps}
                          disabled={!loaded || savingCapability}
                          onChange={(e) => {
                            const raw = e.target.value.trim();
                            setStealthOverride(
                              "stealth_max_rps",
                              raw === "" ? undefined : Math.max(0, Number(raw) || 0),
                            );
                          }}
                        />
                      </label>
                      <label htmlFor="stealth-jitter-pct" className="flex flex-col gap-1">
                        <span className="text-muted-foreground">抖动比例 (%)</span>
                        <Input
                          id="stealth-jitter-pct"
                          type="number"
                          min={sb?.jitter_pct_min ?? 0}
                          max={sb?.jitter_pct_max ?? 100}
                          className="h-7 font-mono text-xs"
                          placeholder={String(stDef.jitter_pct)}
                          value={capOverrides.stealth_jitter_pct ?? resolvedCapability.stealth_jitter_pct}
                          disabled={!loaded || savingCapability}
                          onChange={(e) => {
                            const raw = e.target.value.trim();
                            setStealthOverride(
                              "stealth_jitter_pct",
                              raw === "" ? undefined : Math.max(0, Math.round(Number(raw) || 0)),
                            );
                          }}
                        />
                      </label>
                      <label htmlFor="stealth-backoff-min-ms" className="flex flex-col gap-1">
                        <span className="text-muted-foreground">最小退避 (ms)</span>
                        <Input
                          id="stealth-backoff-min-ms"
                          type="number"
                          min={0}
                          max={sb?.backoff_min_ms_max || undefined}
                          className="h-7 font-mono text-xs"
                          placeholder={String(stDef.backoff_min_ms)}
                          value={capOverrides.stealth_backoff_min_ms ?? resolvedCapability.stealth_backoff_min_ms}
                          disabled={!loaded || savingCapability}
                          onChange={(e) => {
                            const raw = e.target.value.trim();
                            setStealthOverride(
                              "stealth_backoff_min_ms",
                              raw === "" ? undefined : Math.max(0, Math.round(Number(raw) || 0)),
                            );
                          }}
                        />
                      </label>
                      <label htmlFor="stealth-backoff-max-ms" className="flex flex-col gap-1">
                        <span className="text-muted-foreground">最大退避 (ms)</span>
                        <Input
                          id="stealth-backoff-max-ms"
                          type="number"
                          min={0}
                          max={sb?.backoff_max_ms_max || undefined}
                          className="h-7 font-mono text-xs"
                          placeholder={String(stDef.backoff_max_ms)}
                          value={capOverrides.stealth_backoff_max_ms ?? resolvedCapability.stealth_backoff_max_ms}
                          disabled={!loaded || savingCapability}
                          onChange={(e) => {
                            const raw = e.target.value.trim();
                            setStealthOverride(
                              "stealth_backoff_max_ms",
                              raw === "" ? undefined : Math.max(0, Math.round(Number(raw) || 0)),
                            );
                          }}
                        />
                      </label>
                      <div className="flex items-center justify-between gap-2 pt-4">
                        <span className="text-muted-foreground">抑制暴扫</span>
                        <Switch
                          checked={capOverrides.stealth_suppress_brute ?? resolvedCapability.stealth_suppress_brute}
                          disabled={!loaded || savingCapability}
                          onCheckedChange={(checked) => setStealthOverride("stealth_suppress_brute", checked)}
                        />
                      </div>
                    </div>
                  );
                })()}
              </div>
            </div>

            {capabilityLevel === CAPABILITY_LEVEL_UNLIMITED && (
              <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
                <ShieldAlertIcon className="mt-0.5 size-4 shrink-0 text-amber-500" />
                <div className="space-y-1">
                  <p className="font-medium text-amber-700 dark:text-amber-300">
                    Unlimited (∞) 收敛驱动模式已选中 — 零新增停滞与双平面防封禁护盾自动启用
                  </p>
                  <p className="text-muted-foreground">
                    循环/波次/爬虫参数值为 <b>0</b> 时持续探索直到无新覆盖或达到{" "}
                    <code className="font-mono">
                      unlimited_stall_cutoff={resolvedCapability.protection.unlimited_stall_cutoff}
                    </code>
                    ；429 重试、登录刷新与 PATT 检索保留安全硬界，且下方 LLM Provider 节流与目标站点 AIMD
                    降速自动护航，避免触发模型商封号或目标 IP/账号封禁。
                  </p>
                </div>
              </div>
            )}

            {/* 8 headline directly-editable tiles */}
            <div className="grid grid-cols-1 gap-2 rounded-lg bg-muted/40 p-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
              {(
                [
                  { title: "阻塞自愈轮次", keys: ["max_blocked_auto_recover"] as CapabilityKnobKey[] },
                  { title: "利用链假设桥接", keys: ["chain_bridge_attempts"] as CapabilityKnobKey[] },
                  {
                    title: "Validator WAF / CSP",
                    keys: ["validator_waf_waves", "validator_csp_waves"] as CapabilityKnobKey[],
                  },
                  { title: "API Fuzz 重试总预算", keys: ["api_fuzz_max_total_retries"] as CapabilityKnobKey[] },
                  { title: "Intruder 请求上限", keys: ["intruder_max_requests"] as CapabilityKnobKey[] },
                  {
                    title: "FuzzParam 波次 × 规模",
                    keys: ["fuzz_param_waves", "fuzz_param_wave_size"] as CapabilityKnobKey[],
                  },
                  { title: "Fuzz 停滞逃逸阶数", keys: ["fuzz_plateau_stages"] as CapabilityKnobKey[] },
                  {
                    title: "编译 / 修复迭代",
                    keys: ["harness_compile_rounds", "remediation_repair_iters"] as CapabilityKnobKey[],
                  },
                ] as const
              ).map((card) => (
                <div key={card.title} className="flex flex-col gap-1.5 rounded-md border bg-background/80 p-2">
                  <div className="flex items-center justify-between gap-1">
                    <span className="font-medium text-muted-foreground">{card.title}</span>
                    {card.keys.some((k) => capOverrides[k] !== undefined) && (
                      <Badge variant="outline" className="h-4 px-1 text-[10px]">
                        已覆盖
                      </Badge>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {card.keys.map((k) => {
                      const meta = effectiveKnobMap[k] ?? CAPABILITY_KNOB_MAP[k];
                      const effVal = resolvedCapability[k];
                      return (
                        <div key={k} className="flex min-w-0 flex-1 items-center gap-1">
                          <Input
                            type="number"
                            min={meta.allowZero ? 0 : meta.minFinite}
                            max={meta.maxFinite > 0 ? meta.maxFinite : undefined}
                            value={capOverrides[k] ?? effVal}
                            disabled={!loaded || savingCapability}
                            title={`${meta.label} (${meta.allowZero ? `0=Unlimited, ${meta.minFinite}..${meta.maxFinite || "∞"}` : `${meta.minFinite}..${meta.maxFinite || "∞"}`})`}
                            onChange={(e) => {
                              const raw = e.target.value.trim();
                              if (raw === "") {
                                setKnobOverride(k, undefined);
                                return;
                              }
                              const num = Number(raw);
                              if (!Number.isNaN(num)) setKnobOverride(k, Math.round(num));
                            }}
                            className="h-7 min-w-[4.5rem] px-1.5 font-mono text-xs"
                          />
                          {meta.allowZero && (
                            <Button
                              type="button"
                              size="sm"
                              variant={effVal === 0 ? "secondary" : "ghost"}
                              className="h-7 px-1.5 font-mono text-[11px]"
                              title="设为 0 (Unlimited ∞)"
                              disabled={!loaded || savingCapability}
                              onClick={() => setKnobOverride(k, effVal === 0 ? undefined : 0)}
                            >
                              {effVal === 0 ? "∞" : "0=∞"}
                            </Button>
                          )}
                        </div>
                      );
                    })}
                  </div>
                  <div className="font-mono text-[10px] text-muted-foreground">
                    当前:{" "}
                    {card.keys
                      .map((k) =>
                        formatCapabilityKnobValue(
                          resolvedCapability[k],
                          (effectiveKnobMap[k] ?? CAPABILITY_KNOB_MAP[k]).allowZero,
                        ),
                      )
                      .join(" / ")}
                  </div>
                </div>
              ))}
            </div>

            {/* Dual-Plane Anti-Block / Anti-Ban Protection Shield */}
            <div className="grid gap-3 rounded-lg border p-3 lg:grid-cols-2">
              <div className="flex flex-col gap-2.5 rounded-md bg-muted/30 p-2.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold">Plane 1 · LLM 模型商防封号 / 限流护盾</span>
                  <Select
                    value={capProtection.provider_guard_mode}
                    disabled={!loaded || savingCapability}
                    onValueChange={(v) =>
                      setCapProtection((prev) =>
                        normalizeProtectionGuardConfig(capabilityLevel, {
                          ...prev,
                          provider_guard_mode: v as GuardMode,
                        }),
                      )
                    }
                  >
                    <SelectTrigger className="h-7 w-40 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="auto">Auto（L21/L22 自动开启）</SelectItem>
                      <SelectItem value="on">Always On（全局常开）</SelectItem>
                      <SelectItem value="off">Off（手动关闭）</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                  <label htmlFor="cap-provider-max-concurrent" className="flex flex-col gap-1">
                    <span className="text-muted-foreground">单账号最大并发</span>
                    <Input
                      id="cap-provider-max-concurrent"
                      type="number"
                      min={1}
                      max={64}
                      className="h-7 font-mono text-xs"
                      value={capProtection.provider_max_concurrent_calls}
                      onChange={(e) =>
                        setCapProtection((p) => ({ ...p, provider_max_concurrent_calls: Number(e.target.value) || 1 }))
                      }
                    />
                  </label>
                  <label htmlFor="cap-provider-min-interval" className="flex flex-col gap-1">
                    <span className="text-muted-foreground">请求最小间隔 (ms)</span>
                    <Input
                      id="cap-provider-min-interval"
                      type="number"
                      min={0}
                      max={10000}
                      className="h-7 font-mono text-xs"
                      value={capProtection.provider_min_interval_ms}
                      onChange={(e) =>
                        setCapProtection((p) => ({
                          ...p,
                          provider_min_interval_ms: Math.max(0, Number(e.target.value) || 0),
                        }))
                      }
                    />
                  </label>
                  <label htmlFor="cap-provider-cooldown" className="flex flex-col gap-1">
                    <span className="text-muted-foreground">限流保底冷却 (s)</span>
                    <Input
                      id="cap-provider-cooldown"
                      type="number"
                      min={2}
                      max={600}
                      className="h-7 font-mono text-xs"
                      value={capProtection.provider_rate_cooldown_sec}
                      onChange={(e) =>
                        setCapProtection((p) => ({ ...p, provider_rate_cooldown_sec: Number(e.target.value) || 2 }))
                      }
                    />
                  </label>
                  <label htmlFor="cap-provider-jitter" className="flex flex-col gap-1">
                    <span className="text-muted-foreground">抖动比例 (%)</span>
                    <Input
                      id="cap-provider-jitter"
                      type="number"
                      min={0}
                      max={100}
                      className="h-7 font-mono text-xs"
                      value={capProtection.provider_jitter_pct}
                      onChange={(e) =>
                        setCapProtection((p) => ({
                          ...p,
                          provider_jitter_pct: Math.max(0, Number(e.target.value) || 0),
                        }))
                      }
                    />
                  </label>
                  <label htmlFor="cap-stall-cutoff" className="flex flex-col gap-1">
                    <span className="text-muted-foreground">无新产出收敛截止</span>
                    <Input
                      id="cap-stall-cutoff"
                      type="number"
                      min={0}
                      max={100}
                      className="h-7 font-mono text-xs"
                      value={capProtection.unlimited_stall_cutoff}
                      onChange={(e) =>
                        setCapProtection((p) => ({
                          ...p,
                          unlimited_stall_cutoff: Math.max(0, Number(e.target.value) || 0),
                        }))
                      }
                    />
                  </label>
                  <div className="flex items-center justify-between gap-2 pt-4">
                    <span className="text-muted-foreground">单飞探活</span>
                    <Switch
                      checked={capProtection.provider_single_flight_probe}
                      onCheckedChange={(checked) =>
                        setCapProtection((p) => ({ ...p, provider_single_flight_probe: checked }))
                      }
                    />
                  </div>
                </div>
              </div>

              <div className="flex flex-col gap-2.5 rounded-md bg-muted/30 p-2.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold">Plane 2 · 目标 / 代理 / 账号防封禁护盾</span>
                  <Select
                    value={capProtection.target_ban_guard_mode}
                    disabled={!loaded || savingCapability}
                    onValueChange={(v) =>
                      setCapProtection((prev) =>
                        normalizeProtectionGuardConfig(capabilityLevel, {
                          ...prev,
                          target_ban_guard_mode: v as GuardMode,
                        }),
                      )
                    }
                  >
                    <SelectTrigger className="h-7 w-40 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="auto">Auto（L21/L22 自动开启）</SelectItem>
                      <SelectItem value="on">Always On（全局常开）</SelectItem>
                      <SelectItem value="off">Off（手动关闭）</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                  <label htmlFor="cap-target-aimd-rps" className="flex flex-col gap-1">
                    <span className="text-muted-foreground">AIMD 降速下限 (RPS)</span>
                    <Input
                      id="cap-target-aimd-rps"
                      type="number"
                      min={0.1}
                      max={50}
                      step={0.1}
                      className="h-7 font-mono text-xs"
                      value={capProtection.target_aimd_min_rps}
                      onChange={(e) =>
                        setCapProtection((p) => ({ ...p, target_aimd_min_rps: Number(e.target.value) || 0.5 }))
                      }
                    />
                  </label>
                  <label htmlFor="cap-target-pause" className="flex flex-col gap-1">
                    <span className="text-muted-foreground">自适应避让暂停 (s)</span>
                    <Input
                      id="cap-target-pause"
                      type="number"
                      min={1}
                      max={300}
                      className="h-7 font-mono text-xs"
                      value={capProtection.target_adaptive_pause_sec}
                      onChange={(e) =>
                        setCapProtection((p) => ({ ...p, target_adaptive_pause_sec: Number(e.target.value) || 1 }))
                      }
                    />
                  </label>
                  <label htmlFor="cap-proxy-cooldown" className="flex flex-col gap-1">
                    <span className="text-muted-foreground">出口耗尽冷却 (s)</span>
                    <Input
                      id="cap-proxy-cooldown"
                      type="number"
                      min={5}
                      max={600}
                      className="h-7 font-mono text-xs"
                      value={capProtection.proxy_exhaust_cooldown_sec}
                      onChange={(e) =>
                        setCapProtection((p) => ({ ...p, proxy_exhaust_cooldown_sec: Number(e.target.value) || 5 }))
                      }
                    />
                  </label>
                  <label htmlFor="cap-frontier-repeats" className="flex flex-col gap-1">
                    <span className="text-muted-foreground">爬虫路由模式去重上限</span>
                    <Input
                      id="cap-frontier-repeats"
                      type="number"
                      min={1}
                      max={100}
                      className="h-7 font-mono text-xs"
                      value={capProtection.frontier_pattern_max_repeats}
                      onChange={(e) =>
                        setCapProtection((p) => ({ ...p, frontier_pattern_max_repeats: Number(e.target.value) || 1 }))
                      }
                    />
                  </label>
                  <div className="col-span-2 flex items-center justify-between gap-2 pt-4 sm:col-span-1">
                    <span className="text-muted-foreground">登录锁定/CAPTCHA熔断</span>
                    <Switch
                      checked={capProtection.auth_lockout_guard}
                      onCheckedChange={(checked) => setCapProtection((p) => ({ ...p, auth_lockout_guard: checked }))}
                    />
                  </div>
                </div>
              </div>
            </div>

            {/* Expandable all-31-knobs table-driven panel */}
            <Collapsible open={showAllKnobs} onOpenChange={setShowAllKnobs} className="rounded-lg border p-3">
              <CollapsibleTrigger asChild>
                <button
                  type="button"
                  className="flex w-full items-center justify-between text-left font-medium text-xs"
                >
                  <span>
                    展开 / 配置全部 31 项闭环、Bypass Agent、Payload Crafter、Patch Radar 与爬虫细粒度参数
                    {activeOverrideCount > 0
                      ? `（已单独覆盖 ${activeOverrideCount} 项）`
                      : "（当前全部跟随档位默认值）"}
                  </span>
                  <span className="text-muted-foreground">{showAllKnobs ? "收起" : "展开全部 31 项"}</span>
                </button>
              </CollapsibleTrigger>
              <CollapsibleContent className="mt-3 space-y-4">
                {(Object.keys(knobGroups) as CapabilityKnobMeta["group"][]).map((grpKey) => (
                  <div key={grpKey} className="space-y-2">
                    <div className="font-semibold text-muted-foreground text-xs">
                      {CAPABILITY_KNOB_GROUP_LABELS[grpKey]}
                    </div>
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                      {knobGroups[grpKey].map((meta) => {
                        const isOverridden = capOverrides[meta.key] !== undefined;
                        const effVal = resolvedCapability[meta.key];
                        return (
                          <div
                            key={meta.key}
                            className="flex items-center justify-between gap-2 rounded border px-2.5 py-1.5 text-xs"
                          >
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-1">
                                <span className="truncate font-medium" title={meta.key}>
                                  {meta.label}
                                </span>
                                {isOverridden && (
                                  <Badge variant="outline" className="h-4 px-1 text-[10px]">
                                    覆盖
                                  </Badge>
                                )}
                              </div>
                              <div className="font-mono text-[10px] text-muted-foreground">
                                {meta.allowZero
                                  ? `0=∞ · ${meta.minFinite}..${meta.maxFinite > 0 ? meta.maxFinite : "∞"}`
                                  : `安全区间 ${meta.minFinite}..${meta.maxFinite > 0 ? meta.maxFinite : "∞"}`}
                                {meta.unit ? ` ${meta.unit}` : ""}
                              </div>
                            </div>
                            <div className="flex items-center gap-1">
                              <Input
                                type="number"
                                min={meta.allowZero ? 0 : meta.minFinite}
                                max={meta.maxFinite > 0 ? meta.maxFinite : undefined}
                                value={capOverrides[meta.key] ?? effVal}
                                disabled={!loaded || savingCapability}
                                onChange={(e) => {
                                  const raw = e.target.value.trim();
                                  if (raw === "") {
                                    setKnobOverride(meta.key, undefined);
                                    return;
                                  }
                                  const num = Number(raw);
                                  if (!Number.isNaN(num)) setKnobOverride(meta.key, Math.round(num));
                                }}
                                className="h-7 w-20 px-1.5 font-mono text-xs"
                              />
                              {meta.allowZero && (
                                <Button
                                  type="button"
                                  size="sm"
                                  variant={effVal === 0 ? "secondary" : "ghost"}
                                  className="h-7 px-1.5 font-mono text-[11px]"
                                  title="设为 0 (Unlimited ∞)"
                                  onClick={() => setKnobOverride(meta.key, effVal === 0 ? undefined : 0)}
                                >
                                  ∞
                                </Button>
                              )}
                              {isOverridden && (
                                <Button
                                  type="button"
                                  size="sm"
                                  variant="ghost"
                                  className="h-7 px-1 text-[10px] text-muted-foreground"
                                  title="恢复档位默认"
                                  onClick={() => setKnobOverride(meta.key, undefined)}
                                >
                                  ×
                                </Button>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </CollapsibleContent>
            </Collapsible>

            <div className="flex flex-wrap items-center gap-2">
              <Button onClick={saveCapabilityProfile} disabled={!loaded || savingCapability}>
                {savingCapability ? "保存中…" : "保存闭环能力、参数覆盖与防护策略"}
              </Button>
              {activeOverrideCount > 0 && (
                <Button
                  type="button"
                  variant="outline"
                  disabled={!loaded || savingCapability}
                  onClick={() => setCapOverrides({})}
                >
                  <RotateCcwIcon className="mr-1.5 size-3.5" />
                  清空单参数覆盖
                </Button>
              )}
            </div>
          </CardContent>
        </Card>

        <Card className="order-24">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <GaugeIcon className="size-4" />
              意图级软预算与重复调用拦截
            </CardTitle>
            <CardDescription>
              单条意图累计 token 到预算后，系统向运行中的 worker 注入一条<b>收尾提醒</b>：
              停止扩大探索、把已有结论写回后结束（软提醒，不杀进程；任务超时与自动收尾仍是最终兜底）。 默认 300 万——任务
              5 实测单意图均值 ≈300 万，超出的意图通常是空转。
              <br />
              重复调用拦截随此开关联动：同一工具+完全相同入参连续 3 次会被拦下并回喂纠正提示 （同一串最多拦 2
              次，之后放行兜底，不会卡死）。修改后<b>对之后启动的意图生效</b>。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4 rounded-lg border px-3 py-2">
              <div className="flex flex-col">
                <span className="font-medium text-sm">启用意图预算提醒</span>
                <span className="text-muted-foreground text-xs">关闭后不注入提醒，也不做重复调用拦截</span>
              </div>
              <Switch
                checked={intentBudgetEnabled}
                disabled={!loaded || savingIntentBudget}
                onCheckedChange={setIntentBudgetEnabled}
              />
            </div>
            <div className="flex flex-wrap items-end gap-3">
              <label htmlFor="intent-budget-tokens" className="flex flex-col gap-1 text-sm">
                <span>单意图 token 预算（0=不限，或 500000–100000000）</span>
                <Input
                  id="intent-budget-tokens"
                  type="number"
                  min={0}
                  max={100000000}
                  step={100000}
                  className="w-full font-mono text-sm sm:w-48"
                  value={intentBudgetTokens}
                  disabled={!loaded || savingIntentBudget}
                  onChange={(e) => setIntentBudgetTokens(e.target.value)}
                />
              </label>
              <label htmlFor="intent-budget-minutes" className="flex flex-col gap-1 text-sm">
                <span>墙钟预算（分钟，0=关）</span>
                <Input
                  id="intent-budget-minutes"
                  type="number"
                  min={0}
                  max={240}
                  className="w-full font-mono text-sm sm:w-32"
                  value={intentBudgetMinutes}
                  disabled={!loaded || savingIntentBudget}
                  onChange={(e) => setIntentBudgetMinutes(e.target.value)}
                />
              </label>
              <label htmlFor="intent-budget-mode" className="flex flex-col gap-1 text-sm">
                <span>超预算模式</span>
                <Select value={intentBudgetMode} onValueChange={setIntentBudgetMode}>
                  <SelectTrigger id="intent-budget-mode" className="w-40">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="soft">soft（提醒一次）</SelectItem>
                    <SelectItem value="hard">hard（强制收尾）</SelectItem>
                  </SelectContent>
                </Select>
              </label>
            </div>
            <div>
              <Button onClick={saveIntentBudget} disabled={!loaded || savingIntentBudget}>
                {savingIntentBudget ? "保存中…" : "保存"}
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="order-25">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <WalletIcon className="size-4" />
              任务级预算（token / USD / 墙钟）
            </CardTitle>
            <CardDescription>
              与意图级预算互补：本预算覆盖整个任务（planner 轮、压缩、报告等所有模型调用）。
              达到预警阈值时注入一次收敛提醒；达到 100% 直接收尾（不再跑终局规划轮）， 终态记「未完成」而非
              done。三项均为 <b>0 = 不限</b>；修改后每一轮规划前检查。 USD 按内置参考价估算，部分模型无定价时按 0
              计（仅作为下限）。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex flex-wrap items-end gap-3">
              <label htmlFor="task-budget-tokens" className="flex flex-col gap-1 text-sm">
                <span>任务 token 上限（0=不限）</span>
                <Input
                  id="task-budget-tokens"
                  type="number"
                  min={0}
                  step={100000}
                  className="w-full font-mono text-sm sm:w-52"
                  value={taskBudgetTokens}
                  disabled={!loaded || savingTaskBudget}
                  onChange={(e) => setTaskBudgetTokens(e.target.value)}
                />
              </label>
              <label htmlFor="task-budget-usd" className="flex flex-col gap-1 text-sm">
                <span>任务 USD 上限（0=不限）</span>
                <Input
                  id="task-budget-usd"
                  type="number"
                  min={0}
                  step={0.01}
                  className="w-full font-mono text-sm sm:w-40"
                  value={taskBudgetUSD}
                  disabled={!loaded || savingTaskBudget}
                  onChange={(e) => setTaskBudgetUSD(e.target.value)}
                />
              </label>
              <label htmlFor="task-budget-minutes" className="flex flex-col gap-1 text-sm">
                <span>任务墙钟上限（分钟，0=不限）</span>
                <Input
                  id="task-budget-minutes"
                  type="number"
                  min={0}
                  max={10080}
                  className="w-full font-mono text-sm sm:w-48"
                  value={taskBudgetMinutes}
                  disabled={!loaded || savingTaskBudget}
                  onChange={(e) => setTaskBudgetMinutes(e.target.value)}
                />
              </label>
              <label htmlFor="task-budget-warn-pct" className="flex flex-col gap-1 text-sm">
                <span>预警阈值（%，50–95）</span>
                <Input
                  id="task-budget-warn-pct"
                  type="number"
                  min={50}
                  max={95}
                  className="w-full font-mono text-sm sm:w-32"
                  value={taskBudgetWarnPct}
                  disabled={!loaded || savingTaskBudget}
                  onChange={(e) => setTaskBudgetWarnPct(e.target.value)}
                />
              </label>
            </div>
            <div>
              <Button onClick={saveTaskBudget} disabled={!loaded || savingTaskBudget}>
                {savingTaskBudget ? "保存中…" : "保存"}
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="order-32">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <CpuIcon className="size-4" />
              上下文压缩参数
            </CardTitle>
            <CardDescription>
              冷节点压缩（把已完成的探索结论压成摘要）是<b>后台</b>跑的，不阻塞 agent 干活，
              等久一点只影响摘要晚点落地。
              <br />
              <b>输出预算</b>是「思考 + 正文」共用的额度：思考型模型（强制 adaptive thinking
              的那些）的思考长度随这个额度线性膨胀，额度给小了它会一直想、正文一个字都吐不出来 —— 实测 1500 / 2048 /
              4096 / 8192 全部得到空正文。默认 65536。
              <br />
              <b>单块节点数上限</b>决定一次请求里塞多少个节点：实测 9 个节点 3 块里仍有 1 块失败， 6
              个节点能稳定收尾。所以超大连通块必须切分。默认 6。
              <br />
              两项填 0 即使用默认值。修改后<b>对之后启动的任务生效</b>。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Label htmlFor="compaction-tokens" className="w-40 shrink-0 text-sm">
                输出预算 (token)
              </Label>
              <Input
                id="compaction-tokens"
                type="number"
                min={0}
                step={1024}
                className="w-full font-mono text-sm sm:w-40"
                placeholder="0 = 默认 65536"
                value={compactionTokens}
                disabled={!loaded || savingCompaction}
                onChange={(e) => setCompactionTokens(e.target.value)}
              />
              <Label htmlFor="compaction-timeout" className="w-40 shrink-0 text-sm">
                单次超时 (秒)
              </Label>
              <Input
                id="compaction-timeout"
                type="number"
                min={0}
                step={60}
                className="w-full font-mono text-sm sm:w-40"
                placeholder="0 = 默认 1200"
                value={compactionTimeout}
                disabled={!loaded || savingCompaction}
                onChange={(e) => setCompactionTimeout(e.target.value)}
              />
              <Label htmlFor="compaction-members" className="w-40 shrink-0 text-sm">
                单块节点数上限
              </Label>
              <Input
                id="compaction-members"
                type="number"
                min={0}
                className="w-full font-mono text-sm sm:w-40"
                placeholder="0 = 默认 6"
                value={compactionMembers}
                disabled={!loaded || savingCompaction}
                onChange={(e) => setCompactionMembers(e.target.value)}
              />
              <Button onClick={saveCompaction} disabled={!loaded || savingCompaction}>
                保存
              </Button>
            </div>
            {/* B10:压缩器模型。规划器跑贵模型时，把机械的冷节点压缩钉在便宜模型上省钱;
                一次一发的设计让压缩对速度远比对话敏感，低价高速模型反而是更搭的选型。 */}
            <div className="flex flex-wrap items-center gap-2">
              <Label htmlFor="compactor-profile" className="w-40 text-sm">
                压缩器模型
              </Label>
              <Select value={compactorProfile} onValueChange={saveCompactorProfile}>
                <SelectTrigger id="compactor-profile" className="w-72">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="0">跟随规划器（默认）</SelectItem>
                  {llmProfileOpts.map((p) => (
                    <SelectItem key={p.id} value={p.id}>
                      {p.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <span className="text-muted-foreground text-xs">
                冷节点压缩是后台的一次性调用，适合钉在低价模型上省钱。钉住的配置被删/无 Key
                时自动落回跟随规划器；额度耗尽按绑定语义直接失败（换配置或改回「跟随规划器」）。
              </span>
            </div>
          </CardContent>
        </Card>

        <Card className="order-43">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyboardIcon className="size-4" />
              会话输入框发送键位
            </CardTitle>
            <CardDescription>
              对话页与任务详情的主 Agent 会话输入框共用此设置，选择后立即生效、无需保存。
              <br />
              该偏好<b>只存在本浏览器</b>，不随账号同步，换浏览器或清理站点数据后需重新设置。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="chat-send-mode" className="font-normal text-muted-foreground text-sm">
              发送方式
            </Label>
            <Select value={sendMode} onValueChange={(v) => setChatSendMode(v as ChatSendMode)}>
              <SelectTrigger id="chat-send-mode" className="w-72">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {CHAT_SEND_MODE_OPTIONS.map((option) => (
                  <SelectItem key={option.value} value={option.value}>
                    {option.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </CardContent>
        </Card>

        <Card className="order-44">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldCheckIcon className="size-4" />
              证据回验与提示注入防护
            </CardTitle>
            <CardDescription>
              控制报告提交前的逐字证据出处校验（off / warn / block）以及工具输出中的间接 Prompt Injection 告警。
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <Label htmlFor="evidence-verify-mode" className="text-sm">
                漏洞证据逐字回验策略
              </Label>
              <Select
                value={evidenceVerify}
                disabled={!loaded || savingSecGuards}
                onValueChange={(v) => {
                  const mode = v as "off" | "warn" | "block";
                  const prev = evidenceVerify;
                  setEvidenceVerify(mode);
                  setSavingSecGuards(true);
                  api
                    .setSettings({ finding_evidence_verify: mode })
                    .then((s) => {
                      apply(s);
                      toast.success(`证据回验策略已设为 ${mode}`);
                    })
                    .catch((e) => {
                      setEvidenceVerify(prev);
                      toast.error(`保存失败：${(e as Error).message}`);
                    })
                    .finally(() => setSavingSecGuards(false));
                }}
              >
                <SelectTrigger id="evidence-verify-mode" className="w-60">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="warn">warn（告警提示，默认）</SelectItem>
                  <SelectItem value="block">block（关键漏洞无出处打回）</SelectItem>
                  <SelectItem value="off">off（关闭回验）</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex items-center justify-between gap-4 rounded-md border px-3 py-2">
              <div className="min-w-0">
                <div className="text-sm">工具输出间接注入告警 (Prompt Injection Guard)</div>
                <div className="text-muted-foreground text-xs">
                  检测到网页/响应中含有高置信度指令注入模式时，向 Agent 注入“当数据不当指令”提醒。
                </div>
              </div>
              <Switch
                checked={injectionGuard}
                disabled={!loaded || savingSecGuards}
                onCheckedChange={(v) => {
                  const prev = injectionGuard;
                  setInjectionGuard(v);
                  setSavingSecGuards(true);
                  api
                    .setSettings({ tool_output_injection_guard: v })
                    .then((s) => {
                      apply(s);
                      toast.success(`工具输出注入告警已${v ? "启用" : "关闭"}`);
                    })
                    .catch((e) => {
                      setInjectionGuard(prev);
                      toast.error(`保存失败：${(e as Error).message}`);
                    })
                    .finally(() => setSavingSecGuards(false));
                }}
              />
            </div>
            <div className="grid gap-3 pt-2 sm:grid-cols-2">
              <div className="flex items-center justify-between gap-3 rounded-md border px-3 py-2">
                <span className="text-sm">新建任务默认开启 Autopilot</span>
                <Switch
                  checked={autopilotDefault}
                  disabled={!loaded || savingSecGuards}
                  onCheckedChange={(v) => {
                    const prev = autopilotDefault;
                    setAutopilotDefault(v);
                    setSavingSecGuards(true);
                    api
                      .setSettings({ autopilot_default: v })
                      .then(apply)
                      .catch((e) => {
                        setAutopilotDefault(prev);
                        toast.error(`保存失败：${(e as Error).message}`);
                      })
                      .finally(() => setSavingSecGuards(false));
                  }}
                />
              </div>
              <div className="flex items-center justify-between gap-3 rounded-md border px-3 py-2">
                <span className="text-sm">Relentless 不间断续跑模式</span>
                <Switch
                  checked={autopilotRelentless}
                  disabled={!loaded || savingSecGuards}
                  onCheckedChange={(v) => {
                    const prev = autopilotRelentless;
                    setAutopilotRelentless(v);
                    setSavingSecGuards(true);
                    api
                      .setSettings({ autopilot_relentless: v })
                      .then(apply)
                      .catch((e) => {
                        setAutopilotRelentless(prev);
                        toast.error(`保存失败：${(e as Error).message}`);
                      })
                      .finally(() => setSavingSecGuards(false));
                  }}
                />
              </div>
              <div className="flex items-center justify-between gap-3 rounded-md border px-3 py-2">
                <span className="text-sm">深度停滞催促 (Depth Nudge)</span>
                <Switch
                  checked={depthNudge}
                  disabled={!loaded || savingSecGuards}
                  onCheckedChange={(v) => {
                    const prev = depthNudge;
                    setDepthNudge(v);
                    setSavingSecGuards(true);
                    api
                      .setSettings({ depth_nudge_enabled: v })
                      .then(apply)
                      .catch((e) => {
                        setDepthNudge(prev);
                        toast.error(`保存失败：${(e as Error).message}`);
                      })
                      .finally(() => setSavingSecGuards(false));
                  }}
                />
              </div>
              <div className="flex items-center justify-between gap-3 rounded-md border px-3 py-2">
                <span className="text-sm">Playbook 经验注入</span>
                <Switch
                  checked={playbookInject}
                  disabled={!loaded || savingSecGuards}
                  onCheckedChange={(v) => {
                    const prev = playbookInject;
                    setPlaybookInject(v);
                    setSavingSecGuards(true);
                    api
                      .setSettings({ playbook_inject_enabled: v })
                      .then(apply)
                      .catch((e) => {
                        setPlaybookInject(prev);
                        toast.error(`保存失败：${(e as Error).message}`);
                      })
                      .finally(() => setSavingSecGuards(false));
                  }}
                />
              </div>
              <div className="flex items-center justify-between gap-3 rounded-md border px-3 py-2">
                <span className="text-sm">变体意图自动衍生 (Variant Intents)</span>
                <Switch
                  checked={variantIntents}
                  disabled={!loaded || savingSecGuards}
                  onCheckedChange={(v) => {
                    const prev = variantIntents;
                    setVariantIntents(v);
                    setSavingSecGuards(true);
                    api
                      .setSettings({ variant_intents_enabled: v })
                      .then(apply)
                      .catch((e) => {
                        setVariantIntents(prev);
                        toast.error(`保存失败：${(e as Error).message}`);
                      })
                      .finally(() => setSavingSecGuards(false));
                  }}
                />
              </div>
              <div className="flex items-center justify-between gap-3 rounded-md border px-3 py-2">
                <span className="text-sm">PayloadsAllTheThings 自动同步</span>
                <Switch
                  checked={pattAutoSync}
                  disabled={!loaded || savingSecGuards}
                  onCheckedChange={(v) => {
                    const prev = pattAutoSync;
                    setPattAutoSync(v);
                    setSavingSecGuards(true);
                    api
                      .setSettings({ patt_auto_sync: v })
                      .then(apply)
                      .catch((e) => {
                        setPattAutoSync(prev);
                        toast.error(`保存失败：${(e as Error).message}`);
                      })
                      .finally(() => setSavingSecGuards(false));
                  }}
                />
              </div>
              <div className="flex items-center justify-between gap-3 rounded-md border px-3 py-2">
                <span className="text-sm">直连回落记录 HTTP 流量</span>
                <Switch
                  checked={directRecordFallback}
                  disabled={!loaded || savingSecGuards}
                  onCheckedChange={(v) => {
                    const prev = directRecordFallback;
                    setDirectRecordFallback(v);
                    setSavingSecGuards(true);
                    api
                      .setSettings({ traffic_direct_record_fallback: v })
                      .then(apply)
                      .catch((e) => {
                        setDirectRecordFallback(prev);
                        toast.error(`保存失败：${(e as Error).message}`);
                      })
                      .finally(() => setSavingSecGuards(false));
                  }}
                />
              </div>
            </div>
            {(() => {
              const ap = settingsSchema?.autopilot_limits;
              const stallMin = ap?.stall_minutes?.min ?? 3;
              const stallMax = ap?.stall_minutes?.max ?? 120;
              const extMin = ap?.max_extensions?.min ?? 0;
              const extMax = ap?.max_extensions?.max ?? 100;
              const waveMin = ap?.extend_waves?.min ?? 0;
              const waveMax = ap?.extend_waves?.max ?? 100;
              const hrMin = ap?.intent_max_hours?.min ?? 0;
              const hrMax = ap?.intent_max_hours?.max ?? 24;
              return (
                <>
                  <div className="grid gap-3 pt-1 sm:grid-cols-4">
                    <div className="space-y-1">
                      <Label className="text-xs">
                        Autopilot 停滞阈值(分 {stallMin}–{stallMax})
                      </Label>
                      <Input
                        type="number"
                        min={stallMin}
                        max={stallMax > 0 ? stallMax : undefined}
                        value={autopilotStallMin}
                        onChange={(e) => setAutopilotStallMin(e.target.value)}
                      />
                    </div>
                    <div className="space-y-1">
                      <Label className="text-xs">
                        最大延长次数({extMin}–{extMax})
                      </Label>
                      <Input
                        type="number"
                        min={extMin}
                        max={extMax > 0 ? extMax : undefined}
                        value={autopilotMaxExt}
                        onChange={(e) => setAutopilotMaxExt(e.target.value)}
                      />
                    </div>
                    <div className="space-y-1">
                      <Label className="text-xs">
                        续杯波次上限({waveMin}–{waveMax})
                      </Label>
                      <Input
                        type="number"
                        min={waveMin}
                        max={waveMax > 0 ? waveMax : undefined}
                        value={autopilotExtendWaves}
                        onChange={(e) => setAutopilotExtendWaves(e.target.value)}
                      />
                    </div>
                    <div className="space-y-1">
                      <Label className="text-xs">
                        单意图上限小时({hrMin}–{hrMax}, 0=不限)
                      </Label>
                      <Input
                        type="number"
                        min={hrMin}
                        max={hrMax > 0 ? hrMax : undefined}
                        value={autopilotMaxHours}
                        onChange={(e) => setAutopilotMaxHours(e.target.value)}
                      />
                    </div>
                  </div>
                  <div className="flex justify-end">
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={!loaded || savingSecGuards}
                      onClick={() => {
                        const stall = Number(autopilotStallMin);
                        const ext = Number(autopilotMaxExt);
                        const waves = Number(autopilotExtendWaves);
                        const hrs = Number(autopilotMaxHours);
                        if (
                          stall < stallMin ||
                          (stallMax > 0 && stall > stallMax) ||
                          ext < extMin ||
                          (extMax > 0 && ext > extMax) ||
                          waves < waveMin ||
                          (waveMax > 0 && waves > waveMax) ||
                          hrs < hrMin ||
                          (hrMax > 0 && hrs > hrMax)
                        ) {
                          toast.error("Autopilot 数值超出有效范围");
                          return;
                        }
                        setSavingSecGuards(true);
                        api
                          .setSettings({
                            autopilot_stall_minutes: Math.round(stall),
                            autopilot_max_extensions: Math.round(ext),
                            autopilot_extend_waves: Math.round(waves),
                            autopilot_intent_max_hours: Math.round(hrs),
                          })
                          .then((s) => {
                            apply(s);
                            toast.success("Autopilot 参数已保存");
                          })
                          .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
                          .finally(() => setSavingSecGuards(false));
                      }}
                    >
                      保存 Autopilot 参数
                    </Button>
                  </div>
                </>
              );
            })()}
          </CardContent>
        </Card>

        <Card className="order-51">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <SearchIcon className="size-4" />
              诊断与排障
            </CardTitle>
            <CardDescription>
              导出诊断包：设置、运行指标、任务/目标/意图、执行轨迹、漏洞/事实、事件时间线、 分层日志（panic
              聚合）、流量/代理/LLM 统计与数据完整性自检，打包为一个 zip。
              出问题时把这份文件发给开发即可定位，无需登录服务器（不含 LLM/代理凭据、流量与证据正文）。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-1 flex-col justify-center gap-4">
            <div className="flex items-center justify-between gap-3 rounded-md border px-3 py-2">
              <div className="min-w-0">
                <div className="text-sm">包含详细执行轨迹</div>
                <div className="text-muted-foreground text-xs">
                  带 worker 逐步工具轨迹（参数只保留形状摘要，不含命令/流量正文）与更大日志窗口，体积可达 50MB。
                </div>
              </div>
              <Switch checked={diagDetail} onCheckedChange={setDiagDetail} disabled={exportingDiag} />
            </div>
            <Button size="sm" variant="outline" onClick={exportDiagnostics} disabled={!loaded || exportingDiag}>
              {exportingDiag ? "导出中…" : "导出诊断包（zip）"}
            </Button>
          </CardContent>
        </Card>

        <Card className="order-52">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              平台安全姿态审计与垃圾回收 (GC)
            </CardTitle>
            <CardDescription>
              查看当前服务端网络监听、TLS、CORS、沙箱隔离与安全事件审计，或清理过期的孤立资产引用与临时构建文件。
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={loadingAudit}
                onClick={() => {
                  setLoadingAudit(true);
                  api
                    .securityAudit(50)
                    .then(setSecAudit)
                    .catch((e) => toast.error(`读取安全审计失败：${(e as Error).message}`))
                    .finally(() => setLoadingAudit(false));
                }}
              >
                {loadingAudit ? "读取中…" : "刷新安全姿态与事件"}
              </Button>
              <div className="ml-auto flex items-center gap-2">
                <Input
                  type="number"
                  min={60}
                  value={gcTtl}
                  onChange={(e) => setGcTtl(e.target.value)}
                  className="h-8 w-28 font-mono text-xs"
                  title="清理早于该秒数的临时文件"
                />
                <Button
                  size="sm"
                  variant="outline"
                  disabled={gcBusy}
                  onClick={() => {
                    const ttl = Math.max(60, Math.floor(Number(gcTtl) || 86400));
                    setGcBusy(true);
                    api
                      .gc(ttl)
                      .then((res) => toast.success(`GC 完成：共清理 ${res.removed} 项`))
                      .catch((e) => toast.error(`GC 失败：${(e as Error).message}`))
                      .finally(() => setGcBusy(false));
                  }}
                >
                  {gcBusy ? "清理中…" : "执行垃圾回收 (GC)"}
                </Button>
              </div>
            </div>
            {secAudit && (
              <div className="space-y-2 rounded-md border bg-muted/20 p-3 text-xs">
                <div className="flex flex-wrap gap-2">
                  <Badge variant="outline">监听 {secAudit.posture.listen_addr || "—"}</Badge>
                  <Badge variant={secAudit.posture.tls_enabled ? "default" : "secondary"}>
                    TLS {secAudit.posture.tls_enabled ? "已开启" : "未开启"}
                  </Badge>
                  <Badge variant="outline">CORS {secAudit.posture.cors_mode}</Badge>
                  <Badge variant={secAudit.posture.runner_isolated ? "default" : "outline"}>
                    Runner {secAudit.posture.runner_isolated ? "隔离容器" : "本机"}
                  </Badge>
                  <Badge variant={secAudit.posture.bwrap_available ? "default" : "outline"}>
                    bwrap {secAudit.posture.bwrap_available ? "可用" : "不可用"}
                  </Badge>
                </div>
                {secAudit.events.length > 0 ? (
                  <div className="max-h-40 space-y-1 overflow-auto pt-1">
                    {(() => {
                      const seenSec = new Map<string, number>();
                      return secAudit.events.slice(0, 20).map((ev) => {
                        const base = `${ev.ts}-${ev.category}-${ev.severity}-${ev.detail}`;
                        const seq = (seenSec.get(base) ?? 0) + 1;
                        seenSec.set(base, seq);
                        const evKey = seq === 1 ? base : `${base}#${seq}`;
                        return (
                          <div key={evKey} className="flex items-start gap-2 border-t pt-1 first:border-t-0 first:pt-0">
                            <Badge
                              variant={ev.severity === "high" ? "destructive" : "outline"}
                              className="h-4 shrink-0 px-1 text-[10px]"
                            >
                              {ev.severity}
                            </Badge>
                            <span className="shrink-0 font-mono text-muted-foreground">{ev.category}</span>
                            <span className="min-w-0 break-all">{ev.detail}</span>
                          </div>
                        );
                      });
                    })()}
                  </div>
                ) : (
                  <p className="text-muted-foreground">暂无近期安全事件。</p>
                )}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
