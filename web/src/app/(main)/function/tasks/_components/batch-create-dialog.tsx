"use client";

import * as React from "react";

import { ListPlusIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import {
  CAPABILITY_LEVEL_FINITE_MAX,
  CAPABILITY_LEVEL_UNLIMITED,
  type CapabilityOverrides,
  DEFAULT_STEALTH_PRESETS,
  normalizeTaskCapabilityLevel,
  type TaskStealthOverride,
} from "@/lib/capability";
import { applyExploitationModeToFlags, getExploitationModeMeta } from "@/lib/exploitation-mode";
import { DEFAULT_PROGRAM_PROFILE_LIMITS, validateProgramProfileLimits } from "@/lib/program-profile";
import type { ExploitationMode, LLMProfile, ProgramProfile } from "@/lib/types";

// 批量建任务（S2 下放自内部版）：每行一个目标；行内可用 "描述 | 目标" 覆盖共享目标。
// 逐条创建，单条失败不影响其他条目；创建后与单任务走同一 launchTask。
export function BatchCreateDialog({ onCreated }: { onCreated: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [text, setText] = React.useState("");
  const [sharedGoal, setSharedGoal] = React.useState("");
  const [autopilot, setAutopilot] = React.useState(false);
  const [progHandle, setProgHandle] = React.useState("");
  const [progRPS, setProgRPS] = React.useState("");
  const [exploitationMode, setExploitationMode] = React.useState<ExploitationMode>("non_destructive");
  const [capabilityOverride, setCapabilityOverride] = React.useState<string>("0");
  const [customCapLevel, setCustomCapLevel] = React.useState<string>("20");
  const [stealthOverride, setStealthOverride] = React.useState<TaskStealthOverride>("inherit");
  const [stealthMaxConcurrent, setStealthMaxConcurrent] = React.useState("");
  const [stealthMaxRps, setStealthMaxRps] = React.useState("");
  const [stealthJitterPct, setStealthJitterPct] = React.useState("");
  const [stealthBackoffMinMs, setStealthBackoffMinMs] = React.useState("");
  const [stealthBackoffMaxMs, setStealthBackoffMaxMs] = React.useState("");
  const [stealthSuppressBrute, setStealthSuppressBrute] = React.useState<boolean>(false);
  const [llmProfileId, setLlmProfileId] = React.useState<string>("default");
  const [timeoutMin, setTimeoutMin] = React.useState<string>("");
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [profilesLoaded, setProfilesLoaded] = React.useState(false);
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (!open) return;
    api
      .llmProfiles()
      .then((list) => {
        setProfiles(list);
        setProfilesLoaded(true);
      })
      .catch(() => {
        setProfilesLoaded(true);
      });
  }, [open]);

  const lines = text
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);

  const submit = async () => {
    if (lines.length === 0) {
      toast.error("至少填一行目标");
      return;
    }
    if (profilesLoaded && profiles.length === 0) {
      toast.warning("当前未检测到 LLM 通道，已按草稿/队列创建任务（运行前请在「系统 → LLM」配置通道）");
    }
    const items = lines.map((line) => {
      const sep = line.indexOf("|");
      if (sep < 0) return { description: line.trim(), goal: undefined };
      const description = line.slice(0, sep).trim();
      const goal = line.slice(sep + 1).trim();
      return { description, goal: goal || undefined };
    });
    if (items.some((it) => !it.description)) {
      toast.error("每行描述不能为空（格式：目标/描述 或 描述 | 覆盖目标）");
      return;
    }
    const rpsCheck = validateProgramProfileLimits({ rps: progRPS }, DEFAULT_PROGRAM_PROFILE_LIMITS);
    if (!rpsCheck.ok) {
      toast.error(rpsCheck.rpsError ?? rpsCheck.error ?? "Program RPS 无效");
      return;
    }
    const rpsNum = rpsCheck.rps;
    const capVal =
      capabilityOverride === "custom"
        ? normalizeTaskCapabilityLevel(Number(customCapLevel) || 20)
        : Number(capabilityOverride);
    const overrides: CapabilityOverrides = {};
    if (stealthOverride !== "inherit" && stealthOverride !== "off") {
      if (stealthMaxConcurrent.trim() !== "")
        overrides.stealth_max_concurrent = Math.max(0, Math.round(Number(stealthMaxConcurrent) || 0));
      if (stealthMaxRps.trim() !== "") overrides.stealth_max_rps = Math.max(0, Number(stealthMaxRps) || 0);
      if (stealthJitterPct.trim() !== "")
        overrides.stealth_jitter_pct = Math.max(0, Math.min(100, Math.round(Number(stealthJitterPct) || 0)));
      if (stealthBackoffMinMs.trim() !== "")
        overrides.stealth_backoff_min_ms = Math.max(0, Math.round(Number(stealthBackoffMinMs) || 0));
      if (stealthBackoffMaxMs.trim() !== "")
        overrides.stealth_backoff_max_ms = Math.max(0, Math.round(Number(stealthBackoffMaxMs) || 0));
      overrides.stealth_suppress_brute = stealthSuppressBrute;
    }
    const hasOverrides = Object.keys(overrides).length > 0;
    setBusy(true);
    try {
      const timeoutSec = Math.max(0, Math.floor(Number(timeoutMin) || 0)) * 60;
      const profileIdNum = llmProfileId !== "default" ? Number(llmProfileId) : 0;
      const modeFlags = applyExploitationModeToFlags(exploitationMode, false);
      const batchProfile: ProgramProfile = {
        ...(progHandle.trim() ? { handle: progHandle.trim() } : {}),
        ...(rpsNum > 0 ? { rps: rpsNum } : {}),
        exploitation_mode: modeFlags.exploitation_mode,
        ...(modeFlags.dry_run ? { dry_run: true } : {}),
        ...(modeFlags.allow_race ? { allow_race: true } : {}),
      };
      const r = await api.createTasksBatch({
        items,
        shared_goal: sharedGoal.trim() || undefined,
        ...(profileIdNum > 0 ? { llm_profile_id: profileIdNum } : {}),
        ...(timeoutSec > 0 ? { timeout_seconds: timeoutSec } : {}),
        autopilot,
        program_profile: batchProfile,
        ...(capVal > 0 ? { capability_level: normalizeTaskCapabilityLevel(capVal) } : {}),
        ...(hasOverrides ? { capability_overrides: overrides } : {}),
        ...(stealthOverride !== "inherit" ? { stealth_mode: stealthOverride } : {}),
      });
      const failed = r.items.filter((i) => i.error);
      if (failed.length) {
        toast.warning(
          `已创建 ${r.created}/${r.total}；失败：${failed
            .slice(0, 3)
            .map((f) => `#${f.index + 1} ${f.error}`)
            .join("；")}`,
        );
      } else {
        toast.success(`已创建 ${r.created} 个任务`);
      }
      setOpen(false);
      setText("");
      onCreated();
    } catch (e) {
      toast.error(`批量创建失败：${String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button size="sm" variant="outline">
          <ListPlusIcon className="size-4" /> 批量建任务
        </Button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>批量建任务</DialogTitle>
          <DialogDescription>
            每行一个目标，格式「描述 | 目标」；只写描述时使用下方共享目标。逐条创建，失败行会单独提示。
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <div className="space-y-1.5">
            <Label>目标列表</Label>
            <Textarea
              rows={8}
              value={text}
              onChange={(e) => setText(e.target.value)}
              placeholder={"https://a.example.com | 拿下该站管理员权限\nhttps://b.example.com | 验证未授权访问"}
            />
          </div>
          <div className="space-y-1.5">
            <Label>共享目标（可选）</Label>
            <Input
              value={sharedGoal}
              onChange={(e) => setSharedGoal(e.target.value)}
              placeholder="例如：完成授权范围内的漏洞验证"
            />
          </div>
          {profilesLoaded && profiles.length === 0 && (
            <p className="rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-amber-700 text-xs dark:text-amber-300">
              提示：尚未配置 LLM 通道，仍可先行批量入队；请前往「系统 → LLM」激活通道后再推进任务。
            </p>
          )}
          <div className="grid grid-cols-2 gap-2">
            <Select value={llmProfileId} onValueChange={setLlmProfileId}>
              <SelectTrigger className="h-8 text-xs">
                <SelectValue placeholder="LLM 通道（默认激活）" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="default">LLM：使用默认激活通道</SelectItem>
                {profiles.map((p) => (
                  <SelectItem key={p.id} value={String(p.id)}>
                    {p.name} ({p.model})
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Input
              type="number"
              min={0}
              className="h-8 text-xs"
              value={timeoutMin}
              onChange={(e) => setTimeoutMin(e.target.value)}
              placeholder="单任务超时（分钟，0=默认）"
            />
          </div>
          <label className="flex items-center gap-2 text-muted-foreground text-xs">
            <input type="checkbox" checked={autopilot} onChange={(e) => setAutopilot(e.target.checked)} />
            新建任务立即开启自主推进
          </label>
          <div className="grid grid-cols-3 gap-2">
            <Input
              value={progHandle}
              onChange={(e) => setProgHandle(e.target.value)}
              placeholder="Program Handle (可选)"
            />
            <Input
              type="number"
              min={0}
              max={DEFAULT_PROGRAM_PROFILE_LIMITS.maxRPS > 0 ? DEFAULT_PROGRAM_PROFILE_LIMITS.maxRPS : undefined}
              step="0.5"
              value={progRPS}
              onChange={(e) => setProgRPS(e.target.value)}
              placeholder="RPS (0=不限)"
            />
            <Select value={exploitationMode} onValueChange={(v) => setExploitationMode(v as ExploitationMode)}>
              <SelectTrigger className="h-8 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="dry_run">Dry-Run (只读)</SelectItem>
                <SelectItem value="non_destructive">Safe Max (非破坏 · 默认)</SelectItem>
                <SelectItem value="maximum_destructive">Max Destructive (全强度)</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <p className="text-[11px] text-muted-foreground">{getExploitationModeMeta(exploitationMode).backendEffect}</p>
          <div className="grid grid-cols-2 gap-2">
            <Select value={capabilityOverride} onValueChange={setCapabilityOverride}>
              <SelectTrigger className="h-8 text-xs">
                <SelectValue placeholder="能力等级（继承全局）" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="0">能力等级：继承全局 (默认 20)</SelectItem>
                <SelectItem value="5">Lv.5 · Fast Triage</SelectItem>
                <SelectItem value="12">Lv.12 · Balanced</SelectItem>
                <SelectItem value="17">Lv.17 · Deep Offensive</SelectItem>
                <SelectItem value="20">Lv.20 · Max CRS</SelectItem>
                <SelectItem value="custom">自定义数字等级 (1–22)</SelectItem>
                <SelectItem value={String(CAPABILITY_LEVEL_FINITE_MAX)}>
                  Lv.21 · Finite Max（超高上限 + 防护）
                </SelectItem>
                <SelectItem value={String(CAPABILITY_LEVEL_UNLIMITED)}>
                  Lv.22 · ∞ Unlimited（无限制 + 双平面防护）
                </SelectItem>
              </SelectContent>
            </Select>
            <Select
              value={stealthOverride}
              onValueChange={(v) => {
                const next = v as TaskStealthOverride;
                setStealthOverride(next);
                if (next === "balanced" || next === "strict") {
                  const p = DEFAULT_STEALTH_PRESETS[next];
                  setStealthMaxConcurrent(String(p.max_concurrent));
                  setStealthMaxRps(String(p.max_rps));
                  setStealthJitterPct(String(p.jitter_pct));
                  setStealthBackoffMinMs(String(p.backoff_min_ms));
                  setStealthBackoffMaxMs(String(p.backoff_max_ms));
                  setStealthSuppressBrute(p.suppress_brute);
                }
              }}
            >
              <SelectTrigger className="h-8 text-xs">
                <SelectValue placeholder="潜行模式（继承全局）" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="inherit">Stealth：继承全局</SelectItem>
                <SelectItem value="off">Stealth：Off</SelectItem>
                <SelectItem value="balanced">Stealth：Balanced</SelectItem>
                <SelectItem value="strict">Stealth：Strict</SelectItem>
              </SelectContent>
            </Select>
          </div>
          {capabilityOverride === "custom" && (
            <div className="flex items-center gap-2 text-xs">
              <Label className="shrink-0 text-xs">capability_level (1..22)</Label>
              <Input
                type="number"
                min={1}
                max={22}
                className="h-8 w-24 text-xs"
                value={customCapLevel}
                onChange={(e) => setCustomCapLevel(e.target.value)}
              />
            </div>
          )}
          {stealthOverride !== "inherit" && stealthOverride !== "off" && (
            <div className="grid grid-cols-3 gap-2 rounded-md border bg-muted/20 p-2 text-xs">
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
              <label className="flex items-center gap-1.5 text-[11px]">
                <input
                  type="checkbox"
                  checked={stealthSuppressBrute}
                  onChange={(e) => setStealthSuppressBrute(e.target.checked)}
                />
                抑制爆破
              </label>
            </div>
          )}
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => setOpen(false)}>
            取消
          </Button>
          <Button onClick={() => void submit()} disabled={busy}>
            {busy ? "创建中…" : `创建 ${lines.length} 个任务`}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
