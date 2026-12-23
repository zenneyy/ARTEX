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
import { normalizeTaskCapabilityLevel, type TaskStealthOverride } from "@/lib/capability";
import { applyExploitationModeToFlags, getExploitationModeMeta } from "@/lib/exploitation-mode";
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
  const [stealthOverride, setStealthOverride] = React.useState<TaskStealthOverride>("inherit");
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

  const lines = text.split("\n").map((l) => l.trim()).filter(Boolean);

  const submit = async () => {
    if (lines.length === 0) {
      toast.error("至少填一行目标");
      return;
    }
    if (profilesLoaded && profiles.length === 0) {
      toast.error("尚未配置任何 LLM 通道——请先到「系统 → LLM」添加并设为激活");
      return;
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
    const rpsNum = progRPS.trim() === "" ? 0 : Number(progRPS);
    if (progRPS.trim() !== "" && (Number.isNaN(rpsNum) || rpsNum < 0 || rpsNum > 1000)) {
      toast.error("Program RPS 须在 0–1000 之间");
      return;
    }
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
      const capVal = Number(capabilityOverride);
      const r = await api.createTasksBatch({
        items,
        shared_goal: sharedGoal.trim() || undefined,
        ...(profileIdNum > 0 ? { llm_profile_id: profileIdNum } : {}),
        ...(timeoutSec > 0 ? { timeout_seconds: timeoutSec } : {}),
        autopilot,
        program_profile: batchProfile,
        ...(capVal > 0 ? { capability_level: normalizeTaskCapabilityLevel(capVal) } : {}),
        ...(stealthOverride !== "inherit" ? { stealth_mode: stealthOverride } : {}),
      });
      const failed = r.items.filter((i) => i.error);
      if (failed.length) {
        toast.warning(
          `已创建 ${r.created}/${r.total}；失败：${failed.slice(0, 3).map((f) => `#${f.index + 1} ${f.error}`).join("；")}`,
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
            <Input value={sharedGoal} onChange={(e) => setSharedGoal(e.target.value)} placeholder="例如：完成授权范围内的漏洞验证" />
          </div>
          {profilesLoaded && profiles.length === 0 && (
            <p className="rounded-md border border-destructive/40 bg-destructive/10 px-2.5 py-1.5 text-destructive text-xs">
              尚未配置 LLM 通道，请先前往「系统 → LLM」配置并激活后再批量建任务。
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
          <label className="flex items-center gap-2 text-xs text-muted-foreground">
            <input type="checkbox" checked={autopilot} onChange={(e) => setAutopilot(e.target.checked)} />
            新建任务立即开启自主推进
          </label>
          <div className="grid grid-cols-3 gap-2">
            <Input value={progHandle} onChange={(e) => setProgHandle(e.target.value)} placeholder="Program Handle (可选)" />
            <Input type="number" min={0} max={100} step="0.5" value={progRPS} onChange={(e) => setProgRPS(e.target.value)} placeholder="RPS (可选)" />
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
          <p className="text-[11px] text-muted-foreground">
            {getExploitationModeMeta(exploitationMode).backendEffect}
          </p>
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
                <SelectItem value="21">Lv.21 · Finite Max（超高上限 + 防护）</SelectItem>
                <SelectItem value="22">Lv.22 · ∞ Unlimited（无限制 + 双平面防护）</SelectItem>
              </SelectContent>
            </Select>
            <Select value={stealthOverride} onValueChange={(v) => setStealthOverride(v as TaskStealthOverride)}>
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
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => setOpen(false)}>取消</Button>
          <Button onClick={() => void submit()} disabled={busy}>
            {busy ? "创建中…" : `创建 ${lines.length} 个任务`}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
