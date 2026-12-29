"use client";

import * as React from "react";

import { ClockIcon, GlobeIcon, Loader2Icon, MoonIcon, RotateCcwIcon, SunIcon } from "lucide-react";
import { toast } from "sonner";

import { TimezoneSelector } from "@/components/timezone-selector";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { usePollingInterval } from "@/hooks/use-polling-interval";
import { api } from "@/lib/api";
import { formatClockInTimezone, isPeakWindowActiveClient } from "@/lib/timezones";
import { cn } from "@/lib/utils";

/** 峰谷价调度与重启自动恢复设置卡片。 */
export function PeakValleyCard({ className }: { className?: string }) {
  const [enabled, setEnabled] = React.useState(false);
  const [peakStart, setPeakStart] = React.useState("22:00");
  const [peakEnd, setPeakEnd] = React.useState("06:00");
  const [peakTimezone, setPeakTimezone] = React.useState("UTC");
  const [autoResume, setAutoResume] = React.useState(true);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [nowTick, setNowTick] = React.useState(() => new Date());

  usePollingInterval(() => setNowTick(new Date()), 15_000);

  React.useEffect(() => {
    let alive = true;
    api
      .settings()
      .then((s) => {
        if (!alive) return;
        setEnabled(!!s.peak_valley_enabled);
        setPeakStart(s.peak_start || "22:00");
        setPeakEnd(s.peak_end || "06:00");
        setPeakTimezone(s.peak_timezone?.trim() || s.peak_resolved_timezone?.trim() || "UTC");
        setAutoResume(s.auto_resume_on_restart !== false);
      })
      .catch(() => {
        /* ignore settings fetch failure on initial mount */
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, []);

  async function save(patch: Partial<Parameters<typeof api.setSettings>[0]>, successMsg?: string) {
    setSaving(true);
    try {
      const s = await api.setSettings(patch);
      setEnabled(!!s.peak_valley_enabled);
      setPeakStart(s.peak_start || "22:00");
      setPeakEnd(s.peak_end || "06:00");
      setPeakTimezone(s.peak_timezone?.trim() || s.peak_resolved_timezone?.trim() || "UTC");
      setAutoResume(s.auto_resume_on_restart !== false);
      if (successMsg) toast.success(successMsg);
    } catch (e) {
      toast.error(`保存失败：${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  const effectiveTZ = peakTimezone.trim() || "UTC";
  const zoneClock = React.useMemo(() => formatClockInTimezone(effectiveTZ, nowTick), [effectiveTZ, nowTick]);
  const utcClock = React.useMemo(() => formatClockInTimezone("UTC", nowTick), [nowTick]);
  const peakNow = React.useMemo(
    () => isPeakWindowActiveClient(enabled, peakStart, peakEnd, effectiveTZ, nowTick),
    [enabled, peakStart, peakEnd, effectiveTZ, nowTick],
  );
  const sameStartEnd = Boolean(peakStart && peakEnd && peakStart.trim() === peakEnd.trim());

  let summary = "未启用";
  let badgeVariant: "outline" | "destructive" | "secondary" = "outline";
  if (enabled) {
    if (peakNow) {
      summary = `高峰暂停中 · ${peakStart}–${peakEnd} (${effectiveTZ})`;
      badgeVariant = "destructive";
    } else {
      summary = `低谷运行中 · ${peakStart}–${peakEnd} (${effectiveTZ})`;
      badgeVariant = "secondary";
    }
  }

  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          <ClockIcon className="size-4" /> 峰谷价调度与自动恢复
          {!loading && (
            <Badge variant={badgeVariant} className="ml-auto px-1.5 py-0 text-[10px]">
              {summary}
            </Badge>
          )}
        </CardTitle>
        <CardDescription className="text-xs">
          高峰期自动暂停所有运行中任务（不改用户暂停，且自动顺延超时与预算），低谷期自动恢复。
          重启后按开关自动恢复或保留暂停。
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4">
        {/* 峰谷调度开关 */}
        <div className="flex items-center justify-between gap-3">
          <div className="grid gap-0.5">
            <Label htmlFor="pv-enabled" className="text-sm">
              启用峰谷价调度
            </Label>
            <p className="text-muted-foreground text-xs">
              开启后，高峰期自动暂停任务、低谷期自动恢复。不影响手动暂停。
            </p>
          </div>
          <Switch
            id="pv-enabled"
            checked={enabled}
            onCheckedChange={(v) =>
              void save({ peak_valley_enabled: v }, v ? "已启用峰谷价调度" : "已关闭峰谷价调度并释放挂起")
            }
            disabled={loading || saving}
          />
        </div>

        {/* 时间与时区 */}
        <div className={cn("grid gap-3 transition-opacity", !enabled && "opacity-60")}>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="grid gap-1.5">
              <Label htmlFor="pv-start" className="flex items-center gap-1.5 text-xs">
                <SunIcon className="size-3 text-amber-500" /> 高峰开始
              </Label>
              <Input
                id="pv-start"
                type="time"
                value={peakStart}
                onChange={(e) => setPeakStart(e.target.value)}
                disabled={loading || !enabled}
                className="w-full font-mono text-sm"
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="pv-end" className="flex items-center gap-1.5 text-xs">
                <MoonIcon className="size-3 text-sky-500" /> 高峰结束
              </Label>
              <Input
                id="pv-end"
                type="time"
                value={peakEnd}
                onChange={(e) => setPeakEnd(e.target.value)}
                disabled={loading || !enabled}
                className="w-full font-mono text-sm"
              />
            </div>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="pv-tz" className="flex items-center gap-1.5 text-xs">
              <GlobeIcon className="size-3 text-muted-foreground" />
              时区（UTC / 全量 UTC 偏移 / 国家与地区 IANA，默认 UTC）
            </Label>
            <TimezoneSelector
              id="pv-tz"
              value={effectiveTZ}
              onChange={(tz) => setPeakTimezone(tz || "UTC")}
              disabled={loading || saving}
            />
            <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-muted-foreground">
              <span>
                {effectiveTZ}: {zoneClock.dateTime} ({zoneClock.offsetLabel})
              </span>
              <span>UTC: {utcClock.dateTime}</span>
            </div>
            {sameStartEnd && enabled && (
              <p className="text-destructive text-xs">高峰开始与结束时间相同，窗口不会生效，请设置不同起止时间。</p>
            )}
          </div>
          <Button
            size="sm"
            variant="outline"
            className="w-fit"
            disabled={loading || saving}
            onClick={() =>
              void save(
                { peak_start: peakStart, peak_end: peakEnd, peak_timezone: effectiveTZ },
                `已保存峰谷时间 (${peakStart}–${peakEnd} ${effectiveTZ})`,
              )
            }
          >
            {saving ? <Loader2Icon className="animate-spin" /> : null} 保存时间设置
          </Button>
        </div>

        {/* 重启自动恢复 */}
        <div className="flex items-center justify-between gap-3 border-t pt-3">
          <div className="grid gap-0.5">
            <Label htmlFor="pv-resume" className="flex items-center gap-1.5 text-sm">
              <RotateCcwIcon className="size-3.5" /> 重启后自动恢复任务
            </Label>
            <p className="text-muted-foreground text-xs">服务重启后，之前运行中（非手动暂停）的任务自动继续执行。</p>
          </div>
          <Switch
            id="pv-resume"
            checked={autoResume}
            onCheckedChange={(v) =>
              void save({ auto_resume_on_restart: v }, v ? "已开启重启自动恢复" : "已关闭重启自动恢复")
            }
            disabled={loading || saving}
          />
        </div>
      </CardContent>
    </Card>
  );
}
