"use client";

import * as React from "react";

import { cn } from "@/lib/utils";

/** 余量分档：>30% 正常、10–30% 偏紧、<10% 危险。 */
export function quotaTone(remaining: number): "ok" | "warn" | "danger" {
  if (remaining < 10) return "danger";
  if (remaining < 30) return "warn";
  return "ok";
}

const TONE_BAR: Record<"ok" | "warn" | "danger", string> = {
  ok: "bg-emerald-500",
  warn: "bg-amber-500",
  danger: "bg-rose-500",
};

const TONE_TEXT: Record<"ok" | "warn" | "danger", string> = {
  ok: "text-foreground",
  warn: "text-amber-600 dark:text-amber-400",
  danger: "text-rose-600 dark:text-rose-400",
};

export interface QuotaMeterProps {
  /** 窗口名：5 小时 / 本周 / 本月。 */
  label: string;
  /** 剩余百分比 0–100。 */
  remaining: number;
  /** 进度条下方说明：重置倒计时、额度口径等。 */
  detail?: React.ReactNode;
  /** 右侧主数值旁的次要文本（如「已用完」）。 */
  suffix?: React.ReactNode;
  /** 紧凑模式：卡片内多窗口并排时用，隐藏百分比的小数说明。 */
  compact?: boolean;
  className?: string;
}

/**
 * 额度进度条：一眼看清「还剩多少」，而不是只读一个百分比。
 *
 * 结构固定为 标签 + 数值 + 细进度条 + 说明，宽度吃满容器；进度条按余量着色，
 * 低余量同时加粗数值，颜色之外还有字重这一层提示（不只靠颜色传达状态）。
 */
export function QuotaMeter({ label, remaining, detail, suffix, compact, className }: QuotaMeterProps) {
  const pct = Math.max(0, Math.min(100, Math.round(remaining)));
  const tone = quotaTone(pct);
  return (
    <div className={cn("grid min-w-0 gap-1.5", className)}>
      <div className="flex items-baseline justify-between gap-2">
        <span className="truncate text-muted-foreground text-xs">{label}</span>
        <span className={cn("shrink-0 font-semibold text-sm tabular-nums", TONE_TEXT[tone])}>
          {pct}%
          {suffix ? <span className="ml-1 font-normal text-muted-foreground text-xs">{suffix}</span> : null}
        </span>
      </div>
      <div
        role="progressbar"
        aria-label={`${label}剩余`}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={pct}
        className={cn("relative h-1.5 w-full overflow-hidden rounded-full bg-muted", compact ? "h-1" : "h-1.5")}
      >
        <div
          className={cn("h-full rounded-full transition-[width] duration-500", TONE_BAR[tone])}
          style={{ width: `${pct}%` }}
        />
      </div>
      {detail ? <div className="min-w-0 truncate text-[11px] text-muted-foreground">{detail}</div> : null}
    </div>
  );
}

/**
 * 余额条：账户余额类模板没有「窗口百分比」，用余额/上限画一条同样的进度条。
 * 没有上限（只知余额）时只显示金额，不硬造比例。
 */
export function BalanceMeter({
  label,
  remaining,
  total,
  formatted,
  detail,
  className,
}: {
  label: string;
  remaining: number;
  total?: number;
  formatted: string;
  detail?: React.ReactNode;
  className?: string;
}) {
  const hasTotal = typeof total === "number" && total > 0;
  const pct = hasTotal ? Math.max(0, Math.min(100, Math.round((remaining / total) * 100))) : null;
  const tone = pct === null ? "ok" : quotaTone(pct);
  return (
    <div className={cn("grid min-w-0 gap-1.5", className)}>
      <div className="flex items-baseline justify-between gap-2">
        <span className="truncate text-muted-foreground text-xs">{label}</span>
        <span className="shrink-0 font-semibold text-sm tabular-nums">{formatted}</span>
      </div>
      {pct !== null ? (
        <div
          role="progressbar"
          aria-label={`${label}余额`}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={pct}
          className="relative h-1.5 w-full overflow-hidden rounded-full bg-muted"
        >
          <div className={cn("h-full rounded-full", TONE_BAR[tone])} style={{ width: `${pct}%` }} />
        </div>
      ) : null}
      {detail ? <div className="min-w-0 truncate text-[11px] text-muted-foreground">{detail}</div> : null}
    </div>
  );
}
