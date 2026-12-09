"use client";

import * as React from "react";

import { Loader2Icon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { BalanceMeter, QuotaMeter } from "@/components/quota-meter";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { LLMProfile, LLMQuotaTemplateMeta, LLMQuotaView } from "@/lib/types";
import { cn } from "@/lib/utils";

// ── 格式化 ──────────────────────────────────────────────────

export function formatTokens(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "0";
  if (n >= 1e9) return `${(n / 1e9).toFixed(1)}B`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(1)}M`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(1)}K`;
  return String(Math.round(n));
}

export function formatMoney(v: number, unit?: string): string {
  const u = (unit || "USD").toUpperCase();
  if (u === "USD") return `$${v.toFixed(2)}`;
  if (u === "CNY") return `¥${v.toFixed(2)}`;
  return `${v.toFixed(2)} ${u}`;
}

/** 重置倒计时：只在有未来时间时展示，0% 时后端已丢弃占位值。 */
export function resetCountdown(iso: string | undefined, now: number): string {
  if (!iso) return "";
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return "";
  const diff = t - now;
  if (diff <= 0) return "即将重置";
  const mins = Math.floor(diff / 60000);
  if (mins < 60) return `${Math.max(1, mins)} 分钟后重置`;
  const hours = Math.floor(mins / 60);
  if (hours < 48) return `${hours} 小时 ${mins % 60} 分后重置`;
  return `${Math.floor(hours / 24)} 天后重置`;
}

/** 剩余百分比：后端存的是已用百分比。 */
export function remainingPercent(utilization: number): number {
  if (!Number.isFinite(utilization)) return 100;
  return Math.max(0, Math.min(100, 100 - utilization));
}

// ── 卡片上的额度行 ──────────────────────────────────────────

export function LLMQuotaCardLine({
  quota,
  refreshing,
  onRefresh,
  onConfigure,
}: {
  quota: LLMQuotaView;
  refreshing: boolean;
  onRefresh: () => void;
  onConfigure: () => void;
}) {
  const [now, setNow] = React.useState(() => Date.now());
  React.useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 60_000);
    return () => clearInterval(t);
  }, []);

  const snap = quota.snapshot;
  const windows = snap?.windows ?? [];
  const balance = snap?.balance;
  const hasLocal = quota.local_5h.tokens > 0 || quota.local_7d.tokens > 0;
  const hasTemplate = !!quota.template;
  if (!quota.enabled && !hasTemplate && !hasLocal) return null;

  const refresh = (e: React.MouseEvent) => {
    e.stopPropagation();
    if (!quota.enabled) {
      onConfigure();
      return;
    }
    onRefresh();
  };

  let body: React.ReactNode = null;
  if (!quota.enabled) {
    // 关闭后不再渲染旧窗口（服务端保留上次快照用于重新启用时先展示，
    // 但“已关闭”的卡片显示旧数字会让用户以为还在查询）。
    body = hasTemplate ? (
      <button
        type="button"
        onClick={refresh}
        className="cursor-pointer text-left text-muted-foreground text-xs outline-none hover:text-foreground"
      >
        额度查询未启用 · 点击配置
      </button>
    ) : null;
  } else if (quota.status === "error") {
    body = (
      <button
        type="button"
        onClick={refresh}
        title={quota.error}
        className="cursor-pointer text-left text-destructive text-xs outline-none hover:underline"
      >
        额度未查到 · 点击重试
      </button>
    );
  } else if (windows.length === 0 && !balance) {
    body = <div className="text-muted-foreground text-xs">额度查询中…</div>;
  } else if (windows.length > 0) {
    body = (
      <div className="grid min-w-0 gap-2.5">
        {windows.slice(0, 3).map((w) => {
          const remain = remainingPercent(w.utilization);
          const countdown = resetCountdown(w.resets_at, now);
          const amount =
            typeof w.limit_value_usd === "number" && w.limit_value_usd > 0
              ? `${formatMoney(w.used_value_usd ?? 0)} / ${formatMoney(w.limit_value_usd)}`
              : "";
          const detail = [countdown, amount].filter(Boolean).join(" · ");
          return (
            <QuotaMeter
              key={w.key}
              label={w.label}
              remaining={remain}
              detail={detail || undefined}
              suffix={remain <= 0 ? "已用完" : undefined}
            />
          );
        })}
      </div>
    );
  } else if (balance) {
    const amount =
      typeof balance.remaining === "number" ? formatMoney(balance.remaining, balance.unit) : "余额未知";
    body = (
      <BalanceMeter
        label="账户余额"
        remaining={balance.remaining ?? 0}
        total={balance.total}
        formatted={amount}
        detail={
          typeof balance.total === "number" && balance.total > 0
            ? `上限 ${formatMoney(balance.total, balance.unit)}`
            : "仅显示余额"
        }
      />
    );
  }

  const localParts: string[] = [];
  if (quota.local_5h.tokens > 0) {
    localParts.push(
      `近 5h ${formatTokens(quota.local_5h.tokens)} tok${
        quota.local_5h.cost_known && quota.local_5h.cost_usd > 0
          ? ` ≈ ${formatMoney(quota.local_5h.cost_usd)}`
          : ""
      }`,
    );
  }
  if (quota.local_7d.tokens > 0) {
    localParts.push(
      `近 7d ${formatTokens(quota.local_7d.tokens)} tok${
        quota.local_7d.cost_known && quota.local_7d.cost_usd > 0
          ? ` ≈ ${formatMoney(quota.local_7d.cost_usd)}`
          : ""
      }`,
    );
  }

  return (
    <div className="grid min-w-0 gap-2.5 overflow-hidden rounded-lg border bg-muted/30 p-2.5">
      <div className="flex items-center justify-between gap-2">
        <span className="font-medium text-[11px] text-muted-foreground uppercase tracking-wide">额度</span>
        <button
          type="button"
          onClick={refresh}
          aria-label="刷新额度"
          title={quota.enabled ? "重新查询额度" : "打开配置并启用额度查询"}
          className="cursor-pointer rounded p-0.5 text-muted-foreground outline-none hover:text-foreground disabled:opacity-50"
          disabled={refreshing}
        >
          {refreshing ? <Loader2Icon className="size-3.5 animate-spin" /> : <RefreshCwIcon className="size-3.5" />}
        </button>
      </div>
      {body}
      {localParts.length > 0 && (
        <div
          className="border-t pt-2 text-[11px] text-muted-foreground"
          title="本地账本：按配置名聚合的 token 与参考价"
        >
          {localParts.join(" · ")}
        </div>
      )}
    </div>
  );
}

// ── 配置抽屉里的额度设置 ────────────────────────────────────

export function LLMQuotaSettings({
  profileId,
  templates: presetTemplates,
  onChanged,
}: {
  profileId: number;
  templates?: LLMQuotaTemplateMeta[];
  onChanged?: () => void | Promise<void>;
}) {
  const [view, setView] = React.useState<LLMQuotaView | null>(null);
  const [templates, setTemplates] = React.useState<LLMQuotaTemplateMeta[]>(presetTemplates ?? []);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);
  const [template, setTemplate] = React.useState("");
  const [enabled, setEnabled] = React.useState(false);
  const [interval, setIntervalMinutes] = React.useState(30);
  const [accountID, setAccountID] = React.useState("");
  const [credential, setCredential] = React.useState("");
  const [clearCredential, setClearCredential] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const r = await api.llmQuotas();
      const tpls = r.templates ?? [];
      setTemplates(tpls);
      const v = (r.quotas ?? []).find((q) => q.profile_id === profileId) ?? null;
      setView(v);
      if (v) {
        setTemplate(v.template_explicit ? v.template : "");
        setEnabled(v.enabled);
        setIntervalMinutes(v.interval_minutes || 30);
        setAccountID(v.account_id ?? "");
      }
      setCredential("");
      setClearCredential(false);
    } catch (e) {
      toast.error(`读取额度配置失败：${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, [profileId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const effective = template || view?.detected_template || "";
  const meta = templates.find((t) => t.id === effective);
  const derivedLabel = templates.find((t) => t.id === view?.detected_template)?.label;

  async function save() {
    setSaving(true);
    try {
      await api.saveLLMQuota(profileId, {
        template,
        enabled,
        interval_minutes: interval,
        account_id: accountID,
        credential: credential.trim() ? credential.trim() : undefined,
        clear_credential: clearCredential,
      });
      toast.success(enabled ? "额度查询已保存，正在后台刷新" : "额度查询已关闭");
      await load();
      await onChanged?.();
    } catch (e) {
      toast.error(`保存失败：${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function refreshNow() {
    setRefreshing(true);
    try {
      const r = await api.refreshLLMQuota(profileId);
      if (!r.ok) toast.error(r.error || "额度查询失败");
      await load();
      await onChanged?.();
    } catch (e) {
      toast.error(`额度查询失败：${(e as Error).message}`);
    } finally {
      setRefreshing(false);
    }
  }

  if (loading) {
    return (
      <div className="flex items-center gap-2 text-muted-foreground text-sm">
        <Loader2Icon className="size-4 animate-spin" /> 读取额度配置…
      </div>
    );
  }

  return (
    <div className="grid gap-3 rounded-lg border p-3">
      <div className="flex items-start justify-between gap-3">
        <div>
          <div className="font-medium text-sm">额度查询</div>
          <div className="text-muted-foreground text-xs">
            像 CC Switch 一样在卡片上显示 5 小时/周剩余与重置时间；失败不影响模型调用。
          </div>
        </div>
        <Switch checked={enabled} onCheckedChange={setEnabled} aria-label="启用额度查询" />
      </div>

      <div className="grid gap-2 sm:grid-cols-2">
        <div className="grid gap-1.5">
          <Label className="text-xs">模板</Label>
          <Select value={template || "__auto__"} onValueChange={(v) => setTemplate(v === "__auto__" ? "" : v)}>
            <SelectTrigger className="h-8">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__auto__">
                自动识别{derivedLabel ? `（${derivedLabel}）` : "（未识别）"}
              </SelectItem>
              {templates.map((t) => (
                <SelectItem key={t.id} value={t.id}>
                  {t.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="grid gap-1.5">
          <Label className="text-xs">自动刷新间隔（分钟，0=仅手动）</Label>
          <Input
            type="number"
            min={0}
            max={1440}
            className="h-8"
            value={interval}
            onChange={(e) => setIntervalMinutes(Math.max(0, Math.min(1440, Number(e.target.value) || 0)))}
          />
        </div>
      </div>

      {meta?.needs_account_id && (
        <div className="grid gap-1.5">
          <Label className="text-xs">{meta.account_id_label || "账号 ID"}</Label>
          <Input
            className="h-8"
            value={accountID}
            onChange={(e) => setAccountID(e.target.value)}
            placeholder="必填"
          />
        </div>
      )}

      {meta?.needs_credential && (
        <div className="grid gap-1.5">
          <Label className="text-xs">{meta.credential_label || "访问令牌"}</Label>
          <Input
            className="h-8"
            type="password"
            value={credential}
            onChange={(e) => setCredential(e.target.value)}
            placeholder={view?.credential_hint ? `已保存 ${view.credential_hint}，留空保持不变` : "粘贴令牌（只存保险库，不回显）"}
          />
          {view?.credential_hint && (
            <label className="flex items-center gap-2 text-muted-foreground text-xs">
              <input
                type="checkbox"
                checked={clearCredential}
                onChange={(e) => setClearCredential(e.target.checked)}
              />
              清除已保存的令牌
            </label>
          )}
        </div>
      )}

      {view?.status === "error" && view.error && (
        <div className="text-destructive text-xs">最近错误：{view.error}</div>
      )}
      {view?.fetched_at && (
        <div className="text-muted-foreground text-xs">最近查询：{new Date(view.fetched_at).toLocaleString()}</div>
      )}

      <div className="flex items-center gap-2">
        <Button size="sm" variant="outline" onClick={() => void save()} disabled={saving}>
          {saving ? <Loader2Icon className="animate-spin" /> : null} 保存额度设置
        </Button>
        <Button size="sm" variant="outline" onClick={() => void refreshNow()} disabled={refreshing || !enabled}>
          {refreshing ? <Loader2Icon className="animate-spin" /> : <RefreshCwIcon />} 立即查询
        </Button>
      </div>
    </div>
  );
}

// ── 「额度」标签页：逐配置的额度卡片 + 折叠设置 ──────────────

export function LLMQuotaPanel({
  profiles,
}: {
  profiles: Pick<LLMProfile, "id" | "name" | "is_default" | "api_key_hint">[];
}) {
  const [quotas, setQuotas] = React.useState<Record<string, LLMQuotaView>>({});
  const [templates, setTemplates] = React.useState<LLMQuotaTemplateMeta[]>([]);
  const [refreshing, setRefreshing] = React.useState<Record<string, boolean>>({});
  const [refreshingAll, setRefreshingAll] = React.useState(false);
  const [expanded, setExpanded] = React.useState<Record<string, boolean>>({});

  const load = React.useCallback(async () => {
    try {
      const r = await api.llmQuotas();
      const m: Record<string, LLMQuotaView> = {};
      for (const q of r.quotas ?? []) m[String(q.profile_id)] = q;
      setQuotas(m);
      setTemplates(r.templates ?? []);
    } catch (e) {
      toast.error(`读取额度失败：${(e as Error).message}`);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const refreshOne = React.useCallback(
    async (id: string) => {
      const key = String(id);
      if (refreshing[key]) return;
      setRefreshing((s) => ({ ...s, [key]: true }));
      try {
        const r = await api.refreshLLMQuota(Number(id));
        // 失败时后端会回零值 quota（profile 已删除/不存在），不能覆盖现有卡片。
        if (r.ok && r.quota) setQuotas((s) => ({ ...s, [key]: r.quota }));
        else if (r.error) toast.error(r.error);
      } catch (e) {
        toast.error(`额度查询失败：${(e as Error).message}`);
      } finally {
        setRefreshing((s) => ({ ...s, [key]: false }));
      }
    },
    [refreshing],
  );

  const refreshAll = React.useCallback(async () => {
    setRefreshingAll(true);
    try {
      const r = await api.refreshAllLLMQuotas();
      const m: Record<string, LLMQuotaView> = {};
      for (const q of r.quotas ?? []) m[String(q.profile_id)] = q;
      setQuotas((s) => ({ ...s, ...m }));
      if (r.failed > 0) toast.warning(`已刷新 ${r.refreshed} 个，失败 ${r.failed} 个`);
      else toast.success(`已刷新 ${r.refreshed} 个配置的额度`);
    } catch (e) {
      toast.error(`批量刷新失败：${(e as Error).message}`);
    } finally {
      setRefreshingAll(false);
    }
  }, []);

  if (profiles.length === 0) {
    return <div className="text-muted-foreground text-sm">先在「模型配置」里创建一个 LLM 配置。</div>;
  }

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-muted-foreground text-sm">
          只读展示各供应商的套餐/余额（自动识别预设与地址，可手选模板）；查询失败只影响卡片文案，不参与模型路由。
        </p>
        <Button size="sm" variant="outline" onClick={() => void refreshAll()} disabled={refreshingAll}>
          {refreshingAll ? <Loader2Icon className="animate-spin" /> : <RefreshCwIcon />} 全部刷新
        </Button>
      </div>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
        {profiles.map((p) => {
          const q = quotas[p.id];
          const enabled = q?.enabled ?? false;
          return (
            <Card key={p.id} className={cn("gap-0 py-4", p.is_default && "border-amber-400/50 bg-amber-400/5")}>
              <CardContent className="grid gap-2.5 px-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="flex min-w-0 items-center gap-2">
                    <span className="truncate font-medium text-sm">{p.name}</span>
                    {!p.api_key_hint && !q?.template && (
                      <Badge variant="outline" className="px-1.5 py-0 text-[10px] text-muted-foreground">
                        未配 Key
                      </Badge>
                    )}
                  </span>
                  <Button
                    size="icon"
                    variant="ghost"
                    className="size-7"
                    aria-label={`刷新 ${p.name} 额度`}
                    disabled={refreshing[p.id] || !enabled}
                    onClick={() => void refreshOne(p.id)}
                  >
                    {refreshing[p.id] ? (
                      <Loader2Icon className="size-3.5 animate-spin" />
                    ) : (
                      <RefreshCwIcon className="size-3.5" />
                    )}
                  </Button>
                </div>
                {q ? (
                  <LLMQuotaCardLine
                    quota={q}
                    refreshing={!!refreshing[p.id]}
                    onRefresh={() => void refreshOne(p.id)}
                    onConfigure={() => setExpanded((s) => ({ ...s, [p.id]: true }))}
                  />
                ) : (
                  <div className="text-muted-foreground text-xs">读取中…</div>
                )}
                <Collapsible open={!!expanded[p.id]} onOpenChange={(v) => setExpanded((s) => ({ ...s, [p.id]: v }))}>
                  <CollapsibleTrigger asChild>
                    <Button size="sm" variant="ghost" className="h-7 w-full justify-center text-muted-foreground text-xs">
                      {expanded[p.id] ? "收起设置" : "额度设置"}
                    </Button>
                  </CollapsibleTrigger>
                  <CollapsibleContent className="pt-1">
                    <LLMQuotaSettings profileId={Number(p.id)} templates={templates} onChanged={load} />
                  </CollapsibleContent>
                </Collapsible>
              </CardContent>
            </Card>
          );
        })}
      </div>
    </div>
  );
}
