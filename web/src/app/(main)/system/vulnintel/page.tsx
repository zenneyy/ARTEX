"use client";

import * as React from "react";

import {
  ActivityIcon,
  DatabaseIcon,
  FolderGitIcon,
  Loader2Icon,
  PlugZapIcon,
  RefreshCwIcon,
  SaveIcon,
  ShieldAlertIcon,
  SquareIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { usePollingInterval } from "@/hooks/use-polling-interval";
import { api } from "@/lib/api";
import type { VulnIntelDetail, VulnIntelHit, VulnIntelPoC, VulnIntelStatus } from "@/lib/types";

const SOURCE_LABEL: Record<string, string> = {
  nvd: "NVD(CVE 全量/增量)",
  nvd_fastlane: "NVD 极速快通道",
  kev: "CISA KEV(在野利用)",
  poc: "GitHub PoC 聚合",
  exploitdb: "Exploit-DB 漏洞库",
  epss: "FIRST EPSS(利用概率评分)",
  ghsa: "GitHub Advisory(版本区间补充)",
  nuclei_templates: "Nuclei 模板库",
};

type ProbeRow = {
  source: string;
  target: string;
  ok: boolean;
  status: number;
  latency_ms: number;
  error?: string;
  hint?: string;
};

function fmtTime(v?: string): string {
  if (!v) return "—";
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return v;
  return d.toLocaleString();
}

// 系统 → 漏洞情报:同步配置 + 水位 + 故障诊断 + 连通性自检 + 手动同步。
// 原先这页只读,失败原因藏在 badge 的 title 里,也没有任何配置入口——
// 现在配置、诊断、修复动作都在同一页。
const isMaskedSecret = (v: string) => {
  const s = v.trim();
  return s === "****" || s.startsWith("****") || s.startsWith("__masked__") || s.startsWith("••••");
};

export default function VulnintelPage() {
  const [status, setStatus] = React.useState<VulnIntelStatus | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [syncing, setSyncing] = React.useState(false);
  const [cancelling, setCancelling] = React.useState(false);
  const [probing, setProbing] = React.useState(false);
  const [probeRows, setProbeRows] = React.useState<ProbeRow[]>([]);
  const loadSeqRef = React.useRef(0);

  // 配置草稿：凭据字段留空 = 保持不变（避免清空输入框就丢 key）。
  const [nvdKey, setNvdKey] = React.useState("");
  const [ghToken, setGhToken] = React.useState("");
  const [proxy, setProxy] = React.useState("");
  const [pocEnabled, setPocEnabled] = React.useState(true);
  const [epssEnabled, setEpssEnabled] = React.useState(true);
  const [fastLaneEnabled, setFastLaneEnabled] = React.useState(true);
  const [fastLaneMin, setFastLaneMin] = React.useState(30);
  const [fastLaneDays, setFastLaneDays] = React.useState(7);
  const [backfillDays, setBackfillDays] = React.useState(0);
  const [maxRuntimeMin, setMaxRuntimeMin] = React.useState(30);
  const [searchProduct, setSearchProduct] = React.useState("");
  const [searchVendor, setSearchVendor] = React.useState("");
  const [searchVersion, setSearchVersion] = React.useState("");
  const [searchLoading, setSearchLoading] = React.useState(false);
  const [searchHits, setSearchHits] = React.useState<VulnIntelHit[]>([]);
  const [selectedCVE, setSelectedCVE] = React.useState<{
    detail: VulnIntelDetail;
    pocs?: VulnIntelPoC[];
    templates?: string[];
  } | null>(null);

  const load = React.useCallback((quiet = false) => {
    const seq = ++loadSeqRef.current;
    if (!quiet) setLoading(true);
    api
      .vulnintelStatus()
      .then((s) => {
        if (loadSeqRef.current !== seq) return;
        setStatus(s);
        setError("");
        const c = s.config;
        if (c && !quiet) {
          setNvdKey("");
          setGhToken("");
          setProxy(c.proxy ?? "");
          setPocEnabled(!!c.poc_enabled);
          setEpssEnabled(!!c.epss_enabled);
          setFastLaneEnabled(c.fast_lane_enabled !== false);
          setFastLaneMin(c.fast_lane_interval_minutes ?? 30);
          setFastLaneDays(c.fast_lane_window_days ?? 7);
          setBackfillDays(c.backfill_days ?? 0);
          setMaxRuntimeMin(c.max_runtime_minutes ?? 30);
        }
      })
      .catch((e) => {
        if (loadSeqRef.current === seq) setError(String(e));
      })
      .finally(() => {
        if (loadSeqRef.current === seq && !quiet) setLoading(false);
      });
  }, []);

  React.useEffect(() => {
    load(false);
  }, [load]);

  usePollingInterval(() => load(true), 3000, { enabled: Boolean(status?.sync_running) });

  const runSearch = async () => {
    if (!searchProduct.trim()) {
      toast.error("请输入组件名（如 nginx / spring / thinkphp）");
      return;
    }
    setSearchLoading(true);
    try {
      const r = await api.vulnintelSearch({
        product: searchProduct.trim(),
        vendor: searchVendor.trim() || undefined,
        version: searchVersion.trim() || undefined,
        limit: 40,
      });
      setSearchHits(r.hits ?? []);
    } catch (e) {
      toast.error("检索失败: " + e);
    } finally {
      setSearchLoading(false);
    }
  };

  const loadRecent = async () => {
    setSearchLoading(true);
    try {
      const r = await api.vulnintelRecent({ days: 14, limit: 30 });
      setSearchHits(r.hits ?? []);
    } catch (e) {
      toast.error("查询近期高危失败: " + e);
    } finally {
      setSearchLoading(false);
    }
  };

  const openCVE = async (cveId: string) => {
    try {
      const res = await api.vulnintelGetCVE(cveId);
      setSelectedCVE(res);
    } catch (e) {
      toast.error("加载 CVE 详情失败: " + e);
    }
  };

  const saveConfig = async () => {
    if (saving) return;
    setSaving(true);
    try {
      const nextNvd = nvdKey.trim();
      const nextGh = ghToken.trim();
      await api.vulnintelSaveConfig({
        enabled: status?.enabled,
        nvd_api_key: nextNvd && !isMaskedSecret(nextNvd) ? nextNvd : undefined,
        github_token: nextGh && !isMaskedSecret(nextGh) ? nextGh : undefined,
        proxy: proxy.trim(),
        poc_enabled: pocEnabled,
        epss_enabled: epssEnabled,
        fast_lane_enabled: fastLaneEnabled,
        fast_lane_interval_minutes: fastLaneMin,
        fast_lane_window_days: fastLaneDays,
        backfill_days: backfillDays,
        max_runtime_minutes: maxRuntimeMin,
      });
      toast.success("配置已保存，下一轮同步生效");
      load(false);
    } catch (e) {
      toast.error("保存失败: " + e);
    } finally {
      setSaving(false);
    }
  };

  const clearSecret = async (which: "nvd" | "github") => {
    setSaving(true);
    try {
      await api.vulnintelSaveConfig(which === "nvd" ? { nvd_api_key: "-" } : { github_token: "-" });
      toast.success("凭据已清除");
      load(false);
    } catch (e) {
      toast.error("清除失败: " + e);
    } finally {
      setSaving(false);
    }
  };

  const syncNow = async () => {
    setSyncing(true);
    try {
      await api.vulnintelSyncNow();
      toast.success("已触发同步，稍后刷新查看水位");
    } catch (e) {
      toast.error("触发失败: " + e);
    } finally {
      setSyncing(false);
    }
  };

  // 中断当前同步轮：取消是协作式的，点下后后端杀 NVD/git 子进程，状态经轮询刷新。
  const cancelSync = async () => {
    setCancelling(true);
    try {
      await api.vulnintelSyncCancel();
      toast.success("已发出中断请求，正在收尾");
    } catch (e) {
      toast.error("中断失败: " + e);
    } finally {
      setCancelling(false);
    }
  };

  const probe = async () => {
    setProbing(true);
    try {
      const res = await api.vulnintelProbe(proxy.trim() ? { proxy: proxy.trim() } : undefined);
      setProbeRows(res.results ?? []);
      const bad = (res.results ?? []).filter((r) => !r.ok).length;
      if (bad === 0) toast.success("所有数据源连通正常");
      else toast.warning(`${bad} 个数据源不可用，展开看修复建议`);
    } catch (e) {
      toast.error("检测失败: " + e);
    } finally {
      setProbing(false);
    }
  };

  const toggleEnabled = async (on: boolean) => {
    if (saving) return;
    setSaving(true);
    try {
      await api.vulnintelSaveConfig({ enabled: on });
      toast.success(on ? "已开启同步" : "已关闭同步");
      load();
    } catch (e) {
      toast.error("设置失败: " + e);
    } finally {
      setSaving(false);
    }
  };

  const cfg = status?.config;

  return (
    <div className="flex h-full flex-col gap-4 overflow-y-auto p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <ShieldAlertIcon className="size-5" />
          <h1 className="text-lg font-semibold">漏洞情报</h1>
          {status && (
            <Badge variant={status.enabled ? "default" : "secondary"}>{status.enabled ? "同步开启" : "同步关闭"}</Badge>
          )}
          {status?.sync_running && (
            <Badge variant="outline" className="max-w-md">
              <Loader2Icon className="mr-1 size-3 shrink-0 animate-spin" />
              <span className="truncate">同步进行中{status.sync_phase ? ` · ${status.sync_phase}` : ""}</span>
            </Badge>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" onClick={probe} disabled={probing}>
            <PlugZapIcon className={"mr-1 size-4" + (probing ? " animate-pulse" : "")} />
            测试连通性
          </Button>
          {status?.sync_running && (
            <Button variant="outline" size="sm" className="text-destructive" onClick={cancelSync} disabled={cancelling}>
              <SquareIcon className="mr-1 size-4" />
              {cancelling ? "中断中…" : "中断同步"}
            </Button>
          )}
          <Button variant="outline" size="sm" onClick={syncNow} disabled={syncing}>
            <RefreshCwIcon className={"mr-1 size-4" + (syncing ? " animate-spin" : "")} />
            立即同步
          </Button>
          <Button variant="outline" size="sm" onClick={() => load(false)} disabled={loading}>
            <RefreshCwIcon className={"mr-1 size-4" + (loading ? " animate-spin" : "")} />
            刷新
          </Button>
        </div>
      </div>

      {error && <p className="text-sm text-destructive">{error}</p>}

      {status && (
        <>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="flex items-center gap-2 text-sm font-medium text-muted-foreground">
                  <DatabaseIcon className="size-4" /> CVE 记录
                </CardTitle>
              </CardHeader>
              <CardContent>
                <p className="text-2xl font-semibold tabular-nums">{status.counts.cves.toLocaleString()}</p>
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground">KEV 在野利用</CardTitle>
              </CardHeader>
              <CardContent>
                <p className="text-2xl font-semibold tabular-nums text-red-500">{status.counts.kev.toLocaleString()}</p>
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground">PoC 仓库</CardTitle>
              </CardHeader>
              <CardContent>
                <p className="text-2xl font-semibold tabular-nums">{status.counts.pocs.toLocaleString()}</p>
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground">GHSA 公告</CardTitle>
              </CardHeader>
              <CardContent>
                <p className="text-2xl font-semibold tabular-nums">{(status.counts.ghsa ?? 0).toLocaleString()}</p>
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground">EPSS 已评分</CardTitle>
              </CardHeader>
              <CardContent>
                <p className="text-2xl font-semibold tabular-nums">
                  {(status.coverage?.epss?.scored ?? status.counts.epss ?? 0).toLocaleString()}
                </p>
                <p className="text-muted-foreground text-xs">
                  覆盖率 {(status.coverage?.epss?.pct ?? 0).toFixed(1)}%（分母 {status.counts.cves.toLocaleString()}）
                </p>
              </CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium">同步配置</CardTitle>
              <CardDescription className="text-xs">
                凭据只写不读：留空表示保持当前值不变。改完点「保存配置」，下一轮同步生效。
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="flex items-center gap-3">
                <Switch checked={!!status.enabled} onCheckedChange={toggleEnabled} id="vi-enabled" />
                <Label htmlFor="vi-enabled" className="text-sm">
                  开启定时同步
                </Label>
                <span className="text-muted-foreground text-xs">{status.next_tick_hint}</span>
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <div className="grid gap-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <Label htmlFor="vi-nvd" className="text-xs">
                      NVD API Key{cfg?.nvd_key_set ? "（已配置）" : "（未配置）"}
                    </Label>
                    {cfg?.nvd_key_set && (
                      <button
                        type="button"
                        className="text-xs text-destructive hover:underline"
                        onClick={() => void clearSecret("nvd")}
                      >
                        清除 Key
                      </button>
                    )}
                  </div>
                  <Input
                    id="vi-nvd"
                    type="password"
                    value={nvdKey}
                    onChange={(e) => setNvdKey(e.target.value)}
                    placeholder={cfg?.nvd_key_set ? "••••••••" : "留空 = 匿名（5 次/30 秒）"}
                  />
                </div>
                <div className="grid gap-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <Label htmlFor="vi-gh" className="text-xs">
                      GitHub Token{cfg?.github_token_set ? "（已配置）" : "（未配置）"}
                    </Label>
                    {cfg?.github_token_set && (
                      <button
                        type="button"
                        className="text-xs text-destructive hover:underline"
                        onClick={() => void clearSecret("github")}
                      >
                        清除 Token
                      </button>
                    )}
                  </div>
                  <Input
                    id="vi-gh"
                    type="password"
                    value={ghToken}
                    onChange={(e) => setGhToken(e.target.value)}
                    placeholder={cfg?.github_token_set ? "••••••••" : "留空 = 匿名（PoC 聚合会限速）"}
                  />
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="vi-proxy" className="text-xs">
                    同步专用代理（留空 = 跟随维护代理）
                  </Label>
                  <Input
                    id="vi-proxy"
                    value={proxy}
                    onChange={(e) => setProxy(e.target.value)}
                    placeholder={cfg?.maintenance_proxy || "http://proxy.example:3128"}
                  />
                  {cfg?.maintenance_proxy && (
                    <span className="text-muted-foreground text-xs">当前维护代理：{cfg.maintenance_proxy}</span>
                  )}
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="vi-backfill" className="text-xs">
                    首次回填天数（0 = 全量）
                  </Label>
                  <Input
                    id="vi-backfill"
                    type="number"
                    min={0}
                    value={backfillDays}
                    onChange={(e) => setBackfillDays(Math.max(0, Number(e.target.value) || 0))}
                  />
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="vi-runtime" className="text-xs">
                    单轮上限（分钟）
                  </Label>
                  <Input
                    id="vi-runtime"
                    type="number"
                    min={5}
                    value={maxRuntimeMin}
                    onChange={(e) => setMaxRuntimeMin(Math.max(5, Number(e.target.value) || 5))}
                  />
                </div>
                <div className="flex items-end gap-3">
                  <div className="flex items-center gap-2">
                    <Switch checked={pocEnabled} onCheckedChange={setPocEnabled} id="vi-poc" />
                    <Label htmlFor="vi-poc" className="text-sm">
                      聚合 GitHub PoC 仓库
                    </Label>
                  </div>
                </div>
                <div className="flex items-end gap-3">
                  <div className="flex items-center gap-2">
                    <Switch checked={epssEnabled} onCheckedChange={setEpssEnabled} id="vi-epss" />
                    <Label htmlFor="vi-epss" className="text-sm">
                      同步 EPSS 每日评分
                    </Label>
                  </div>
                  <span className="text-muted-foreground text-xs">
                    只更新库内已有 CVE，用于 search_vulns 排序（KEV &gt; EPSS &gt; 版本区间 &gt; CVSS）
                  </span>
                </div>
                <div className="flex items-end gap-3">
                  <div className="flex items-center gap-2">
                    <Switch checked={fastLaneEnabled} onCheckedChange={setFastLaneEnabled} id="vi-fastlane" />
                    <Label htmlFor="vi-fastlane" className="text-sm">
                      启用 NVD 高危快通道
                    </Label>
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div className="grid gap-1.5">
                    <Label htmlFor="vi-fl-min" className="text-xs">
                      快通道间隔（分钟）
                    </Label>
                    <Input
                      id="vi-fl-min"
                      type="number"
                      min={5}
                      value={fastLaneMin}
                      onChange={(e) => setFastLaneMin(Math.max(5, Number(e.target.value) || 30))}
                    />
                  </div>
                  <div className="grid gap-1.5">
                    <Label htmlFor="vi-fl-days" className="text-xs">
                      回看窗口（天）
                    </Label>
                    <Input
                      id="vi-fl-days"
                      type="number"
                      min={4}
                      max={30}
                      value={fastLaneDays}
                      onChange={(e) => setFastLaneDays(Math.max(4, Math.min(30, Number(e.target.value) || 7)))}
                    />
                  </div>
                </div>
              </div>

              <div className="flex justify-end">
                <Button size="sm" onClick={saveConfig} disabled={saving}>
                  <SaveIcon className="mr-1 size-4" />
                  保存配置
                </Button>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium">同步状态</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b text-left text-muted-foreground">
                      <th className="py-2 pr-4 font-medium">数据源</th>
                      <th className="py-2 pr-4 font-medium">最近同步</th>
                      <th className="py-2 pr-4 font-medium">游标</th>
                      <th className="py-2 pr-4 font-medium">本轮处理</th>
                      <th className="py-2 pr-4 font-medium">状态</th>
                    </tr>
                  </thead>
                  <tbody>
                    {status.sources.length === 0 && (
                      <tr>
                        <td colSpan={5} className="py-3 text-muted-foreground">
                          尚未开始同步（首次启动约 90 秒后开始；全量回填需数轮）
                        </td>
                      </tr>
                    )}
                    {status.sources.map((s) => (
                      <tr key={s.source} className="border-b align-top last:border-0">
                        <td className="py-2 pr-4">{SOURCE_LABEL[s.source] ?? s.source}</td>
                        <td className="py-2 pr-4 tabular-nums">{fmtTime(s.last_sync_at)}</td>
                        <td className="py-2 pr-4 text-xs text-muted-foreground">{s.cursor || "—"}</td>
                        <td className="py-2 pr-4 tabular-nums">{s.total_synced.toLocaleString()}</td>
                        <td className="py-2 pr-4">
                          {s.last_error ? (
                            <div className="space-y-1">
                              <Badge variant="destructive" className="gap-1">
                                <TriangleAlertIcon className="size-3" />
                                有错误
                              </Badge>
                              <p className="max-w-xl text-muted-foreground text-xs">{s.last_error}</p>
                              {s.error_hint && (
                                <p className="max-w-xl text-xs text-amber-600 dark:text-amber-400">
                                  建议：{s.error_hint}
                                </p>
                              )}
                            </div>
                          ) : (
                            <Badge variant="default">正常</Badge>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="flex items-center gap-2 text-sm font-medium">
                <FolderGitIcon className="size-4" /> nuclei 模板库
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              <p className="text-muted-foreground text-xs">
                目录：{status.nuclei?.dir || status.nuclei_templates_dir || "未配置"}
              </p>
              {status.nuclei && (
                <>
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant="secondary">{status.nuclei.templates} 个模板</Badge>
                    {status.nuclei.is_git && <Badge variant="outline">git 仓库</Badge>}
                    {status.nuclei.updated_at && (
                      <span className="text-muted-foreground text-xs">
                        最近更新 {fmtTime(status.nuclei.updated_at)}
                      </span>
                    )}
                  </div>
                  <p className="text-muted-foreground text-xs">{status.nuclei.hint}</p>
                </>
              )}
            </CardContent>
          </Card>

          {probeRows.length > 0 && (
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="flex items-center gap-2 text-sm font-medium">
                  <ActivityIcon className="size-4" /> 连通性自检
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b text-left text-muted-foreground">
                        <th className="py-2 pr-4 font-medium">数据源</th>
                        <th className="py-2 pr-4 font-medium">结果</th>
                        <th className="py-2 pr-4 font-medium">耗时</th>
                        <th className="py-2 pr-4 font-medium">说明</th>
                      </tr>
                    </thead>
                    <tbody>
                      {probeRows.map((r) => (
                        <tr key={r.source} className="border-b align-top last:border-0">
                          <td className="py-2 pr-4">{SOURCE_LABEL[r.source] ?? r.source}</td>
                          <td className="py-2 pr-4">
                            {r.ok ? (
                              <Badge variant="default">通 {r.status}</Badge>
                            ) : (
                              <Badge variant="destructive">{r.status ? `HTTP ${r.status}` : "失败"}</Badge>
                            )}
                          </td>
                          <td className="py-2 pr-4 tabular-nums">{r.latency_ms} ms</td>
                          <td className="py-2 pr-4 text-xs">
                            {r.error && <p className="text-destructive">{r.error}</p>}
                            {r.hint && <p className="text-amber-600 dark:text-amber-400">{r.hint}</p>}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </CardContent>
            </Card>
          )}
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium">漏洞与 PoC 本地情报检索（只读）</CardTitle>
              <CardDescription className="text-xs">
                直接检索已同步本地 CVE / KEV / EPSS / GHSA 情报库与 Nuclei 模板关联（KEV &gt; EPSS &gt; CVSS 排序）。
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  className="w-48"
                  value={searchProduct}
                  onChange={(e) => setSearchProduct(e.target.value)}
                  placeholder="组件名 (如 nginx)"
                  onKeyDown={(e) => e.key === "Enter" && void runSearch()}
                />
                <Input
                  className="w-36"
                  value={searchVendor}
                  onChange={(e) => setSearchVendor(e.target.value)}
                  placeholder="厂商 (可选)"
                />
                <Input
                  className="w-36"
                  value={searchVersion}
                  onChange={(e) => setSearchVersion(e.target.value)}
                  placeholder="版本 (可选)"
                />
                <Button size="sm" onClick={() => void runSearch()} disabled={searchLoading}>
                  检索组件
                </Button>
                <Button size="sm" variant="outline" onClick={() => void loadRecent()} disabled={searchLoading}>
                  近期高危 (14天)
                </Button>
              </div>
              {searchHits.length > 0 && (
                <div className="max-h-72 overflow-y-auto rounded border">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="border-b bg-muted/40 text-left text-muted-foreground">
                        <th className="p-2 font-medium">CVE ID</th>
                        <th className="p-2 font-medium">严重度</th>
                        <th className="p-2 font-medium">CVSS</th>
                        <th className="p-2 font-medium">EPSS</th>
                        <th className="p-2 font-medium">KEV</th>
                        <th className="p-2 font-medium">摘要</th>
                      </tr>
                    </thead>
                    <tbody>
                      {searchHits.map((h) => (
                        <tr
                          key={h.cve_id}
                          className="cursor-pointer border-b hover:bg-muted/30"
                          onClick={() => void openCVE(h.cve_id)}
                        >
                          <td className="p-2 font-mono font-medium text-primary">{h.cve_id}</td>
                          <td className="p-2">{h.severity}</td>
                          <td className="p-2 tabular-nums">{h.cvss_score?.toFixed(1) ?? "—"}</td>
                          <td className="p-2 tabular-nums">
                            {h.epss !== undefined ? `${(h.epss * 100).toFixed(1)}%` : "—"}
                          </td>
                          <td className="p-2">{h.kev ? <Badge variant="destructive">KEV</Badge> : "—"}</td>
                          <td className="max-w-md truncate p-2">{h.title}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              {selectedCVE && (
                <div className="space-y-2 rounded-md border bg-muted/20 p-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-sm font-semibold">
                      {selectedCVE.detail.cve_id} · {selectedCVE.detail.severity}
                      {selectedCVE.detail.cvss_score !== undefined ? ` (${selectedCVE.detail.cvss_score})` : ""}
                    </span>
                    <Button size="sm" variant="ghost" onClick={() => setSelectedCVE(null)}>
                      关闭
                    </Button>
                  </div>
                  <p className="text-muted-foreground">{selectedCVE.detail.description || selectedCVE.detail.title}</p>
                  {selectedCVE.templates && selectedCVE.templates.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      <span className="font-medium">Nuclei 模板:</span>
                      {selectedCVE.templates.map((tpl) => (
                        <Badge key={tpl} variant="outline" className="font-mono">
                          {tpl}
                        </Badge>
                      ))}
                    </div>
                  )}
                  {selectedCVE.pocs && selectedCVE.pocs.length > 0 && (
                    <div className="space-y-1">
                      <span className="font-medium">关联 PoC ({selectedCVE.pocs.length}):</span>
                      <ul className="list-inside list-disc space-y-0.5">
                        {selectedCVE.pocs.slice(0, 8).map((p) => (
                          <li key={p.url}>
                            <span className="font-mono">[{p.source}]</span> {p.title} —{" "}
                            <span className="text-muted-foreground">{p.url}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              )}
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}
