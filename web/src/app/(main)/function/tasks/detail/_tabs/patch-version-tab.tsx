"use client";

import * as React from "react";

import { GitCompare, RefreshCw, ShieldAlert } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { TaskVersionReconResponse } from "@/lib/types";

function nonEmpty(value?: string): string | undefined {
  return value && value.length > 0 ? value : undefined;
}

export function PatchVersionTab({ taskId }: { taskId: string }) {
  const [data, setData] = React.useState<TaskVersionReconResponse | null>(null);
  const [running, setRunning] = React.useState(false);
  const [autoWatch, setAutoWatch] = React.useState(true);
  const [resolvingKey, setResolvingKey] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      const res = await api.taskVersionRecon(taskId);
      setData(res);
    } catch {
      /* optional during init */
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function onRunRecon() {
    setRunning(true);
    try {
      await api.runTaskVersionRecon(taskId, { auto_watch: autoWatch });
      toast.success("已完成目标版本与三态状态探测");
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "版本探测失败");
    } finally {
      setRunning(false);
    }
  }

  async function onResolveUpstream(opts: {
    key: string;
    product: string;
    ecosystem?: string;
    observedVersion?: string;
    cveIds?: string[];
    patchUrls?: string[];
    targetBaseUrl?: string;
  }) {
    setResolvingKey(opts.key);
    try {
      const res = await api.resolveUpstreamPatchDiff({
        task_id: Number(taskId) > 0 ? Number(taskId) : undefined,
        product: opts.product,
        ecosystem: nonEmpty(opts.ecosystem),
        observed_version: nonEmpty(opts.observedVersion),
        cve_ids: opts.cveIds && opts.cveIds.length > 0 ? opts.cveIds : undefined,
        patch_urls: opts.patchUrls && opts.patchUrls.length > 0 ? opts.patchUrls : undefined,
        target_base_url: nonEmpty(opts.targetBaseUrl),
      });
      toast.success(
        `已完成上游差分解析（事件 #${String(res.diff_event_id ?? "-")} · ${String(res.resolution_tier ?? res.status ?? "ok")}）`,
      );
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "上游补丁差分解析失败");
    } finally {
      setResolvingKey("");
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-semibold text-base">组件 SBOM、三态补丁判别与回归追踪</h2>
          <p className="text-muted-foreground text-xs">
            实时记录 HTTP/JS/API/K8s/APK 指纹版本，结合只读 vulnintel 库判定 unpatched / patched / unknown，决定 Draft A
            vs Draft B 路由。
          </p>
        </div>
        <div className="flex items-center gap-3">
          <label htmlFor="pv-auto-watch" className="flex items-center gap-2 text-xs">
            <Switch id="pv-auto-watch" checked={autoWatch} onCheckedChange={setAutoWatch} />
            <span>自动开启 PatchWatch</span>
          </label>
          <Button size="sm" onClick={() => void onRunRecon()} disabled={running}>
            <RefreshCw className={`mr-1.5 size-4 ${running ? "animate-spin" : ""}`} /> 执行版本侦察
          </Button>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-sm">目标三态状态（Draft A / Draft B 路由）</CardTitle>
          <CardDescription>
            unpatched 执行 Draft A；patched / unknown 自动聚焦 Draft B（+ 行回归与不完整修复绕过）。
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {!data?.target_statuses?.length ? (
            <p className="text-muted-foreground text-xs">暂无目标版本验证记录。</p>
          ) : (
            data.target_statuses.map((st) => {
              const evJson = st.evidence_json;
              const cves = Array.isArray(evJson?.matched_cves)
                ? evJson.matched_cves.filter((x): x is string => typeof x === "string")
                : [];
              const patchUrls = Array.isArray(evJson?.patch_ref_urls)
                ? evJson.patch_ref_urls.filter((x): x is string => typeof x === "string")
                : [];
              const rowKey = `st-${st.id}`;
              return (
                <div
                  key={st.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded border p-2.5 text-xs"
                >
                  <div className="space-y-1">
                    <div className="font-medium font-mono">{st.target_url}</div>
                    <div className="text-muted-foreground">
                      组件: {st.product || "-"} {st.observed_version || ""} · 路由决策: {st.route_decision || "-"}
                    </div>
                    {cves.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1">
                        {cves.slice(0, 6).map((c) => (
                          <Badge key={c} variant="outline" className="font-mono text-[10px]">
                            {c}
                          </Badge>
                        ))}
                        {patchUrls.length > 0 && (
                          <span className="text-[10px] text-muted-foreground">· {patchUrls.length} 个上游补丁链接</span>
                        )}
                      </div>
                    )}
                  </div>
                  <div className="flex items-center gap-2">
                    {st.backport_caution && <Badge variant="outline">Backport 警惕</Badge>}
                    <Badge
                      variant={(() => {
                        if (st.patch_status === "unpatched") return "destructive";
                        return st.patch_status === "patched" ? "secondary" : "default";
                      })()}
                    >
                      {st.patch_status}
                    </Badge>
                    {st.verified_marker && (
                      <Badge className="gap-1 bg-emerald-600 text-white">
                        <ShieldAlert className="size-3" /> {st.verified_marker}
                      </Badge>
                    )}
                    {st.product && (st.observed_version || cves.length > 0 || patchUrls.length > 0) && (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={resolvingKey === rowKey}
                        onClick={() =>
                          void onResolveUpstream({
                            key: rowKey,
                            product: st.product || "",
                            observedVersion: st.observed_version,
                            cveIds: cves,
                            patchUrls,
                            targetBaseUrl: st.target_url,
                          })
                        }
                      >
                        <GitCompare className="mr-1 size-3" /> 解析修复差分
                      </Button>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-sm">发现组件 SBOM ({data?.sbom?.length ?? 0})</CardTitle>
        </CardHeader>
        <CardContent className="space-y-1.5">
          {!data?.sbom?.length ? (
            <p className="text-muted-foreground text-xs">暂无标准化组件版本记录。</p>
          ) : (
            data.sbom.map((item) => {
              const rowKey = `sbom-${item.id}`;
              return (
                <div
                  key={item.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded border px-2.5 py-1.5 text-xs"
                >
                  <div className="font-mono">
                    [{item.ecosystem || "web"}] {item.product} {item.version || "(unknown)"} · {item.domain}
                  </div>
                  <div className="flex items-center gap-2">
                    {item.asset_id > 0 && <Badge variant="secondary">资产 #{item.asset_id}</Badge>}
                    <span className="text-muted-foreground">{item.source_probe}</span>
                    <Badge variant="outline">{item.patch_status}</Badge>
                    {item.product && item.version && (
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-6 px-2 text-xs"
                        disabled={resolvingKey === rowKey}
                        onClick={() =>
                          void onResolveUpstream({
                            key: rowKey,
                            product: item.product,
                            ecosystem: item.ecosystem,
                            observedVersion: item.version,
                          })
                        }
                      >
                        差分
                      </Button>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </CardContent>
      </Card>
    </div>
  );
}
