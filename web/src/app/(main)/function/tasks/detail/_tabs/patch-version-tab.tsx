"use client";

import * as React from "react";
import { RefreshCw, ShieldAlert } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { TaskVersionReconResponse } from "@/lib/types";

export function PatchVersionTab({ taskId }: { taskId: string }) {
  const [data, setData] = React.useState<TaskVersionReconResponse | null>(null);
  const [running, setRunning] = React.useState(false);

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
      await api.runTaskVersionRecon(taskId, {});
      toast.success("已完成目标版本与三态状态探测");
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "版本探测失败");
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="font-semibold text-base">组件 SBOM、三态补丁判别与回归追踪</h2>
          <p className="text-muted-foreground text-xs">
            实时记录 HTTP/JS/API/K8s/APK 指纹版本，结合只读 vulnintel 库判定 unpatched / patched / unknown，决定 Draft A vs Draft B 路由。
          </p>
        </div>
        <Button size="sm" onClick={() => void onRunRecon()} disabled={running}>
          <RefreshCw className={`mr-1.5 size-4 ${running ? "animate-spin" : ""}`} /> 执行版本侦察
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-sm">目标三态状态（Draft A / Draft B 路由）</CardTitle>
          <CardDescription>unpatched 执行 Draft A；patched / unknown 自动聚焦 Draft B（+ 行回归与不完整修复绕过）。</CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {!data?.target_statuses?.length ? (
            <p className="text-muted-foreground text-xs">暂无目标版本验证记录。</p>
          ) : (
            data.target_statuses.map((st) => (
              <div key={st.id} className="flex flex-wrap items-center justify-between gap-2 rounded border p-2.5 text-xs">
                <div>
                  <div className="font-mono font-medium">{st.target_url}</div>
                  <div className="text-muted-foreground">
                    组件: {st.product || "-"} {st.observed_version || ""} · 路由决策: {st.route_decision || "-"}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  {st.backport_caution && <Badge variant="outline">Backport 警惕</Badge>}
                  <Badge variant={st.patch_status === "unpatched" ? "destructive" : st.patch_status === "patched" ? "secondary" : "default"}>
                    {st.patch_status}
                  </Badge>
                  {st.verified_marker && (
                    <Badge className="gap-1 bg-emerald-600 text-white">
                      <ShieldAlert className="size-3" /> {st.verified_marker}
                    </Badge>
                  )}
                </div>
              </div>
            ))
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
            data.sbom.map((item) => (
              <div key={item.id} className="flex items-center justify-between rounded border px-2.5 py-1.5 text-xs">
                <div className="font-mono">
                  [{item.ecosystem || "web"}] {item.product} {item.version || "(unknown)"} · {item.domain}
                </div>
                <div className="flex items-center gap-2">
                  {item.asset_id > 0 && <Badge variant="secondary">资产 #{item.asset_id}</Badge>}
                  <span className="text-muted-foreground">{item.source_probe}</span>
                  <Badge variant="outline">{item.patch_status}</Badge>
                </div>
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}
