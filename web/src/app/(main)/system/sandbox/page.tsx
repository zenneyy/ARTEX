"use client";

import * as React from "react";

import {
  ActivityIcon,
  BoxIcon,
  CheckCircle2Icon,
  CpuIcon,
  LockIcon,
  RefreshCwIcon,
  SearchIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  SkipForwardIcon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { usePollingInterval } from "@/hooks/use-polling-interval";
import { api } from "@/lib/api";
import type { SandboxStatusResponse, SandboxVerifyReport } from "@/lib/types";

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB"];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val.toFixed(1)} ${units[idx]}`;
}

function formatUptime(sec: number): string {
  if (!sec || sec < 0) return "0s";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

function formatTS(ts: number): string {
  if (!ts) return "-";
  return new Date(ts * 1000).toLocaleString();
}

function renderVerifyStatus(chk: SandboxVerifyReport["checks"][number]) {
  if (chk.skipped) {
    return (
      <Badge variant="outline" className="gap-1 font-mono text-[10px]">
        <SkipForwardIcon className="size-3" />
        SKIP/OK
      </Badge>
    );
  }
  if (chk.passed) {
    return (
      <Badge
        variant="secondary"
        className="gap-1 bg-emerald-500/15 font-mono text-[10px] text-emerald-600 dark:text-emerald-400"
      >
        <CheckCircle2Icon className="size-3" />
        PASS
      </Badge>
    );
  }
  return (
    <Badge variant="destructive" className="gap-1 font-mono text-[10px]">
      <XCircleIcon className="size-3" />
      FAIL
    </Badge>
  );
}

export default function SandboxContainersPage() {
  const [data, setData] = React.useState<SandboxStatusResponse | null>(null);
  const [verifyReport, setVerifyReport] = React.useState<SandboxVerifyReport | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [verifying, setVerifying] = React.useState(false);
  const [autoRefresh, setAutoRefresh] = React.useState(false);
  const [activeTab, setActiveTab] = React.useState("containers");

  // Table filters
  const [search, setSearch] = React.useState("");
  const [scopeFilter, setScopeFilter] = React.useState("all");
  const [stateFilter, setStateFilter] = React.useState("all");

  const refresh = React.useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const resp = await api.sandboxStatus();
      setData(resp);
      if (resp.last_verify) {
        setVerifyReport((prev) => prev ?? resp.last_verify ?? null);
      }
    } catch (e) {
      if (!silent) {
        toast.error(`读取沙箱容器状态失败：${(e as Error).message}`);
      }
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void refresh();
  }, [refresh]);

  usePollingInterval(() => refresh(true), 3000, { enabled: autoRefresh });

  const handleVerify = async () => {
    setVerifying(true);
    try {
      const rep = await api.sandboxVerify();
      setVerifyReport(rep);
      setActiveTab("verify");
      if (rep.all_passed) {
        toast.success(`双容器与安全隔离自检全部通过 (${rep.passed}/${rep.total})`);
      } else {
        toast.error(`自检发现 ${rep.failed} 项未通过，请查看详细结果`);
      }
      await refresh(true);
    } catch (e) {
      toast.error(`执行自检失败：${(e as Error).message}`);
    } finally {
      setVerifying(false);
    }
  };

  const containers = data?.containers ?? [];
  const filteredContainers = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    return containers.filter((c) => {
      if (scopeFilter !== "all" && c.scope.toLowerCase() !== scopeFilter) return false;
      if (stateFilter !== "all" && c.state.toLowerCase() !== stateFilter) return false;
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        c.id.toLowerCase().includes(q) ||
        c.role.toLowerCase().includes(q) ||
        c.hostname.toLowerCase().includes(q) ||
        c.endpoint.toLowerCase().includes(q) ||
        c.network.toLowerCase().includes(q)
      );
    });
  }, [containers, search, scopeFilter, stateFilter]);

  const summary = data?.summary;
  const limits = data?.limits;
  const auditEvents = data?.audit_events ?? [];

  return (
    <div className="space-y-6 p-6">
      {/* Page Header */}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <BoxIcon className="size-5 text-primary" />
            <h1 className="font-semibold text-xl tracking-tight">Sandbox Containers</h1>
            <Badge variant="secondary" className="font-mono text-xs">
              {data?.mode === "two-container" ? "artex + artex-runner (RPC)" : "Local + bwrap"}
            </Badge>
            {summary?.bwrap_available ? (
              <Badge variant="outline" className="border-emerald-500/40 text-emerald-600 text-xs dark:text-emerald-400">
                bwrap active
              </Badge>
            ) : null}
          </div>
          <p className="mt-1 text-muted-foreground text-sm">
            Monitor privilege separation, resource usage, and live isolation boundaries across the Control Plane (artex)
            and Execution Plane (artex-runner).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <label
            htmlFor="sandbox-auto-refresh"
            className="flex cursor-pointer items-center gap-2 rounded-md border bg-card px-3 py-1.5 text-xs"
          >
            <Switch id="sandbox-auto-refresh" checked={autoRefresh} onCheckedChange={setAutoRefresh} />
            <span>Auto-refresh</span>
          </label>
          <Button size="sm" onClick={() => void handleVerify()} disabled={verifying} className="gap-1.5">
            <ShieldCheckIcon className={`size-3.5 ${verifying ? "animate-pulse" : ""}`} />
            {verifying ? "Verifying..." : "Verify Both Containers"}
          </Button>
          <Button variant="outline" size="sm" onClick={() => void refresh()} disabled={loading} className="gap-1.5">
            <RefreshCwIcon className={`size-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </Button>
        </div>
      </div>

      {/* 4 KPI Summary Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <ActivityIcon className="size-3.5 text-emerald-500" />
              Healthy Planes
            </CardDescription>
            <CardTitle className="font-semibold text-2xl tabular-nums">
              {summary ? `${summary.containers_healthy} / ${summary.containers_total}` : "-"}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-muted-foreground text-xs">
            {summary?.postgres_ok ? "PostgreSQL control_net connected" : "PostgreSQL offline or unreachable"}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <LockIcon className="size-3.5 text-blue-500" />
              Runner & Proxy Boundary
            </CardDescription>
            <CardTitle className="font-semibold text-2xl tabular-nums">
              {summary?.proxy_auth_enabled ? "Protected" : "Direct"}
            </CardTitle>
          </CardHeader>
          <CardContent className="truncate text-muted-foreground text-xs">
            {summary?.proxy_auth_enabled
              ? `Proxy ${summary.proxy_addr} (BasicAuth + SSRF)`
              : "Traffic capture proxy disabled"}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <CpuIcon className="size-3.5 text-violet-500" />
              Active Memory Usage
            </CardDescription>
            <CardTitle className="font-semibold text-2xl tabular-nums">
              {summary ? formatBytes(summary.total_memory_bytes) : "-"}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-muted-foreground text-xs">
            Combined live RSS across Control & Runner processes
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <ShieldAlertIcon className="size-3.5 text-amber-500" />
              Exec Jobs / Security Audit
            </CardDescription>
            <CardTitle className="font-semibold text-2xl tabular-nums">
              {summary ? `${summary.active_exec_jobs} jobs · ${summary.audit_event_count} events` : "-"}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-muted-foreground text-xs">
            {verifyReport
              ? `Last verify: ${verifyReport.passed}/${verifyReport.total} passed`
              : "Click Verify Both Containers to test live isolation"}
          </CardContent>
        </Card>
      </div>

      {/* Main Tabbed View */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList>
          <TabsTrigger value="containers">Containers ({containers.length})</TabsTrigger>
          <TabsTrigger value="verify">
            Live Verification
            {verifyReport ? (
              <Badge
                variant={verifyReport.all_passed ? "secondary" : "destructive"}
                className="ml-2 h-4 px-1.5 text-[10px]"
              >
                {verifyReport.passed}/{verifyReport.total}
              </Badge>
            ) : null}
          </TabsTrigger>
          <TabsTrigger value="policy">Limits & Security Policy</TabsTrigger>
        </TabsList>

        {/* Tab 1: Both Containers Telemetry Table */}
        <TabsContent value="containers" className="space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
            <div className="relative flex-1">
              <SearchIcon className="absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                className="pl-9"
                placeholder="Search container name, role, hostname, network, or endpoint..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
            <Select value={scopeFilter} onValueChange={setScopeFilter}>
              <SelectTrigger className="w-full sm:w-40">
                <SelectValue placeholder="All Scopes" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Scopes</SelectItem>
                <SelectItem value="control">Control</SelectItem>
                <SelectItem value="execution">Execution</SelectItem>
              </SelectContent>
            </Select>
            <Select value={stateFilter} onValueChange={setStateFilter}>
              <SelectTrigger className="w-full sm:w-36">
                <SelectValue placeholder="All States" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All States</SelectItem>
                <SelectItem value="running">Running</SelectItem>
                <SelectItem value="unreachable">Unreachable</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <Card>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Container & Plane</TableHead>
                    <TableHead>State & Uptime</TableHead>
                    <TableHead>Live Resources</TableHead>
                    <TableHead>Isolation & Network</TableHead>
                    <TableHead className="text-right">Action</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredContainers.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={5} className="py-8 text-center text-muted-foreground text-sm">
                        No matching containers or runtime planes.
                      </TableCell>
                    </TableRow>
                  ) : (
                    filteredContainers.map((c) => (
                      <TableRow key={c.id}>
                        <TableCell className="align-top">
                          <div className="flex items-center gap-2">
                            <Badge variant={c.scope === "Control" ? "outline" : "secondary"} className="text-[11px]">
                              {c.scope}
                            </Badge>
                            <span className="font-medium font-mono text-sm">{c.name}</span>
                            <span className="font-mono text-muted-foreground text-xs">
                              UID {c.uid}:{c.gid}
                            </span>
                          </div>
                          <div className="mt-1 text-muted-foreground text-xs">{c.role}</div>
                          <div className="mt-1 font-mono text-[11px] text-muted-foreground">
                            host={c.hostname} · pid={c.pid || "-"} · {c.endpoint}
                          </div>
                        </TableCell>

                        <TableCell className="align-top">
                          <div className="flex items-center gap-1.5">
                            <span
                              className={`size-2 rounded-full ${
                                c.state === "running" ? "bg-emerald-500" : "bg-red-500"
                              }`}
                            />
                            <Badge
                              variant={c.state === "running" ? "secondary" : "destructive"}
                              className="font-mono text-[11px]"
                            >
                              {c.state}
                            </Badge>
                          </div>
                          <div className="mt-1.5 text-muted-foreground text-xs">
                            Up {formatUptime(c.uptime_seconds)}
                            {c.scope === "Execution" ? ` · ping ${c.ping_ms}ms` : ""}
                          </div>
                          {c.error ? (
                            <div className="mt-1 max-w-xs break-words font-mono text-[11px] text-red-500">
                              {c.error}
                            </div>
                          ) : null}
                        </TableCell>

                        <TableCell className="align-top font-mono text-xs">
                          <div className="space-y-1">
                            <div>RSS: {formatBytes(c.memory_bytes)}</div>
                            <div>Goroutines: {c.goroutines}</div>
                            <div>
                              {c.scope === "Control"
                                ? `Workers: ${c.active_runs}`
                                : `BG Jobs: ${c.active_runs} active / ${c.total_runs} total`}
                            </div>
                          </div>
                        </TableCell>

                        <TableCell className="align-top">
                          <div className="mb-1.5 font-mono text-xs">{c.network}</div>
                          <div className="flex flex-wrap gap-1">
                            {c.boundaries.map((b) => (
                              <Badge key={b} variant="outline" className="font-mono text-[10px]">
                                {b}
                              </Badge>
                            ))}
                          </div>
                        </TableCell>

                        <TableCell className="text-right align-top">
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => void handleVerify()}
                            disabled={verifying}
                            className="h-7 text-xs"
                          >
                            Verify
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Tab 2: Live End-to-End Verification Matrix */}
        <TabsContent value="verify" className="space-y-4">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between gap-4">
              <div>
                <CardTitle className="text-base">Dual-Container & Security Isolation Verification</CardTitle>
                <CardDescription>
                  Executes live non-destructive probes through the active runner, proxy :8788, and Guard hooks to verify
                  secret isolation, UID separation, DB network boundaries, and RCE traps.
                </CardDescription>
              </div>
              <Button size="sm" onClick={() => void handleVerify()} disabled={verifying}>
                {verifying ? "Running Probes..." : "Run Verification"}
              </Button>
            </CardHeader>
            <CardContent>
              {!verifyReport ? (
                <div className="py-10 text-center text-muted-foreground text-sm">
                  Click &quot;Run Verification&quot; to test live isolation across both containers.
                </div>
              ) : (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/40 px-3 py-2 text-xs">
                    <div className="flex items-center gap-2 font-medium">
                      {verifyReport.all_passed ? (
                        <CheckCircle2Icon className="size-4 text-emerald-500" />
                      ) : (
                        <XCircleIcon className="size-4 text-red-500" />
                      )}
                      <span>
                        {verifyReport.passed} / {verifyReport.total} checks passed ({verifyReport.mode})
                      </span>
                    </div>
                    <span className="text-muted-foreground">Executed at {formatTS(verifyReport.ts)}</span>
                  </div>

                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="w-24">Status</TableHead>
                        <TableHead className="w-28">Plane</TableHead>
                        <TableHead>Check</TableHead>
                        <TableHead>Observed Evidence</TableHead>
                        <TableHead className="w-20 text-right">Time</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {verifyReport.checks.map((chk) => (
                        <TableRow key={chk.id}>
                          <TableCell>{renderVerifyStatus(chk)}</TableCell>
                          <TableCell className="font-mono text-xs">{chk.plane}</TableCell>
                          <TableCell className="font-medium text-xs">{chk.name}</TableCell>
                          <TableCell className="max-w-md break-all font-mono text-[11px] text-muted-foreground">
                            {chk.detail}
                          </TableCell>
                          <TableCell className="text-right font-mono text-muted-foreground text-xs">
                            {chk.duration_ms}ms
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Tab 3: Limits, Path Confinement & Security Audit Events */}
        <TabsContent value="policy" className="space-y-4">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Sandbox Limits & Path Confinement</CardTitle>
                <CardDescription>Active filesystem confinement and PoV container resource caps.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-2 rounded-md border bg-muted/30 p-3 font-mono">
                  <div>Runner Mode: {limits?.runner_mode ?? "-"}</div>
                  <div>Kernel bwrap: {String(limits?.bwrap_available ?? false)}</div>
                  <div>Docker PoV Mem: {limits?.docker_pov_memory ?? "-"}</div>
                  <div>Docker PoV CPUs: {limits?.docker_pov_cpus ?? "-"}</div>
                  <div>Docker PoV PIDs: {limits?.docker_pov_pids ?? "-"}</div>
                  <div>PoV Network: {limits?.docker_pov_network ?? "-"}</div>
                </div>
                <div>
                  <div className="mb-1 font-medium">Protected / Denied Paths</div>
                  <div className="flex flex-wrap gap-1">
                    {(limits?.denied_paths ?? []).map((p) => (
                      <Badge key={p} variant="outline" className="font-mono text-[11px]">
                        {p}
                      </Badge>
                    ))}
                  </div>
                </div>
                <div>
                  <div className="mb-1 font-medium">Allowed Read Roots (Template)</div>
                  <div className="flex flex-wrap gap-1">
                    {(limits?.allowed_read_roots ?? []).map((p) => (
                      <Badge key={p} variant="secondary" className="font-mono text-[11px]">
                        {p}
                      </Badge>
                    ))}
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="text-base">Recent Security Audit Events</CardTitle>
                <CardDescription>Latest Guard, Proxy, Auth, Workspace, and MCP blocks.</CardDescription>
              </CardHeader>
              <CardContent>
                {auditEvents.length === 0 ? (
                  <div className="py-8 text-center text-muted-foreground text-xs">No security events recorded yet.</div>
                ) : (
                  <div className="max-h-72 space-y-2 overflow-auto pr-1">
                    {(() => {
                      const seen = new Map<string, number>();
                      return auditEvents.map((ev) => {
                        const base = `${ev.ts}-${ev.category}-${ev.severity}-${ev.detail}`;
                        const seq = (seen.get(base) ?? 0) + 1;
                        seen.set(base, seq);
                        const evKey = seq === 1 ? base : `${base}#${seq}`;
                        return (
                          <div key={evKey} className="rounded border p-2 text-xs">
                            <div className="flex items-center justify-between gap-2">
                              <div className="flex items-center gap-1.5">
                                <Badge variant="outline" className="font-mono text-[10px]">
                                  {ev.category}
                                </Badge>
                                <Badge
                                  variant={
                                    ev.severity === "high" || ev.severity === "critical" ? "destructive" : "secondary"
                                  }
                                  className="font-mono text-[10px]"
                                >
                                  {ev.severity}
                                </Badge>
                              </div>
                              <span className="font-mono text-[10px] text-muted-foreground">{formatTS(ev.ts)}</span>
                            </div>
                            <div className="mt-1 break-all font-mono text-[11px] text-muted-foreground">
                              {ev.detail}
                            </div>
                          </div>
                        );
                      });
                    })()}
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}
