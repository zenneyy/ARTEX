"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowUpRightIcon, ChevronLeftIcon, ChevronRightIcon, Loader2Icon, PlayIcon, SquareIcon } from "lucide-react";
import { toast } from "sonner";

import { FindingRetestPanel } from "@/components/finding-retest-panel";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Separator } from "@/components/ui/separator";
import { Skeleton } from "@/components/ui/skeleton";
import { usePollingInterval } from "@/hooks/use-polling-interval";
import { api } from "@/lib/api";
import { findingDetailHref } from "@/lib/finding-navigation";
import type { Finding, FindingsPage, RetestState } from "@/lib/types";

const PAGE_SIZE_OPTIONS = [10, 20, 50, 100] as const;
const ALL_SEVERITIES = [
  { id: "critical", label: "Critical" },
  { id: "high", label: "High" },
  { id: "medium", label: "Medium" },
  { id: "low", label: "Low" },
  { id: "info", label: "Info" },
] as const;

function findingLabel(finding: Finding) {
  return finding.name?.trim() || finding.vulnclass.trim() || "未分类";
}

// 最新复测状态徽标文案（v0.4.27 批量复测配套）。
function retestBadge(state: RetestState | undefined): { text: string; className: string } | null {
  if (!state) return null;
  if (state.status === "pending" || state.status === "running") {
    return { text: "复测中", className: "bg-sky-500/15 text-sky-600 dark:text-sky-400" };
  }
  switch (state.verdict) {
    case "fixed":
      return { text: "已修复", className: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400" };
    case "reproduced":
      return { text: "已复现", className: "bg-red-500/15 text-red-600 dark:text-red-400" };
    case "inconclusive":
      return { text: "无法确认", className: "bg-amber-500/15 text-amber-600 dark:text-amber-400" };
    default:
      return null;
  }
}

export function RetestsTab({ taskId }: { taskId: string }) {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState<number>(20);
  const [data, setData] = React.useState<FindingsPage | null>(null);
  const [selectedId, setSelectedId] = React.useState("");
  const [error, setError] = React.useState("");
  const [refreshVersion, setRefreshVersion] = React.useState(0);
  const refresh = React.useCallback(() => setRefreshVersion((version) => version + 1), []);

  // 批量复测：默认选中 critical/high，可扩展到 medium/low/info；串行逐条发起，可随时停止。
  const [selectedSevs, setSelectedSevs] = React.useState<string[]>(["critical", "high"]);
  const [delayMs, setDelayMs] = React.useState<string>("1500");
  const [candidates, setCandidates] = React.useState(0);
  const [states, setStates] = React.useState<Record<number, RetestState>>({});
  const [batchRunning, setBatchRunning] = React.useState(false);
  const [batchDone, setBatchDone] = React.useState(0);
  const [batchTotal, setBatchTotal] = React.useState(0);
  const cancelBatch = React.useRef(false);

  const activeSevs = React.useMemo(
    () => (selectedSevs.length > 0 ? selectedSevs : ALL_SEVERITIES.map((s) => s.id)),
    [selectedSevs],
  );

  const toggleSev = (sev: string) => {
    setSelectedSevs((prev) => (prev.includes(sev) ? prev.filter((s) => s !== sev) : [...prev, sev]));
  };

  const latestRefreshRef = React.useRef(refreshVersion);
  latestRefreshRef.current = refreshVersion;

  React.useEffect(() => {
    let disposed = false;
    const reqVersion = refreshVersion;
    api
      .retestCandidates(taskId, activeSevs)
      .then((r) => {
        if (disposed || reqVersion !== latestRefreshRef.current) return;
        setCandidates(r.candidates.length);
        setStates(Object.fromEntries(r.states.map((s) => [s.finding_id, s])));
      })
      .catch(() => {
        /* ignore */
      });
    return () => {
      disposed = true;
    };
  }, [taskId, refreshVersion, activeSevs]);

  const runBatch = React.useCallback(async () => {
    if (batchRunning) return;
    setBatchRunning(true);
    cancelBatch.current = false;
    const staggerMs = Math.max(0, Math.min(30_000, Math.floor(Number(delayMs) || 0)));
    try {
      const r = await api.retestCandidates(taskId, activeSevs);
      const queue = r.candidates;
      setStates(Object.fromEntries(r.states.map((s) => [s.finding_id, s])));
      setBatchTotal(queue.length);
      setBatchDone(0);
      const errors: string[] = [];
      let succeeded = 0;
      for (let i = 0; i < queue.length; i += 1) {
        if (cancelBatch.current) break;
        const c = queue[i];
        try {
          await api.startFindingRetest(String(c.id), "");
          succeeded += 1;
          setStates((prev) => ({ ...prev, [c.id]: { finding_id: c.id, status: "running", verdict: "" } }));
        } catch (e) {
          const msg = e instanceof Error ? e.message : String(e);
          errors.push(`#${c.id}: ${msg}`);
        }
        setBatchDone(i + 1);
        if (staggerMs > 0 && i < queue.length - 1 && !cancelBatch.current) {
          await new Promise((resolve) => setTimeout(resolve, staggerMs));
        }
      }
      if (errors.length > 0) {
        toast.warning(
          `批量复测完成（成功 ${succeeded}/${queue.length}，失败 ${errors.length}）：${errors.slice(0, 3).join("；")}${errors.length > 3 ? " 等" : ""}`,
        );
      } else if (queue.length > 0) {
        toast.success(`已发起 ${succeeded} 条漏洞复测`);
      }
      refresh();
    } catch (e) {
      toast.error(`获取复测候选失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBatchRunning(false);
    }
  }, [activeSevs, batchRunning, delayMs, refresh, taskId]);

  const loadFindings = React.useCallback(async () => {
    try {
      const result = await api.findingsPage({ task: taskId, page, pageSize, sort: "time" });
      const lastPage = Math.max(1, Math.ceil(result.total / pageSize));
      if (page > lastPage) {
        setPage(lastPage);
        return;
      }
      setData(result);
      setSelectedId((current) =>
        result.items.some((finding) => finding.id === current) ? current : (result.items[0]?.id ?? ""),
      );
      setError("");
    } catch (e) {
      setError((e as Error).message);
    }
  }, [taskId, page, pageSize]);

  React.useEffect(() => {
    void refreshVersion; // Refresh triage immediately after a retest completes.
    void loadFindings();
  }, [loadFindings, refreshVersion]);

  usePollingInterval(loadFindings, 3000, { immediate: false });

  const loaded = data?.page === page;
  const findings = loaded ? data.items : [];
  const selected = findings.find((finding) => finding.id === selectedId);

  return (
    <div className="flex flex-col gap-4">
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>
            加载任务漏洞失败：{error}
            <Button variant="outline" size="sm" onClick={refresh}>
              重试
            </Button>
          </AlertDescription>
        </Alert>
      ) : null}
      {/* 批量复测条：支持全部严重级别筛选 + 可配间隔延迟。 */}
      <Card>
        <CardContent className="flex flex-wrap items-center justify-between gap-3 py-3">
          <div className="flex flex-wrap items-center gap-3 text-sm">
            {batchRunning ? (
              <span className="flex items-center gap-2">
                <Loader2Icon className="size-4 animate-spin" />
                批量复测进行中：{batchDone}/{batchTotal}（{activeSevs.join("/")}，串行执行）
              </span>
            ) : (
              <span className="text-muted-foreground">
                待复测（{selectedSevs.length ? selectedSevs.join("/") : "全部级别"} 且无进行中复测）：
                <span className="font-medium text-foreground">{candidates}</span> 条
              </span>
            )}
            <div className="flex flex-wrap items-center gap-1">
              {ALL_SEVERITIES.map((sev) => {
                const on = selectedSevs.includes(sev.id);
                return (
                  <Button
                    key={sev.id}
                    type="button"
                    size="xs"
                    variant={on ? "secondary" : "outline"}
                    disabled={batchRunning}
                    onClick={() => toggleSev(sev.id)}
                  >
                    {sev.label}
                  </Button>
                );
              })}
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <label htmlFor="retest-delay-ms" className="flex items-center gap-1.5 text-muted-foreground text-xs">
              <span>间隔(ms)</span>
              <Input
                id="retest-delay-ms"
                type="number"
                min={0}
                max={30000}
                step={100}
                value={delayMs}
                onChange={(e) => setDelayMs(e.target.value)}
                disabled={batchRunning}
                className="h-7 w-20 text-xs"
              />
            </label>
            {batchRunning ? (
              <Button variant="outline" size="sm" onClick={() => (cancelBatch.current = true)}>
                <SquareIcon data-icon="inline-start" />
                停止排队
              </Button>
            ) : (
              <Button size="sm" disabled={candidates === 0} onClick={() => void runBatch()}>
                <PlayIcon data-icon="inline-start" />
                批量复测
              </Button>
            )}
          </div>
        </CardContent>
      </Card>
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(16rem,22rem)_minmax(0,1fr)]">
        <Card className="min-w-0">
          <CardHeader className="flex flex-row items-start justify-between gap-2">
            <div>
              <CardTitle>选择漏洞{data ? ` · ${data.total}` : ""}</CardTitle>
              <CardDescription>查看本任务漏洞的复测记录，或发起新的复测。</CardDescription>
            </div>
            <NativeSelect
              size="sm"
              className="w-20 shrink-0"
              aria-label="每页条数"
              value={String(pageSize)}
              onChange={(e) => {
                setPageSize(Number(e.target.value));
                setPage(1);
              }}
            >
              {PAGE_SIZE_OPTIONS.map((n) => (
                <NativeSelectOption key={n} value={String(n)}>
                  {n}/页
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </CardHeader>
          <CardContent className="flex max-h-[32rem] flex-col overflow-y-auto">
            {!loaded && !error ? <Skeleton className="h-24 w-full" /> : null}
            {findings.map((finding, index) => (
              <React.Fragment key={finding.id}>
                {index > 0 ? <Separator className="my-1" /> : null}
                <Button
                  variant={finding.id === selectedId ? "secondary" : "ghost"}
                  className="h-auto w-full shrink-0 flex-col items-start gap-2 whitespace-normal py-3 text-left"
                  aria-label={`选择漏洞：${findingLabel(finding)}`}
                  aria-pressed={finding.id === selectedId}
                  onClick={() => setSelectedId(finding.id)}
                >
                  <span className="line-clamp-2 break-words">{findingLabel(finding)}</span>
                  <span className="flex flex-wrap items-center gap-2">
                    <StatusBadge domain="severity" value={finding.severity} dot />
                    <StatusBadge domain="finding" value={finding.status} dot />
                    {(() => {
                      const badge = retestBadge(states[Number(finding.finding_id || finding.id)]);
                      if (!badge) return null;
                      return (
                        <span className={`rounded-full px-2 py-0.5 font-medium text-xs ${badge.className}`}>
                          {badge.text}
                        </span>
                      );
                    })()}
                  </span>
                </Button>
              </React.Fragment>
            ))}
            {loaded && findings.length === 0 ? (
              <Empty>
                <EmptyHeader>
                  <EmptyTitle>暂无可复测漏洞</EmptyTitle>
                  <EmptyDescription>本任务发现漏洞后，可在这里手动发起复测。</EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : null}
          </CardContent>
          {data && data.total > pageSize ? (
            <CardFooter className="justify-between gap-2">
              <Button
                variant="outline"
                size="icon-sm"
                aria-label="上一页漏洞"
                disabled={page === 1}
                onClick={() => setPage(page - 1)}
              >
                <ChevronLeftIcon />
              </Button>
              <span className="text-muted-foreground text-xs">
                第 {page} / {Math.ceil(data.total / pageSize)} 页
              </span>
              <Button
                variant="outline"
                size="icon-sm"
                aria-label="下一页漏洞"
                disabled={page * pageSize >= data.total}
                onClick={() => setPage(page + 1)}
              >
                <ChevronRightIcon />
              </Button>
            </CardFooter>
          ) : null}
        </Card>
        {selected ? (
          <div className="flex min-w-0 flex-col gap-4">
            <div className="flex flex-col gap-2">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <h2 className="min-w-0 flex-1 break-words font-medium">{findingLabel(selected)}</h2>
                <Button asChild variant="ghost" size="sm">
                  <Link href={findingDetailHref(selected.finding_id || selected.id, taskId, "retests")}>
                    漏洞详情 <ArrowUpRightIcon data-icon="inline-end" />
                  </Link>
                </Button>
              </div>
              <p className="line-clamp-3 break-words text-muted-foreground text-sm">{selected.summary}</p>
            </div>
            <FindingRetestPanel
              key={selected.id}
              findingId={selected.finding_id || selected.id}
              findingName={findingLabel(selected)}
              onCompleted={refresh}
            />
          </div>
        ) : null}
      </div>
    </div>
  );
}
