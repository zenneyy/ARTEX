"use client";

import * as React from "react";

import Link from "next/link";

import {
  ActivityIcon,
  BrainIcon,
  CpuIcon,
  ExternalLinkIcon,
  FlameIcon,
  GlobeIcon,
  Link2Icon,
  RefreshCwIcon,
  ShieldCheckIcon,
  SquareIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Progress } from "@/components/ui/progress";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { getExploitationModeMeta } from "@/lib/exploitation-mode";
import type { CRSBountyPolicy, CRSBurpStatus, PlaywrightSavedState, TaskCRSOverview } from "@/lib/types";

const BREAKTHROUGH_STRATEGIES = [
  { value: "", label: "自动选择（按 Blackboard 推荐）" },
  { value: "pivot_to_static_cpg", label: "切换至全程序 CPG 污点审计 (static_research)" },
  { value: "pivot_to_concolic_angr", label: "切换至 angr 符号执行路径逆向 (debugger_triage)" },
  { value: "pivot_to_grammar_fuzzing", label: "切换至语法感知/比较导向模糊测试 (fuzzer)" },
  { value: "pivot_to_api_fuzzbrain", label: "切换至 API FuzzBrain 全链路状态机模糊测试 (fuzzer)" },
  { value: "pivot_to_auth_matrix_concurrency", label: "切换至越权矩阵与微秒并发竞态 (exploit_architect)" },
  { value: "pivot_to_burp_manual_repeater_and_oob", label: "切换至 Burp 手工 Repeater/Decoder/OAST 深度突破 (exploit_architect)" },
];

function splitCSV(text: string): string[] {
  return text
    .split(/[,\n]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function CRSTab({ taskId }: { taskId: string }) {
  const [data, setData] = React.useState<TaskCRSOverview | null>(null);
  const [burp, setBurp] = React.useState<CRSBurpStatus | null>(null);
  const [savedStates, setSavedStates] = React.useState<PlaywrightSavedState[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [busyAction, setBusyAction] = React.useState("");

  // Blackboard pivot & Playwright state binding controls
  const [strategy, setStrategy] = React.useState("");
  const [selectedProfile, setSelectedProfile] = React.useState("");

  // Bounty RoE form state
  const [programName, setProgramName] = React.useState("");
  const [inScopeDomains, setInScopeDomains] = React.useState("*");
  const [outOfScopeDomains, setOutOfScopeDomains] = React.useState("");
  const [disallowPrivateIPs, setDisallowPrivateIPs] = React.useState(true);
  const [enforceRateLimit, setEnforceRateLimit] = React.useState(false);
  const [maxRps, setMaxRps] = React.useState("10");

  const load = React.useCallback(async () => {
    try {
      const [crs, pw, burpRes] = await Promise.all([
        api.taskCRS(taskId),
        api.playwrightList().catch(() => null),
        api.taskCRSBurpStatus(taskId).catch(() => null),
      ]);
      setData(crs);
      if (burpRes) {
        setBurp(burpRes);
      }
      setSelectedProfile(crs.playwright_profile ?? "");
      if (pw?.saved_states) {
        setSavedStates(pw.saved_states);
      }
      const p = crs.bounty_policy;
      if (p) {
        setProgramName(p.program_name || "");
        setInScopeDomains((p.in_scope_domains ?? []).join(", "));
        setOutOfScopeDomains((p.out_of_scope_domains ?? []).join(", "));
        setDisallowPrivateIPs(Boolean(p.disallow_private_ips));
        setEnforceRateLimit(Boolean(p.enforce_rate_limit));
        setMaxRps(String(p.max_requests_per_sec || 10));
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载 CRS 状态失败");
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
    const timer = setInterval(() => {
      void load();
    }, 6000);
    return () => clearInterval(timer);
  }, [load]);

  const handleBreakthrough = async () => {
    setBusyAction("breakthrough");
    try {
      const res = await api.taskCRSBreakthrough(taskId, {
        strategy: strategy || undefined,
        reason: "Manual operator OODA breakthrough from Task CRS Console",
      });
      toast.success(
        res.dispatched_intent_id ? `已派发破局意图 #${String(res.dispatched_intent_id)}` : "已触发 Blackboard 破局策略",
      );
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "触发破局失败");
    } finally {
      setBusyAction("");
    }
  };

  const handlePromote = async (goalId: string) => {
    setBusyAction(`promote:${goalId}`);
    try {
      const res = await api.taskCRSPromoteChain(taskId, goalId);
      toast.success(
        res.dispatched_intent_id
          ? `利用链已提升并派发意图 #${String(res.dispatched_intent_id)}`
          : "利用链已提升至 ExploitArchitect",
      );
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "提升利用链失败");
    } finally {
      setBusyAction("");
    }
  };

  const handleStopFuzz = async (sessionId: string) => {
    setBusyAction(`stop:${sessionId}`);
    try {
      await api.taskCRSStopFuzz(taskId, sessionId);
      toast.success(`已停止模糊测试守护进程 ${sessionId}`);
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "停止守护进程失败");
    } finally {
      setBusyAction("");
    }
  };

  const handleStopAPIFuzz = async (sessionId: string) => {
    setBusyAction(`stop-api:${sessionId}`);
    try {
      await api.taskCRSStopAPIFuzz(taskId, sessionId);
      toast.success(`已停止 API FuzzBrain 会话 ${sessionId}`);
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "停止 API FuzzBrain 失败");
    } finally {
      setBusyAction("");
    }
  };

  const handleSaveProfile = async (profileName: string) => {
    setBusyAction("playwright");
    try {
      const res = await api.taskSetPlaywrightProfile(taskId, profileName);
      setSelectedProfile(res.playwright_profile ?? "");
      toast.success(
        res.playwright_profile
          ? `已绑定登录态档案 "${res.playwright_profile}"（MCP / SPA / rscan 自动继承）`
          : "已清除本任务的 Playwright 登录态绑定",
      );
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "绑定登录态失败");
    } finally {
      setBusyAction("");
    }
  };

  const handleSyncBurpScope = async () => {
    setBusyAction("burp-sync");
    try {
      const res = await api.taskCRSBurpSyncScope(taskId);
      const applied = Boolean(res.applied_live);
      toast.success(
        applied
          ? `已同步 ${String(res.include_count ?? 0)} 条范围规则至 Burp Suite Pro`
          : "已生成 Burp Scope 配置（MCP 编辑未启用时请核对 Burp MCP 设置）",
      );
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "同步 Burp 作用域失败");
    } finally {
      setBusyAction("");
    }
  };

  const handleSaveBounty = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusyAction("bounty");
    try {
      const policy: CRSBountyPolicy = {
        program_name: programName.trim() || `Task-${taskId}`,
        in_scope_domains: splitCSV(inScopeDomains),
        in_scope_cidrs: data?.bounty_policy?.in_scope_cidrs ?? [],
        in_scope_ports: data?.bounty_policy?.in_scope_ports ?? [],
        out_of_scope_domains: splitCSV(outOfScopeDomains),
        out_of_scope_patterns: data?.bounty_policy?.out_of_scope_patterns ?? [],
        disallow_private_ips: disallowPrivateIPs,
        max_requests_per_sec: Number(maxRps) > 0 ? Number(maxRps) : 10,
        enforce_rate_limit: enforceRateLimit,
      };
      await api.taskUpdateBountyScope(taskId, policy);
      toast.success("已更新并持久化本任务的 Bounty RoE 范围策略");
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存 RoE 策略失败");
    } finally {
      setBusyAction("");
    }
  };

  if (loading && !data) {
    return <div className="py-12 text-center text-muted-foreground text-sm">正在加载 CRS 推演状态…</div>;
  }

  const primitives = data?.primitives ?? [];
  const bb = data?.blackboard;
  const rq = data?.recon_queues;
  const pwSummary = data?.patch_watch;
  const androidLab = data?.android_lab;
  const expModeMeta = data?.exploitation_mode ? getExploitationModeMeta(data.exploitation_mode) : null;
  const totalPrimitives = bb?.total_primitives ?? primitives.length;
  const primitivesByClass = bb?.primitives_by_class ?? bb?.primitive_summary ?? {};
  const recommendedSpecialists = bb?.recommended_specialists ?? [];
  const recentFailures = bb?.recent_failures ?? [];
  const adaptationDirectives = bb?.adaptation_directives ?? [];
  const hostIntelligence = bb?.host_intelligence ?? [];
  const winningBypasses = bb?.winning_bypasses ?? [];
  const readyChains = bb?.ready_chains ?? [];
  const incompleteChains = bb?.incomplete_chains ?? [];
  const crossDomainRecipes = bb?.cross_domain_recipes ?? [];
  const fuzzSessions = data?.fuzz_sessions ?? [];
  const apiFuzzSessions = data?.api_fuzz_sessions ?? [];
  const auditEvents = data?.bounty_audit ?? [];
  const stagnationPct = Math.round((bb?.stagnation?.stagnation_score ?? 0) * 100);

  return (
    <div className="space-y-6">
      {/* Summary KPIs */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card className="gap-1.5">
          <CardHeader className="pb-0">
            <CardDescription className="flex items-center gap-1.5">
              <BrainIcon className="size-3.5" /> OODA 当前阶段
            </CardDescription>
            <CardTitle className="font-semibold text-base">{data?.ooda?.current_state ?? "UNKNOWN"}</CardTitle>
          </CardHeader>
          <CardContent className="text-muted-foreground text-xs">
            建议专家: <Badge variant="outline">{data?.ooda?.target_specialist || "general"}</Badge>
          </CardContent>
        </Card>

        <Card className="gap-1.5">
          <CardHeader className="pb-0">
            <CardDescription className="flex items-center gap-1.5">
              <Link2Icon className="size-3.5" /> 能力原语 / 就绪利用链
            </CardDescription>
            <CardTitle className="text-2xl tabular-nums">
              {totalPrimitives} / {readyChains.length}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-muted-foreground text-xs">
            未满足链 {incompleteChains.length} 条 · 缺口 {(bb?.missing_requirements ?? []).length} 项
          </CardContent>
        </Card>

        <Card className="gap-1.5">
          <CardHeader className="pb-0">
            <CardDescription className="flex items-center gap-1.5">
              <ActivityIcon className="size-3.5" /> 探索停滞指数
            </CardDescription>
            <CardTitle className="text-2xl tabular-nums">{stagnationPct}%</CardTitle>
          </CardHeader>
          <CardContent className="space-y-1.5 text-muted-foreground text-xs">
            <Progress value={stagnationPct} className="h-1.5" />
            <span>连续停滞 {data?.blackboard?.stagnation?.consecutive_stagnant_rounds ?? 0} 轮</span>
          </CardContent>
        </Card>

        <Card className="gap-1.5">
          <CardHeader className="pb-0">
            <CardDescription className="flex items-center gap-1.5">
              <CpuIcon className="size-3.5" /> 活跃 Fuzzer / 沙箱
            </CardDescription>
            <CardTitle className="text-2xl tabular-nums">
              {fuzzSessions.filter((f) => f.is_running).length} / {data?.active_sandboxes ?? 0}
            </CardTitle>
          </CardHeader>
          <CardContent className="flex items-center justify-between text-muted-foreground text-xs">
            <span>守护进程共 {fuzzSessions.length} 个</span>
            <Button variant="ghost" size="icon" className="size-6" onClick={() => void load()} title="刷新">
              <RefreshCwIcon className="size-3.5" />
            </Button>
          </CardContent>
        </Card>
      </div>

      {/* OODA Blackboard Control + Playwright Auth Binding */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ZapIcon className="size-4 text-amber-500" />
              OODA 黑板态势与自主破局
            </CardTitle>
            <CardDescription>{data?.ooda?.reasoning}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="rounded-md border bg-muted/40 p-3 text-xs">
              <div className="font-medium text-foreground">系统推荐动作 / 专家调度</div>
              <div className="mt-1 text-muted-foreground">
                {bb?.recommended_next_action || bb?.stagnation?.suggested_pivot || data?.ooda?.suggested_goal}
              </div>
              {recommendedSpecialists.length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {recommendedSpecialists.map((sp, i) => (
                    <Badge key={`${sp.role}-${i}`} variant="secondary" title={sp.reason}>
                      P{sp.priority} · {sp.role} ({sp.target_vector})
                    </Badge>
                  ))}
                </div>
              )}
              {Object.keys(primitivesByClass).length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {Object.entries(primitivesByClass).map(([cls, cnt]) => (
                    <Badge key={cls} variant="outline" className="font-mono text-[10px]">
                      {cls}: {cnt}
                    </Badge>
                  ))}
                </div>
              )}
              {(expModeMeta || rq || pwSummary || androidLab?.enabled) && (
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {expModeMeta && (
                    <Badge variant={expModeMeta.badgeVariant} className="text-[10px]">
                      模态: {expModeMeta.shortLabel}
                    </Badge>
                  )}
                  {androidLab?.enabled && (
                    <Badge variant="secondary" className="font-mono text-[10px]">
                      Android AVD: {androidLab.serial || "ready"} ({androidLab.proxy_mode})
                    </Badge>
                  )}
                  {pwSummary && (pwSummary.unpatched_sbom_count > 0 || pwSummary.pending_patch_diffs > 0 || pwSummary.sources_enabled > 0) && (
                    <Badge variant={pwSummary.pending_patch_diffs > 0 || pwSummary.unpatched_sbom_count > 0 ? "destructive" : "outline"} className="font-mono text-[10px]">
                      PatchWatch: 源{pwSummary.sources_enabled}/{pwSummary.sources_total} · 未修SBOM {pwSummary.unpatched_sbom_count} · 待验证Diff {pwSummary.pending_patch_diffs}
                    </Badge>
                  )}
                  {rq && (rq.pending_endpoints > 0 || rq.pending_js_bundles > 0 || rq.pending_binaries > 0 || rq.pending_mobile_targets > 0 || rq.pending_cloud_surfaces > 0 || rq.pending_auth_artifacts > 0) && (
                    <Badge variant="outline" className="font-mono text-[10px]">
                      待测队列 EP:{rq.pending_endpoints} JS:{rq.pending_js_bundles} Bin:{rq.pending_binaries} APK:{rq.pending_mobile_targets} Cloud:{rq.pending_cloud_surfaces} Auth:{rq.pending_auth_artifacts}
                    </Badge>
                  )}
                </div>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <NativeSelect value={strategy} onChange={(e) => setStrategy(e.target.value)} className="min-w-0 flex-1">
                {BREAKTHROUGH_STRATEGIES.map((s) => (
                  <NativeSelectOption key={s.value} value={s.value}>
                    {s.label}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
              <Button size="sm" disabled={busyAction === "breakthrough"} onClick={() => void handleBreakthrough()}>
                <FlameIcon className="mr-1.5 size-3.5" />
                派发破局意图
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center justify-between text-base">
              <span className="flex items-center gap-2">
                <GlobeIcon className="size-4 text-emerald-500" />
                Playwright 登录态绑定
              </span>
              <Link
                href="/function/playwright"
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 font-normal text-primary text-xs hover:underline"
              >
                打开认证台 <ExternalLinkIcon className="size-3" />
              </Link>
            </CardTitle>
            <CardDescription>
              绑定已保存的 StorageState 登录态后，本任务的 Playwright MCP、SPA 爬虫与 rscan 将自动带认证态执行。
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <NativeSelect
                value={selectedProfile}
                onChange={(e) => setSelectedProfile(e.target.value)}
                className="min-w-0 flex-1"
              >
                <NativeSelectOption value="">未绑定（匿名会话）</NativeSelectOption>
                {savedStates.map((st) => (
                  <NativeSelectOption key={st.name} value={st.name}>
                    {st.name}（Cookie {st.cookie_count} · {st.domains?.[0] || "无域名"}）
                  </NativeSelectOption>
                ))}
              </NativeSelect>
              <Button
                size="sm"
                disabled={busyAction === "playwright"}
                onClick={() => void handleSaveProfile(selectedProfile)}
              >
                应用绑定
              </Button>
            </div>
            {data?.playwright_profile ? (
              <div className="text-muted-foreground text-xs">
                当前生效档案: <Badge variant="secondary">{data.playwright_profile}</Badge>
              </div>
            ) : null}
          </CardContent>
        </Card>
      </div>

      {/* FailureMemory & Adaptive Bypass Intelligence */}
      {(recentFailures.length > 0 ||
        adaptationDirectives.length > 0 ||
        hostIntelligence.length > 0 ||
        winningBypasses.length > 0) && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">FailureMemory 失败记忆与自适应绕过情报</CardTitle>
            <CardDescription>
              黑板实时聚合的 WAF/反制分类、历史失败约束、有效绕过组合与调度调整指令。
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4 text-xs">
            {adaptationDirectives.length > 0 && (
              <div className="space-y-1.5">
                <div className="font-medium">当前适应性指令 ({adaptationDirectives.length})</div>
                <ul className="list-disc space-y-1 pl-4 text-muted-foreground">
                  {adaptationDirectives.map((dir, i) => (
                    <li key={`${i}-${dir}`}>{dir}</li>
                  ))}
                </ul>
              </div>
            )}

            {winningBypasses.length > 0 && (
              <div className="space-y-1.5">
                <div className="font-medium">已验证有效绕过 ({winningBypasses.length})</div>
                <div className="grid gap-2 sm:grid-cols-2">
                  {winningBypasses.map((wb, i) => (
                    <div key={`${wb.host}-${i}`} className="rounded-md border border-emerald-500/30 bg-emerald-500/5 p-2.5">
                      <div className="flex items-center justify-between gap-2 font-mono font-medium">
                        <span className="truncate">{wb.host}</span>
                        <Badge variant="secondary" className="text-[10px]">
                          命中 {wb.hits} · {Math.round(wb.confidence * 100)}%
                        </Badge>
                      </div>
                      <div className="mt-1 text-muted-foreground">
                        {[wb.waf_vendor, wb.technique, wb.encoding, wb.header_trick, wb.proxy_node]
                          .filter(Boolean)
                          .join(" · ") || "已验证绕过策略"}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {recentFailures.length > 0 && (
              <div className="space-y-1.5">
                <div className="font-medium">最近失败分类 ({recentFailures.length})</div>
                <div className="space-y-1.5">
                  {recentFailures.map((rf, i) => (
                    <div key={`${rf.class}-${i}`} className="rounded-md border p-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge variant="destructive" className="text-[10px]">{rf.class}</Badge>
                        {rf.waf_vendor && <Badge variant="outline" className="text-[10px]">WAF: {rf.waf_vendor}</Badge>}
                        {rf.retry_after_sec ? <span className="text-muted-foreground">退避 {rf.retry_after_sec}s</span> : null}
                      </div>
                      {rf.directive && <p className="mt-1 text-muted-foreground">{rf.directive}</p>}
                      {rf.pivots && rf.pivots.length > 0 && (
                        <p className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                          建议转向: {rf.pivots.join(", ")}
                        </p>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {hostIntelligence.length > 0 && (
              <div className="space-y-1.5">
                <div className="font-medium">主机维度的失败与对抗档案 ({hostIntelligence.length})</div>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>主机 / 端点</TableHead>
                      <TableHead>失败类型</TableHead>
                      <TableHead>尝试 / 连阻</TableHead>
                      <TableHead>最新指令</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {hostIntelligence.map((hi, i) => (
                      <TableRow key={`${hi.host}-${hi.failure_class}-${i}`}>
                        <TableCell className="font-mono text-xs">
                          {hi.host}
                          {hi.endpoint_pattern ? ` (${hi.endpoint_pattern})` : ""}
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline" className="text-[10px]">{hi.failure_class}</Badge>
                        </TableCell>
                        <TableCell className="tabular-nums text-xs">
                          {hi.attempts} / {hi.consecutive_blocks}
                        </TableCell>
                        <TableCell className="max-w-xs truncate text-xs text-muted-foreground" title={hi.last_directive || hi.last_error_sample}>
                          {hi.last_directive || hi.last_error_sample || "—"}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* Ready Chains & Primitive Graph Table */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">可武器化利用链与能力原语图谱</CardTitle>
          <CardDescription>
            持久化存储于 PostgreSQL <code>task_primitives</code> 并实时同步至 OODA 黑板。
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {readyChains.length > 0 ? (
            <div className="space-y-2">
              {readyChains.map((c) => (
                <div
                  key={c.goal_primitive.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/5 p-3"
                >
                  <div className="space-y-0.5 text-xs">
                    <div className="flex items-center gap-2 font-medium">
                      <Badge variant="default">{c.goal_primitive.class}</Badge>
                      <span>{c.goal_primitive.name}</span>
                      <span className="text-muted-foreground">({c.total_steps} 步就绪)</span>
                    </div>
                    <div className="text-muted-foreground">
                      前驱链: {c.steps?.map((s) => s.name).join(" → ") || "直达目标"}
                    </div>
                  </div>
                  <Button
                    size="sm"
                    disabled={busyAction === `promote:${c.goal_primitive.id}`}
                    onClick={() => void handlePromote(c.goal_primitive.id)}
                  >
                    提升并派发 PoV 武器化
                  </Button>
                </div>
              ))}
            </div>
          ) : null}

          {crossDomainRecipes.length > 0 && (
            <div className="space-y-2">
              <div className="font-medium text-xs text-muted-foreground">跨域协同攻击链蓝图 ({crossDomainRecipes.length})</div>
              <div className="grid gap-2 md:grid-cols-3">
                {crossDomainRecipes.map((rec) => (
                  <div key={rec.id} className="rounded-md border bg-muted/30 p-2.5 text-xs">
                    <div className="font-medium">{rec.title}</div>
                    <div className="mt-1 flex flex-wrap gap-1">
                      {rec.trigger_cues.slice(0, 5).map((cue) => (
                        <Badge key={cue} variant="outline" className="px-1 py-0 font-mono text-[10px]">
                          {cue}
                        </Badge>
                      ))}
                    </div>
                    <ol className="mt-1.5 list-inside list-decimal space-y-0.5 text-[11px] text-muted-foreground">
                      {rec.stages.map((st, idx) => (
                        <li key={idx} className="truncate" title={st}>
                          {st}
                        </li>
                      ))}
                    </ol>
                  </div>
                ))}
              </div>
            </div>
          )}

          {primitives.length === 0 ? (
            <div className="py-6 text-center text-muted-foreground text-xs">
              当前任务尚未登记利用原语（Worker 调用 <code>record_primitive</code> / CPG / Fuzz 后会实时出现）。
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>ID</TableHead>
                  <TableHead>类别</TableHead>
                  <TableHead>名称</TableHead>
                  <TableHead>置信度</TableHead>
                  <TableHead>产出能力</TableHead>
                  <TableHead>前置依赖</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {primitives.map((p) => (
                  <TableRow key={p.id}>
                    <TableCell className="font-mono text-xs">{p.id}</TableCell>
                    <TableCell>
                      <Badge variant="outline">{p.class}</Badge>
                    </TableCell>
                    <TableCell className="max-w-xs truncate font-medium text-xs" title={p.name}>
                      {p.name}
                    </TableCell>
                    <TableCell>
                      <Badge variant={p.confidence === "verified" ? "default" : "secondary"}>{p.confidence}</Badge>
                    </TableCell>
                    <TableCell className="text-muted-foreground text-xs">
                      {(p.yields ?? []).map((y) => `${y.type}:${y.key}`).join(", ") || "—"}
                    </TableCell>
                    <TableCell className="text-muted-foreground text-xs">
                      {(p.requires ?? []).map((r) => `${r.type}:${r.key}`).join(", ") || "无"}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* Active Fuzz Daemons */}
      {fuzzSessions.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">持续模糊测试守护进程</CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>会话 ID</TableHead>
                  <TableHead>引擎</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>边 / 特征覆盖</TableHead>
                  <TableHead>速度</TableHead>
                  <TableHead>崩溃</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {fuzzSessions.map((fs) => (
                  <TableRow key={fs.session_id}>
                    <TableCell className="font-mono text-xs">{fs.session_id}</TableCell>
                    <TableCell className="text-xs">{fs.engine}</TableCell>
                    <TableCell>
                      <Badge variant={fs.is_running ? "default" : "secondary"}>
                        {fs.is_running ? "运行中" : "已停止"}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-xs tabular-nums">
                      {fs.edge_coverage} / {fs.feature_coverage}
                    </TableCell>
                    <TableCell className="text-xs tabular-nums">{fs.execs_per_sec}/s</TableCell>
                    <TableCell className="text-xs tabular-nums">{fs.crashes_found}</TableCell>
                    <TableCell className="text-right">
                      {fs.is_running ? (
                        <Button
                          size="xs"
                          variant="destructive"
                          disabled={busyAction === `stop:${fs.session_id}`}
                          onClick={() => void handleStopFuzz(fs.session_id)}
                        >
                          <SquareIcon className="mr-1 size-3" /> 停止
                        </Button>
                      ) : null}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      ) : null}

      {/* Active API FuzzBrain Daemons */}
      {apiFuzzSessions.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">API FuzzBrain 状态机模糊测试</CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>会话 ID</TableHead>
                  <TableHead>目标 Base URL</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>端点覆盖 / 唯一形状</TableHead>
                  <TableHead>RPS / 总请求</TableHead>
                  <TableHead>异常数</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {apiFuzzSessions.map((af) => (
                  <TableRow key={af.session_id}>
                    <TableCell className="font-mono text-xs">{af.session_id}</TableCell>
                    <TableCell className="max-w-xs truncate font-mono text-xs" title={af.base_url}>
                      {af.base_url}
                    </TableCell>
                    <TableCell>
                      <Badge variant={af.is_running ? "default" : "secondary"}>
                        {af.is_running ? "运行中" : af.status || "已停止"}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-xs tabular-nums">
                      {af.endpoints_tested}/{af.endpoints_total} · {af.unique_shapes}
                    </TableCell>
                    <TableCell className="text-xs tabular-nums">
                      {af.rps.toFixed(1)}/s · {af.total_requests}
                    </TableCell>
                    <TableCell className="text-xs tabular-nums">{af.anomalies_found}</TableCell>
                    <TableCell className="text-right">
                      {af.is_running ? (
                        <Button
                          size="xs"
                          variant="destructive"
                          disabled={busyAction === `stop-api:${af.session_id}`}
                          onClick={() => void handleStopAPIFuzz(af.session_id)}
                        >
                          <SquareIcon className="mr-1 size-3" /> 停止
                        </Button>
                      ) : null}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      ) : null}

      {/* Burp Suite Pro v2026 Integration */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheckIcon className="size-4 text-orange-500" />
            Burp Suite Pro 联动与授权作用域同步
            <Link
              href="/system/settings"
              className="ml-auto inline-flex items-center gap-1 font-normal text-xs text-muted-foreground underline hover:text-foreground"
            >
              全局 Burp/Vault 设置 <ExternalLinkIcon className="size-3" />
            </Link>
          </CardTitle>
          <CardDescription>
            监控宿主机 Burp Proxy (:8080)、REST API (:1337) 与 Official Burp MCP (:9876) 实时通道、15s 后台 Collaborator/Issues 自动轮询及三通道 Failover 进度。
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={burp?.proxy?.listening ? "default" : "secondary"}>
              Proxy {burp?.proxy?.listening ? "在线" : "离线"}
            </Badge>
            <Badge variant={burp?.rest_api?.reachable ? "default" : "secondary"}>
              REST API {burp?.rest_api?.reachable ? "在线" : "离线"}
            </Badge>
            <Badge variant={burp?.official_burp_mcp?.reachable ? "default" : "secondary"}>
              Official MCP {burp?.official_burp_mcp?.reachable ? `在线 (${burp?.v2026_mcp_readiness?.tool_count ?? 0} tools)` : "离线"}
            </Badge>
            <Badge variant={burp?.v2026_mcp_readiness?.history_access_ready ? "default" : "outline"}>
              History 读取 {burp?.v2026_mcp_readiness?.history_access_ready ? "就绪" : "待授权"}
            </Badge>
            <Badge variant="outline">BChecks: {burp?.bchecks_count ?? 0}</Badge>
            <Badge variant="outline">Organizer 队列: {burp?.organizer_queue_count ?? 0}</Badge>
            <div className="ml-auto flex gap-2">
              <Button size="sm" variant="outline" onClick={() => void load()}>
                <RefreshCwIcon className="mr-1.5 size-3.5" /> 刷新状态
              </Button>
              <Button
                size="sm"
                variant="secondary"
                disabled={busyAction === "burp-sync"}
                onClick={() => void handleSyncBurpScope()}
              >
                <ShieldCheckIcon className="mr-1.5 size-3.5" /> 同步作用域 → Burp
              </Button>
            </div>
          </div>

          {(burp?.tracked_scan_tasks ?? []).length > 0 ? (
            <div className="rounded-md border p-2.5 text-xs">
              <div className="mb-1.5 font-medium">已派发 Burp 扫描任务 ({burp?.tracked_scan_tasks?.length})</div>
              <div className="space-y-1">
                {burp?.tracked_scan_tasks?.slice(-5).map((st) => (
                  <div key={st.task_id} className="flex items-center justify-between gap-2 font-mono text-[11px]">
                    <span className="truncate">{st.target_url || st.task_id}</span>
                    <Badge variant="outline">{st.scan_config || "balanced"}</Badge>
                  </div>
                ))}
              </div>
            </div>
          ) : null}

          {(!burp?.official_burp_mcp?.reachable || !burp?.v2026_mcp_readiness?.history_access_ready) &&
          (burp?.v2026_mcp_readiness?.burp_mcp_tab_recommendations ?? []).length > 0 ? (
            <div className="rounded-md bg-muted/50 p-2.5 text-muted-foreground text-xs">
              <div className="mb-1 font-medium text-foreground">Burp MCP 就绪建议:</div>
              <ul className="list-disc space-y-0.5 pl-4">
                {burp?.v2026_mcp_readiness?.burp_mcp_tab_recommendations?.map((tip) => (
                  <li key={tip}>{tip}</li>
                ))}
              </ul>
            </div>
          ) : null}
        </CardContent>
      </Card>

      {/* Task-Scoped Bounty RoE Policy */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheckIcon className="size-4 text-blue-500" />
            任务级 Bug Bounty RoE 合规策略与审计
          </CardTitle>
          <CardDescription>严格隔离至当前任务，防止多任务并发时串用越界策略。</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <form onSubmit={handleSaveBounty} className="grid gap-3 md:grid-cols-2">
            <div className="space-y-1.5">
              <Label className="text-xs">项目名称 (Program)</Label>
              <Input
                value={programName}
                onChange={(e) => setProgramName(e.target.value)}
                placeholder="DefaultProgram"
              />
            </div>
            <div className="space-y-1.5">
              <Label className="text-xs">速率上限 (req/s)</Label>
              <Input value={maxRps} onChange={(e) => setMaxRps(e.target.value)} type="number" min="1" step="0.5" />
            </div>
            <div className="space-y-1.5">
              <Label className="text-xs">允许域名 (逗号分隔)</Label>
              <Input
                value={inScopeDomains}
                onChange={(e) => setInScopeDomains(e.target.value)}
                placeholder="*.example.com, api.example.com"
              />
            </div>
            <div className="space-y-1.5">
              <Label className="text-xs">显式排除域名 (Out of Scope)</Label>
              <Input
                value={outOfScopeDomains}
                onChange={(e) => setOutOfScopeDomains(e.target.value)}
                placeholder="payments.example.com"
              />
            </div>
            <div className="flex flex-wrap items-center gap-6 md:col-span-2">
              <div className="flex items-center gap-2 text-xs">
                <Switch
                  id="crs-disallow-private"
                  checked={disallowPrivateIPs}
                  onCheckedChange={setDisallowPrivateIPs}
                />
                <Label htmlFor="crs-disallow-private" className="cursor-pointer font-normal text-xs">
                  拦截 RFC1918 私网 / 云元数据 IP
                </Label>
              </div>
              <div className="flex items-center gap-2 text-xs">
                <Switch id="crs-enforce-rps" checked={enforceRateLimit} onCheckedChange={setEnforceRateLimit} />
                <Label htmlFor="crs-enforce-rps" className="cursor-pointer font-normal text-xs">
                  启用令牌桶速率限制
                </Label>
              </div>
              <Button type="submit" size="sm" disabled={busyAction === "bounty"} className="ml-auto">
                保存任务 RoE
              </Button>
            </div>
          </form>

          {auditEvents.length > 0 ? (
            <div className="rounded-md border p-3">
              <div className="mb-2 font-medium text-xs">最近 RoE 目标校验审计 ({auditEvents.length} 条)</div>
              <div className="max-h-40 space-y-1 overflow-y-auto font-mono text-[11px]">
                {auditEvents.slice(-10).map((ev) => (
                  <div
                    key={`${ev.timestamp}-${ev.target}-${ev.allowed ? "allow" : "deny"}`}
                    className="flex items-center justify-between gap-2"
                  >
                    <span className="truncate">{ev.target}</span>
                    <Badge variant={ev.allowed ? "secondary" : "destructive"} className="shrink-0 text-[10px]">
                      {ev.allowed ? "ALLOW" : "DENY"}
                    </Badge>
                  </div>
                ))}
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}
