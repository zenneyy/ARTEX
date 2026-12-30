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
import { usePollingInterval } from "@/hooks/use-polling-interval";
import { api } from "@/lib/api";
import { getExploitationModeMeta } from "@/lib/exploitation-mode";
import type { CRSBountyPolicy, CRSBurpStatus, PlaywrightSavedState, TaskCRSOverview } from "@/lib/types";

function splitCSV(text: string): string[] {
  return text
    .split(/[,\n]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function withUniqueKeys<T>(items: T[], getBaseKey: (item: T) => string): Array<{ item: T; key: string }> {
  const counts = new Map<string, number>();
  return items.map((item) => {
    const base = getBaseKey(item);
    const n = (counts.get(base) ?? 0) + 1;
    counts.set(base, n);
    return { item, key: n === 1 ? base : `${base}#${n}` };
  });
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
  const [fuzzSeedInput, setFuzzSeedInput] = React.useState("");
  const [apiFuzzSeedInput, setApiFuzzSeedInput] = React.useState("");
  const [showAllAudit, setShowAllAudit] = React.useState(false);

  // Bounty RoE form state
  const [programName, setProgramName] = React.useState("");
  const [inScopeDomains, setInScopeDomains] = React.useState("*");
  const [inScopeCidrs, setInScopeCidrs] = React.useState("");
  const [inScopePorts, setInScopePorts] = React.useState("");
  const [outOfScopeDomains, setOutOfScopeDomains] = React.useState("");
  const [outOfScopePatterns, setOutOfScopePatterns] = React.useState("");
  const [disallowPrivateIPs, setDisallowPrivateIPs] = React.useState(true);
  const [allowPrivateLab, setAllowPrivateLab] = React.useState(false);
  const [strictDNS, setStrictDNS] = React.useState(true);
  const [enforceRateLimit, setEnforceRateLimit] = React.useState(false);
  const [maxRps, setMaxRps] = React.useState("10");

  const loadBurpStatus = React.useCallback(async () => {
    try {
      const burpRes = await api.taskCRSBurpStatus(taskId);
      setBurp(burpRes);
    } catch {
      // Keep previous probe result on transient errors
    }
  }, [taskId]);

  const load = React.useCallback(async () => {
    try {
      const [crs, pw] = await Promise.all([api.taskCRS(taskId), api.playwrightList().catch(() => null)]);
      setData(crs);
      setSelectedProfile(crs.playwright_profile ?? "");
      if (pw?.saved_states) {
        setSavedStates(pw.saved_states);
      }
      const p = crs.bounty_policy as
        | (CRSBountyPolicy & { allow_private_lab?: boolean; strict_dns?: boolean })
        | undefined;
      if (p) {
        const disallowPriv = Boolean(p.disallow_private_ips);
        const allowLab = typeof p.allow_private_lab === "boolean" ? p.allow_private_lab : !disallowPriv;
        const strictDnsVal = typeof p.strict_dns === "boolean" ? p.strict_dns : !allowLab;
        setProgramName(p.program_name || "");
        setInScopeDomains((p.in_scope_domains ?? []).join(", "));
        setInScopeCidrs((p.in_scope_cidrs ?? []).join(", "));
        setInScopePorts((p.in_scope_ports ?? []).join(", "));
        setOutOfScopeDomains((p.out_of_scope_domains ?? []).join(", "));
        setOutOfScopePatterns((p.out_of_scope_patterns ?? []).join(", "));
        setDisallowPrivateIPs(disallowPriv);
        setAllowPrivateLab(allowLab);
        setStrictDNS(strictDnsVal);
        setEnforceRateLimit(Boolean(p.enforce_rate_limit));
        setMaxRps(String(p.max_requests_per_sec ?? 10));
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载 CRS 状态失败");
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void loadBurpStatus();
  }, [loadBurpStatus]);

  usePollingInterval(load, 6000, { immediate: true });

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

  const handleStartFuzz = async (kind: "grammar" | "api", seed?: string) => {
    const cleanSeed = (seed ?? "").trim();
    let actionKey = kind === "grammar" ? "start-fuzz" : "start-api-fuzz";
    if (cleanSeed) actionKey = kind === "grammar" ? "seed-fuzz" : "seed-api-fuzz";
    setBusyAction(actionKey);
    try {
      if (cleanSeed) {
        await api.addGoal(
          taskId,
          kind === "grammar"
            ? `Inject binary/grammar fuzz seed & corpus target: ${cleanSeed}`
            : `Inject API FuzzBrain seed/endpoint target: ${cleanSeed}`,
        );
      }
      const res = await api.taskCRSBreakthrough(taskId, {
        strategy: kind === "grammar" ? "pivot_to_grammar_fuzzing" : "pivot_to_api_fuzzbrain",
        reason: cleanSeed
          ? `Operator ${kind} seed injection: ${cleanSeed}`
          : `Operator manual ${kind} fuzzing launch from Task CRS Console`,
      });
      toast.success(
        res.dispatched_intent_id
          ? `已派发${kind === "grammar" ? "语法模糊测试" : "API FuzzBrain"}意图 #${String(res.dispatched_intent_id)}`
          : `已触发${kind === "grammar" ? "语法模糊测试" : "API FuzzBrain"}`,
      );
      if (cleanSeed) {
        if (kind === "grammar") setFuzzSeedInput("");
        else setApiFuzzSeedInput("");
      }
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "启动模糊测试失败");
    } finally {
      setBusyAction("");
    }
  };

  const handleSaveBounty = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusyAction("bounty");
    try {
      const parsedRps = maxRps.trim() === "" ? 10 : Number(maxRps);
      const parsedPorts = splitCSV(inScopePorts)
        .map((p) => Number(p))
        .filter((p) => Number.isInteger(p) && p > 0 && p <= 65535);
      const policy: CRSBountyPolicy & { allow_private_lab: boolean; strict_dns: boolean } = {
        program_name: programName.trim() || `Task-${taskId}`,
        in_scope_domains: splitCSV(inScopeDomains),
        in_scope_cidrs: splitCSV(inScopeCidrs),
        in_scope_ports: parsedPorts,
        out_of_scope_domains: splitCSV(outOfScopeDomains),
        out_of_scope_patterns: splitCSV(outOfScopePatterns),
        disallow_private_ips: disallowPrivateIPs,
        allow_private_lab: allowPrivateLab,
        strict_dns: strictDNS,
        max_requests_per_sec: Number.isFinite(parsedRps) && parsedRps >= 0 ? parsedRps : 10,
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
  const missingRequirements = bb?.missing_requirements ?? [];
  const availableSpecialists = data?.available_specialists ?? [];
  const crossDomainRecipes = bb?.cross_domain_recipes ?? [];
  const fuzzSessions = data?.fuzz_sessions ?? [];
  const apiFuzzSessions = data?.api_fuzz_sessions ?? [];
  const auditEvents = data?.bounty_audit ?? [];
  const stagnationPct = Math.round((bb?.stagnation?.stagnation_score ?? 0) * 100);
  const oodaState = (data?.ooda?.current_state ?? "").toUpperCase();
  let activeStageIndex = 0;
  if (oodaState.includes("WEAPON") || readyChains.length > 0) {
    activeStageIndex = 3;
  } else if (oodaState.includes("DECIDE") || oodaState.includes("PIVOT") || recommendedSpecialists.length > 0) {
    activeStageIndex = 2;
  } else if (oodaState.includes("ORIENT") || totalPrimitives > 0) {
    activeStageIndex = 1;
  }
  const oodaStages = [
    { key: "observe", label: "Stage 1 · Observe", desc: "资产/原语/流量采集" },
    { key: "orient", label: "Stage 2 · Orient", desc: "图谱与失败记忆研判" },
    { key: "decide", label: "Stage 3 · Decide", desc: "专家调度与破局决策" },
    { key: "weaponize", label: "Stage 4 · Weaponize", desc: "利用链提升与 PoV 验证" },
  ] as const;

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

      {/* 4-Stage OODA Pipeline + Registered Specialists */}
      <Card>
        <CardContent className="space-y-3 py-3">
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
            {oodaStages.map((stage, idx) => {
              const reached = idx <= activeStageIndex;
              const current = idx === activeStageIndex;
              let stageCardClass = "bg-muted/20 text-muted-foreground";
              if (current) stageCardClass = "border-primary bg-primary/10";
              else if (reached) stageCardClass = "border-emerald-500/30 bg-emerald-500/5";
              return (
                <div key={stage.key} className={`rounded-md border px-3 py-2 text-xs ${stageCardClass}`}>
                  <div className="flex items-center justify-between gap-2 font-medium">
                    <span>{stage.label}</span>
                    {current && (
                      <Badge variant="default" className="text-[10px]">
                        当前
                      </Badge>
                    )}
                    {!current && reached && (
                      <Badge variant="secondary" className="text-[10px]">
                        就绪
                      </Badge>
                    )}
                  </div>
                  <div className="mt-0.5 text-[11px] text-muted-foreground">{stage.desc}</div>
                </div>
              );
            })}
          </div>
          {availableSpecialists.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              <span className="text-muted-foreground">可用专家通道:</span>
              {availableSpecialists.map((sp) => (
                <Badge key={`${sp.role}-${sp.agent_key}`} variant="outline" className="font-mono text-[10px]">
                  {sp.display_name || sp.role} ({sp.agent_key})
                </Badge>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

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
                  {withUniqueKeys(recommendedSpecialists, (sp) => `${sp.role}-${sp.target_vector}`).map(
                    ({ item: sp, key }) => (
                      <Badge key={key} variant="secondary" title={sp.reason}>
                        P{sp.priority} · {sp.role} ({sp.target_vector})
                      </Badge>
                    ),
                  )}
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
                  {pwSummary &&
                    (pwSummary.unpatched_sbom_count > 0 ||
                      pwSummary.pending_patch_diffs > 0 ||
                      pwSummary.sources_enabled > 0) && (
                      <Badge
                        variant={
                          pwSummary.pending_patch_diffs > 0 || pwSummary.unpatched_sbom_count > 0
                            ? "destructive"
                            : "outline"
                        }
                        className="font-mono text-[10px]"
                      >
                        PatchWatch: 源{pwSummary.sources_enabled}/{pwSummary.sources_total} · 未修SBOM{" "}
                        {pwSummary.unpatched_sbom_count} · 待验证Diff {pwSummary.pending_patch_diffs}
                      </Badge>
                    )}
                  {rq &&
                    (() => {
                      const binSeeds = rq.pending_binary_seeds ?? 0;
                      const binTargets = rq.pending_binary_targets ?? rq.pending_binaries ?? 0;
                      const httpSeeds = rq.pending_http_seeds ?? 0;
                      const jsBundles = rq.pending_js_bundles ?? 0;
                      const authCount = rq.auth_artifacts ?? rq.pending_auth_artifacts ?? 0;
                      const techCount = rq.tech_fingerprints ?? 0;
                      const extCount = rq.pending_extension_targets ?? 0;
                      const hasAny =
                        rq.pending_endpoints > 0 ||
                        httpSeeds > 0 ||
                        jsBundles > 0 ||
                        binSeeds > 0 ||
                        binTargets > 0 ||
                        rq.pending_mobile_targets > 0 ||
                        extCount > 0 ||
                        rq.pending_cloud_surfaces > 0 ||
                        authCount > 0 ||
                        techCount > 0;
                      if (!hasAny) return null;
                      return (
                        <Badge variant="outline" className="font-mono text-[10px]">
                          待测队列 EP:{rq.pending_endpoints}
                          {httpSeeds > 0 ? ` HTTP:${httpSeeds}` : ""}
                          {jsBundles > 0 ? ` JS:${jsBundles}` : ""} Bin:{binTargets}
                          {binSeeds > 0 ? `(${binSeeds})` : ""} APK:{rq.pending_mobile_targets}
                          {extCount > 0 ? ` Ext:${extCount}` : ""} Cloud:{rq.pending_cloud_surfaces} Auth:{authCount}
                          {techCount > 0 ? ` Tech:${techCount}` : ""}
                        </Badge>
                      );
                    })()}
                </div>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <NativeSelect value={strategy} onChange={(e) => setStrategy(e.target.value)} className="min-w-0 flex-1">
                <NativeSelectOption value="">自动选择（按 Blackboard 推荐）</NativeSelectOption>
                {(data?.available_strategies ?? []).map((s) => (
                  <NativeSelectOption key={s.key} value={s.key}>
                    {s.label} ({s.specialist || s.category || "auto"})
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
            <CardDescription>黑板实时聚合的 WAF/反制分类、历史失败约束、有效绕过组合与调度调整指令。</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4 text-xs">
            {adaptationDirectives.length > 0 && (
              <div className="space-y-1.5">
                <div className="font-medium">当前适应性指令 ({adaptationDirectives.length})</div>
                <ul className="list-disc space-y-1 pl-4 text-muted-foreground">
                  {withUniqueKeys(adaptationDirectives, (dir) => dir).map(({ item: dir, key }) => (
                    <li key={key}>{dir}</li>
                  ))}
                </ul>
              </div>
            )}

            {winningBypasses.length > 0 && (
              <div className="space-y-1.5">
                <div className="font-medium">已验证有效绕过 ({winningBypasses.length})</div>
                <div className="grid gap-2 sm:grid-cols-2">
                  {withUniqueKeys(winningBypasses, (wb) => `${wb.host}-${wb.technique ?? ""}`).map(
                    ({ item: wb, key }) => (
                      <div key={key} className="rounded-md border border-emerald-500/30 bg-emerald-500/5 p-2.5">
                        <div className="flex items-center justify-between gap-2 font-medium font-mono">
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
                    ),
                  )}
                </div>
              </div>
            )}

            {recentFailures.length > 0 && (
              <div className="space-y-1.5">
                <div className="font-medium">最近失败分类 ({recentFailures.length})</div>
                <div className="space-y-1.5">
                  {withUniqueKeys(recentFailures, (rf) => `${rf.class}-${rf.waf_vendor ?? ""}`).map(
                    ({ item: rf, key }) => (
                      <div key={key} className="rounded-md border p-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge variant="destructive" className="text-[10px]">
                            {rf.class}
                          </Badge>
                          {rf.waf_vendor && (
                            <Badge variant="outline" className="text-[10px]">
                              WAF: {rf.waf_vendor}
                            </Badge>
                          )}
                          {rf.retry_after_sec ? (
                            <span className="text-muted-foreground">退避 {rf.retry_after_sec}s</span>
                          ) : null}
                        </div>
                        {rf.directive && <p className="mt-1 text-muted-foreground">{rf.directive}</p>}
                        {rf.pivots && rf.pivots.length > 0 && (
                          <p className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                            建议转向: {rf.pivots.join(", ")}
                          </p>
                        )}
                      </div>
                    ),
                  )}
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
                    {withUniqueKeys(
                      hostIntelligence,
                      (hi) => `${hi.host}-${hi.failure_class}-${hi.endpoint_pattern ?? ""}`,
                    ).map(({ item: hi, key }) => (
                      <TableRow key={key}>
                        <TableCell className="font-mono text-xs">
                          {hi.host}
                          {hi.endpoint_pattern ? ` (${hi.endpoint_pattern})` : ""}
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline" className="text-[10px]">
                            {hi.failure_class}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-xs tabular-nums">
                          {hi.attempts} / {hi.consecutive_blocks}
                        </TableCell>
                        <TableCell
                          className="max-w-xs truncate text-muted-foreground text-xs"
                          title={hi.last_directive || hi.last_error_sample}
                        >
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

          {incompleteChains.length > 0 || missingRequirements.length > 0 ? (
            <div className="space-y-2 rounded-md border border-amber-500/30 bg-amber-500/5 p-3 text-xs">
              <div className="font-medium text-amber-700 dark:text-amber-300">
                未满足利用链 ({incompleteChains.length}) 与缺失前置条件 ({missingRequirements.length})
              </div>
              {missingRequirements.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {withUniqueKeys(missingRequirements, (req) => req).map(({ item: req, key }) => (
                    <Badge key={key} variant="outline" className="font-mono text-[10px]">
                      缺口: {req}
                    </Badge>
                  ))}
                </div>
              )}
              {incompleteChains.length > 0 && (
                <div className="space-y-1.5">
                  {incompleteChains.map((ic) => (
                    <div key={ic.goal_primitive.id} className="rounded border bg-background/70 p-2">
                      <div className="flex flex-wrap items-center gap-2 font-medium">
                        <Badge variant="outline">{ic.goal_primitive.class}</Badge>
                        <span>{ic.goal_primitive.name}</span>
                        <span className="text-muted-foreground">
                          ({ic.satisfied_steps.length} 步已满足，缺 {ic.unsatisfied_requirements.length} 项)
                        </span>
                      </div>
                      {ic.satisfied_steps && ic.satisfied_steps.length > 0 && (
                        <div className="mt-1 text-[11px] text-muted-foreground">
                          已有步骤: {ic.satisfied_steps.map((s) => s.name).join(" → ")}
                        </div>
                      )}
                      {ic.unsatisfied_requirements && ic.unsatisfied_requirements.length > 0 && (
                        <div className="mt-1 flex flex-wrap gap-1">
                          {withUniqueKeys(ic.unsatisfied_requirements, (mr) => `${mr.type}-${mr.key}`).map(
                            ({ item: mr, key }) => (
                              <Badge key={key} variant="secondary" className="font-mono text-[10px]">
                                缺: {mr.type}:{mr.key}
                              </Badge>
                            ),
                          )}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          ) : null}

          {crossDomainRecipes.length > 0 && (
            <div className="space-y-2">
              <div className="font-medium text-muted-foreground text-xs">
                跨域协同攻击链蓝图 ({crossDomainRecipes.length})
              </div>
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
                      {withUniqueKeys(rec.stages, (st) => st).map(({ item: st, key }) => (
                        <li key={key} className="truncate" title={st}>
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
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
          <CardTitle className="text-base">持续模糊测试守护进程 ({fuzzSessions.length})</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <Input
              value={fuzzSeedInput}
              onChange={(e) => setFuzzSeedInput(e.target.value)}
              placeholder="注入种子/目标路径 (可选)"
              className="h-7 w-52 font-mono text-xs"
            />
            <Button
              size="xs"
              variant="outline"
              disabled={busyAction === "seed-fuzz" || !fuzzSeedInput.trim()}
              onClick={() => void handleStartFuzz("grammar", fuzzSeedInput)}
            >
              注入种子并启动
            </Button>
            <Button size="xs" disabled={busyAction === "start-fuzz"} onClick={() => void handleStartFuzz("grammar")}>
              <FlameIcon className="mr-1 size-3" /> 启动 Grammar Fuzz
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {fuzzSessions.length === 0 ? (
            <p className="text-muted-foreground text-xs">当前暂无运行中的二进制/语法 Fuzz 会话，可点击上方按钮派发。</p>
          ) : (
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
          )}
        </CardContent>
      </Card>

      {/* Active API FuzzBrain Daemons */}
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
          <CardTitle className="text-base">API FuzzBrain 状态机模糊测试 ({apiFuzzSessions.length})</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <Input
              value={apiFuzzSeedInput}
              onChange={(e) => setApiFuzzSeedInput(e.target.value)}
              placeholder="注入端点 URL / Schema 种子 (可选)"
              className="h-7 w-56 font-mono text-xs"
            />
            <Button
              size="xs"
              variant="outline"
              disabled={busyAction === "seed-api-fuzz" || !apiFuzzSeedInput.trim()}
              onClick={() => void handleStartFuzz("api", apiFuzzSeedInput)}
            >
              注入种子并启动
            </Button>
            <Button size="xs" disabled={busyAction === "start-api-fuzz"} onClick={() => void handleStartFuzz("api")}>
              <ZapIcon className="mr-1 size-3" /> 启动 API FuzzBrain
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {apiFuzzSessions.length === 0 ? (
            <p className="text-muted-foreground text-xs">当前暂无 API FuzzBrain 会话，可点击上方按钮启动状态机探测。</p>
          ) : (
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
          )}
        </CardContent>
      </Card>

      {/* Burp Suite Pro v2026 Integration */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheckIcon className="size-4 text-orange-500" />
            Burp Suite Pro 联动与授权作用域同步
            <Link
              href="/system/settings"
              className="ml-auto inline-flex items-center gap-1 font-normal text-muted-foreground text-xs underline hover:text-foreground"
            >
              全局 Burp/Vault 设置 <ExternalLinkIcon className="size-3" />
            </Link>
          </CardTitle>
          <CardDescription>
            监控宿主机 Burp Proxy (:8080)、REST API (:1337) 与 Official Burp MCP (:9876) 实时通道、15s 后台
            Collaborator/Issues 自动轮询及三通道 Failover 进度。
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
              Official MCP{" "}
              {burp?.official_burp_mcp?.reachable
                ? `在线 (${burp?.v2026_mcp_readiness?.tool_count ?? 0} tools)`
                : "离线"}
            </Badge>
            <Badge variant={burp?.v2026_mcp_readiness?.history_access_ready ? "default" : "outline"}>
              History 读取 {burp?.v2026_mcp_readiness?.history_access_ready ? "就绪" : "待授权"}
            </Badge>
            <Badge variant="outline">BChecks: {burp?.bchecks_count ?? 0}</Badge>
            <Badge variant="outline">Organizer 队列: {burp?.organizer_queue_count ?? 0}</Badge>
            <div className="ml-auto flex gap-2">
              <Button size="sm" variant="outline" onClick={() => void loadBurpStatus()}>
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
              <Label className="text-xs">速率上限 (req/s，0 = 不限)</Label>
              <Input value={maxRps} onChange={(e) => setMaxRps(e.target.value)} type="number" min="0" step="0.1" />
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
            <div className="space-y-1.5">
              <Label className="text-xs">允许 CIDR 网段 (逗号分隔)</Label>
              <Input
                value={inScopeCidrs}
                onChange={(e) => setInScopeCidrs(e.target.value)}
                placeholder="10.0.0.0/8, 192.168.1.0/24"
              />
            </div>
            <div className="space-y-1.5">
              <Label className="text-xs">允许端口 (逗号分隔)</Label>
              <Input
                value={inScopePorts}
                onChange={(e) => setInScopePorts(e.target.value)}
                placeholder="80, 443, 8443"
              />
            </div>
            <div className="space-y-1.5 md:col-span-2">
              <Label className="text-xs">排除路径 / 正则模式 (Out of Scope Patterns)</Label>
              <Input
                value={outOfScopePatterns}
                onChange={(e) => setOutOfScopePatterns(e.target.value)}
                placeholder="/logout, /billing/.*, .*\.pdf$"
              />
            </div>
            <div className="flex flex-wrap items-center gap-6 md:col-span-2">
              <div className="flex items-center gap-2 text-xs">
                <Switch
                  id="crs-disallow-private"
                  checked={disallowPrivateIPs}
                  onCheckedChange={(checked) => {
                    setDisallowPrivateIPs(checked);
                    setAllowPrivateLab(!checked);
                  }}
                />
                <Label htmlFor="crs-disallow-private" className="cursor-pointer font-normal text-xs">
                  拦截 RFC1918 私网 / 云元数据 IP
                </Label>
              </div>
              <div className="flex items-center gap-2 text-xs">
                <Switch
                  id="crs-allow-private-lab"
                  checked={allowPrivateLab}
                  onCheckedChange={(checked) => {
                    setAllowPrivateLab(checked);
                    setDisallowPrivateIPs(!checked);
                  }}
                />
                <Label htmlFor="crs-allow-private-lab" className="cursor-pointer font-normal text-xs">
                  允许授权内网/靶场目标 (allow_private_lab)
                </Label>
              </div>
              <div className="flex items-center gap-2 text-xs">
                <Switch id="crs-strict-dns" checked={strictDNS} onCheckedChange={setStrictDNS} />
                <Label htmlFor="crs-strict-dns" className="cursor-pointer font-normal text-xs">
                  严格 DNS 解析校检 (strict_dns)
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
              <div className="mb-2 flex items-center justify-between gap-2">
                <span className="font-medium text-xs">RoE 目标校验审计 ({auditEvents.length} 条)</span>
                {auditEvents.length > 10 && (
                  <Button type="button" size="xs" variant="ghost" onClick={() => setShowAllAudit((v) => !v)}>
                    {showAllAudit ? "仅看最新 10 条" : `查看全部 (${auditEvents.length})`}
                  </Button>
                )}
              </div>
              <div className="max-h-64 space-y-1 overflow-y-auto font-mono text-[11px]">
                {withUniqueKeys(
                  showAllAudit ? auditEvents : auditEvents.slice(-10),
                  (ev) => `${ev.timestamp}-${ev.target}-${ev.allowed ? "allow" : "deny"}`,
                ).map(({ item: ev, key }) => (
                  <div key={key} className="flex items-center justify-between gap-2">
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
