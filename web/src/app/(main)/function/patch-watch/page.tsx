"use client";

import * as React from "react";

import Link from "next/link";

import { GitCompare, KeyRound, Play, Plus, Radar, RefreshCw, Trash2, Webhook } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { useConfirm } from "@/components/ui/confirm-dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type {
  PatchDiffEvent,
  PatchSemanticFinding,
  PatchWatchDiffDetail,
  PatchWatchSettings,
  PatchWatchSource,
} from "@/lib/types";

export default function PatchWatchPage() {
  const confirm = useConfirm();
  const [sources, setSources] = React.useState<PatchWatchSource[]>([]);
  const [events, setEvents] = React.useState<PatchDiffEvent[]>([]);
  const [selectedDetail, setSelectedDetail] = React.useState<PatchWatchDiffDetail | null>(null);
  const [loading, setLoading] = React.useState(false);

  // Add watch form
  const [name, setName] = React.useState("");
  const [domainKind, setDomainKind] = React.useState<PatchWatchSource["domain_kind"]>("git_repo");
  const [sourceType, setSourceType] = React.useState("git");
  const [targetRef, setTargetRef] = React.useState("");
  const [intervalSec, setIntervalSec] = React.useState("300");
  const [credId, setCredId] = React.useState("");
  const [autoExecuteNew, setAutoExecuteNew] = React.useState(false);
  const [disableFallbackNew, setDisableFallbackNew] = React.useState(false);

  // Patch Watch GitHub Token & Fallback Settings
  const [pwSettings, setPwSettings] = React.useState<PatchWatchSettings | null>(null);
  const [ghTokenInput, setGhTokenInput] = React.useState("");
  const [savingSettings, setSavingSettings] = React.useState(false);

  // Adhoc diff analyzer
  const [adhocDomain, setAdhocDomain] = React.useState("web_plugin");
  const [diffText, setDiffText] = React.useState("");
  const [adhocFindings, setAdhocFindings] = React.useState<PatchSemanticFinding[]>([]);

  // 3-Tier Upstream Patch Resolver (Tier1 CVE/GHSA, Tier2 Registry, Tier3 Artifact/APK/IaC/OpenAPI)
  const [upProduct, setUpProduct] = React.useState("");
  const [upEcosystem, setUpEcosystem] = React.useState("auto");
  const [upObservedVer, setUpObservedVer] = React.useState("");
  const [upFixedVer, setUpFixedVer] = React.useState("");
  const [upCVEs, setUpCVEs] = React.useState("");
  const [upTargetURL, setUpTargetURL] = React.useState("");
  const [upOldFile, setUpOldFile] = React.useState("");
  const [upNewFile, setUpNewFile] = React.useState("");
  const [upTaskID, setUpTaskID] = React.useState("");
  const [upResolving, setUpResolving] = React.useState(false);
  const [upResult, setUpResult] = React.useState<Record<string, unknown> | null>(null);

  // Execution target for selected event
  const [execTargetURL, setExecTargetURL] = React.useState("");
  const [execPatchStatus, setExecPatchStatus] = React.useState("unknown");

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [srcs, evs, stgs] = await Promise.all([
        api.patchWatchSources(),
        api.patchWatchEvents(),
        api.patchWatchSettings().catch((err) => {
          toast.error(err instanceof Error ? err.message : "加载 Patch Watch 设置失败");
          return null;
        }),
      ]);
      setSources(srcs);
      setEvents(evs);
      if (stgs) {
        setPwSettings(stgs);
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "加载补丁监测失败");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function onCreateWatch(e: React.FormEvent) {
    e.preventDefault();
    try {
      await api.createPatchWatchSource({
        name: name.trim(),
        domain_kind: domainKind,
        source_type: sourceType,
        target_url_or_ref: targetRef.trim(),
        poll_interval_sec: Number(intervalSec) || 300,
        auth_cred_id: credId ? Number(credId) : 0,
        locator_json: disableFallbackNew ? { disable_vulnintel_token_fallback: true } : undefined,
        enabled: true,
        auto_draft: true,
        auto_execute: autoExecuteNew,
      });
      toast.success("已添加并启用监测源");
      setName("");
      setTargetRef("");
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "创建监测源失败");
    }
  }

  async function onPoll(id: number) {
    try {
      const res = await api.pollPatchWatchSource(id);
      toast.success(res.changed ? "检测到新快照与语义差分！" : "当前摘要未变化");
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "轮询失败");
    }
  }

  async function onWebhookTrigger(src: PatchWatchSource) {
    try {
      const res = await api.updatePatchWatchWebhook(src.id, { async: true });
      if (res.already_running) {
        toast.info(`监测源「${src.name}」已有 Webhook 轮询正在执行`);
      } else if (res.accepted) {
        toast.success(`已通过 Webhook 触发「${src.name}」后台检查`);
      } else {
        toast.success(res.changed ? "Webhook 检查完成，发现新语义差分！" : "Webhook 检查完成，暂无变化");
      }
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Webhook 触发失败");
    }
  }

  async function onSelectEvent(id: number) {
    try {
      const d = await api.patchWatchEventDetail(id);
      setSelectedDetail(d);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "读取详情失败");
    }
  }

  async function onRunAdhocDiff() {
    if (!diffText.trim()) {
      toast.error("请输入 unified diff 文本");
      return;
    }
    try {
      const res = await api.analyzePatchDiff({ domain: adhocDomain, diff_text: diffText });
      setAdhocFindings(res.findings ?? []);
      toast.success(`解析完成：共识别 ${res.total_findings} 条语义差分项`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "分析失败");
    }
  }

  async function onDraftEvent(id: number) {
    try {
      await api.draftPatchDiffEvent(id, execTargetURL.trim());
      toast.success("已生成 Draft A / Draft B 验证草案");
      await onSelectEvent(id);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "生成草案失败");
    }
  }

  async function onExecuteEvent(id: number) {
    if (!execTargetURL.trim()) {
      toast.error("请填写授权目标 URL");
      return;
    }
    try {
      await api.executePatchDiffEvent(id, { target_url: execTargetURL.trim(), patch_status: execPatchStatus });
      toast.success("Stage 3 闭环草案执行完成");
      await onSelectEvent(id);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "执行失败");
    }
  }

  async function onResolveUpstream(e: React.FormEvent) {
    e.preventDefault();
    if (!upProduct.trim()) {
      toast.error("请填写组件/插件/包名 (product)");
      return;
    }
    setUpResolving(true);
    try {
      const cves = upCVEs
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const tid = Number(upTaskID);
      const res = await api.resolveUpstreamPatchDiff({
        task_id: Number.isFinite(tid) && tid > 0 ? tid : undefined,
        product: upProduct.trim(),
        ecosystem: upEcosystem === "auto" ? undefined : upEcosystem,
        observed_version: upObservedVer.trim() || undefined,
        fixed_version: upFixedVer.trim() || undefined,
        cve_ids: cves.length > 0 ? cves : undefined,
        target_base_url: upTargetURL.trim() || undefined,
        old_file: upOldFile.trim() || undefined,
        new_file: upNewFile.trim() || undefined,
      });
      setUpResult(res);
      toast.success(`解析完成：${String(res.resolution_tier ?? res.status ?? "resolved")}`);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "上游补丁解析失败");
    } finally {
      setUpResolving(false);
    }
  }

  async function onSaveSettings(opts?: { fallback?: boolean; clearToken?: boolean }) {
    setSavingSettings(true);
    try {
      const payload: { github_token?: string; use_vulnintel_github_fallback?: boolean } = {};
      if (opts?.clearToken) {
        payload.github_token = "-";
      } else if (ghTokenInput.trim()) {
        payload.github_token = ghTokenInput.trim();
      }
      if (typeof opts?.fallback === "boolean") {
        payload.use_vulnintel_github_fallback = opts.fallback;
      }
      const next = await api.updatePatchWatchSettings(payload);
      setPwSettings(next);
      setGhTokenInput("");
      toast.success("Patch Watch GitHub 凭据策略已保存");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存设置失败");
    } finally {
      setSavingSettings(false);
    }
  }

  return (
    <div className="space-y-6 p-4 lg:p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 font-semibold text-xl">
            <Radar className="size-5" /> 补丁雷达与语义回归工作台 (Stage 1 → Stage 4)
          </h1>
          <p className="text-muted-foreground text-sm">
            跨 Web/插件/JS、API 契约、Cloud/K8s 与 Android 持续监控 v(n-1)→v(n) 语义变更，生成 Draft A（未修复
            N-Day/不完整修复）与 Draft B（新引入 + 行回归）验证闭环。
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading}>
          <RefreshCw className={`mr-1.5 size-4 ${loading ? "animate-spin" : ""}`} /> 刷新
        </Button>
      </div>

      <Tabs defaultValue="sources">
        <TabsList>
          <TabsTrigger value="sources">监测源 ({sources.length})</TabsTrigger>
          <TabsTrigger value="events">差分事件与草案 ({events.length})</TabsTrigger>
          <TabsTrigger value="adhoc">即时语义差分分析</TabsTrigger>
        </TabsList>

        <TabsContent value="sources" className="mt-4 space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">新增持续监测源（按需启用）</CardTitle>
              <CardDescription>
                凭据仅通过 Vault ID 引用（掩码保护，永不进子进程环境变量）；网络请求强制过 SSRF 校验。
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={onCreateWatch} className="grid grid-cols-1 gap-3 md:grid-cols-6">
                <div className="md:col-span-2">
                  <Label>名称</Label>
                  <Input
                    placeholder="e.g. target-web-app / openapi-v2"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    required
                  />
                </div>
                <div>
                  <Label>域</Label>
                  <Select value={domainKind} onValueChange={(v) => setDomainKind(v as PatchWatchSource["domain_kind"])}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="git_repo">Git 源码</SelectItem>
                      <SelectItem value="web_plugin">Web / 插件</SelectItem>
                      <SelectItem value="js_bundle">JS / SourceMap</SelectItem>
                      <SelectItem value="api_schema">API Schema</SelectItem>
                      <SelectItem value="cloud_iac">Cloud / IAM / IaC</SelectItem>
                      <SelectItem value="k8s">Kubernetes 清单</SelectItem>
                      <SelectItem value="android_apk">Android APK</SelectItem>
                      <SelectItem value="browser_extension">浏览器扩展 (CRX/XPI)</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div>
                  <Label>源类型</Label>
                  <Select value={sourceType} onValueChange={setSourceType}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="git">git</SelectItem>
                      <SelectItem value="web_target">web_target</SelectItem>
                      <SelectItem value="js_sourcemap">js_sourcemap</SelectItem>
                      <SelectItem value="npm">npm</SelectItem>
                      <SelectItem value="pypi">pypi</SelectItem>
                      <SelectItem value="wp_plugin">wp_plugin</SelectItem>
                      <SelectItem value="composer">composer</SelectItem>
                      <SelectItem value="maven">maven</SelectItem>
                      <SelectItem value="gomod">gomod</SelectItem>
                      <SelectItem value="cargo">cargo</SelectItem>
                      <SelectItem value="openapi">openapi</SelectItem>
                      <SelectItem value="graphql">graphql</SelectItem>
                      <SelectItem value="k8s_cluster">k8s_cluster</SelectItem>
                      <SelectItem value="cloud_iam">cloud_iam</SelectItem>
                      <SelectItem value="apk">apk</SelectItem>
                      <SelectItem value="browser_extension">browser_extension</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="md:col-span-2">
                  <Label>目标 URL / 仓库地址</Label>
                  <Input
                    placeholder="https://example.com/openapi.json"
                    value={targetRef}
                    onChange={(e) => setTargetRef(e.target.value)}
                    required
                  />
                </div>
                <div>
                  <Label>间隔（秒）</Label>
                  <Input type="number" value={intervalSec} onChange={(e) => setIntervalSec(e.target.value)} />
                </div>
                <div>
                  <Label>Vault 凭据 ID（可选）</Label>
                  <Input type="number" placeholder="0" value={credId} onChange={(e) => setCredId(e.target.value)} />
                </div>
                <div className="flex items-end">
                  <Button type="submit" className="w-full">
                    <Plus className="mr-1 size-4" /> 添加
                  </Button>
                </div>
                <div className="flex flex-wrap items-center gap-6 pt-1 text-xs md:col-span-6">
                  <label htmlFor="pw-auto-execute" className="flex items-center gap-2">
                    <Switch id="pw-auto-execute" checked={autoExecuteNew} onCheckedChange={setAutoExecuteNew} />
                    <span>自动闭环执行 (AutoExecute：活跃任务直推 / 终态派继承子任务)</span>
                  </label>
                  <label htmlFor="pw-disable-fallback" className="flex items-center gap-2">
                    <Switch
                      id="pw-disable-fallback"
                      checked={disableFallbackNew}
                      onCheckedChange={setDisableFallbackNew}
                    />
                    <span>禁用意图 GitHub 回退 Token</span>
                  </label>
                </div>
              </form>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="flex items-center gap-2 text-sm">
                <KeyRound className="size-4" /> GitHub Allowlist 凭据与回退策略
              </CardTitle>
              <CardDescription className="text-xs">
                独立加密存储专用 `patch_watch_github_token`（仅允许向官方 HTTPS GitHub
                域名发送，重定向自动剥离），可选按开关回退只读 `vulnintel` Token。
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-wrap items-center gap-3 text-xs">
              <div className="flex items-center gap-2">
                <Badge variant={pwSettings?.github_token_set ? "default" : "outline"}>
                  专用 Token: {pwSettings?.github_token_set ? "已配置(Vault)" : "未设置"}
                </Badge>
                <Badge variant={pwSettings?.vulnintel_github_token_set ? "secondary" : "outline"}>
                  VulnIntel Token: {pwSettings?.vulnintel_github_token_set ? "可用" : "无"}
                </Badge>
              </div>
              <label htmlFor="pw-use-vulnintel-fallback" className="flex items-center gap-2">
                <Switch
                  id="pw-use-vulnintel-fallback"
                  checked={pwSettings?.use_vulnintel_github_fallback ?? true}
                  disabled={savingSettings}
                  onCheckedChange={(v) => void onSaveSettings({ fallback: v })}
                />
                <span>允许回退使用 VulnIntel GitHub Token</span>
              </label>
              <div className="flex items-center gap-1.5">
                <Input
                  type="password"
                  placeholder="输入新 GitHub Token..."
                  value={ghTokenInput}
                  onChange={(e) => setGhTokenInput(e.target.value)}
                  className="h-8 w-56 text-xs"
                />
                <Button
                  size="sm"
                  variant="outline"
                  disabled={savingSettings || !ghTokenInput.trim()}
                  onClick={() => void onSaveSettings()}
                >
                  保存 Token
                </Button>
                {pwSettings?.github_token_set && (
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={savingSettings}
                    onClick={() => void onSaveSettings({ clearToken: true })}
                  >
                    清除
                  </Button>
                )}
              </div>
            </CardContent>
          </Card>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {sources.map((src) => (
              <Card key={src.id}>
                <CardHeader className="pb-2">
                  <div className="flex items-center justify-between gap-2">
                    <CardTitle className="text-base">{src.name}</CardTitle>
                    <div className="flex items-center gap-2">
                      <Badge variant="outline">{src.domain_kind}</Badge>
                      <Switch
                        checked={src.enabled}
                        onCheckedChange={(checked) => {
                          void api
                            .updatePatchWatchSource(src.id, { enabled: checked })
                            .then(() => loadAll())
                            .catch((err) => toast.error(err instanceof Error ? err.message : "更新监测源状态失败"));
                        }}
                      />
                    </div>
                  </div>
                  <CardDescription className="truncate font-mono text-xs">{src.target_url_or_ref}</CardDescription>
                </CardHeader>
                <CardContent className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="space-y-1 text-xs">
                    <div>
                      版本/摘要: <span className="font-mono">{src.current_version || "-"}</span>
                    </div>
                    <div className="flex items-center gap-2 text-muted-foreground">
                      <span>自动执行:</span>
                      <Switch
                        checked={Boolean(src.auto_execute)}
                        onCheckedChange={(checked) => {
                          void api
                            .updatePatchWatchSource(src.id, { auto_execute: checked })
                            .then(() => loadAll())
                            .catch((err) => toast.error(err instanceof Error ? err.message : "更新自动执行开关失败"));
                        }}
                      />
                    </div>
                    {src.last_error && <div className="text-red-500">错误: {src.last_error}</div>}
                  </div>
                  <div className="flex gap-1.5">
                    <Button size="sm" variant="secondary" onClick={() => void onPoll(src.id)}>
                      <Play className="mr-1 size-3" /> 立即检查
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => void onWebhookTrigger(src)}>
                      <Webhook className="mr-1 size-3" /> Webhook 触发
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => {
                        void confirm({
                          title: "删除监测源？",
                          description: `确认删除补丁监测源「${src.name}」？删除后将停止监控并移除配置。`,
                          confirmText: "删除",
                          destructive: true,
                        }).then((ok) => {
                          if (!ok) return;
                          void api
                            .deletePatchWatchSource(src.id)
                            .then(() => {
                              toast.success("已删除监测源");
                              return loadAll();
                            })
                            .catch((err) => toast.error(err instanceof Error ? err.message : "删除监测源失败"));
                        });
                      }}
                    >
                      <Trash2 className="size-3.5 text-destructive" />
                    </Button>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        <TabsContent value="events" className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-3">
          <Card className="lg:col-span-1">
            <CardHeader>
              <CardTitle className="text-base">差分事件列表</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              {events.length === 0 && <p className="text-muted-foreground text-sm">暂无变更事件。</p>}
              {events.map((ev) => (
                <button
                  key={ev.id}
                  type="button"
                  onClick={() => void onSelectEvent(ev.id)}
                  className="w-full rounded-md border p-2.5 text-left transition hover:bg-muted/50"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-sm">
                      Event #{ev.id} ({ev.diff_kind})
                    </span>
                    <Badge variant={ev.regression_count > 0 ? "destructive" : "secondary"}>{ev.status}</Badge>
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-1.5 text-muted-foreground text-xs">
                    <span>
                      高信号 {ev.high_signal_count} · 回归 {ev.regression_count} · {ev.execution_state}
                    </span>
                    {ev.child_task_id && ev.child_task_id > 0 && (
                      <Link
                        href={`/function/tasks/detail?id=${ev.child_task_id}`}
                        className="font-mono text-primary underline"
                        onClick={(e) => e.stopPropagation()}
                      >
                        子任务 #{ev.child_task_id}
                      </Link>
                    )}
                  </div>
                </button>
              ))}
            </CardContent>
          </Card>

          <Card className="lg:col-span-2">
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <CardTitle className="text-base">语义 Delta 与 Draft A / Draft B 草案验证</CardTitle>
                {selectedDetail?.event?.child_task_id && selectedDetail.event.child_task_id > 0 && (
                  <Link
                    href={`/function/tasks/detail?id=${selectedDetail.event.child_task_id}`}
                    className="font-mono text-primary text-xs underline"
                  >
                    跳转执行子任务 #{selectedDetail.event.child_task_id} →
                  </Link>
                )}
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              {!selectedDetail ? (
                <p className="text-muted-foreground text-sm">
                  请在左侧选择一个差分事件以查看语义 Delta 与执行 Stage 3 闭环。
                </p>
              ) : (
                <>
                  <div className="flex flex-wrap items-end gap-2 rounded-md border p-3">
                    <div className="min-w-[220px] flex-1">
                      <Label>授权测试目标 URL</Label>
                      <Input
                        placeholder="https://target.example.com"
                        value={execTargetURL}
                        onChange={(e) => setExecTargetURL(e.target.value)}
                      />
                    </div>
                    <div className="w-40">
                      <Label>版本判定状态</Label>
                      <Select value={execPatchStatus} onValueChange={setExecPatchStatus}>
                        <SelectTrigger>
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="unpatched">unpatched (Draft A 优先)</SelectItem>
                          <SelectItem value="patched">patched (Draft B 优先)</SelectItem>
                          <SelectItem value="unknown">unknown (Draft B + 差分)</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                    <Button variant="outline" onClick={() => void onDraftEvent(selectedDetail.event.id)}>
                      <GitCompare className="mr-1 size-4" /> 生成 Draft A/B
                    </Button>
                    <Button onClick={() => void onExecuteEvent(selectedDetail.event.id)}>
                      <Play className="mr-1 size-4" /> 执行闭环验证
                    </Button>
                  </div>
                  <div className="space-y-2">
                    {selectedDetail.findings.map((f) => (
                      <div key={f.id} className="space-y-1.5 rounded-md border p-3 text-xs">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge>{f.finding_kind}</Badge>
                          <Badge variant="outline">{f.sink_class}</Badge>
                          <span className="font-medium font-mono">
                            {f.file_path} :: {f.symbol_name}
                          </span>
                        </div>
                        {f.route_or_entrypoint && (
                          <div>
                            入口路由: <span className="font-mono">{f.route_or_entrypoint}</span>
                          </div>
                        )}
                        {f.draft_a_json && Object.keys(f.draft_a_json).length > 0 && (
                          <div className="rounded bg-muted/40 p-2 font-mono">
                            Draft A: {JSON.stringify(f.draft_a_json)}
                          </div>
                        )}
                        {f.draft_b_json && Object.keys(f.draft_b_json).length > 0 && (
                          <div className="rounded bg-amber-500/10 p-2 font-mono">
                            Draft B: {JSON.stringify(f.draft_b_json)}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="adhoc" className="mt-4 space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <Radar className="size-4" /> 三层上游补丁差分自动解析器 (Tier 1 CVE/GHSA · Tier 2 WP/npm/PyPI · Tier 3
                OpenAPI/IaC/K8s/APK)
              </CardTitle>
              <CardDescription>
                自动从 vulnintel 关联 CVE/GHSA 或官方包仓库/双版本上传产物提取修复前后差异，写入差分事件并生成 Draft A /
                Draft B。
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <form onSubmit={onResolveUpstream} className="grid grid-cols-1 gap-3 md:grid-cols-4">
                <div>
                  <Label>组件/包名 (product)</Label>
                  <Input
                    placeholder="contact-form-7 / lodash / com.app"
                    value={upProduct}
                    onChange={(e) => setUpProduct(e.target.value)}
                    required
                  />
                </div>
                <div>
                  <Label>生态 (ecosystem)</Label>
                  <Select value={upEcosystem} onValueChange={setUpEcosystem}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="auto">auto 自动推断</SelectItem>
                      <SelectItem value="wp_plugin">wp_plugin (WordPress)</SelectItem>
                      <SelectItem value="npm">npm (Node/JS)</SelectItem>
                      <SelectItem value="pypi">pypi (Python)</SelectItem>
                      <SelectItem value="composer">composer (PHP / Packagist)</SelectItem>
                      <SelectItem value="maven">maven (Java / Android SDK / WebJars)</SelectItem>
                      <SelectItem value="gomod">gomod (Go Module)</SelectItem>
                      <SelectItem value="cargo">cargo (Rust Crate)</SelectItem>
                      <SelectItem value="git_repo">git_repo</SelectItem>
                      <SelectItem value="api_schema">api_schema (OpenAPI/GraphQL)</SelectItem>
                      <SelectItem value="cloud_iac">cloud_iac (Terraform/IAM)</SelectItem>
                      <SelectItem value="k8s">k8s (YAML)</SelectItem>
                      <SelectItem value="android_apk">android_apk (.apk/.aab/Manifest)</SelectItem>
                      <SelectItem value="browser_extension">browser_extension (.crx/.xpi/manifest.json)</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div>
                  <Label>当前观测版本 (old)</Label>
                  <Input
                    placeholder="e.g. 5.8.0"
                    value={upObservedVer}
                    onChange={(e) => setUpObservedVer(e.target.value)}
                  />
                </div>
                <div>
                  <Label>对比/修复版本 (new, 可选)</Label>
                  <Input
                    placeholder="留空取官方最新稳定版"
                    value={upFixedVer}
                    onChange={(e) => setUpFixedVer(e.target.value)}
                  />
                </div>
                <div className="md:col-span-2">
                  <Label>关联 CVE 列表（可选，逗号分隔）</Label>
                  <Input
                    placeholder="CVE-2024-xxxx, CVE-2025-yyyy"
                    value={upCVEs}
                    onChange={(e) => setUpCVEs(e.target.value)}
                  />
                </div>
                <div>
                  <Label>目标 Base URL（可选）</Label>
                  <Input
                    placeholder="https://target.example.com"
                    value={upTargetURL}
                    onChange={(e) => setUpTargetURL(e.target.value)}
                  />
                </div>
                <div>
                  <Label>关联任务 ID（Tier3 文件路径必需）</Label>
                  <Input type="number" placeholder="0" value={upTaskID} onChange={(e) => setUpTaskID(e.target.value)} />
                </div>
                <div className="md:col-span-2">
                  <Label>Tier 3 旧版文件（uploads 或任务内相对路径）</Label>
                  <Input
                    placeholder="uploads/app-v1.apk 或 uploads/openapi-v1.yaml"
                    value={upOldFile}
                    onChange={(e) => setUpOldFile(e.target.value)}
                  />
                </div>
                <div className="md:col-span-2">
                  <Label>Tier 3 新版文件（uploads 或任务内相对路径）</Label>
                  <Input
                    placeholder="uploads/app-v2.apk 或 uploads/openapi-v2.yaml"
                    value={upNewFile}
                    onChange={(e) => setUpNewFile(e.target.value)}
                  />
                </div>
                <div className="flex justify-end md:col-span-4">
                  <Button type="submit" disabled={upResolving}>
                    <GitCompare className="mr-1.5 size-4" />{" "}
                    {upResolving ? "正在解析上游差异..." : "执行 Tier 1/2/3 上游解析"}
                  </Button>
                </div>
              </form>
              {upResult && (
                <pre className="max-h-60 overflow-auto rounded-md bg-muted/40 p-3 font-mono text-[11px]">
                  {JSON.stringify(upResult, null, 2)}
                </pre>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <GitCompare className="size-4" /> 粘贴 Unified Diff 执行前后语义分析
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="flex items-center gap-3">
                <Select value={adhocDomain} onValueChange={setAdhocDomain}>
                  <SelectTrigger className="w-48">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="web_plugin">Web / JS / PHP / Py</SelectItem>
                    <SelectItem value="git_repo">Git Repo</SelectItem>
                    <SelectItem value="cloud_iac">Cloud IaC / IAM / K8s</SelectItem>
                    <SelectItem value="api_schema">API Schema</SelectItem>
                    <SelectItem value="android_apk">Android APK</SelectItem>
                    <SelectItem value="browser_extension">浏览器扩展 (CRX/XPI)</SelectItem>
                  </SelectContent>
                </Select>
                <Button onClick={() => void onRunAdhocDiff()}>分析 Delta & 生成草案</Button>
              </div>
              <Textarea
                rows={10}
                className="font-mono text-xs"
                placeholder="diff --git a/... b/..."
                value={diffText}
                onChange={(e) => setDiffText(e.target.value)}
              />
              {(() => {
                const counts = new Map<string, number>();
                return adhocFindings.map((f) => {
                  const base = `${f.finding_kind}-${f.sink_class}-${f.file_path}-${f.symbol_name}`;
                  const n = (counts.get(base) ?? 0) + 1;
                  counts.set(base, n);
                  return (
                    <div key={`${base}#${n}`} className="rounded-md border p-3 text-xs">
                      <div className="flex items-center gap-2 font-medium">
                        <Badge>{f.finding_kind}</Badge>
                        <Badge variant="outline">{f.sink_class}</Badge>
                        <span>
                          {f.file_path} :: {f.symbol_name}
                        </span>
                      </div>
                      <pre className="mt-2 overflow-x-auto text-[11px]">
                        {JSON.stringify({ draft_a: f.draft_a_json, draft_b: f.draft_b_json }, null, 2)}
                      </pre>
                    </div>
                  );
                });
              })()}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
