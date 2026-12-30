"use client";

import * as React from "react";

import {
  ArrowDownIcon,
  ArrowUpIcon,
  DicesIcon,
  DownloadIcon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { PageHeader } from "@/components/page-header";
import { PATTExplorerCard } from "@/components/payload-lab/patt-explorer";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { PayloadBuildResult, PayloadBuildRow, PayloadTemplate, Task } from "@/lib/types";

type EncoderKind = "base64" | "hex" | "url" | "xor";
type EncoderStage = { id: string; kind: EncoderKind; key: string };

type ScanFinding = { level: string; rule: string; message: string; line?: number };

function findingBadgeVariant(level: string): "destructive" | "secondary" | "outline" {
  if (level === "high") return "destructive";
  if (level === "warn") return "secondary";
  return "outline";
}

function keyFindings(findings: ScanFinding[]): { key: string; finding: ScanFinding }[] {
  const seen = new Map<string, number>();
  return findings.map((finding) => {
    const base = `${finding.rule}-${finding.level}-${finding.line ?? 0}-${finding.message}`;
    const seq = (seen.get(base) ?? 0) + 1;
    seen.set(base, seq);
    return { key: seq === 1 ? base : `${base}#${seq}`, finding };
  });
}

function randomHexKey(bytes = 8): string {
  const buf = new Uint8Array(bytes);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(buf);
  } else {
    throw new Error("当前环境缺少 CSPRNG (crypto.getRandomValues)");
  }
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

// 载荷实验室：模板 + 多层编码链 + SHA-256 + 本地静态自检（自检闸门）。
// 只生成文件，不执行、不自动投递；免杀结论由操作者在隔离环境自行验证并记录。
export default function PayloadLabPage() {
  const [templates, setTemplates] = React.useState<PayloadTemplate[]>([]);
  const [templateId, setTemplateId] = React.useState("");
  const [params, setParams] = React.useState<Record<string, string>>({});
  const [encoderStages, setEncoderStages] = React.useState<EncoderStage[]>([]);
  const [nextEncKind, setNextEncKind] = React.useState<EncoderKind>("base64");
  const [nextXorKey, setNextXorKey] = React.useState("");
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [taskSearch, setTaskSearch] = React.useState("");
  const [taskId, setTaskId] = React.useState("");
  const [building, setBuilding] = React.useState(false);
  const [customSource, setCustomSource] = React.useState("");
  const [scanningCustom, setScanningCustom] = React.useState(false);
  const [customScan, setCustomScan] = React.useState<{
    findings: { level: string; rule: string; message: string; line?: number }[];
    clean: boolean;
  } | null>(null);
  const [result, setResult] = React.useState<PayloadBuildResult | null>(null);
  const [buildRow, setBuildRow] = React.useState<PayloadBuildRow | null>(null);
  const [builds, setBuilds] = React.useState<PayloadBuildRow[]>([]);
  const [loading, setLoading] = React.useState(true);

  const tpl = templates.find((t) => t.id === templateId);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [t, b, ts] = await Promise.all([
        api.payloadTemplates(),
        api.payloadBuilds(),
        api.tasks().catch(() => ({ tasks: [] as Task[], active: "" })),
      ]);
      setTemplates(t.templates);
      setBuilds(b.builds);
      setTasks(ts.tasks);
      if (!templateId && t.templates.length) {
        setTemplateId(t.templates[0].id);
        setParams(Object.fromEntries(t.templates[0].params.map((p) => [p, ""])));
      }
    } catch (e) {
      toast.error(`加载失败：${String(e)}`);
    } finally {
      setLoading(false);
    }
  }, [templateId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const choose = (id: string) => {
    setTemplateId(id);
    const t = templates.find((x) => x.id === id);
    setParams(Object.fromEntries((t?.params || []).map((p) => [p, ""])));
    setResult(null);
    setBuildRow(null);
  };

  const addEncoderStage = () => {
    if (nextEncKind === "xor" && !nextXorKey.trim()) {
      toast.error("XOR 编码必须提供 key（可点「随机」生成）");
      return;
    }
    const key = nextEncKind === "xor" ? nextXorKey.trim() : "";
    setEncoderStages((prev) => [
      ...prev,
      { id: `${Date.now()}-${prev.length}-${Math.random().toString(36).slice(2, 6)}`, kind: nextEncKind, key },
    ]);
    if (nextEncKind === "xor") setNextXorKey("");
  };

  const moveStage = (idx: number, delta: -1 | 1) => {
    setEncoderStages((prev) => {
      const target = idx + delta;
      if (target < 0 || target >= prev.length) return prev;
      const next = [...prev];
      [next[idx], next[target]] = [next[target], next[idx]];
      return next;
    });
  };

  const filteredTasks = React.useMemo(() => {
    const q = taskSearch.trim().toLowerCase();
    if (!q) return tasks.slice(0, 30);
    return tasks.filter((t) => `${t.id} ${t.name ?? ""} ${t.description ?? ""}`.toLowerCase().includes(q)).slice(0, 30);
  }, [tasks, taskSearch]);

  // 生成前自检闸门（前端先行校验参数完整性；后端还有内容级自检并拒绝落盘）。
  const build = async () => {
    if (!tpl) return;
    for (const p of tpl.params) {
      if (!params[p]?.trim()) {
        toast.error(`参数 ${p} 必填`);
        return;
      }
    }
    for (const st of encoderStages) {
      if (st.kind === "xor" && !st.key.trim()) {
        toast.error("XOR 编码阶段缺少 key");
        return;
      }
    }
    const encoders = encoderStages.map((st) => (st.kind === "xor" ? `xor:${st.key.trim()}` : st.kind));
    setBuilding(true);
    try {
      const r = await api.payloadBuild({
        task_id: taskId.trim() ? Number(taskId.trim()) : undefined,
        template: tpl.id,
        params,
        encoders,
      });
      setResult(r.result);
      setBuildRow(r.build);
      toast[r.result.scan.clean ? "success" : "error"](
        r.result.scan.clean ? "已生成（静态自检通过）" : "已生成但有 high 级自检问题",
      );
      const b = await api.payloadBuilds();
      setBuilds(b.builds);
    } catch (e) {
      toast.error(`生成失败：${String(e)}`);
    } finally {
      setBuilding(false);
    }
  };

  const scanCustom = async () => {
    if (!customSource.trim()) {
      toast.error("请先输入待自检的载荷源码");
      return;
    }
    setScanningCustom(true);
    try {
      const r = await api.payloadScan(customSource);
      setCustomScan(r);
      toast[r.clean ? "success" : "warning"](
        r.clean ? "自定义源码静态自检通过" : `检出 ${r.findings.length} 项静态特征`,
      );
    } catch (e) {
      toast.error(`自检失败：${String(e)}`);
    } finally {
      setScanningCustom(false);
    }
  };

  return (
    <div className="space-y-4 p-4 md:p-6">
      <PageHeader
        title="载荷实验室"
        description="参数化模板 + 有序多层编码链 + SHA-256 + 本地静态自检。只生成文件，不执行、不自动投递；包含平台标识/私钥等 high 级发现的生成物会被自检闸门拒绝落盘。免杀结论由你在隔离环境验证并自行记录。"
        actions={
          <Button variant="outline" size="icon" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} />
          </Button>
        }
      />
      <PATTExplorerCard />
      <Card>
        <CardContent className="grid gap-4 pt-4 lg:grid-cols-2">
          <div className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>模板</Label>
                <Select value={templateId} onValueChange={choose}>
                  <SelectTrigger>
                    <SelectValue placeholder="选择模板" />
                  </SelectTrigger>
                  <SelectContent>
                    {templates.map((t) => (
                      <SelectItem key={t.id} value={t.id}>
                        {t.name}（{t.language}）
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label>绑定任务（可选，支持搜索）</Label>
                <div className="space-y-1.5">
                  <Input
                    value={taskSearch}
                    onChange={(e) => setTaskSearch(e.target.value)}
                    placeholder="过滤任务名称或 ID…"
                    className="h-8 text-xs"
                  />
                  <div className="flex gap-1.5">
                    <Select value={taskId || "__none__"} onValueChange={(v) => setTaskId(v === "__none__" ? "" : v)}>
                      <SelectTrigger className="flex-1 text-xs">
                        <SelectValue placeholder="不绑定任务" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="__none__">不绑定任务</SelectItem>
                        {filteredTasks.map((t) => (
                          <SelectItem key={t.id} value={String(t.id)}>
                            #{t.id} {t.name || t.description?.slice(0, 32) || "未命名"}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <Input
                      value={taskId}
                      onChange={(e) => setTaskId(e.target.value)}
                      placeholder="ID"
                      className="w-20 font-mono text-xs"
                    />
                  </div>
                </div>
              </div>
            </div>
            {tpl && <p className="text-muted-foreground text-xs">{tpl.description}</p>}
            {tpl?.params.map((p) => (
              <div key={p} className="space-y-1.5">
                <Label>{p}</Label>
                <Input
                  value={params[p] || ""}
                  onChange={(e) => setParams({ ...params, [p]: e.target.value })}
                  placeholder={p === "url" ? "https://example.com/stage.txt" : "c"}
                  className="font-mono text-xs"
                />
              </div>
            ))}
            <div className="space-y-2 rounded-md border p-3">
              <Label className="text-xs">多层编码流水线（按从内到外顺序依次包裹）</Label>
              <div className="flex flex-wrap items-center gap-2">
                <Select value={nextEncKind} onValueChange={(v) => setNextEncKind(v as EncoderKind)}>
                  <SelectTrigger className="w-32 text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="base64">base64</SelectItem>
                    <SelectItem value="hex">hex</SelectItem>
                    <SelectItem value="url">url</SelectItem>
                    <SelectItem value="xor">xor</SelectItem>
                  </SelectContent>
                </Select>
                {nextEncKind === "xor" && (
                  <>
                    <Input
                      value={nextXorKey}
                      onChange={(e) => setNextXorKey(e.target.value)}
                      placeholder="输入 XOR key 或点随机"
                      className="w-44 font-mono text-xs"
                    />
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        try {
                          setNextXorKey(randomHexKey(8));
                        } catch (err) {
                          toast.error(err instanceof Error ? err.message : "随机生成失败");
                        }
                      }}
                    >
                      <DicesIcon className="mr-1 size-3.5" /> 随机
                    </Button>
                  </>
                )}
                <Button type="button" size="sm" variant="secondary" onClick={addEncoderStage}>
                  <PlusIcon className="mr-1 size-3.5" /> 添加层
                </Button>
              </div>
              {encoderStages.length === 0 ? (
                <p className="text-muted-foreground text-xs">未添加编码层（输出明文模板）。</p>
              ) : (
                <div className="space-y-1">
                  {encoderStages.map((st, idx) => (
                    <div key={st.id} className="flex items-center gap-2 rounded border bg-muted/30 px-2 py-1 text-xs">
                      <Badge variant="outline" className="font-mono text-[10px]">
                        #{idx + 1}
                      </Badge>
                      <span className="font-mono">{st.kind === "xor" ? `xor:${st.key}` : st.kind}</span>
                      <div className="ml-auto flex items-center gap-1">
                        <Button
                          type="button"
                          size="icon"
                          variant="ghost"
                          className="size-6"
                          disabled={idx === 0}
                          onClick={() => moveStage(idx, -1)}
                        >
                          <ArrowUpIcon className="size-3" />
                        </Button>
                        <Button
                          type="button"
                          size="icon"
                          variant="ghost"
                          className="size-6"
                          disabled={idx === encoderStages.length - 1}
                          onClick={() => moveStage(idx, 1)}
                        >
                          <ArrowDownIcon className="size-3" />
                        </Button>
                        <Button
                          type="button"
                          size="icon"
                          variant="ghost"
                          className="size-6 text-destructive"
                          onClick={() => setEncoderStages((prev) => prev.filter((_, i) => i !== idx))}
                        >
                          <Trash2Icon className="size-3" />
                        </Button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
            <Button onClick={() => void build()} disabled={building || !tpl}>
              <PlayIcon className="size-4" /> {building ? "生成中…" : "生成载荷"}
            </Button>
            {result && (
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <Badge variant={result.scan.clean ? "default" : "destructive"}>
                  <ShieldCheckIcon className="mr-1 size-3" />
                  {result.scan.clean ? "自检通过" : "自检有问题"}
                </Badge>
                <Badge variant="outline" className="font-mono">
                  {result.sha256.slice(0, 16)}…
                </Badge>
                <span className="text-muted-foreground">{result.size} B</span>
                {buildRow && (
                  <Button size="sm" variant="outline" asChild>
                    <a href={api.payloadDownloadUrl(buildRow.id)}>
                      <DownloadIcon className="size-4" /> 下载
                    </a>
                  </Button>
                )}
              </div>
            )}
            {result && result.scan.findings.length > 0 && (
              <div className="space-y-1 rounded border bg-muted/20 p-2 text-xs">
                {keyFindings(result.scan.findings).map(({ key, finding: f }) => (
                  <div key={key} className="flex gap-2">
                    <Badge variant={findingBadgeVariant(f.level)} className="h-5 shrink-0">
                      {f.level}
                    </Badge>
                    <span className="min-w-0 break-words">
                      {f.message}
                      {f.line ? `（第 ${f.line} 行）` : ""}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
          <div className="space-y-3">
            <div className="space-y-1.5">
              <Label>生成结果</Label>
              <Textarea
                readOnly
                value={result?.source || ""}
                rows={14}
                className="font-mono text-[11px]"
                placeholder="生成后在这里预览源码"
              />
            </div>
            <div className="space-y-1.5 border-t pt-3">
              <div className="flex items-center justify-between">
                <Label className="text-xs">自定义载荷片段静态自检</Label>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => void scanCustom()}
                  disabled={scanningCustom}
                >
                  <ShieldCheckIcon className="mr-1 size-3.5" /> {scanningCustom ? "自检中…" : "扫描片段"}
                </Button>
              </div>
              <Textarea
                value={customSource}
                onChange={(e) => setCustomSource(e.target.value)}
                rows={5}
                className="font-mono text-[11px]"
                placeholder="粘贴任意自定义模板/载荷源码，调用 /api/payload-lab/scan 做平台标识与敏感特征自检"
              />
              {customScan && (
                <div className="space-y-1 rounded border bg-muted/20 p-2 text-xs">
                  <Badge variant={customScan.clean ? "default" : "destructive"}>
                    {customScan.clean ? "自检通过（0 项问题）" : `发现 ${customScan.findings.length} 项问题`}
                  </Badge>
                  {keyFindings(customScan.findings).map(({ key, finding: f }) => (
                    <div key={key} className="flex gap-2">
                      <Badge variant={f.level === "high" ? "destructive" : "secondary"} className="h-5 shrink-0">
                        {f.level}
                      </Badge>
                      <span className="min-w-0 break-words">
                        {f.message}
                        {f.line ? `（第 ${f.line} 行）` : ""}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">构建历史</CardTitle>
        </CardHeader>
        <CardContent>
          <Table className="w-full table-fixed">
            <TableHeader>
              <TableRow>
                <TableHead className="w-12">ID</TableHead>
                <TableHead className="w-32">模板</TableHead>
                <TableHead className="hidden w-24 md:table-cell">语言</TableHead>
                <TableHead className="w-48">SHA-256</TableHead>
                <TableHead className="hidden w-20 lg:table-cell">大小</TableHead>
                <TableHead className="hidden w-24 xl:table-cell">任务</TableHead>
                <TableHead className="w-24 text-right">操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {builds.length === 0 && (
                <TableRow>
                  <TableCell colSpan={7} className="py-8 text-center text-muted-foreground text-sm">
                    {loading ? "加载中…" : "还没有构建记录"}
                  </TableCell>
                </TableRow>
              )}
              {builds.map((b) => (
                <TableRow key={b.id}>
                  <TableCell className="font-mono text-xs">#{b.id}</TableCell>
                  <TableCell className="max-w-0 truncate text-xs">{b.template}</TableCell>
                  <TableCell className="hidden text-xs md:table-cell">{b.language}</TableCell>
                  <TableCell className="max-w-0 truncate font-mono text-xs" title={b.sha256}>
                    {b.sha256}
                  </TableCell>
                  <TableCell className="hidden text-xs lg:table-cell">{b.size} B</TableCell>
                  <TableCell className="hidden text-xs xl:table-cell">{b.task_id || "—"}</TableCell>
                  <TableCell className="text-right">
                    <Button variant="ghost" size="icon" asChild title="下载">
                      <a href={api.payloadDownloadUrl(b.id)}>
                        <DownloadIcon className="size-4" />
                      </a>
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
