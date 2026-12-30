"use client";

import * as React from "react";

import { Check, Copy, FileText, FolderTree, RefreshCw, Search } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { usePollingInterval } from "@/hooks/use-polling-interval";
import { api } from "@/lib/api";
import type { PATTCategory, PATTFileView, PATTHit, PATTStatus } from "@/lib/types";
import { copyText } from "@/lib/utils";

export function PATTExplorerCard() {
  const [status, setStatus] = React.useState<PATTStatus | null>(null);
  const [categories, setCategories] = React.useState<PATTCategory[]>([]);
  const [selectedCat, setSelectedCat] = React.useState<string>("");
  const [query, setQuery] = React.useState<string>("");
  const [wordlistsOnly, setWordlistsOnly] = React.useState<boolean>(false);
  const [hits, setHits] = React.useState<PATTHit[]>([]);
  const [loading, setLoading] = React.useState<boolean>(true);
  const [syncing, setSyncing] = React.useState<boolean>(false);
  const [searching, setSearching] = React.useState<boolean>(false);
  const [preview, setPreview] = React.useState<PATTFileView | null>(null);
  const [copiedPath, setCopiedPath] = React.useState<string>("");
  const [searchLimit, setSearchLimit] = React.useState<number>(25);
  const [lineWindow, setLineWindow] = React.useState<number>(300);

  const refreshAll = React.useCallback(
    async (quiet = false) => {
      try {
        const catResp = await api.pattCategories();
        setStatus(catResp.status);
        setCategories(catResp.categories);
        if (catResp.status?.available) {
          const sResp = await api.pattSearch({
            q: query,
            category: selectedCat,
            wordlists: wordlistsOnly,
            limit: searchLimit,
          });
          setHits(sResp.hits);
        } else {
          setHits([]);
        }
      } catch (e) {
        if (!quiet) toast.error(`读取 PayloadsAllTheThings 状态失败: ${(e as Error).message}`);
      } finally {
        setLoading(false);
      }
    },
    [query, selectedCat, wordlistsOnly, searchLimit],
  );

  React.useEffect(() => {
    void refreshAll(true);
  }, [refreshAll]);

  // Poll status while background full-depth git clone/fetch runs.
  usePollingInterval(
    async () => {
      const st = await api.pattStatus();
      setStatus(st);
      if (!st.sync_running) {
        setSyncing(false);
        void refreshAll(true);
        if (st.last_error) {
          toast.error(`PayloadsAllTheThings 同步失败: ${st.last_error}`);
        } else if (st.available) {
          toast.success(`PayloadsAllTheThings 全量同步完成（${st.category_count} 分类 / ${st.wordlist_count} 字典）`);
        }
      }
    },
    3000,
    { enabled: Boolean(status?.sync_running || syncing) },
  );

  const handleSync = async () => {
    setSyncing(true);
    try {
      const res = await api.pattSync();
      setStatus(res.status);
      toast.info(
        res.already_running ? "PayloadsAllTheThings 正在后台同步中..." : "已启动 PayloadsAllTheThings 自动克隆 / 同步",
      );
    } catch (e) {
      setSyncing(false);
      toast.error(`触发同步失败: ${(e as Error).message}`);
    }
  };

  const runSearch = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    setSearching(true);
    try {
      const res = await api.pattSearch({
        q: query,
        category: selectedCat,
        wordlists: wordlistsOnly,
        limit: searchLimit,
      });
      setHits(res.hits);
      setStatus(res.status);
    } catch (err) {
      toast.error(`检索失败: ${(err as Error).message}`);
    } finally {
      setSearching(false);
    }
  };

  const openFile = async (relPath: string, start = 1, lines = lineWindow) => {
    try {
      const fv = await api.pattFile(relPath, start, lines);
      setPreview(fv);
    } catch (e) {
      toast.error(`读取文件失败: ${(e as Error).message}`);
    }
  };

  const handleCopyPath = async (txt: string, tag: string) => {
    const ok = await copyText(txt);
    if (!ok) {
      toast.error("复制失败");
      return;
    }
    setCopiedPath(tag);
    setTimeout(() => setCopiedPath(""), 1500);
  };

  return (
    <Card>
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <FolderTree className="h-4 w-4" />
              PayloadsAllTheThings 攻击载荷语料库（MIT）
            </CardTitle>
            <CardDescription className="mt-1">
              点击同步即自动浅克隆并挂载最新版本、WAF 绕过向量与 Intruder/Intruders 字典；Agent 与 Burp/ffuf
              共用同一本地只读语料库。
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {status?.available ? (
              <>
                <Badge variant="outline">{status.full_history ? "Full History" : "Shallow (--depth 1)"}</Badge>
                {status.commit_sha && (
                  <Badge variant="secondary" className="font-mono text-xs">
                    {status.branch || "HEAD"}@{status.commit_sha}
                  </Badge>
                )}
                <Badge variant="secondary">
                  {status.category_count} 分类 · {status.wordlist_count} 字典
                </Badge>
              </>
            ) : (
              <Badge variant="outline">{loading ? "检查中..." : "尚未同步"}</Badge>
            )}
            <Button size="sm" onClick={handleSync} disabled={syncing || Boolean(status?.sync_running)}>
              <RefreshCw className={`mr-1.5 h-3.5 w-3.5 ${syncing || status?.sync_running ? "animate-spin" : ""}`} />
              {syncing || status?.sync_running ? status?.sync_phase || "同步中..." : "同步 / 连接"}
            </Button>
          </div>
        </div>
        {status?.last_error && (
          <p className="mt-2 rounded bg-destructive/10 px-2.5 py-1.5 text-destructive text-xs">
            最近同步错误：{status.last_error}
          </p>
        )}
      </CardHeader>

      <CardContent className="space-y-4">
        {!status?.available ? (
          <div className="rounded-md border border-dashed p-4 text-muted-foreground text-xs">
            尚未在 <span className="font-mono">{status?.dir || "PayloadsAllTheThings 数据目录"}</span> 检测到
            PayloadsAllTheThings 语料库。无需提前手动克隆——点击右上角「同步 / 连接」即可自动拉取最新语料库与 Intruder
            字典。
          </div>
        ) : (
          <>
            <form onSubmit={runSearch} className="flex flex-wrap items-center gap-2">
              <div className="relative min-w-[240px] flex-1">
                <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-muted-foreground" />
                <Input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="搜索技术关键词 / 绕过 / 方言（如 svg waf、jinja2、gopher redis、h2c）"
                  className="pl-8 text-sm"
                />
              </div>
              <select
                value={selectedCat}
                onChange={(e) => setSelectedCat(e.target.value)}
                className="h-9 rounded-md border bg-background px-2.5 text-xs"
              >
                <option value="">全部分类 ({categories.length})</option>
                {categories.map((c) => (
                  <option key={c.name} value={c.name}>
                    {c.name} ({c.markdown_count} docs / {c.wordlist_count} wl)
                  </option>
                ))}
              </select>
              <select
                value={String(searchLimit)}
                onChange={(e) => setSearchLimit(Number(e.target.value) || 25)}
                aria-label="结果上限"
                className="h-9 rounded-md border bg-background px-2 text-xs"
              >
                <option value="25">25 条</option>
                <option value="50">50 条</option>
                <option value="100">100 条</option>
              </select>
              <Button
                type="button"
                variant={wordlistsOnly ? "default" : "outline"}
                size="sm"
                onClick={() => setWordlistsOnly((v) => !v)}
              >
                仅 Intruder 字典
              </Button>
              <Button type="submit" size="sm" variant="secondary" disabled={searching}>
                {searching ? "检索中..." : "搜索"}
              </Button>
            </form>

            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <div className="max-h-[420px] space-y-2 overflow-y-auto pr-1">
                {hits.length === 0 ? (
                  <div className="rounded border border-dashed p-6 text-center text-muted-foreground text-xs">
                    无匹配条目，尝试清空分类过滤或换一组关键词。
                  </div>
                ) : (
                  hits.map((h, i) => (
                    <button
                      type="button"
                      key={`${h.rel_path}-${h.section || i}`}
                      className="w-full cursor-pointer rounded-md border p-2.5 text-left text-xs transition hover:bg-muted/50"
                      onClick={() => void openFile(h.rel_path, 1)}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-1.5">
                        <span className="font-medium text-foreground">{h.category}</span>
                        <div className="flex items-center gap-1.5">
                          <Badge variant={h.is_wordlist ? "default" : "outline"} className="text-[10px]">
                            {h.is_wordlist ? `字典 · ${h.line_count || 0} 行` : "Markdown"}
                          </Badge>
                          <Badge variant="secondary" className="font-mono text-[10px]">
                            score {h.score}
                          </Badge>
                        </div>
                      </div>
                      <div className="mt-1 truncate font-mono text-[11px] text-primary">
                        {h.rel_path}
                        {h.section ? ` :: ${h.section}` : ""}
                      </div>
                      {h.snippet && (
                        <pre className="mt-1.5 max-h-24 overflow-hidden whitespace-pre-wrap rounded bg-muted/40 p-1.5 font-mono text-[11px] text-muted-foreground">
                          {h.snippet}
                        </pre>
                      )}
                    </button>
                  ))
                )}
              </div>

              <div className="flex max-h-[420px] flex-col rounded-md border bg-muted/20">
                {!preview ? (
                  <div className="flex flex-1 items-center justify-center p-6 text-muted-foreground text-xs">
                    点击左侧任意章节或字典查看原文与容器只读绝对路径（供 ffuf / Burp Intruder 复用）。
                  </div>
                ) : (
                  <>
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b px-3 py-2 text-xs">
                      <div className="flex min-w-0 items-center gap-1.5">
                        <FileText className="h-3.5 w-3.5 shrink-0" />
                        <span className="truncate font-medium font-mono">{preview.rel_path}</span>
                        <span className="shrink-0 text-muted-foreground">
                          ({preview.start_line}..{Math.min(preview.total_lines, preview.start_line + preview.lines - 1)}{" "}
                          / {preview.total_lines})
                        </span>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          className="h-7 px-2 text-[11px]"
                          onClick={() => void handleCopyPath(preview.abs_path, "abs")}
                        >
                          {copiedPath === "abs" ? (
                            <Check className="mr-1 h-3 w-3" />
                          ) : (
                            <Copy className="mr-1 h-3 w-3" />
                          )}
                          复制路径
                        </Button>
                        <select
                          value={String(lineWindow)}
                          onChange={(e) => {
                            const nextW = Number(e.target.value) || 300;
                            setLineWindow(nextW);
                            void openFile(preview.rel_path, preview.start_line, nextW);
                          }}
                          aria-label="每页行数"
                          className="h-7 rounded border bg-background px-1.5 text-[11px]"
                        >
                          <option value="200">200 行</option>
                          <option value="300">300 行</option>
                          <option value="500">500 行</option>
                        </select>
                        {preview.start_line > 1 && (
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-7 px-2 text-[11px]"
                            onClick={() =>
                              openFile(preview.rel_path, Math.max(1, preview.start_line - lineWindow), lineWindow)
                            }
                          >
                            上一页
                          </Button>
                        )}
                        {preview.start_line + preview.lines - 1 < preview.total_lines && (
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-7 px-2 text-[11px]"
                            onClick={() => openFile(preview.rel_path, preview.start_line + preview.lines, lineWindow)}
                          >
                            下一页
                          </Button>
                        )}
                      </div>
                    </div>
                    <pre className="flex-1 overflow-auto whitespace-pre-wrap p-3 font-mono text-[11px] leading-relaxed">
                      {preview.content}
                    </pre>
                  </>
                )}
              </div>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
