"use client";

import * as React from "react";

import { CheckIcon, CopyIcon, FileDownIcon, FileTextIcon } from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import { copyText } from "@/lib/utils";

export function ReportTab({ taskId }: { taskId: string }) {
  const [report, setReport] = React.useState<string>("");
  const [loading, setLoading] = React.useState(true);
  const [copied, setCopied] = React.useState(false);
  const [exporting, setExporting] = React.useState(false);
  const [lang, setLang] = React.useState<"auto" | "en" | "zh">("auto");

  const apiLang = lang === "auto" ? undefined : lang;

  React.useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .report(taskId, apiLang)
      .then((text) => {
        if (active) setReport(text);
      })
      .catch(() => {
        if (active) setReport("");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [taskId, apiLang]);

  async function copy() {
    if (!report) return;
    const ok = await copyText(report);
    if (ok) {
      setCopied(true);
      toast.success("已复制 Markdown");
      setTimeout(() => setCopied(false), 1500);
    } else {
      toast.error("复制失败，请手动选择文本复制");
    }
  }

  let content: React.ReactNode;
  if (loading) {
    content = (
      <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        加载中…
      </div>
    );
  } else if (report) {
    content = (
      <div className="max-h-[60vh] overflow-auto rounded-md border bg-muted/20 p-4">
        <Markdown text={report} />
      </div>
    );
  } else {
    content = (
      <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        暂无报告
      </div>
    );
  }

  return (
    <Card>
      <CardHeader className="flex-row flex-wrap items-center justify-between gap-2">
        <CardTitle className="flex items-center gap-2 text-sm">
          <FileTextIcon className="size-4" /> 渗透测试报告（Markdown）
        </CardTitle>
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex rounded-md border bg-muted/40 p-0.5 text-xs">
            {(
              [
                ["auto", "自动"],
                ["en", "English"],
                ["zh", "中文"],
              ] as const
            ).map(([k, label]) => (
              <button
                key={k}
                type="button"
                onClick={() => setLang(k)}
                className={`rounded px-2 py-1 transition-colors ${
                  lang === k ? "bg-background font-medium shadow-xs" : "text-muted-foreground hover:text-foreground"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
          {report && (
            <Button size="sm" variant="outline" onClick={copy}>
              {copied ? <CheckIcon /> : <CopyIcon />} 复制
            </Button>
          )}
          {report && (
            <>
              <Button
                size="sm"
                variant="outline"
                disabled={exporting}
                onClick={async () => {
                  setExporting(true);
                  try {
                    await api.downloadTaskReport(taskId, "md", apiLang);
                    toast.success("Markdown 报告已开始下载");
                  } catch (e) {
                    toast.error(`导出失败：${(e as Error).message}`);
                  } finally {
                    setExporting(false);
                  }
                }}
              >
                Markdown
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={exporting}
                onClick={async () => {
                  setExporting(true);
                  try {
                    await api.downloadTaskDocx(taskId, apiLang);
                    toast.success("Word 已开始下载（含证据附件，文件较大请稍候）");
                  } catch (e) {
                    toast.error(`导出失败：${(e as Error).message}`);
                  } finally {
                    setExporting(false);
                  }
                }}
              >
                {exporting ? <Spinner data-icon="inline-start" /> : <FileDownIcon />}{" "}
                {exporting ? "导出中…" : "导出 Word"}
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={exporting}
                onClick={async () => {
                  setExporting(true);
                  try {
                    await api.downloadTaskReport(taskId, "html", apiLang);
                    toast.success("HTML 报告已开始下载");
                  } catch (e) {
                    toast.error(`导出失败：${(e as Error).message}`);
                  } finally {
                    setExporting(false);
                  }
                }}
              >
                HTML
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={exporting}
                onClick={async () => {
                  setExporting(true);
                  try {
                    await api.downloadTaskReport(taskId, "pdf", apiLang);
                    toast.success("PDF 报告已开始下载");
                  } catch (e) {
                    toast.error(`导出失败：${(e as Error).message}`);
                  } finally {
                    setExporting(false);
                  }
                }}
              >
                PDF
              </Button>
            </>
          )}
        </div>
      </CardHeader>
      <CardContent>{content}</CardContent>
    </Card>
  );
}
