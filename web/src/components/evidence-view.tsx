"use client";

import * as React from "react";

import { CopyIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { cn, copyText } from "@/lib/utils";

// EvidenceView 把 agent 写的 evidence 自由文本（curl 命令 + # 小节注释 + JSON
// 响应混排）渲染成可读的分块排版（用户反馈：原来一整坨 pre 太草率）。纯展示层
// 解析，不改数据：
//   - '# ' 开头        → 小节标题（主色、上边距分隔）
//   - ``` 围栏          → 代码块
//   - '{' 开头的长行    → 尝试 JSON 美化（parse 失败原样），超长默认折叠到 12 行
//   - 其余行            → 等宽段落（保留 curl 命令原样）
function asString(v: string | null | undefined): string {
  return v ?? "";
}

export function EvidenceView({ text, className }: { text: string; className?: string }) {
  const blocks = React.useMemo(() => parseEvidence(asString(text)), [text]);
  const [copied, setCopied] = React.useState(false);
  const copyTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  React.useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  const copy = async () => {
    if (await copyText(text)) {
      setCopied(true);
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
      copyTimerRef.current = setTimeout(() => setCopied(false), 1500);
    }
  };

  return (
    <div className={cn("relative", className)}>
      <Button
        variant="ghost"
        size="icon-sm"
        className="absolute top-1 right-1 z-10"
        aria-label="复制证据原文"
        title="复制原文"
        onClick={() => void copy()}
      >
        <CopyIcon className={copied ? "text-primary" : undefined} />
      </Button>
      <div className="flex flex-col gap-2 font-mono text-xs">
        {blocks.map((b) => {
          if (b.kind === "title") {
            return (
              <div
                key={b.key}
                className="mt-2 mb-1 border-primary/40 border-l-2 pl-2 font-semibold text-foreground first:mt-0"
              >
                {b.text}
              </div>
            );
          }
          if (b.kind === "json") {
            return <JsonBlock key={b.key} raw={b.text} />;
          }
          if (b.kind === "code") {
            return (
              <pre key={b.key} className="overflow-x-auto whitespace-pre-wrap rounded border bg-muted/60 px-2 py-1.5">
                {b.text}
              </pre>
            );
          }
          if (b.kind === "list") {
            return (
              <div key={b.key} className="flex gap-1.5">
                <span className="select-none text-muted-foreground">•</span>
                <span className="whitespace-pre-wrap">{b.text}</span>
              </div>
            );
          }
          return (
            <div key={b.key} className="whitespace-pre-wrap">
              {b.text}
            </div>
          );
        })}
      </div>
    </div>
  );
}

function JsonBlock({ raw }: { raw: string }) {
  const pretty = React.useMemo(() => {
    try {
      return JSON.stringify(JSON.parse(raw), null, 2);
    } catch {
      return raw;
    }
  }, [raw]);
  const [expanded, setExpanded] = React.useState(false);
  const lines = pretty.split("\n");
  const clipped = !expanded && lines.length > 12;
  return (
    <div className="rounded border bg-muted/60">
      <pre className={cn("overflow-auto whitespace-pre px-2 py-1.5", clipped ? "max-h-72 overflow-y-auto" : "")}>
        {clipped ? `${lines.slice(0, 12).join("\n")}\n…` : pretty}
      </pre>
      {lines.length > 12 && (
        <button
          type="button"
          className="w-full border-t px-2 py-1 text-left text-[11px] text-muted-foreground hover:text-foreground"
          onClick={() => setExpanded(!expanded)}
        >
          {expanded ? "收起 JSON" : `展开 JSON（共 ${lines.length} 行）`}
        </button>
      )}
    </div>
  );
}

type Block = { kind: "title" | "json" | "code" | "list" | "text"; text: string; key: string };

export function parseEvidence(text: string): Block[] {
  const lines = asString(text).replace(/\r\n/g, "\n").split("\n");
  const blocks: Block[] = [];
  const seen = new Map<string, number>();
  let buf: string[] = [];
  let inFence = false;

  const pushBlock = (kind: Block["kind"], blockText: string) => {
    const sig = `${kind}:${blockText.slice(0, 48)}`;
    const occ = (seen.get(sig) ?? 0) + 1;
    seen.set(sig, occ);
    blocks.push({ kind, text: blockText, key: `${sig}#${occ}` });
  };

  const flushText = () => {
    if (buf.length) {
      pushBlock("text", buf.join("\n"));
      buf = [];
    }
  };

  for (const ln of lines) {
    const trimmed = ln.trim();
    if (trimmed.startsWith("```")) {
      flushText();
      inFence = !inFence;
      continue;
    }
    if (inFence) {
      pushBlock("code", ln);
      continue;
    }
    // JSON 行（以 { 或 [ 开头且能 parse → 独立美化块；跨行 JSON 由 parse 失败兜底原样）
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try {
        JSON.parse(trimmed);
        flushText();
        pushBlock("json", trimmed);
        continue;
      } catch {
        // 非完整 JSON 行（例如带时间戳的日志行），按普通文本渲染
      }
    }
    if (/^#{1,4}\s/.test(trimmed)) {
      flushText();
      pushBlock("title", trimmed.replace(/^#+\s*/, ""));
      continue;
    }
    if (/^[-*]\s/.test(trimmed)) {
      flushText();
      pushBlock("list", trimmed.replace(/^[-*]\s*/, ""));
      continue;
    }
    if (trimmed === "") {
      flushText();
      continue;
    }
    buf.push(ln);
  }
  flushText();
  return blocks;
}
