"use client";

import * as React from "react";

import { Loader2Icon, SendIcon, WrenchIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { usePollingInterval } from "@/hooks/use-polling-interval";
import { api } from "@/lib/api";
import { shouldSubmitOnKey, useChatSendMode } from "@/lib/chat-send-mode";
import type { Activity, HostFixState } from "@/lib/types";

// HostFixSheet 是「AI 诊断修复」抽屉（issue #104）：全局 hostfix 会话 +
// 宿主环境三件工具（体检 / 批量安装 / 查进度）。首次打开自动发送服务端组装
// 好的修复请求；会话跨打开复用同一条线程。
export function HostFixSheet({
  open,
  onOpenChange,
  missingCount,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  missingCount: number;
}) {
  const [state, setState] = React.useState<HostFixState | null>(null);
  const [items, setItems] = React.useState<Activity[]>([]);
  const [cursor, setCursor] = React.useState(0);
  const cursorRef = React.useRef(0);
  cursorRef.current = cursor;
  const [running, setRunning] = React.useState(false);
  const [loading, setLoading] = React.useState(false);
  const [text, setText] = React.useState("");
  const [sending, setSending] = React.useState(false);
  // first_message 只自动发一次（跨打开/组件重挂不重复发）。
  const autoSentRef = React.useRef(false);
  const sendMode = useChatSendMode();
  const convId = state?.conversation?.id ?? 0;

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const st = await api.hostFixStart();
      setState(st);
      if (st.conversation) {
        const r = await api.conversationMessages(st.conversation.id, 0);
        setItems(r.items);
        setCursor(r.cursor);
        setRunning(r.running);
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "环境修复会话加载失败");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    if (!open) return;
    void load();
  }, [open, load]);

  // 新会话 + 无历史：自动发首条修复请求（服务端已按体检结果组装）。
  React.useEffect(() => {
    if (!open || !convId || autoSentRef.current || !state?.first_message) return;
    if (items.length > 0) {
      autoSentRef.current = true; // 老会话有历史，不重发
      return;
    }
    autoSentRef.current = true;
    void api
      .sendConversationMessage(convId, state.first_message)
      .then(() => api.conversationMessages(convId, cursorRef.current))
      .then((r) => {
        if (r.items.length) setItems((prev) => [...prev, ...r.items]);
        cursorRef.current = r.cursor;
        setCursor(r.cursor);
        setRunning(true);
      })
      .catch((e) => toast.error(e instanceof Error ? e.message : "发送修复请求失败"));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, convId, state?.first_message, items.length]);

  // 回合进行中轮询 tail；使用 cursorRef + usePollingInterval 避免重建定时器并支持不可见暂停。
  usePollingInterval(
    async () => {
      if (!convId) return;
      const r = await api.conversationMessages(convId, cursorRef.current);
      if (r.items.length) setItems((prev) => [...prev, ...r.items]);
      cursorRef.current = r.cursor;
      setCursor(r.cursor);
      setRunning(r.running);
    },
    2000,
    { enabled: open && Boolean(convId) && running },
  );

  const send = async () => {
    const msg = text.trim();
    if (!msg || !convId || sending) return;
    setSending(true);
    try {
      await api.sendConversationMessage(convId, msg);
      setText("");
      const r = await api.conversationMessages(convId, cursor);
      if (r.items.length) setItems((prev) => [...prev, ...r.items]);
      setCursor(r.cursor);
      setRunning(true);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "发送失败");
    } finally {
      setSending(false);
    }
  };

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 sm:max-w-xl">
        <SheetHeader className="border-b px-4 py-3">
          <SheetTitle className="flex items-center gap-2">
            <WrenchIcon className="size-4" /> AI 环境修复
          </SheetTitle>
          <SheetDescription>
            修复助手读取体检结果、分批安装缺失工具并确认结果；manual
            类工具会给手工命令。安装走宿主助手（root），只装体检清单内的工具。
          </SheetDescription>
        </SheetHeader>

        <div className="flex flex-wrap items-center gap-2 border-b px-4 py-2 text-xs">
          <Badge variant="outline">缺失可自动安装 {missingCount} 项</Badge>
          {state?.busy && <Badge variant="secondary">正在处理上一条…</Badge>}
        </div>

        <ScrollArea className="min-h-0 flex-1">
          <div className="flex flex-col gap-2 px-4 py-3">
            {loading && (
              <div className="flex items-center gap-2 text-muted-foreground text-xs">
                <Spinner /> 正在打开修复会话…
              </div>
            )}
            {items.map((it) => (
              <div
                key={it.seq}
                className={
                  it.kind === "user"
                    ? "ml-8 rounded-lg bg-primary/10 px-3 py-2 text-sm"
                    : "rounded-md bg-muted/60 px-3 py-2 text-sm"
                }
              >
                <div className="mb-0.5 flex items-center gap-2 text-muted-foreground text-[11px]">
                  <span>{it.worker || it.kind}</span>
                  {it.tool && <span className="font-mono">{it.tool}</span>}
                </div>
                <div className="whitespace-pre-wrap break-words">{it.summary}</div>
              </div>
            ))}
            {running && (
              <div className="flex items-center gap-2 text-muted-foreground text-xs">
                <Loader2Icon className="size-3 animate-spin" /> 修复助手正在处理…
              </div>
            )}
          </div>
        </ScrollArea>

        <div className="border-t px-4 py-3">
          <Textarea
            value={text}
            onChange={(e) => setText(e.target.value)}
            onKeyDown={(e) => {
              if (shouldSubmitOnKey(e, sendMode)) {
                e.preventDefault();
                void send();
              }
            }}
            placeholder="例如：先把侦察和 Web 打点类装齐；xx 工具刚才装失败了再试一次"
            rows={3}
            className="resize-none"
          />
          <div className="mt-2 flex items-center justify-between">
            <span className="text-muted-foreground text-xs">修复助手只有宿主环境三件工具，无法执行其他操作。</span>
            <Button size="sm" onClick={() => void send()} disabled={!text.trim() || sending || !convId}>
              {sending ? <Spinner data-icon="inline-start" /> : <SendIcon className="size-4" />}
              发送
            </Button>
          </div>
        </div>
      </SheetContent>
    </Sheet>
  );
}
