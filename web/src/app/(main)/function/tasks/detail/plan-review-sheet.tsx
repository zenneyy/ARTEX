"use client";

import * as React from "react";

import { BrainIcon, Loader2Icon, PauseIcon, PlayIcon, SendIcon } from "lucide-react";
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
import { statusMeta } from "@/lib/status";
import type { Activity, PlanReviewState } from "@/lib/types";

// PlanReviewSheet is the task-level “规划纠偏” drawer: it shows the current plan
// snapshot above a task-bound conversation with the planreview agent. The agent
// has no execution/frontier tools — it can only re-rank, pause/resume, steer,
// kill, and hand proposals to the planner.
export function PlanReviewSheet({
  taskId,
  open,
  onOpenChange,
  terminal = false,
}: {
  taskId: string;
  open: boolean;
  onOpenChange: (v: boolean) => void;
  terminal?: boolean;
}) {
  const [state, setState] = React.useState<PlanReviewState | null>(null);
  const [items, setItems] = React.useState<Activity[]>([]);
  const [cursor, setCursor] = React.useState(0);
  const [running, setRunning] = React.useState(false);
  const [loading, setLoading] = React.useState(false);
  const [text, setText] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const [showAllIntents, setShowAllIntents] = React.useState(false);
  const sendMode = useChatSendMode();
  const convId = state?.conversation?.id ?? 0;

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      let st = await api.getTaskPlanReview(taskId);
      if (!st.conversation && !terminal) {
        try {
          st = await api.startTaskPlanReview(taskId);
        } catch {
          // Keep GET snapshot when task turned terminal or chat agent is unavailable.
        }
      }
      setState(st);
      if (st.conversation) {
        const r = await api.conversationMessages(st.conversation.id, 0);
        setItems(r.items);
        setCursor(r.cursor);
        setRunning(r.running);
      } else {
        setItems([]);
        setCursor(0);
        setRunning(false);
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "规划纠偏会话加载失败");
    } finally {
      setLoading(false);
    }
  }, [taskId, terminal]);

  React.useEffect(() => {
    if (!open) return;
    void load();
  }, [open, load]);

  // Tail while a turn runs; the same endpoint is cheap and returns only new steps.
  const pollMessages = React.useCallback(async () => {
    if (!convId) return;
    const r = await api.conversationMessages(convId, cursor);
    if (r.items.length) setItems((prev) => [...prev, ...r.items]);
    setCursor(r.cursor);
    setRunning(r.running);
  }, [convId, cursor]);

  usePollingInterval(pollMessages, open && convId && running ? 2000 : null);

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

  const snap = state?.snapshot;

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 sm:max-w-xl">
        <SheetHeader className="border-b px-4 py-3">
          <SheetTitle className="flex items-center gap-2">
            <BrainIcon className="size-4" /> 规划纠偏
          </SheetTitle>
          <SheetDescription>
            只调整现有计划：优先级 / 暂停恢复 / 纠偏终止 / 新方向提案。不会直接创建意图，规划者仍是唯一派发者。
          </SheetDescription>
        </SheetHeader>

        {snap && (
          <div className="border-b px-4 py-3">
            {snap.goal && <p className="mb-2 line-clamp-2 text-muted-foreground text-xs">目标：{snap.goal}</p>}
            <div className="flex flex-wrap gap-1.5">
              {snap.goals.map((g) => (
                <Badge key={g.id} variant={g.state === "met" ? "default" : "secondary"} className="max-w-full truncate">
                  {g.text || `目标 #${g.id}`} · {statusMeta("goal", g.state).label}
                </Badge>
              ))}
              {snap.goals.length === 0 && <span className="text-muted-foreground text-xs">暂无目标</span>}
            </div>
            <div className="mt-2 flex flex-col gap-1">
              {(showAllIntents ? snap.intents : snap.intents.slice(0, 8)).map((it) => (
                <div key={it.id} className="flex min-w-0 items-center gap-2 text-xs">
                  <Badge variant="outline" className="shrink-0 font-mono">
                    #{it.id} · P{it.priority}
                  </Badge>
                  <Badge
                    variant={(() => {
                      if (it.state === "running") return "default";
                      return it.state === "paused" ? "outline" : "secondary";
                    })()}
                    className="shrink-0"
                  >
                    {it.state === "running" && <PlayIcon className="size-3" />}
                    {it.state === "paused" && <PauseIcon className="size-3" />}
                    {statusMeta("intent", it.state).label}
                  </Badge>
                  <span className="min-w-0 truncate" title={it.summary}>
                    {it.summary}
                  </span>
                </div>
              ))}
              {snap.intents.length > 8 && (
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  className="mt-0.5 self-start text-muted-foreground"
                  onClick={() => setShowAllIntents((v) => !v)}
                >
                  {showAllIntents ? "收起意图" : `展开全部意图（共 ${snap.intents.length} 条）`}
                </Button>
              )}
              {snap.intents.length === 0 && (
                <span className="text-muted-foreground text-xs">当前没有待领/运行中的意图</span>
              )}
            </div>
          </div>
        )}

        <ScrollArea className="min-h-0 flex-1">
          <div className="flex flex-col gap-2 px-4 py-3">
            {loading && (
              <div className="flex items-center gap-2 text-muted-foreground text-xs">
                <Spinner /> 正在加载规划态势…
              </div>
            )}
            {items.map((it) => {
              let itemClass = "rounded-md bg-muted/60 px-3 py-2 text-sm";
              if (it.kind === "user") itemClass = "ml-8 rounded-lg bg-primary/10 px-3 py-2 text-sm";
              else if (it.kind === "plan_change") itemClass = "rounded-md border border-dashed px-3 py-2 text-xs";
              return (
                <div key={it.seq} className={itemClass}>
                  <div className="mb-0.5 flex items-center gap-2 text-[11px] text-muted-foreground">
                    <span>{it.worker || it.kind}</span>
                    {it.tool && <span className="font-mono">{it.tool}</span>}
                    {it.kind === "plan_change" && <Badge variant="outline">计划变更</Badge>}
                  </div>
                  <div className="whitespace-pre-wrap break-words">{it.summary}</div>
                </div>
              );
            })}
            {running && (
              <div className="flex items-center gap-2 text-muted-foreground text-xs">
                <Loader2Icon className="size-3 animate-spin" /> 规划助手正在研判…
              </div>
            )}
          </div>
        </ScrollArea>

        <div className="border-t px-4 py-3">
          <Textarea
            value={text}
            onChange={(e) => setText(e.target.value)}
            disabled={terminal}
            onKeyDown={(e) => {
              if (shouldSubmitOnKey(e, sendMode)) {
                e.preventDefault();
                void send();
              }
            }}
            placeholder={
              terminal
                ? "任务已结束，当前为只读回看模式"
                : "例如：先停掉低价值方向，把权限提升优先级提到 9；另外补一条未授权访问 /api/admin 的方向"
            }
            rows={3}
            className="resize-none"
          />
          <div className="mt-2 flex items-center justify-between">
            <span className="text-muted-foreground text-xs">
              {terminal ? "任务已结束：仅可查看历史规划态势与对话。" : "规划助手可读写本任务计划，但不会执行目标操作。"}
            </span>
            <Button
              size="sm"
              onClick={() => void send()}
              disabled={!(!terminal && text.trim().length > 0 && !sending && Boolean(convId))}
            >
              {sending ? <Spinner data-icon="inline-start" /> : <SendIcon className="size-4" />}
              发送
            </Button>
          </div>
        </div>
      </SheetContent>
    </Sheet>
  );
}
