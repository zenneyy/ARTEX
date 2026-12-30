"use client";

import * as React from "react";

import {
  CheckIcon,
  CopyIcon,
  DownloadIcon,
  KeyRoundIcon,
  MonitorIcon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  SendIcon,
  SquareIcon,
  TerminalIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useConfirm } from "@/components/ui/confirm-dialog";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { usePollingInterval } from "@/hooks/use-polling-interval";
import { api } from "@/lib/api";
import type { C2NativeEvent, C2NativeListener, C2NativeSession, C2NativeTask, C2NCapabilities } from "@/lib/types";
import { copyText } from "@/lib/utils";

// 原生 C2（脚本植入体）：HTTP Beacon 监听器 + HMAC 注册 + AES-GCM 会话。
// 公开版审批边界：植入体注册落 pending，必须人工批准才 online；拒绝是终态。

// 列表里统一用中文状态；未知值原样透出（后端新增状态时不会显示空白）。
const C2_STATUS_LABEL: Record<string, string> = {
  running: "运行中",
  stopped: "已停止",
  error: "异常",
  pending: "待审批",
  online: "在线",
  offline: "离线",
  rejected: "已拒绝",
  delivered: "已下发",
  done: "完成",
  failed: "失败",
  cancelled: "已取消",
  approved: "已批准",
  required: "待审批",
};
const c2Label = (s: string) => C2_STATUS_LABEL[s] ?? s;

function sessionBadgeVariant(s: string): "default" | "outline" | "destructive" | "secondary" {
  if (s === "online") return "default";
  if (s === "pending") return "outline";
  if (s === "rejected") return "destructive";
  return "secondary";
}

function statusBadgeVariant(s: string): "default" | "outline" | "destructive" | "secondary" {
  if (s === "running" || s === "online") return "default";
  if (s === "error" || s === "rejected") return "destructive";
  if (s === "pending") return "outline";
  return "secondary";
}

function taskBadgeVariant(s: string): "default" | "destructive" | "secondary" {
  if (s === "done") return "default";
  if (s === "failed") return "destructive";
  return "secondary";
}

const FALLBACK_CAPS: C2NCapabilities = {
  kinds: ["http", "https", "tcp"],
  os: ["linux", "windows", "macos"],
  formats: ["python", "powershell", "bash"],
};

const KIND_LABELS: Record<string, string> = {
  http: "HTTP Beacon",
  https: "HTTPS Beacon",
  tcp: "TCP",
};

const OS_LABELS: Record<string, string> = {
  linux: "Linux",
  windows: "Windows",
  macos: "macOS",
  darwin: "macOS (Darwin)",
};

const FORMAT_LABELS: Record<string, string> = {
  python: "Python",
  powershell: "PowerShell 7",
  bash: "Bash / POSIX Shell",
};

export function C2NativeCard() {
  const confirm = useConfirm();
  const [caps, setCaps] = React.useState<C2NCapabilities>(FALLBACK_CAPS);
  const [listeners, setListeners] = React.useState<C2NativeListener[]>([]);
  const [sessions, setSessions] = React.useState<C2NativeSession[]>([]);
  const [selectedListener, setSelectedListener] = React.useState<number | null>(null);
  const [selectedSession, setSelectedSession] = React.useState<C2NativeSession | null>(null);
  const [tasks, setTasks] = React.useState<C2NativeTask[]>([]);
  const [events, setEvents] = React.useState<C2NativeEvent[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [createOpen, setCreateOpen] = React.useState(false);
  const [creating, setCreating] = React.useState(false);
  const [form, setForm] = React.useState({
    task_id: "",
    name: "",
    kind: "http",
    bind_host: "127.0.0.1",
    port: "",
    base_url: "",
  });
  const [payloadFor, setPayloadFor] = React.useState<C2NativeListener | null>(null);
  const [payloadForm, setPayloadForm] = React.useState({ os: "linux", format: "python", ttl: "1440" });
  const [payloadBusy, setPayloadBusy] = React.useState(false);
  const [script, setScript] = React.useState("");
  const [command, setCommand] = React.useState("");
  const [requireApproval, setRequireApproval] = React.useState(false);
  const [running, setRunning] = React.useState(false);
  const [approving, setApproving] = React.useState<number | null>(null);

  const load = React.useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      try {
        const r = await api.c2NativeListeners();
        setListeners(r.listeners);
        const s = await api.c2NativeSessions({ listener_id: selectedListener ?? undefined });
        setSessions(s.sessions);
        if (selectedListener) {
          const e = await api.c2NativeEvents(selectedListener);
          setEvents(e.events);
        } else {
          setEvents([]);
        }
      } catch (e) {
        if (!silent) toast.error(`加载原生 C2 失败：${String(e)}`);
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [selectedListener],
  );

  React.useEffect(() => {
    void load(false);
    api
      .c2nCapabilities()
      .then((c) => {
        if (c && (c.kinds?.length || c.os?.length || c.formats?.length)) {
          setCaps({
            kinds: c.kinds?.length ? c.kinds : FALLBACK_CAPS.kinds,
            os: c.os?.length ? c.os : FALLBACK_CAPS.os,
            formats: c.formats?.length ? c.formats : FALLBACK_CAPS.formats,
          });
        }
      })
      .catch(() => {
        /* keep fallback capabilities when offline */
      });
  }, [load]);

  // 监听器状态/会话/事件在变（目标回连随时进来），8s 轮询与页面同节奏（静默刷新避免 loading 闪烁）。
  usePollingInterval(() => load(true), 8000);

  const loadTasks = React.useCallback(async (sessionId: number) => {
    try {
      const r = await api.c2NativeTasks(sessionId);
      setTasks(r.tasks);
    } catch (e) {
      toast.error(`读取任务失败：${String(e)}`);
    }
  }, []);

  React.useEffect(() => {
    if (!selectedSession) return;
    void loadTasks(selectedSession.id);
  }, [selectedSession, loadTasks]);

  usePollingInterval(() => (selectedSession ? loadTasks(selectedSession.id) : undefined), 5000, {
    enabled: Boolean(selectedSession),
  });

  const create = async () => {
    const taskId = Number(form.task_id);
    const port = Number(form.port);
    if (!taskId || !port || !form.base_url.trim()) {
      toast.error("任务 ID、端口、回连基地址必填");
      return;
    }
    setCreating(true);
    try {
      await api.c2NativeCreateListener({
        task_id: taskId,
        name: form.name || undefined,
        kind: form.kind || caps.kinds[0] || "http",
        bind_host: form.bind_host,
        port,
        base_url: form.base_url.trim(),
      });
      toast.success("监听器已创建并启动");
      setCreateOpen(false);
      setForm({ task_id: "", name: "", kind: caps.kinds[0] || "http", bind_host: "127.0.0.1", port: "", base_url: "" });
      void load();
    } catch (e) {
      toast.error(`创建失败：${String(e)}`);
    } finally {
      setCreating(false);
    }
  };

  const toggle = async (l: C2NativeListener) => {
    try {
      if (l.status === "running") await api.c2NativeStop(l.id);
      else await api.c2NativeStart(l.id);
      void load();
    } catch (e) {
      toast.error(`操作失败：${String(e)}`);
    }
  };

  const remove = async (l: C2NativeListener) => {
    const ok = await confirm({
      title: `删除监听器「${l.name}」？`,
      description: "已上线会话与任务历史会一并删除，此操作不可撤销。",
      confirmText: "删除",
      destructive: true,
    });
    if (!ok) return;
    try {
      await api.c2NativeDelete(l.id);
      if (selectedListener === l.id) setSelectedListener(null);
      void load(true);
    } catch (e) {
      toast.error(`删除失败：${String(e)}`);
    }
  };

  const generate = async () => {
    if (!payloadFor) return;
    setPayloadBusy(true);
    try {
      const rawTtl = payloadForm.ttl.trim();
      const parsedTtl = Number(rawTtl);
      let ttlMinutes = 1440;
      if (rawTtl !== "" && Number.isFinite(parsedTtl) && parsedTtl >= 0) {
        ttlMinutes = Math.floor(parsedTtl);
      }
      const r = await api.c2NativePayload(payloadFor.id, {
        os: payloadForm.os,
        format: payloadForm.format,
        ttl_minutes: ttlMinutes,
      });
      setScript(r.script);
      toast.success("载荷已生成（脚本只显示这一次）");
    } catch (e) {
      toast.error(`生成失败：${String(e)}`);
    } finally {
      setPayloadBusy(false);
    }
  };

  // 会话审批：批准=放行上线（才能下发任务）；拒绝=终态（密钥丢弃）。
  const decideSession = async (s: C2NativeSession, approve: boolean) => {
    setApproving(s.id);
    try {
      await api.c2NativeApproveSession(s.id, approve);
      toast.success(approve ? `会话 #${s.id} 已批准上线` : `会话 #${s.id} 已拒绝（终态）`);
      if (selectedSession?.id === s.id && !approve) setSelectedSession(null);
      void load();
    } catch (e) {
      toast.error(`审批失败：${String(e)}`);
    } finally {
      setApproving(null);
    }
  };

  const run = async () => {
    if (!selectedSession || !command.trim()) return;
    setRunning(true);
    try {
      await api.c2NativeRun(selectedSession.id, command.trim(), requireApproval);
      setCommand("");
      toast.success(requireApproval ? "任务已入队，等待审批" : "任务已下发");
      void loadTasks(selectedSession.id);
    } catch (e) {
      toast.error(`下发失败：${String(e)}`);
    } finally {
      setRunning(false);
    }
  };

  const statusBadge = (s: string) => <Badge variant={statusBadgeVariant(s)}>{c2Label(s)}</Badge>;

  const visibleSessions = selectedListener ? sessions.filter((s) => s.listener_id === selectedListener) : sessions;
  const pendingCount = visibleSessions.filter((s) => s.status === "pending").length;
  const emptyTaskMessage = (() => {
    if (!selectedSession) return "先在左侧选择一条在线会话";
    if (selectedSession.status === "online") return "暂无任务";
    return `会话${c2Label(selectedSession.status)}：只有「在线」会话能下发任务`;
  })();

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
        <div>
          <CardTitle className="flex items-center gap-2 text-base">
            <TerminalIcon className="size-4" /> 原生 C2（脚本植入体）
          </CardTitle>
          <p className="mt-1 text-muted-foreground text-xs">
            HTTP Beacon 监听器 + 脚本植入体（PowerShell 7 / Python）。植入体注册后
            <b>必须人工审批</b>才会上线；拒绝为终态。base_url 需目标可达，公网端口自行放行。
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="icon" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} />
          </Button>
          <Button onClick={() => setCreateOpen(true)}>
            <PlusIcon className="size-4" /> 新建监听器
          </Button>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        <Table className="w-full table-fixed">
          <TableHeader>
            <TableRow>
              <TableHead className="w-28">名称</TableHead>
              <TableHead className="w-40">监听地址</TableHead>
              <TableHead className="w-24">状态</TableHead>
              <TableHead className="w-28">在线会话</TableHead>
              <TableHead className="w-auto">回连基地址</TableHead>
              <TableHead className="w-40 text-right">操作</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {listeners.length === 0 && (
              <TableRow>
                <TableCell colSpan={6} className="py-8 text-center text-muted-foreground text-sm">
                  {loading ? "加载中…" : "还没有原生 C2 监听器"}
                </TableCell>
              </TableRow>
            )}
            {listeners.map((l) => {
              const online = sessions.filter((s) => s.listener_id === l.id && s.status === "online").length;
              const waiting = sessions.filter((s) => s.listener_id === l.id && s.status === "pending").length;
              return (
                <TableRow key={l.id} className={selectedListener === l.id ? "bg-muted/50" : ""}>
                  <TableCell className="text-xs">
                    <button
                      type="button"
                      className="truncate font-medium hover:underline"
                      onClick={() => {
                        setSelectedListener(l.id);
                        setSelectedSession(null);
                      }}
                    >
                      {l.name}
                    </button>
                    <div className="text-[10px] text-muted-foreground">
                      #{l.id} · 任务 {l.task_id}
                    </div>
                  </TableCell>
                  <TableCell className="font-mono text-xs">
                    {l.bind_host}:{l.port}
                  </TableCell>
                  <TableCell>{statusBadge(l.status)}</TableCell>
                  <TableCell className="text-xs">
                    {online}
                    {waiting > 0 && <span className="text-muted-foreground">（待审批 {waiting}）</span>}
                  </TableCell>
                  <TableCell className="truncate font-mono text-xs" title={l.base_url}>
                    {l.base_url || "—"}
                  </TableCell>
                  <TableCell className="text-right">
                    <div className="flex justify-end gap-1">
                      <Button
                        variant="ghost"
                        size="icon"
                        title={l.status === "running" ? "停止" : "启动"}
                        onClick={() => void toggle(l)}
                      >
                        {l.status === "running" ? <SquareIcon className="size-4" /> : <PlayIcon className="size-4" />}
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon"
                        title="生成载荷"
                        onClick={() => {
                          setPayloadFor(l);
                          setScript("");
                        }}
                      >
                        <KeyRoundIcon className="size-4" />
                      </Button>
                      <Button variant="ghost" size="icon" title="删除" onClick={() => void remove(l)}>
                        <Trash2Icon className="size-4 text-destructive" />
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>

        <div className="grid gap-3 lg:grid-cols-2">
          <div className="rounded-lg border">
            <div className="flex items-center justify-between border-b px-3 py-2 font-medium text-xs">
              <span className="flex items-center gap-1">
                <MonitorIcon className="size-3.5" /> 会话（{visibleSessions.length}
                {pendingCount > 0 && <>，待审批 {pendingCount}</>}）
              </span>
              <span className="text-muted-foreground">{selectedListener ? "已选监听器" : "全部监听器"}</span>
            </div>
            <div className="max-h-72 overflow-auto">
              {visibleSessions.length === 0 && (
                <p className="p-3 text-muted-foreground text-xs">
                  暂无会话。生成载荷并在目标执行后，注册记录会出现在这里等待审批。
                </p>
              )}
              {visibleSessions.map((s) => (
                <div
                  key={s.id}
                  className={`flex items-center gap-2 border-b px-3 py-2 text-xs last:border-0 ${
                    selectedSession?.id === s.id ? "bg-muted/60" : ""
                  }`}
                >
                  <button
                    type="button"
                    className="flex min-w-0 flex-1 items-center gap-2 text-left"
                    onClick={() => setSelectedSession(s)}
                  >
                    <Badge variant={sessionBadgeVariant(s.status)} className="shrink-0">
                      {c2Label(s.status)}
                    </Badge>
                    <span className="min-w-0 flex-1 truncate" title={`${s.username}@${s.host}`}>
                      {s.username}@{s.host}
                    </span>
                    <span className="shrink-0 text-[10px] text-muted-foreground">
                      {s.os}/{s.arch}
                    </span>
                    <span className="shrink-0 font-mono text-[10px] text-muted-foreground" title={s.remote_addr}>
                      {s.remote_addr}
                    </span>
                  </button>
                  {s.status === "pending" && (
                    <span className="flex shrink-0 gap-1">
                      <Button
                        size="sm"
                        className="h-6 px-2"
                        disabled={approving === s.id}
                        title="批准上线（之后才能下发任务）"
                        onClick={() => void decideSession(s, true)}
                      >
                        <CheckIcon className="size-3" /> 批准
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-6 px-2 text-destructive"
                        disabled={approving === s.id}
                        title="拒绝（终态，密钥丢弃）"
                        onClick={() => void decideSession(s, false)}
                      >
                        <XIcon className="size-3" /> 拒绝
                      </Button>
                    </span>
                  )}
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-lg border">
            <div className="flex items-center justify-between border-b px-3 py-2 font-medium text-xs">
              <span>任务控制台</span>
              <span className="text-muted-foreground">
                {selectedSession
                  ? `${selectedSession.username}@${selectedSession.host}（${c2Label(selectedSession.status)}）`
                  : "未选择会话"}
              </span>
            </div>
            <div className="max-h-56 space-y-2 overflow-auto p-3">
              {tasks.length === 0 && <p className="text-muted-foreground text-xs">{emptyTaskMessage}</p>}
              {[...tasks].reverse().map((t) => (
                <div key={t.id} className="rounded border bg-muted/20 p-2 text-xs">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge variant="outline" className="font-mono">
                      #{t.id}
                    </Badge>
                    <Badge variant={taskBadgeVariant(t.status)}>{c2Label(t.status)}</Badge>
                    {t.approval_status !== "approved" && (
                      <Badge variant={t.approval_status === "rejected" ? "destructive" : "outline"}>
                        审批：{c2Label(t.approval_status)}
                      </Badge>
                    )}
                    <code className="min-w-0 flex-1 truncate font-mono">{t.command}</code>
                    {t.approval_status === "required" && t.status === "pending" && (
                      <>
                        <Button
                          size="sm"
                          className="h-6 px-2"
                          onClick={() => {
                            if (!selectedSession) return;
                            const sid = selectedSession.id;
                            void api.c2NativeApprove(t.id, true).then(() => loadTasks(sid));
                          }}
                        >
                          批准
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          className="h-6 px-2"
                          onClick={() => {
                            if (!selectedSession) return;
                            const sid = selectedSession.id;
                            void api.c2NativeApprove(t.id, false).then(() => loadTasks(sid));
                          }}
                        >
                          拒绝
                        </Button>
                      </>
                    )}
                    {(t.status === "pending" || t.status === "running") && (
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-6 px-2 text-destructive"
                        onClick={() => {
                          if (!selectedSession) return;
                          const sid = selectedSession.id;
                          void api.c2NativeCancel(t.id).then(() => {
                            toast.success(`任务 #${t.id} 已取消`);
                            return loadTasks(sid);
                          });
                        }}
                      >
                        取消
                      </Button>
                    )}
                  </div>
                  {t.output && (
                    <pre className="mt-1 max-h-32 overflow-auto whitespace-pre-wrap break-words">{t.output}</pre>
                  )}
                  {t.error && <p className="mt-1 text-destructive">{t.error}</p>}
                </div>
              ))}
            </div>
            <div className="border-t p-3">
              <div className="flex gap-2">
                <Input
                  value={command}
                  onChange={(e) => setCommand(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && !e.shiftKey) {
                      e.preventDefault();
                      void run();
                    }
                  }}
                  placeholder={selectedSession?.status === "online" ? "id / whoami" : "先选择一条在线会话"}
                  disabled={selectedSession?.status !== "online"}
                  className="font-mono text-xs"
                />
                <Button
                  onClick={() => void run()}
                  disabled={selectedSession?.status !== "online" || !command.trim() || running}
                >
                  <SendIcon className="size-4" /> 下发
                </Button>
              </div>
              <label className="mt-1 flex items-center gap-2 text-muted-foreground text-xs">
                <input
                  type="checkbox"
                  checked={requireApproval}
                  onChange={(e) => setRequireApproval(e.target.checked)}
                />
                需要审批后才下发
              </label>
            </div>
          </div>
        </div>

        {selectedListener && events.length > 0 && (
          <div className="rounded-lg border">
            <div className="border-b px-3 py-2 font-medium text-xs">监听器事件</div>
            <div className="max-h-40 overflow-auto p-3 text-xs">
              {events.map((e) => (
                <div key={e.id} className="flex gap-2 border-b py-1 last:border-0">
                  <span className="shrink-0 text-muted-foreground">
                    {new Date(e.created_at).toLocaleTimeString("zh-CN")}
                  </span>
                  <Badge variant={e.level === "error" ? "destructive" : "outline"} className="h-5 shrink-0">
                    {e.category || e.level}
                  </Badge>
                  <span className="min-w-0 break-words">{e.message}</span>
                </div>
              ))}
            </div>
          </div>
        )}
      </CardContent>

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>新建原生 C2 监听器</DialogTitle>
            <DialogDescription>
              监听器在本机端口启动；base_url 是植入体实际回连的地址（反代/TLS 终止后的地址）。植入体上线后需人工审批。
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-3">
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label>任务 ID</Label>
                <Input
                  value={form.task_id}
                  onChange={(e) => setForm({ ...form, task_id: e.target.value })}
                  placeholder="必填"
                />
              </div>
              <div className="space-y-1.5">
                <Label>名称</Label>
                <Input
                  value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                  placeholder="可空"
                />
              </div>
            </div>
            <div className="grid grid-cols-3 gap-3">
              <div className="space-y-1.5">
                <Label>类型</Label>
                <Select value={form.kind} onValueChange={(v) => setForm({ ...form, kind: v })}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {caps.kinds.map((k) => (
                      <SelectItem key={k} value={k}>
                        {KIND_LABELS[k] ?? k.toUpperCase()}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label>绑定地址</Label>
                <Input value={form.bind_host} onChange={(e) => setForm({ ...form, bind_host: e.target.value })} />
              </div>
              <div className="space-y-1.5">
                <Label>端口（1-65535）</Label>
                <Input
                  value={form.port}
                  onChange={(e) => setForm({ ...form, port: e.target.value })}
                  placeholder="4444"
                />
              </div>
            </div>
            <div className="space-y-1.5">
              <Label>回连基地址（base_url）</Label>
              <Input
                value={form.base_url}
                onChange={(e) => setForm({ ...form, base_url: e.target.value })}
                placeholder="https://c2.example.com:8443"
                className="font-mono text-xs"
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreateOpen(false)}>
              取消
            </Button>
            <Button onClick={() => void create()} disabled={creating}>
              {creating ? "创建中…" : "创建并启动"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!payloadFor} onOpenChange={(o) => !o && setPayloadFor(null)}>
        <DialogContent className="sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>生成载荷 · {payloadFor?.name}</DialogTitle>
            <DialogDescription>
              脚本含 bootstrap secret，只显示这一次；请立即投递或保存，不要粘贴到日志/聊天。
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-wrap items-end gap-2">
            <div className="space-y-1.5">
              <Label>目标系统</Label>
              <Select
                value={payloadForm.os}
                onValueChange={(v) =>
                  setPayloadForm({
                    ...payloadForm,
                    os: v,
                    format:
                      v === "windows" && caps.formats.includes("powershell")
                        ? "powershell"
                        : caps.formats[0] || "python",
                  })
                }
              >
                <SelectTrigger className="w-36">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {caps.os.map((osName) => (
                    <SelectItem key={osName} value={osName}>
                      {OS_LABELS[osName] ?? osName}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>格式</Label>
              <Select value={payloadForm.format} onValueChange={(v) => setPayloadForm({ ...payloadForm, format: v })}>
                <SelectTrigger className="w-40">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {caps.formats.map((fmt) => (
                    <SelectItem key={fmt} value={fmt}>
                      {FORMAT_LABELS[fmt] ?? fmt}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>有效期（分钟）</Label>
              <Input
                className="w-28"
                value={payloadForm.ttl}
                onChange={(e) => setPayloadForm({ ...payloadForm, ttl: e.target.value })}
              />
            </div>
            <Button onClick={() => void generate()} disabled={payloadBusy}>
              {payloadBusy ? "生成中…" : "生成"}
            </Button>
          </div>
          {script && (
            <>
              <Textarea readOnly value={script} rows={14} className="font-mono text-[11px]" />
              <div className="flex justify-end gap-2">
                <Button
                  variant="outline"
                  onClick={() =>
                    void copyText(script).then((ok) => (ok ? toast.success("已复制") : toast.error("复制失败")))
                  }
                >
                  <CopyIcon className="size-4" /> 复制
                </Button>
                <Button
                  variant="outline"
                  onClick={() => {
                    const blob = new Blob([script], { type: "text/plain" });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement("a");
                    a.href = url;
                    a.download = payloadForm.os === "windows" ? "update.ps1" : "update.py";
                    a.click();
                    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
                  }}
                >
                  <DownloadIcon className="size-4" /> 下载
                </Button>
              </div>
            </>
          )}
        </DialogContent>
      </Dialog>
    </Card>
  );
}
