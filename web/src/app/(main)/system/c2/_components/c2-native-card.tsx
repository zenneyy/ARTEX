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
import { api } from "@/lib/api";
import type { C2NativeEvent, C2NativeListener, C2NativeSession, C2NativeTask } from "@/lib/types";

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

const sessionBadgeVariant = (s: string) =>
  s === "online" ? "default" : s === "pending" ? "outline" : s === "rejected" ? "destructive" : "secondary";

export function C2NativeCard() {
  const [listeners, setListeners] = React.useState<C2NativeListener[]>([]);
  const [sessions, setSessions] = React.useState<C2NativeSession[]>([]);
  const [selectedListener, setSelectedListener] = React.useState<number | null>(null);
  const [selectedSession, setSelectedSession] = React.useState<C2NativeSession | null>(null);
  const [tasks, setTasks] = React.useState<C2NativeTask[]>([]);
  const [events, setEvents] = React.useState<C2NativeEvent[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [createOpen, setCreateOpen] = React.useState(false);
  const [creating, setCreating] = React.useState(false);
  const [form, setForm] = React.useState({ task_id: "", name: "", bind_host: "127.0.0.1", port: "", base_url: "" });
  const [payloadFor, setPayloadFor] = React.useState<C2NativeListener | null>(null);
  const [payloadForm, setPayloadForm] = React.useState({ os: "linux", format: "python", ttl: "1440" });
  const [payloadBusy, setPayloadBusy] = React.useState(false);
  const [script, setScript] = React.useState("");
  const [command, setCommand] = React.useState("");
  const [requireApproval, setRequireApproval] = React.useState(false);
  const [running, setRunning] = React.useState(false);
  const [approving, setApproving] = React.useState<number | null>(null);

  const load = React.useCallback(async () => {
    setLoading(true);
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
      toast.error(`加载原生 C2 失败：${String(e)}`);
    } finally {
      setLoading(false);
    }
  }, [selectedListener]);

  React.useEffect(() => {
    void load();
  }, [load]);

  // 监听器状态/会话/事件在变（目标回连随时进来），8s 轮询与页面同节奏。
  React.useEffect(() => {
    const t = window.setInterval(() => void load(), 8000);
    return () => window.clearInterval(t);
  }, [load]);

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
    const t = window.setInterval(() => void loadTasks(selectedSession.id), 5000);
    return () => window.clearInterval(t);
  }, [selectedSession, loadTasks]);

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
        kind: "http",
        bind_host: form.bind_host,
        port,
        base_url: form.base_url.trim(),
      });
      toast.success("监听器已创建并启动");
      setCreateOpen(false);
      setForm({ task_id: "", name: "", bind_host: "127.0.0.1", port: "", base_url: "" });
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
    if (!window.confirm(`删除监听器「${l.name}」？已上线会话与任务历史会一并删除。`)) return;
    try {
      await api.c2NativeDelete(l.id);
      if (selectedListener === l.id) setSelectedListener(null);
      void load();
    } catch (e) {
      toast.error(`删除失败：${String(e)}`);
    }
  };

  const generate = async () => {
    if (!payloadFor) return;
    setPayloadBusy(true);
    try {
      const r = await api.c2NativePayload(payloadFor.id, {
        os: payloadForm.os,
        format: payloadForm.format,
        ttl_minutes: Number(payloadForm.ttl) || 1440,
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

  const statusBadge = (s: string) => (
    <Badge
      variant={
        s === "running" || s === "online"
          ? "default"
          : s === "error" || s === "rejected"
            ? "destructive"
            : s === "pending"
              ? "outline"
              : "secondary"
      }
    >
      {c2Label(s)}
    </Badge>
  );

  const visibleSessions = selectedListener ? sessions.filter((s) => s.listener_id === selectedListener) : sessions;
  const pendingCount = visibleSessions.filter((s) => s.status === "pending").length;

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
        <div>
          <CardTitle className="flex items-center gap-2 text-base">
            <TerminalIcon className="size-4" /> 原生 C2（脚本植入体）
          </CardTitle>
          <p className="text-muted-foreground mt-1 text-xs">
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
        <Table className="table-fixed w-full">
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
                <TableCell colSpan={6} className="text-muted-foreground py-8 text-center text-sm">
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
                        <Trash2Icon className="text-destructive size-4" />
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
            <div className="flex items-center justify-between border-b px-3 py-2 text-xs font-medium">
              <span className="flex items-center gap-1">
                <MonitorIcon className="size-3.5" /> 会话（{visibleSessions.length}
                {pendingCount > 0 && <>，待审批 {pendingCount}</>}）
              </span>
              <span className="text-muted-foreground">{selectedListener ? "已选监听器" : "全部监听器"}</span>
            </div>
            <div className="max-h-72 overflow-auto">
              {visibleSessions.length === 0 && (
                <p className="text-muted-foreground p-3 text-xs">暂无会话。生成载荷并在目标执行后，注册记录会出现在这里等待审批。</p>
              )}
              {visibleSessions.map((s) => (
                <div
                  key={s.id}
                  className={`flex items-center gap-2 border-b px-3 py-2 text-xs last:border-0 ${
                    selectedSession?.id === s.id ? "bg-muted/60" : ""
                  }`}
                >
                  <button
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
                        className="text-destructive h-6 px-2"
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
            <div className="flex items-center justify-between border-b px-3 py-2 text-xs font-medium">
              <span>任务控制台</span>
              <span className="text-muted-foreground">
                {selectedSession
                  ? `${selectedSession.username}@${selectedSession.host}（${c2Label(selectedSession.status)}）`
                  : "未选择会话"}
              </span>
            </div>
            <div className="max-h-56 space-y-2 overflow-auto p-3">
              {tasks.length === 0 && (
                <p className="text-muted-foreground text-xs">
                  {selectedSession
                    ? selectedSession.status === "online"
                      ? "暂无任务"
                      : `会话${c2Label(selectedSession.status)}：只有「在线」会话能下发任务`
                    : "先在左侧选择一条在线会话"}
                </p>
              )}
              {[...tasks].reverse().map((t) => (
                <div key={t.id} className="rounded border bg-muted/20 p-2 text-xs">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge variant="outline" className="font-mono">
                      #{t.id}
                    </Badge>
                    <Badge variant={t.status === "done" ? "default" : t.status === "failed" ? "destructive" : "secondary"}>
                      {c2Label(t.status)}
                    </Badge>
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
                          onClick={() => void api.c2NativeApprove(t.id, true).then(() => loadTasks(selectedSession!.id))}
                        >
                          批准
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          className="h-6 px-2"
                          onClick={() => void api.c2NativeApprove(t.id, false).then(() => loadTasks(selectedSession!.id))}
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
                        onClick={() => void api.c2NativeCancel(t.id).then(() => {
                          toast.success(`任务 #${t.id} 已取消`);
                          return loadTasks(selectedSession!.id);
                        })}
                      >
                        取消
                      </Button>
                    )}
                  </div>
                  {t.output && <pre className="mt-1 max-h-32 overflow-auto break-words whitespace-pre-wrap">{t.output}</pre>}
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
                  placeholder={
                    selectedSession && selectedSession.status === "online" ? "id / whoami" : "先选择一条在线会话"
                  }
                  disabled={!selectedSession || selectedSession.status !== "online"}
                  className="font-mono text-xs"
                />
                <Button
                  onClick={() => void run()}
                  disabled={!selectedSession || selectedSession.status !== "online" || !command.trim() || running}
                >
                  <SendIcon className="size-4" /> 下发
                </Button>
              </div>
              <label className="text-muted-foreground mt-1 flex items-center gap-2 text-xs">
                <input type="checkbox" checked={requireApproval} onChange={(e) => setRequireApproval(e.target.checked)} />
                需要审批后才下发
              </label>
            </div>
          </div>
        </div>

        {selectedListener && events.length > 0 && (
          <div className="rounded-lg border">
            <div className="border-b px-3 py-2 text-xs font-medium">监听器事件</div>
            <div className="max-h-40 overflow-auto p-3 text-xs">
              {events.map((e) => (
                <div key={e.id} className="flex gap-2 border-b py-1 last:border-0">
                  <span className="shrink-0 text-muted-foreground">{new Date(e.created_at).toLocaleTimeString("zh-CN")}</span>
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
                <Input value={form.task_id} onChange={(e) => setForm({ ...form, task_id: e.target.value })} placeholder="必填" />
              </div>
              <div className="space-y-1.5">
                <Label>名称</Label>
                <Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="可空" />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label>绑定地址</Label>
                <Input value={form.bind_host} onChange={(e) => setForm({ ...form, bind_host: e.target.value })} />
              </div>
              <div className="space-y-1.5">
                <Label>端口</Label>
                <Input value={form.port} onChange={(e) => setForm({ ...form, port: e.target.value })} placeholder="1024-65535" />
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
            <DialogDescription>脚本含 bootstrap secret，只显示这一次；请立即投递或保存，不要粘贴到日志/聊天。</DialogDescription>
          </DialogHeader>
          <div className="flex flex-wrap items-end gap-2">
            <div className="space-y-1.5">
              <Label>目标系统</Label>
              <Select
                value={payloadForm.os}
                onValueChange={(v) => setPayloadForm({ ...payloadForm, os: v, format: v === "windows" ? "powershell" : "python" })}
              >
                <SelectTrigger className="w-32">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="linux">Linux</SelectItem>
                  <SelectItem value="windows">Windows</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>格式</Label>
              <Select value={payloadForm.format} onValueChange={(v) => setPayloadForm({ ...payloadForm, format: v })}>
                <SelectTrigger className="w-36">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="python">Python</SelectItem>
                  <SelectItem value="powershell">PowerShell 7</SelectItem>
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
                  onClick={() => void navigator.clipboard.writeText(script).then(() => toast.success("已复制"))}
                >
                  <CopyIcon className="size-4" /> 复制
                </Button>
                <Button
                  variant="outline"
                  onClick={() => {
                    const blob = new Blob([script], { type: "text/plain" });
                    const a = document.createElement("a");
                    a.href = URL.createObjectURL(blob);
                    a.download = payloadForm.os === "windows" ? "update.ps1" : "update.py";
                    a.click();
                    URL.revokeObjectURL(a.href);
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
