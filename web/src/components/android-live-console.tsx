"use client";

import * as React from "react";

import Link from "next/link";

import {
  ActivityIcon,
  ArrowLeftIcon,
  BookOpenIcon,
  CopyIcon,
  DownloadIcon,
  EyeIcon,
  FolderDownIcon,
  HandIcon,
  HomeIcon,
  LayersIcon,
  PlayIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  SaveIcon,
  SendIcon,
  ShieldCheckIcon,
  SmartphoneIcon,
  SquareIcon,
  StoreIcon,
  TerminalIcon,
  WifiIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  type AndroidControlMode,
  canDispatchAndroidInput,
  filterAndroidEvents,
  normalizeAndroidControlMode,
  scaleAndroidCoords,
} from "@/lib/android-lab";
import { api, openAuthenticatedAndroidLabWS } from "@/lib/api";
import type { AndroidLabConfig, AndroidLiveEvent, AndroidSurfaceSnapshot } from "@/lib/types";
import { copyText } from "@/lib/utils";

interface LogcatItem {
  id: number;
  line: string;
  status: string;
  ts: number;
}

const DEFAULT_PHASES = [
  "all",
  "Triage",
  "Install/Proxy",
  "Frida Bypass",
  "UI Crawl",
  "IPC/DeepLink",
  "ContentProvider",
  "Storage/Logcat",
  "Crash/JNI",
  "Playground",
];
const FPS_PRESETS = ["1", "2", "4", "8", "15", "30", "60"] as const;

function statusVariant(status: string): "default" | "secondary" | "destructive" | "outline" {
  switch (status) {
    case "crash":
    case "blocked":
      return "destructive";
    case "vuln_signal":
      return "default";
    case "success":
      return "secondary";
    default:
      return "outline";
  }
}

export function AndroidLiveConsole({ taskId, active = true }: { taskId?: string; active?: boolean }) {
  const uid = React.useId();
  const [wsConnected, setWsConnected] = React.useState(false);
  const [screenConnected, setScreenConnected] = React.useState(false);
  const [screenError, setScreenError] = React.useState("");
  const [mode, setMode] = React.useState<AndroidControlMode>("watch");
  const [fps, setFps] = React.useState("60");
  const [customFps, setCustomFps] = React.useState("");
  const [streamInfo, setStreamInfo] = React.useState<{ mode?: string; refreshHz?: number }>({});
  const [visible, setVisible] = React.useState(true);
  const [config, setConfig] = React.useState<AndroidLabConfig | null>(null);
  const [events, setEvents] = React.useState<AndroidLiveEvent[]>([]);
  const [surface, setSurface] = React.useState<AndroidSurfaceSnapshot | null>(null);
  const [logcatLines, setLogcatLines] = React.useState<LogcatItem[]>([]);
  const [logcatOn, setLogcatOn] = React.useState(false);

  // Filters & interactive controls
  const [phaseFilter, setPhaseFilter] = React.useState("all");
  const [onlySignals, setOnlySignals] = React.useState(false);
  const [textInput, setTextInput] = React.useState("");
  const [pkgInput, setPkgInput] = React.useState("");
  const [deepLinkInput, setDeepLinkInput] = React.useState("");
  const [busyAction, setBusyAction] = React.useState("");
  const [overlayTouch, setOverlayTouch] = React.useState<{ x: number; y: number; label: string } | null>(null);

  const canvasRef = React.useRef<HTMLCanvasElement | null>(null);
  const wsRef = React.useRef<WebSocket | null>(null);
  const frameSizeRef = React.useRef({ width: 1080, height: 2400 });
  const deviceSizeKnownRef = React.useRef(false);
  const decodingFrameRef = React.useRef(false);
  const pendingFrameRef = React.useRef<Blob | null>(null);
  const dragStartRef = React.useRef<{ x: number; y: number } | null>(null);
  const logcatSeqRef = React.useRef(0);

  const numericTaskId = taskId && Number(taskId) > 0 ? Number(taskId) : undefined;

  React.useEffect(() => {
    const onVis = () => setVisible(document.visibilityState === "visible");
    onVis();
    document.addEventListener("visibilitychange", onVis);
    return () => document.removeEventListener("visibilitychange", onVis);
  }, []);

  React.useEffect(() => {
    if (!active) return;
    let disposed = false;
    const close = openAuthenticatedAndroidLabWS(taskId, {
      onOpen: (ws) => {
        if (disposed) return;
        wsRef.current = ws;
        setWsConnected(true);
      },
      onFrame: (blob) => {
        if (disposed) return;
        setScreenConnected(true);
        setScreenError("");
        // Latest-frame-wins queue so 30-60 FPS streams never build up decode backlog.
        if (decodingFrameRef.current) {
          pendingFrameRef.current = blob;
          return;
        }
        const decodeNext = (nextBlob: Blob) => {
          decodingFrameRef.current = true;
          void createImageBitmap(nextBlob)
            .then((bmp) => {
              if (disposed) {
                bmp.close();
                return;
              }
              if (!deviceSizeKnownRef.current) {
                frameSizeRef.current = { width: bmp.width, height: bmp.height };
              }
              const canvas = canvasRef.current;
              if (canvas) {
                if (canvas.width !== bmp.width || canvas.height !== bmp.height) {
                  canvas.width = bmp.width;
                  canvas.height = bmp.height;
                }
                const ctx = canvas.getContext("2d");
                if (ctx) {
                  ctx.drawImage(bmp, 0, 0);
                }
              }
              bmp.close();
            })
            .catch(() => {
              /* ignore corrupted frame */
            })
            .finally(() => {
              const queued = pendingFrameRef.current;
              pendingFrameRef.current = null;
              if (queued && !disposed) {
                decodeNext(queued);
              } else {
                decodingFrameRef.current = false;
              }
            });
        };
        decodeNext(blob);
      },
      onMessage: (msg) => {
        if (disposed) return;
        if (msg.type === "state") {
          setMode(normalizeAndroidControlMode(msg.mode));
          if (msg.width && msg.height) {
            frameSizeRef.current = { width: msg.width, height: msg.height };
            deviceSizeKnownRef.current = true;
          }
          if (typeof msg.fps === "number" && msg.fps >= 1) {
            setFps(String(msg.fps));
          }
          if (typeof msg.refresh_hz === "number" || msg.stream_mode) {
            setStreamInfo({ mode: msg.stream_mode, refreshHz: msg.refresh_hz });
          }
          if (msg.config) setConfig(msg.config);
          if (Array.isArray(msg.events)) setEvents(msg.events);
          if (msg.surface) {
            setSurface(msg.surface);
            const surfacePkg = msg.surface.package;
            if (surfacePkg) setPkgInput((prev) => prev || surfacePkg);
          }
        } else if (msg.type === "mode") {
          setMode(normalizeAndroidControlMode(msg.mode));
        } else if (msg.type === "screen_status") {
          setScreenConnected(Boolean(msg.connected));
          setScreenError(msg.error || "");
          if (msg.stream_mode || typeof msg.refresh_hz === "number") {
            setStreamInfo((prev) => ({
              mode: msg.stream_mode ?? prev.mode,
              refreshHz: msg.refresh_hz ?? prev.refreshHz,
            }));
          }
        } else if (msg.type === "surface" && msg.surface) {
          setSurface(msg.surface);
          const surfacePkg = msg.surface.package;
          if (surfacePkg) setPkgInput((prev) => prev || surfacePkg);
        } else if (msg.type === "event" && msg.event) {
          const ev = msg.event;
          setEvents((prev) => [...prev.slice(-399), ev]);
          if (ev.touch_x && ev.touch_y) {
            setOverlayTouch({ x: ev.touch_x, y: ev.touch_y, label: ev.title });
            window.setTimeout(() => setOverlayTouch(null), 2500);
          }
        } else if (msg.type === "logcat" && msg.line) {
          const line = msg.line;
          const itemId = ++logcatSeqRef.current;
          setLogcatLines((prev) => [
            ...prev.slice(-299),
            { id: itemId, line, status: msg.status || "info", ts: msg.ts || 0 },
          ]);
        } else if (msg.type === "error" && msg.error) {
          toast.error(msg.error);
        }
      },
      onClose: () => {
        if (disposed) return;
        wsRef.current = null;
        setWsConnected(false);
        setScreenConnected(false);
      },
    });
    return () => {
      disposed = true;
      close();
      wsRef.current = null;
    };
  }, [taskId, active]);

  React.useEffect(() => {
    const ws = wsRef.current;
    if (!wsConnected || !ws || ws.readyState !== WebSocket.OPEN) return;
    ws.send(JSON.stringify({ cmd: "stream", enabled: active && visible }));
  }, [active, visible, wsConnected]);

  const sendWS = (payload: Record<string, unknown>) => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      toast.error("Android Live WebSocket 未连接");
      return;
    }
    ws.send(JSON.stringify(payload));
  };

  const toggleMode = (next: AndroidControlMode) => {
    setMode(next);
    sendWS({ cmd: "set_mode", mode: next });
  };

  const handleCanvasPointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (!canDispatchAndroidInput(mode, wsConnected)) return;
    const rect = e.currentTarget.getBoundingClientRect();
    dragStartRef.current = scaleAndroidCoords(e.clientX, e.clientY, rect, frameSizeRef.current);
  };

  const handleCanvasPointerUp = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (!canDispatchAndroidInput(mode, wsConnected) || !dragStartRef.current) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const end = scaleAndroidCoords(e.clientX, e.clientY, rect, frameSizeRef.current);
    const start = dragStartRef.current;
    dragStartRef.current = null;
    const dist = Math.hypot(end.x - start.x, end.y - start.y);
    if (dist > 35) {
      sendWS({ cmd: "swipe", x: start.x, y: start.y, x2: end.x, y2: end.y, dur_ms: 280 });
    } else {
      sendWS({ cmd: "tap", x: end.x, y: end.y });
      setOverlayTouch({ x: end.x, y: end.y, label: "Manual Tap" });
      window.setTimeout(() => setOverlayTouch(null), 900);
    }
  };

  const sendKey = (keyCode: string) => {
    if (!canDispatchAndroidInput(mode, wsConnected)) {
      toast.info("请先切换为「接管控制 (Take Control)」再发送按键");
      return;
    }
    sendWS({ cmd: "keyevent", key_code: keyCode });
  };

  const sendTextToDevice = (e: React.FormEvent) => {
    e.preventDefault();
    if (!textInput.trim()) return;
    if (!canDispatchAndroidInput(mode, wsConnected)) {
      toast.info("请先切换为「接管控制 (Take Control)」再输入文本");
      return;
    }
    sendWS({ cmd: "text", text: textInput.trim() });
    setTextInput("");
  };

  const runSnapshot = async (action: "load" | "save") => {
    setBusyAction(`snap_${action}`);
    try {
      const res = await api.androidLabSnapshot({
        action,
        name: config?.snapshot_name || "clean_rooted_base",
        task_id: numericTaskId,
      });
      toast.success(`快照 ${action === "load" ? "恢复" : "保存"} 成功：${res.name}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "快照操作失败");
    } finally {
      setBusyAction("");
    }
  };

  const runProxy = async (action: "apply" | "clear") => {
    setBusyAction(`proxy_${action}`);
    try {
      const res = await api.androidLabProxy({ action, task_id: numericTaskId });
      toast.success(action === "apply" ? `AVD 代理已切至 ${res.proxy}` : "AVD 代理已清除");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "代理配置失败");
    } finally {
      setBusyAction("");
    }
  };

  const runPlayground = async (payload: Parameters<typeof api.androidLabPlaygroundRun>[0]) => {
    setBusyAction(payload.action);
    try {
      const res = await api.androidLabPlaygroundRun({ ...payload, task_id: numericTaskId });
      toast.success(res.ok ? `已执行：${res.event.title}` : `执行受限：${res.output.slice(0, 100)}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "执行失败");
    } finally {
      setBusyAction("");
    }
  };

  const toggleLogcat = () => {
    if (logcatOn) {
      sendWS({ cmd: "logcat_stop" });
      setLogcatOn(false);
    } else {
      sendWS({ cmd: "logcat_start", package: pkgInput.trim() || surface?.package || "" });
      setLogcatOn(true);
    }
  };

  const copyCommand = async (cmd: string) => {
    const ok = await copyText(cmd);
    if (ok) toast.success("已复制命令到剪贴板");
    else toast.error("复制失败");
  };

  const runQuickSync = async (nextDeviceMode?: AndroidLabConfig["device_mode"]) => {
    setBusyAction("sync");
    try {
      const res = await api.syncAndroidLab({
        ...(nextDeviceMode
          ? {
              device_mode: nextDeviceMode,
              adb_socket: nextDeviceMode === "physical_wifi" ? "" : config?.adb_socket || undefined,
              wifi_addr: nextDeviceMode === "physical_wifi" ? config?.wifi_addr : undefined,
            }
          : {}),
        task_id: numericTaskId,
      });
      if (res.config) setConfig(res.config);
      if (res.ok) {
        toast.success(
          `已自动切换并连接：${res.config.serial}（${res.config.device_kind === "physical" ? "已 Root 真机" : "AVD"}）`,
        );
      } else {
        toast.error(res.error || "同步失败，请前往设置检查设备");
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "同步失败");
    } finally {
      setBusyAction("");
    }
  };

  const phases = React.useMemo(() => {
    const set = new Set(DEFAULT_PHASES);
    for (const ev of events) {
      if (ev.phase?.trim()) set.add(ev.phase.trim());
    }
    return Array.from(set);
  }, [events]);

  const timelineEvents = React.useMemo(
    () => filterAndroidEvents(events, phaseFilter, onlySignals),
    [events, phaseFilter, onlySignals],
  );
  const fridaEvents = React.useMemo(() => events.filter((e) => e.kind === "frida_event"), [events]);

  let screenStatusText = "离线";
  if (screenConnected) {
    screenStatusText = "画面在线";
  } else if (wsConnected) {
    screenStatusText = "等待设备画面";
  }

  const exportedComponents = surface?.exported_components ?? [];
  const deepLinks = surface?.deep_links ?? [];

  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
      {/* Left Pane: Live Phone Viewport + Take Control */}
      <Card className="xl:col-span-5">
        <CardHeader className="space-y-2 pb-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle className="flex items-center gap-2 text-base">
              <SmartphoneIcon className="size-4 text-emerald-500" />
              {config?.device_kind === "physical" ? "已 Root 真机实时屏幕" : "Android 实时屏幕"}
            </CardTitle>
            <div className="flex items-center gap-1.5">
              {config?.serial && (
                <Badge variant="outline" className="max-w-32 truncate font-mono text-[10px]">
                  {config.device_kind === "physical" ? "真机" : "AVD"} · {config.serial}
                </Badge>
              )}
              <Badge
                variant={screenConnected ? "secondary" : "outline"}
                className="text-[10px]"
                title={
                  streamInfo.refreshHz
                    ? `屏幕硬件刷新率 ${streamInfo.refreshHz}Hz${streamInfo.mode ? ` · 通道 ${streamInfo.mode}` : ""}`
                    : undefined
                }
              >
                {screenStatusText}
                {streamInfo.mode && screenConnected ? ` · ${streamInfo.mode}` : ""}
              </Badge>
              <Badge variant={mode === "control" ? "destructive" : "outline"} className="text-[10px]">
                {mode === "control" ? "接管控制" : "实时观摩"}
              </Badge>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              size="sm"
              variant={mode === "watch" ? "default" : "outline"}
              className="h-7 px-2 text-xs"
              onClick={() => toggleMode("watch")}
            >
              <EyeIcon className="mr-1 size-3.5" /> 观摩学习
            </Button>
            <Button
              size="sm"
              variant={mode === "control" ? "destructive" : "outline"}
              className="h-7 px-2 text-xs"
              onClick={() => toggleMode("control")}
            >
              <HandIcon className="mr-1 size-3.5" /> 接管控制
            </Button>
            <Select
              value={FPS_PRESETS.includes(fps as (typeof FPS_PRESETS)[number]) ? fps : "custom"}
              onValueChange={(v) => {
                if (v === "custom") {
                  setFps("custom");
                  return;
                }
                setFps(v);
                sendWS({ cmd: "set_fps", fps: Number(v) });
              }}
            >
              <SelectTrigger className="h-7 w-24 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {FPS_PRESETS.map((val) => (
                  <SelectItem key={val} value={val}>
                    {val} FPS
                  </SelectItem>
                ))}
                <SelectItem value="custom">自定义</SelectItem>
              </SelectContent>
            </Select>
            {fps === "custom" && (
              <Input
                type="number"
                min={1}
                max={60}
                value={customFps}
                onChange={(e) => {
                  setCustomFps(e.target.value);
                  const n = Number(e.target.value);
                  if (Number.isFinite(n) && n >= 1 && n <= 60) {
                    sendWS({ cmd: "set_fps", fps: Math.round(n) });
                  }
                }}
                placeholder="FPS"
                className="h-7 w-16 font-mono text-xs"
              />
            )}
            <div className="ml-auto flex flex-wrap items-center gap-1.5">
              <Select
                value={config?.device_mode || "auto"}
                disabled={Boolean(busyAction)}
                onValueChange={(v) => void runQuickSync(v as AndroidLabConfig["device_mode"])}
              >
                <SelectTrigger className="h-7 w-32 text-xs" title="切换 Android 设备模式并自动同步">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="auto">自动识别</SelectItem>
                  <SelectItem value="avd">Kali AVD</SelectItem>
                  <SelectItem value="physical_usb">USB 真机</SelectItem>
                  <SelectItem value="physical_wifi">Wi-Fi 真机</SelectItem>
                </SelectContent>
              </Select>
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-7 px-2 text-xs"
                disabled={Boolean(busyAction)}
                onClick={() => void runQuickSync()}
              >
                <RefreshCwIcon className={`mr-1 size-3 ${busyAction === "sync" ? "animate-spin" : ""}`} /> 一键同步
              </Button>
              <Link href="/system/settings" className="text-primary text-xs hover:underline">
                设备设置 →
              </Link>
            </div>
          </div>
        </CardHeader>

        <CardContent className="space-y-3">
          {/* Phone Canvas Container */}
          <div className="relative mx-auto flex aspect-[9/19] max-h-[580px] w-full max-w-[310px] items-center justify-center overflow-hidden rounded-2xl border-2 bg-zinc-950 shadow-inner">
            <canvas
              ref={canvasRef}
              onPointerDown={handleCanvasPointerDown}
              onPointerUp={handleCanvasPointerUp}
              className={`h-full w-full object-contain ${mode === "control" ? "cursor-crosshair" : "cursor-default"}`}
            />
            {!screenConnected && (
              <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center gap-2 p-4 text-center text-xs text-zinc-400">
                <SmartphoneIcon className="size-8 opacity-40" />
                <p className="font-medium text-zinc-200">等待 Android 设备连接</p>
                <p className="text-[11px]">
                  {screenError ||
                    "在右上角切换 AVD / USB 真机 / Wi-Fi 真机并点击「一键同步」，或在系统设置配对接入后自动串流。"}
                </p>
              </div>
            )}
            {overlayTouch && frameSizeRef.current.width > 0 && (
              <div
                className="pointer-events-none absolute -translate-x-1/2 -translate-y-1/2"
                style={{
                  left: `${(overlayTouch.x / frameSizeRef.current.width) * 100}%`,
                  top: `${(overlayTouch.y / frameSizeRef.current.height) * 100}%`,
                }}
              >
                <span className="block size-7 animate-ping rounded-full border-2 border-amber-400 bg-amber-400/30" />
              </div>
            )}
          </div>

          {/* Hardware Buttons + Text Input */}
          <div className="flex flex-wrap items-center justify-center gap-1.5">
            <Button size="sm" variant="outline" className="h-7 px-2 text-xs" onClick={() => sendKey("BACK")}>
              <ArrowLeftIcon className="mr-1 size-3" /> 返回
            </Button>
            <Button size="sm" variant="outline" className="h-7 px-2 text-xs" onClick={() => sendKey("HOME")}>
              <HomeIcon className="mr-1 size-3" /> 主页
            </Button>
            <Button size="sm" variant="outline" className="h-7 px-2 text-xs" onClick={() => sendKey("APP_SWITCH")}>
              <LayersIcon className="mr-1 size-3" /> 任务
            </Button>
            <Button
              size="sm"
              variant="outline"
              className="h-7 px-2 text-xs"
              disabled={busyAction === "open_playstore"}
              onClick={() => void runPlayground({ action: "open_playstore", package: pkgInput.trim() || undefined })}
            >
              <StoreIcon className="mr-1 size-3" /> Play Store
            </Button>
          </div>

          <form onSubmit={sendTextToDevice} className="flex gap-1.5">
            <Input
              className="h-8 text-xs"
              placeholder={
                mode === "control" ? "输入文本发送到当前焦点输入框（支持登录/搜索）..." : "切换「接管控制」以键入文本"
              }
              value={textInput}
              onChange={(e) => setTextInput(e.target.value)}
              disabled={mode !== "control"}
            />
            <Button size="sm" type="submit" className="h-8 px-2.5" disabled={mode !== "control" || !textInput.trim()}>
              <SendIcon className="size-3.5" />
            </Button>
          </form>

          {/* Snapshot & Proxy Controls */}
          <div className="flex flex-wrap items-center gap-1.5 border-t pt-2.5">
            <Button
              size="sm"
              variant="secondary"
              className="h-7 px-2 text-xs"
              disabled={Boolean(busyAction) || config?.device_kind === "physical"}
              title={config?.device_kind === "physical" ? "物理真机不支持 AVD 快照" : undefined}
              onClick={() => void runSnapshot("load")}
            >
              <RotateCcwIcon className="mr-1 size-3" /> 恢复干净快照
            </Button>
            <Button
              size="sm"
              variant="outline"
              className="h-7 px-2 text-xs"
              disabled={Boolean(busyAction) || config?.device_kind === "physical"}
              title={config?.device_kind === "physical" ? "物理真机不支持 AVD 快照" : undefined}
              onClick={() => void runSnapshot("save")}
            >
              <SaveIcon className="mr-1 size-3" /> 保存快照
            </Button>
            <Button
              size="sm"
              variant="outline"
              className="h-7 px-2 text-xs"
              disabled={Boolean(busyAction)}
              onClick={() => void runProxy("apply")}
            >
              <WifiIcon className="mr-1 size-3" /> 启用 MITM 代理
            </Button>
            <Button
              size="sm"
              variant="ghost"
              className="h-7 px-2 text-xs"
              disabled={Boolean(busyAction)}
              onClick={() => void runProxy("clear")}
            >
              关闭代理
            </Button>
          </div>

          {/* Physical Phone Quick-Connect Checklist (USB / Wi-Fi / Non-Root Gadget) */}
          <details className="rounded-md border bg-muted/30 px-2.5 py-2 text-[11px] text-muted-foreground">
            <summary className="cursor-pointer select-none font-medium text-foreground">
              物理真机接入引导（USB / Wi-Fi 无线调试 / 非 Root Gadget）
            </summary>
            <ol className="mt-2 list-decimal space-y-1 pl-4 leading-relaxed">
              <li>
                <span className="font-medium text-foreground">USB 直连（推荐）：</span>手机开启「开发者选项 → USB
                调试」并点击信任此电脑 RSA 指纹；Kali 宿主机使用{" "}
                <code className="rounded bg-muted px-1 font-mono text-[10px]">./install.sh --android</code> 或{" "}
                <code className="rounded bg-muted px-1 font-mono text-[10px]">./update.sh --android</code> 启动 ADB
                桥接，随后上方切换「USB 物理真机」并点「一键同步」。
              </li>
              <li>
                <span className="font-medium text-foreground">Wi-Fi 无线调试（Android 11+，免 USB 线）：</span>
                开启「无线调试 → 使用配对码配对设备」，前往{" "}
                <Link href="/system/settings" className="text-primary underline">
                  系统设置 → Android 真机/AVD
                </Link>{" "}
                填入配对地址 + 6 位配对码完成配对，再点「一键同步」。
              </li>
              <li>
                <span className="font-medium text-foreground">Root vs 非 Root 真机：</span>Magisk/KernelSU Root
                真机同步时自动部署 <code className="rounded bg-muted px-1 font-mono text-[10px]">frida-server</code>{" "}
                与系统 CA；非 Root 手机仍支持 APK/URL 安装、UI 巡检、Intent/DeepLink/Provider 测试及 MITM 代理，并在需要
                Frida 时自动提示 Frida Gadget 重打包路径。
              </li>
            </ol>
          </details>
        </CardContent>
      </Card>

      {/* Right Pane: 4-Tab Learning & Live Telemetry Deck */}
      <Card className="xl:col-span-7">
        <CardHeader className="pb-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <BookOpenIcon className="size-4 text-sky-500" />
                Android 动态实战观摩与学习台
              </CardTitle>
              <CardDescription className="text-xs">
                每一步自动拆解「执行了什么 → 为什么有效（CWE / OWASP MASVS）→ 可复现 ADB/Frida 命令 → 实测输出」。
              </CardDescription>
            </div>
            <a
              href={api.androidLabPlaybookUrl(taskId)}
              target="_blank"
              rel="noreferrer"
              className="inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 font-medium text-xs hover:bg-muted"
            >
              <DownloadIcon className="size-3.5" /> 导出学习手册 (.md)
            </a>
          </div>
        </CardHeader>

        <CardContent>
          <Tabs defaultValue="timeline">
            <TabsList className="grid w-full grid-cols-4">
              <TabsTrigger value="timeline" className="text-xs">
                学习时间线 ({timelineEvents.length})
              </TabsTrigger>
              <TabsTrigger value="frida" className="text-xs">
                Frida 实时流 ({fridaEvents.length})
              </TabsTrigger>
              <TabsTrigger value="logcat" className="text-xs">
                Logcat ({logcatLines.length})
              </TabsTrigger>
              <TabsTrigger value="playground" className="text-xs">
                攻击面演练台
              </TabsTrigger>
            </TabsList>

            {/* Tab 1: Step-by-Step Learning Timeline */}
            <TabsContent value="timeline" className="mt-3 space-y-3">
              <div className="flex flex-wrap items-center gap-3 text-xs">
                <Select value={phaseFilter} onValueChange={setPhaseFilter}>
                  <SelectTrigger className="h-8 w-44 text-xs">
                    <SelectValue placeholder="按阶段筛选" />
                  </SelectTrigger>
                  <SelectContent>
                    {phases.map((p) => (
                      <SelectItem key={p} value={p}>
                        {p === "all" ? "全部阶段" : p}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <label htmlFor={`${uid}-only-signals`} className="flex items-center gap-1.5">
                  <Switch id={`${uid}-only-signals`} checked={onlySignals} onCheckedChange={setOnlySignals} />
                  <span>仅看高信号 / 异常 / 崩溃</span>
                </label>
              </div>

              <ScrollArea className="h-[540px] pr-2">
                {timelineEvents.length === 0 ? (
                  <div className="rounded-md border border-dashed p-6 text-center text-muted-foreground text-xs">
                    暂无动态测试步骤。运行任务或点击右侧「攻击面演练台」中的按钮，即可在此实时观摩每一步原理与命令。
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {timelineEvents.map((ev, idx) => (
                      <div key={ev.id} className="space-y-2 rounded-lg border p-3 text-xs">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-1.5 font-medium">
                            <span className="font-mono text-muted-foreground">#{idx + 1}</span>
                            <Badge variant="outline" className="text-[10px]">
                              {ev.phase || "Step"}
                            </Badge>
                            <Badge variant={statusVariant(ev.status)} className="text-[10px]">
                              {ev.status}
                            </Badge>
                            {ev.cwe && (
                              <Badge variant="secondary" className="font-mono text-[10px]">
                                {ev.cwe}
                              </Badge>
                            )}
                            <span>{ev.title}</span>
                          </div>
                          <span className="font-mono text-[10px] text-muted-foreground">
                            {new Date(ev.ts * 1000).toLocaleTimeString()}
                          </span>
                        </div>

                        {ev.what && <p className="text-foreground/90">{ev.what}</p>}

                        {ev.why_learn_note && (
                          <div className="rounded-md border border-sky-500/30 bg-sky-500/5 p-2 text-[11px] text-foreground/90">
                            <span className="font-semibold text-sky-600 dark:text-sky-400">原理解析：</span>
                            {ev.why_learn_note}
                          </div>
                        )}

                        {ev.command && (
                          <div className="flex items-start justify-between gap-2 rounded bg-muted/60 p-2 font-mono text-[11px]">
                            <code className="break-all">{ev.command}</code>
                            <Button
                              size="icon"
                              variant="ghost"
                              className="size-6 shrink-0"
                              onClick={() => void copyCommand(ev.command ?? "")}
                            >
                              <CopyIcon className="size-3" />
                            </Button>
                          </div>
                        )}

                        {ev.output_snippet && (
                          <pre className="max-h-36 overflow-auto rounded bg-zinc-950 p-2 font-mono text-[10px] text-zinc-200">
                            {ev.output_snippet}
                          </pre>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </ScrollArea>
            </TabsContent>

            {/* Tab 2: Live Frida Stream */}
            <TabsContent value="frida" className="mt-3">
              <ScrollArea className="h-[560px] pr-2">
                {fridaEvents.length === 0 ? (
                  <div className="rounded-md border border-dashed p-6 text-center text-muted-foreground text-xs">
                    暂无 Frida 运行时 Hook 事件。当 Worker 调用 `mobile_frida_hook` 时，TLS Pinning 验证、API 端点与
                    Crypto/WebView/JNI 诊断会在此实时滚动。
                  </div>
                ) : (
                  <div className="space-y-2">
                    {fridaEvents.map((ev) => (
                      <div key={ev.id} className="space-y-1.5 rounded-md border p-2.5 text-xs">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium">{ev.title}</span>
                          <Badge variant={statusVariant(ev.status)}>{ev.status}</Badge>
                        </div>
                        <p className="text-muted-foreground">{ev.what}</p>
                        {ev.command && (
                          <code className="block rounded bg-muted/50 p-1.5 font-mono text-[11px]">{ev.command}</code>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </ScrollArea>
            </TabsContent>

            {/* Tab 3: Live Logcat */}
            <TabsContent value="logcat" className="mt-3 space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  className="h-8 max-w-xs font-mono text-xs"
                  placeholder="按包名过滤 PID（留空全局）"
                  value={pkgInput}
                  onChange={(e) => setPkgInput(e.target.value)}
                />
                <Button
                  size="sm"
                  variant={logcatOn ? "destructive" : "default"}
                  className="h-8 text-xs"
                  onClick={toggleLogcat}
                >
                  {logcatOn ? (
                    <>
                      <SquareIcon className="mr-1 size-3" /> 停止 Logcat
                    </>
                  ) : (
                    <>
                      <ActivityIcon className="mr-1 size-3" /> 开启实时 Logcat
                    </>
                  )}
                </Button>
                <Button size="sm" variant="ghost" className="h-8 text-xs" onClick={() => setLogcatLines([])}>
                  清空
                </Button>
              </div>
              <ScrollArea className="h-[520px] rounded-md border bg-zinc-950 p-2 font-mono text-[11px] text-zinc-200">
                {logcatLines.length === 0 ? (
                  <p className="p-4 text-center text-zinc-500">
                    点击「开启实时 Logcat」捕获应用日志、泄露指示器与原生崩溃堆栈。
                  </p>
                ) : (
                  logcatLines.map((item) => {
                    let itemTone = "text-zinc-300";
                    if (item.status === "crash") {
                      itemTone = "text-red-400";
                    } else if (item.status === "vuln_signal") {
                      itemTone = "text-amber-300";
                    }
                    return (
                      <div key={item.id} className={`break-all py-0.5 ${itemTone}`}>
                        {item.line}
                      </div>
                    );
                  })
                )}
              </ScrollArea>
            </TabsContent>

            {/* Tab 4: Interactive Attack Surface Playground */}
            <TabsContent value="playground" className="mt-3 space-y-3">
              <div className="grid grid-cols-1 gap-2 rounded-lg border p-3 text-xs md:grid-cols-2">
                <div className="space-y-1.5">
                  <div className="font-medium">目标包名（Play Store 安装后一键拉取全量 Split APK）</div>
                  <div className="flex gap-1.5">
                    <Input
                      className="h-8 font-mono text-xs"
                      placeholder="com.target.app"
                      value={pkgInput}
                      onChange={(e) => setPkgInput(e.target.value)}
                    />
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-8 shrink-0 text-xs"
                      disabled={!pkgInput.trim() || Boolean(busyAction)}
                      onClick={() => void runPlayground({ action: "pull_installed_apk", package: pkgInput.trim() })}
                    >
                      <FolderDownIcon className="mr-1 size-3.5" /> 拉取 APK
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-8 shrink-0 text-xs"
                      disabled={!pkgInput.trim() || Boolean(busyAction)}
                      onClick={() => void runPlayground({ action: "list_storage", package: pkgInput.trim() })}
                    >
                      <TerminalIcon className="mr-1 size-3.5" /> 查存储
                    </Button>
                  </div>
                </div>
                <div className="space-y-1.5">
                  <div className="font-medium">手工验证 Deep Link / App Link</div>
                  <div className="flex gap-1.5">
                    <Input
                      className="h-8 font-mono text-xs"
                      placeholder="myapp://callback?url=https://..."
                      value={deepLinkInput}
                      onChange={(e) => setDeepLinkInput(e.target.value)}
                    />
                    <Button
                      size="sm"
                      className="h-8 shrink-0 text-xs"
                      disabled={!deepLinkInput.trim() || Boolean(busyAction)}
                      onClick={() => void runPlayground({ action: "open_deeplink", uri: deepLinkInput.trim() })}
                    >
                      <PlayIcon className="mr-1 size-3" /> 触发并观摩
                    </Button>
                  </div>
                </div>
              </div>

              <ScrollArea className="h-[420px] pr-2">
                {!surface ? (
                  <div className="rounded-md border border-dashed p-6 text-center text-muted-foreground text-xs">
                    尚未索引到 APK 攻击面。运行 `mobile_apk_audit` 或 `mobile_dynamic_crawl_and_fuzz`
                    后，所有导出组件、Deep Links 与 JNI 库会自动列在此处供一键实操。
                  </div>
                ) : (
                  <div className="space-y-3 text-xs">
                    <div className="flex flex-wrap items-center gap-2 rounded-md bg-muted/40 p-2.5">
                      <ShieldCheckIcon className="size-4 text-emerald-500" />
                      <span className="font-mono font-semibold">{surface.package}</span>
                      {surface.version_name && <Badge variant="outline">{surface.version_name}</Badge>}
                      {surface.framework && <Badge variant="secondary">{surface.framework}</Badge>}
                    </div>

                    {exportedComponents.length > 0 && (
                      <div className="space-y-1.5">
                        <div className="font-medium">导出组件 ({exportedComponents.length})</div>
                        {exportedComponents.map((c) => (
                          <div
                            key={`${c.kind || "component"}-${c.name || ""}-${c.authorities || ""}`}
                            className="flex flex-wrap items-center justify-between gap-2 rounded border px-2.5 py-1.5"
                          >
                            <div className="font-mono">
                              <Badge variant="outline" className="mr-2 text-[10px]">
                                {c.kind || "component"}
                              </Badge>
                              {c.name || c.authorities}
                            </div>
                            {c.kind === "activity" && c.name && (
                              <Button
                                size="sm"
                                variant="secondary"
                                className="h-6 px-2 text-[11px]"
                                disabled={Boolean(busyAction)}
                                onClick={() =>
                                  void runPlayground({
                                    action: "launch_activity",
                                    package: surface.package,
                                    component: c.name,
                                  })
                                }
                              >
                                <PlayIcon className="mr-1 size-3" /> 启动并观摩
                              </Button>
                            )}
                            {c.kind === "provider" && c.authorities && (
                              <Button
                                size="sm"
                                variant="secondary"
                                className="h-6 px-2 text-[11px]"
                                disabled={Boolean(busyAction)}
                                onClick={() =>
                                  void runPlayground({
                                    action: "query_provider",
                                    package: surface.package,
                                    authority: c.authorities,
                                  })
                                }
                              >
                                <PlayIcon className="mr-1 size-3" /> 查询 Provider
                              </Button>
                            )}
                          </div>
                        ))}
                      </div>
                    )}

                    {deepLinks.length > 0 && (
                      <div className="space-y-1.5">
                        <div className="font-medium">Deep Links ({deepLinks.length})</div>
                        {deepLinks.map((dl) => (
                          <div
                            key={dl}
                            className="flex items-center justify-between gap-2 rounded border px-2.5 py-1.5"
                          >
                            <span className="truncate font-mono">{dl}</span>
                            <Button
                              size="sm"
                              variant="outline"
                              className="h-6 shrink-0 px-2 text-[11px]"
                              disabled={Boolean(busyAction)}
                              onClick={() =>
                                void runPlayground({ action: "open_deeplink", package: surface.package, uri: dl })
                              }
                            >
                              <PlayIcon className="mr-1 size-3" /> 触发
                            </Button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </ScrollArea>
            </TabsContent>
          </Tabs>
        </CardContent>
      </Card>
    </div>
  );
}
